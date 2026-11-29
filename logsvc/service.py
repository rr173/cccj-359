#!/usr/bin/env python3
"""Log-following service (FastAPI + SQLite).

Follows the generations produced by the independent writer process and
streams records to subscribers over HTTP (NDJSON).  Guarantees:

  * records are delivered ordered by generation seq, then byte position;
    old generations are fully delivered before newer ones;
  * only newline-terminated bytes are delivered as complete records; after
    rotation the old file's unterminated tail is delivered as ONE record
    flagged ``incomplete`` -- and only after the writer's close proof
    (handle closed, final size + SHA-256) has been verified;
  * every subscriber acknowledges progress independently; reconnects use
    server-issued HMAC-signed cursors; delivered-but-unacked records may be
    re-delivered but are never lost nor swapped for same-name new-file data
    (generations are identified by registry gen_id and re-verified against
    inode/size/hash after every service restart);
  * retention deletes real files, only for generations that are closed,
    acknowledged past by every still-valid subscriber and not currently
    being read by any HTTP response; slow subscribers may be explicitly
    invalidated, after which their old cursors answer 410 progress_lost
    with the earliest available generation -- never a silent jump.
"""

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

import registry

SVC_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS generations (
    gen_id        TEXT PRIMARY KEY,
    source        TEXT NOT NULL,
    seq           INTEGER NOT NULL,
    path          TEXT NOT NULL,   -- absolute path of this generation's file
    state         TEXT NOT NULL,   -- open|closed|deleting|deleted|lost
    inode         INTEGER,
    size          INTEGER NOT NULL DEFAULT 0,
    hash          TEXT,            -- close proof (closed generations)
    verified      INTEGER NOT NULL DEFAULT 0,  -- re-checked since last restart
    record_count  INTEGER NOT NULL DEFAULT 0,
    indexed_bytes INTEGER NOT NULL DEFAULT 0,
    indexed_final INTEGER NOT NULL DEFAULT 0,
    created_at    REAL,
    closed_at     REAL
);
CREATE INDEX IF NOT EXISTS idx_gen_source_seq ON generations(source, seq);
CREATE TABLE IF NOT EXISTS records (
    gen_id   TEXT NOT NULL,
    idx      INTEGER NOT NULL,     -- record number inside the generation
    start    INTEGER NOT NULL,     -- byte offset of record start (inclusive)
    "end"    INTEGER NOT NULL,     -- byte offset of record end (exclusive)
    complete INTEGER NOT NULL,     -- 1: newline-terminated, 0: rotation tail
    PRIMARY KEY (gen_id, idx)
);
CREATE TABLE IF NOT EXISTS subscribers (
    sub_id        TEXT PRIMARY KEY,
    source        TEXT NOT NULL,
    valid         INTEGER NOT NULL DEFAULT 1,
    created_at    REAL NOT NULL,
    invalidated_at REAL,
    ack_seq       INTEGER NOT NULL,  -- acknowledged position: next record
    ack_idx       INTEGER NOT NULL   --   to deliver is (ack_seq, ack_idx)
);
"""

OPEN_STATES = ("open", "closed")          # generations that may be served
GONE_STATES = ("deleting", "deleted", "lost")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


class LogService:
    def __init__(self, sources, db_path, scan_interval=0.2, log_names=None):
        # sources: {name: directory}; log_names: optional {name: fixed file
        # name} pinning each source to a single monitored file name.
        self.sources = {n: os.path.abspath(d) for n, d in sources.items()}
        self.log_names = log_names or {}
        self.scan_interval = scan_interval
        self.db = sqlite3.connect(db_path, check_same_thread=False,
                                  isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.executescript(SVC_SCHEMA)
        self.lock = threading.RLock()          # serializes all DB access
        self.readers = {}                      # gen_id -> active HTTP readers
        self.readers_lock = threading.Lock()
        self.verified_cache = set()            # gen_ids verified this run
        self._verify_failures = {}             # gen_id -> (count, path, inode)
        self._startup()

    # ------------------------------------------------------------------ util

    def _startup(self):
        with self.lock:
            # After a restart every generation must be re-verified against
            # the actual file on disk before anything is served from it.
            self.db.execute(
                "UPDATE generations SET verified=0 WHERE state NOT IN ('deleted','lost')")
            rows = self.db.execute(
                "SELECT * FROM generations WHERE state='deleting'").fetchall()
            if self._meta("secret") is None:
                self._set_meta("secret", secrets.token_hex(32))
        for r in rows:
            # A crash between marking and unlinking: finish the approved
            # deletion (the decision was already committed).
            self._delete_file_and_mark(dict(r))

    @property
    def secret(self):
        return self._meta("secret").encode()

    def _meta(self, key):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def _set_meta(self, key, value):
        self.db.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    # -------------------------------------------------------------- cursors

    def make_cursor(self, sub_id, seq, idx):
        payload = base64.urlsafe_b64encode(
            json.dumps({"s": sub_id, "q": seq, "i": idx}).encode()
        ).decode().rstrip("=")
        sig = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()[:32]
        return "%s.%s" % (payload, sig)

    def decode_cursor(self, cursor):
        try:
            payload, sig = cursor.split(".")
        except ValueError:
            raise HTTPException(400, "malformed cursor")
        expected = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            raise HTTPException(400, "cursor signature mismatch")
        try:
            data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            return data["s"], int(data["q"]), int(data["i"])
        except Exception:
            raise HTTPException(400, "malformed cursor payload")

    # ----------------------------------------------------------- subscribers

    def create_subscriber(self, source, mode):
        with self.lock:
            if mode == "tail":
                row = self.db.execute(
                    "SELECT seq, record_count FROM generations WHERE source=?"
                    " AND state IN ('open','closed') ORDER BY seq DESC LIMIT 1",
                    (source,)).fetchone()
                pos = (row["seq"], row["record_count"]) if row else (0, 0)
            else:  # earliest
                row = self.db.execute(
                    "SELECT seq FROM generations WHERE source=?"
                    " AND state IN ('open','closed') ORDER BY seq LIMIT 1",
                    (source,)).fetchone()
                pos = (row["seq"], 0) if row else (0, 0)
            sub_id = uuid.uuid4().hex
            self.db.execute(
                "INSERT INTO subscribers(sub_id, source, valid, created_at,"
                " ack_seq, ack_idx) VALUES (?,?,1,?,?,?)",
                (sub_id, source, time.time(), pos[0], pos[1]))
        return sub_id, pos

    def get_subscriber(self, sub_id):
        with self.lock:
            return self.db.execute(
                "SELECT * FROM subscribers WHERE sub_id=?", (sub_id,)).fetchone()

    def ack(self, sub_id, seq, idx):
        """Commit acknowledged progress.  Serialized with invalidate() via
        BEGIN IMMEDIATE: whichever transaction commits first wins, so an ack
        racing an invalidation has a deterministic outcome."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM subscribers WHERE sub_id=?", (sub_id,)).fetchone()
                if row is None:
                    self.db.execute("ROLLBACK")
                    raise HTTPException(404, "unknown subscriber")
                if not row["valid"]:
                    self.db.execute("ROLLBACK")
                    raise self._progress_lost(row["source"])
                if (seq, idx) > (row["ack_seq"], row["ack_idx"]):
                    self.db.execute(
                        "UPDATE subscribers SET ack_seq=?, ack_idx=? WHERE sub_id=?",
                        (seq, idx, sub_id))
                self.db.execute("COMMIT")
                new = max((seq, idx), (row["ack_seq"], row["ack_idx"]))
                return {"ok": True, "ack": {"seq": new[0], "idx": new[1]}}
            except HTTPException:
                raise
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def invalidate(self, sub_id):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM subscribers WHERE sub_id=?", (sub_id,)).fetchone()
                if row is None:
                    self.db.execute("ROLLBACK")
                    raise HTTPException(404, "unknown subscriber")
                changed = self.db.execute(
                    "UPDATE subscribers SET valid=0, invalidated_at=?"
                    " WHERE sub_id=? AND valid=1",
                    (time.time(), sub_id)).rowcount
                self.db.execute("COMMIT")
                return {"ok": True, "invalidated": bool(changed)}
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def _earliest_available(self, source):
        row = self.db.execute(
            "SELECT seq, gen_id FROM generations WHERE source=?"
            " AND state IN ('open','closed') ORDER BY seq LIMIT 1",
            (source,)).fetchone()
        if row is None:
            return None
        return {"seq": row["seq"], "gen_id": row["gen_id"]}

    def _progress_lost(self, source):
        with self.lock:
            earliest = self._earliest_available(source)
        return HTTPException(410, detail={
            "error": "progress_lost",
            "message": "requested progress is no longer retained; resume from "
                       "earliest_available with a fresh subscription",
            "earliest_available": earliest})

    # ------------------------------------------------------------- scanning

    def scan_once(self):
        for source, directory in self.sources.items():
            try:
                self._scan_source(source, directory)
            except Exception as exc:  # keep the scanner alive
                print("scan error on %s: %r" % (source, exc), flush=True)
        # continuous reclamation: delete only generations every valid
        # subscriber has acknowledged past; never invalidates anyone.
        try:
            self.reclaim()
        except Exception as exc:
            print("reclaim error: %r" % exc, flush=True)

    def _scan_source(self, source, directory):
        reg_path = os.path.join(directory, registry.REGISTRY_NAME)
        if not os.path.exists(reg_path):
            return
        conn = registry.connect_reader(directory)
        try:
            rows = conn.execute(
                "SELECT * FROM generations ORDER BY seq").fetchall()
        finally:
            conn.close()
        pinned = self.log_names.get(source)
        for row in rows:
            if pinned is not None and row["log_name"] != pinned:
                continue  # a source monitors exactly one fixed file name
            self._sync_generation(source, directory, dict(row))

    def _sync_generation(self, source, directory, reg):
        path = os.path.join(directory, reg["path"])
        with self.lock:
            g = self.db.execute(
                "SELECT * FROM generations WHERE gen_id=?",
                (reg["gen_id"],)).fetchone()
            if g is None:
                self.db.execute(
                    "INSERT INTO generations(gen_id, source, seq, path, state,"
                    " inode, size, hash, created_at, closed_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (reg["gen_id"], source, reg["seq"], path, reg["state"],
                     reg["inode"], reg["final_size"] or 0, reg["final_hash"],
                     reg["created_at"], reg["closed_at"]))
                g = self.db.execute(
                    "SELECT * FROM generations WHERE gen_id=?",
                    (reg["gen_id"],)).fetchone()
            elif g["state"] in OPEN_STATES:
                # Registry is authoritative for path/state/close proof.
                new_size = (reg["final_size"] if reg["state"] == "closed"
                            else g["size"])
                self.db.execute(
                    "UPDATE generations SET path=?, state=?, inode=?, hash=?,"
                    " size=?, closed_at=? WHERE gen_id=?",
                    (path, reg["state"], reg["inode"], reg["final_hash"],
                     new_size or 0, reg["closed_at"], reg["gen_id"]))
                g = self.db.execute(
                    "SELECT * FROM generations WHERE gen_id=?",
                    (reg["gen_id"],)).fetchone()
            else:
                return  # deleting/deleted/lost: registry must not resurrect
            g = dict(g)
        if g["state"] == "open":
            if self._ensure_verified(g):
                self._index_open(g)
        elif g["state"] == "closed":
            if self._ensure_verified(g):
                self._index_closed(g)

    # ---------------------------------------------------------- verification

    def _ensure_verified(self, g):
        """Re-check that the file on disk really is generation ``g`` before
        serving/indexing it.  Closed generations must match the writer's
        close proof (inode + final size + full SHA-256); open generations
        must match the registry inode and never shrink (in-place truncation
        is not supported).

        A closed generation's proof is published only after its file is
        final, so a mismatch is genuine immediately.  An OPEN generation
        lives under the shared fixed file name, so a rotation that has not
        committed its registry transaction yet looks exactly like a
        replacement: tolerate a few consecutive failures (with an unchanged
        registry row) before declaring the generation lost."""
        gen_id = g["gen_id"]
        if gen_id in self.verified_cache:
            return True
        reason = self._check_file(g)
        if reason is None:
            self._verify_failures.pop(gen_id, None)
            self.verified_cache.add(gen_id)
            with self.lock:
                self.db.execute(
                    "UPDATE generations SET verified=1 WHERE gen_id=?",
                    (gen_id,))
            return True
        if g["state"] == "closed":
            return self._mark_lost(g, reason)
        key = (g["path"], g["inode"])
        n, old_key = self._verify_failures.get(gen_id, (0, None))
        n = n + 1 if old_key == key else 1
        self._verify_failures[gen_id] = (n, key)
        if n >= 5:
            return self._mark_lost(g, reason)
        return False

    def _check_file(self, g):
        """None if the file matches the generation's registry identity,
        otherwise a human-readable reason."""
        try:
            st = os.stat(g["path"])
        except FileNotFoundError:
            return "file missing"
        if st.st_ino != g["inode"]:
            return "inode mismatch (file replaced)"
        if g["state"] == "closed":
            if g["hash"] is None:
                return "closed without proof"
            if st.st_size != g["size"]:
                return "size mismatch with close proof"
            if sha256_file(g["path"]) != g["hash"]:
                return "hash mismatch with close proof"
        else:
            if st.st_size < g["indexed_bytes"]:
                return "file shrank (truncation unsupported)"
            self._update_gen(g["gen_id"], size=st.st_size)
        return None

    def _mark_lost(self, g, why):
        print("generation %s (%s) marked lost: %s" % (g["gen_id"], g["path"], why),
              flush=True)
        with self.lock:
            self.db.execute("UPDATE generations SET state='lost' WHERE gen_id=?",
                            (g["gen_id"],))
        return False

    def _update_gen(self, gen_id, **cols):
        sets = ", ".join("%s=?" % k for k in cols)
        with self.lock:
            self.db.execute("UPDATE generations SET %s WHERE gen_id=?" % sets,
                            tuple(cols.values()) + (gen_id,))

    # ------------------------------------------------------------- indexing

    def _index_open(self, g):
        """Index newline-terminated records of an open generation.  A
        trailing partial line is left unindexed: it is not a complete
        record and may still be extended by the writer."""
        try:
            size = os.path.getsize(g["path"])
        except OSError:
            return
        start = g["indexed_bytes"]
        if size <= start:
            return
        with open(g["path"], "rb") as f:
            if os.fstat(f.fileno()).st_ino != g["inode"]:
                return  # replaced under us; next scan re-verifies
            f.seek(start)
            data = f.read(size - start)
        recs = []
        pos = 0
        idx = g["record_count"]
        while True:
            nl = data.find(b"\n", pos)
            if nl < 0:
                break
            recs.append((idx, start + pos, start + nl + 1, 1))
            idx += 1
            pos = nl + 1
        if recs:
            self._insert_records(g["gen_id"], recs, indexed_bytes=start + pos,
                                 record_count=idx)

    def _index_closed(self, g):
        """Index a closed generation to its final size.  Any bytes after the
        last newline become exactly one record flagged incomplete -- the
        writer's close proof was already verified, so the tail is final."""
        if g["indexed_final"]:
            return
        self._index_open(g)
        with self.lock:
            cur = dict(self.db.execute(
                "SELECT * FROM generations WHERE gen_id=?",
                (g["gen_id"],)).fetchone())
        final = cur["size"]
        if cur["indexed_bytes"] < final:
            self._insert_records(
                g["gen_id"],
                [(cur["record_count"], cur["indexed_bytes"], final, 0)],
                indexed_bytes=final, record_count=cur["record_count"] + 1)
        with self.lock:
            self.db.execute(
                "UPDATE generations SET indexed_final=1 WHERE gen_id=?",
                (g["gen_id"],))

    def _insert_records(self, gen_id, recs, indexed_bytes, record_count):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.executemany(
                    "INSERT OR IGNORE INTO records(gen_id, idx, start, \"end\","
                    " complete) VALUES (?,?,?,?,?)",
                    [(gen_id, i, s, e, c) for (i, s, e, c) in recs])
                self.db.execute(
                    "UPDATE generations SET indexed_bytes=?, record_count=?"
                    " WHERE gen_id=?",
                    (indexed_bytes, record_count, gen_id))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    # -------------------------------------------------------------- reading

    def fetch_batch(self, source, seq, idx, limit=200):
        """Records after position (seq, idx), ordered by generation seq and
        in-generation byte position.  Old generations are exhausted before
        newer ones by construction of the ORDER BY."""
        with self.lock:
            rows = self.db.execute(
                "SELECT r.gen_id AS gen_id, r.idx AS idx, r.start AS start,"
                " r.\"end\" AS end, r.complete AS complete,"
                " g.seq AS seq, g.path AS path, g.inode AS inode,"
                " g.state AS state, g.size AS size"
                " FROM records r JOIN generations g ON g.gen_id = r.gen_id"
                " WHERE g.source=? AND g.verified=1"
                "   AND g.state IN ('open','closed')"
                "   AND (g.seq > ? OR (g.seq = ? AND r.idx >= ?))"
                " ORDER BY g.seq, r.idx LIMIT ?",
                (source, seq, seq, idx, limit)).fetchall()
        return [dict(r) for r in rows]

    def read_record_bytes(self, rec):
        """Read the exact source byte range of a record, re-checking the
        file identity at open time so data can never be silently swapped
        for a same-name replacement file."""
        with open(rec["path"], "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_ino != rec["inode"]:
                raise HTTPException(409, "generation file replaced; rescan pending")
            if rec["state"] == "closed" and st.st_size != rec["size"]:
                raise HTTPException(409, "closed generation size changed")
            f.seek(rec["start"])
            return f.read(rec["end"] - rec["start"])

    # --------------------------------------------------------- reader tracking

    def acquire_reader(self, gen_id):
        with self.readers_lock:
            self.readers[gen_id] = self.readers.get(gen_id, 0) + 1

    def release_reader(self, gen_id):
        with self.readers_lock:
            n = self.readers.get(gen_id, 0)
            if n <= 1:
                self.readers.pop(gen_id, None)
            else:
                self.readers[gen_id] = n - 1

    def reader_count(self, gen_id):
        with self.readers_lock:
            return self.readers.get(gen_id, 0)

    def position_error(self, source, seq, idx):
        """None if a stream may continue from (seq, idx); otherwise a dict
        describing why not.  A position inside a gone generation that still
        has undelivered records is progress_lost; a position at/past the
        final record count of a deleted generation is safe (everything of
        it was already delivered, continue with the next generation)."""
        with self.lock:
            row = self.db.execute(
                "SELECT * FROM generations WHERE source=? AND seq=?",
                (source, seq)).fetchone()
            earliest = self._earliest_available(source)
        if row is None:
            # Generation rows are never removed, so an unknown seq can only
            # be a generation that does not exist yet (e.g. a tail
            # subscription made before the writer started): wait for it.
            return None
        if row["state"] in GONE_STATES and idx < row["record_count"]:
            return {"error": "progress_lost",
                    "earliest_available": earliest}
        return None

    # -------------------------------------------------------------- retention

    def set_retention(self, max_bytes):
        with self.lock:
            if max_bytes is None:
                self._set_meta("retention_max_bytes", "")
            else:
                self._set_meta("retention_max_bytes", str(int(max_bytes)))

    def get_retention(self):
        v = self._meta("retention_max_bytes")
        return int(v) if v else None

    def _total_bytes(self):
        row = self.db.execute(
            "SELECT COALESCE(SUM(size),0) AS t FROM generations"
            " WHERE state IN ('open','closed')").fetchone()
        return row["t"]

    def reclaim(self):
        """Delete real files of closed generations that every still-valid
        subscriber has acknowledged past and that no HTTP response is
        currently reading.  Open (not-yet-closed) generations are never
        deleted, even under retention pressure."""
        report = {"deleted": [], "limit": self.get_retention(),
                  "total_bytes": None, "blocked": False}
        if report["limit"] is None:
            with self.lock:
                report["total_bytes"] = self._total_bytes()
            return report
        while True:
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    total = self._total_bytes()
                    if total <= report["limit"]:
                        self.db.execute("COMMIT")
                        report["total_bytes"] = total
                        return report
                    gens = self.db.execute(
                        "SELECT * FROM generations"
                        " WHERE state IN ('closed','deleting')"
                        "   AND indexed_final=1"
                        " ORDER BY seq").fetchall()
                    subs = self.db.execute(
                        "SELECT * FROM subscribers WHERE valid=1").fetchall()
                    victim = None
                    for g in gens:
                        if self.reader_count(g["gen_id"]) > 0:
                            continue  # an HTTP response is reading it
                        # only subscribers OF THE SAME SOURCE pin a generation
                        if all((s["ack_seq"] > g["seq"]) or
                               (s["ack_seq"] == g["seq"] and
                                s["ack_idx"] >= g["record_count"])
                               for s in subs if s["source"] == g["source"]):
                            victim = dict(g)
                            break
                    if victim is None:
                        self.db.execute("COMMIT")
                        report["total_bytes"] = total
                        report["blocked"] = True
                        return report
                    # Decision is committed first; the unlink below cannot be
                    # rolled back, and _startup() finishes interrupted deletes.
                    self.db.execute(
                        "UPDATE generations SET state='deleting' WHERE gen_id=?",
                        (victim["gen_id"],))
                    self.db.execute("COMMIT")
                except Exception:
                    self.db.execute("ROLLBACK")
                    raise
            self._delete_file_and_mark(victim)
            report["deleted"].append({"gen_id": victim["gen_id"],
                                      "seq": victim["seq"],
                                      "path": victim["path"],
                                      "size": victim["size"]})

    def _delete_file_and_mark(self, g):
        try:
            os.unlink(g["path"])  # real file deletion, not just DB hiding
        except FileNotFoundError:
            pass
        with self.lock:
            self.db.execute(
                "UPDATE generations SET state='deleted' WHERE gen_id=?",
                (g["gen_id"],))

    # ---------------------------------------------------------------- status

    def status(self):
        with self.lock:
            gens = [dict(r) for r in self.db.execute(
                "SELECT * FROM generations ORDER BY source, seq").fetchall()]
            subs = [dict(r) for r in self.db.execute(
                "SELECT * FROM subscribers ORDER BY created_at").fetchall()]
            total = self._total_bytes()
        by_source = {}
        for g in gens:
            src = by_source.setdefault(g["source"], {
                "dir": self.sources.get(g["source"]), "generations": []})
            src["generations"].append({
                "gen_id": g["gen_id"], "seq": g["seq"], "state": g["state"],
                "path": g["path"], "size": g["size"],
                "records": g["record_count"],
                "indexed_bytes": g["indexed_bytes"],
                "verified": bool(g["verified"]),
                "readers": self.reader_count(g["gen_id"])})
        return {
            "sources": by_source,
            "subscribers": [{
                "sub_id": s["sub_id"], "source": s["source"],
                "valid": bool(s["valid"]),
                "ack": {"seq": s["ack_seq"], "idx": s["ack_idx"]}}
                for s in subs],
            "retention": {"max_bytes": self.get_retention(),
                          "total_bytes": total}}


# ------------------------------------------------------------------ HTTP API

class SubscribeReq(BaseModel):
    mode: str = "earliest"   # "earliest" | "tail"


class AckReq(BaseModel):
    cursor: str


class RetentionReq(BaseModel):
    max_bytes: int | None


def create_app(svc: LogService) -> FastAPI:

    @asynccontextmanager
    async def lifespan(app):
        stop = asyncio.Event()

        async def scanner():
            while not stop.is_set():
                await asyncio.to_thread(svc.scan_once)
                try:
                    await asyncio.wait_for(stop.wait(), svc.scan_interval)
                except asyncio.TimeoutError:
                    pass

        task = asyncio.create_task(scanner())
        yield
        stop.set()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    app = FastAPI(title="log-following service", lifespan=lifespan)

    @app.post("/sources/{source}/subscribers", status_code=201)
    def subscribe(source: str, req: SubscribeReq):
        if source not in svc.sources:
            raise HTTPException(404, "unknown source")
        if req.mode not in ("earliest", "tail"):
            raise HTTPException(400, "mode must be 'earliest' or 'tail'")
        sub_id, (seq, idx) = svc.create_subscriber(source, req.mode)
        return {"sub_id": sub_id,
                "cursor": svc.make_cursor(sub_id, seq, idx),
                "position": {"seq": seq, "idx": idx}}

    @app.get("/sources/{source}/stream")
    async def stream(source: str, request: Request, sub_id: str,
                     cursor: str | None = None):
        if source not in svc.sources:
            raise HTTPException(404, "unknown source")
        sub = svc.get_subscriber(sub_id)
        if sub is None or sub["source"] != source:
            raise HTTPException(404, "unknown subscriber")
        if not sub["valid"]:
            raise svc._progress_lost(source)
        if cursor is not None:
            csub, seq, idx = svc.decode_cursor(cursor)
            if csub != sub_id:
                raise HTTPException(400, "cursor belongs to another subscriber")
        else:
            seq, idx = sub["ack_seq"], sub["ack_idx"]
        _validate_position(source, seq, idx)

        async def generate():
            pos = (seq, idx)
            held = None
            idle = 0
            try:
                while True:
                    # never silently skip a generation that went away with
                    # undelivered records at the current position
                    err = await asyncio.to_thread(
                        svc.position_error, source, pos[0], pos[1])
                    if err is not None:
                        yield json.dumps(err) + "\n"
                        return
                    batch = await asyncio.to_thread(
                        svc.fetch_batch, source, pos[0], pos[1])
                    if not batch:
                        if await request.is_disconnected():
                            break
                        idle += 1
                        if idle % 5 == 0:
                            yield ":hb\n"   # heartbeat; also detects disconnects
                        await asyncio.sleep(0.2)
                        continue
                    idle = 0
                    for rec in batch:
                        if held != rec["gen_id"]:
                            if held is not None:
                                svc.release_reader(held)
                            svc.acquire_reader(rec["gen_id"])
                            held = rec["gen_id"]
                        try:
                            data = await asyncio.to_thread(
                                svc.read_record_bytes, rec)
                        except HTTPException as exc:
                            if exc.status_code != 409:
                                raise
                            # rotated between fetch and read: wait for the
                            # scanner to repoint the generation at its new
                            # path, then re-fetch the same position.
                            await asyncio.sleep(0.2)
                            break
                        pos = (rec["seq"], rec["idx"] + 1)
                        text = data.decode("utf-8", "replace")
                        if rec["complete"] and text.endswith("\n"):
                            text = text[:-1]
                        yield json.dumps({
                            "cursor": svc.make_cursor(sub_id, pos[0], pos[1]),
                            "sub_id": sub_id,
                            "source": source,
                            "gen_id": rec["gen_id"],
                            "seq": rec["seq"],
                            "idx": rec["idx"],
                            "start": rec["start"],
                            "end": rec["end"],
                            "incomplete": not bool(rec["complete"]),
                            "data": text,
                        }) + "\n"
            finally:
                if held is not None:
                    svc.release_reader(held)

        return StreamingResponse(generate(), media_type="application/x-ndjson")

    def _validate_position(source, seq, idx):
        err = svc.position_error(source, seq, idx)
        if err is not None and err["error"] == "progress_lost":
            raise svc._progress_lost(source)

    @app.post("/subscribers/{sub_id}/ack")
    def ack(sub_id: str, req: AckReq):
        csub, seq, idx = svc.decode_cursor(req.cursor)
        if csub != sub_id:
            raise HTTPException(400, "cursor belongs to another subscriber")
        return svc.ack(sub_id, seq, idx)

    @app.post("/subscribers/{sub_id}/invalidate")
    def invalidate(sub_id: str):
        return svc.invalidate(sub_id)

    @app.get("/subscribers/{sub_id}")
    def subscriber_info(sub_id: str):
        sub = svc.get_subscriber(sub_id)
        if sub is None:
            raise HTTPException(404, "unknown subscriber")
        return {"sub_id": sub_id, "source": sub["source"],
                "valid": bool(sub["valid"]),
                "ack": {"seq": sub["ack_seq"], "idx": sub["ack_idx"]}}

    @app.get("/status")
    def status():
        return svc.status()

    @app.put("/admin/retention")
    def set_retention(req: RetentionReq):
        if req.max_bytes is not None and req.max_bytes < 0:
            raise HTTPException(400, "max_bytes must be >= 0 or null")
        svc.set_retention(req.max_bytes)
        return {"ok": True, "max_bytes": svc.get_retention()}

    @app.post("/admin/reclaim")
    def reclaim_now():
        return svc.reclaim()

    return app


def main(argv=None):
    ap = argparse.ArgumentParser(description="log-following service")
    ap.add_argument("--source", action="append", default=[],
                    metavar="NAME=DIR[:LOGNAME]",
                    help="monitored source; optional LOGNAME pins the single "
                         "fixed file name followed in DIR (repeatable)")
    ap.add_argument("--db", required=True, help="service SQLite database path")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--scan-interval", type=float, default=0.2)
    ap.add_argument("--retention-max-bytes", type=int, default=None)
    args = ap.parse_args(argv)

    sources = {}
    log_names = {}
    for spec in args.source:
        name, _, rest = spec.partition("=")
        if ":" in rest:
            directory, _, logname = rest.rpartition(":")
        else:
            directory, logname = rest, ""
        if not name or not directory:
            ap.error("bad --source %r (want NAME=DIR[:LOGNAME])" % spec)
        sources[name] = directory
        if logname:
            log_names[name] = logname

    svc = LogService(sources, args.db, scan_interval=args.scan_interval,
                     log_names=log_names)
    if args.retention_max_bytes is not None:
        svc.set_retention(args.retention_max_bytes)
    app = create_app(svc)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
