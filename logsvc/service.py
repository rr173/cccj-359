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
import io
import json
import os
import secrets
import sqlite3
import tarfile
import threading
import time
import uuid
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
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
CREATE INDEX IF NOT EXISTS idx_records_gen_start ON records(gen_id, start);
CREATE INDEX IF NOT EXISTS idx_records_gen_end ON records(gen_id, "end");
CREATE TABLE IF NOT EXISTS subscribers (
    sub_id        TEXT PRIMARY KEY,
    source        TEXT NOT NULL,
    valid         INTEGER NOT NULL DEFAULT 1,
    created_at    REAL NOT NULL,
    invalidated_at REAL,
    ack_seq       INTEGER NOT NULL,  -- acknowledged position: next record
    ack_idx       INTEGER NOT NULL   --   to deliver is (ack_seq, ack_idx)
);

-- ------------------------------------------------------------------ evidence
-- An investigation ticket names (source, generation, byte range) selections
-- of raw log bytes.  Accepted tickets are sealed in the background into an
-- immutable tar bundle (manifest + raw range bytes).  Rows are never removed:
-- 'deleted' and 'failed' tickets stay as tombstones so a ticket number can
-- never be silently reused.
CREATE TABLE IF NOT EXISTS evidence_tickets (
    ticket_no        TEXT PRIMARY KEY,
    request_key      TEXT NOT NULL,   -- canonical hash of merged selections
    state            TEXT NOT NULL,   -- pending|sealing|sealed|failed|deleted
    charge_bytes     INTEGER NOT NULL,
    created_at       REAL NOT NULL,
    updated_at       REAL NOT NULL,
    sealed_at        REAL,
    failed_at        REAL,
    deleted_at       REAL,
    failure          TEXT,
    manifest_sha256  TEXT,
    bundle_path      TEXT,
    bundle_bytes     INTEGER
);
CREATE TABLE IF NOT EXISTS evidence_ranges (
    ticket_no  TEXT NOT NULL,
    ordinal    INTEGER NOT NULL,
    source     TEXT NOT NULL,
    gen_id     TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    start      INTEGER NOT NULL,
    "end"      INTEGER NOT NULL,
    bytes      INTEGER NOT NULL,
    sha256     TEXT,
    PRIMARY KEY (ticket_no, ordinal)
);
-- A pending/sealing ticket pins its source generations: reclamation must not
-- delete them.  'unrelated' generations remain reclaimable.
CREATE TABLE IF NOT EXISTS evidence_holds (
    gen_id    TEXT NOT NULL,
    ticket_no TEXT NOT NULL,
    PRIMARY KEY (gen_id, ticket_no)
);
CREATE INDEX IF NOT EXISTS idx_evidence_holds_ticket
    ON evidence_holds(ticket_no);
"""

OPEN_STATES = ("open", "closed")          # generations that may be served
GONE_STATES = ("deleting", "deleted", "lost")

# Evidence tickets: pending and sealing both count against the quota; failed
# and deleted release their bytes; only sealed tickets can be downloaded.
EVIDENCE_BILLED_STATES = ("pending", "sealing", "sealed")
EVIDENCE_HOLDING_STATES = ("pending", "sealing")   # pin source generations
EVIDENCE_TERMINAL_STATES = ("sealed", "failed", "deleted")


def _canon_ranges(ranges):
    """Validate the selection description structurally (no DB access) and
    return a stable canonical form: sorted by (source, gen_id, start)."""
    out = []
    for item in ranges:
        try:
            source = item["source"]
            gen_id = item["gen_id"]
            start = int(item["start"])
            end = int(item["end"])
        except (KeyError, TypeError, ValueError):
            raise ValueError("each range needs source, gen_id, start, end")
        if not isinstance(source, str) or not source:
            raise ValueError("source must be a non-empty string")
        if not isinstance(gen_id, str) or not gen_id:
            raise ValueError("gen_id must be a non-empty string")
        if start < 0 or end <= start:
            raise ValueError("range must satisfy 0 <= start < end")
        out.append({"source": source, "gen_id": gen_id,
                    "start": start, "end": end})
    return out


def _merge_ranges(items, seq_of):
    """Merge touching/overlapping ranges per generation.  ``seq_of`` maps a
    gen_id to its sequence number; ranges are grouped by (source, seq, gen_id)
    and merged per generation (disjoint generations never merge)."""
    by_gen = {}
    for it in items:
        key = (it["source"], it["gen_id"])
        by_gen.setdefault(key, []).append(it)
    merged = []
    for (source, gen_id), group in by_gen.items():
        group.sort(key=lambda r: (r["start"], r["end"]))
        cur = None
        for r in group:
            if cur is not None and r["start"] <= cur["end"]:
                if r["end"] > cur["end"]:
                    cur["end"] = r["end"]
            else:
                if cur is not None:
                    merged.append(cur)
                cur = {"source": source, "gen_id": gen_id,
                       "start": r["start"], "end": r["end"]}
        if cur is not None:
            merged.append(cur)
    merged.sort(key=lambda r: (r["source"], seq_of(r["gen_id"]),
                               r["gen_id"], r["start"]))
    return merged


def _request_key(merged):
    """Stable identity of a (merged) selection, independent of input order,
    duplicate ranges or generation sequence resolution."""
    canon = sorted(((m["source"], m["gen_id"], m["start"], m["end"])
                    for m in merged))
    payload = json.dumps(canon, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def _bundle_name(ticket_no):
    safe = "".join(c if (c.isalnum() or c in "-_.") else "_" for c in ticket_no)
    digest = hashlib.sha256(ticket_no.encode()).hexdigest()[:16]
    return "evidence-%s-%s.tar" % (safe[:64], digest)


class _RangeReader:
    """Bounded-memory file-like view of one byte range of an open file, used
    as a tarfile member's data source.  Hashes the bytes as they are read."""

    def __init__(self, fh, start, end):
        self.fh = fh
        self.pos = start
        self.end = end
        self.hasher = hashlib.sha256()

    def read(self, n=-1):
        remaining = self.end - self.pos
        if remaining <= 0:
            return b""
        if n is None or n < 0 or n > remaining:
            n = remaining
        self.fh.seek(self.pos)
        data = self.fh.read(n)
        if not data:
            raise IOError("unexpected EOF while copying range")
        self.pos += len(data)
        self.hasher.update(data)
        return data

    def hexdigest(self):
        return self.hasher.hexdigest()


def _manifest_bytes(manifest):
    return json.dumps(manifest, sort_keys=True, indent=1).encode()


def _verify_handle_proof(fh, g, chunk):
    """Re-read a closed generation's whole file through ``fh`` and compare
    its SHA-256 against the writer's close proof.  Bounded memory."""
    if g.get("hash") is None:
        return False
    try:
        st = os.fstat(fh.fileno())
    except OSError:
        return False
    if st.st_ino != g["inode"] or (g["size"] is not None
                                   and st.st_size != g["size"]):
        return False
    fh.seek(0)
    h = hashlib.sha256()
    while True:
        block = fh.read(chunk)
        if not block:
            break
        h.update(block)
    return h.hexdigest() == g["hash"]




def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


class LogService:
    def __init__(self, sources, db_path, scan_interval=0.2, log_names=None,
                 evidence_dir=None, evidence_max_bytes=None,
                 evidence_chunk=1 << 20, seal_ready_timeout=30.0,
                 seal_retry_interval=0.2):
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
        # evidence sealing: bundles live next to the service database unless
        # an explicit directory is given.
        self.evidence_dir = os.path.abspath(
            evidence_dir or os.path.join(os.path.dirname(os.path.abspath(db_path)),
                                         "evidence"))
        os.makedirs(self.evidence_dir, exist_ok=True)
        self.evidence_chunk = max(1 << 12, int(evidence_chunk))
        self.seal_ready_timeout = seal_ready_timeout
        self.seal_retry_interval = seal_retry_interval
        if evidence_max_bytes is not None:
            self.set_evidence_quota(evidence_max_bytes)
        self._seal_wakeup = threading.Event()
        self._seal_stop = threading.Event()
        self._seal_thread = None
        self._startup()
        self._start_sealer()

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
        # A ticket that was mid-seal when the service died is retried from
        # scratch: the bundle is only published by an atomic final rename, so
        # any partial file under a temporary name is discarded and the hold
        # rows remain in place until sealing succeeds or fails.
        with self.lock:
            self.db.execute(
                "UPDATE evidence_tickets SET state='pending'"
                " WHERE state='sealing'")
            keep = {os.path.basename(r["bundle_path"])
                    for r in self.db.execute(
                        "SELECT bundle_path FROM evidence_tickets"
                        " WHERE state='sealed' AND bundle_path IS NOT NULL")}
        for name in os.listdir(self.evidence_dir):
            # Drop half-written bundles and bundles whose publication never
            # committed (the ticket is retried from scratch).
            if name.endswith(".tmp") or (
                    name.endswith(".tar") and name not in keep):
                try:
                    os.unlink(os.path.join(self.evidence_dir, name))
                except OSError:
                    pass

    def close(self):
        """Stop the background sealer (used by tests / embeddings)."""
        self._seal_stop.set()
        self._seal_wakeup.set()
        t = self._seal_thread
        if t is not None and t.is_alive():
            t.join(timeout=10)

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
                    held = self._held_gen_ids()
                    victim = None
                    for g in gens:
                        if g["gen_id"] in held:
                            continue  # pinned by a pending/sealing evidence ticket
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

    # --------------------------------------------------------------- evidence

    def set_evidence_quota(self, max_bytes):
        with self.lock:
            if max_bytes is None:
                self._set_meta("evidence_max_bytes", "")
            else:
                self._set_meta("evidence_max_bytes", str(int(max_bytes)))

    def get_evidence_quota(self):
        v = self._meta("evidence_max_bytes")
        return int(v) if v else None

    def evidence_used_bytes(self):
        with self.lock:
            return self.db.execute(
                "SELECT COALESCE(SUM(charge_bytes),0) AS t FROM evidence_tickets"
                " WHERE state IN (%s)" %
                ",".join("?" * len(EVIDENCE_BILLED_STATES)),
                EVIDENCE_BILLED_STATES).fetchone()["t"]

    def _held_gen_ids(self, conn=None):
        c = conn or self.db
        return {r["gen_id"] for r in
                c.execute("SELECT DISTINCT gen_id FROM evidence_holds").fetchall()}

    def _ticket(self, ticket_no):
        return self.db.execute(
            "SELECT * FROM evidence_tickets WHERE ticket_no=?",
            (ticket_no,)).fetchone()

    def submit_evidence(self, ticket_no, ranges):
        """Validate and durably accept an evidence request.  Returns
        ``(ticket_dict, created)``.

        Every range must target a CLOSED, close-proof-verified generation of a
        known source, lie within its indexed bytes, and consist of whole
        indexed records (the final newline-less record of a sealed generation
        is a valid record).  Any invalid range rejects the whole request and
        leaves no state behind.  Ranges of one generation are merged, so
        duplicate / overlapping / adjacent selections become a single range
        and are billed once.  A concurrent reclamation that has already
        marked a selected generation deletable turns the whole request into a
        conflict.

        Concurrency: one BEGIN IMMEDIATE transaction both validates and
        reserves, so two racing submissions cannot jointly exceed the quota.
        Retrying the same ticket number with an equivalent (merged) selection
        returns the existing ticket and is never billed twice; a different
        selection for the same number is a conflict."""
        if not isinstance(ticket_no, str) or not ticket_no.strip():
            raise HTTPException(400, "ticket_no must be a non-empty string")
        if len(ticket_no) > 200:
            raise HTTPException(400, "ticket_no too long")
        try:
            canon = _canon_ranges(ranges)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if not canon:
            raise HTTPException(400, "at least one range is required")

        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                existing = self._ticket(ticket_no)
                if existing is not None:
                    if existing["state"] == "deleted":
                        raise HTTPException(
                            409, "ticket_no was deleted and cannot be reused")
                    # Resolve sequences for the merge/key computation.
                    seq_of_all = self._seq_lookup(canon)
                    merged = _merge_ranges(canon, lambda gid: seq_of_all[gid])
                    if _request_key(merged) != existing["request_key"]:
                        raise HTTPException(
                            409, "ticket_no already exists with a different "
                                 "selection")
                    self.db.execute("COMMIT")
                    return self._ticket_dict(existing), False

                # Resolve selected generations and verify close proofs.
                gens = {}
                for it in canon:
                    if it["source"] not in self.sources:
                        raise HTTPException(404, "unknown source: %s" % it["source"])
                    g = self.db.execute(
                        "SELECT * FROM generations WHERE gen_id=? AND source=?",
                        (it["gen_id"], it["source"])).fetchone()
                    if g is None:
                        raise HTTPException(
                            404, "unknown generation %s in source %s"
                            % (it["gen_id"], it["source"]))
                    if g["state"] in GONE_STATES:
                        raise HTTPException(
                            409, "generation %s is no longer available (%s)"
                            % (it["gen_id"], g["state"]))
                    if g["state"] != "closed":
                        raise HTTPException(
                            409, "generation %s is not closed" % it["gen_id"])
                    if not g["verified"]:
                        raise HTTPException(
                            409, "generation %s has not been verified yet"
                            % it["gen_id"])
                    if not g["indexed_final"]:
                        raise HTTPException(
                            409, "generation %s is not fully indexed yet"
                            % it["gen_id"])
                    gens[it["gen_id"]] = g

                seq_of = {gid: g["seq"] for gid, g in gens.items()}
                merged = _merge_ranges(canon, lambda gid: seq_of[gid])

                # Every merged range must be covered exactly by indexed
                # records of the (closed) generation, within indexed bytes.
                for m in merged:
                    self._validate_range_records(gens[m["gen_id"]], m)

                total = sum(m["end"] - m["start"] for m in merged)
                quota = self.get_evidence_quota()
                used = self.db.execute(
                    "SELECT COALESCE(SUM(charge_bytes),0) AS t"
                    " FROM evidence_tickets WHERE state IN (%s)" %
                    ",".join("?" * len(EVIDENCE_BILLED_STATES)),
                    EVIDENCE_BILLED_STATES).fetchone()["t"]
                if quota is not None and used + total > quota:
                    raise HTTPException(
                        409, "evidence quota exceeded (used=%d, requested=%d,"
                             " quota=%d)" % (used, total, quota))

                now = time.time()
                self.db.execute(
                    "INSERT INTO evidence_tickets(ticket_no, request_key, state,"
                    " charge_bytes, created_at, updated_at)"
                    " VALUES (?,?, 'pending', ?, ?, ?)",
                    (ticket_no, _request_key(merged), total, now, now))
                for i, m in enumerate(merged):
                    self.db.execute(
                        "INSERT INTO evidence_ranges(ticket_no, ordinal, source,"
                        " gen_id, seq, start, \"end\", bytes)"
                        " VALUES (?,?,?,?,?,?,?,?)",
                        (ticket_no, i, m["source"], m["gen_id"], seq_of[m["gen_id"]],
                         m["start"], m["end"], m["end"] - m["start"]))
                for gid in {m["gen_id"] for m in merged}:
                    self.db.execute(
                        "INSERT OR IGNORE INTO evidence_holds(gen_id, ticket_no)"
                        " VALUES (?,?)", (gid, ticket_no))
                self.db.execute("COMMIT")
                t = self._ticket(ticket_no)
            except HTTPException:
                self.db.execute("ROLLBACK")
                raise
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        self._seal_wakeup.set()
        return self._ticket_dict(t), True

    def _seq_lookup(self, items):
        ids = {it["gen_id"] for it in items}
        out = {}
        with self.lock:
            for gid in ids:
                row = self.db.execute(
                    "SELECT seq FROM generations WHERE gen_id=?",
                    (gid,)).fetchone()
                out[gid] = row["seq"] if row else 0
        return out

    def _validate_range_records(self, g, m):
        """Ensure [start,end) is exactly a run of whole indexed records of
        ``g``.  Records of a closed generation tile ``[0, indexed_bytes)``
        contiguously, so it suffices to check both boundaries: the byte at
        ``start`` begins a record and the byte at ``end`` ends one.  Constant
        metadata work regardless of the range size."""
        if m["start"] < 0 or m["end"] > g["indexed_bytes"]:
            raise HTTPException(
                400, "range [%d,%d) exceeds indexed bytes %d of generation %s"
                % (m["start"], m["end"], g["indexed_bytes"], g["gen_id"]))
        starts_ok = self.db.execute(
            "SELECT 1 FROM records WHERE gen_id=? AND start=? LIMIT 1",
            (g["gen_id"], m["start"])).fetchone()
        if starts_ok is None:
            raise HTTPException(
                400, "range start %d is not a record boundary in generation %s"
                % (m["start"], g["gen_id"]))
        ends_ok = self.db.execute(
            "SELECT 1 FROM records WHERE gen_id=? AND \"end\"=? LIMIT 1",
            (g["gen_id"], m["end"])).fetchone()
        if ends_ok is None:
            raise HTTPException(
                400, "range end %d is not a record boundary in generation %s"
                % (m["end"], g["gen_id"]))

    def _ticket_dict(self, row):
        with self.lock:
            row = dict(row)
            ranges = [dict(r) for r in self.db.execute(
                "SELECT ordinal, source, gen_id, seq, start, \"end\", bytes, sha256"
                " FROM evidence_ranges WHERE ticket_no=? ORDER BY ordinal",
                (row["ticket_no"],)).fetchall()]
        out = {
            "ticket_no": row["ticket_no"],
            "state": row["state"],
            "charge_bytes": row["charge_bytes"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "sealed_at": row["sealed_at"],
            "failed_at": row["failed_at"],
            "deleted_at": row["deleted_at"],
            "failure": row["failure"],
            "manifest_sha256": row["manifest_sha256"],
            "bundle_bytes": row["bundle_bytes"],
            "ranges": ranges,
        }
        return out

    def get_evidence(self, ticket_no, include_bundle_path=False):
        with self.lock:
            row = self._ticket(ticket_no)
            if row is None:
                raise HTTPException(404, "unknown ticket")
            out = self._ticket_dict(row)
            if include_bundle_path:
                out["bundle_path"] = row["bundle_path"]
        return out

    def delete_evidence(self, ticket_no):
        """Delete a terminal ticket to release its evidence quota.  The ticket
        number remains tombstoned and may never be reused."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self._ticket(ticket_no)
                if row is None:
                    raise HTTPException(404, "unknown ticket")
                if row["state"] not in EVIDENCE_TERMINAL_STATES:
                    raise HTTPException(
                        409, "only sealed or failed tickets can be deleted"
                        " (state=%s)" % row["state"])
                if row["state"] == "deleted":
                    self.db.execute("COMMIT")
                    return self._ticket_dict(row)
                bundle = row["bundle_path"]
                self.db.execute(
                    "UPDATE evidence_tickets SET state='deleted', deleted_at=?,"
                    " updated_at=?, bundle_path=NULL WHERE ticket_no=?",
                    (time.time(), time.time(), ticket_no))
                # holds no longer pin anything once the ticket is deleted
                self.db.execute(
                    "DELETE FROM evidence_holds WHERE ticket_no=?", (ticket_no,))
                self.db.execute("COMMIT")
            except HTTPException:
                self.db.execute("ROLLBACK")
                raise
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        if bundle:
            try:
                os.unlink(bundle)
            except FileNotFoundError:
                pass
        return self.get_evidence(ticket_no)

    # -- background sealing -------------------------------------------------

    def _start_sealer(self):
        self._seal_stop.clear()
        self._seal_thread = threading.Thread(
            target=self._seal_loop, name="evidence-sealer", daemon=True)
        self._seal_thread.start()
        # Anything already pending must be resumed (also after a restart).
        self._seal_wakeup.set()

    def _seal_loop(self):
        while not self._seal_stop.is_set():
            self._seal_wakeup.wait(timeout=self.seal_retry_interval)
            self._seal_wakeup.clear()
            if self._seal_stop.is_set():
                break
            try:
                while not self._seal_stop.is_set():
                    if not self._seal_pending_one():
                        break
            except Exception as exc:
                print("evidence sealer error: %r" % (exc,), flush=True)

    def _seal_pending_one(self):
        """Seal at most one pending ticket; returns True if one was handled."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM evidence_tickets WHERE state='pending'"
                    " ORDER BY created_at LIMIT 1").fetchone()
                if row is None:
                    self.db.execute("COMMIT")
                    return False
                self.db.execute(
                    "UPDATE evidence_tickets SET state='sealing', updated_at=?"
                    " WHERE ticket_no=?", (time.time(), row["ticket_no"]))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        try:
            self._seal_ticket(row["ticket_no"])
        except Exception as exc:  # noqa: BLE001 - any failure fails the ticket
            self._fail_ticket(row["ticket_no"], repr(exc))
        return True

    def _fail_ticket(self, ticket_no, reason):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self._ticket(ticket_no)
                if row is None or row["state"] in ("sealed", "deleted"):
                    self.db.execute("COMMIT")
                    return
                self.db.execute(
                    "UPDATE evidence_tickets SET state='failed', failure=?,"
                    " failed_at=?, updated_at=? WHERE ticket_no=?",
                    (reason, time.time(), time.time(), ticket_no))
                # release the pins so the source files can be reclaimed
                self.db.execute(
                    "DELETE FROM evidence_holds WHERE ticket_no=?", (ticket_no,))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        print("evidence ticket %s failed: %s" % (ticket_no, reason), flush=True)

    def _seal_ticket(self, ticket_no):
        """Build the immutable bundle for a 'sealing' ticket.  On success the
        ticket becomes 'sealed' and holds are released; on any failure the
        caller marks it failed and releases holds."""
        with self.lock:
            ranges = [dict(r) for r in self.db.execute(
                "SELECT * FROM evidence_ranges WHERE ticket_no=?"
                " ORDER BY ordinal", (ticket_no,)).fetchall()]
            gens = {}
            for r in ranges:
                if r["gen_id"] not in gens:
                    row = self.db.execute(
                        "SELECT * FROM generations WHERE gen_id=?",
                        (r["gen_id"],)).fetchone()
                    gens[r["gen_id"]] = dict(row) if row else None
        # state checks: every selected generation must still be closed and
        # not have entered reclamation.
        for r in ranges:
            g = gens.get(r["gen_id"])
            if g is None:
                raise RuntimeError("generation %s disappeared" % r["gen_id"])
            if g["state"] in GONE_STATES:
                raise RuntimeError(
                    "generation %s entered reclamation (%s)"
                    % (r["gen_id"], g["state"]))
            if g["state"] != "closed":
                raise RuntimeError(
                    "generation %s is no longer closed (%s)"
                    % (r["gen_id"], g["state"]))

        # Wait (bounded) for the close proof to be (re)verified after a
        # restart: _ensure_verified is what re-checks inode/size/hash.  If the
        # scanner has meanwhile declared the file lost, fail immediately.
        deadline = time.monotonic() + self.seal_ready_timeout
        while True:
            ok = True
            for gid, g in gens.items():
                if not self._ensure_verified(g):
                    ok = False
                    with self.lock:
                        fresh = self.db.execute(
                            "SELECT state FROM generations WHERE gen_id=?",
                            (gid,)).fetchone()
                    if fresh is not None and fresh["state"] in GONE_STATES:
                        raise RuntimeError(
                            "generation %s is no longer available (%s)"
                            % (gid, fresh["state"]))
                    if g["state"] == "closed":
                        # closed proofs are checked immediately: a missing or
                        # mismatched file is a genuine failure, not a race.
                        raise RuntimeError(
                            "generation %s failed close-proof verification"
                            % gid)
                    break
            if ok:
                break
            if time.monotonic() > deadline:
                raise RuntimeError("close proof could not be verified")
            time.sleep(self.seal_retry_interval)

        final_name = _bundle_name(ticket_no)
        final_path = os.path.join(self.evidence_dir, final_name)
        tmp_path = final_path + ".tmp"
        manifest_ranges = []
        # Open every source file once; verify identity/close proof by hashing
        # the WHOLE file while streaming (bounded memory, one pass per file).
        handles = {}
        try:
            for r in ranges:
                g = gens[r["gen_id"]]
                # opening + identity check; full hash verified below/at close
                fh = handles.get(r["gen_id"])
                if fh is None:
                    fh = open(g["path"], "rb")
                    st = os.fstat(fh.fileno())
                    if st.st_ino != g["inode"]:
                        raise RuntimeError(
                            "generation %s file replaced" % r["gen_id"])
                    if g["size"] is not None and st.st_size != g["size"]:
                        raise RuntimeError(
                            "generation %s size mismatch with close proof"
                            % r["gen_id"])
                    handles[r["gen_id"]] = fh

            with tarfile.open(tmp_path, "w") as tar:
                # 1. raw bytes, one member per merged range (streamed)
                for r in ranges:
                    g = gens[r["gen_id"]]
                    fh = handles[r["gen_id"]]
                    reader = _RangeReader(fh, r["start"], r["end"])
                    name = "ranges/%03d-%s-%d-%d.bin" % (
                        r["ordinal"], r["gen_id"][:12], r["start"], r["end"])
                    info = tarfile.TarInfo(name)
                    info.size = r["end"] - r["start"]
                    tar.addfile(info, reader)
                    digest = reader.hexdigest()
                    manifest_ranges.append({
                        "ordinal": r["ordinal"], "source": r["source"],
                        "gen_id": r["gen_id"], "seq": r["seq"],
                        "start": r["start"], "end": r["end"],
                        "bytes": r["end"] - r["start"], "sha256": digest,
                        "member": name})
                    with self.lock:
                        self.db.execute(
                            "UPDATE evidence_ranges SET sha256=? WHERE ticket_no=?"
                            " AND ordinal=?", (digest, ticket_no, r["ordinal"]))
                manifest = {
                    "ticket_no": ticket_no,
                    "generated_at": time.time(),
                    "ranges": manifest_ranges,
                    "total_bytes": sum(m["bytes"] for m in manifest_ranges),
                }
                mbytes = _manifest_bytes(manifest)
                info = tarfile.TarInfo("manifest.json")
                info.size = len(mbytes)
                tar.addfile(info, io.BytesIO(mbytes))
                # 2. verify each source file's full close proof (full hash)
                for gid, fh in handles.items():
                    g = gens[gid]
                    if not _verify_handle_proof(fh, g, self.evidence_chunk):
                        raise RuntimeError(
                            "generation %s failed close-proof verification"
                            % gid)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        finally:
            for fh in handles.values():
                try:
                    fh.close()
                except Exception:
                    pass

        manifest_sha = hashlib.sha256(mbytes).hexdigest()
        os.replace(tmp_path, final_path)
        bundle_bytes = os.path.getsize(final_path)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self._ticket(ticket_no)
                if row is None or row["state"] != "sealing":
                    # deleted/terminal while we were sealing: discard
                    self.db.execute("COMMIT")
                    try:
                        os.unlink(final_path)
                    except FileNotFoundError:
                        pass
                    return
                now = time.time()
                self.db.execute(
                    "UPDATE evidence_tickets SET state='sealed', sealed_at=?,"
                    " updated_at=?, manifest_sha256=?, bundle_path=?,"
                    " bundle_bytes=? WHERE ticket_no=?",
                    (now, now, manifest_sha, final_path, bundle_bytes, ticket_no))
                self.db.execute(
                    "DELETE FROM evidence_holds WHERE ticket_no=?", (ticket_no,))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    # ---------------------------------------------------------------- status

    def status(self):
        with self.lock:
            gens = [dict(r) for r in self.db.execute(
                "SELECT * FROM generations ORDER BY source, seq").fetchall()]
            subs = [dict(r) for r in self.db.execute(
                "SELECT * FROM subscribers ORDER BY created_at").fetchall()]
            total = self._total_bytes()
            used_evidence = self.db.execute(
                "SELECT COALESCE(SUM(charge_bytes),0) AS t FROM evidence_tickets"
                " WHERE state IN (%s)" %
                ",".join("?" * len(EVIDENCE_BILLED_STATES)),
                EVIDENCE_BILLED_STATES).fetchone()["t"]
            evidence_counts = {r["state"]: r["n"] for r in self.db.execute(
                "SELECT state, COUNT(*) AS n FROM evidence_tickets GROUP BY state"
            ).fetchall()}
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
                          "total_bytes": total},
            "evidence": {
                "quota_bytes": self.get_evidence_quota(),
                "used_bytes": used_evidence,
                "ticket_counts": evidence_counts,
            }}


# ------------------------------------------------------------------ HTTP API

class SubscribeReq(BaseModel):
    mode: str = "earliest"   # "earliest" | "tail"


class AckReq(BaseModel):
    cursor: str


class RetentionReq(BaseModel):
    max_bytes: int | None


class EvidenceRangeReq(BaseModel):
    source: str
    gen_id: str
    start: int
    end: int


class EvidenceSubmitReq(BaseModel):
    ticket_no: str
    ranges: list[EvidenceRangeReq]


class EvidenceQuotaReq(BaseModel):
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

    # -------------------------------------------------------------- evidence

    @app.post("/evidence", status_code=201)
    def submit_evidence(req: EvidenceSubmitReq):
        ticket, created = svc.submit_evidence(
            req.ticket_no, [r.model_dump() for r in req.ranges])
        # 201 for a newly accepted request, 200 when an equivalent retry
        # returned the already-existing ticket.
        return JSONResponse(status_code=201 if created else 200, content=ticket)

    @app.get("/evidence/{ticket_no}")
    def evidence_status(ticket_no: str):
        return svc.get_evidence(ticket_no)

    @app.get("/evidence/{ticket_no}/download")
    def evidence_download(ticket_no: str):
        info = svc.get_evidence(ticket_no, include_bundle_path=True)
        if info["state"] != "sealed":
            raise HTTPException(
                409, "ticket is not sealed (state=%s)" % info["state"])
        path = info.get("bundle_path")
        if not path or not os.path.exists(path):
            raise HTTPException(410, "sealed bundle is missing")
        return FileResponse(path, media_type="application/x-tar",
                            filename="%s.tar" % ticket_no)

    @app.delete("/evidence/{ticket_no}")
    def delete_evidence(ticket_no: str):
        return svc.delete_evidence(ticket_no)

    @app.put("/admin/evidence-quota")
    def set_evidence_quota(req: EvidenceQuotaReq):
        if req.max_bytes is not None and req.max_bytes < 0:
            raise HTTPException(400, "max_bytes must be >= 0 or null")
        svc.set_evidence_quota(req.max_bytes)
        return {"ok": True, "max_bytes": svc.get_evidence_quota(),
                "used_bytes": svc.evidence_used_bytes()}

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
    ap.add_argument("--evidence-dir", default=None,
                    help="directory for sealed evidence bundles "
                         "(default: <db dir>/evidence)")
    ap.add_argument("--evidence-max-bytes", type=int, default=None,
                    help="evidence byte quota (sum of merged range bytes of "
                         "pending+sealed tickets)")
    ap.add_argument("--evidence-chunk-bytes", type=int, default=1 << 20,
                    help="streaming chunk size for sealing/downloads")
    ap.add_argument("--seal-ready-timeout", type=float, default=30.0,
                    help="how long sealing waits for close-proof re-verification")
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
                     log_names=log_names,
                     evidence_dir=args.evidence_dir,
                     evidence_max_bytes=args.evidence_max_bytes,
                     evidence_chunk=args.evidence_chunk_bytes,
                     seal_ready_timeout=args.seal_ready_timeout)
    if args.retention_max_bytes is not None:
        svc.set_retention(args.retention_max_bytes)
    app = create_app(svc)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
