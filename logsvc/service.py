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
import codecs
import hashlib
import hmac
import io
import json
import os
import queue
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

-- --------------------------------------------------------------- monitoring
-- A monitoring round cross-checks request start events on a gateway source
-- with request end events on a backend source.  All protocol information is
-- parsed out of the log streams into these tables, so decisions and delivery
-- survive rotation, retention of the source files and service restarts.
CREATE TABLE IF NOT EXISTS monitor_rounds (
    "round"        TEXT PRIMARY KEY,
    gateway        TEXT NOT NULL,
    backend        TEXT NOT NULL,
    timeout_ms     INTEGER NOT NULL,
    state          TEXT NOT NULL,   -- waiting | active | gap
    created_at     REAL NOT NULL,
    updated_at     REAL NOT NULL,
    -- acceptance snapshot: reading begins at the indexed tail of each side
    gw_start_seq   INTEGER NOT NULL,
    gw_start_idx   INTEGER NOT NULL,
    be_start_seq   INTEGER NOT NULL,
    be_start_idx   INTEGER NOT NULL,
    -- independent per-side read progress (next record to consume)
    gw_cursor_seq  INTEGER NOT NULL,
    gw_cursor_idx  INTEGER NOT NULL,
    be_cursor_seq  INTEGER NOT NULL,
    be_cursor_idx  INTEGER NOT NULL,
    -- per-side "round_start" marker records the streams are read after
    gw_marker_seq  INTEGER,
    gw_marker_idx  INTEGER,
    be_marker_seq  INTEGER,
    be_marker_idx  INTEGER,
    gw_marker_gen_id TEXT,
    be_marker_gen_id TEXT,
    -- highest watermark read inside the gap-free contiguous prefix
    gw_watermark   INTEGER,
    be_watermark   INTEGER,
    -- first unrecoverable coverage gap (monitoring stops deciding beyond it)
    gap_source     TEXT,
    gap_gen_id     TEXT,
    gap_seq        INTEGER,
    gap_idx        INTEGER,
    gap_reason     TEXT,
    gap_at         REAL
);
CREATE TABLE IF NOT EXISTS monitor_starts (
    "round"      TEXT NOT NULL,
    request_id   TEXT NOT NULL,
    event_time   INTEGER NOT NULL,
    source       TEXT NOT NULL,
    gen_id       TEXT NOT NULL,
    seq          INTEGER NOT NULL,
    idx          INTEGER NOT NULL,
    start_offset INTEGER NOT NULL,
    end_offset   INTEGER NOT NULL,
    decided      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY ("round", request_id)
);
CREATE INDEX IF NOT EXISTS idx_monitor_starts_decide
    ON monitor_starts("round", decided, event_time);
CREATE TABLE IF NOT EXISTS monitor_ends (
    "round"     TEXT NOT NULL,
    request_id  TEXT NOT NULL,
    event_time  INTEGER NOT NULL,
    source      TEXT NOT NULL,
    gen_id      TEXT NOT NULL,
    seq         INTEGER NOT NULL,
    idx         INTEGER NOT NULL,
    PRIMARY KEY ("round", request_id)
);
CREATE TABLE IF NOT EXISTS monitor_alerts (
    alert_id      TEXT PRIMARY KEY,
    "round"       TEXT NOT NULL,
    request_id    TEXT NOT NULL,
    start_time    INTEGER NOT NULL,
    deadline      INTEGER NOT NULL,
    gateway_source TEXT NOT NULL,
    gateway_gen_id TEXT NOT NULL,
    gateway_seq   INTEGER NOT NULL,
    gateway_idx   INTEGER NOT NULL,
    gateway_start INTEGER NOT NULL,
    gateway_end   INTEGER NOT NULL,
    created_at    REAL NOT NULL,
    acked         INTEGER NOT NULL DEFAULT 0,
    acked_at      REAL,
    UNIQUE ("round", request_id)
);
CREATE INDEX IF NOT EXISTS idx_monitor_alerts_claim
    ON monitor_alerts("round", acked, created_at, alert_id);
-- Raw bytes of records that an unfinished round had not consumed yet when
-- their source file was reclaimed (or found unreadable).  Persisted so a
-- service restart keeps the information running rounds still need.
CREATE TABLE IF NOT EXISTS monitor_coverage (
    gen_id  TEXT NOT NULL,
    idx     INTEGER NOT NULL,
    data    BLOB,                 -- NULL: bytes were no longer readable
    lossy   INTEGER NOT NULL,     -- 1: incomplete bytes / cached hole
    PRIMARY KEY (gen_id, idx)
);

-- ------------------------------------------------- managed (HTTP) log sources
-- A batch registers the exact bodies (byte count + SHA-256) of >=2 managed
-- sources.  Each body is uploaded separately; staging creates NO generation
-- rows, so registration/uploads are invisible to subscribers and never move a
-- tail subscription's position.  A successful commit publishes every body at
-- once: the per-source generations are first built hidden (verified=0), then a
-- single transaction makes them all visible and marks the batch 'committed' --
-- the common visibility boundary.  Terminal batch numbers are tombstones and
-- may never be reused.
CREATE TABLE IF NOT EXISTS managed_batches (
    batch_no   TEXT PRIMARY KEY,
    request_key TEXT NOT NULL,    -- canonical hash of the registered bodies
    state      TEXT NOT NULL,     -- staging | committed | aborted
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    committed_at REAL,
    aborted_at REAL,
    result     TEXT               -- stable publish result, set on commit
);
CREATE TABLE IF NOT EXISTS managed_batch_sources (
    batch_no  TEXT NOT NULL,
    source    TEXT NOT NULL,
    ordinal   INTEGER NOT NULL,   -- registration order inside the batch
    size      INTEGER NOT NULL,   -- registered body byte count
    sha256    TEXT NOT NULL,      -- registered body SHA-256 (hex)
    upload_state TEXT NOT NULL,   -- pending | uploaded | failed
    uploaded_size INTEGER,
    uploaded_sha256 TEXT,
    staged_path TEXT,             -- immutable validated body (upload dir)
    gen_id    TEXT,               -- published generation (after commit)
    seq       INTEGER,
    PRIMARY KEY (batch_no, source)
);
"""

# Additional columns for databases created before managed sources existed.
SVC_SCHEMA_MIGRATIONS = (
    "ALTER TABLE generations ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'",
    "ALTER TABLE generations ADD COLUMN batch_no TEXT",
)

OPEN_STATES = ("open", "closed")          # generations that may be served
GONE_STATES = ("deleting", "deleted", "lost")

# Evidence tickets: pending and sealing both count against the quota; failed
# and deleted release their bytes; only sealed tickets can be downloaded.
EVIDENCE_BILLED_STATES = ("pending", "sealing", "sealed")
EVIDENCE_HOLDING_STATES = ("pending", "sealing")   # pin source generations
EVIDENCE_TERMINAL_STATES = ("sealed", "failed", "deleted")

# Monitoring: per-side information that was consumed while its generation
# file was available.  It is cached in ``coverage`` so a later "lost"
# generation does not erase what was already reliably received.
MON_COVERAGE_CAP = 50000
MON_MAX_ALERT_BATCH = 500
MON_KIND_START = "round_start"
MON_KIND_WATERMARK = "watermark"

# Managed (HTTP) log sources.
MANAGED_BATCH_STAGING = "staging"
MANAGED_BATCH_COMMITTED = "committed"
MANAGED_BATCH_ABORTED = "aborted"
MANAGED_UPLOAD_PENDING = "pending"
MANAGED_UPLOAD_UPLOADED = "uploaded"
MANAGED_UPLOAD_FAILED = "failed"
MANAGED_MAX_LINE_BYTES = 64 * 1024       # including the terminating newline
MANAGED_INDEX_CHUNK = 2000               # records inserted per chunk (bounded tx)
MANAGED_COPY_CHUNK = 1 << 20             # streaming copy block (1 MiB)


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




def _coverage_usable(cov, idx):
    """True when cached coverage for a reclaimed record holds full bytes."""
    entry = cov.get(idx)
    return entry is not None and entry[0] is not None and not entry[1]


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
                 seal_retry_interval=0.2, managed_sources=None,
                 managed_dir=None):
        # sources: {name: directory}; log_names: optional {name: fixed file
        # name} pinning each source to a single monitored file name.
        self.sources = {n: os.path.abspath(d) for n, d in sources.items()}
        self.log_names = log_names or {}
        # Managed sources are written over HTTP in batches; they share the
        # subscriber/record machinery but have no writer-process directory.
        self.managed_sources = set(managed_sources or ())
        conflict = self.managed_sources & set(self.sources)
        if conflict:
            raise ValueError("managed source name collides with a file source: %s"
                             % sorted(conflict))
        self.scan_interval = scan_interval
        self.db = sqlite3.connect(db_path, check_same_thread=False,
                                  isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.executescript(SVC_SCHEMA)
        self._migrate_schema()
        self.lock = threading.RLock()          # serializes all DB access
        self.readers = {}                      # gen_id -> active HTTP readers
        self.readers_lock = threading.Lock()
        self.verified_cache = set()            # gen_ids verified this run
        self._verify_failures = {}             # gen_id -> (count, path, inode)
        self._read_retries = {}                # (gen_id, idx) -> attempts
        self._coverage_cache = {}              # gen_id -> {idx: (line, lossy)}
        # Managed batch bodies live next to the service database unless an
        # explicit directory is given.  Staging and published bodies use
        # separate subdirectories so recovery can tell them apart.
        self.managed_dir = os.path.abspath(
            managed_dir or os.path.join(os.path.dirname(os.path.abspath(db_path)),
                                        "managed"))
        self.managed_staging_dir = os.path.join(self.managed_dir, "staging")
        self.managed_pub_dir = os.path.join(self.managed_dir, "published")
        os.makedirs(self.managed_staging_dir, exist_ok=True)
        os.makedirs(self.managed_pub_dir, exist_ok=True)
        self._batch_locks = {}
        self._batch_locks_guard = threading.Lock()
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
        self._mon_stop = None
        self._mon_wakeup = threading.Event()
        self._mon_thread = None
        self._startup()
        self._start_sealer()
        self._start_monitor()

    def _migrate_schema(self):
        """Apply additive ALTERs to databases created before managed sources."""
        cols = {r["name"] for r in
                self.db.execute("PRAGMA table_info(generations)").fetchall()}
        for stmt in SVC_SCHEMA_MIGRATIONS:
            col = stmt.split("ADD COLUMN")[1].split()[0]
            if col not in cols:
                self.db.execute(stmt)

    # ------------------------------------------------------------------ util

    def is_managed(self, source):
        return source in self.managed_sources

    def known_source(self, source):
        return source in self.sources or source in self.managed_sources

    def _batch_lock(self, batch_no):
        with self._batch_locks_guard:
            lk = self._batch_locks.get(batch_no)
            if lk is None:
                lk = threading.RLock()
                self._batch_locks[batch_no] = lk
            return lk

    def _startup(self):
        with self.lock:
            # After a restart every generation must be re-verified against
            # the actual file on disk before anything is served from it.
            # Managed generations are immutable published bodies that were
            # content-verified (size + SHA-256) at upload time; rows left with
            # verified=0 are unfinished commits and are recovered below.
            self.db.execute(
                "UPDATE generations SET verified=0 WHERE state NOT IN "
                "('deleted','lost') AND COALESCE(kind,'file')='file'")
            rows = self.db.execute(
                "SELECT * FROM generations WHERE state='deleting'").fetchall()
            if self._meta("secret") is None:
                self._set_meta("secret", secrets.token_hex(32))
        for r in rows:
            # A crash between marking and unlinking: finish the approved
            # deletion (the decision was already committed).
            self._delete_file_and_mark(dict(r))
        # Recover managed batch state: committed batches must never be left
        # half-published, and staged bodies already fully uploaded must stay
        # committable after the interruption.
        self._managed_recover()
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
        """Stop the background workers (used by tests / embeddings)."""
        self._seal_stop.set()
        self._seal_wakeup.set()
        mon_stop = getattr(self, "_mon_stop", None)
        if mon_stop is not None:
            mon_stop.set()
            self._mon_wakeup.set()
        t = self._seal_thread
        if t is not None and t.is_alive():
            t.join(timeout=10)
        t = getattr(self, "_mon_thread", None)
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
        # Whatever bytes are still readable may already have been consumed by
        # a monitoring round; keep them so a lost file does not erase data
        # that was reliably received.
        self._capture_monitor_coverage(g)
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
        # Remember bytes of generations that a monitoring round may still
        # need before the real file disappears: monitoring decisions must
        # survive normal retention of source files.
        self._capture_monitor_coverage(g)
        try:
            os.unlink(g["path"])  # real file deletion, not just DB hiding
        except FileNotFoundError:
            pass
        with self.lock:
            self.db.execute(
                "UPDATE generations SET state='deleted' WHERE gen_id=?",
                (g["gen_id"],))

    def _capture_monitor_coverage(self, g):
        """Cache exactly what unfinished monitoring rounds have not consumed
        yet, so reclaiming the file cannot erase information they need."""
        with self.lock:
            rounds = [dict(r) for r in self.db.execute(
                "SELECT \"round\", gateway, backend, gw_cursor_seq,"
                " gw_cursor_idx, be_cursor_seq, be_cursor_idx"
                " FROM monitor_rounds WHERE state IN ('waiting','active')"
                " AND gap_source IS NULL").fetchall()]
            g = dict(self.db.execute(
                "SELECT * FROM generations WHERE gen_id=?",
                (g["gen_id"],)).fetchone())
            starts = []
            for r in rounds:
                sides = []
                if r["gateway"] == g["source"]:
                    sides.append((r["gw_cursor_seq"], r["gw_cursor_idx"]))
                if r["backend"] == g["source"]:
                    sides.append((r["be_cursor_seq"], r["be_cursor_idx"]))
                for cseq, cidx in sides:
                    if cseq < g["seq"]:
                        starts.append(0)
                    elif cseq == g["seq"]:
                        rec = self.db.execute(
                            "SELECT start FROM records WHERE gen_id=? AND idx=?",
                            (g["gen_id"], cidx)).fetchone()
                        starts.append(rec["start"] if rec is not None
                                      else g["indexed_bytes"])
                    # cseq > g["seq"]: this generation is already fully past
        if starts and min(starts) < g["indexed_bytes"]:
            self._cache_coverage_region(g, min(starts), g["indexed_bytes"])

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
                    if not self.known_source(it["source"]):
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

    # ------------------------------------------------------------- monitoring
    #
    # A monitoring round reads two *different* configured sources: request
    # start events from the gateway and request end events from the backend.
    # Both sides are read independently from the indexed tail captured when
    # the round was accepted; every side must first produce its own
    # ``kind=round_start`` marker carrying the round number, and only records
    # after that marker are used.  Watermarks advance per side; a start is
    # decided only when the contiguous watermark prefix of BOTH sides has
    # reached its deadline (start + timeout).  All parsed protocol data is
    # persisted, so decisions and alert delivery survive rotation, retention,
    # restarts and source-file loss.

    # -- coverage cache: information already reliably received -----------------

    def _cache_coverage_region(self, g, start, end):
        """Remember every indexed record of ``g`` in ``[start, end)`` before
        the file is deleted.  Bytes that cannot be read (lost/replaced file)
        are remembered as holes so a consumer sees a coverage gap, never
        silently skipped data."""
        gen_id = g["gen_id"]
        with self.lock:
            rows = self.db.execute(
                "SELECT idx, start, \"end\" AS e FROM records WHERE gen_id=?"
                " AND \"end\">? AND start<? ORDER BY idx",
                (gen_id, start, end)).fetchall()
        if not rows:
            return
        try:
            fh = open(g["path"], "rb")
        except OSError:
            fh = None
        cache = self._coverage_cache.setdefault(gen_id, {})
        stored = []
        try:
            for r in rows:
                s, e = max(r["start"], start), min(r["e"], end)
                line = None
                if fh is not None:
                    try:
                        if os.fstat(fh.fileno()).st_ino == g["inode"]:
                            fh.seek(s)
                            line = fh.read(e - s)
                    except (OSError, ValueError):
                        line = None
                lossy = line is None or s != r["start"] or e != r["e"]
                cache[int(r["idx"])] = (line, lossy)
                stored.append((gen_id, int(r["idx"]), line,
                               1 if lossy else 0))
        finally:
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        if stored:
            with self.lock:
                self.db.executemany(
                    "INSERT OR REPLACE INTO monitor_coverage(gen_id, idx, data,"
                    " lossy) VALUES (?,?,?,?)", stored)
        while len(cache) > MON_COVERAGE_CAP:
            cache.pop(min(cache))

    def _coverage_of(self, gen_id):
        """{idx: (bytes|None, lossy)} for every indexed record of ``gen_id``
        that is still available (file present or cached before reclamation)."""
        with self.lock:
            g = self.db.execute(
                "SELECT * FROM generations WHERE gen_id=?", (gen_id,)).fetchone()
            if g is None:
                return {}
            g = dict(g)
            rows = self.db.execute(
                "SELECT idx, start, \"end\" AS e FROM records WHERE gen_id=?"
                " ORDER BY idx", (gen_id,)).fetchall()
        cache = self._coverage_cache.get(gen_id, {})
        out = {}
        fh = None
        if g["state"] not in ("lost",):
            try:
                fh = open(g["path"], "rb")
                if os.fstat(fh.fileno()).st_ino != g["inode"]:
                    fh.close()
                    fh = None
            except OSError:
                fh = None
        try:
            for r in rows:
                idx = int(r["idx"])
                if fh is not None:
                    try:
                        fh.seek(r["start"])
                        line = fh.read(r["e"] - r["start"])
                        if len(line) == r["e"] - r["start"]:
                            out[idx] = (line, False)
                            continue
                    except (OSError, ValueError):
                        pass
                if idx in cache:
                    out[idx] = cache[idx]
        finally:
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        missing = [int(r["idx"]) for r in rows if int(r["idx"]) not in out]
        if missing:
            with self.lock:
                for row in self.db.execute(
                        "SELECT idx, data, lossy FROM monitor_coverage"
                        " WHERE gen_id=?", (gen_id,)).fetchall():
                    idx = int(row["idx"])
                    if idx not in out:
                        out[idx] = (None if row["data"] is None
                                    else bytes(row["data"]),
                                    1 if row["lossy"] else 0)
        return out

    # -- protocol parsing ------------------------------------------------------

    @staticmethod
    def _parse_log_line(raw):
        try:
            obj = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return None
        return obj if isinstance(obj, dict) else None

    def _monitor_classify(self, round_row, side, obj):
        """Classify one JSON object seen on ``side``.  Returns None for lines
        that belong to another round / other JSON, otherwise
        ("marker"|"watermark"|"start"|"end", payload)."""
        if "round" not in obj:
            return None
        r = obj["round"]
        is_ours = (r == round_row["round"] or
                   (isinstance(r, (int, float)) and not isinstance(r, bool)
                    and str(r) == round_row["round"]))
        if not is_ours:
            return None
        kind = obj.get("kind")
        if kind is not None:
            if kind == MON_KIND_START:
                return ("marker", {})
            if kind == MON_KIND_WATERMARK:
                wm = obj.get("watermark")
                if isinstance(wm, bool) or not isinstance(wm, int):
                    return None
                return ("watermark", {"watermark": wm})
            return None
        rid = obj.get("request_id")
        ts = obj.get("event_time")
        if not isinstance(rid, str) or not rid:
            return None
        if isinstance(ts, bool) or not isinstance(ts, int):
            return None
        if "end" in obj:
            return ("end", {"request_id": rid, "event_time": ts})
        if side == "gateway" and "start" in obj:
            return ("start", {"request_id": rid, "event_time": ts})
        return None

    # -- round lifecycle -------------------------------------------------------

    def _monitor_other_active(self, round_no=None):
        rows = self.db.execute(
            "SELECT \"round\", state, gap_source, gap_gen_id, gap_seq, gap_idx,"
            " gap_reason, gap_at, gw_watermark, be_watermark"
            " FROM monitor_rounds WHERE state IN ('waiting', 'active')").fetchall()
        for r in rows:
            if round_no is None or r["round"] != round_no:
                return dict(r)
        return None

    def _round_dict(self, row):
        row = dict(row)
        out = {
            "round": row["round"],
            "state": row["state"],
            "gateway": row["gateway"],
            "backend": row["backend"],
            "timeout_ms": row["timeout_ms"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "start_position": {
                "gateway": {"seq": row["gw_start_seq"],
                            "idx": row["gw_start_idx"]},
                "backend": {"seq": row["be_start_seq"],
                            "idx": row["be_start_idx"]}},
            "read_position": {
                "gateway": {"seq": row["gw_cursor_seq"],
                            "idx": row["gw_cursor_idx"]},
                "backend": {"seq": row["be_cursor_seq"],
                            "idx": row["be_cursor_idx"]}},
            "marker": {
                "gateway": (None if row["gw_marker_seq"] is None else
                            {"gen_id": row.get("gw_marker_gen_id"),
                             "seq": row["gw_marker_seq"],
                             "idx": row["gw_marker_idx"]}),
                "backend": (None if row["be_marker_seq"] is None else
                            {"gen_id": row.get("be_marker_gen_id"),
                             "seq": row["be_marker_seq"],
                             "idx": row["be_marker_idx"]})},
            "watermark": {"gateway": row["gw_watermark"],
                          "backend": row["be_watermark"]},
        }
        if row["gap_source"] is not None:
            out["gap"] = {
                "source": row["gap_source"],
                "gen_id": row["gap_gen_id"],
                "seq": row["gap_seq"],
                "idx": row["gap_idx"],
                "reason": row["gap_reason"],
                "at": row["gap_at"],
            }
        return out

    def get_monitor_round(self, round_no):
        with self.lock:
            row = self.db.execute(
                "SELECT * FROM monitor_rounds WHERE \"round\"=?",
                (str(round_no),)).fetchone()
            if row is None:
                raise HTTPException(404, "unknown round")
            return self._round_dict(row)

    def start_monitor_round(self, round_no, gateway, backend, timeout_ms):
        """Accept (or idempotently return) one monitoring round.  Only one
        round may run at a time; a same-round/same-parameters retry returns
        the original state, anything else running concurrently is a 409."""
        round_no = str(round_no)
        if not round_no or len(round_no) > 200:
            raise HTTPException(400, "round must be a non-empty string")
        if not isinstance(gateway, str) or gateway not in self.sources:
            raise HTTPException(404, "unknown gateway source: %s" % (gateway,))
        if not isinstance(backend, str) or backend not in self.sources:
            raise HTTPException(404, "unknown backend source: %s" % (backend,))
        if gateway == backend:
            raise HTTPException(400, "gateway and backend must be different sources")
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) \
                or timeout_ms <= 0:
            raise HTTPException(400, "timeout_ms must be a positive integer")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM monitor_rounds WHERE \"round\"=?",
                    (round_no,)).fetchone()
                if row is not None:
                    if (row["gateway"] != gateway or row["backend"] != backend
                            or row["timeout_ms"] != timeout_ms):
                        raise HTTPException(
                            409, "round %s already exists with different "
                                 "parameters" % round_no)
                    self.db.execute("COMMIT")
                    return self._round_dict(row), False
                other = self._monitor_other_active(round_no)
                if other is not None:
                    raise HTTPException(
                        409, "round %s is already running" % other["round"])
                gw = self._side_tail(gateway)
                be = self._side_tail(backend)
                now = time.time()
                self.db.execute(
                    "INSERT INTO monitor_rounds(\"round\", gateway, backend,"
                    " timeout_ms, state, created_at, updated_at, gw_start_seq,"
                    " gw_start_idx, be_start_seq, be_start_idx, gw_cursor_seq,"
                    " gw_cursor_idx, be_cursor_seq, be_cursor_idx)"
                    " VALUES (?,?,?,?, 'waiting', ?,?,?,?,?,?,?,?,?,?)",
                    (round_no, gateway, backend, timeout_ms, now, now,
                     gw[0], gw[1], be[0], be[1], gw[0], gw[1], be[0], be[1]))
                self.db.execute("COMMIT")
                row = self.db.execute(
                    "SELECT * FROM monitor_rounds WHERE \"round\"=?",
                    (round_no,)).fetchone()
            except HTTPException:
                self.db.execute("ROLLBACK")
                raise
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        self._mon_wakeup.set()
        return self._round_dict(row), True

    def _side_tail(self, source):
        """Next unindexed position of a source (resume at the indexed tail)."""
        row = self.db.execute(
            "SELECT seq, record_count FROM generations WHERE source=?"
            " AND state IN ('open','closed') ORDER BY seq DESC LIMIT 1",
            (source,)).fetchone()
        return (row["seq"], row["record_count"]) if row else (0, 0)

    # -- delivery --------------------------------------------------------------

    def _alert_dict(self, row):
        row = dict(row)
        return {
            "alert_id": row["alert_id"],
            "round": row["round"],
            "request_id": row["request_id"],
            "start_time": row["start_time"],
            "deadline": row["deadline"],
            "gateway_source": row["gateway_source"],
            "gateway_position": {
                "source": row["gateway_source"],
                "gen_id": row["gateway_gen_id"],
                "seq": row["gateway_seq"],
                "idx": row["gateway_idx"],
                "start": row["gateway_start"],
                "end": row["gateway_end"],
            },
            "created_at": row["created_at"],
            "acked": bool(row["acked"]),
            "acked_at": row["acked_at"],
        }

    def claim_monitor_alerts(self, round_no=None, limit=100):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise HTTPException(400, "limit must be a positive integer")
        limit = min(limit, MON_MAX_ALERT_BATCH)
        with self.lock:
            if round_no is not None:
                q = ("SELECT * FROM monitor_alerts WHERE \"round\"=? AND acked=0"
                     " ORDER BY created_at, alert_id LIMIT ?")
                args = (str(round_no), limit)
            else:
                q = ("SELECT * FROM monitor_alerts WHERE acked=0"
                     " ORDER BY created_at, alert_id LIMIT ?")
                args = (limit,)
            rows = self.db.execute(q, args).fetchall()
            return [self._alert_dict(r) for r in rows]

    def ack_monitor_alerts(self, alert_ids):
        if not isinstance(alert_ids, list) or not all(
                isinstance(a, str) and a for a in alert_ids):
            raise HTTPException(400, "alert_ids must be a list of non-empty strings")
        out = []
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for aid in alert_ids:
                    row = self.db.execute(
                        "SELECT * FROM monitor_alerts WHERE alert_id=?",
                        (aid,)).fetchone()
                    if row is None:
                        raise HTTPException(404, "unknown alert: %s" % aid)
                    if not row["acked"]:
                        self.db.execute(
                            "UPDATE monitor_alerts SET acked=1, acked_at=?"
                            " WHERE alert_id=? AND acked=0",
                            (time.time(), aid))
                    out.append(self._alert_dict(self.db.execute(
                        "SELECT * FROM monitor_alerts WHERE alert_id=?",
                        (aid,)).fetchone()))
                self.db.execute("COMMIT")
            except HTTPException:
                self.db.execute("ROLLBACK")
                raise
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return out

    # -- background thread -----------------------------------------------------

    def _start_monitor(self):
        self._mon_stop = threading.Event()
        self._mon_wakeup = threading.Event()
        self._mon_thread = threading.Thread(
            target=self._mon_loop, name="monitor", daemon=True)
        self._mon_thread.start()

    def _mon_loop(self):
        while not self._mon_stop.is_set():
            self._mon_wakeup.wait(timeout=self.scan_interval)
            self._mon_wakeup.clear()
            if self._mon_stop.is_set():
                break
            try:
                self.monitor_step()
            except Exception as exc:  # noqa: BLE001 - keep the thread alive
                print("monitor error: %r" % (exc,), flush=True)

    def monitor_step(self):
        """One pass over every unfinished round.  Safe to call concurrently
        with the scanner; DB access is serialized by ``self.lock``."""
        with self.lock:
            rounds = [dict(r) for r in self.db.execute(
                "SELECT * FROM monitor_rounds WHERE state IN ('waiting','active')"
                " ORDER BY created_at").fetchall()]
        for row in rounds:
            self._monitor_round(row)
        return len(rounds)

    def _monitor_round(self, row):
        round_no = row["round"]
        sides = (("gateway", row["gateway"]), ("backend", row["backend"]))

        # 1. read each side independently up to what is currently indexed.
        #    A gap stops only the side it occurred on: that side's watermark
        #    is frozen at its pre-gap contiguous prefix, while the other side
        #    keeps advancing and can still complete already-known deadlines.
        for side, source in sides:
            if row["gap_source"] == source:
                continue
            try:
                row = self._consume_side(row, side, source)
            except Exception as exc:  # noqa: BLE001 - a gap, never a stall
                print("monitor read error on %s: %r" % (source, exc),
                      flush=True)
                self._set_gap(row, side, source, "read failed: %r" % (exc,))
                row = self._reload_round(round_no)
            if row["state"] == "waiting" and \
                    row["gw_marker_seq"] is not None and \
                    row["be_marker_seq"] is not None:
                with self.lock:
                    self.db.execute(
                        "UPDATE monitor_rounds SET state='active', updated_at=?"
                        " WHERE \"round\"=? AND state='waiting'",
                        (time.time(), round_no))
                row = self._reload_round(round_no)

        # 2. evidence: both contiguous watermark prefixes reached a deadline
        if row["gw_watermark"] is not None and row["be_watermark"] is not None:
            self._monitor_decide(row)

    def _reload_round(self, round_no):
        with self.lock:
            return dict(self.db.execute(
                "SELECT * FROM monitor_rounds WHERE \"round\"=?",
                (round_no,)).fetchone())

    def _side_cursor(self, row, side):
        if side == "gateway":
            return (row["gw_cursor_seq"], row["gw_cursor_idx"])
        return (row["be_cursor_seq"], row["be_cursor_idx"])

    def _save_side_cursor(self, row, side, seq, idx):
        col, icol = (("gw_cursor_seq", "gw_cursor_idx") if side == "gateway"
                     else ("be_cursor_seq", "be_cursor_idx"))
        with self.lock:
            self.db.execute(
                "UPDATE monitor_rounds SET %s=?, %s=?, updated_at=?"
                " WHERE \"round\"=?" % (col, icol),
                (seq, idx, time.time(), row["round"]))
        row[col], row[icol] = seq, idx

    def _save_marker(self, row, side, gen_id, seq, idx):
        if side == "gateway":
            row["gw_marker_gen_id"] = gen_id
            row["gw_marker_seq"] = seq
            row["gw_marker_idx"] = idx
        else:
            row["be_marker_gen_id"] = gen_id
            row["be_marker_seq"] = seq
            row["be_marker_idx"] = idx
        with self.lock:
            self.db.execute(
                "UPDATE monitor_rounds SET gw_marker_gen_id=?, gw_marker_seq=?,"
                " gw_marker_idx=?, be_marker_gen_id=?, be_marker_seq=?,"
                " be_marker_idx=?, updated_at=? WHERE \"round\"=?",
                (row.get("gw_marker_gen_id"), row["gw_marker_seq"],
                 row["gw_marker_idx"], row.get("be_marker_gen_id"),
                 row["be_marker_seq"], row["be_marker_idx"],
                 time.time(), row["round"]))

    def _set_gap(self, row, side, source, reason, gen_id=None, seq=None,
                 idx=None):
        """Record the first unrecoverable coverage gap and freeze decisions
        beyond it.  Alerts already produced stay deliverable."""
        if row["gap_source"] is not None:
            return
        if gen_id is None and seq is not None:
            with self.lock:
                g = self.db.execute(
                    "SELECT gen_id FROM generations WHERE source=? AND seq=?"
                    " ORDER BY state IN ('open','closed') DESC LIMIT 1",
                    (source, seq)).fetchone()
            if g is not None:
                gen_id = g["gen_id"]
        with self.lock:
            self.db.execute(
                "UPDATE monitor_rounds SET state='gap', gap_source=?,"
                " gap_gen_id=?, gap_seq=?, gap_idx=?, gap_reason=?, gap_at=?,"
                " updated_at=? WHERE \"round\"=?",
                (source, gen_id, seq, idx, reason, time.time(), time.time(),
                 row["round"]))
        print("monitor round %s gap on %s (%s side): %s"
              % (row["round"], source, side, reason), flush=True)

    def _consume_side(self, row, side, source):
        """Consume newly indexed records for ONE side.

        Returns the refreshed round row.  Raises only for unexpected errors;
        file loss / unverifiable-generation gaps are recorded and returned."""
        gw = side == "gateway"
        if (gw and row["gw_marker_seq"] is None) or \
                (not gw and row["be_marker_seq"] is None):
            return self._consume_until_marker(row, side, source)
        round_no = row["round"]
        cseq, cidx = self._side_cursor(row, side)
        progressed = False
        while True:
            gen, nxt = self._gen_at(source, cseq)
            if gen is None:
                if nxt is None:
                    break        # await the next generation
                cseq, cidx = nxt["seq"], 0
                self._save_side_cursor(row, side, cseq, cidx)
                progressed = True
                continue
            if gen["state"] in GONE_STATES:
                if cidx < gen["record_count"]:
                    cov = self._coverage_of(gen["gen_id"])
                    # Consume the contiguous prefix that was cached before the
                    # file went away; stop at the first hole, if any, and
                    # report it as the unrecoverable gap.  A later cache write
                    # (reclamation captures before unlinking) may fill more.
                    while cidx < gen["record_count"] and \
                            _coverage_usable(cov, cidx):
                        rec = self._fetch_record(gen["gen_id"], cidx)
                        self._consume_record(
                            row, side, source, gen, cseq, cidx,
                            raw=cov[cidx][0],
                            complete=bool(rec["complete"]) if rec else True)
                        cidx += 1
                        self._save_side_cursor(row, side, cseq, cidx)
                    if cidx < gen["record_count"]:
                        self._set_gap(
                            row, side, source,
                            "unread records of %s generation are no longer "
                            "available" % gen["state"],
                            gen_id=gen["gen_id"], seq=cseq, idx=cidx)
                        # stop this side only; its watermark stays at the
                        # pre-gap contiguous prefix
                        return self._reload_round(round_no)
                    progressed = True
                # only move on to the next generation once this one is fully
                # consumed; a partially recovered generation keeps its cursor
                if cidx >= gen["record_count"]:
                    cseq, cidx = ((nxt["seq"], 0) if nxt is not None
                                  else (cseq + 1, 0))
                    self._save_side_cursor(row, side, cseq, cidx)
                progressed = True
                continue
            if cidx >= gen["record_count"]:
                if gen["state"] == "open":
                    break
                if nxt is None:
                    break
                if gen["state"] == "closed" and not gen["indexed_final"]:
                    break
                cseq, cidx = nxt["seq"], 0
                self._save_side_cursor(row, side, cseq, cidx)
                progressed = True
                continue
            advance = self._consume_one(row, side, source, gen, cseq, cidx)
            if advance is None:       # gap recorded
                return self._reload_round(round_no)
            if advance == "retry":
                break
            cidx = advance
            self._save_side_cursor(row, side, cseq, cidx)
            progressed = True
        if progressed:
            row = self._reload_round(round_no)
        return row

    def _consume_until_marker(self, row, side, source):
        """Read the side from its captured position until its own
        ``round_start`` marker for this round appears."""
        round_no = row["round"]
        cseq, cidx = self._side_cursor(row, side)
        while True:
            gen, nxt = self._gen_at(source, cseq)
            if gen is None:
                if nxt is None:
                    return row
                cseq, cidx = nxt["seq"], 0
                self._save_side_cursor(row, side, cseq, cidx)
                continue
            if gen["state"] in GONE_STATES:
                if cidx < gen["record_count"]:
                    cov = self._coverage_of(gen["gen_id"])
                    missing = [i for i in range(cidx, gen["record_count"])
                               if not _coverage_usable(cov, i)]
                    if missing:
                        self._set_gap(
                            row, side, source,
                            "round_start marker not found before generation "
                            "was reclaimed", gen_id=gen["gen_id"],
                            seq=cseq, idx=missing[0])
                        return self._reload_round(round_no)
                    while cidx < gen["record_count"]:
                        rec = self._fetch_record(gen["gen_id"], cidx)
                        if self._consume_record(
                                row, side, source, gen, cseq, cidx,
                                cov[cidx][0], marker_only=True,
                                complete=bool(rec["complete"]) if rec else True):
                            return self._reload_round(round_no)
                        cidx += 1
                        self._save_side_cursor(row, side, cseq, cidx)
                cseq, cidx = (nxt["seq"], 0) if nxt is not None else (cseq + 1, 0)
                self._save_side_cursor(row, side, cseq, cidx)
                continue
            if cidx >= gen["record_count"]:
                if gen["state"] == "open":
                    return row
                if nxt is None:
                    return row
                if gen["state"] == "closed" and not gen["indexed_final"]:
                    return row
                cseq, cidx = nxt["seq"], 0
                self._save_side_cursor(row, side, cseq, cidx)
                continue
            advance = self._consume_one(row, side, source, gen, cseq, cidx,
                                        marker_only=True)
            if advance is None:
                return self._reload_round(round_no)
            if advance == "marker":
                return self._reload_round(round_no)
            if advance == "retry":
                return row
            cidx = advance
            self._save_side_cursor(row, side, cseq, cidx)

    def _gen_at(self, source, seq):
        """The generation with this seq for ``source`` plus the next one."""
        with self.lock:
            gen = self.db.execute(
                "SELECT * FROM generations WHERE source=? AND seq=?"
                " ORDER BY state IN ('open','closed') DESC, created_at LIMIT 1",
                (source, seq)).fetchone()
            nxt = self.db.execute(
                "SELECT * FROM generations WHERE source=? AND seq>?"
                " ORDER BY seq LIMIT 1", (source, seq)).fetchone()
        return (dict(gen) if gen else None), (dict(nxt) if nxt else None)

    def _consume_one(self, row, side, source, gen, cseq, cidx,
                     marker_only=False):
        """Consume record ``cidx`` of ``gen``.  Returns the next idx to read,
        "retry" when the generation is momentarily unverifiable, "marker" when
        the awaited start marker was found, or None after recording a gap."""
        if not gen["verified"]:
            self._ensure_verified(gen)
            fresh = self._reload_gen(gen["gen_id"])
            if fresh is None:
                self._set_gap(row, side, source, "generation disappeared",
                              gen_id=gen["gen_id"], seq=cseq, idx=cidx)
                return None
            if fresh["state"] in GONE_STATES:
                return "retry"     # re-evaluated through the gone-state path
            if not fresh["verified"]:
                if fresh["state"] == "open" and \
                        self._verify_failures.get(fresh["gen_id"]):
                    return "retry"     # rotation window: retry later
                self._set_gap(
                    row, side, source,
                    "generation could not be verified (%s)" % fresh["state"],
                    gen_id=fresh["gen_id"], seq=cseq, idx=cidx)
                return None
            gen = fresh
        rec = self._fetch_record(gen["gen_id"], cidx)
        if rec is None:
            if marker_only:
                return "retry"
            return self._gap_and_none(row, side, source, "record index missing",
                                      gen["gen_id"], cseq, cidx)
        raw = self._read_record_raw(gen, rec)
        if raw is None:
            # A concurrent reclamation may have removed the file between the
            # lookup and the read.  Re-evaluate instead of declaring a gap
            # immediately: the bytes are either captured by reclamation first
            # or the generation is about to be marked gone.  After a bounded
            # number of attempts the missing bytes are a real gap.
            key = (gen["gen_id"], cidx)
            self._read_retries[key] = self._read_retries.get(key, 0) + 1
            fresh = self._reload_gen(gen["gen_id"])
            gone = fresh is None or fresh["state"] in GONE_STATES
            if not gone and self._read_retries[key] < 50:
                return "retry"
            self._read_retries.pop(key, None)
            return self._gap_and_none(row, side, source,
                                      "record bytes unavailable",
                                      gen["gen_id"], cseq, cidx)
        self._read_retries.pop((gen["gen_id"], cidx), None)
        if self._consume_record(row, side, source, gen, cseq, cidx, raw,
                                marker_only=marker_only,
                                complete=bool(rec["complete"])):
            return "marker"
        return cidx + 1

    def _consume_record(self, row, side, source, gen, cseq, cidx, raw,
                        marker_only=False, complete=True):
        """Apply one record's raw bytes.  Returns True when this was the
        awaited start marker of a marker-only read.  A sealed generation's
        final newline-less tail is never protocol data."""
        if not complete:
            return False
        parsed = self._parse_log_line(raw)
        if parsed is None:
            return False
        cls = self._monitor_classify(row, side, parsed)
        if cls is not None and cls[0] == "marker":
            if marker_only:
                self._save_marker(row, side, gen["gen_id"], cseq, cidx)
                self._save_side_cursor(row, side, cseq, cidx + 1)
                return True
            return False       # repeated marker after the first: noise
        if marker_only:
            # Before its own start marker a side contributes nothing usable.
            return False
        try:
            self._monitor_apply(row, side, parsed, gen, cseq, cidx, None, cls)
        except Exception as exc:  # malformed protocol fields: skip the line
            print("monitor skipped malformed record in %s: %r" % (source, exc),
                  flush=True)
        return False

    def _gap_and_none(self, row, side, source, reason, gen_id, seq, idx):
        self._set_gap(row, side, source, reason, gen_id=gen_id, seq=seq, idx=idx)
        return None

    def _reload_gen(self, gen_id):
        with self.lock:
            g = self.db.execute(
                "SELECT * FROM generations WHERE gen_id=?", (gen_id,)).fetchone()
        return dict(g) if g else None

    def _fetch_record(self, gen_id, idx):
        with self.lock:
            r = self.db.execute(
                "SELECT * FROM records WHERE gen_id=? AND idx=?",
                (gen_id, idx)).fetchone()
        return dict(r) if r else None

    def _read_record_raw(self, gen, rec):
        """Read one record's raw bytes; falls back to the coverage cache for
        files that were relaimed after the data was reliably received."""
        try:
            fh = open(gen["path"], "rb")
        except OSError:
            fh = None
        if fh is not None:
            try:
                if os.fstat(fh.fileno()).st_ino == gen["inode"]:
                    fh.seek(rec["start"])
                    buf = fh.read(rec["end"] - rec["start"])
                    if len(buf) == rec["end"] - rec["start"]:
                        return buf
            except (OSError, ValueError):
                pass
            finally:
                try:
                    fh.close()
                except OSError:
                    pass
        cached = self._coverage_cache.get(gen["gen_id"], {}).get(rec["idx"])
        if cached is not None and _coverage_usable({rec["idx"]: cached},
                                                   rec["idx"]):
            return cached[0]
        with self.lock:
            row = self.db.execute(
                "SELECT data, lossy FROM monitor_coverage WHERE gen_id=?"
                " AND idx=?", (gen["gen_id"], rec["idx"])).fetchone()
        if row is not None and row["data"] is not None and not row["lossy"]:
            return bytes(row["data"])
        # an unreadable record row without bytes: the file went away but the
        # bytes were never captured (only reachable for empty records)
        if rec["end"] == rec["start"]:
            return b""
        return None

    def _monitor_apply(self, row, side, parsed, gen, seq, idx, rec, cls=None):
        """Apply one parsed protocol line (after the marker) to the round."""
        if cls is None:
            cls = self._monitor_classify(row, side, parsed)
        if cls is None:
            return
        kind, data = cls
        gw = side == "gateway"
        round_no = row["round"]
        if kind == "marker":
            return
        if kind == "watermark":
            wm = data["watermark"]
            key = "gw_watermark" if gw else "be_watermark"
            cur = row[key]
            if cur is None or wm > cur:
                with self.lock:
                    self.db.execute(
                        "UPDATE monitor_rounds SET %s=?, updated_at=?"
                        " WHERE \"round\"=?" % key, (wm, time.time(), round_no))
                row[key] = wm
            return
        if kind == "end":
            with self.lock:
                self.db.execute(
                    "INSERT INTO monitor_ends(\"round\", request_id, event_time,"
                    " source, gen_id, seq, idx) VALUES (?,?,?,?,?,?,?)"
                    " ON CONFLICT(\"round\", request_id) DO NOTHING",
                    (round_no, data["request_id"], data["event_time"],
                     row["backend"], gen["gen_id"], seq, idx))
            return
        if kind == "start":
            if rec is not None:
                start, end = rec["start"], rec["end"]
            else:
                with self.lock:
                    r = self.db.execute(
                        "SELECT start, \"end\" AS e FROM records WHERE gen_id=?"
                        " AND idx=?", (gen["gen_id"], idx)).fetchone()
                start, end = (r["start"], r["e"]) if r is not None else (0, 0)
            with self.lock:
                self.db.execute(
                    "INSERT INTO monitor_starts(\"round\", request_id, event_time,"
                    " source, gen_id, seq, idx, start_offset, end_offset, decided)"
                    " VALUES (?,?,?,?,?,?,?,?,?, 0)"
                    " ON CONFLICT(\"round\", request_id) DO NOTHING",
                    (round_no, data["request_id"], data["event_time"],
                     row["gateway"], gen["gen_id"], seq, idx,
                     start, end))

    def _monitor_decide(self, row):
        """Emit alerts once both contiguous watermark prefixes have reached
        each start's deadline.  Each request alerts at most once and a late
        end never withdraws an alert."""
        gw_wm = row["gw_watermark"]
        be_wm = row["be_watermark"]
        if gw_wm is None or be_wm is None:
            return
        horizon = min(gw_wm, be_wm)
        with self.lock:
            cands = [dict(r) for r in self.db.execute(
                "SELECT * FROM monitor_starts WHERE \"round\"=? AND decided=0"
                " AND event_time + ? <= ?"
                " ORDER BY event_time, request_id LIMIT 200",
                (row["round"], row["timeout_ms"], horizon)).fetchall()]
        if not cands:
            return
        for st in cands:
            deadline = st["event_time"] + row["timeout_ms"]
            with self.lock:
                end = self.db.execute(
                    "SELECT event_time FROM monitor_ends WHERE \"round\"=? AND"
                    " request_id=?", (row["round"], st["request_id"])).fetchone()
            timely = end is not None and end[0] <= deadline
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    done = self.db.execute(
                        "UPDATE monitor_starts SET decided=1 WHERE \"round\"=?"
                        " AND request_id=? AND decided=0",
                        (row["round"], st["request_id"])).rowcount
                    if done and not timely:
                        alert_id = uuid.uuid5(
                            uuid.UUID("6f1d7d4c-3f6a-5d1c-9a4e-6c3b7a2d1e40"),
                            "%s\x00%s" % (row["round"], st["request_id"])).hex
                        self.db.execute(
                            "INSERT INTO monitor_alerts(alert_id, \"round\","
                            " request_id, start_time, deadline, gateway_source,"
                            " gateway_gen_id, gateway_seq, gateway_idx,"
                            " gateway_start, gateway_end, created_at)"
                            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
                            " ON CONFLICT(\"round\", request_id) DO NOTHING",
                            (alert_id, row["round"], st["request_id"],
                             st["event_time"], deadline, row["gateway"],
                             st["gen_id"], st["seq"], st["idx"],
                             st["start_offset"], st["end_offset"], time.time()))
                    self.db.execute("COMMIT")
                except Exception:
                    self.db.execute("ROLLBACK")
                    raise

    # =============================================================== managed
    # Managed sources receive log bodies over HTTP in registered batches.
    # Staging is fully invisible to subscribers (no generation rows exist); a
    # commit publishes every participating body at once as ordinary closed,
    # verified, fully indexed generations, so subscriptions, cursors, acks,
    # invalidation, retention, evidence and monitoring all work unchanged.

    class _BodyError(Exception):
        """A failed upload validation; carries the HTTP status to return."""

        def __init__(self, status, message):
            super().__init__(message)
            self.status = status
            self.message = message

    def _staging_path(self, batch_no, source):
        safe_batch = "".join(c if (c.isalnum() or c in "-_.") else "_"
                             for c in batch_no)
        safe_source = "".join(c if (c.isalnum() or c in "-_.") else "_"
                              for c in source)
        return os.path.join(self.managed_staging_dir,
                            "%s.%s.body" % (safe_batch, safe_source))

    def _published_path(self, gen_id):
        return os.path.join(self.managed_pub_dir, "%s.log" % gen_id)

    def _managed_next_seq(self, source):
        """Next never-reused per-source sequence, persisted in meta."""
        key = "managed_seq:%s" % source
        row = self.db.execute("SELECT value FROM meta WHERE key=?",
                              (key,)).fetchone()
        seq = int(row["value"]) if row else 0
        self.db.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(seq + 1)))
        return seq

    @staticmethod
    def _managed_request_key(entries):
        canon = sorted((e["source"], int(e["size"]), e["sha256"].lower())
                       for e in entries)
        return hashlib.sha256(
            json.dumps(canon, separators=(",", ":")).encode()).hexdigest()

    def _validate_managed_entries(self, entries):
        if not isinstance(entries, list) or len(entries) < 2:
            raise HTTPException(
                400, "a batch must register at least two managed sources")
        norm = []
        seen = set()
        for e in entries:
            if not isinstance(e, dict):
                raise HTTPException(400, "each body needs source, size, sha256")
            source = e.get("source")
            size = e.get("size")
            digest = e.get("sha256")
            if not isinstance(source, str) or not source:
                raise HTTPException(400, "source must be a non-empty string")
            if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
                raise HTTPException(400, "size must be a positive integer")
            if not isinstance(digest, str) or len(digest) != 64 \
                    or any(c not in "0123456789abcdefABCDEF" for c in digest):
                raise HTTPException(400, "sha256 must be 64 hex characters")
            if source in seen:
                raise HTTPException(400, "duplicate source in batch: %s" % source)
            if source not in self.managed_sources:
                if source in self.sources:
                    raise HTTPException(
                        400, "%s is a file source, not a managed source" % source)
                raise HTTPException(404, "unknown managed source: %s" % source)
            seen.add(source)
            norm.append({"source": source, "size": size,
                         "sha256": digest.lower()})
        return norm

    def register_managed_batch(self, batch_no, entries):
        """Register a batch (>=2 managed sources with exact byte count and
        SHA-256 per body).  Same batch number + same registration is an
        idempotent retry returning the original state; any changed
        registration is a 409 conflict.  Terminal batch numbers are
        tombstones and can never be reused."""
        if not isinstance(batch_no, str) or not batch_no.strip():
            raise HTTPException(400, "batch_no must be a non-empty string")
        if len(batch_no) > 200:
            raise HTTPException(400, "batch_no too long")
        norm = self._validate_managed_entries(entries)
        key = self._managed_request_key(norm)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                existing = self.db.execute(
                    "SELECT * FROM managed_batches WHERE batch_no=?",
                    (batch_no,)).fetchone()
                if existing is not None:
                    if existing["state"] == MANAGED_BATCH_ABORTED:
                        # Terminal tombstone: the number can never be reused,
                        # even with the original registration.
                        raise HTTPException(
                            409, "batch_no %s was aborted and cannot be reused"
                            % batch_no)
                    if existing["request_key"] != key:
                        raise HTTPException(
                            409, "batch_no %s already exists with a different "
                                 "registration" % batch_no)
                    self.db.execute("COMMIT")
                    return self.get_managed_batch(batch_no), False
                now = time.time()
                self.db.execute(
                    "INSERT INTO managed_batches(batch_no, request_key, state,"
                    " created_at, updated_at) VALUES (?,?, 'staging', ?, ?)",
                    (batch_no, key, now, now))
                for ordinal, e in enumerate(norm):
                    self.db.execute(
                        "INSERT INTO managed_batch_sources(batch_no, source,"
                        " ordinal, size, sha256, upload_state) VALUES"
                        " (?,?,?,?,?, 'pending')",
                        (batch_no, e["source"], ordinal, e["size"], e["sha256"]))
                self.db.execute("COMMIT")
            except HTTPException:
                self.db.execute("ROLLBACK")
                raise
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return self.get_managed_batch(batch_no), True

    def _managed_source_row(self, batch_no, source):
        return self.db.execute(
            "SELECT * FROM managed_batch_sources WHERE batch_no=? AND source=?",
            (batch_no, source)).fetchone()

    def upload_managed_body(self, batch_no, source, chunks):
        """Stream one registered body to disk with bounded memory, validating
        non-empty UTF-8, newline-terminated lines (<=64 KiB incl. newline),
        exact registered size and SHA-256.  Interrupted/failed uploads leave
        the source pending (re-uploadable); a completed upload is atomic.

        ``chunks`` is an iterator of ``bytes`` blocks."""
        with self._batch_lock(batch_no):
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    batch = self.db.execute(
                        "SELECT * FROM managed_batches WHERE batch_no=?",
                        (batch_no,)).fetchone()
                    if batch is None:
                        raise HTTPException(404, "unknown batch")
                    row = self._managed_source_row(batch_no, source)
                    if row is None:
                        raise HTTPException(
                            404, "source %s is not part of batch %s"
                            % (source, batch_no))
                    if batch["state"] == MANAGED_BATCH_ABORTED:
                        raise HTTPException(409, "batch %s was aborted" % batch_no)
                    if batch["state"] == MANAGED_BATCH_COMMITTED:
                        raise HTTPException(
                            409, "batch %s is already committed" % batch_no)
                    want_size, want_sha = row["size"], row["sha256"]
                    already_uploaded = (
                        row["upload_state"] == MANAGED_UPLOAD_UPLOADED)
                    self.db.execute("COMMIT")
                except HTTPException:
                    self.db.execute("ROLLBACK")
                    raise
                except Exception:
                    self.db.execute("ROLLBACK")
                    raise

            final_path = self._staging_path(batch_no, source)
            tmp_path = final_path + ".tmp"
            try:
                actual_size, actual_sha = self._stream_validate_body(
                    chunks, tmp_path, want_size, want_sha)
                if already_uploaded:
                    # Idempotent retry: only a byte-identical body is accepted;
                    # the stored, validated body is never overwritten.
                    self._safe_unlink(tmp_path)
                    if actual_sha != want_sha or actual_size != want_size:
                        raise HTTPException(
                            409, "source %s of batch %s already has a different "
                                 "uploaded body" % (source, batch_no))
                    return self.get_managed_batch(batch_no)
                os.replace(tmp_path, final_path)
            except self._BodyError as exc:
                self._safe_unlink(tmp_path)
                self._mark_upload_failed(batch_no, source)
                raise HTTPException(exc.status, exc.message)
            except HTTPException:
                self._safe_unlink(tmp_path)
                raise
            except Exception as exc:
                self._safe_unlink(tmp_path)
                self._mark_upload_failed(batch_no, source)
                raise HTTPException(400, "upload failed: %r" % (exc,))

            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    batch = self.db.execute(
                        "SELECT * FROM managed_batches WHERE batch_no=?",
                        (batch_no,)).fetchone()
                    if batch["state"] != MANAGED_BATCH_STAGING:
                        # aborted while the bytes were in flight: release them
                        self.db.execute("COMMIT")
                        self._safe_unlink(final_path)
                        raise HTTPException(
                            409, "batch %s is no longer staging" % batch_no)
                    self.db.execute(
                        "UPDATE managed_batch_sources SET upload_state='uploaded',"
                        " uploaded_size=?, uploaded_sha256=?, staged_path=?"
                        " WHERE batch_no=? AND source=?",
                        (actual_size, actual_sha, final_path, batch_no, source))
                    self.db.execute(
                        "UPDATE managed_batches SET updated_at=? WHERE batch_no=?",
                        (time.time(), batch_no))
                    self.db.execute("COMMIT")
                except HTTPException:
                    self.db.execute("ROLLBACK")
                    raise
                except Exception:
                    self.db.execute("ROLLBACK")
                    raise
            return self.get_managed_batch(batch_no)

    def _mark_upload_failed(self, batch_no, source):
        with self.lock:
            self.db.execute(
                "UPDATE managed_batch_sources SET upload_state='failed'"
                " WHERE batch_no=? AND source=? AND upload_state!='uploaded'",
                (batch_no, source))

    @classmethod
    def _stream_validate_body(cls, chunks, dst, want_size, want_sha):
        """Stream ``chunks`` into ``dst`` while validating:

          * non-empty body;
          * strict UTF-8 (incremental decoder, bounded memory);
          * every line ends with LF and is <= 64 KiB including the LF;
          * exact registered byte count and SHA-256.

        Returns ``(size, sha256_hex)``; raises ``_BodyError`` on any violation.
        Memory use is bounded regardless of body size."""
        decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        hasher = hashlib.sha256()
        total = 0
        saw_byte = False
        line_start = 0
        try:
            with open(dst, "wb") as f:
                for chunk in chunks:
                    if not chunk:
                        continue
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8")
                    if not isinstance(chunk, (bytes, bytearray)):
                        raise cls._BodyError(400, "body must be raw bytes")
                    chunk = bytes(chunk)
                    saw_byte = True
                    base = total
                    total += len(chunk)
                    if total > want_size:
                        raise cls._BodyError(
                            413, "body exceeds registered %d bytes" % want_size)
                    hasher.update(chunk)
                    f.write(chunk)
                    # UTF-8 validation incrementally (only decoder state is held)
                    try:
                        decoder.decode(chunk, final=False)
                    except UnicodeDecodeError as exc:
                        raise cls._BodyError(400, "body is not valid UTF-8: %s"
                                             % exc.reason)
                    # per-line byte length, newlines included
                    j = 0
                    while True:
                        nl = chunk.find(b"\n", j)
                        if nl < 0:
                            break
                        line_bytes = base + nl + 1 - line_start
                        if line_bytes > MANAGED_MAX_LINE_BYTES:
                            raise cls._BodyError(
                                400, "line of %d bytes exceeds %d KiB limit"
                                % (line_bytes, MANAGED_MAX_LINE_BYTES // 1024))
                        line_start = base + nl + 1
                        j = nl + 1
                try:
                    decoder.decode(b"", final=True)
                except UnicodeDecodeError as exc:
                    raise cls._BodyError(400, "body is not valid UTF-8: %s"
                                         % exc.reason)
        except cls._BodyError:
            raise
        except OSError as exc:
            raise cls._BodyError(400, "cannot store body: %r" % (exc,))
        if not saw_byte or total == 0:
            raise cls._BodyError(400, "body must be non-empty")
        if line_start != total:
            raise cls._BodyError(
                400, "every line must end with a newline character")
        if total != want_size:
            raise cls._BodyError(
                400, "body size %d does not match registered %d bytes"
                % (total, want_size))
        digest = hasher.hexdigest()
        if digest != want_sha:
            raise cls._BodyError(
                400, "body SHA-256 %s does not match registered %s"
                % (digest, want_sha))
        return total, digest

    def commit_managed_batch(self, batch_no):
        """Publish all bodies of a batch as one common visibility boundary.

        Only succeeds when every registered body is fully uploaded.  The
        per-source generations are first built hidden (verified=0) and
        indexed, then a single transaction makes them all visible and marks
        the batch committed: a crash can never expose part of a batch, and a
        retry after commit returns the same publish result without appending
        records again."""
        with self._batch_lock(batch_no):
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    batch = self.db.execute(
                        "SELECT * FROM managed_batches WHERE batch_no=?",
                        (batch_no,)).fetchone()
                    if batch is None:
                        raise HTTPException(404, "unknown batch")
                    if batch["state"] == MANAGED_BATCH_COMMITTED:
                        self.db.execute("COMMIT")
                        return json.loads(batch["result"]), False
                    if batch["state"] == MANAGED_BATCH_ABORTED:
                        raise HTTPException(409, "batch %s was aborted" % batch_no)
                    srcs = [dict(r) for r in self.db.execute(
                        "SELECT * FROM managed_batch_sources WHERE batch_no=?"
                        " ORDER BY ordinal", (batch_no,)).fetchall()]
                    missing = [s["source"] for s in srcs
                               if s["upload_state"] != MANAGED_UPLOAD_UPLOADED
                               or not s["staged_path"]
                               or not os.path.exists(s["staged_path"])]
                    if missing:
                        raise HTTPException(
                            409, "batch is not complete; missing or failed "
                                 "uploads: %s" % ", ".join(missing))
                    self.db.execute("COMMIT")
                except HTTPException:
                    self.db.execute("ROLLBACK")
                    raise
                except Exception:
                    self.db.execute("ROLLBACK")
                    raise

            # Phase 1: build hidden generations (invisible to subscribers;
            # recovered/rolled back on crash).  Each body is immutable and was
            # fully validated at upload time.
            plan = []
            try:
                for s in srcs:
                    gen_id = uuid.uuid4().hex
                    with self.lock:
                        seq = self._managed_next_seq(s["source"])
                    final_path = self._published_path(gen_id)
                    try:
                        self._link_or_copy(s["staged_path"], final_path)
                        record_count = self._index_managed_body(
                            gen_id, s["source"], seq, final_path, s["size"],
                            s["sha256"], batch_no)
                    except Exception:
                        # the published file may exist without a generation row
                        # (indexing failed before/while inserting): remove it so
                        # the row-based rollback cannot leave an orphan file
                        self._safe_unlink(final_path)
                        raise
                    plan.append({"source": s["source"], "gen_id": gen_id,
                                 "seq": seq, "path": final_path,
                                 "size": s["size"], "sha256": s["sha256"],
                                 "record_count": record_count})
            except Exception:
                # Roll back every hidden generation this attempt created,
                # including one whose indexing failed before it reached
                # ``plan``; staged bodies stay intact so the batch can be
                # committed again.
                self._discard_managed_attempt(batch_no)
                raise

            # Phase 2: the single atomic visibility boundary.
            now = time.time()
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    fresh = self.db.execute(
                        "SELECT state FROM managed_batches WHERE batch_no=?",
                        (batch_no,)).fetchone()
                    if fresh is None or fresh["state"] != MANAGED_BATCH_STAGING:
                        raise HTTPException(
                            409, "batch %s is no longer staging" % batch_no)
                    for p in plan:
                        self.db.execute(
                            "UPDATE generations SET verified=1 WHERE gen_id=?",
                            (p["gen_id"],))
                        self.db.execute(
                            "UPDATE managed_batch_sources SET gen_id=?, seq=?"
                            " WHERE batch_no=? AND source=?",
                            (p["gen_id"], p["seq"], batch_no, p["source"]))
                    result = {
                        "batch_no": batch_no,
                        "state": MANAGED_BATCH_COMMITTED,
                        "committed_at": now,
                        "sources": [{
                            "source": p["source"], "gen_id": p["gen_id"],
                            "seq": p["seq"], "size": p["size"],
                            "sha256": p["sha256"],
                            "record_count": p["record_count"]}
                            for p in plan],
                    }
                    self.db.execute(
                        "UPDATE managed_batches SET state='committed',"
                        " committed_at=?, updated_at=?, result=? WHERE batch_no=?",
                        (now, now, json.dumps(result, sort_keys=True), batch_no))
                    self.db.execute("COMMIT")
                except Exception:
                    self.db.execute("ROLLBACK")
                    self._discard_managed_attempt(batch_no)
                    raise
            # Staging copies are no longer needed once publication is durable.
            for s in srcs:
                self._safe_unlink(s["staged_path"])
            return result, True

    def abort_managed_batch(self, batch_no):
        """Abort an uncommitted batch and release its staged bodies.
        Committed batches can never be aborted.  Idempotent."""
        with self._batch_lock(batch_no):
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    batch = self.db.execute(
                        "SELECT * FROM managed_batches WHERE batch_no=?",
                        (batch_no,)).fetchone()
                    if batch is None:
                        raise HTTPException(404, "unknown batch")
                    if batch["state"] == MANAGED_BATCH_COMMITTED:
                        raise HTTPException(
                            409, "committed batch %s cannot be aborted" % batch_no)
                    if batch["state"] == MANAGED_BATCH_ABORTED:
                        self.db.execute("COMMIT")
                        return self.get_managed_batch(batch_no), False
                    srcs = [dict(r) for r in self.db.execute(
                        "SELECT * FROM managed_batch_sources WHERE batch_no=?",
                        (batch_no,)).fetchall()]
                    self.db.execute(
                        "UPDATE managed_batches SET state='aborted', aborted_at=?,"
                        " updated_at=? WHERE batch_no=?",
                        (time.time(), time.time(), batch_no))
                    self.db.execute("COMMIT")
                except HTTPException:
                    self.db.execute("ROLLBACK")
                    raise
                except Exception:
                    self.db.execute("ROLLBACK")
                    raise
            for s in srcs:
                if s["staged_path"]:
                    self._safe_unlink(s["staged_path"])
            with self.lock:
                self.db.execute(
                    "UPDATE managed_batch_sources SET staged_path=NULL,"
                    " uploaded_size=NULL, uploaded_sha256=NULL,"
                    " upload_state='failed' WHERE batch_no=?", (batch_no,))
            return self.get_managed_batch(batch_no), True

    def _link_or_copy(self, src, dst):
        """Publish an immutable body: hard link when possible (same filesystem),
        otherwise a bounded-memory streaming copy, fsynced before it is used."""
        try:
            os.link(src, dst)
        except OSError:
            with open(src, "rb") as fin, open(dst, "wb") as fout:
                while True:
                    block = fin.read(MANAGED_COPY_CHUNK)
                    if not block:
                        break
                    fout.write(block)
                fout.flush()
                os.fsync(fout.fileno())

    def _index_managed_body(self, gen_id, source, seq, path, size, sha256,
                            batch_no):
        """Create a hidden managed generation and index its newline-terminated
        lines in bounded-size chunks.  Every line is complete (upload validation
        guarantees a final newline), so no incomplete tail record exists.  The
        body's size/SHA-256 were already proven during streaming upload."""
        st = os.stat(path)
        if st.st_size != size:
            raise RuntimeError(
                "managed body size changed before indexing: %s" % path)
        inode = st.st_ino
        now = time.time()
        with self.lock:
            self.db.execute(
                "INSERT INTO generations(gen_id, source, seq, path, state,"
                " inode, size, hash, verified, record_count, indexed_bytes,"
                " indexed_final, created_at, closed_at, kind, batch_no)"
                " VALUES (?,?,?, ?, 'closed', ?,?, ?, 0, 0, 0, 0, ?,?,"
                " 'managed', ?)",
                (gen_id, source, seq, path, inode, size, sha256,
                 now, now, batch_no))
        idx = 0
        start = 0
        chunk = []
        with open(path, "rb") as f:
            carry = b""
            while True:
                block = f.read(MANAGED_COPY_CHUNK)
                if not block:
                    break
                data = carry + block
                pos = 0
                while True:
                    nl = data.find(b"\n", pos)
                    if nl < 0:
                        carry = data[pos:]
                        break
                    chunk.append((idx, start + pos, start + nl + 1, 1))
                    idx += 1
                    pos = nl + 1
                    if len(chunk) >= MANAGED_INDEX_CHUNK:
                        self._insert_managed_records(gen_id, chunk,
                                                     start + pos, idx)
                        chunk = []
                start += len(data) - len(carry)
        if carry:
            # Should be impossible: upload validation requires a final LF.
            raise RuntimeError("managed body without final newline: %s" % path)
        if idx == 0:
            raise RuntimeError("managed body indexed no records: %s" % path)
        self._insert_managed_records(gen_id, chunk, size, idx)
        with self.lock:
            self.db.execute(
                "UPDATE generations SET indexed_bytes=?, record_count=?,"
                " indexed_final=1 WHERE gen_id=?", (size, idx, gen_id))
        return idx

    def _insert_managed_records(self, gen_id, recs, indexed_bytes, record_count):
        if not recs:
            return
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.executemany(
                    "INSERT INTO records(gen_id, idx, start, \"end\", complete)"
                    " VALUES (?,?,?,?,1)",
                    [(gen_id, i, s, e) for (i, s, e, _c) in recs])
                self.db.execute(
                    "UPDATE generations SET indexed_bytes=?, record_count=?"
                    " WHERE gen_id=?", (indexed_bytes, record_count, gen_id))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def _discard_managed_gen(self, gen_id, path):
        """Remove an invisible (never published) generation attempt."""
        with self.lock:
            self.db.execute("DELETE FROM records WHERE gen_id=?", (gen_id,))
            self.db.execute("DELETE FROM generations WHERE gen_id=? AND verified=0",
                            (gen_id,))
            self.db.execute(
                "UPDATE managed_batch_sources SET gen_id=NULL, seq=NULL"
                " WHERE gen_id=?", (gen_id,))
        self._safe_unlink(path)

    def _discard_managed_attempt(self, batch_no):
        """Discard every hidden generation a (failed/rolled-back) commit
        attempt created for the batch.  Consumed sequence numbers are never
        reused, matching the never-reuse identity rule."""
        with self.lock:
            rows = self.db.execute(
                "SELECT gen_id, path FROM generations WHERE kind='managed'"
                " AND batch_no=? AND verified=0", (batch_no,)).fetchall()
        for r in rows:
            self._discard_managed_gen(r["gen_id"], r["path"])

    @staticmethod
    def _safe_unlink(path):
        if not path:
            return
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            print("managed: could not remove %s: %r" % (path, exc), flush=True)

    def _managed_recover(self):
        """Crash recovery for managed batches.

        * interrupted uploads: drop temp files and re-open failed sources;
        * an interrupted commit leaves only HIDDEN generations (verified=0):
          the invisible attempt is rolled back while the staged bodies stay
          committable; a committed batch is therefore always all-or-nothing;
        * orphan staging/published files are removed;
        * published files of committed generations that vanished are marked
          lost (same semantics as file sources)."""
        with self.lock:
            staging = [dict(r) for r in self.db.execute(
                "SELECT * FROM managed_batch_sources").fetchall()]
            batches = {r["batch_no"]: dict(r) for r in self.db.execute(
                "SELECT * FROM managed_batches").fetchall()}
            hidden = [dict(r) for r in self.db.execute(
                "SELECT * FROM generations WHERE kind='managed' AND verified=0"
            ).fetchall()]
            published = [dict(r) for r in self.db.execute(
                "SELECT gen_id, path FROM generations WHERE kind='managed'"
            ).fetchall()]

        # 1. interrupted upload temp files
        for name in os.listdir(self.managed_staging_dir):
            if name.endswith(".tmp"):
                self._safe_unlink(os.path.join(self.managed_staging_dir, name))

        # 2. hidden (half-published) generations: nothing was visible, so the
        #    whole invisible attempt is discarded; the batch stays staging.
        for g in hidden:
            self._discard_managed_gen(g["gen_id"], g["path"])

        # 3. staging files vs. database rows
        referenced = set()
        for s in staging:
            b = batches.get(s["batch_no"])
            if s["staged_path"]:
                referenced.add(os.path.abspath(s["staged_path"]))
                if b is None or b["state"] != MANAGED_BATCH_STAGING:
                    # committed/aborted batches keep no staging bodies
                    self._safe_unlink(s["staged_path"])
                    continue
                if not os.path.exists(s["staged_path"]):
                    with self.lock:
                        self.db.execute(
                            "UPDATE managed_batch_sources SET upload_state='failed',"
                            " staged_path=NULL, uploaded_size=NULL,"
                            " uploaded_sha256=NULL WHERE batch_no=? AND source=?",
                            (s["batch_no"], s["source"]))
        for name in os.listdir(self.managed_staging_dir):
            p = os.path.abspath(os.path.join(self.managed_staging_dir, name))
            if p not in referenced:
                self._safe_unlink(p)

        # 4. orphan published files (no generation row)
        kept = {os.path.abspath(r["path"]) for r in published}
        for name in os.listdir(self.managed_pub_dir):
            p = os.path.abspath(os.path.join(self.managed_pub_dir, name))
            if p not in kept:
                self._safe_unlink(p)

        # 5. committed managed generations whose file is gone: mark lost
        for g in published:
            if not os.path.exists(g["path"]):
                with self.lock:
                    self.db.execute(
                        "UPDATE generations SET state='lost' WHERE gen_id=?",
                        (g["gen_id"],))

    def get_managed_batch(self, batch_no):
        with self.lock:
            batch = self.db.execute(
                "SELECT * FROM managed_batches WHERE batch_no=?",
                (batch_no,)).fetchone()
            if batch is None:
                raise HTTPException(404, "unknown batch")
            return self._batch_dict(dict(batch))

    def list_managed_batches(self, limit=100):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise HTTPException(400, "limit must be a positive integer")
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM managed_batches ORDER BY created_at DESC"
                " LIMIT ?", (min(limit, 1000),)).fetchall()
            return [self._batch_dict(dict(r)) for r in rows]

    def _batch_dict(self, batch):
        srcs = [dict(r) for r in self.db.execute(
            "SELECT batch_no, source, ordinal, size, sha256, upload_state,"
            " uploaded_size, uploaded_sha256, gen_id, seq"
            " FROM managed_batch_sources WHERE batch_no=? ORDER BY ordinal",
            (batch["batch_no"],)).fetchall()]
        sources = []
        uploaded = 0
        for s in srcs:
            if s["upload_state"] == MANAGED_UPLOAD_UPLOADED:
                uploaded += 1
            sources.append({
                "source": s["source"], "ordinal": s["ordinal"],
                "registered_size": s["size"], "registered_sha256": s["sha256"],
                "upload_state": s["upload_state"],
                "uploaded_size": s["uploaded_size"],
                "uploaded_sha256": s["uploaded_sha256"],
                "gen_id": s["gen_id"], "seq": s["seq"]})
        out = {
            "batch_no": batch["batch_no"],
            "state": batch["state"],
            "created_at": batch["created_at"],
            "updated_at": batch["updated_at"],
            "committed_at": batch["committed_at"],
            "aborted_at": batch["aborted_at"],
            "uploaded_sources": uploaded,
            "total_sources": len(srcs),
            "all_uploaded": uploaded == len(srcs) and len(srcs) > 0,
            "sources": sources,
        }
        if batch["result"]:
            out["result"] = json.loads(batch["result"])
        return out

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
            monitor_counts = {r["state"]: r["n"] for r in self.db.execute(
                "SELECT state, COUNT(*) AS n FROM monitor_rounds GROUP BY state"
            ).fetchall()}
            unacked = self.db.execute(
                "SELECT COUNT(*) AS n FROM monitor_alerts WHERE acked=0"
            ).fetchone()["n"]
            batch_counts = {r["state"]: r["n"] for r in self.db.execute(
                "SELECT state, COUNT(*) AS n FROM managed_batches GROUP BY state"
            ).fetchall()}
            staging_bytes = self.db.execute(
                "SELECT COALESCE(SUM(uploaded_size),0) AS t"
                " FROM managed_batch_sources"
                " JOIN managed_batches b ON b.batch_no = managed_batch_sources.batch_no"
                " WHERE b.state='staging'").fetchone()["t"]
        by_source = {}
        # Managed sources are known even before their first batch is committed.
        for name in self.managed_sources:
            by_source[name] = {"dir": None, "managed": True, "generations": []}
        for g in gens:
            src = by_source.setdefault(g["source"], {
                "dir": self.sources.get(g["source"]),
                "managed": g["kind"] == "managed", "generations": []})
            if "managed" not in src:
                src["managed"] = g["kind"] == "managed"
            src["generations"].append({
                "gen_id": g["gen_id"], "seq": g["seq"], "state": g["state"],
                "path": g["path"], "size": g["size"],
                "records": g["record_count"],
                "indexed_bytes": g["indexed_bytes"],
                "verified": bool(g["verified"]),
                "kind": g["kind"], "batch_no": g["batch_no"],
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
            "managed": {
                "sources": sorted(self.managed_sources),
                "batch_counts": batch_counts,
                "staging_bytes": staging_bytes,
            },
            "evidence": {
                "quota_bytes": self.get_evidence_quota(),
                "used_bytes": used_evidence,
                "ticket_counts": evidence_counts,
            },
            "monitor": {
                "round_counts": monitor_counts,
                "unacked_alerts": unacked,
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


class MonitorStartReq(BaseModel):
    round: str
    gateway: str
    backend: str
    timeout_ms: int


class MonitorAckReq(BaseModel):
    alert_ids: list[str]


class ManagedBodyReq(BaseModel):
    source: str
    size: int
    sha256: str


class ManagedRegisterReq(BaseModel):
    batch_no: str
    bodies: list[ManagedBodyReq]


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
        if not svc.known_source(source):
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
        if not svc.known_source(source):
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

    # ------------------------------------------------------------ monitoring

    @app.post("/monitors", status_code=201)
    def start_monitor(req: MonitorStartReq):
        info, created = svc.start_monitor_round(
            req.round, req.gateway, req.backend, req.timeout_ms)
        return JSONResponse(status_code=201 if created else 200, content=info)

    @app.get("/monitors/{round_no}")
    def monitor_status(round_no: str):
        return svc.get_monitor_round(round_no)

    @app.get("/monitor/alerts")
    def claim_alerts(round_no: str | None = None, limit: int = 100):
        return {"alerts": svc.claim_monitor_alerts(round_no, limit)}

    @app.post("/monitor/alerts/ack")
    def ack_alerts(req: MonitorAckReq):
        return {"alerts": svc.ack_monitor_alerts(req.alert_ids)}

    # ----------------------------------------------------- managed HTTP sources

    @app.post("/managed/batches", status_code=201)
    def register_managed_batch(req: ManagedRegisterReq):
        entries = [b.model_dump() for b in req.bodies]
        info, created = svc.register_managed_batch(req.batch_no, entries)
        return JSONResponse(status_code=201 if created else 200, content=info)

    @app.get("/managed/batches")
    def list_managed_batches(limit: int = 100):
        return {"batches": svc.list_managed_batches(limit)}

    @app.get("/managed/batches/{batch_no}")
    def get_managed_batch(batch_no: str):
        return svc.get_managed_batch(batch_no)

    @app.put("/managed/batches/{batch_no}/sources/{source}/body")
    async def upload_managed_body(batch_no: str, source: str, request: Request):
        # Reject a declared oversized body before consuming the stream; a
        # chunked body is caught by the streaming validator instead.
        declared = request.headers.get("content-length")
        if declared is not None:
            try:
                if int(declared) <= 0:
                    raise HTTPException(400, "body must be non-empty")
            except ValueError:
                raise HTTPException(400, "malformed content-length")
        q: "queue.Queue" = queue.Queue(maxsize=4)
        SENTINEL = object()

        async def pump():
            try:
                async for chunk in request.stream():
                    await asyncio.get_running_loop().run_in_executor(
                        None, q.put, chunk)
            except Exception as exc:  # client disconnect / transport error
                await asyncio.get_running_loop().run_in_executor(
                    None, q.put, exc)
                return
            await asyncio.get_running_loop().run_in_executor(
                None, q.put, SENTINEL)

        task = asyncio.create_task(pump())

        def chunks():
            while True:
                item = q.get()
                if item is SENTINEL:
                    return
                if isinstance(item, Exception):
                    raise HTTPException(400, "error reading request body: %r"
                                        % (item,))
                yield item

        try:
            info = await asyncio.to_thread(
                svc.upload_managed_body, batch_no, source, chunks())
        finally:
            task.cancel()
        return info

    @app.post("/managed/batches/{batch_no}/commit")
    def commit_managed_batch(batch_no: str):
        result, created = svc.commit_managed_batch(batch_no)
        return JSONResponse(status_code=201 if created else 200, content=result)

    @app.post("/managed/batches/{batch_no}/abort")
    def abort_managed_batch(batch_no: str):
        info, _aborted = svc.abort_managed_batch(batch_no)
        return info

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
    ap.add_argument("--managed-source", action="append", default=[],
                    metavar="NAME",
                    help="name of a managed log source written over HTTP in "
                         "batches (repeatable; the service configures the name)")
    ap.add_argument("--managed-dir", default=None,
                    help="directory for managed batch staging/published bodies "
                         "(default: <db dir>/managed)")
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

    managed_sources = [n.strip() for n in args.managed_source if n.strip()]
    svc = LogService(sources, args.db, scan_interval=args.scan_interval,
                     log_names=log_names,
                     evidence_dir=args.evidence_dir,
                     evidence_max_bytes=args.evidence_max_bytes,
                     evidence_chunk=args.evidence_chunk_bytes,
                     seal_ready_timeout=args.seal_ready_timeout,
                     managed_sources=managed_sources,
                     managed_dir=args.managed_dir)
    if args.retention_max_bytes is not None:
        svc.set_retention(args.retention_max_bytes)
    app = create_app(svc)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
