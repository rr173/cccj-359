"""Writer-side generation registry, shared with the log-following service.

The registry lives inside the monitored log directory (``registry.sqlite``)
and is written ONLY by the writer process.  It is the authoritative source of:

  * generation identity  -- a random, never-reused ``gen_id`` (uuid4 hex) plus
    a monotonically increasing per-log ``seq`` taken from a persistent counter
    (so sequence numbers are never reused even after files are deleted);
  * the current path of every generation's file;
  * close proofs -- after the writer closes the old file handle it records
    ``state='closed'`` together with the final size and the SHA-256 of the
    whole file content.

The service must never treat a file name, mtime or a coincidentally equal
inode as a permanent identity: it always resolves a generation through this
registry and re-verifies the on-disk file against the recorded inode/size/hash.
"""

import os
import sqlite3
import time

REGISTRY_NAME = "registry.sqlite"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS generations (
    gen_id     TEXT PRIMARY KEY,          -- uuid4 hex, never reused
    seq        INTEGER NOT NULL,          -- monotonic per log name, never reused
    log_name   TEXT NOT NULL,             -- the single fixed monitored file name
    path       TEXT NOT NULL,             -- path relative to the log directory
    state      TEXT NOT NULL,             -- 'open' | 'closed'
    inode      INTEGER,
    created_at REAL NOT NULL,
    closed_at  REAL,
    final_size INTEGER,                   -- close proof: size when handle closed
    final_hash TEXT                       -- close proof: sha256 of full content
);
"""


def connect(dir_path):
    """Open (creating if needed) the registry inside ``dir_path``."""
    conn = sqlite3.connect(
        os.path.join(dir_path, REGISTRY_NAME), timeout=30, isolation_level=None
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(SCHEMA)
    return conn


def connect_reader(dir_path):
    """Open the registry read-only-ish (no DDL); for the service's polling."""
    conn = sqlite3.connect(
        os.path.join(dir_path, REGISTRY_NAME), timeout=30, isolation_level=None
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def _next_seq(conn):
    row = conn.execute("SELECT value FROM meta WHERE key='next_seq'").fetchone()
    seq = int(row["value"]) if row else 0
    conn.execute(
        "INSERT INTO meta(key, value) VALUES('next_seq', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(seq + 1),),
    )
    return seq


def get_open_generation(conn, log_name):
    return conn.execute(
        "SELECT * FROM generations WHERE log_name=? AND state='open' "
        "ORDER BY seq DESC LIMIT 1",
        (log_name,),
    ).fetchone()


def create_generation(conn, gen_id, log_name, path, inode):
    """Insert a brand-new open generation; returns its seq.  One transaction."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        seq = _next_seq(conn)
        conn.execute(
            "INSERT INTO generations(gen_id, seq, log_name, path, state, inode,"
            " created_at) VALUES (?,?,?,?, 'open', ?, ?)",
            (gen_id, seq, log_name, path, inode, time.time()),
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return seq


def rotate_txn(conn, old_gen_id, rotated_path, final_size, final_hash,
               new_gen_id, log_name, new_path, new_inode):
    """Atomically publish the close proof of the old generation and the
    creation of its successor.  Returns the new generation's seq.

    Must be called only AFTER the old file handle has been closed: the
    ``state='closed'`` row is the service's proof that no more writes can
    arrive and that the incomplete tail line is final.
    """
    now = time.time()
    conn.execute("BEGIN IMMEDIATE")
    try:
        seq = _next_seq(conn)
        conn.execute(
            "UPDATE generations SET path=?, state='closed', closed_at=?,"
            " final_size=?, final_hash=? WHERE gen_id=?",
            (rotated_path, now, final_size, final_hash, old_gen_id),
        )
        conn.execute(
            "INSERT INTO generations(gen_id, seq, log_name, path, state, inode,"
            " created_at) VALUES (?,?,?,?, 'open', ?, ?)",
            (new_gen_id, seq, log_name, new_path, new_inode, now),
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return seq


def mark_closed_unverifiable(conn, gen_id):
    """Close out a generation whose file vanished/was replaced while the
    writer was down: no close proof can be produced, so size/hash stay NULL
    and the service will refuse to serve data from it."""
    conn.execute(
        "UPDATE generations SET state='closed', closed_at=? WHERE gen_id=?",
        (time.time(), gen_id),
    )
