#!/usr/bin/env python3
"""Independent log-writer process.

Writes UTF-8 line records to ONE fixed file name inside a configured
directory.  A record may be written in several pieces; only bytes up to and
including a newline form a complete record.

Rotation is rename-then-recreate: the current file is renamed to a unique
generation name, the old handle is closed, a close proof (final size +
SHA-256) is published into the registry, and a fresh file is created under
the fixed name.  In-place truncation is never used.

The process is driven by simple stdin commands so tests and operators can
control it precisely (one command per line):

    write <text>      write text as-is (no newline appended)
    writeline <text>  write text plus a trailing newline
    writehex <hex>    write raw bytes (e.g. split a multi-byte UTF-8 char)
    rotate            rename current file, close it, publish proof, create new
    sleep <seconds>   pause
    marker <round>    write a monitoring start marker for the round
    watermark <round> <ms>
                      write a monitoring watermark (event time >= ms seen)
    quit              flush, close handle and exit (generation stays 'open'
                      in the registry and is resumed on next start)

It prints "READY ..." once started and "OK" after every command.
"""

import argparse
import hashlib
import json
import os
import sys
import time
import uuid

import registry


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


class LogWriter:
    def __init__(self, directory, name):
        self.dir = os.path.abspath(directory)
        os.makedirs(self.dir, exist_ok=True)
        self.name = name
        self.conn = registry.connect(self.dir)
        self.gen = None   # current open generation (registry row as dict)
        self.fd = None    # current open file handle
        self._resume_or_create()

    # -- generation lifecycle ------------------------------------------------

    def _resume_or_create(self):
        row = registry.get_open_generation(self.conn, self.name)
        if row is not None:
            path = os.path.join(self.dir, row["path"])
            try:
                st = os.stat(path)
            except FileNotFoundError:
                st = None
            if st is not None and st.st_ino == row["inode"]:
                # Verify actual file ownership before appending: the registry
                # says this exact inode is our open generation.
                self.fd = open(path, "ab")
                self.gen = dict(row)
                return
            # File vanished or was replaced while we were down: close the
            # generation out without a proof; never append to a stranger file.
            registry.mark_closed_unverifiable(self.conn, row["gen_id"])
        self._create_new_generation()

    def _create_new_generation(self):
        path = os.path.join(self.dir, self.name)
        if os.path.exists(path):
            # A file under our fixed name that the registry does not own:
            # never append to it, move it aside.
            aside = "%s.foreign.%d" % (path, time.time() * 1000)
            os.rename(path, aside)
            print("WARN moved unowned file aside: %s" % aside, flush=True)
        self.fd = open(path, "xb")
        inode = os.fstat(self.fd.fileno()).st_ino
        gen_id = uuid.uuid4().hex
        seq = registry.create_generation(self.conn, gen_id, self.name,
                                         self.name, inode)
        self.gen = {"gen_id": gen_id, "seq": seq, "path": self.name,
                    "inode": inode}

    def rotate(self):
        old = self.gen
        rotated_name = "%s.%06d.%s" % (self.name, old["seq"], old["gen_id"][:8])
        old_path = os.path.join(self.dir, self.name)
        rotated_path = os.path.join(self.dir, rotated_name)

        self.fd.flush()
        os.rename(old_path, rotated_path)   # 1. rename old file
        self.fd.close()                     # 2. old write handle closed
        self.fd = None

        # 3. close proof: computed only after the handle is closed
        final_size = os.stat(rotated_path).st_size
        final_hash = sha256_file(rotated_path)

        # 4. create the replacement file under the fixed name
        new_gen_id = uuid.uuid4().hex
        new_fd = open(os.path.join(self.dir, self.name), "xb")
        new_inode = os.fstat(new_fd.fileno()).st_ino

        # 5. atomically publish close(old) + create(new)
        new_seq = registry.rotate_txn(
            self.conn, old["gen_id"], rotated_name, final_size, final_hash,
            new_gen_id, self.name, self.name, new_inode)

        self.fd = new_fd
        self.gen = {"gen_id": new_gen_id, "seq": new_seq, "path": self.name,
                    "inode": new_inode}

    # -- writing ---------------------------------------------------------------

    def write(self, data: bytes):
        self.fd.write(data)
        self.fd.flush()

    # -- monitoring protocol helpers -------------------------------------------
    #
    # These just emit the documented protocol records; the service owns all
    # interpretation.  They exist so operators and tests can drive the
    # protocol without hand-building JSON.  Other JSON shapes (request starts
    # and ends) are written with ``writeline``.

    def write_marker(self, round_no):
        self.write((json.dumps({"round": round_no, "kind": "round_start"},
                               separators=(",", ":")) + "\n").encode())

    def write_watermark(self, round_no, watermark):
        self.write((json.dumps({"round": round_no, "kind": "watermark",
                                "watermark": int(watermark)},
                               separators=(",", ":")) + "\n").encode())

    def close(self):
        if self.fd is not None:
            self.fd.flush()
            self.fd.close()
            self.fd = None
        self.conn.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="independent log writer process")
    ap.add_argument("--dir", required=True, help="log directory to monitor")
    ap.add_argument("--name", required=True, help="fixed log file name")
    args = ap.parse_args(argv)

    writer = LogWriter(args.dir, args.name)
    print("READY gen=%s seq=%d" % (writer.gen["gen_id"], writer.gen["seq"]),
          flush=True)
    try:
        for line in sys.stdin:
            parts = line.rstrip("\n").split(" ", 1)
            cmd = parts[0]
            arg = parts[1] if len(parts) > 1 else ""
            if cmd == "write":
                writer.write(arg.encode("utf-8"))
            elif cmd == "writeline":
                writer.write(arg.encode("utf-8") + b"\n")
            elif cmd == "writehex":
                writer.write(bytes.fromhex(arg))
            elif cmd == "rotate":
                writer.rotate()
            elif cmd == "marker":
                writer.write_marker(arg.strip())
            elif cmd == "watermark":
                round_no, _, wm = arg.strip().partition(" ")
                writer.write_watermark(round_no, int(wm))
            elif cmd == "sleep":
                time.sleep(float(arg))
            elif cmd == "quit":
                print("OK", flush=True)
                break
            elif cmd:
                print("ERR unknown command: %s" % cmd, flush=True)
                continue
            print("OK", flush=True)
    finally:
        writer.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
