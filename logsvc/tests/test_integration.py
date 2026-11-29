"""End-to-end tests: real writer process + real uvicorn service + httpx.

Covers: half-line then rotation, multiple consecutive rotations, slow
consumer invalidation, disconnect mid-stream, restart of both processes,
real file deletion by retention (never deleting unclosed files), and
same-name file swap protection.
"""

import json
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WRITER = os.path.join(ROOT, "writer.py")
SERVICE = os.path.join(ROOT, "service.py")
PYTHON = sys.executable

SCAN = "0.1"          # service scan interval in tests
HTTP_TIMEOUT = httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0)


# ------------------------------------------------------------------ helpers

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_until(fn, timeout=10.0, interval=0.05, msg="condition not met"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError("%s (last=%r)" % (msg, last))


class WriterProc:
    def __init__(self, directory, name="app.log"):
        self.dir = directory
        self.name = name
        self.proc = subprocess.Popen(
            [PYTHON, WRITER, "--dir", directory, "--name", name],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            bufsize=1)
        ready = self.proc.stdout.readline().strip()
        assert ready.startswith("READY"), ready
        # READY gen=<gen_id> seq=<n>
        parts = dict(kv.split("=") for kv in ready.split()[1:])
        self.gen_id = parts["gen"]
        self.seq = int(parts["seq"])

    def cmd(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline().strip()
        assert resp == "OK", resp

    def write(self, text):
        self.cmd("write " + text)

    def writeline(self, text):
        self.cmd("writeline " + text)

    def rotate(self):
        self.cmd("rotate")

    def stop(self):
        if self.proc.poll() is None:
            self.cmd("quit")
            self.proc.wait(timeout=10)

    def is_running(self):
        return self.proc.poll() is None


class ServiceProc:
    def __init__(self, sources, db, port=None, extra=None):
        self.port = port or free_port()
        self.db = db
        cmd = [PYTHON, SERVICE, "--db", db, "--port", str(self.port),
               "--scan-interval", SCAN]
        for name, directory in sources.items():
            cmd += ["--source", "%s=%s" % (name, directory)]
        cmd += extra or []
        self.proc = subprocess.Popen(cmd)
        self.base = "http://127.0.0.1:%d" % self.port
        wait_until(self._up, timeout=15, msg="service did not start")

    def _up(self):
        try:
            r = httpx.get(self.base + "/status", timeout=1.0)
            return r.status_code == 200
        except Exception:
            return False

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=10)

    def client(self):
        return httpx.Client(base_url=self.base, timeout=HTTP_TIMEOUT)


@pytest.fixture
def env(tmp_path):
    """One writer + one service on a fresh log dir and fresh service DB."""
    logdir = str(tmp_path / "logs")
    os.makedirs(logdir)
    db = str(tmp_path / "svc.sqlite")
    writer = WriterProc(logdir)
    service = ServiceProc({"main": logdir}, db)
    env.writer = writer
    env.service = service
    env.logdir = logdir
    env.db = db
    yield env
    service.stop()
    writer.stop()


def gens(env, source="main"):
    return env.service.client().get("/status").json()["sources"][source]["generations"]


def get_gen(env, seq, source="main"):
    for g in gens(env, source):
        if g["seq"] == seq:
            return g
    return None


def subscribe(client, source="main", mode="earliest"):
    r = client.post("/sources/%s/subscribers" % source, json={"mode": mode})
    assert r.status_code == 201, r.text
    return r.json()


class LineReader:
    """Single-pass line iterator over a streaming response (httpx responses
    cannot be iterated twice), skipping heartbeat lines."""

    def __init__(self, resp):
        self.resp = resp
        self.lines = resp.iter_lines()

    def records(self, n, timeout=15.0):
        out = []
        deadline = time.monotonic() + timeout
        for line in self.lines:
            if time.monotonic() > deadline:
                raise AssertionError("timed out waiting for %d records, got %d"
                                     % (n, len(out)))
            if not line or line.startswith(":"):
                continue
            out.append(json.loads(line))
            if len(out) == n:
                return out
        raise AssertionError("stream closed after %d/%d records" % (len(out), n))

    def expect_no_record(self, duration=1.5):
        deadline = time.monotonic() + duration
        for line in self.lines:
            if time.monotonic() > deadline:
                return
            if not line or line.startswith(":"):
                continue
            raise AssertionError("unexpected record: %s" % line)


# --------------------------------------------------------------------- tests

def test_half_line_then_rotation(env):
    """A half-written line is held back; after rotation the old file's tail
    is delivered as ONE incomplete record, once the close proof exists."""
    w = env.writer
    w.writeline("first")
    w.write("partial-tail")          # no newline: not yet a record

    wait_until(lambda: get_gen(env, 0) and get_gen(env, 0)["records"] == 1,
               msg="complete line not indexed")

    client = env.service.client()
    sub = subscribe(client)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        assert resp.status_code == 200
        recs = reader.records(1)
        assert recs[0]["data"] == "first"
        assert recs[0]["incomplete"] is False
        assert (recs[0]["start"], recs[0]["end"]) == (0, len("first\n"))

        # the half line must NOT be delivered while its generation is open
        reader.expect_no_record(duration=1.5)

        # rotate: old handle closes, tail becomes deliverable as incomplete
        w.rotate()
        recs = reader.records(1)
        tail = recs[0]
        assert tail["data"] == "partial-tail"
        assert tail["incomplete"] is True
        assert tail["seq"] == 0
        assert (tail["start"], tail["end"]) == (len("first\n"),
                                                len("first\n") + len("partial-tail"))

        # the stream follows into the new generation
        w.writeline("second-gen")
        recs = reader.records(1)
        assert recs[0]["data"] == "second-gen"
        assert recs[0]["seq"] == 1
        assert recs[0]["incomplete"] is False


def test_multiple_consecutive_rotations_order(env):
    """Delivery order: generation seq, then byte position inside a
    generation; old generations are fully delivered before newer ones."""
    w = env.writer
    w.writeline("a0")
    w.writeline("a1")
    w.rotate()
    w.writeline("b0")
    w.rotate()
    w.writeline("c0")
    w.writeline("c1")

    wait_until(lambda: len(gens(env)) == 3 and get_gen(env, 1)["state"] == "closed",
               msg="rotations not observed")

    client = env.service.client()
    sub = subscribe(client)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(5)

    assert [r["data"] for r in recs] == ["a0", "a1", "b0", "c0", "c1"]
    assert [r["seq"] for r in recs] == [0, 0, 1, 2, 2]
    # byte ranges restart per generation and are contiguous within one
    assert [(r["start"], r["end"]) for r in recs] == [
        (0, 3), (3, 6), (0, 3), (0, 3), (3, 6)]
    # each generation has a distinct, stable identity
    ids = {r["seq"]: r["gen_id"] for r in recs}
    assert len(set(ids.values())) == 3
    status_ids = {g["seq"]: g["gen_id"] for g in gens(env)}
    assert ids == status_ids


def test_slow_consumer_invalidation(env):
    """A slow subscriber blocks reclamation; after explicit invalidation its
    old cursor answers progress_lost + earliest generation, and retention
    really deletes the files."""
    w = env.writer
    for i in range(3):
        w.writeline("x%d" % i)
    w.rotate()
    w.writeline("y0")
    w.rotate()
    w.writeline("z0")               # gen 2, still open

    wait_until(lambda: len(gens(env)) == 3 and get_gen(env, 2)["records"] == 1,
               msg="setup not indexed")

    client = env.service.client()
    fast = subscribe(client)
    slow = subscribe(client)

    # fast consumer reads everything and acknowledges to the very end
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": fast["sub_id"],
                               "cursor": fast["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(5)
    r = client.post("/subscribers/%s/ack" % fast["sub_id"],
                    json={"cursor": recs[-1]["cursor"]})
    assert r.status_code == 200, r.text

    gen0_path = get_gen(env, 0)["path"]
    gen1_path = get_gen(env, 1)["path"]
    gen2_path = get_gen(env, 2)["path"]

    # retention pressure: keep essentially nothing
    r = client.put("/admin/retention", json={"max_bytes": 0})
    assert r.status_code == 200
    r = client.post("/admin/reclaim")
    # slow subscriber still pins generations 0 and 1: nothing may be deleted
    assert r.json()["deleted"] == []
    assert os.path.exists(gen0_path) and os.path.exists(gen1_path)

    # explicit invalidation of the slow subscriber
    r = client.post("/subscribers/%s/invalidate" % slow["sub_id"])
    assert r.json()["invalidated"] is True

    # ack racing AFTER the invalidation loses deterministically
    r = client.post("/subscribers/%s/ack" % slow["sub_id"],
                    json={"cursor": slow["cursor"]})
    assert r.status_code == 410
    assert r.json()["detail"]["error"] == "progress_lost"

    # now reclamation deletes the real files of generations 0 and 1 ...
    # (the service's scanner also reclaims continuously once unblocked)
    client.post("/admin/reclaim")
    wait_until(lambda: get_gen(env, 0)["state"] == "deleted"
               and get_gen(env, 1)["state"] == "deleted",
               msg="generations not reclaimed")
    assert not os.path.exists(gen0_path), "gen0 file must really be deleted"
    assert not os.path.exists(gen1_path), "gen1 file must really be deleted"
    # ... but never the file the writer has not closed yet
    assert os.path.exists(gen2_path), "open generation must never be deleted"
    assert get_gen(env, 2)["state"] == "open"

    # the invalidated subscriber's old cursor: progress_lost, not silent jump
    r = client.get("/sources/main/stream",
                   params={"sub_id": slow["sub_id"], "cursor": slow["cursor"]})
    assert r.status_code == 410
    detail = r.json()["detail"]
    assert detail["error"] == "progress_lost"
    assert detail["earliest_available"]["seq"] == 2

    # the fast subscriber is unaffected and keeps following new records
    w.writeline("z1")
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": fast["sub_id"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(1)
        assert recs[0]["data"] == "z1"


def test_disconnect_mid_stream_resume(env):
    """A dropped HTTP response loses nothing: reconnect with the last
    cursor; unacked records may repeat but are never lost."""
    w = env.writer
    for i in range(5):
        w.writeline("m%d" % i)
    wait_until(lambda: get_gen(env, 0) and get_gen(env, 0)["records"] == 5,
               msg="records not indexed")

    client = env.service.client()
    sub = subscribe(client)

    # read two records, then drop the response mid-stream
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        first = reader.records(2)
    assert [r["data"] for r in first] == ["m0", "m1"]
    cursor_after_m1 = first[-1]["cursor"]

    # server notices the disconnect and releases the generation
    wait_until(lambda: get_gen(env, 0)["readers"] == 0,
               msg="reader not released after disconnect")

    # reconnect with the last received cursor: continues exactly at m2
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": cursor_after_m1}) as resp:
        reader = LineReader(resp)
        rest = reader.records(3)
    assert [r["data"] for r in rest] == ["m2", "m3", "m4"]

    # reconnect with the ORIGINAL cursor: unacked records repeat (allowed)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        replay = reader.records(5)
    assert [r["data"] for r in replay] == ["m0", "m1", "m2", "m3", "m4"]

    # ack up to m1, then reconnect WITHOUT a cursor: resumes from ack
    r = client.post("/subscribers/%s/ack" % sub["sub_id"],
                    json={"cursor": cursor_after_m1})
    assert r.status_code == 200
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"]}) as resp:
        reader = LineReader(resp)
        after_ack = reader.records(1)
    assert after_ack[0]["data"] == "m2"


def test_restart_both_processes(env):
    """Restarting writer and service keeps identities and progress: the
    writer resumes the same generation (registry + inode, not file name),
    the service re-verifies files and serves remaining records in order."""
    w = env.writer
    w.writeline("r1")
    w.writeline("r2")
    w.writeline("r3")
    w.rotate()
    w.writeline("r4")
    w.writeline("r5")

    wait_until(lambda: len(gens(env)) == 2 and get_gen(env, 1)["records"] == 2,
               msg="setup not indexed")
    gen0_id = get_gen(env, 0)["gen_id"]
    gen1_id = get_gen(env, 1)["gen_id"]

    client = env.service.client()
    sub = subscribe(client)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        two = reader.records(2)
    r = client.post("/subscribers/%s/ack" % sub["sub_id"],
                    json={"cursor": two[-1]["cursor"]})
    assert r.status_code == 200

    # stop BOTH processes
    env.service.stop()
    w.stop()
    assert not w.is_running()

    # restart writer: must resume generation 1 (same gen_id), not start over
    w2 = WriterProc(env.logdir)
    assert w2.gen_id == gen1_id, "writer must resume the open generation"
    env.writer = w2

    # restart service on the same DB
    env.service = ServiceProc({"main": env.logdir}, env.db)
    wait_until(lambda: len(gens(env)) == 2
               and all(g["verified"] for g in gens(env)),
               msg="service did not re-verify generations after restart")
    assert get_gen(env, 0)["gen_id"] == gen0_id
    assert get_gen(env, 1)["gen_id"] == gen1_id

    # writer appends to the resumed generation
    w2.writeline("r6")

    # subscriber reconnects with its pre-restart ack cursor: r3..r6 in order
    client = env.service.client()
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(4)
    assert [r["data"] for r in recs] == ["r3", "r4", "r5", "r6"]
    assert [r["seq"] for r in recs] == [0, 1, 1, 1]
    assert recs[0]["gen_id"] == gen0_id
    assert all(r["gen_id"] == gen1_id for r in recs[1:])


def test_retention_deletes_files_but_never_open_generation(env):
    """Capacity reclamation removes real files (not just DB rows) once all
    valid subscribers acked past them, and never touches the file the
    writer still has open."""
    w = env.writer
    w.writeline("g0a")
    w.writeline("g0b")
    w.rotate()
    w.writeline("g1a")
    w.rotate()
    w.writeline("g2a")              # open generation

    wait_until(lambda: len(gens(env)) == 3 and get_gen(env, 2)["records"] == 1,
               msg="setup not indexed")

    client = env.service.client()
    sub = subscribe(client)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(4)
    client.post("/subscribers/%s/ack" % sub["sub_id"],
                json={"cursor": recs[-1]["cursor"]})

    paths = {g["seq"]: g["path"] for g in gens(env)}
    open_size = get_gen(env, 2)["size"]

    # keep only roughly the open generation's worth of bytes
    client.put("/admin/retention", json={"max_bytes": open_size})
    client.post("/admin/reclaim")
    wait_until(lambda: get_gen(env, 0)["state"] == "deleted"
               and get_gen(env, 1)["state"] == "deleted",
               msg="closed generations not reclaimed")

    assert not os.path.exists(paths[0])
    assert not os.path.exists(paths[1])
    assert os.path.exists(paths[2]), "open generation file must survive"
    status = client.get("/status").json()
    assert status["retention"]["total_bytes"] == open_size

    # tighten retention to zero: the open file STILL must not be deleted
    client.put("/admin/retention", json={"max_bytes": 0})
    report = client.post("/admin/reclaim").json()
    assert report["deleted"] == []
    assert report["blocked"] is True
    assert os.path.exists(paths[2])
    assert get_gen(env, 2)["state"] == "open"

    # a new subscriber from 'earliest' sees only what is actually retained
    sub2 = subscribe(client)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub2["sub_id"],
                               "cursor": sub2["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(1)
    assert recs[0]["data"] == "g2a"
    assert recs[0]["seq"] == 2


def test_same_name_swap_is_not_served(env):
    """If a closed generation file is replaced by same-name different
    content, the service must refuse to serve it (hash/size proof fails)
    instead of silently serving swapped data."""
    w = env.writer
    w.writeline("t1")               # "t1\n" == 3 bytes
    w.rotate()
    w.writeline("u1")

    wait_until(lambda: len(gens(env)) == 2 and get_gen(env, 0)["state"] == "closed",
               msg="rotation not observed")
    client = env.service.client()
    sub = subscribe(client)         # cursor points into generation 0

    # tamper: overwrite the rotated file in place, same length, new content
    gen0_path = get_gen(env, 0)["path"]
    with open(gen0_path, "w") as f:
        f.write("XX\n")

    # restart the service so it must re-verify file attribution
    env.service.stop()
    env.service = ServiceProc({"main": env.logdir}, env.db)
    client = env.service.client()

    wait_until(lambda: get_gen(env, 0)["state"] == "lost",
               msg="tampered generation not detected")

    r = client.get("/sources/main/stream",
                   params={"sub_id": sub["sub_id"], "cursor": sub["cursor"]})
    assert r.status_code == 410
    assert r.json()["detail"]["error"] == "progress_lost"
    assert r.json()["detail"]["earliest_available"]["seq"] == 1

    # generation 1 is intact and still served
    sub2 = subscribe(client)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub2["sub_id"],
                               "cursor": sub2["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(1)
    assert recs[0]["data"] == "u1"
    assert recs[0]["seq"] == 1


def test_subscribe_tail_vs_earliest(env):
    """A new subscriber chooses its start: 'tail' sees only records written
    after subscription, 'earliest' sees everything retained."""
    w = env.writer
    w.writeline("old1")
    w.writeline("old2")
    wait_until(lambda: get_gen(env, 0) and get_gen(env, 0)["records"] == 2,
               msg="backlog not indexed")

    client = env.service.client()
    tail = subscribe(client, mode="tail")
    early = subscribe(client, mode="earliest")

    w.writeline("new1")

    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": tail["sub_id"],
                               "cursor": tail["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(1)
        assert [r["data"] for r in recs] == ["new1"]

    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": early["sub_id"],
                               "cursor": early["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(3)
        assert [r["data"] for r in recs] == ["old1", "old2", "new1"]


def test_multibyte_record_split_across_writes(env):
    """A record may be written in several pieces, even splitting a
    multi-byte UTF-8 character; it is delivered once, reassembled."""
    w = env.writer
    w.cmd("writehex e4b8")          # first two bytes of '中' (e4 b8 ad)
    w.cmd("writehex ad")            # final byte, still no newline
    wait_until(lambda: get_gen(env, 0) is not None, msg="gen missing")
    time.sleep(0.5)
    assert get_gen(env, 0)["records"] == 0, "partial record must not be indexed"
    w.cmd("writehex 0a")            # newline completes the record

    wait_until(lambda: get_gen(env, 0)["records"] == 1,
               msg="split record not indexed")
    client = env.service.client()
    sub = subscribe(client)
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(1)
    assert recs[0]["data"] == "中"
    assert recs[0]["incomplete"] is False
    assert (recs[0]["start"], recs[0]["end"]) == (0, 4)
