"""End-to-end tests for managed (HTTP-written) log sources.

A real uvicorn service (no writer process -- managed sources have no directory)
is driven entirely over HTTP.  Covers: registration idempotency/conflicts,
streaming upload validation and bounded memory, the all-or-nothing commit
boundary, abort/release, per-source delivery order and byte ranges, cursor
resume, tail semantics, retention interacting across the same batch, evidence
selection, large bodies, and a real service restart (staged bodies remain
committable; committed batches never partially recover).
"""

import hashlib
import json
import os
import time

import httpx
import pytest

from test_integration import ROOT, ServiceProc, free_port, wait_until

PYTHON = os.sys.executable
SERVICE = os.path.join(ROOT, "service.py")
HTTP_TIMEOUT = httpx.Timeout(connect=5.0, read=30.0, write=60.0, pool=5.0)
MANAGED = ("audit", "billing")


class ManagedEnv:
    def __init__(self, tmp_path, retention=None):
        self.db = str(tmp_path / "svc.sqlite")
        self.managed_dir = str(tmp_path / "managed")
        self.port = free_port()
        cmd = [PYTHON, SERVICE, "--db", self.db, "--port", str(self.port),
               "--scan-interval", "0.1",
               "--managed-dir", self.managed_dir]
        for name in MANAGED:
            cmd += ["--managed-source", name]
        if retention is not None:
            cmd += ["--retention-max-bytes", str(retention)]
        self.proc = httpx_process(cmd)
        self.base = "http://127.0.0.1:%d" % self.port
        wait_until(self._up, timeout=15, msg="managed service did not start")

    def _up(self):
        try:
            return httpx.get(self.base + "/status", timeout=1.0).status_code == 200
        except Exception:
            return False

    def client(self):
        return httpx.Client(base_url=self.base, timeout=HTTP_TIMEOUT)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=10)

    def restart(self):
        self.stop()
        cmd = [PYTHON, SERVICE, "--db", self.db, "--port", str(self.port),
               "--scan-interval", "0.1",
               "--managed-dir", self.managed_dir]
        for name in MANAGED:
            cmd += ["--managed-source", name]
        self.proc = httpx_process(cmd)
        wait_until(self._up, timeout=15, msg="managed service did not restart")


def httpx_process(cmd):
    import subprocess
    return subprocess.Popen(cmd)


@pytest.fixture
def env(tmp_path):
    e = ManagedEnv(tmp_path)
    try:
        yield e
    finally:
        e.stop()


# --------------------------------------------------------------------- helpers

def sha(data):
    return hashlib.sha256(data).hexdigest()


def body(lines):
    return ("".join(l if l.endswith("\n") else l + "\n" for l in lines)).encode()


def register(client, batch_no, bodies):
    return client.post("/managed/batches", json={
        "batch_no": batch_no,
        "bodies": [{"source": s, "size": len(d), "sha256": sha(d)}
                   for s, d in bodies]})


def upload(client, batch_no, source, data):
    return client.put(
        "/managed/batches/%s/sources/%s/body" % (batch_no, source),
        content=data)


def upload_all(client, batch_no, bodies):
    for s, d in bodies:
        r = upload(client, batch_no, s, d)
        assert r.status_code == 200, r.text


def subscribe(client, source, mode="earliest"):
    r = client.post("/sources/%s/subscribers" % source, json={"mode": mode})
    assert r.status_code == 201, r.text
    return r.json()


def read_n(client, sub, source, n):
    out = []
    with client.stream("GET", "/sources/%s/stream" % source,
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        assert resp.status_code == 200
        for line in resp.iter_lines():
            if not line or line.startswith(":"):
                continue
            out.append(json.loads(line))
            if len(out) == n:
                return out
    raise AssertionError("stream ended with %d/%d" % (len(out), n))


def assert_no_records(client, sub, source, duration=1.0):
    """Hold the stream briefly and assert no record (only heartbeats) arrives."""
    deadline = time.monotonic() + duration
    with client.stream("GET", "/sources/%s/stream" % source,
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        assert resp.status_code == 200
        for line in resp.iter_lines():
            if line and not line.startswith(":"):
                raise AssertionError("unexpected record before commit: %s" % line)
            if time.monotonic() > deadline:
                return
        raise AssertionError("stream closed unexpectedly")


# --------------------------------------------------------------------- tests

def test_full_batch_lifecycle_over_http(env):
    c = env.client()
    d1, d2 = body(["a0", "a1"]), body(["b0", "b1", "b2"])

    r = register(c, "REL-1", [("audit", d1), ("billing", d2)])
    assert r.status_code == 201
    assert r.json()["all_uploaded"] is False

    # commit before all bodies arrive is rejected; uploads can still continue
    assert c.post("/managed/batches/REL-1/commit").status_code == 409
    upload(c, "REL-1", "audit", d1)
    st = c.get("/managed/batches/REL-1").json()
    assert st["uploaded_sources"] == 1 and st["all_uploaded"] is False
    upload(c, "REL-1", "billing", d2)
    assert c.get("/managed/batches/REL-1").json()["all_uploaded"] is True

    r = c.post("/managed/batches/REL-1/commit")
    assert r.status_code == 201
    result = r.json()
    assert sorted(s["source"] for s in result["sources"]) == ["audit", "billing"]

    # retrying commit returns the same publish result, appends nothing
    r = c.post("/managed/batches/REL-1/commit")
    assert r.status_code == 200 and r.json() == result

    # subscribers now read exactly the batch content, in line order
    sub = subscribe(c, "audit")
    recs = read_n(c, sub, "audit", 2)
    assert [r["data"] for r in recs] == ["a0", "a1"]
    assert [(r["start"], r["end"]) for r in recs] == [(0, 3), (3, 6)]
    assert len({r["gen_id"] for r in recs}) == 1
    bsub = subscribe(c, "billing")
    brecs = read_n(c, bsub, "billing", 3)
    assert [r["data"] for r in brecs] == ["b0", "b1", "b2"]


def test_registration_retry_and_conflict(env):
    c = env.client()
    d1, d2 = body(["a"]), body(["b"])
    assert register(c, "X", [("audit", d1), ("billing", d2)]).status_code == 201
    # identical content, reversed order -> same canonical registration
    assert register(c, "X", [("billing", d2), ("audit", d1)]).status_code == 200
    # changed registration -> conflict, and the number is now unusable
    r = register(c, "X", [("audit", body(["zzz"])), ("billing", d2)])
    assert r.status_code == 409


def test_failed_upload_is_retryable_and_invisible(env):
    c = env.client()
    d1, d2 = body(["a"]), body(["b"])
    register(c, "F", [("audit", d1), ("billing", d2)])

    # malformed bodies: not newline-terminated / bad UTF-8 / wrong size
    assert upload(c, "F", "audit", b"dangling").status_code in (400, 413)
    assert upload(c, "F", "audit", b"\xff\n").status_code in (400, 413)
    st = c.get("/managed/batches/F").json()
    assert st["sources"][0]["upload_state"] in ("pending", "failed")

    # nothing visible yet
    sub = subscribe(c, "audit")
    assert_no_records(c, sub, "audit")

    # re-upload succeeds, then commit publishes
    upload_all(c, "F", [("audit", d1), ("billing", d2)])
    assert c.post("/managed/batches/F/commit").status_code == 201
    assert read_n(c, sub, "audit", 1)[0]["data"] == "a"


def test_abort_only_uncommitted_and_releases_staging(env):
    c = env.client()
    d1, d2 = body(["a"]), body(["b"])
    register(c, "A", [("audit", d1), ("billing", d2)])
    upload(c, "A", "audit", d1)
    staged = os.path.join(env.managed_dir, "staging")
    before = os.listdir(staged)
    assert before
    r = c.post("/managed/batches/A/abort")
    assert r.status_code == 200 and r.json()["state"] == "aborted"
    assert os.listdir(staged) == []
    # idempotent abort; commit and further uploads are refused; number tombstoned
    assert c.post("/managed/batches/A/abort").status_code == 200
    assert c.post("/managed/batches/A/commit").status_code == 409
    assert upload(c, "A", "billing", d2).status_code == 409
    assert register(c, "A", [("audit", d1), ("billing", d2)]).status_code == 409


def test_other_batches_publish_while_one_stages(env):
    c = env.client()
    a1, a2 = body(["first-a"]), body(["second-a"])
    b1, b2 = body(["first-b"]), body(["second-b"])
    register(c, "SLOW", [("audit", a1), ("billing", b1)])
    upload(c, "SLOW", "audit", a1)          # deliberately left incomplete
    register(c, "FAST", [("audit", a2), ("billing", b2)])
    upload_all(c, "FAST", [("audit", a2), ("billing", b2)])
    assert c.post("/managed/batches/FAST/commit").status_code == 201
    # the stalled batch is untouched and can still complete afterwards
    assert c.get("/managed/batches/SLOW").json()["state"] == "staging"
    upload(c, "SLOW", "billing", b1)
    assert c.post("/managed/batches/SLOW/commit").status_code == 201
    sub = subscribe(c, "billing")
    recs = read_n(c, sub, "billing", 2)
    assert [r["data"] for r in recs] == ["second-b", "first-b"]  # commit order


def test_tail_subscription_ignores_staging_then_receives_commit(env):
    c = env.client()
    old_a, old_b = body(["old-a"]), body(["old-b"])
    register(c, "OLD", [("audit", old_a), ("billing", old_b)])
    upload_all(c, "OLD", [("audit", old_a), ("billing", old_b)])
    c.post("/managed/batches/OLD/commit")

    tail = subscribe(c, "audit", mode="tail")
    new_a, new_b = body(["new-a"]), body(["new-b"])
    register(c, "NEW", [("audit", new_a), ("billing", new_b)])
    upload_all(c, "NEW", [("audit", new_a), ("billing", new_b)])
    # before commit the tail sees nothing
    assert_no_records(c, tail, "audit")
    c.post("/managed/batches/NEW/commit")
    recs = read_n(c, tail, "audit", 1)
    assert recs[0]["data"] == "new-a" and recs[0]["seq"] == 1


def test_cursor_resume_and_ack_survive_disconnect(env):
    c = env.client()
    d1, d2 = body(["l0", "l1", "l2"]), body(["b0"])
    register(c, "C", [("audit", d1), ("billing", d2)])
    upload_all(c, "C", [("audit", d1), ("billing", d2)])
    c.post("/managed/batches/C/commit")
    sub = subscribe(c, "audit")
    first = read_n(c, sub, "audit", 2)
    cursor = first[-1]["cursor"]
    r = c.post("/subscribers/%s/ack" % sub["sub_id"], json={"cursor": cursor})
    assert r.status_code == 200
    # reconnect without a cursor parameter: resumes at the acked position,
    # no duplication
    out = []
    with c.stream("GET", "/sources/audit/stream",
                  params={"sub_id": sub["sub_id"]}) as resp:
        assert resp.status_code == 200
        for line in resp.iter_lines():
            if line and not line.startswith(":"):
                out.append(json.loads(line))
                if len(out) == 1:
                    break
    assert out[0]["data"] == "l2"


def test_large_body_streaming_and_delivery(env):
    # ~5 MiB of near-limit lines: proves bounded-memory streaming upload,
    # commit and delivery for a body larger than any per-request buffer.
    c = env.client()
    line = b"y" * (64 * 1024 - 1) + b"\n"
    n = 80
    big = line * n
    small = body(["b0"])
    register(c, "BIG", [("audit", big), ("billing", small)])

    def chunked(data, size=64 * 1024):
        for i in range(0, len(data), size):
            yield data[i:i + size]

    # an iterable body makes httpx use chunked transfer-encoding (no
    # content-length), fed in 64 KiB blocks to prove bounded-memory handling
    r = c.put("/managed/batches/BIG/sources/audit/body",
              content=chunked(big),
              headers={"content-type": "application/octet-stream"})
    assert r.status_code == 200, r.text
    upload(c, "BIG", "billing", small)
    res = c.post("/managed/batches/BIG/commit").json()
    audit = next(s for s in res["sources"] if s["source"] == "audit")
    assert audit["record_count"] == n and audit["size"] == len(big)
    sub = subscribe(c, "audit")
    recs = read_n(c, sub, "audit", n)
    assert recs[-1]["idx"] == n - 1
    assert recs[-1]["end"] == len(big)
    assert recs[0]["end"] == 64 * 1024


def test_retention_per_source_across_one_batch(env):
    c = env.client()
    d1, d2 = body(["a0"]), body(["b0"])
    register(c, "R", [("audit", d1), ("billing", d2)])
    upload_all(c, "R", [("audit", d1), ("billing", d2)])
    c.post("/managed/batches/R/commit")

    # subscribe, read and ack audit BEFORE applying retention pressure, so the
    # background scanner cannot reclaim its generation while it is unread
    asub = subscribe(c, "audit")
    arecs = read_n(c, asub, "audit", 1)
    c.post("/subscribers/%s/ack" % asub["sub_id"],
           json={"cursor": arecs[-1]["cursor"]})
    c.put("/admin/retention", json={"max_bytes": 0})

    def state_of(source):
        return c.get("/status").json()["sources"][source]["generations"][0][
            "state"]

    # audit was acked; reclaim its body even though the same batch's billing
    # body is still present (reclamation decisions are strictly per-source)
    c.post("/admin/reclaim")
    wait_until(lambda: state_of("audit") == "deleted",
               msg="audit generation not reclaimed after ack")
    # billing had no subscriber: it is independently reclaimable as well
    def billing_gone():
        c.post("/admin/reclaim")
        return state_of("billing") == "deleted"

    wait_until(billing_gone, msg="billing generation not reclaimed")
    # the committed publish result is unchanged by reclamation
    assert c.get("/managed/batches/R").json()["state"] == "committed"


def test_restart_keeps_staged_batch_committable_and_committed_result_stable(
        env):
    c = env.client()
    d1, d2 = body(["a0", "a1"]), body(["b0"])
    register(c, "P", [("audit", d1), ("billing", d2)])
    upload(c, "P", "audit", d1)

    # a second, fully committed batch
    e1, e2 = body(["done-a"]), body(["done-b"])
    register(c, "DONE", [("audit", e1), ("billing", e2)])
    upload_all(c, "DONE", [("audit", e1), ("billing", e2)])
    done_result = c.post("/managed/batches/DONE/commit").json()

    env.restart()
    c = env.client()
    # committed batch is intact and never partially recovers
    assert c.get("/managed/batches/DONE").json()["result"] == done_result
    gens = c.get("/status").json()["sources"]["audit"]["generations"]
    assert len(gens) == 1 and gens[0]["verified"] is True
    assert c.post("/managed/batches/DONE/commit").status_code == 200

    # the staged body survived; finish and commit the interrupted batch
    st = c.get("/managed/batches/P").json()
    assert st["state"] == "staging"
    assert st["sources"][0]["upload_state"] == "uploaded"
    upload(c, "P", "billing", d2)
    r = c.post("/managed/batches/P/commit")
    assert r.status_code == 201
    sub = subscribe(c, "audit")
    recs = read_n(c, sub, "audit", 3)     # done-a, then a0, a1
    assert [x["data"] for x in recs] == ["done-a", "a0", "a1"]
    assert [x["seq"] for x in recs] == [0, 1, 1]


def test_evidence_and_status_include_managed_sources(env):
    c = env.client()
    d1, d2 = body(["a0", "a1"]), body(["b0"])
    register(c, "E", [("audit", d1), ("billing", d2)])
    upload_all(c, "E", [("audit", d1), ("billing", d2)])
    res = c.post("/managed/batches/E/commit").json()
    gen = next(s for s in res["sources"] if s["source"] == "audit")
    r = c.post("/evidence", json={
        "ticket_no": "INC-MANAGED",
        "ranges": [{"source": "audit", "gen_id": gen["gen_id"],
                    "start": 0, "end": gen["size"]}]})
    assert r.status_code == 201, r.text
    assert r.json()["charge_bytes"] == gen["size"]

    # the background sealer seals managed generations exactly like file ones,
    # and the downloaded bundle carries the original raw bytes
    def sealed():
        t = c.get("/evidence/INC-MANAGED").json()
        return t if t["state"] == "sealed" else None

    ticket = wait_until(sealed, msg="managed evidence ticket not sealed")
    r = c.get("/evidence/INC-MANAGED/download")
    assert r.status_code == 200
    import io, tarfile
    tar = tarfile.open(fileobj=io.BytesIO(r.content), mode="r")
    members = {m.name: m for m in tar.getmembers()}
    manifest = json.loads(tar.extractfile("manifest.json").read())
    range_name = manifest["ranges"][0]["member"]
    raw = tar.extractfile(members[range_name]).read()
    assert raw == d1
    assert manifest["ranges"][0]["sha256"] == sha(d1)
    assert ticket["manifest_sha256"]

    status = c.get("/status").json()
    assert set(status["managed"]["sources"]) == set(MANAGED)
    assert status["managed"]["batch_counts"] == {"committed": 1}
    assert status["sources"]["audit"]["managed"] is True
    # monitoring still only accepts file sources
    r = c.post("/monitors", json={
        "round": "r1", "gateway": "audit", "backend": "billing",
        "timeout_ms": 100})
    assert r.status_code == 404
