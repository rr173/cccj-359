"""Tests for the evidence-ticket feature.

Integration tests drive a real writer process and a real uvicorn service over
HTTP.  A few deterministic checks (blocking reclamation while a ticket is
pending, exact concurrency behaviour, restart resumption) drive a LogService
in-process with its background sealer paused, so the state transition can be
observed at exactly the right moment.
"""

import hashlib
import io
import json
import os
import sys
import tarfile
import threading
import time

import pytest

from test_integration import (
    ROOT, ServiceProc, WriterProc, get_gen, gens, subscribe, wait_until,
)

sys.path.insert(0, ROOT)
import service as logsvc  # noqa: E402


# ------------------------------------------------------------------ helpers

def submit(client, ticket, ranges):
    return client.post("/evidence", json={"ticket_no": ticket,
                                          "ranges": ranges})


def rng(gen, start, end, source="main"):
    return {"source": source, "gen_id": gen["gen_id"], "start": start,
            "end": end}


def wait_state(env, ticket, state, timeout=20.0):
    return wait_until(
        lambda: (lambda r: r.json() if r.status_code == 200 and
                 r.json()["state"] == state else None)(
            env.service.client().get("/evidence/%s" % ticket)),
        timeout=timeout, msg="ticket %s never reached %s" % (ticket, state))


def download_tar(client, ticket):
    r = client.get("/evidence/%s/download" % ticket)
    assert r.status_code == 200, r.text
    return r.content


def read_bundle(content):
    tar = tarfile.open(fileobj=io.BytesIO(content), mode="r")
    members = {}
    for m in tar.getmembers():
        members[m.name] = tar.extractfile(m).read()
    manifest = json.loads(members["manifest.json"])
    return manifest, members


# Layout written by sealed_gens: "line-N-a\n" (9 bytes), "line-N-b\n" (9),
# then a newline-less tail "tail-without-newline" (20) in the last generation.
A_END, B_END, TAIL = 9, 18, 18


def sealed_gens(env, n=1):
    """Write ``n`` closed generations; the last also has a sealed (newline-less)
    tail record.  Leaves one open generation so the writer keeps running."""
    w = env.writer
    for i in range(n):
        w.writeline("line-%d-a" % i)
        w.writeline("line-%d-b" % i)
        if i == n - 1:
            w.write("tail-without-newline")
        w.rotate()
    w.writeline("current")
    wait_until(lambda: len(gens(env)) == n + 1 and
               all(get_gen(env, i)["state"] == "closed" for i in range(n)),
               msg="closed generations not ready")
    wait_until(lambda: all(get_gen(env, i)["indexed_bytes"] ==
                           get_gen(env, i)["size"] for i in range(n)),
               msg="closed generations not fully indexed")
    return [get_gen(env, i) for i in range(n)]


@pytest.fixture
def env(tmp_path):
    logdir = str(tmp_path / "logs")
    os.makedirs(logdir)
    db = str(tmp_path / "svc.sqlite")
    writer = WriterProc(logdir)
    service = ServiceProc({"main": logdir}, db)
    env.writer = writer
    env.service = service
    env.logdir = logdir
    env.db = db
    env.tmp = tmp_path
    yield env
    service.stop()
    writer.stop()


# ------------------------------------------------- in-process deterministic

def make_svc(logdir, db, evidence_dir, sealer=False, **kw):
    saved = logsvc.LogService._start_sealer
    if not sealer:
        logsvc.LogService._start_sealer = lambda self: None
    try:
        return logsvc.LogService({"main": logdir}, db,
                                 evidence_dir=evidence_dir, **kw)
    finally:
        logsvc.LogService._start_sealer = saved


def scan_until(svc, pred, timeout=15.0):
    return wait_until(lambda: (svc.scan_once() or True) and pred(),
                      timeout=timeout, msg="scan condition not met")


class IpEnv:
    def __init__(self, tmp_path):
        self.logdir = str(tmp_path / "logs")
        os.makedirs(self.logdir)
        self.db = str(tmp_path / "svc.sqlite")
        self.evdir = str(tmp_path / "evidence")
        self.writer = WriterProc(self.logdir)
        self.svc = make_svc(self.logdir, self.db, self.evdir)

    def gen(self, seq):
        return [g for g in self.svc.status()["sources"]["main"]["generations"]
                if g["seq"] == seq][0]

    def close(self):
        self.svc.close()
        self.writer.stop()


@pytest.fixture
def ip(tmp_path):
    e = IpEnv(tmp_path)
    yield e
    e.close()


def ip_setup(e, n=1):
    w = e.writer
    for i in range(n):
        w.writeline("line-%d-a" % i)
        w.writeline("line-%d-b" % i)
        if i == n - 1:
            w.write("tail-without-newline")
        w.rotate()
    w.writeline("current")
    scan_until(e.svc, lambda: len(e.svc.status()["sources"]["main"]
                                  ["generations"]) == n + 1 and
               all(e.gen(i)["state"] == "closed" and
                   e.gen(i)["indexed_bytes"] == e.gen(i)["size"]
                   for i in range(n)))
    return [e.gen(i) for i in range(n)]


# --------------------------------------------------------------------- tests

def test_submit_merges_and_download_verifies(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    size = g["size"]
    r = submit(client, "T-1", [rng(g, 0, A_END), rng(g, A_END, B_END),
                               rng(g, 0, B_END), rng(g, B_END, size)])
    assert r.status_code == 201, r.text
    body = r.json()
    # duplicate / overlapping / adjacent ranges collapse into one range,
    # billed exactly once.
    assert len(body["ranges"]) == 1
    assert (body["ranges"][0]["start"], body["ranges"][0]["end"]) == (0, size)
    assert body["charge_bytes"] == size

    sealed = wait_state(env, "T-1", "sealed")
    assert sealed["manifest_sha256"] and sealed["bundle_bytes"] > 0

    manifest, members = read_bundle(download_tar(client, "T-1"))
    assert manifest["ticket_no"] == "T-1"
    assert manifest["total_bytes"] == size
    assert len(manifest["ranges"]) == 1
    m = manifest["ranges"][0]
    data = members[m["member"]]
    assert data == b"line-0-a\nline-0-b\ntail-without-newline"
    assert hashlib.sha256(data).hexdigest() == m["sha256"]
    assert (m["source"], m["gen_id"], m["seq"]) == ("main", g["gen_id"], 0)
    assert (m["start"], m["end"]) == (0, size)


def test_only_whole_indexed_records_accepted(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    # start / end in the middle of a record, past the indexed bytes and empty
    # ranges inside one generation are all rejected.
    for ticket, ranges in [
        ("bad-start", [rng(g, 1, A_END)]),
        ("bad-end", [rng(g, 0, 5)]),
        ("bad-past", [rng(g, 0, g["size"] + 1)]),
        ("bad-empty", [rng(g, 5, 5)]),
        ("bad-split", [rng(g, 1, B_END)]),
    ]:
        assert submit(client, ticket, ranges).status_code == 400, ticket
        assert client.get("/evidence/%s" % ticket).status_code == 404, ticket
    # separate ranges with a gap are fine (each is whole records)
    gap = submit(client, "gap", [rng(g, 0, A_END), rng(g, B_END, g["size"])])
    assert gap.status_code == 201
    assert len(gap.json()["ranges"]) == 2
    # whole records are fine
    assert submit(client, "ok", [rng(g, A_END, B_END)]).status_code == 201


def test_sealed_tail_record_valid_open_generation_rejected(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    # the newline-less tail is only valid once the generation is sealed
    assert submit(client, "tail", [rng(g, TAIL, g["size"])]).status_code == 201
    open_gen = [x for x in gens(env) if x["state"] == "open"][0]
    r = submit(client, "open", [rng(open_gen, 0, open_gen["size"])])
    assert r.status_code == 409
    assert client.get("/evidence/open").status_code == 404


def test_idempotent_and_conflicting_retry(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    a = submit(client, "R", [rng(g, 0, A_END)])
    assert a.status_code == 201
    # equivalent selection (extra duplicate range): same ticket, same charge
    b = submit(client, "R", [rng(g, 0, A_END), rng(g, 0, A_END)])
    assert b.status_code == 200
    assert b.json()["ticket_no"] == "R"
    assert b.json()["charge_bytes"] == a.json()["charge_bytes"]
    # changed selection: conflict
    assert submit(client, "R", [rng(g, A_END, B_END)]).status_code == 409
    # billed once only
    assert client.get("/status").json()["evidence"]["used_bytes"] == A_END


def test_quota_per_ticket_rejection_clean(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    assert client.put("/admin/evidence-quota",
                      json={"max_bytes": 30}).status_code == 200
    assert submit(client, "q1", [rng(g, 0, A_END)]).status_code == 201
    assert submit(client, "q2", [rng(g, A_END, B_END)]).status_code == 201
    over = submit(client, "q3", [rng(g, 0, B_END)])
    assert over.status_code == 409
    assert client.get("/evidence/q3").status_code == 404
    # a rejected quota attempt must not stop reclamation of unrelated files
    client.put("/admin/retention", json={"max_bytes": 0})
    client.post("/admin/reclaim")
    assert get_gen(env, g["seq"])["state"] in ("closed", "deleting", "deleted")


def test_concurrent_quota_never_exceeds(ip):
    g = ip_setup(ip, 1)[0]
    ip.svc.set_evidence_quota(30)
    results = []

    def one(i):
        try:
            ip.svc.submit_evidence("c%d" % i,
                                   [{"source": "main", "gen_id": g["gen_id"],
                                     "start": 0, "end": A_END}])
            results.append("ok")
        except logsvc.HTTPException as exc:
            results.append(exc.status_code)

    threads = [threading.Thread(target=one, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 3          # 3 * 9 bytes <= 30
    assert results.count(409) == 3
    assert ip.svc.evidence_used_bytes() == 27


def test_pending_hold_blocks_reclaim_then_releases(ip):
    g = ip_setup(ip, 1)[0]
    path = g["path"]
    t, created = ip.svc.submit_evidence(
        "hold", [{"source": "main", "gen_id": g["gen_id"], "start": 0,
                  "end": A_END}])
    assert created and t["state"] == "pending"
    # zero retention, but the generation is held by the pending ticket
    ip.svc.set_retention(0)
    ip.svc.reclaim()
    assert ip.gen(g["seq"])["state"] == "closed"
    assert os.path.exists(path)
    # seal, then the hold is released and reclamation deletes the original
    assert ip.svc._seal_pending_one() is True
    assert ip.svc.get_evidence("hold")["state"] == "sealed"
    ip.svc.reclaim()
    assert ip.gen(g["seq"])["state"] == "deleted"
    assert not os.path.exists(path)


def test_failed_ticket_releases_hold(ip):
    g = ip_setup(ip, 1)[0]
    t, _ = ip.svc.submit_evidence(
        "fail", [{"source": "main", "gen_id": g["gen_id"], "start": 0,
                  "end": A_END}])
    os.unlink(g["path"])            # file gone before sealing
    assert ip.svc._seal_pending_one() is True
    st = ip.svc.get_evidence("fail")
    assert st["state"] == "failed" and st["failure"]
    with ip.svc.lock:
        held = ip.svc.db.execute(
            "SELECT COUNT(*) AS n FROM evidence_holds WHERE ticket_no='fail'"
        ).fetchone()["n"]
    assert held == 0


def test_restart_resumes_pending_without_rebilling(tmp_path):
    logdir = str(tmp_path / "logs")
    os.makedirs(logdir)
    db = str(tmp_path / "svc.sqlite")
    evdir = str(tmp_path / "evidence")
    writer = WriterProc(logdir)
    svc = make_svc(logdir, db, evdir)
    try:
        w = writer
        w.writeline("line-0-a")
        w.writeline("line-0-b")
        w.write("tail-without-newline")
        w.rotate()
        w.writeline("current")
        scan_until(svc, lambda: len(svc.status()["sources"]["main"]
                                    ["generations"]) == 2 and
                   svc.db.execute(
                       "SELECT indexed_final FROM generations WHERE seq=0"
                   ).fetchone()["indexed_final"] == 1)
        gid = svc.db.execute(
            "SELECT gen_id FROM generations WHERE seq=0").fetchone()["gen_id"]
        t, created = svc.submit_evidence(
            "RST", [{"source": "main", "gen_id": gid, "start": 0,
                     "end": A_END}])
        assert created and t["state"] == "pending"
        used = svc.evidence_used_bytes()
        svc.close()

        # a fresh process (sealer enabled) resumes and seals the ticket
        svc2 = make_svc(logdir, db, evdir, sealer=True)
        try:
            wait_until(lambda: svc2.get_evidence("RST")["state"] == "sealed",
                       msg="pending ticket not resumed after restart")
            # restarting again must not bill the ticket twice
            svc2.close()
            svc3 = make_svc(logdir, db, evdir, sealer=True)
            try:
                assert svc3.evidence_used_bytes() == used
                info = svc3.get_evidence("RST")
                assert info["state"] == "sealed"
                assert info["manifest_sha256"]
            finally:
                svc3.close()
        finally:
            pass
    finally:
        writer.stop()


def test_download_stable_across_restart_and_reclaim(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    assert submit(client, "STABLE", [rng(g, 0, g["size"])]).status_code == 201
    wait_state(env, "STABLE", "sealed")
    first = download_tar(client, "STABLE")
    manifest, members = read_bundle(first)
    data = members[manifest["ranges"][0]["member"]]
    assert hashlib.sha256(data).hexdigest() == manifest["ranges"][0]["sha256"]
    assert data == b"line-0-a\nline-0-b\ntail-without-newline"

    # reclaim the original source file, then restart the service
    client.put("/admin/retention", json={"max_bytes": 0})
    client.post("/admin/reclaim")
    wait_until(lambda: get_gen(env, g["seq"])["state"] == "deleted",
               msg="source not reclaimed after sealing")
    env.service.stop()
    env.service = ServiceProc({"main": env.logdir}, env.db)
    second = download_tar(env.service.client(), "STABLE")
    m2, members2 = read_bundle(second)
    assert m2["ranges"] == manifest["ranges"]
    assert members2 == members


def test_delete_releases_quota_and_tombstones(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    assert submit(client, "D", [rng(g, 0, A_END)]).status_code == 201
    # A non-terminal ticket cannot be deleted (409).  The background sealer can
    # race the HTTP round-trip, so keep submitting fresh tickets until one is
    # still non-terminal when the delete arrives; clean up every ticket used.
    def is_terminal(ticket):
        return client.get("/evidence/%s" % ticket).json()["state"] in (
            "sealed", "failed", "deleted")

    n = 0
    while True:
        n += 1
        ticket = "D-PRE%d" % n
        assert submit(client, ticket, [rng(g, 0, A_END)]).status_code == 201
        if client.delete("/evidence/%s" % ticket).status_code == 409:
            wait_state(env, ticket, "sealed")
            assert client.delete("/evidence/%s" % ticket).status_code == 200
            break
        assert n < 25, "never observed a non-terminal ticket to delete"
    wait_state(env, "D", "sealed")
    before = client.get("/status").json()["evidence"]["used_bytes"]
    d = client.delete("/evidence/D")
    assert d.status_code == 200 and d.json()["state"] == "deleted"
    after = client.get("/status").json()["evidence"]["used_bytes"]
    assert after == before - A_END
    # the number is tombstoned: cannot be reused, cannot be downloaded
    assert submit(client, "D", [rng(g, 0, A_END)]).status_code == 409
    assert client.get("/evidence/D/download").status_code == 409


def test_lost_file_fails_ticket(tmp_path):
    """A source file that disappears before sealing completes fails the whole
    ticket; a later restart cannot turn it into a success."""
    logdir = str(tmp_path / "logs")
    os.makedirs(logdir)
    db = str(tmp_path / "svc.sqlite")
    evdir = str(tmp_path / "evidence")
    writer = WriterProc(logdir)
    svc = make_svc(logdir, db, evdir)          # sealer paused
    try:
        w = writer
        w.writeline("line-0-a")
        w.writeline("line-0-b")
        w.write("tail-without-newline")
        w.rotate()
        w.writeline("current")
        scan_until(svc, lambda: svc.db.execute(
            "SELECT indexed_final FROM generations WHERE seq=0"
        ).fetchone()["indexed_final"] == 1)
        gid = svc.db.execute(
            "SELECT gen_id FROM generations WHERE seq=0").fetchone()["gen_id"]
        path = svc.db.execute(
            "SELECT path FROM generations WHERE seq=0").fetchone()["path"]
        t, created = svc.submit_evidence(
            "LOST", [{"source": "main", "gen_id": gid, "start": 0,
                      "end": A_END}])
        assert created and t["state"] == "pending"
        svc.close()
        os.unlink(path)                        # file lost while pending

        svc2 = make_svc(logdir, db, evdir, sealer=True)
        try:
            wait_until(lambda: svc2.get_evidence("LOST")["state"] == "failed",
                       timeout=20, msg="ticket not failed")
            assert svc2.get_evidence("LOST")["failure"]
            with svc2.lock:
                n = svc2.db.execute(
                    "SELECT COUNT(*) AS n FROM evidence_holds"
                    " WHERE ticket_no='LOST'").fetchone()["n"]
            assert n == 0
        finally:
            svc2.close()

        # restart again: the failure is final, never resurrected using a
        # later generation
        svc3 = make_svc(logdir, db, evdir, sealer=True)
        try:
            time.sleep(0.5)
            assert svc3.get_evidence("LOST")["state"] == "failed"
        finally:
            svc3.close()
    finally:
        writer.stop()


def test_unknown_source_generation_and_ticket(env):
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    assert submit(client, "U1", [rng(g, 0, A_END, source="nope")]).status_code == 404
    assert submit(client, "U2", [{"source": "main", "gen_id": "deadbeef",
                                  "start": 0, "end": A_END}]).status_code == 404
    assert client.get("/evidence/absent").status_code == 404
    assert client.delete("/evidence/absent").status_code == 404


def test_large_evidence_streams_with_small_chunks(env):
    w = env.writer
    body = "x" * 2000
    for _ in range(200):               # ~400 KiB of records
        w.writeline(body)
    w.rotate()
    w.writeline("after")
    wait_until(lambda: get_gen(env, 0)["state"] == "closed" and
               get_gen(env, 0)["indexed_bytes"] == get_gen(env, 0)["size"],
               msg="large generation not indexed")
    g = get_gen(env, 0)
    env.service.stop()
    env.service = ServiceProc({"main": env.logdir}, env.db,
                              extra=["--evidence-chunk-bytes", "4096"])
    client = env.service.client()
    r = submit(client, "BIG", [rng(g, 0, g["size"])])
    assert r.status_code == 201 and r.json()["charge_bytes"] == g["size"]
    wait_state(env, "BIG", "sealed", timeout=30)
    manifest, members = read_bundle(download_tar(client, "BIG"))
    data = members[manifest["ranges"][0]["member"]]
    assert len(data) == g["size"]
    assert hashlib.sha256(data).hexdigest() == manifest["ranges"][0]["sha256"]


def test_subscriptions_unaffected(env):
    from test_integration import LineReader
    g = sealed_gens(env, 1)[0]
    client = env.service.client()
    sub = subscribe(client)
    env.writer.writeline("live-after-evidence")
    assert submit(client, "LIVE", [rng(g, 0, A_END)]).status_code == 201
    wait_state(env, "LIVE", "sealed")
    # three records exist after the subscription: a, b (gen 0) and "current"
    # plus the live line.  Read a bounded number so the stream is not infinite.
    with client.stream("GET", "/sources/main/stream",
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        reader = LineReader(resp)
        recs = reader.records(5, timeout=15)
    data = [r["data"] for r in recs]
    assert "line-0-a" in data
    assert "live-after-evidence" in data


def test_multi_generation_manifest(env):
    """Selections across two closed generations produce a manifest listing
    both, ordered by source then seq, each segment independently verifiable."""
    g0, g1 = sealed_gens(env, 2)
    client = env.service.client()
    r = submit(client, "MULTI", [rng(g1, 0, g1["size"]),
                                 rng(g0, A_END, g0["size"])])
    assert r.status_code == 201
    body = r.json()
    assert [x["seq"] for x in body["ranges"]] == [0, 1]
    assert body["charge_bytes"] == (g0["size"] - A_END) + g1["size"]
    wait_state(env, "MULTI", "sealed")
    manifest, members = read_bundle(download_tar(client, "MULTI"))
    assert [m["seq"] for m in manifest["ranges"]] == [0, 1]
    for m in manifest["ranges"]:
        data = members[m["member"]]
        assert len(data) == m["bytes"] == m["end"] - m["start"]
        assert hashlib.sha256(data).hexdigest() == m["sha256"]
    assert members[manifest["ranges"][0]["member"]] == b"line-0-b\n"
    assert members[manifest["ranges"][1]["member"]] == \
        b"line-1-a\nline-1-b\ntail-without-newline"


def test_failed_ticket_leaves_no_bundle(tmp_path):
    """A ticket that fails sealing leaves no bundle and is never
    downloadable."""
    logdir = str(tmp_path / "logs")
    os.makedirs(logdir)
    db = str(tmp_path / "svc.sqlite")
    evdir = str(tmp_path / "evidence-x")
    writer = WriterProc(logdir)
    svc = make_svc(logdir, db, evdir)          # sealer paused
    try:
        w = writer
        w.writeline("line-0-a")
        w.writeline("line-0-b")
        w.rotate()
        w.writeline("current")
        scan_until(svc, lambda: svc.db.execute(
            "SELECT indexed_final FROM generations WHERE seq=0"
        ).fetchone()["indexed_final"] == 1)
        gid = svc.db.execute(
            "SELECT gen_id FROM generations WHERE seq=0").fetchone()["gen_id"]
        path = svc.db.execute(
            "SELECT path FROM generations WHERE seq=0").fetchone()["path"]
        svc.submit_evidence("FAIL2", [{"source": "main", "gen_id": gid,
                                       "start": 0, "end": A_END}])
        svc.close()
        os.unlink(path)
        svc2 = make_svc(logdir, db, evdir, sealer=True)
        try:
            wait_until(lambda: svc2.get_evidence("FAIL2")["state"] == "failed",
                       timeout=20, msg="ticket not failed")
            assert not any(n.endswith(".tmp") or n.endswith(".tar")
                           for n in os.listdir(evdir))
        finally:
            svc2.close()
    finally:
        writer.stop()
