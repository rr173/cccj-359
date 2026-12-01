"""In-process tests for managed (HTTP-written) log sources and batch commits.

Drives the real LogService + FastAPI app via TestClient with the background
sealer/monitor threads disabled, so every state transition is deterministic.
End-to-end coverage against a real uvicorn process lives in
``test_managed_http.py``.
"""

import hashlib
import json
import os
import threading

import pytest
from fastapi.testclient import TestClient

import service as logsvc

MANAGED_SOURCES = ("audit", "billing", "audit2")


@pytest.fixture
def env(tmp_path):
    saved_seal = logsvc.LogService._start_sealer
    saved_mon = logsvc.LogService._start_monitor
    logsvc.LogService._start_sealer = lambda self: None
    logsvc.LogService._start_monitor = lambda self: None
    db = str(tmp_path / "svc.sqlite")
    svc = logsvc.LogService(
        {}, db, scan_interval=999,
        managed_sources=list(MANAGED_SOURCES),
        managed_dir=str(tmp_path / "managed"))
    app = logsvc.create_app(svc)
    client = TestClient(app)
    try:
        yield type("Env", (), {
            "svc": svc, "client": client, "tmp": tmp_path, "db": db})()
    finally:
        client.close()
        svc.db.close()
        logsvc.LogService._start_sealer = saved_seal
        logsvc.LogService._start_monitor = saved_mon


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


def commit(client, batch_no):
    return client.post("/managed/batches/%s/commit" % batch_no)


def read_n(resp, n):
    out = []
    for line in resp.iter_lines():
        if not line or line.startswith(":"):
            continue
        out.append(json.loads(line))
        if len(out) == n:
            return out
    raise AssertionError("stream ended with %d/%d records" % (len(out), n))


def expect_no_records(resp, max_heartbeats=2):
    """Consume a bounded number of heartbeat lines and assert no record is
    delivered (the stream itself stays open)."""
    seen = []
    heartbeats = 0
    for line in resp.iter_lines():
        if not line or line.startswith(":"):
            heartbeats += 1
            if heartbeats >= max_heartbeats:
                assert seen == []
                return
            continue
        seen.append(line)
        break
    assert seen == [], "unexpected record delivered: %s" % seen


def stream_n(client, sub, n):
    with client.stream("GET", "/sources/%s/stream" % sub_source(sub, client),
                       params={"sub_id": sub["sub_id"],
                               "cursor": sub["cursor"]}) as resp:
        assert resp.status_code == 200
        return read_n(resp, n)


def sub_source(sub, client):
    return sub["_source"] if "_source" in sub else sub.get("source", "audit")


def subscribe(client, source, mode="earliest"):
    r = client.post("/sources/%s/subscribers" % source, json={"mode": mode})
    assert r.status_code == 201, r.text
    out = r.json()
    out["_source"] = source
    return out


# ------------------------------------------------------------- registration

def test_register_requires_two_sources(env):
    c = env.client
    d = body(["x"])
    r = c.post("/managed/batches", json={"batch_no": "B", "bodies": [
        {"source": "audit", "size": len(d), "sha256": sha(d)}]})
    assert r.status_code == 400

    # unknown source, file-source confusion and duplicate source
    r = register(c, "B", [("nope", body(["a"])), ("billing", body(["b"]))])
    assert r.status_code == 404
    r = register(c, "B", [("audit", body(["a"])), ("audit", body(["b"]))])
    assert r.status_code == 400


def test_register_idempotent_and_conflict(env):
    c = env.client
    d1, d2 = body(["a"]), body(["b"])
    r = register(c, "B1", [("audit", d1), ("billing", d2)])
    assert r.status_code == 201
    assert r.json()["state"] == "staging"
    assert r.json()["total_sources"] == 2
    assert r.json()["all_uploaded"] is False

    # identical registration (any order) is an idempotent retry
    r = register(c, "B1", [("billing", d2), ("audit", d1)])
    assert r.status_code == 200
    assert r.json()["batch_no"] == "B1"

    # changed size/hash -> conflict
    changed = body(["different"])
    r = register(c, "B1", [("audit", changed), ("billing", d2)])
    assert r.status_code == 409


def test_batch_no_never_reused_after_terminal_state(env):
    c = env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "DONE", [("audit", d1), ("billing", d2)])
    upload_all(c, "DONE", [("audit", d1), ("billing", d2)])
    assert commit(c, "DONE").status_code == 201
    # same registration after commit returns the same result (no new batch)
    r = register(c, "DONE", [("audit", d1), ("billing", d2)])
    assert r.status_code == 200 and r.json()["state"] == "committed"
    # different registration on a used number is a conflict
    r = register(c, "DONE", [("audit", changed_ := body(["z"])),
                             ("billing", d2)])
    assert r.status_code == 409

    register(c, "GONE", [("audit", d1), ("billing", d2)])
    assert c.post("/managed/batches/GONE/abort").status_code == 200
    # aborted number is a tombstone: even the identical registration conflicts
    r = register(c, "GONE", [("audit", d1), ("billing", d2)])
    assert r.status_code == 409


# ------------------------------------------------------------- upload rules

def test_upload_validation_rules(env):
    svc, c = env.svc, env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "B", [("audit", d1), ("billing", d2)])

    def service_upload(batch_no, source, data):
        # drive the streaming validator directly (the ASGI test client has its
        # own body-size limit unrelated to service semantics)
        try:
            svc.upload_managed_body(batch_no, source, iter([data]))
            return 200
        except Exception as exc:
            return getattr(exc, "status_code", 500)

    # empty body
    assert service_upload("B", "audit", b"") == 400
    # missing final newline (same byte count as registered -> format error)
    assert service_upload("B", "audit", b"ab") == 400
    # invalid UTF-8 (same byte count as registered)
    assert service_upload("B", "audit", b"\xff\n") == 400
    # more bytes than registered is an oversize rejection
    assert service_upload("B", "audit", b"xx\n") == 413
    # wrong sha256 with the same registered length
    same_len = b"z\n"
    assert len(same_len) == len(d1)
    assert service_upload("B", "audit", same_len) == 400

    st = c.get("/managed/batches/B").json()
    assert all(s["upload_state"] in ("pending", "failed") for s in st["sources"])

    # a failed upload can be retried and then succeeds (over real HTTP)
    assert upload(c, "B", "audit", d1).status_code == 200
    assert upload(c, "B", "billing", d2).status_code == 200
    st = c.get("/managed/batches/B").json()
    assert st["all_uploaded"] is True

    # re-uploading a completed source with the identical body is an idempotent
    # no-op; a different body is rejected (4xx) and never overwrites the body
    assert service_upload("B", "audit", d1) == 200
    assert service_upload("B", "audit", b"z\n") in (400, 409)   # other hash
    assert service_upload("B", "audit", b"other\n") in (400, 409, 413)
    # the original validated body is still the one stored
    assert c.get("/managed/batches/B").json()["sources"][0][
        "uploaded_sha256"] == sha(d1)


def test_upload_unknown_batch_and_source(env):
    c = env.client
    assert upload(c, "NOPE", "audit", body(["x"])).status_code == 404
    register(c, "B", [("audit", body(["a"])), ("billing", body(["b"]))])
    assert upload(c, "B", "audit2", body(["x"])).status_code == 404


def test_line_length_limit_64kib_including_newline(env):
    c = env.client
    limit = logsvc.MANAGED_MAX_LINE_BYTES
    ok = b"x" * (limit - 1) + b"\n"          # exactly 64 KiB incl. newline
    too_long = b"y" * limit + b"\n"          # 64 KiB + 1
    d2 = body(["b"])
    register(c, "BOK", [("audit", ok), ("billing", d2)])
    assert upload(c, "BOK", "audit", ok).status_code == 200

    register(c, "BBAD", [("audit", too_long), ("billing", d2)])
    r = upload(c, "BBAD", "audit", too_long)
    assert r.status_code == 400
    assert "64 KiB" in r.json()["detail"]


def test_multibyte_utf8_split_validation(env):
    c = env.client
    # valid multi-byte content; the decoder handles characters of any length
    d1 = "中文字符\n第二行\n".encode()
    d2 = body(["b"])
    register(c, "B", [("audit", d1), ("billing", d2)])
    assert upload(c, "B", "audit", d1).status_code == 200
    # an invalid continuation byte anywhere in the stream is rejected even
    # though earlier bytes were valid UTF-8
    bad = b"good\n" + b"\xe4\xb8" + b"\xff\n"
    register(c, "B2", [("audit", bad), ("billing", d2)])
    assert upload(c, "B2", "audit", bad).status_code == 400


# ------------------------------------------------------------- commit/abort

def test_commit_requires_all_bodies_and_is_atomic(env):
    c = env.client
    d1, d2, d3 = body(["a1", "a2"]), body(["b1"]), body(["c1"])
    register(c, "B", [("audit", d1), ("billing", d2), ("audit2", d3)])
    upload(c, "B", "audit", d1)
    r = commit(c, "B")
    assert r.status_code == 409
    assert "billing" in r.json()["detail"]

    # nothing is visible to subscribers while staging
    sub = subscribe(c, "audit")
    with c.stream("GET", "/sources/audit/stream",
                  params={"sub_id": sub["sub_id"],
                          "cursor": sub["cursor"]}) as resp:
        expect_no_records(resp)

    upload_all(c, "B", [("billing", d2), ("audit2", d3)])
    r = commit(c, "B")
    assert r.status_code == 201
    first = r.json()
    assert {s["source"] for s in first["sources"]} == \
        {"audit", "billing", "audit2"}
    assert all(s["record_count"] >= 1 for s in first["sources"])

    # retry returns the SAME publish result, never appends records again
    r = commit(c, "B")
    assert r.status_code == 200 and r.json() == first
    # a committed batch still reports all its bodies present
    assert c.get("/managed/batches/B").json()["all_uploaded"] is True


def test_failed_commit_rolls_back_hidden_generations(env, monkeypatch):
    svc, c = env.svc, env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "B", [("audit", d1), ("billing", d2)])
    upload_all(c, "B", [("audit", d1), ("billing", d2)])

    # force the SECOND source's indexing to fail mid-commit: the first hidden
    # generation must be discarded too, and the batch stays committable
    real_index = svc._index_managed_body
    calls = {"n": 0}

    def flaky_index(gen_id, source, *a, **k):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("simulated indexing failure")
        return real_index(gen_id, source, *a, **k)

    monkeypatch.setattr(svc, "_index_managed_body", flaky_index)
    with pytest.raises(Exception):
        svc.commit_managed_batch("B")
    monkeypatch.undo()

    hidden = svc.db.execute(
        "SELECT COUNT(*) AS n FROM generations WHERE kind='managed'"
    ).fetchone()["n"]
    assert hidden == 0                       # no leaked invisible generation
    assert os.listdir(svc.managed_pub_dir) == []
    st = c.get("/managed/batches/B").json()
    assert st["state"] == "staging" and st["all_uploaded"]
    # a retry now succeeds and publishes exactly once
    assert commit(c, "B").status_code == 201
    gens = c.get("/status").json()["sources"]["audit"]["generations"]
    assert len(gens) == 1 and gens[0]["state"] == "closed"


def test_abort_releases_staging_and_blocks_further_use(env):
    c = env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "B", [("audit", d1), ("billing", d2)])
    upload(c, "B", "audit", d1)
    staged = env.svc._staging_path("B", "audit")
    assert os.path.exists(staged)
    r = c.post("/managed/batches/B/abort")
    assert r.status_code == 200 and r.json()["state"] == "aborted"
    assert not os.path.exists(staged)
    # idempotent
    assert c.post("/managed/batches/B/abort").status_code == 200
    assert commit(c, "B").status_code == 409
    assert upload(c, "B", "billing", d2).status_code == 409


def test_interleaved_batches_are_independent(env):
    c = env.client
    a1, a2 = body(["batch1-a"]), body(["batch2-a"])
    b1, b2 = body(["batch1-b"]), body(["batch2-b"])
    register(c, "B1", [("audit", a1), ("billing", b1)])
    register(c, "B2", [("audit", a2), ("billing", b2)])
    upload_all(c, "B2", [("audit", a2), ("billing", b2)])
    assert commit(c, "B2").status_code == 201   # B2 publishes while B1 stages
    # B1 is still fully usable
    assert c.get("/managed/batches/B1").json()["state"] == "staging"
    upload_all(c, "B1", [("audit", a1), ("billing", b1)])
    assert commit(c, "B1").status_code == 201
    # per-source delivery order follows commit order: B2 then B1
    sub = subscribe(c, "audit")
    recs = stream_n(c, sub, 2)
    assert [r["data"] for r in recs] == ["batch2-a", "batch1-a"]
    assert [r["seq"] for r in recs] == [0, 1]


def test_concurrent_commit_and_abort_single_terminal_state(env):
    svc, c = env.svc, env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "B", [("audit", d1), ("billing", d2)])
    upload_all(c, "B", [("audit", d1), ("billing", d2)])
    outcomes = []

    def do_commit():
        try:
            svc.commit_managed_batch("B")
            outcomes.append(("commit", 200))
        except Exception as exc:
            outcomes.append(("commit", getattr(exc, "status_code", 500)))

    def do_abort():
        try:
            svc.abort_managed_batch("B")
            outcomes.append(("abort", 200))
        except Exception as exc:
            outcomes.append(("abort", getattr(exc, "status_code", 500)))

    t1 = threading.Thread(target=do_commit)
    t2 = threading.Thread(target=do_abort)
    t1.start(); t2.start(); t1.join(); t2.join()
    state = c.get("/managed/batches/B").json()["state"]
    assert state in ("committed", "aborted")
    if state == "committed":
        assert ("abort", 409) in outcomes
        # exactly one generation per source
        gens = c.get("/status").json()["sources"]["audit"]["generations"]
        assert len(gens) == 1 and gens[0]["state"] == "closed"
    else:
        assert ("commit", 409) in outcomes
        gens = c.get("/status").json()["sources"]["audit"]["generations"]
        assert gens == []


def test_concurrent_commit_retries_publish_once(env):
    svc, c = env.svc, env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "B", [("audit", d1), ("billing", d2)])
    upload_all(c, "B", [("audit", d1), ("billing", d2)])
    results = []
    errors = []

    def do_commit():
        try:
            results.append(svc.commit_managed_batch("B")[0])
        except Exception as exc:  # only one thread may win; others must not
            errors.append(exc)       # create duplicate generations

    threads = [threading.Thread(target=do_commit) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    # every caller got the identical publish result
    assert all(r == results[0] for r in results)
    gens = c.get("/status").json()["sources"]["audit"]["generations"]
    assert len(gens) == 1


# ------------------------------------------------------------- delivery

def test_delivery_order_positions_and_generation_identity(env):
    c = env.client
    d1 = body(["a0", "a1"])
    d2 = body(["b0"])
    register(c, "B1", [("audit", d1), ("billing", d2)])
    upload_all(c, "B1", [("audit", d1), ("billing", d2)])
    res = commit(c, "B1").json()
    audit_gen = next(s for s in res["sources"] if s["source"] == "audit")

    sub = subscribe(c, "audit")
    recs = stream_n(c, sub, 2)
    assert [r["data"] for r in recs] == ["a0", "a1"]
    assert [r["seq"] for r in recs] == [0, 0]
    assert [r["idx"] for r in recs] == [0, 1]
    # stable generation identity and original in-body byte ranges
    assert all(r["gen_id"] == audit_gen["gen_id"] for r in recs)
    assert [(r["start"], r["end"]) for r in recs] == [(0, 3), (3, 6)]
    assert all(r["incomplete"] is False for r in recs)

    # ack + resume: a fresh connection without a cursor continues at the ack
    r = c.post("/subscribers/%s/ack" % sub["sub_id"],
               json={"cursor": recs[-1]["cursor"]})
    assert r.status_code == 200
    d1b = body(["a2"])
    register(c, "B2", [("audit", d1b), ("billing", body(["b1"]))])
    upload_all(c, "B2", [("audit", d1b), ("billing", body(["b1"]))])
    commit(c, "B2")
    with c.stream("GET", "/sources/audit/stream",
                  params={"sub_id": sub["sub_id"]}) as resp:
        more = read_n(resp, 1)
    assert more[0]["data"] == "a2" and more[0]["seq"] == 1


def test_tail_subscription_unaffected_by_staging(env):
    c = env.client
    d1, d2 = body(["old-a"]), body(["old-b"])
    register(c, "B1", [("audit", d1), ("billing", d2)])
    upload_all(c, "B1", [("audit", d1), ("billing", d2)])
    commit(c, "B1")

    # tail starts at the current end; staging a new batch must not move it
    tail = subscribe(c, "audit", mode="tail")
    assert (tail["position"]["seq"], tail["position"]["idx"]) == (0, 1)
    d3, d4 = body(["new-a"]), body(["new-b"])
    register(c, "B2", [("audit", d3), ("billing", d4)])
    upload_all(c, "B2", [("audit", d3), ("billing", d4)])
    # still nothing visible before commit
    with c.stream("GET", "/sources/audit/stream",
                  params={"sub_id": tail["sub_id"],
                          "cursor": tail["cursor"]}) as resp:
        expect_no_records(resp)
    commit(c, "B2")
    recs = stream_n(c, tail, 1)
    assert recs[0]["data"] == "new-a" and recs[0]["seq"] == 1


def test_invalidation_and_progress_lost_for_managed_source(env):
    c = env.client
    d1, d2 = body(["a0", "a1"]), body(["b0"])
    register(c, "B1", [("audit", d1), ("billing", d2)])
    upload_all(c, "B1", [("audit", d1), ("billing", d2)])
    commit(c, "B1")
    sub = subscribe(c, "audit")
    recs = stream_n(c, sub, 2)
    # invalidate the subscriber; its cursor now answers progress_lost
    assert c.post("/subscribers/%s/invalidate" % sub["sub_id"]).status_code == 200
    r = c.get("/sources/audit/stream",
              params={"sub_id": sub["sub_id"], "cursor": sub["cursor"]})
    assert r.status_code == 410
    assert r.json()["detail"]["error"] == "progress_lost"
    assert r.json()["detail"]["earliest_available"]["gen_id"] == recs[0]["gen_id"]


# ------------------------------------------------------------- retention

def test_retention_counts_published_bodies_and_reclaims_per_source(env):
    c = env.client
    d1, d2 = body(["a0", "a1"]), body(["b0", "b1"])
    register(c, "B1", [("audit", d1), ("billing", d2)])
    upload_all(c, "B1", [("audit", d1), ("billing", d2)])
    res = commit(c, "B1").json()
    total = c.get("/status").json()["retention"]["total_bytes"]
    assert total == len(d1) + len(d2)

    # one subscriber reads only audit and acks past it; a billing subscriber
    # exists but has NOT acked, so billing stays pinned
    sub = subscribe(c, "audit")
    recs = stream_n(c, sub, 2)
    c.post("/subscribers/%s/ack" % sub["sub_id"],
           json={"cursor": recs[-1]["cursor"]})
    bsub = subscribe(c, "billing")      # pins billing until it acks
    c.put("/admin/retention", json={"max_bytes": 0})
    report = c.post("/admin/reclaim").json()
    # the audit generation is released even though billing still needs the same
    # batch: reclamation decisions are strictly per-source.  Billing remains
    # because its only valid subscriber has not acked past it.
    assert report["blocked"] is True
    deleted = {d["seq"] for d in report["deleted"]}
    assert deleted == {0}
    status = c.get("/status").json()
    assert status["sources"]["audit"]["generations"][0]["state"] == "deleted"
    assert status["sources"]["billing"]["generations"][0]["state"] == "closed"
    assert os.path.exists(
        status["sources"]["billing"]["generations"][0]["path"])

    # once the billing subscriber also acks past its generation, billing can
    # be released too; the audit body was already freed although billing read
    # the very same batch
    brecs = stream_n(c, bsub, 2)
    c.post("/subscribers/%s/ack" % bsub["sub_id"],
           json={"cursor": brecs[-1]["cursor"]})
    c.post("/admin/reclaim")
    status = c.get("/status").json()
    assert status["sources"]["audit"]["generations"][0]["state"] == "deleted"
    assert status["sources"]["billing"]["generations"][0]["state"] == "deleted"
    assert not os.path.exists(
        status["sources"]["billing"]["generations"][0]["path"])
    # reclaim did not change the committed publish result
    assert c.get("/managed/batches/B1").json()["result"] == res
    # a new earliest subscriber to a fully reclaimed source gets the standard
    # progress_lost answer (no silent jump, no duplicate delivery)
    fresh = subscribe(c, "audit")
    r = c.get("/sources/audit/stream",
              params={"sub_id": fresh["sub_id"], "cursor": fresh["cursor"]})
    assert r.status_code == 410
    assert r.json()["detail"]["error"] == "progress_lost"


def test_reclaim_waits_for_active_reader(env):
    c = env.client
    d1, d2 = body(["a0"]), body(["b0"])
    register(c, "B1", [("audit", d1), ("billing", d2)])
    upload_all(c, "B1", [("audit", d1), ("billing", d2)])
    commit(c, "B1")
    sub = subscribe(c, "audit")
    with c.stream("GET", "/sources/audit/stream",
                  params={"sub_id": sub["sub_id"],
                          "cursor": sub["cursor"]}) as resp:
        read_n(resp, 1)   # response stays open: an active reader pins the gen
        c.put("/admin/retention", json={"max_bytes": 0})
        bsub = subscribe(c, "billing")
        with c.stream("GET", "/sources/billing/stream",
                      params={"sub_id": bsub["sub_id"],
                              "cursor": bsub["cursor"]}) as bresp:
            brecs = read_n(bresp, 1)
            c.post("/subscribers/%s/ack" % bsub["sub_id"],
                   json={"cursor": brecs[-1]["cursor"]})
        # ack audit too, but the open audit response still blocks deletion
        c.post("/subscribers/%s/ack" % sub["sub_id"],
               json={"cursor": sub["cursor"]})
        report = c.post("/admin/reclaim").json()
        assert report["blocked"] is True
        gen = c.get("/status").json()["sources"]["audit"]["generations"][0]
        assert gen["state"] == "closed" and gen["readers"] == 1


def test_reclaim_does_not_duplicate_records_on_resubscribe(env):
    c = env.client
    d1, d2 = body(["a0"]), body(["b0"])
    register(c, "B1", [("audit", d1), ("billing", d2)])
    upload_all(c, "B1", [("audit", d1), ("billing", d2)])
    commit(c, "B1")
    sub = subscribe(c, "audit")
    recs = stream_n(c, sub, 1)
    c.post("/subscribers/%s/ack" % sub["sub_id"],
           json={"cursor": recs[-1]["cursor"]})
    bsub = subscribe(c, "billing")
    brecs = stream_n(c, bsub, 1)
    c.post("/subscribers/%s/ack" % bsub["sub_id"],
           json={"cursor": brecs[-1]["cursor"]})
    c.put("/admin/retention", json={"max_bytes": 0})
    c.post("/admin/reclaim")
    status = c.get("/status").json()
    assert status["sources"]["audit"]["generations"][0]["state"] == "deleted"
    # a second batch after reclamation continues the per-source seq and
    # subscribers never see the deleted records repeated
    d3, d4 = body(["a1"]), body(["b1"])
    register(c, "B2", [("audit", d3), ("billing", d4)])
    upload_all(c, "B2", [("audit", d3), ("billing", d4)])
    commit(c, "B2")
    fresh = subscribe(c, "audit", mode="earliest")
    recs2 = stream_n(c, fresh, 1)
    assert recs2[0]["data"] == "a1" and recs2[0]["seq"] == 1


# ------------------------------------------------------------- large bodies

def test_large_body_streaming_bounded_memory(env):
    c = env.client
    # many lines, each near the 64 KiB limit; far larger than any reasonable
    # memory budget for a buffered implementation (~2.5 MiB total).
    line = b"x" * (logsvc.MANAGED_MAX_LINE_BYTES - 1) + b"\n"
    n_lines = 40
    d1 = line * n_lines
    d2 = body(["b"])
    register(c, "BIG", [("audit", d1), ("billing", d2)])

    # feed the endpoint in small chunks to prove the validator never needs the
    # whole body in memory
    def chunked(data, size=4096):
        for i in range(0, len(data), size):
            yield data[i:i + size]

    r = c.put("/managed/batches/BIG/sources/audit/body",
              content=chunked(d1))
    assert r.status_code == 200, r.text
    upload(c, "BIG", "billing", d2)
    res = commit(c, "BIG").json()
    audit = next(s for s in res["sources"] if s["source"] == "audit")
    assert audit["record_count"] == n_lines
    assert audit["size"] == len(d1)

    sub = subscribe(c, "audit")
    recs = stream_n(c, sub, n_lines)
    assert recs[0]["end"] == logsvc.MANAGED_MAX_LINE_BYTES
    assert recs[-1]["idx"] == n_lines - 1
    assert (recs[-1]["start"], recs[-1]["end"]) == (
        len(d1) - logsvc.MANAGED_MAX_LINE_BYTES, len(d1))


# ------------------------------------------------------------- restart

def test_restart_recovery_staging_then_commit(env):
    c = env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "R", [("audit", d1), ("billing", d2)])
    upload(c, "R", "audit", d1)
    # simulate an interrupted upload: a temp file is left behind
    tmp = env.svc._staging_path("R", "billing") + ".tmp"
    with open(tmp, "wb") as f:
        f.write(b"partial")
    env.client.close()
    env.svc.db.close()

    svc2 = logsvc.LogService({}, env.db, scan_interval=999,
                             managed_sources=list(MANAGED_SOURCES),
                             managed_dir=str(env.tmp / "managed"))
    c2 = TestClient(logsvc.create_app(svc2))
    try:
        assert not os.path.exists(tmp)                 # temp cleaned on startup
        st = c2.get("/managed/batches/R").json()
        assert st["state"] == "staging"
        billing = next(s for s in st["sources"] if s["source"] == "billing")
        assert billing["upload_state"] == "pending"
        # the fully uploaded body survived and remains committable
        assert upload(c2, "R", "billing", d2).status_code == 200
        r = c2.post("/managed/batches/R/commit")
        assert r.status_code == 201
        sub = subscribe(c2, "audit")
        recs = stream_n(c2, sub, 1)
        assert recs[0]["data"] == "a"
    finally:
        c2.close()
        svc2.db.close()


def test_restart_keeps_committed_batch_and_does_not_duplicate(env):
    c = env.client
    d1, d2 = body(["a0", "a1"]), body(["b0"])
    register(c, "R", [("audit", d1), ("billing", d2)])
    upload_all(c, "R", [("audit", d1), ("billing", d2)])
    res = commit(c, "R").json()
    sub = subscribe(c, "audit")
    recs = stream_n(c, sub, 2)
    c.post("/subscribers/%s/ack" % sub["sub_id"],
           json={"cursor": recs[-1]["cursor"]})
    env.client.close()
    env.svc.db.close()

    svc2 = logsvc.LogService({}, env.db, scan_interval=999,
                             managed_sources=list(MANAGED_SOURCES),
                             managed_dir=str(env.tmp / "managed"))
    c2 = TestClient(logsvc.create_app(svc2))
    try:
        # committed batch is intact and its result is stable
        assert c2.get("/managed/batches/R").json()["result"] == res
        assert c2.post("/managed/batches/R/commit").status_code == 200
        gens = c2.get("/status").json()["sources"]["audit"]["generations"]
        assert len(gens) == 1 and gens[0]["verified"] is True
        # subscriber cursor survives the restart with no duplicate delivery
        with c2.stream("GET", "/sources/audit/stream",
                       params={"sub_id": sub["sub_id"]}) as resp:
            expect_no_records(resp)
    finally:
        c2.close()
        svc2.db.close()


def test_restart_rolls_back_hidden_generation_from_interrupted_commit(
        env, monkeypatch):
    svc, c = env.svc, env.client
    d1, d2 = body(["a"]), body(["b"])
    register(c, "R", [("audit", d1), ("billing", d2)])
    upload_all(c, "R", [("audit", d1), ("billing", d2)])

    # Simulate a process crash after the hidden generations were built but
    # before the single visibility-boundary transaction makes them visible:
    # the first UPDATE inside that boundary aborts the process.
    real_conn = svc.db
    crashed = {"done": False}

    class CrashingConn:
        def __getattr__(self, name):
            return getattr(real_conn, name)

        def execute(self, stmt, *a, **k):
            if not crashed["done"] and isinstance(stmt, str) \
                    and stmt.lstrip().upper().startswith(
                        "UPDATE GENERATIONS SET VERIFIED=1"):
                crashed["done"] = True
                raise SystemExit("simulated crash during commit")
            return real_conn.execute(stmt, *a, **k)

    monkeypatch.setattr(svc, "db", CrashingConn())
    with pytest.raises(SystemExit):
        svc.commit_managed_batch("R")
    monkeypatch.undo()
    env.client.close()
    real_conn.close()

    svc2 = logsvc.LogService({}, env.db, scan_interval=999,
                             managed_sources=list(MANAGED_SOURCES),
                             managed_dir=str(env.tmp / "managed"))
    c2 = TestClient(logsvc.create_app(svc2))
    try:
        # the invisible attempt is fully rolled back; the batch stays staging
        st = c2.get("/managed/batches/R").json()
        assert st["state"] == "staging" and st["all_uploaded"]
        hidden = svc2.db.execute(
            "SELECT COUNT(*) AS n FROM generations WHERE kind='managed'").fetchone()
        assert hidden["n"] == 0
        # the staged bodies still allow a successful commit
        r = c2.post("/managed/batches/R/commit")
        assert r.status_code == 201
        sub = subscribe(c2, "audit")
        assert stream_n(c2, sub, 1)[0]["data"] == "a"
    finally:
        c2.close()
        svc2.db.close()


# ------------------------------------------------------------- integration bits

def test_evidence_ticket_can_select_managed_records(env):
    c = env.client
    d1, d2 = body(["a0", "a1"]), body(["b0"])
    register(c, "B", [("audit", d1), ("billing", d2)])
    upload_all(c, "B", [("audit", d1), ("billing", d2)])
    res = commit(c, "B").json()
    gen = next(s for s in res["sources"] if s["source"] == "audit")
    # whole-generation range made of complete indexed records
    r = c.post("/evidence", json={
        "ticket_no": "INC-1",
        "ranges": [{"source": "audit", "gen_id": gen["gen_id"],
                    "start": 0, "end": gen["size"]}]})
    assert r.status_code == 201, r.text
    assert r.json()["charge_bytes"] == gen["size"]


def test_monitor_rejects_managed_only_sources(env):
    c = env.client
    r = c.post("/monitors", json={
        "round": "r1", "gateway": "audit", "backend": "billing",
        "timeout_ms": 100})
    assert r.status_code == 404
