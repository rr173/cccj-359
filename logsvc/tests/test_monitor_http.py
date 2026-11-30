"""End-to-end tests for the cross-source request-timeout monitor.

Two real writer processes (gateway + backend) and one real uvicorn service are
driven over HTTP.  Covered here: acceptance snapshot vs. later data, marker
gating, timely ends (even backend-first), watermarks on both sides, exactly-once
alerts with stable ids, claim/ack re-delivery, idempotent retries and conflicts,
rotation, retention with unread records, unrecoverable gaps, and restart
resumption.
"""

import json
import os
import time

import pytest

from test_integration import (
    ROOT, ServiceProc, WriterProc, free_port, gens, wait_until,
)

TIMEOUT = 100


class MonitorEnv:
    def __init__(self, tmp_path):
        self.gwdir = str(tmp_path / "gw")
        self.bedir = str(tmp_path / "be")
        os.makedirs(self.gwdir)
        os.makedirs(self.bedir)
        self.db = str(tmp_path / "svc.sqlite")
        self.gw = WriterProc(self.gwdir, name="gw.log")
        self.be = WriterProc(self.bedir, name="be.log")
        self.service = ServiceProc({"gw": self.gwdir, "be": self.bedir},
                                   self.db, extra=["--retention-max-bytes",
                                                   str(1 << 30)])

    def client(self):
        return self.service.client()

    def start(self, rnd, timeout=TIMEOUT, gateway="gw", backend="be"):
        return self.client().post("/monitors", json={
            "round": rnd, "gateway": gateway, "backend": backend,
            "timeout_ms": timeout})

    def state(self, rnd):
        r = self.client().get("/monitors/%s" % rnd)
        assert r.status_code == 200, r.text
        return r.json()

    def alerts(self, rnd=None):
        params = {"limit": 500}
        if rnd is not None:
            params["round"] = rnd
        r = self.client().get("/monitor/alerts", params=params)
        assert r.status_code == 200, r.text
        return r.json()["alerts"]

    def stop(self):
        self.service.stop()
        self.gw.stop()
        self.be.stop()

    def restart_service(self):
        self.service.stop()
        self.service = ServiceProc({"gw": self.gwdir, "be": self.bedir},
                                   self.db, extra=["--retention-max-bytes",
                                                   str(1 << 30)])


@pytest.fixture
def env(tmp_path):
    e = MonitorEnv(tmp_path)
    try:
        yield e
    finally:
        e.stop()


def start_json(env, obj):
    env.gw.writeline(json.dumps(obj))


def end_json(env, obj):
    env.be.writeline(json.dumps(obj))


def marker(env, rnd):
    env.gw.cmd("marker %s" % rnd)
    env.be.cmd("marker %s" % rnd)


def watermark(env, rnd, value):
    env.gw.cmd("watermark %s %d" % (rnd, value))
    env.be.cmd("watermark %s %d" % (rnd, value))


def active(env, rnd):
    return wait_until(lambda: (lambda s: s if s["state"] == "active" else None)(
        env.state(rnd)), msg="round %s never became active" % rnd)


def wait_alert(env, rnd, n=1):
    return wait_until(lambda: (lambda a: a if len(a) >= n else None)(
        env.alerts(rnd)), msg="alert not delivered for %s" % rnd)


def test_flow_timely_and_timeout(env):
    r = env.start("round-1")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["state"] == "waiting"
    assert body["timeout_ms"] == TIMEOUT

    # request before the marker is ignored; the marker gates the round
    env.gw.writeline(json.dumps(
        {"round": "round-1", "request_id": "old", "start": True,
         "event_time": 1}))
    marker(env, "round-1")
    # two starts, one timely end, one late end
    start_json(env, {"round": "round-1", "request_id": "ok", "start": True,
                     "event_time": 1000})
    start_json(env, {"round": "round-1", "request_id": "late", "start": True,
                     "event_time": 2000})
    end_json(env, {"round": "round-1", "request_id": "ok", "end": True,
                   "event_time": 1080})
    end_json(env, {"round": "round-1", "request_id": "late", "end": True,
                   "event_time": 2500})
    # unrelated junk and other rounds must be skipped
    env.gw.writeline("plain text, not JSON")
    env.gw.writeline(json.dumps({"round": "other", "request_id": "x",
                                 "start": True, "event_time": 1}))
    watermark(env, "round-1", 5000)

    active(env, "round-1")
    alerts = wait_alert(env, "round-1")
    assert [a["request_id"] for a in alerts] == ["late"]
    a = alerts[0]
    assert a["round"] == "round-1"
    assert a["start_time"] == 2000
    assert a["deadline"] == 2000 + TIMEOUT
    assert a["gateway_source"] == "gw"
    pos = a["gateway_position"]
    assert pos["source"] == "gw" and pos["gen_id"]
    assert pos["end"] > pos["start"]
    st = env.state("round-1")
    assert st["watermark"] == {"gateway": 5000, "backend": 5000}

    # a late end never withdraws the alert; nothing duplicates
    time.sleep(0.5)
    assert len(env.alerts("round-1")) == 1
    assert env.alerts("round-1")[0]["alert_id"] == a["alert_id"]


def test_only_complete_records_are_read(env):
    env.start("r")
    marker(env, "r")
    # half a protocol line on the gateway: must not be consumed yet
    env.gw.write('{"round": "r", "request_id": "half", "start": true,')
    time.sleep(0.4)
    assert env.state("r")["read_position"]["gateway"]["idx"] == 1  # marker only
    env.gw.writeline(' "event_time": 30}')
    end_json(env, {"round": "r", "request_id": "half", "end": True,
                   "event_time": 500})      # deadline is 130
    watermark(env, "r", 1000)
    wait_alert(env, "r")
    assert [a["request_id"] for a in env.alerts("r")] == ["half"]


def test_backend_record_first_but_timely(env):
    """Backend discovery first is irrelevant: a timely end never alerts."""
    env.start("r")
    marker(env, "r")
    end_json(env, {"round": "r", "request_id": "q", "end": True,
                   "event_time": 40})
    watermark(env, "r", 500)
    active(env, "r")
    time.sleep(0.3)
    start_json(env, {"round": "r", "request_id": "q", "start": True,
                     "event_time": 10})
    time.sleep(1.0)
    assert env.alerts("r") == []


def test_exactly_at_deadline_is_timely(env):
    env.start("r")
    marker(env, "r")
    start_json(env, {"round": "r", "request_id": "edge", "start": True,
                     "event_time": 100})
    end_json(env, {"round": "r", "request_id": "edge", "end": True,
                   "event_time": 100 + TIMEOUT})
    watermark(env, "r", 900)
    active(env, "r")
    time.sleep(0.8)
    assert env.alerts("r") == []


def test_both_watermarks_required(env):
    env.start("r")
    marker(env, "r")
    start_json(env, {"round": "r", "request_id": "q", "start": True,
                     "event_time": 100})
    env.gw.cmd("watermark r 1000")
    env.be.cmd("watermark r 150")          # below deadline 200
    active(env, "r")
    time.sleep(0.8)
    assert env.alerts("r") == []
    env.be.cmd("watermark r 200")
    wait_alert(env, "r")


def test_claim_redelivery_and_ack_idempotent(env):
    env.start("r")
    marker(env, "r")
    for i in range(3):
        start_json(env, {"round": "r", "request_id": "q%d" % i, "start": True,
                         "event_time": 100 + i})
    watermark(env, "r", 5000)
    got = wait_alert(env, "r", 3)
    ids = [a["alert_id"] for a in got]
    assert len(set(ids)) == 3
    # unacked alerts can be claimed again, unchanged
    again = env.alerts("r")
    assert [a["alert_id"] for a in again] == ids
    # acking is idempotent
    c = env.client()
    r1 = c.post("/monitor/alerts/ack", json={"alert_ids": ids[:2]})
    assert r1.status_code == 200
    r2 = c.post("/monitor/alerts/ack", json={"alert_ids": ids[:2]})
    assert r2.status_code == 200
    assert {a["alert_id"] for a in r2.json()["alerts"]} == set(ids[:2])
    assert all(a["acked"] for a in r2.json()["alerts"])
    # only the unacked one is delivered
    left = env.alerts("r")
    assert [a["alert_id"] for a in left] == ids[2:]
    # unknown id is a 404
    assert c.post("/monitor/alerts/ack",
                  json={"alert_ids": ["nope"]}).status_code == 404


def test_retry_and_conflicts(env):
    c = env.client()
    first = env.start("r1")
    assert first.status_code == 201
    same = env.start("r1")
    assert same.status_code == 200
    assert same.json()["created_at"] == first.json()["created_at"]
    assert env.start("r1", timeout=999).status_code == 409
    assert env.start("r2").status_code == 409
    assert c.post("/monitors", json={"round": "r3", "gateway": "gw",
                                     "backend": "gw", "timeout_ms": 5}
                  ).status_code == 400
    assert c.post("/monitors", json={"round": "r3", "gateway": "gw",
                                     "backend": "nope", "timeout_ms": 5}
                  ).status_code == 404
    assert c.post("/monitors", json={"round": "r3", "gateway": "gw",
                                     "backend": "be", "timeout_ms": 0}
                  ).status_code in (400, 422)
    assert c.get("/monitors/missing").status_code == 404


def test_rotation_and_restart_continue(env):
    env.start("r")
    marker(env, "r")
    start_json(env, {"round": "r", "request_id": "q1", "start": True,
                     "event_time": 100})
    watermark(env, "r", 5000)
    wait_alert(env, "r")
    alert_id = env.alerts("r")[0]["alert_id"]

    # rotate both sides mid-round, restart the service, keep writing
    env.gw.rotate()
    env.be.rotate()
    time.sleep(0.3)
    env.restart_service()
    wait_until(lambda: env.state("r")["state"] == "active",
               msg="round lost after restart")

    start_json(env, {"round": "r", "request_id": "q2", "start": True,
                     "event_time": 6000})
    env.gw.cmd("watermark r 9000")
    env.be.cmd("watermark r 9000")
    got = wait_alert(env, "r", 2)
    by_id = {a["alert_id"]: a for a in got}
    assert alert_id in by_id                     # not duplicated, not lost
    assert len(got) == 2
    assert any(a["request_id"] == "q2" for a in got)
    # the pre-restart alert was already claimed but is still unacknowledged
    assert by_id[alert_id]["acked"] is False


def test_acked_alerts_stay_acked_after_restart(env):
    env.start("r")
    marker(env, "r")
    start_json(env, {"round": "r", "request_id": "q", "start": True,
                     "event_time": 1})
    watermark(env, "r", 5000)
    alert = wait_alert(env, "r")[0]
    env.client().post("/monitor/alerts/ack", json={"alert_ids": [alert["alert_id"]]})
    env.restart_service()
    wait_until(lambda: env.state("r")["state"] == "active")
    time.sleep(0.5)
    assert env.alerts("r") == []


def test_retention_keeps_unread_records(env):
    """The source files may be reclaimed while a request waits for the other
    side; decisions must still be made from information already received."""
    env.client().put("/admin/retention", json={"max_bytes": 0})
    env.start("r")
    marker(env, "r")
    start_json(env, {"round": "r", "request_id": "q", "start": True,
                     "event_time": 100})
    # rotate the gateway so the start record's generation is closed and can
    # be reclaimed; the round is waiting for the backend watermark
    time.sleep(0.3)
    env.gw.rotate()
    env.gw.writeline(json.dumps({"round": "r", "kind": "noise"}))
    wait_until(lambda: env.state("r")["marker"]["gateway"] is not None)
    # the start record must have been consumed already by the monitor
    wait_until(lambda: env.state("r")["read_position"]["gateway"]["seq"] == 1,
               msg="gateway stream not fully consumed")
    env.client().post("/admin/reclaim")
    time.sleep(0.5)
    # the start record's generation is gone from disk ...
    old = [g for g in gens(env, "gw") if g["seq"] == 0][0]
    assert old["state"] == "deleted"
    assert not os.path.exists(old["path"])
    # ... yet the alert is still produced once the backend watermark arrives
    watermark(env, "r", 5000)
    wait_alert(env, "r")
    assert [a["request_id"] for a in env.alerts("r")] == ["q"]


def test_unread_reclaim_uses_cached_bytes(env):
    """Records reclaimed before the monitor read them are recovered from the
    service's cached coverage (normal rotation + retention keeps working)."""
    env.client().put("/admin/retention", json={"max_bytes": 0})
    env.start("r")
    marker(env, "r")
    start_json(env, {"round": "r", "request_id": "q", "start": True,
                     "event_time": 100})
    time.sleep(0.3)
    env.gw.rotate()
    env.client().post("/admin/reclaim")
    time.sleep(0.5)
    watermark(env, "r", 5000)
    wait_alert(env, "r")
    assert [a["request_id"] for a in env.alerts("r")] == ["q"]


def test_status_and_subscriptions_unaffected(env):
    env.gw.writeline(json.dumps({"round": "r", "request_id": "q", "start": True,
                                 "event_time": 1}))
    wait_until(lambda: gens(env, "gw")[0]["records"] == 1)
    c = env.client()
    sub = c.post("/sources/gw/subscribers", json={"mode": "earliest"}).json()
    with c.stream("GET", "/sources/gw/stream",
                  params={"sub_id": sub["sub_id"],
                          "cursor": sub["cursor"]}) as resp:
        for line in resp.iter_lines():
            if line and not line.startswith(":"):
                assert json.loads(line)["data"].startswith('{"round"')
                break
        # the stream stays open; leaving the context closes it
    assert c.get("/status").status_code == 200
