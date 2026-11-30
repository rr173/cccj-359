"""Unit-level checks for the request-timeout monitoring feature, driving the
service in-process with a paused monitor thread and a tiny fake writer.

These keep scenarios deterministic; end-to-end HTTP coverage lives in
``test_monitor_http.py``.
"""

import itertools
import json
import os
import sys

import pytest

from test_integration import wait_until

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import service as logsvc  # noqa: E402

_seq = itertools.count()


class FakeLog:
    """Minimal append-only log directory with a registry, so a LogService can
    index it exactly like a real source."""

    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.conn = registry_connect(directory)
        self.gen = None
        self.fd = None
        self._create()

    def _create(self):
        import uuid
        path = os.path.join(self.dir, "app.log")
        self.fd = open(path, "xb")
        inode = os.fstat(self.fd.fileno()).st_ino
        gen_id = uuid.uuid4().hex
        seq = self.conn.execute(
            "SELECT value FROM meta WHERE key='next_seq'").fetchone()
        # registry.create_generation handles the counter transaction
        seq = _registry().create_generation(self.conn, gen_id, "app.log",
                                           "app.log", inode)
        self.gen = {"gen_id": gen_id, "seq": seq, "path": path, "inode": inode}

    def write(self, obj):
        if isinstance(obj, bytes):
            data = obj                      # raw: no newline is added
        elif isinstance(obj, str):
            data = obj.encode()
        else:
            data = (json.dumps(obj) + "\n").encode()
        self.fd.write(data)
        self.fd.flush()

    def rotate(self):
        import hashlib
        old = self.gen
        rotated = os.path.join(self.dir, "app.log.%06d" % old["seq"])
        os.rename(old["path"], rotated)
        self.fd.close()
        size = os.path.getsize(rotated)
        h = hashlib.sha256(open(rotated, "rb").read()).hexdigest()
        import uuid
        new_id = uuid.uuid4().hex
        new_fd = open(os.path.join(self.dir, "app.log"), "xb")
        new_inode = os.fstat(new_fd.fileno()).st_ino
        seq = _registry().rotate_txn(self.conn, old["gen_id"], rotated, size, h,
                                     new_id, "app.log", "app.log", new_inode)
        self.fd = new_fd
        self.gen = {"gen_id": new_id, "seq": seq,
                    "path": os.path.join(self.dir, "app.log"),
                    "inode": new_inode}

    def close(self):
        if self.fd is not None:
            self.fd.close()
            self.fd = None
        self.conn.close()


def registry_connect(directory):
    import registry
    return registry.connect(directory)


def _registry():
    import registry
    return registry


@pytest.fixture
def svc_env(tmp_path):
    logsvc.LogService._start_sealer_orig = getattr(
        logsvc.LogService, "_start_sealer", None)
    saved_seal = logsvc.LogService._start_sealer
    saved_mon = logsvc.LogService._start_monitor
    logsvc.LogService._start_sealer = lambda self: None
    logsvc.LogService._start_monitor = lambda self: None
    gw = FakeLog(str(tmp_path / "gw"))
    be = FakeLog(str(tmp_path / "be"))
    svc = logsvc.LogService({"gw": gw.dir, "be": be.dir},
                            str(tmp_path / "svc.sqlite"))
    try:
        yield svc, gw, be
    finally:
        svc.db.close()
        gw.close()
        be.close()
        logsvc.LogService._start_sealer = saved_seal
        logsvc.LogService._start_monitor = saved_mon


def scan(svc):
    svc.scan_once()


def step(svc):
    svc.monitor_step()


def pump(svc):
    """Index new bytes and run one monitoring pass (the background thread
    would do both repeatedly in the real service)."""
    svc.scan_once()
    svc.monitor_step()


def round_state(svc, r):
    return svc.get_monitor_round(r)


def alerts(svc, r=None):
    return svc.claim_monitor_alerts(r, 100)


def test_timely_end_does_not_alert(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    info, created = svc.start_monitor_round("r1", "gw", "be", 100)
    assert created and info["state"] == "waiting"

    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": 1000,
              "event_time": 1000})
    be.write({"round": "r1", "request_id": "q1", "end": True,
              "event_time": 1050})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["state"] == "active"
               and round_state(svc, "r1")["watermark"] ==
               {"gateway": 5000, "backend": 5000},
               msg="round did not become active")
    assert alerts(svc, "r1") == []
    st = round_state(svc, "r1")
    assert st["watermark"] == {"gateway": 5000, "backend": 5000}


def test_late_end_alerts_once_and_never_withdrawn(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 100)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": 1000,
              "event_time": 1000})
    be.write({"round": "r1", "request_id": "q1", "end": True,
              "event_time": 1200})     # 1200 > deadline 1100
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"]["gateway"] == 5000
               and round_state(svc, "r1")["watermark"]["backend"] == 5000,
               msg="watermarks not read")
    got = alerts(svc, "r1")
    assert len(got) == 1
    a = got[0]
    assert a["request_id"] == "q1"
    assert a["start_time"] == 1000 and a["deadline"] == 1100
    pos = a["gateway_position"]
    assert pos["source"] == "gw"
    assert pos["gen_id"] and pos["seq"] == 0 and pos["idx"] == 1
    assert pos["end"] > pos["start"]      # exact start-record byte range
    # replaying doesn't duplicate
    step(svc)
    assert len(alerts(svc, "r1")) == 1
    # ack removes it; unacked re-delivery works
    svc.ack_monitor_alerts([a["alert_id"]])
    assert alerts(svc, "r1") == []


def test_exactly_at_deadline_is_timely(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 100)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": 1000,
              "event_time": 1000})
    be.write({"round": "r1", "request_id": "q1", "end": True,
              "event_time": 1100})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"]["backend"] == 5000,
               msg="watermark not read")
    assert alerts(svc, "r1") == []


def test_watermark_must_reach_deadline_on_both_sides(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 100)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": 1000,
              "event_time": 1000})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 1050})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"]["gateway"] == 5000,
               msg="watermark not read")
    assert alerts(svc, "r1") == []          # backend prefix not at 1100 yet
    be.write({"round": "r1", "kind": "watermark", "watermark": 1100})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"]["backend"] == 1100,
               msg="watermark not read")
    assert len(alerts(svc, "r1")) == 1


def test_records_before_marker_ignored(svc_env):
    svc, gw, be = svc_env
    gw.write({"round": "r1", "request_id": "old", "start": 1, "event_time": 1})
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 10)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "new", "start": 1000,
              "event_time": 1000})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"]["gateway"] == 5000,
               msg="watermark not read")
    got = alerts(svc, "r1")
    assert [a["request_id"] for a in got] == ["new"]


def test_other_rounds_and_non_json_skipped(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 100)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write("not json at all")
    gw.write({"hello": "world"})
    gw.write({"round": "other", "request_id": "x", "start": 1, "event_time": 1})
    gw.write({"round": "r1", "request_id": "q1", "start": 1000,
              "event_time": 1000})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"]["gateway"] == 5000,
               msg="watermark not applied")
    assert len(alerts(svc, "r1")) == 1


def test_retry_same_params_idempotent_conflicts(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    a, created = svc.start_monitor_round("r1", "gw", "be", 100)
    assert created
    b, created2 = svc.start_monitor_round("r1", "gw", "be", 100)
    assert not created2
    assert b["created_at"] == a["created_at"]
    with pytest.raises(logsvc.HTTPException) as e:
        svc.start_monitor_round("r1", "gw", "be", 200)
    assert e.value.status_code == 409
    with pytest.raises(logsvc.HTTPException) as e:
        svc.start_monitor_round("r2", "gw", "be", 100)
    assert e.value.status_code == 409
    with pytest.raises(logsvc.HTTPException):
        svc.start_monitor_round("r3", "gw", "gw", 100)
    with pytest.raises(logsvc.HTTPException):
        svc.start_monitor_round("r4", "gw", "nope", 100)
    with pytest.raises(logsvc.HTTPException):
        svc.start_monitor_round("r5", "gw", "be", 0)
    # after the first round hits a gap, a new round may start
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    scan(svc)
    step(svc)
    svc._set_gap(svc._reload_round("r1"), "gateway", "gw", "simulated")
    c, created3 = svc.start_monitor_round("r2", "gw", "be", 100)
    assert created3


def test_telemetry_retry_is_not_reconsumed(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 100)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": 1000,
              "event_time": 1000})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"] ==
               {"gateway": 5000, "backend": 5000},
               msg="round did not consume both streams")
    pos = round_state(svc, "r1")["read_position"]
    svc.monitor_step()
    pump(svc)
    assert round_state(svc, "r1")["read_position"] == pos
    assert len(alerts(svc, "r1")) == 1


def test_zero_byte_data_and_partial_lines(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 10)
    gw.write(b'{"round":"r1","kind":"round_start"}\n{"round":"r1","req')
    be.write(b'{"round":"r1","kind":"round_start"}\n')
    scan(svc)
    step(svc)
    # the partial line must not be consumed; once completed it is used
    gw.write(b'uest_id":"q1","start":5,"event_time":5}\n')
    gw.write({"round": "r1", "kind": "watermark", "watermark": 100})
    be.write({"round": "r1", "request_id": "q1", "end": True,
              "event_time": 90})
    be.write({"round": "r1", "kind": "watermark", "watermark": 100})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"] ==
               {"gateway": 100, "backend": 100},
               msg="watermark not read")
    got = alerts(svc, "r1")
    assert [a["request_id"] for a in got] == ["q1"]


def test_gap_freezes_decisions_but_keeps_existing_alerts(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    svc.start_monitor_round("r1", "gw", "be", 100)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": 1000,
              "event_time": 1000})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["state"] == "active"
               and round_state(svc, "r1")["watermark"] ==
               {"gateway": 5000, "backend": 5000},
               msg="round did not become active")
    assert len(alerts(svc, "r1")) == 1
    # now a second request would be due but the backend gen is destroyed
    gw.write({"round": "r1", "request_id": "q2", "start": 2000,
              "event_time": 2000})
    scan(svc)
    step(svc)
    # simulate an unrecoverable gap
    svc._set_gap(svc._reload_round("r1"), "backend", "be", "test gap",
                 gen_id="dead", seq=0, idx=0)
    before = len(alerts(svc, "r1"))
    step(svc)
    assert len(alerts(svc, "r1")) == before
    st = round_state(svc, "r1")
    assert st["state"] == "gap"
    assert st["gap"]["source"] == "be" and st["gap"]["gen_id"] == "dead"


# ------------------------------------------------- coverage / gap behaviour

def _round(svc, r="r1", timeout=100, gateway="gw", backend="be"):
    return svc.start_monitor_round(r, gateway, backend, timeout)[0]


def test_unverifiable_generation_reports_gap(svc_env):
    """An unread generation that cannot be verified is an unrecoverable gap:
    the round names its source and position and stops deciding."""
    svc, gw, be = svc_env
    scan(svc)
    _round(svc)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    scan(svc)
    step(svc)                     # markers found; both sides at idx 1
    gw.write({"round": "r1", "request_id": "q1", "start": True,
              "event_time": 1})
    scan(svc)
    os.unlink(gw.gen["path"])
    open(gw.gen["path"], "wb").close()      # replaced by a stranger file
    # an OPEN generation is declared lost only after several consecutive
    # failed checks (rotation window tolerance), like the scanner does
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["state"] == "gap",
               msg="gap not reported for an unverifiable generation")
    st = round_state(svc, "r1")
    assert st["state"] == "gap"
    assert st["gap"]["source"] == "gw"
    assert st["gap"]["seq"] == 0
    assert st["gap"]["gen_id"] == gw.gen["gen_id"]


def test_unread_reclaimed_records_come_from_cache(svc_env):
    """Before a reclaimed file disappears the service keeps bytes a running
    round has not consumed; they still decide, so normal rotation keeps
    working."""
    svc, gw, be = svc_env
    scan(svc)
    _round(svc)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    scan(svc)
    gw.write({"round": "r1", "request_id": "q1", "start": True,
              "event_time": 1000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    scan(svc)
    step(svc)                      # consumes markers, nothing else
    # rotate the gateway so the start record's file becomes reclaimable
    gw.rotate()
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    scan(svc)
    # reclamation (retention is unlimited by default here) is manual: cache
    # the region just like _delete_file_and_mark would, then drop the file
    old = dict(svc.db.execute(
        "SELECT * FROM generations WHERE source='gw' AND seq=0").fetchone())
    svc._cache_coverage_region(old, 0, old["indexed_bytes"])
    os.unlink(old["path"])
    with svc.lock:
        svc.db.execute("UPDATE generations SET state='deleted' WHERE gen_id=?",
                       (old["gen_id"],))
    # a new service process must resume from the persisted cache
    db_path = _db_path(svc)
    svc.db.close()
    svc2 = logsvc.LogService({"gw": gw.dir, "be": be.dir}, db_path)
    try:
        for _ in range(4):
            svc2.scan_once()
            svc2.monitor_step()
        got = svc2.claim_monitor_alerts("r1")
        assert [a["request_id"] for a in got] == ["q1"]
    finally:
        svc2.db.close()


def _db_path(svc):
    with svc.lock:
        return svc.db.execute("PRAGMA database_list").fetchone()[2]


def test_sealed_tail_line_is_not_protocol(svc_env):
    """A closed generation's newline-less tail is delivered as a record by the
    follower but must never be interpreted as protocol data."""
    svc, gw, be = svc_env
    scan(svc)
    _round(svc)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    # a well-formed protocol line WITHOUT its newline is a sealed tail
    gw.fd.write(b'{"round":"r1","request_id":"tail","start":true,'
                b'"event_time":1}')
    gw.fd.flush()
    gw.rotate()
    gw.write({"round": "r1", "kind": "watermark", "watermark": 10000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 10000})
    scan(svc)
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["watermark"] ==
               {"gateway": 10000, "backend": 10000},
               msg="round did not consume both sides")
    assert svc.claim_monitor_alerts("r1") == []


def test_missing_end_alerts_once_when_watermark_passes(svc_env):
    svc, gw, be = svc_env
    scan(svc)
    _round(svc)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    for rid, ts in (("a", 100), ("b", 200), ("c", 300)):
        gw.write({"round": "r1", "request_id": rid, "start": True,
                  "event_time": ts})
    be.write({"round": "r1", "request_id": "b", "end": True,
              "event_time": 250})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 10000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 10000})
    wait_until(lambda: (pump(svc) or True) and
               len(svc.claim_monitor_alerts("r1")) == 2,
               msg="expected two timeouts")
    got = svc.claim_monitor_alerts("r1")
    assert [a["request_id"] for a in got] == ["a", "c"]
    assert [a["deadline"] for a in got] == [200, 400]
    # re-running never duplicates
    for _ in range(3):
        pump(svc)
    assert len(svc.claim_monitor_alerts("r1")) == 2


def test_sides_read_independently(svc_env):
    """Each side advances its own cursor as soon as its records are indexed;
    one side never waits for the other."""
    svc, gw, be = svc_env
    scan(svc)
    _round(svc)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    for i in range(3):
        gw.write({"round": "r1", "request_id": "g%d" % i, "start": True,
                  "event_time": i})
    scan(svc)
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["read_position"]["gateway"]["idx"] == 4,
               msg="gateway did not advance independently")
    st = round_state(svc, "r1")
    assert st["read_position"]["backend"]["idx"] == 1   # marker only
    assert st["watermark"] == {"gateway": None, "backend": None}
    for i in range(2):
        be.write({"round": "r1", "request_id": "g%d" % i, "end": True,
                  "event_time": i})
    wait_until(lambda: (pump(svc) or True) and
               round_state(svc, "r1")["read_position"]["backend"]["idx"] == 3,
               msg="backend did not advance independently")


def test_cursor_not_skipped_when_generation_partly_unavailable(svc_env):
    """A reclaimed generation may have only its prefix cached.  The prefix is
    consumed and can still prove a timeout; the first missing record is
    reported as the gap."""
    svc, gw, be = svc_env
    scan(svc)
    _round(svc)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": True,
              "event_time": 100})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 10000})
    gw.write({"round": "r1", "request_id": "q2", "start": True,
              "event_time": 20000})
    scan(svc)
    step(svc)                    # consumes markers only
    old = dict(svc.db.execute(
        "SELECT * FROM generations WHERE source='gw' AND seq=0").fetchone())
    # cache only up to the gateway watermark (idx 2); q2 (idx 3) is a hole
    rec = dict(svc.db.execute(
        "SELECT * FROM records WHERE gen_id=? AND idx=2",
        (old["gen_id"],)).fetchone())
    svc._cache_coverage_region(old, 0, rec["end"])
    os.unlink(old["path"])
    with svc.lock:
        svc.db.execute("UPDATE generations SET state='deleted' WHERE gen_id=?",
                       (old["gen_id"],))
    be.write({"round": "r1", "kind": "watermark", "watermark": 10000})
    scan(svc)
    step(svc)
    st = round_state(svc, "r1")
    assert st["state"] == "gap"              # q2 is unrecoverable
    assert st["gap"]["idx"] == 3
    # the cached prefix (q1 + gateway watermark) was consumed before the gap
    got = svc.claim_monitor_alerts("r1")
    assert [a["request_id"] for a in got] == ["q1"]


def test_gap_only_freezes_the_broken_side(svc_env):
    """After a gateway gap the backend still advances; an alert already proven
    by the pre-gap prefixes remains claimable."""
    svc, gw, be = svc_env
    scan(svc)
    _round(svc)
    gw.write({"round": "r1", "kind": "round_start"})
    be.write({"round": "r1", "kind": "round_start"})
    gw.write({"round": "r1", "request_id": "q1", "start": True,
              "event_time": 100})
    gw.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    be.write({"round": "r1", "kind": "watermark", "watermark": 5000})
    wait_until(lambda: (pump(svc) or True) and
               len(svc.claim_monitor_alerts("r1")) == 1,
               msg="first alert not produced")
    # gateway now has two more unread records; only the first can be cached,
    # the second is an unrecoverable hole that must be reported as a gap
    gw.write({"round": "r1", "request_id": "q2", "start": True,
              "event_time": 6000})
    gw.write({"round": "r1", "request_id": "q3", "start": True,
              "event_time": 7000})
    scan(svc)
    old = dict(svc.db.execute(
        "SELECT * FROM generations WHERE source='gw' AND seq=0").fetchone())
    q2_end = dict(svc.db.execute(
        "SELECT \"end\" AS e FROM records WHERE gen_id=? AND idx=3",
        (old["gen_id"],)).fetchone())["e"]
    cur = round_state(svc, "r1")["read_position"]["gateway"]["idx"]
    cur_start = dict(svc.db.execute(
        "SELECT start FROM records WHERE gen_id=? AND idx=?",
        (old["gen_id"], cur)).fetchone())["start"]
    svc._cache_coverage_region(old, cur_start, q2_end)   # q2 only
    os.unlink(old["path"])
    with svc.lock:
        svc.db.execute("UPDATE generations SET state='deleted' WHERE gen_id=?",
                       (old["gen_id"],))
    be.write({"round": "r1", "request_id": "q1", "end": True,
              "event_time": 4000})          # too late: alert stays
    be.write({"round": "r1", "kind": "watermark", "watermark": 60000})
    scan(svc)
    step(svc)
    st = round_state(svc, "r1")
    assert st["state"] == "gap"
    assert st["gap"]["source"] == "gw"
    assert st["gap"]["idx"] == 4                  # q3 is the missing record
    assert st["watermark"]["backend"] >= 60000    # backend kept advancing
    got = svc.claim_monitor_alerts("r1")
    assert [a["request_id"] for a in got] == ["q1"]
