"""Phase 1L — lease arbitration wired through the REAL live endpoints.

This is the integration counterpart to test_switch_lease.py (which tests the manager
in isolation). Here we drive the actual /api/live/start, /stats and /cleanup handlers
in AI_PCAP_merged — the doors the frontend uses — proving the acquire/heartbeat/release
triad is really paired to the capture lifecycle, not just to the /lease/* endpoints.

No switch and no HTTP server: live_erspan is faked, and the handler is a stand-in with
just the surface the endpoints touch. The lease manager is swapped for a fake-clock one
so TTL/heartbeat are deterministic.
"""

import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import AI_PCAP_merged as m
from switch_lease import LeaseManager, EventBus


# ── fakes ────────────────────────────────────────────────────────────────────

class _Headers(dict):
    def get(self, k, default=None):
        for kk, vv in self.items():
            if kk.lower() == str(k).lower():
                return vv
        return default


class FakeHandler:
    """Enough of BaseHTTPRequestHandler for the live endpoints + _live_send_json."""

    def __init__(self, path, user, body=None):
        self.path = path
        self.current_user = user
        raw = json.dumps(body).encode() if body is not None else b""
        self.rfile = io.BytesIO(raw)
        self.headers = _Headers({"Content-Length": str(len(raw))})
        self.wfile = io.BytesIO()
        self.status = 200
        self.sent_headers = {}

    def send_response(self, code):
        self.status = code

    def send_header(self, k, v):
        self.sent_headers[k] = v

    def end_headers(self):
        pass

    def json(self):
        try:
            return json.loads(self.wfile.getvalue().decode() or "{}")
        except Exception:
            return {}


class FakeErspan:
    """Records switch operations; never touches hardware. start_live_ok toggles a
    simulated switch-setup failure."""

    def __init__(self):
        self.started, self.cleaned = [], []
        self.start_live_ok = True

    def start_live(self, **kw):
        self.started.append(kw)
        if not self.start_live_ok:
            return {"ok": False, "error": "simulated switch failure"}
        return {"ok": True, "switch_ip": kw.get("switch_ip")}

    def cleanup_live(self, switch_ip, owner=""):
        self.cleaned.append(switch_ip)
        return {"ok": True}

    def live_stats(self, switch_ip, since_seq, owner=""):
        return {"running": True, "switch_ip": switch_ip}

    def pause_live(self, s, owner=""):
        return {"ok": True}

    def resume_live(self, s, owner=""):
        return {"ok": True}

    def forget_live(self, s, owner=""):
        return {"ok": True}


@pytest.fixture
def env(monkeypatch):
    """A fresh fake-clock lease manager + fake erspan, wired into the module globals
    the endpoints read. Yields (t, bus, events, erspan) — t is the mutable clock."""
    t = [1000.0]
    events = []
    bus = EventBus()
    mgr = LeaseManager(ttl=10.0, max_lease=100.0, claim_window=5.0,
                       grace=20.0, extend_step=20.0,
                       max_sessions_per_ip=1, global_cap=5,
                       clock=lambda: t[0], start_reaper=False, notify=bus.publish)
    # bus events also captured to a list for assertions (in addition to fan-out queues)
    orig_publish = bus.publish

    def _cap(owner, ev):
        events.append((owner, ev["event"]))
        orig_publish(owner, ev)

    mgr._notify = _cap
    erspan = FakeErspan()
    monkeypatch.setattr(m, "_LEASE", mgr)
    monkeypatch.setattr(m, "_LEASE_BUS", bus)
    monkeypatch.setattr(m, "_live_erspan", erspan)
    monkeypatch.setattr(m, "_LIVE_LEASE_COORDS", {})
    return t, bus, events, erspan


def _start(user, switch_ip="10.0.0.1", **body):
    h = FakeHandler("/api/live/start", user, dict(switch_ip=switch_ip, **body))
    m._live_do_POST(h)
    return h


def _post(path, user, **body):
    h = FakeHandler(path, user, body)
    m._live_do_POST(h)
    return h


def _stats(user, switch_ip="10.0.0.1"):
    h = FakeHandler(f"/api/live/stats?switch_ip={switch_ip}", user)
    m._live_do_GET(h)
    return h


# ── the user1 / user2 time-share, through the real doors ──────────────────────

def test_second_user_blocked_on_same_switch(env):
    a = _start("alice", source_port="1:1")
    assert a.status == 200 and a.json().get("ok") is True
    b = _start("bob", source_port="1:1")
    assert b.status == 409
    assert b.json().get("busy") is True


def test_cleanup_releases_lease_and_promotes_waiter(env):
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    # bob is blocked, joins the waitlist through the real lease endpoint
    assert _start("bob", source_port="1:1").status == 409
    w = _post("/api/live/lease/wait", "bob", switch_ip="10.0.0.1", source="1:1")
    assert w.json()["position"] == 1
    # alice stops via the real cleanup endpoint → switch freed → bob promoted+notified
    c = _post("/api/live/cleanup", "alice", switch_ip="10.0.0.1")
    assert c.json().get("ok") is True
    assert "10.0.0.1" in erspan.cleaned              # real teardown ran
    assert ("bob", "your_turn") in events            # bob got the notification
    # and bob can now actually start
    assert _start("bob", source_port="1:1").json().get("ok") is True


def test_stats_poll_heartbeats_and_keeps_lease_alive(env):
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    # advance past TTL in steps, but alice keeps polling stats each step
    for _ in range(4):
        t[0] += 8
        assert _stats("alice").json().get("running") is True
        m._LEASE.tick()
    # bob still cannot take it — the poll kept alice's lease alive
    assert _start("bob", source_port="1:1").status == 409


def test_lease_expires_when_client_stops_polling(env):
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    t[0] += 11                                        # past TTL, no stats poll
    m._LEASE.tick()
    assert ("alice", "lease_expired") in events
    assert _start("bob", source_port="1:1").json().get("ok") is True   # now free


def test_switch_setup_failure_releases_lease(env):
    t, bus, events, erspan = env
    erspan.start_live_ok = False
    r = _start("alice", source_port="1:1")
    assert r.status == 400 and r.json().get("ok") is False
    # the lease must NOT be stuck — bob can start immediately
    erspan.start_live_ok = True
    assert _start("bob", source_port="1:1").json().get("ok") is True


def test_different_port_same_switch_hits_capacity(env):
    _start("alice", source_port="1:1")
    r = _start("bob", source_port="1:2")             # 1 mirror session per switch
    assert r.status == 409
    assert r.json().get("state") == "switch-capacity"


def test_pause_does_not_release_lease(env):
    _start("alice", source_port="1:1")
    _post("/api/live/stop_capture", "alice", switch_ip="10.0.0.1")   # pause, not stop
    # alice still owns the switch while paused
    assert _start("bob", source_port="1:1").status == 409


def test_reentrant_start_same_user_ok(env):
    assert _start("alice", source_port="1:1").json().get("ok") is True
    assert _start("alice", source_port="1:1").json().get("ok") is True   # refresh, no conflict


def test_wait_then_release_pushes_your_turn_over_sse(env):
    """The SSE path end-to-end: bob queues via /lease/wait and subscribes the bus
    (as the /lease-events endpoint does); alice's /cleanup must push a 'your_turn'
    onto bob's queue with a relative claim countdown."""
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    assert _start("bob", source_port="1:1").status == 409
    _post("/api/live/lease/wait", "bob", switch_ip="10.0.0.1", source="1:1")
    q = bus.subscribe("bob")                              # bob's SSE connection
    _post("/api/live/cleanup", "alice", switch_ip="10.0.0.1")
    ev = q.get_nowait()
    assert ev["event"] == "your_turn" and ev["switch_ip"] == "10.0.0.1"
    assert isinstance(ev.get("claim_in"), (int, float))  # UI countdown value present


def test_unwait_removes_from_queue_and_promotes_next(env):
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    _post("/api/live/lease/wait", "bob", switch_ip="10.0.0.1", source="1:1")
    _post("/api/live/lease/wait", "carol", switch_ip="10.0.0.1", source="1:1")
    _post("/api/live/lease/unwait", "bob", switch_ip="10.0.0.1", source="1:1")   # bob leaves
    _post("/api/live/cleanup", "alice", switch_ip="10.0.0.1")
    assert ("carol", "your_turn") in events              # carol promoted
    assert ("bob", "your_turn") not in events            # bob no longer queued


def test_server_keepalive_keeps_running_capture_from_expiring(monkeypatch):
    """A running capture's lease must be kept alive by the SERVER (capture liveness),
    not by browser polling. Otherwise a backgrounded dashboard lets the lease lapse at
    TTL and the next user's acquire() reaps it — terminating a live capture. When the
    capture stops, the keepalive stops and the lease expires normally."""
    t = [1000.0]
    mgr = LeaseManager(ttl=10.0, max_lease=1000.0, claim_window=5.0,
                       start_reaper=False, clock=lambda: t[0])
    monkeypatch.setattr(m, "_LEASE", mgr)
    monkeypatch.setattr(m, "_LIVE_LEASE_COORDS",
                        {"10.0.0.1": {"owner": "alice", "source": "port:1:1",
                                      "direction": "both", "token": None}})
    live = {"running": True}

    class FE:
        def is_running(self, ip, owner=""):
            return live["running"]
    monkeypatch.setattr(m, "_live_erspan", FE())

    mgr.acquire("alice", "10.0.0.1", "port:1:1")          # deadline 1010
    # near TTL, no browser poll — but the server keepalive refreshes because it's running
    t[0] = 1008.0; m._live_lease_keepalive_once()
    t[0] = 1015.0; mgr.tick()                             # past original 1010 deadline
    assert mgr.acquire("bob", "10.0.0.1", "port:1:1")["ok"] is False   # still alice's — survived
    # capture stops → keepalive no longer refreshes → lease expires and frees the switch
    live["running"] = False
    t[0] = 1030.0; m._live_lease_keepalive_once(); mgr.tick()
    assert mgr.acquire("bob", "10.0.0.1", "port:1:1")["ok"] is True


def test_same_user_restart_does_not_terminate_existing_capture(monkeypatch):
    """Regression: a second /start on an already-running switch (same user — e.g. two
    tabs of the shared login, or a re-click) used to acquire the lease reentrantly,
    get an 'already running' error from start_live, then RELEASE the lease — whose
    cleanup callback tore down the still-running capture. The re-start must instead be
    a no-op error with the original capture fully intact. Distinct users are unaffected
    (they're refused at the lease before start_live)."""
    bus = EventBus()
    mgr = LeaseManager(ttl=90, max_lease=900, claim_window=60, max_sessions_per_ip=1,
                       global_cap=5, start_reaper=False, notify=bus.publish)
    mgr.set_cleanup(m._lease_cleanup)                    # production wiring
    monkeypatch.setattr(m, "_LEASE", mgr)
    monkeypatch.setattr(m, "_LEASE_BUS", bus)
    monkeypatch.setattr(m, "_LIVE_LEASE_COORDS", {})

    class StatefulErspan:
        def __init__(self): self.running = {}; self.torn = []
        def start_live(self, **k):
            key = (k.get("owner", ""), k.get("switch_ip", ""))
            if self.running.get(key):
                return {"ok": False, "error": "A live capture is already running. Stop it first."}
            self.running[key] = True
            return {"ok": True, "switch_ip": k.get("switch_ip"), "mirror_name": "AI_CAPTURE"}
        def is_running(self, ip, owner=""): return bool(self.running.get((owner, ip)))
        def cleanup_live(self, ip, owner=""):
            self.torn.append((owner, ip)); self.running.pop((owner, ip), None); return {"ok": True}
    erspan = StatefulErspan()
    monkeypatch.setattr(m, "_live_erspan", erspan)

    assert _start("alice", source_port="1:1").json().get("ok") is True
    assert erspan.is_running("10.0.0.1", "alice") is True
    # alice re-starts the same switch → error, but capture MUST survive
    r = _start("alice", source_port="1:1")
    assert r.status == 400
    assert "already running" in (r.json().get("error") or "").lower()
    assert erspan.is_running("10.0.0.1", "alice") is True        # capture intact
    assert erspan.torn == []                                     # nothing was torn down
    # a DISTINCT user is still refused up front, and alice keeps running
    assert _start("bob", source_port="1:1").status == 409
    assert erspan.is_running("10.0.0.1", "alice") is True


def test_lease_cleanup_callback_only_tears_down_running_orphans(monkeypatch):
    """The lease's cleanup= callback is a safety net: it tears down the switch mirror
    ONLY when a capture is still running for that (owner, switch) — i.e. a genuine
    orphan whose lease died mid-capture. It must no-op for an already-stopped session
    (normal /cleanup, avoids double-teardown) and for a logical hold (no session at
    all — a lease taken as a wait-signal that never started a capture)."""
    calls = {"cleanup": [], "running": True}

    class FE:
        def is_running(self, ip, owner=""):
            return calls["running"]

        def cleanup_live(self, ip, owner=""):
            calls["cleanup"].append((owner, ip))
            return {"ok": True}

    monkeypatch.setattr(m, "_live_erspan", FE())
    lease = {"switch_ip": "10.0.0.1", "owner": "alice", "source": "port:1:1", "direction": "both"}

    m._lease_cleanup(lease)                              # running orphan → torn down
    assert calls["cleanup"] == [("alice", "10.0.0.1")]

    calls["cleanup"].clear(); calls["running"] = False   # already stopped / logical hold
    m._lease_cleanup(lease)
    assert calls["cleanup"] == []                        # no-op, no double teardown


def test_capacity_wait_resolves_only_by_successful_reacquire(env):
    """A different-port request on a full switch is 'switch-capacity', not 'leased'.
    lease-status for the waiter's OWN source reads 'free' (nobody holds port 1:2) —
    which is why the frontend must NOT treat status as the go signal. The only true
    signal is a successful re-acquire, which stays blocked until alice frees the switch."""
    _start("alice", source_port="1:1")
    assert _start("bob", source_port="1:2").json()["state"] == "switch-capacity"
    # the seductively-wrong signal: bob's own source reports 'free'
    h = FakeHandler("/api/live/lease-status?switch_ip=10.0.0.1&source=1:2", "bob")
    m._live_do_GET(h)
    assert h.json()["state"] == "free"
    # the correct signal — re-acquire — is still blocked while alice holds the switch
    assert _post("/api/live/lease/acquire", "bob", switch_ip="10.0.0.1", source="1:2").status == 409
    _post("/api/live/cleanup", "alice", switch_ip="10.0.0.1")
    # once alice frees it, the re-acquire finally succeeds (this is what the poll rides on)
    assert _post("/api/live/lease/acquire", "bob", switch_ip="10.0.0.1", source="1:2").json().get("ok") is True


def test_holder_warned_over_sse_when_another_user_requests_the_switch(env):
    """user1 capturing, user2 requests the same IP → user1's live dashboard (subscribed
    to the SSE stream) receives a 'reclaim_warning' with an extend option."""
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    q = bus.subscribe("alice")                           # alice's live-dashboard SSE
    assert _start("bob", source_port="1:1").status == 409    # bob told it's in use
    _post("/api/live/lease/wait", "bob", switch_ip="10.0.0.1", source="1:1")
    ev = q.get_nowait()
    assert ev["event"] == "reclaim_warning"
    assert ev["switch_ip"] == "10.0.0.1"
    assert ev.get("can_extend") is True                  # under the hard cap → extendable


def test_extend_endpoint_pushes_handover(env):
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    _post("/api/live/lease/wait", "bob", switch_ip="10.0.0.1", source="1:1")   # arms reclaim +20
    before = m._LEASE.status("10.0.0.1", "port:1:1", owner="alice")["reclaim_in"]
    r = _post("/api/live/lease/extend", "alice", switch_ip="10.0.0.1", source="1:1")
    assert r.json().get("ok") is True
    after = m._LEASE.status("10.0.0.1", "port:1:1", owner="alice")["reclaim_in"]
    assert after > before                                 # handover pushed out


def test_busy_response_carries_relative_available_in(env):
    _start("alice", source_port="1:1")
    b = _start("bob", source_port="1:1")
    assert b.status == 409
    assert isinstance(b.json().get("available_in"), (int, float))   # not a raw monotonic ts


def test_cross_user_cleanup_cannot_free_another_users_switch(env):
    """bob hitting /api/live/cleanup on alice's switch must NOT release alice's lease.
    Otherwise a third user would be promoted and collide on the hardware while alice's
    capture is still running. (The release-side twin of the /lease/release guard.)"""
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    _post("/api/live/cleanup", "bob", switch_ip="10.0.0.1")     # bob, not alice
    # alice's lease must survive: her stats-poll still keeps it alive past TTL,
    for _ in range(3):
        t[0] += 8
        _stats("alice")
        m._LEASE.tick()
    assert _start("bob", source_port="1:1").status == 409       # still alice's switch
    # and alice can still cleanly release her own
    assert _post("/api/live/cleanup", "alice", switch_ip="10.0.0.1").json().get("ok") is True
    assert _start("bob", source_port="1:1").json().get("ok") is True   # now free


def test_wrong_owner_release_cannot_orphan_the_lease(env):
    """bob calling /lease/release on alice's switch must be rejected AND must not clear
    alice's coords — otherwise alice's stats-poll heartbeat stops finding her lease and
    it dies at TTL mid-capture. (The desync between the manager-level and endpoint-level
    suites.)"""
    t, bus, events, erspan = env
    _start("alice", source_port="1:1")
    r = _post("/api/live/lease/release", "bob", switch_ip="10.0.0.1", source="1:1")
    assert r.json().get("ok") is False               # bob can't release alice's lease
    # alice's heartbeat must still work: poll past TTL, lease stays alive
    for _ in range(3):
        t[0] += 8
        _stats("alice")
        m._LEASE.tick()
    assert _start("bob", source_port="1:1").status == 409   # alice still holds it
