"""Phase 1L — switch-mirror lease manager arbitration tests.

Fully deterministic: a fake monotonic clock + start_reaper=False + explicit tick(),
so TTL / heartbeat / claim-window / reaper expiry are tested without real sleeps or
a switch. This is the switch-free heart of Phase 1L.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from switch_lease import LeaseManager, canonical_source


def _mk(**kw):
    """A manager on a fake clock with the reaper disabled; events captured to a list."""
    t = [1000.0]
    events = []
    cleaned = []
    defaults = dict(ttl=10.0, max_lease=100.0, claim_window=5.0,
                    max_sessions_per_ip=1, global_cap=5,
                    clock=lambda: t[0], start_reaper=False,
                    notify=lambda owner, ev: events.append((owner, ev["event"])),
                    cleanup=lambda lease: cleaned.append(lease["source"]))
    defaults.update(kw)
    return LeaseManager(**defaults), t, events, cleaned


# ── canonical_source (the "is the lock real" check) ──────────────────────────

def test_canonical_source_folds_format_and_direction():
    # prefix / case / whitespace variants of one port collapse to one key
    for s in ("1:1", "port:1:1", "PORT:1:1", "  port: 1:1 ".replace(" 1", "1")):
        assert canonical_source(s) == "port:1:1", s
    # direction is NOT part of the key — ingress/egress/both share one lock
    assert canonical_source("1:1", "ingress") == canonical_source("1:1", "egress")
    # vlans are namespaced separately from ports
    assert canonical_source("vlan:Mgmt") == "vlan:mgmt"
    assert canonical_source("port:5") != canonical_source("vlan:5")


# ── basic exclusivity ────────────────────────────────────────────────────────

def test_same_source_is_exclusive_across_users():
    m, t, ev, _ = _mk()
    a = m.acquire("alice", "10.0.0.1", "port:1:1")
    assert a["ok"] is True
    b = m.acquire("bob", "10.0.0.1", "port:1:1")          # same port, other user
    assert b["ok"] is False and b["busy"] is True
    assert b["available_at"] == a["lease"]["expires_in"] + 1000.0


def test_ingress_egress_same_port_conflict():
    m, *_ = _mk()
    assert m.acquire("alice", "10.0.0.1", "1:1", direction="ingress")["ok"]
    assert m.acquire("bob", "10.0.0.1", "1:1", direction="egress")["ok"] is False


def test_reentrant_same_owner_refreshes():
    m, *_ = _mk()
    a = m.acquire("alice", "10.0.0.1", "port:1:1")
    a2 = m.acquire("alice", "10.0.0.1", "port:1:1")
    assert a2["ok"] is True and a2.get("reentrant") is True
    assert a2["token"] == a["token"]


# ── per-switch capacity ──────────────────────────────────────────────────────

def test_different_ports_share_switch_only_up_to_capacity():
    m, *_ = _mk(max_sessions_per_ip=1)
    assert m.acquire("alice", "10.0.0.1", "port:1:1")["ok"]
    # different port on same switch, but switch limited to 1 mirror session
    r = m.acquire("bob", "10.0.0.1", "port:1:2")
    assert r["ok"] is False and r["state"] == "switch-capacity"

    m2, *_ = _mk(max_sessions_per_ip=2)
    assert m2.acquire("alice", "10.0.0.1", "port:1:1")["ok"]
    assert m2.acquire("bob", "10.0.0.1", "port:1:2")["ok"]       # capacity allows 2


def test_global_cap():
    m, *_ = _mk(max_sessions_per_ip=5, global_cap=2)
    assert m.acquire("a", "10.0.0.1", "port:1")["ok"]
    assert m.acquire("b", "10.0.0.2", "port:1")["ok"]
    r = m.acquire("c", "10.0.0.3", "port:1")
    assert r["ok"] is False and r["state"] == "global-capacity"


# ── TTL + heartbeat (deterministic via fake clock) ───────────────────────────

def test_lease_expires_without_heartbeat_and_frees_switch():
    m, t, ev, cleaned = _mk(ttl=10.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    t[0] += 11                                    # past TTL, no heartbeat
    m.tick()
    assert "port:1:1" in cleaned                  # switch teardown ran
    assert ("alice", "lease_expired") in ev
    assert m.acquire("bob", "10.0.0.1", "port:1:1")["ok"]   # now free


def test_heartbeat_keeps_lease_alive():
    m, t, *_ = _mk(ttl=10.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    for _ in range(5):
        t[0] += 8
        assert m.heartbeat("alice", "10.0.0.1", "port:1:1")["ok"]
        m.tick()
    assert m.acquire("bob", "10.0.0.1", "port:1:1")["ok"] is False   # still held


def test_duration_cap_stops_even_with_heartbeats():
    m, t, ev, _ = _mk(ttl=10.0, max_lease=30.0)
    m.acquire("alice", "10.0.0.1", "port:1:1", duration=30)
    for _ in range(10):
        t[0] += 8
        m.heartbeat("alice", "10.0.0.1", "port:1:1")
        m.tick()
    # past max_lease of 30s the lease is force-expired despite heartbeats
    assert m.acquire("bob", "10.0.0.1", "port:1:1")["ok"]


# ── waitlist + claim window (the user1/user2 flow) ───────────────────────────

def test_waitlist_promote_notify_and_claim():
    m, t, ev, _ = _mk(ttl=10.0, claim_window=5.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    busy = m.acquire("bob", "10.0.0.1", "port:1:1")
    assert busy["busy"]
    w = m.wait("bob", "10.0.0.1", "port:1:1")
    assert w["position"] == 1
    m.release("alice", "10.0.0.1", "port:1:1")            # alice done
    assert ("bob", "your_turn") in ev                     # bob notified
    # bob claims within the window
    assert m.acquire("bob", "10.0.0.1", "port:1:1")["ok"] is True


def test_reserved_source_rejects_third_user_during_claim_window():
    m, t, ev, _ = _mk(claim_window=5.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")
    m.release("alice", "10.0.0.1", "port:1:1")            # bob now granted
    r = m.acquire("carol", "10.0.0.1", "port:1:1")        # not bob
    assert r["ok"] is False and r["state"] == "reserved"


def test_unclaimed_grant_expires_and_next_waiter_promoted():
    m, t, ev, _ = _mk(claim_window=5.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")
    m.wait("carol", "10.0.0.1", "port:1:1")
    m.release("alice", "10.0.0.1", "port:1:1")            # bob granted
    assert ("bob", "your_turn") in ev
    t[0] += 6                                             # bob never claims
    m.tick()
    assert ("bob", "claim_expired") in ev
    assert ("carol", "your_turn") in ev                   # carol promoted next
    assert m.acquire("carol", "10.0.0.1", "port:1:1")["ok"] is True


def test_release_runs_cleanup_and_holds_source_until_done():
    order = []
    m, *_ = _mk(cleanup=lambda lease: order.append("cleanup:" + lease["source"]))
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.release("alice", "10.0.0.1", "port:1:1")
    assert order == ["cleanup:port:1:1"]
    # after cleanup the source is free again
    assert m.acquire("bob", "10.0.0.1", "port:1:1")["ok"]


def test_wrong_owner_cannot_release_or_heartbeat():
    m, *_ = _mk()
    m.acquire("alice", "10.0.0.1", "port:1:1")
    assert m.release("bob", "10.0.0.1", "port:1:1")["ok"] is False
    assert m.heartbeat("bob", "10.0.0.1", "port:1:1")["ok"] is False


# ── unwait (cancel from the queue) ───────────────────────────────────────────

def test_unwait_leaves_queue_so_release_promotes_the_next_waiter():
    m, t, ev, _ = _mk(claim_window=5.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")
    m.wait("carol", "10.0.0.1", "port:1:1")
    m.unwait("bob", "10.0.0.1", "port:1:1")               # bob cancels before his turn
    m.release("alice", "10.0.0.1", "port:1:1")
    assert ("carol", "your_turn") in ev                   # carol promoted, not bob
    assert ("bob", "your_turn") not in ev


# ── reclaim: warn-on-waiter, extend, hard cap (the time-share policy) ─────────

def test_wait_arms_reclaim_and_warns_holder():
    m, t, ev, _ = _mk(ttl=100.0, grace=20.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")
    assert ("alice", "reclaim_warning") in ev                # holder warned
    s = m.status("10.0.0.1", "port:1:1", owner="alice")
    assert s["reclaim_in"] == 20.0                           # 15-min-style countdown armed


def test_extend_pushes_reclaim_but_never_past_hard_cap():
    m, t, ev, _ = _mk(ttl=100.0, grace=20.0, extend_step=20.0, max_lease=50.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")               # hard cap at +50
    m.wait("bob", "10.0.0.1", "port:1:1")                    # reclaim at +20
    r = m.extend("alice", "10.0.0.1", "port:1:1")            # +20 -> +40
    assert r["ok"] and r["reclaim_in"] == 40.0 and r["at_hard_cap"] is False
    r = m.extend("alice", "10.0.0.1", "port:1:1")            # +20 -> capped at +50
    assert r["ok"] and r["reclaim_in"] == 50.0 and r["at_hard_cap"] is True
    r = m.extend("alice", "10.0.0.1", "port:1:1")            # already at the cap
    assert r["ok"] is False and r["at_hard_cap"] is True


def test_extend_notifies_waiters_of_new_eta():
    m, t, ev, _ = _mk(ttl=100.0, grace=20.0, extend_step=20.0, max_lease=200.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")                    # arms reclaim, warns alice
    del ev[:]
    m.extend("alice", "10.0.0.1", "port:1:1")
    assert ("bob", "reclaim_extended") in ev                 # waiter's ETA refresh pushed


def test_unwait_disarms_reclaim_when_last_waiter_leaves():
    # advisor-caught: a departed waiter must not leave the holder's capture doomed
    m, t, ev, cleaned = _mk(ttl=100.0, grace=20.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")                    # arms reclaim on alice
    m.unwait("bob", "10.0.0.1", "port:1:1")                  # last waiter cancels
    assert ("alice", "reclaim_cancelled") in ev
    t[0] += 40; m.tick()                                     # past the would-be reclaim
    assert m.acquire("carol", "10.0.0.1", "port:1:1")["ok"] is False   # alice still holds
    assert "port:1:1" not in cleaned                         # never torn down


def test_second_waiter_keeps_reclaim_armed_when_first_leaves():
    m, t, ev, _ = _mk(ttl=100.0, grace=20.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")
    m.wait("carol", "10.0.0.1", "port:1:1")
    m.unwait("bob", "10.0.0.1", "port:1:1")                  # bob leaves, carol still waits
    assert ("alice", "reclaim_cancelled") not in ev          # reclaim stays armed
    s = m.status("10.0.0.1", "port:1:1", owner="alice")
    assert s["reclaim_in"] is not None


def test_reclaim_after_grace_hands_over_to_waiter():
    m, t, ev, cleaned = _mk(ttl=100.0, grace=20.0, claim_window=30.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")                    # reclaim armed at +20
    t[0] += 21; m.tick()
    assert "port:1:1" in cleaned                             # alice's switch torn down
    assert ("alice", "reclaimed") in ev
    assert ("bob", "your_turn") in ev                        # handed to the waiter
    assert m.acquire("bob", "10.0.0.1", "port:1:1")["ok"] is True


def test_no_waiter_capture_survives_until_the_absolute_cap():
    m, t, ev, cleaned = _mk(ttl=100.0, grace=20.0, max_lease=50.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")               # cap at +50
    for step in (15, 30, 45):                                # heartbeat past the grace window
        t[0] = 1000.0 + step
        m.heartbeat("alice", "10.0.0.1", "port:1:1"); m.tick()
        assert "port:1:1" not in cleaned                     # nobody waiting → never reclaimed
    t[0] = 1000.0 + 51; m.heartbeat("alice", "10.0.0.1", "port:1:1"); m.tick()
    assert "port:1:1" in cleaned                             # absolute 1-hr cap wins over heartbeats
    assert ("alice", "cap_reached") in ev


def test_solo_holder_is_warned_before_the_hard_cap():
    # the 1-hr cap must not be a silent termination — warn once as it approaches
    m, t, ev, _ = _mk(ttl=100.0, grace=20.0, max_lease=50.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")               # cap at +50, grace window 20
    t[0] = 1000.0 + 25; m.heartbeat("alice", "10.0.0.1", "port:1:1"); m.tick()
    assert ("alice", "cap_warning") not in ev                # >20s from cap: not yet
    t[0] = 1000.0 + 35; m.heartbeat("alice", "10.0.0.1", "port:1:1"); m.tick()
    assert ("alice", "cap_warning") in ev                    # within 20s of cap: warned
    assert sum(1 for o, e in ev if e == "cap_warning") == 1  # once only
    t[0] = 1000.0 + 40; m.tick()
    assert sum(1 for o, e in ev if e == "cap_warning") == 1


def test_unwait_drops_pending_grant_and_promotes_next_immediately():
    m, t, ev, _ = _mk(claim_window=5.0)
    m.acquire("alice", "10.0.0.1", "port:1:1")
    m.wait("bob", "10.0.0.1", "port:1:1")
    m.wait("carol", "10.0.0.1", "port:1:1")
    m.release("alice", "10.0.0.1", "port:1:1")            # bob granted
    assert ("bob", "your_turn") in ev
    m.unwait("bob", "10.0.0.1", "port:1:1")               # bob gives up the grant
    assert ("carol", "your_turn") in ev                   # carol promoted right away
    assert m.acquire("carol", "10.0.0.1", "port:1:1")["ok"] is True
