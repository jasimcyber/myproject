"""Phase 1L step 2 — live_erspan session isolation across users.

Proves the owner-scoping of _SESSIONS: one user can never see, resolve onto, or
tear down another user's capture — including via the omit-switch_ip fallback, which
must stay scoped to the caller. Uses lightweight fake sessions inserted directly into
the table, so the scoping logic is tested without threads, sniffers, or a switch.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import live_erspan as le


class FakeSession:
    def __init__(self, switch_ip, running=True):
        self.switch_ip = switch_ip
        self.running = running

    def snapshot(self, since_seq=0):
        return {"switch_ip": self.switch_ip, "running": self.running}


@pytest.fixture
def sessions(monkeypatch):
    tbl = {}
    monkeypatch.setattr(le, "_SESSIONS", tbl)
    return tbl


def test_list_live_sessions_is_scoped_to_owner(sessions):
    sessions[("alice", "10.0.0.1")] = FakeSession("10.0.0.1")
    sessions[("bob", "10.0.0.2")] = FakeSession("10.0.0.2")
    assert [s["switch_ip"] for s in le.list_live_sessions(owner="alice")["sessions"]] == ["10.0.0.1"]
    assert [s["switch_ip"] for s in le.list_live_sessions(owner="bob")["sessions"]] == ["10.0.0.2"]


def test_omit_switch_ip_fallback_never_crosses_owner(sessions):
    # alice has exactly one running session; bob has none of his own.
    sessions[("alice", "10.0.0.1")] = FakeSession("10.0.0.1")
    # bob omitting switch_ip must NOT resolve onto alice's single running session
    assert le.live_stats("", owner="bob")["running"] is False
    # but alice omitting switch_ip still resolves to her own (fallback preserved)
    assert le.live_stats("", owner="alice")["switch_ip"] == "10.0.0.1"


def test_get_session_never_crosses_owner(sessions):
    sessions[("alice", "10.0.0.1")] = FakeSession("10.0.0.1")
    assert le._get_session("bob", "10.0.0.1") is None            # bob can't name alice's switch
    assert le._get_session("alice", "10.0.0.1").switch_ip == "10.0.0.1"


def test_same_switch_two_owners_are_independent_slots(sessions):
    sessions[("alice", "10.0.0.1")] = FakeSession("10.0.0.1", running=True)
    sessions[("bob", "10.0.0.1")] = FakeSession("10.0.0.1", running=False)
    assert le.is_running("10.0.0.1", owner="alice") is True
    assert le.is_running("10.0.0.1", owner="bob") is False


def test_cleanup_cannot_touch_another_users_session(sessions):
    sessions[("alice", "10.0.0.1")] = FakeSession("10.0.0.1")
    r = le.cleanup_live("10.0.0.1", owner="bob")                 # bob targets alice's switch
    assert r["ok"] is False                                      # nothing of bob's to clean
    assert ("alice", "10.0.0.1") in sessions                     # alice's session untouched


def test_forget_is_scoped(sessions):
    sessions[("alice", "10.0.0.1")] = FakeSession("10.0.0.1", running=False)
    le.forget_live("10.0.0.1", owner="bob")                      # no-op for bob
    assert ("alice", "10.0.0.1") in sessions                     # must not delete alice's slot
    le.forget_live("10.0.0.1", owner="alice")                    # owner can forget their own
    assert ("alice", "10.0.0.1") not in sessions


def test_ambiguous_multi_session_reports_only_owners_switches(sessions):
    sessions[("alice", "10.0.0.1")] = FakeSession("10.0.0.1")
    sessions[("alice", "10.0.0.2")] = FakeSession("10.0.0.2")
    sessions[("bob", "10.0.0.3")] = FakeSession("10.0.0.3")
    out = le.live_stats("", owner="alice")                       # alice has 2 → ambiguous
    assert out.get("error")
    assert set(out["switch_ips"]) == {"10.0.0.1", "10.0.0.2"}    # bob's switch not leaked
