"""Phase 2 — per-user workspace isolation.

Two concurrent users must independently use the whole app without overlapping: their
ANALYSIS_DATA / _CAPTURE_STATE / PCAP_SLOTS / _MULTI / MULTI_CAPTURE_STATES are separate
per-user buckets keyed by the request owner (_CURRENT_USER). These tests would FAIL on
the pre-Phase-2 code (a single shared global — the second user's write clobbers the
first). They also guard the three subtleties the review flagged:
  * whole-dict serialization still works via .copy() (the proxy isn't a real dict)
  * background workers inherit the originating user's context (no '_anon' write)
  * the '_anon' leak counter never increments on a properly-owned flow
"""

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import AI_PCAP_merged as m


def _as(user, fn):
    """Run fn() with _CURRENT_USER bound to `user`, as the auth gate does per request."""
    tok = m._CURRENT_USER.set(user)
    try:
        return fn()
    finally:
        m._CURRENT_USER.reset(tok)


def _reset():
    m._WORKSPACES.clear()
    m._WS_SEED.clear()


def test_analysis_data_is_isolated_per_user():
    _reset()
    hits0 = m._ANON_STATE_HITS
    _as("alice", lambda: m.ANALYSIS_DATA.update({"fname": "alice.pcap"}))
    _as("bob", lambda: m.ANALYSIS_DATA.update({"fname": "bob.pcap"}))
    assert _as("alice", lambda: m.ANALYSIS_DATA["fname"]) == "alice.pcap"
    assert _as("bob", lambda: m.ANALYSIS_DATA["fname"]) == "bob.pcap"   # no clobber
    assert m._ANON_STATE_HITS == hits0                                 # no owner-less access


def test_pcap_slots_and_active_slot_are_isolated():
    _reset()
    _as("alice", lambda: m.PCAP_SLOTS.__setitem__("uploaded", {"fname": "a"}))
    _as("alice", lambda: m._set_active_slot("uploaded"))
    _as("bob", lambda: m._set_active_slot("original"))
    assert _as("alice", lambda: m._active_slot()) == "uploaded"
    assert _as("bob", lambda: m._active_slot()) == "original"          # independent
    assert _as("bob", lambda: "uploaded" in m.PCAP_SLOTS) is False     # bob can't see alice's slot


def test_capture_state_serializes_to_real_dict_per_user():
    _reset()
    _as("alice", lambda: m._CAPTURE_STATE.__setitem__("phase", "AAA"))
    _as("bob", lambda: m._CAPTURE_STATE.__setitem__("phase", "BBB"))
    # the endpoint does json.dumps(_CAPTURE_STATE.copy()) — must be a real, per-user dict
    a = _as("alice", lambda: json.loads(json.dumps(m._CAPTURE_STATE.copy())))
    b = _as("bob", lambda: json.loads(json.dumps(m._CAPTURE_STATE.copy())))
    assert a["phase"] == "AAA" and b["phase"] == "BBB"
    assert a["running"] is False                                       # factory defaults intact


def test_background_worker_writes_to_originating_users_workspace():
    _reset()
    hits0 = m._ANON_STATE_HITS

    def worker():
        m.ANALYSIS_DATA.update({"fname": "from-worker.pcap"})

    t = _as("carol", lambda: m._bg_spawn(worker))     # spawned inside carol's context
    t.join(timeout=5)
    assert _as("carol", lambda: m.ANALYSIS_DATA.get("fname")) == "from-worker.pcap"
    assert _as("dave", lambda: m.ANALYSIS_DATA.get("fname")) is None   # a different user is unaffected
    assert m._ANON_STATE_HITS == hits0                                 # worker did NOT hit '_anon'


def test_startup_seed_is_copied_per_user_not_shared():
    _reset()
    m._ws_seed("analysis_data", {"fname": "preload.pcap"})
    assert _as("alice", lambda: m.ANALYSIS_DATA["fname"]) == "preload.pcap"   # inherits the preload
    _as("alice", lambda: m.ANALYSIS_DATA.__setitem__("fname", "alice-edited"))
    assert _as("bob", lambda: m.ANALYSIS_DATA["fname"]) == "preload.pcap"     # bob's copy is independent
    _reset()


def test_logout_frees_the_users_workspace():
    _reset()
    _as("alice", lambda: m.ANALYSIS_DATA.update({"fname": "x"}))
    assert "alice" in m._WORKSPACES
    assert "alice" in m._WS_LAST
    m._ws_drop("alice")
    assert "alice" not in m._WORKSPACES
    assert "alice" not in m._WS_LAST          # last-access tracking cleaned too


def test_per_user_upload_and_capture_dirs_are_isolated():
    import shutil
    a_up, b_up = m._user_upload_dir("isoA"), m._user_upload_dir("isoB")
    a_cap, b_cap = m._user_capture_dir("isoA"), m._user_capture_dir("isoB")
    try:
        assert a_up != b_up and a_cap != b_cap                 # each user its own dir
        assert a_up.endswith(os.path.join("_users", "isoA"))
        assert os.path.join("captures", "_users", "isoA") in a_cap
        assert a_cap != a_up                                   # uploads vs captures separated
        assert os.path.isdir(a_up) and os.path.isdir(a_cap)    # actually created
    finally:
        for d in (a_up, b_up, a_cap, b_cap):
            shutil.rmtree(d, ignore_errors=True)


def test_workspace_cap_evicts_lru_and_keeps_current(monkeypatch):
    _reset(); m._WS_LAST.clear()
    monkeypatch.setattr(m, "_WS_MAX", 3)
    for u in ("u1", "u2", "u3"):              # oldest → newest access order
        _as(u, lambda u=u: m.ANALYSIS_DATA.update({"x": u}))
    assert set(m._WORKSPACES) == {"u1", "u2", "u3"}
    _as("u4", lambda: m.ANALYSIS_DATA.update({"x": "u4"}))   # over cap → evict 1 LRU
    assert "u4" in m._WORKSPACES and len(m._WORKSPACES) == 3
    assert "u1" not in m._WORKSPACES          # least-recently-used dropped, current kept
    _reset(); m._WS_LAST.clear()


# ── Phase 2 completion: the remaining shared globals ──────────────────────────
# Each of these would FAIL before the change (one shared module global).


def test_chat_history_is_isolated_per_user():
    """AI chat history was a shared list reassigned after every turn, so user B's
    questions ended up in user A's prompt context."""
    _reset()
    hits0 = m._ANON_STATE_HITS
    _as("alice", lambda: m._set_chat_history([{"role": "user", "content": "alice secret"}]))
    _as("bob", lambda: m._set_chat_history([{"role": "user", "content": "bob thing"}]))
    assert _as("alice", lambda: m._chat_history())[0]["content"] == "alice secret"
    assert _as("bob", lambda: m._chat_history())[0]["content"] == "bob thing"
    assert _as("carol", lambda: m._chat_history()) == []      # a fresh user starts empty
    assert m._ANON_STATE_HITS == hits0


def test_multi_capture_merged_is_isolated_per_user():
    """The merged multi-switch result (packets + analysis) was a shared dict."""
    _reset()
    _as("alice", lambda: m.MULTI_CAPTURE_MERGED.update({"packets": [1, 2, 3]}))
    _as("bob", lambda: m.MULTI_CAPTURE_MERGED.update({"packets": [9]}))
    assert _as("alice", lambda: m.MULTI_CAPTURE_MERGED.get("packets")) == [1, 2, 3]
    assert _as("bob", lambda: m.MULTI_CAPTURE_MERGED.get("packets")) == [9]
    _as("bob", lambda: m.MULTI_CAPTURE_MERGED.clear())        # bob's /reset
    assert _as("alice", lambda: m.MULTI_CAPTURE_MERGED.get("packets")) == [1, 2, 3]
    assert _as("bob", lambda: bool(m.MULTI_CAPTURE_MERGED)) is False


def test_ai_config_override_is_per_user_and_falls_back_to_server_default():
    """POST /api/config used to `global`-rebind the AI backend/model/key, so one
    user's pasted Claude key was used to bill everyone else's requests."""
    _reset()
    default_backend = m.AI_BACKEND
    _as("alice", lambda: m._set_ai_cfg("CLAUDE_API_KEY", "sk-alice-private"))
    _as("alice", lambda: m._set_ai_cfg("AI_BACKEND", "claude"))
    assert _as("alice", lambda: m._ai_cfg("CLAUDE_API_KEY")) == "sk-alice-private"
    assert _as("alice", lambda: m._ai_cfg("AI_BACKEND")) == "claude"
    # bob never set anything → server default, and CANNOT see alice's key
    assert _as("bob", lambda: m._ai_cfg("CLAUDE_API_KEY")) == m.CLAUDE_API_KEY
    assert _as("bob", lambda: m._ai_cfg("CLAUDE_API_KEY")) != "sk-alice-private"
    assert _as("bob", lambda: m._ai_cfg("AI_BACKEND")) == default_backend
    assert m.AI_BACKEND == default_backend      # the module global is untouched


def test_ai_config_read_with_no_owner_does_not_trip_the_anon_canary():
    """Config lookup is not per-user state access until someone sets an override —
    an unauthenticated/startup read must return the default without creating a
    workspace or incrementing the leak counter."""
    _reset()
    hits0 = m._ANON_STATE_HITS
    assert m._ai_cfg("AI_BACKEND") == m.AI_BACKEND     # no owner bound
    assert m._ANON_STATE_HITS == hits0
    assert m._WORKSPACES == {}


def test_concurrent_parse_tcp_isn():
    """_TCP_ISN (per-direction initial sequence numbers) was one shared dict cleared
    by parse_all(), so two captures parsed at the same time seeded each other's
    baselines and BOTH reported wrong relative Seq — silently, with no error.
    Thread-local now, so each parsing thread is independent."""
    import threading

    key = ("10.0.0.1", 1111, "10.0.0.2", 2222)   # deliberately the SAME flow key
    barrier = threading.Barrier(2)
    results = {}

    def parse_like(name, isn):
        m._TCP_ISN.clear()                       # what parse_all() does per capture
        m._TCP_ISN[key] = isn                    # first seq seen this direction
        barrier.wait(timeout=5)                  # force real interleaving
        results[name] = (isn + 500 - m._TCP_ISN[key]) & 0xffffffff

    t1 = threading.Thread(target=parse_like, args=("a", 1000))
    t2 = threading.Thread(target=parse_like, args=("b", 7_000_000))
    t1.start(); t2.start(); t1.join(timeout=5); t2.join(timeout=5)

    # each thread must see ITS OWN baseline → relative seq is 500 for both
    assert results == {"a": 500, "b": 500}


def test_terminal_gateway_no_local_shell():
    """The terminal no longer spawns a local bash PTY.  All connections go
    through TerminalGateway which proxies only SSH/Telnet to remote devices."""
    import re
    src = open(os.path.join(os.path.dirname(m.__file__), "AI_PCAP_merged.py")).read()
    # Old fixed /tmp paths must still be gone
    assert "'/tmp/netscope_connect.sh'" not in src
    assert "'/tmp/netscope_tconnect.sh'" not in src
    assert "'/tmp/netscope_bashrc'" not in src
    # No local shell must be spawned
    assert "os.execvp" not in src,       "local shell exec found"
    assert "pty.fork" not in src,        "PTY fork found"
    assert "/bin/bash" not in src,       "/bin/bash reference found"
    assert "bash --rcfile" not in src,   "bash --rcfile found"
    # New secure gateway must be present
    assert "class TerminalGateway" in src
    assert "class _GwSession" in src
    assert "_TERMINAL_GATEWAY = TerminalGateway" in src
    assert "connect_ssh" in src
    assert "connect_telnet" in src
