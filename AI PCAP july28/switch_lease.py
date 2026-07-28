"""In-process switch-mirror lease manager — Phase 1L arbitration.

A physical switch mirror session is an EXCLUSIVE resource: EXOS will not run two
simultaneous mirrors on the same port/VLAN. So instead of isolating it per user
(you can't give each user their own switch) we ARBITRATE it with a lease — a lock
with a deadline — plus a per-source waitlist and a claim window, letting parallel
users safely time-share switches.

Scoping (important):
    * The LEASE TABLE is GLOBAL, keyed by (switch_ip, canonical_source), because the
      switch is shared across ALL users. `owner` is a FIELD on the lease (who holds
      it), never part of the key — otherwise two users would "acquire" the same
      physical port in separate buckets and both win, defeating the whole feature.
    * Capture SESSION data (packets/stats) is per-owner and lives elsewhere
      (live_erspan) — do not confuse the two.

Design for testability + robustness:
    * All durations are constructor params and time comes from an injectable
      monotonic `clock`, so TTL / heartbeat / claim-window / reaper are deterministic
      unit tests (advance a fake clock, call tick()).  Never wall-clock — leases must
      not jump if the system clock changes.
    * The reaper is a DAEMON thread that is never joined (a join at 3.14 interpreter
      finalization raises PythonFinalizationError).  tick() does one pass and is what
      the reaper loop and the tests both call.
    * In-memory now, behind a small method surface, so a Phase-5 Redis swap is
      localized.  Single-node only (correct because there is one process).

State per (switch_ip, source):   FREE(absent) -> LEASED -> RELEASING -> FREE
On free, the head of that source's waitlist is promoted to a time-boxed GRANT
(claim window); if unclaimed, the reaper expires the grant and promotes the next.
"""

import os
import threading
import time
import queue
import secrets
from collections import deque, defaultdict

LEASED = "leased"
RELEASING = "releasing"


class EventBus:
    """Tiny per-owner pub/sub for lease notifications (your_turn / lease_expired /
    claim_expired). The LeaseManager publishes owner-addressed events here; an SSE
    endpoint subscribes a queue per connected client and drains it.

    Fan-out is per owner because one user may have several tabs open. publish never
    blocks or raises (a slow/dead subscriber must not stall the reaper thread that
    calls notify under no lock of ours)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subs = defaultdict(list)          # owner -> [Queue, ...]

    def subscribe(self, owner):
        q = queue.Queue(maxsize=100)
        with self._lock:
            self._subs[owner].append(q)
        return q

    def unsubscribe(self, owner, q):
        with self._lock:
            lst = self._subs.get(owner)
            if lst and q in lst:
                lst.remove(q)
                if not lst:
                    self._subs.pop(owner, None)

    def publish(self, owner, event):
        with self._lock:
            subs = list(self._subs.get(owner, ()))
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:                  # drop for a wedged subscriber
                pass


def canonical_source(source, direction=None):
    """Normalise a mirror source to one canonical key.

    ingress / egress / both of the same port map to the SAME key (direction is
    metadata for building switch config, never part of the lock).  Prefix/case/
    whitespace variants of the same port collapse: '1:1', 'port:1:1', 'PORT: 1:1'
    -> 'port:1:1'.  VLANs are namespaced: 'vlan:Mgmt' -> 'vlan:mgmt'.

    Note: this folds format variants, not switch topology — it will NOT merge '1'
    and '1:1' (they may be different physical ports); callers should send a
    consistent port form.
    """
    s = (source or "").strip().lower()
    if s.startswith("vlan:"):
        return "vlan:" + s[5:].strip()
    if s.startswith("port:"):
        s = s[5:].strip()
    elif s.startswith("port "):
        s = s[5:].strip()
    return "port:" + s


class _Lease:
    __slots__ = ("owner", "switch_ip", "source", "direction", "token",
                 "acquired_at", "expires_at", "max_expires_at", "state", "reclaim_at",
                 "cap_warned")

    def __init__(self, owner, switch_ip, source, direction, token,
                 acquired_at, expires_at, max_expires_at):
        self.owner = owner
        self.switch_ip = switch_ip
        self.source = source
        self.direction = direction
        self.token = token
        self.acquired_at = acquired_at
        self.expires_at = expires_at
        self.max_expires_at = max_expires_at
        self.state = LEASED
        # Set only when another user joins the waitlist: the holder's grace deadline,
        # after which the switch is reclaimed and handed over. None = nobody waiting,
        # so the capture is never reclaimed on a timer.
        self.reclaim_at = None
        # One-shot flag: the holder has been warned the absolute hard cap is near
        # (so a solo capture isn't cut at the 1-hour mark with no notice).
        self.cap_warned = False

    def public(self, now):
        # Guard against a non-finite cap serialising as invalid JSON (Infinity).
        cap = self.max_expires_at
        return {
            "owner": self.owner,
            "switch_ip": self.switch_ip, "source": self.source,
            "direction": self.direction, "state": self.state,
            "expires_in": round(self.expires_at - now, 1),
            "remaining": (None if cap == float("inf") else round(cap - now, 1)),
            "reclaim_in": (None if self.reclaim_at is None
                           else round(self.reclaim_at - now, 1)),
        }


class LeaseManager:
    def __init__(self, *, ttl=90.0, max_lease=3600.0, claim_window=60.0,
                 grace=900.0, extend_step=900.0,
                 max_sessions_per_ip=1, global_cap=5,
                 clock=time.monotonic, cleanup=None, notify=None,
                 reaper_interval=None, start_reaper=True):
        self._ttl = float(ttl)                    # heartbeat liveness window
        self._max_lease = float(max_lease)        # ABSOLUTE hard cap on total hold (1 hr)
        self._claim = float(claim_window)         # promoted-waiter claim window
        self._grace = float(grace)                # warn-and-hold window once someone waits (15 min)
        self._extend_step = float(extend_step)    # how much one "Extend" adds (15 min)
        self._max_per_ip = int(max_sessions_per_ip)
        self._global_cap = int(global_cap)
        self._clock = clock
        self._cleanup = cleanup                   # callable(lease_dict) — switch teardown
        self._notify = notify                     # callable(owner, event_dict) — SSE
        self._lock = threading.RLock()
        self._leases = {}                         # (ip, csrc) -> _Lease
        self._waiters = defaultdict(deque)        # (ip, csrc) -> deque[owner]
        self._grants = {}                         # (ip, csrc) -> (owner, claim_deadline)
        self._stop = threading.Event()
        self._reaper_interval = (reaper_interval if reaper_interval is not None
                                 else max(min(self._ttl, self._claim) / 3.0, 0.5))
        self._reaper = None
        if start_reaper:
            self._reaper = threading.Thread(target=self._reap_loop, daemon=True)
            self._reaper.start()

    # ── public API ────────────────────────────────────────────────────────────

    def acquire(self, owner, switch_ip, source, direction="both", duration=None):
        key = (switch_ip, canonical_source(source, direction))
        with self._lock:
            self._reap_locked()
            lease = self._leases.get(key)
            # reentrant: this owner already holds it → refresh, don't conflict
            if lease and lease.state == LEASED and lease.owner == owner:
                self._extend_locked(lease, duration)
                return {"ok": True, "reentrant": True, "token": lease.token,
                        "lease": lease.public(self._clock())}
            # held by someone else (leased or mid-cleanup) → busy
            if lease and lease.state in (LEASED, RELEASING):
                exp = lease.expires_at if lease.state == LEASED else None
                return {"ok": False, "busy": True, "source": key[1],
                        "state": lease.state,
                        "available_at": exp,
                        # relative seconds for the UI (monotonic 'available_at' is
                        # meaningless to a browser); None if mid-cleanup.
                        "available_in": (round(exp - self._clock(), 1)
                                         if exp is not None else None)}
            # a promoted waiter holds an unexpired claim on this source
            g = self._grants.get(key)
            if g and g[0] != owner and g[1] > self._clock():
                return {"ok": False, "busy": True, "source": key[1],
                        "state": "reserved", "available_at": g[1],
                        "available_in": round(g[1] - self._clock(), 1)}
            # capacity (per-switch mirror sessions + global concurrent captures)
            cap = self._capacity_locked(switch_ip, key)
            if cap is not None:
                return cap
            # grant
            self._grants.pop(key, None)            # consume this owner's grant if any
            self._waiter_remove_locked(key, owner)
            lease = self._new_lease_locked(owner, switch_ip, key[1], direction, duration)
            self._leases[key] = lease
            return {"ok": True, "token": lease.token, "lease": lease.public(self._clock())}

    def heartbeat(self, owner, switch_ip, source, token=None, direction="both"):
        key = (switch_ip, canonical_source(source, direction))
        with self._lock:
            lease = self._leases.get(key)
            if not lease or lease.state != LEASED or lease.owner != owner:
                return {"ok": False, "error": "no active lease for you on this source"}
            if token is not None and token != lease.token:
                return {"ok": False, "error": "stale lease token"}
            self._extend_locked(lease, None)
            return {"ok": True, "lease": lease.public(self._clock())}

    def release(self, owner, switch_ip, source, direction="both"):
        """Release a held lease. Runs the cleanup (switch teardown) callback while the
        source stays RELEASING (so the next user can't grab it until cleanup finishes),
        then frees it and promotes the waitlist."""
        key = (switch_ip, canonical_source(source, direction))
        with self._lock:
            lease = self._leases.get(key)
            if not lease or lease.owner != owner or lease.state not in (LEASED, RELEASING):
                return {"ok": False, "error": "no lease held by you on this source"}
            lease.state = RELEASING
            cleanup_arg = lease.public(self._clock())
        # run cleanup OUTSIDE the lock (may be slow: SSH teardown) — source stays RELEASING
        if self._cleanup is not None:
            try:
                self._cleanup(cleanup_arg)
            except Exception:
                pass
        with self._lock:
            self._leases.pop(key, None)
            self._promote_locked(key)
            return {"ok": True}

    def wait(self, owner, switch_ip, source, direction="both"):
        """Join the waitlist for a source. If it's held by someone else, ARM the
        holder's reclaim countdown (once) and warn them — "another user is waiting,
        the switch hands over in <grace>" — so they can wrap up or Extend."""
        key = (switch_ip, canonical_source(source, direction))
        with self._lock:
            q = self._waiters[key]
            if owner not in q:
                q.append(owner)
            pos = list(q).index(owner) + 1
            lease = self._leases.get(key)
            eta = None
            if lease and lease.state == LEASED and lease.owner != owner:
                if lease.reclaim_at is None:                 # arm once, on the first waiter
                    now = self._clock()
                    lease.reclaim_at = min(now + self._grace, lease.max_expires_at)
                    self._notify_safe(lease.owner, {
                        "event": "reclaim_warning", "switch_ip": key[0], "source": key[1],
                        "reclaim_in": round(lease.reclaim_at - now, 1),
                        "hard_cap_in": round(lease.max_expires_at - now, 1),
                        "can_extend": lease.reclaim_at < lease.max_expires_at})
                eta = lease.reclaim_at                        # waiter waits until handover
            return {"ok": True, "position": pos, "waiting": len(q),
                    "available_at": eta,
                    "available_in": (round(eta - self._clock(), 1)
                                     if eta is not None else None)}

    def extend(self, owner, switch_ip, source, direction="both"):
        """Holder pushes the handover out by one step, never past the absolute hard cap
        (no one holds an IP beyond max_lease). Only meaningful while a reclaim is armed
        (someone is waiting)."""
        key = (switch_ip, canonical_source(source, direction))
        with self._lock:
            lease = self._leases.get(key)
            if not lease or lease.state != LEASED or lease.owner != owner:
                return {"ok": False, "error": "no active lease held by you on this source"}
            now = self._clock()
            if lease.reclaim_at is None:
                return {"ok": True, "reclaim_in": None, "note": "no handover pending"}
            if lease.reclaim_at >= lease.max_expires_at:
                return {"ok": False, "at_hard_cap": True,
                        "error": "already at the 1-hour hard cap; cannot extend further",
                        "hard_cap_in": round(lease.max_expires_at - now, 1)}
            lease.reclaim_at = min(lease.reclaim_at + self._extend_step, lease.max_expires_at)
            at_cap = lease.reclaim_at >= lease.max_expires_at
            # tell the people waiting that their ETA just moved out, so their banner
            # doesn't show a stale "free in ~N" until handover
            for w in list(self._waiters.get(key, ())):
                self._notify_safe(w, {"event": "reclaim_extended", "switch_ip": key[0],
                                      "source": key[1],
                                      "available_in": round(lease.reclaim_at - now, 1)})
            return {"ok": True, "reclaim_in": round(lease.reclaim_at - now, 1),
                    "at_hard_cap": at_cap,
                    "hard_cap_in": round(lease.max_expires_at - now, 1)}

    def unwait(self, owner, switch_ip, source, direction="both"):
        """Leave the waitlist for a source (user cancelled). Removes the owner from
        the queue, drops any unclaimed grant they hold, and — critically — if NO waiters
        remain, DISARMS the holder's reclaim countdown and tells them "never mind", so a
        departed waiter can't cause the holder's live capture to be torn down."""
        key = (switch_ip, canonical_source(source, direction))
        with self._lock:
            self._waiter_remove_locked(key, owner)
            g = self._grants.get(key)
            if g and g[0] == owner:
                self._grants.pop(key, None)
                self._promote_locked(key)
            if not self._waiters.get(key):                   # nobody left waiting
                lease = self._leases.get(key)
                if lease and lease.state == LEASED and lease.reclaim_at is not None:
                    lease.reclaim_at = None                  # disarm — holder keeps the switch
                    self._notify_safe(lease.owner, {
                        "event": "reclaim_cancelled", "switch_ip": key[0], "source": key[1]})
            return {"ok": True}

    def status(self, switch_ip, source, owner=None, direction="both"):
        key = (switch_ip, canonical_source(source, direction))
        with self._lock:
            self._reap_locked()
            lease = self._leases.get(key)
            q = self._waiters.get(key, deque())
            g = self._grants.get(key)
            state = lease.state if lease else "free"
            out = {"switch_ip": switch_ip, "source": key[1], "state": state,
                   "waiting": len(q)}
            if lease and lease.state == LEASED:
                # When a reclaim is armed, the switch frees at the handover deadline;
                # otherwise the holder keeps it (no timed release) — surface that.
                out["held_by_you"] = (owner is not None and lease.owner == owner)
                if lease.reclaim_at is not None:
                    out["available_at"] = lease.reclaim_at
                    out["available_in"] = round(lease.reclaim_at - self._clock(), 1)
                else:
                    out["available_at"] = None
                if out["held_by_you"]:
                    out["reclaim_in"] = (None if lease.reclaim_at is None
                                         else round(lease.reclaim_at - self._clock(), 1))
                    out["hard_cap_in"] = round(lease.max_expires_at - self._clock(), 1)
            if g and g[1] > self._clock():
                out["reserved_for_you"] = (owner is not None and g[0] == owner)
            if owner is not None and owner in q:
                out["your_position"] = list(q).index(owner) + 1
            return out

    def tick(self):
        """One reaper pass: expire dead leases and unclaimed grants. Public so tests
        (and the reaper thread) drive expiry deterministically against the clock."""
        with self._lock:
            self._reap_locked()

    def snapshot(self):
        with self._lock:
            now = self._clock()
            return {
                "leases": [l.public(now) for l in self._leases.values()],
                "waiters": {f"{k[0]}/{k[1]}": list(v) for k, v in self._waiters.items() if v},
                "grants": {f"{k[0]}/{k[1]}": {"owner": o, "expires_in": round(d - now, 1)}
                           for k, (o, d) in self._grants.items() if d > now},
            }

    def set_cleanup(self, fn):
        """Register the switch-teardown callback after construction (the app wires
        this to live_erspan once both modules are loaded). callable(lease_dict)."""
        self._cleanup = fn

    def stop(self):
        self._stop.set()

    # ── internals (call under _lock) ───────────────────────────────────────────

    def _new_lease_locked(self, owner, switch_ip, csrc, direction, duration):
        now = self._clock()
        want = self._max_lease if duration is None else min(float(duration), self._max_lease)
        max_exp = now + want
        return _Lease(owner, switch_ip, csrc, direction, secrets.token_urlsafe(12),
                      now, min(now + self._ttl, max_exp), max_exp)

    def _extend_locked(self, lease, duration):
        now = self._clock()
        if duration is not None:                  # a fresh duration re-bounds the cap
            lease.max_expires_at = now + min(float(duration), self._max_lease)
        lease.expires_at = min(now + self._ttl, lease.max_expires_at)

    def _capacity_locked(self, switch_ip, key):
        active = [l for l in self._leases.values() if l.state in (LEASED, RELEASING)]
        per_ip = sum(1 for l in active if l.switch_ip == switch_ip and
                     (l.switch_ip, l.source) != key)
        if per_ip >= self._max_per_ip:
            return {"ok": False, "busy": True, "source": key[1],
                    "state": "switch-capacity",
                    "reason": f"switch {switch_ip} at its {self._max_per_ip}-mirror-session limit"}
        if len(active) >= self._global_cap:
            return {"ok": False, "busy": True, "source": key[1],
                    "state": "global-capacity",
                    "reason": f"global limit of {self._global_cap} concurrent captures reached"}
        return None

    def _waiter_remove_locked(self, key, owner):
        q = self._waiters.get(key)
        if q and owner in q:
            q.remove(owner)

    def _promote_locked(self, key):
        """A source just became free: promote the waitlist head to a time-boxed grant
        and notify them. Idempotent w.r.t. already-pending grants."""
        if key in self._grants:
            return
        q = self._waiters.get(key)
        while q:
            owner = q.popleft()
            deadline = self._clock() + self._claim
            self._grants[key] = (owner, deadline)
            self._notify_safe(owner, {"event": "your_turn", "switch_ip": key[0],
                                      "source": key[1], "claim_before": deadline,
                                      # relative window length for the UI countdown
                                      "claim_in": round(self._claim, 1)})
            return

    def _reap_locked(self):
        now = self._clock()
        # 0. warn a SOLO holder (nobody waiting) once, before the absolute hard cap
        #    cuts them off — so the 1-hour limit is never a silent termination.
        for lease in self._leases.values():
            if (lease.state == LEASED and lease.reclaim_at is None
                    and not lease.cap_warned
                    and lease.max_expires_at - now <= self._grace):
                lease.cap_warned = True
                self._notify_safe(lease.owner, {
                    "event": "cap_warning", "switch_ip": lease.switch_ip,
                    "source": lease.source,
                    "cap_in": round(lease.max_expires_at - now, 1)})
        # 1. end leases that are due, for one of three reasons:
        #    - ttl_due: no heartbeat within TTL → the capture is gone/idle (orphan)
        #    - reclaim_due: a waiter's grace elapsed → hand the switch over
        #    - cap_due: the absolute 1-hour hold cap was reached
        for key, lease in list(self._leases.items()):
            if lease.state != LEASED:
                continue
            ttl_due = now >= lease.expires_at
            reclaim_due = lease.reclaim_at is not None and now >= lease.reclaim_at
            cap_due = now >= lease.max_expires_at
            if not (ttl_due or reclaim_due or cap_due):
                continue
            owner = lease.owner
            lease.state = RELEASING
            if self._cleanup is not None:
                try:
                    self._cleanup(lease.public(now))
                except Exception:
                    pass
            self._leases.pop(key, None)
            ev = ("reclaimed" if reclaim_due else "cap_reached" if cap_due
                  else "lease_expired")
            self._notify_safe(owner, {"event": ev,
                                      "switch_ip": key[0], "source": key[1]})
            self._promote_locked(key)
        # 2. unclaimed grants → expire and promote the next waiter
        for key, (owner, deadline) in list(self._grants.items()):
            if now >= deadline:
                self._grants.pop(key, None)
                self._notify_safe(owner, {"event": "claim_expired",
                                          "switch_ip": key[0], "source": key[1]})
                self._promote_locked(key)

    def _notify_safe(self, owner, event):
        if self._notify is None:
            return
        try:
            self._notify(owner, event)
        except Exception:
            pass

    def _reap_loop(self):
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                pass
            self._stop.wait(self._reaper_interval)


# Process-wide singleton used by the app (real monotonic clock, daemon reaper).
# Policy: 1 mirror session per switch (EXOS). A running capture is NOT killed on a
# timer while nobody is waiting — its lease is kept alive server-side. When another
# user requests the switch, the holder is warned and it hands over after a 15-min
# grace, extendable in 15-min steps, but NEVER past the absolute 1-hour cap. TTL (90s)
# only reaps a capture that has actually stopped being heartbeated.
# BUS carries owner-addressed lease events (reclaim_warning / reclaimed / your_turn…)
# to the SSE endpoint so they reach the right user's browser.
def _env_float(name, default):
    try:
        return float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


BUS = EventBus()
# Grace (warn-and-hold window) and the absolute hard cap are tunable via env, so an
# operator can adjust the 15-min / 1-hr policy without code changes (and tests/demos
# can shorten them). Defaults: 15-min grace + step, 1-hour absolute cap.
MANAGER = LeaseManager(ttl=90.0,
                       max_lease=_env_float("LEASE_MAX_SECONDS", 3600.0),
                       claim_window=60.0,
                       grace=_env_float("LEASE_GRACE_SECONDS", 900.0),
                       extend_step=_env_float("LEASE_EXTEND_SECONDS", 900.0),
                       max_sessions_per_ip=1, global_cap=5, notify=BUS.publish)
