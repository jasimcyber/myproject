"""User auth + sessions for the PCAP dashboard.

Phase 0 shipped this on SQLite + an in-memory session dict. Phase 1P makes the
backend **pluggable** so the same code runs:

  * locally  → SQLite file + in-memory sessions   (no services, no drivers needed)
  * scaled   → Postgres user store + Redis sessions (multiple app replicas)

Backend selection is by environment variable and is **explicit + fail-loud**:

  DATABASE_URL set → Postgres. If the driver is missing or the server is
                     unreachable, startup RAISES. It never silently falls back
                     to SQLite — a downgraded replica would keep a *local* user
                     table, splitting credentials across replicas.
  DATABASE_URL unset → SQLite (local default).

  REDIS_URL set → Redis sessions (fail-loud, same rules).
  REDIS_URL unset → in-memory sessions (local default; lost on restart).

The public API (init_db / get_user / create_user / rename_user / verify /
create_session / session_user / destroy_session / user_dir) is identical across
backends, so nothing that CALLS this module changes when you scale.

Security posture (unchanged from Phase 0): every account shares the password
`extreme`; usernames are unique (case-insensitive) and editable. Passwords are
PBKDF2-salted-hashed regardless, so per-user passwords are a later drop-in.
"""

import os
import hashlib
import hmac
import secrets
import threading
import time
import contextlib

_HERE = os.path.dirname(os.path.abspath(__file__))
_DB_PATH = os.path.join(_HERE, 'users.db')

FIXED_PASSWORD = 'extreme'      # product requirement: all users share this
SESSION_COOKIE = 'session'
_PBKDF_ITERS = 200_000
_SESSION_TTL = 7 * 24 * 3600    # 7 days

_lock = threading.RLock()       # serialises SQLite + in-memory access

# ── backend selection (explicit; fail loud if requested-but-unavailable) ──────

_DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
_REDIS_URL = os.environ.get('REDIS_URL', '').strip()
DB_BACKEND = 'postgres' if _DATABASE_URL else 'sqlite'
SESSION_BACKEND = 'redis' if _REDIS_URL else 'memory'

if DB_BACKEND == 'postgres':
    try:
        import psycopg
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool
    except ImportError as e:
        raise RuntimeError(
            "DATABASE_URL is set (Postgres backend requested) but the psycopg driver "
            "is not installed. Install it with:  pip install 'psycopg[binary,pool]'. "
            "Refusing to fall back to SQLite — a local user table per replica would "
            "split the credential store."
        ) from e
    try:
        _POOL = ConnectionPool(_DATABASE_URL, min_size=1, max_size=10,
                               kwargs={'row_factory': dict_row}, open=True)
        _POOL.wait(timeout=5)
    except Exception as e:
        raise RuntimeError(
            f"DATABASE_URL is set but Postgres is unreachable: {e}. "
            "Refusing to fall back to SQLite."
        ) from e
    # Close the pool at normal exit. Without this, the pool's maintenance thread is
    # joined from __del__ during interpreter finalization, which Python 3.14 forbids
    # (PythonFinalizationError). atexit runs before finalization, so the join is legal.
    import atexit
    atexit.register(_POOL.close)
    _PH = '%s'
    _INTEGRITY_ERRORS = (psycopg.errors.UniqueViolation,)
else:
    import sqlite3
    _PH = '?'
    _INTEGRITY_ERRORS = (sqlite3.IntegrityError,)

if SESSION_BACKEND == 'redis':
    try:
        import redis as _redis_lib
    except ImportError as e:
        raise RuntimeError(
            "REDIS_URL is set (Redis sessions requested) but the redis driver is not "
            "installed. Install it with:  pip install redis. Refusing to fall back to "
            "in-memory sessions — they are not shared across replicas."
        ) from e
    try:
        _redis = _redis_lib.from_url(_REDIS_URL, decode_responses=True)
        _redis.ping()
    except Exception as e:
        raise RuntimeError(
            f"REDIS_URL is set but Redis is unreachable: {e}. "
            "Refusing to fall back to in-memory sessions."
        ) from e
else:
    _SESSIONS = {}   # token -> {'username': str, 'created': float}


def backend_info():
    return f"db={DB_BACKEND}, sessions={SESSION_BACKEND}"


# ── low-level DB access (uniform across SQLite / Postgres) ────────────────────

@contextlib.contextmanager
def _conn():
    if DB_BACKEND == 'postgres':
        with _POOL.connection() as c:      # commits on success, rolls back on error
            yield c
    else:
        c = sqlite3.connect(_DB_PATH)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        finally:
            c.close()


def _run(sql, params=(), fetch=None):
    """Execute a statement. `?` placeholders are rewritten to the backend dialect.
    fetch: None | 'one' | 'all'. SQLite calls are serialised by _lock (a single
    file under a threaded server); Postgres relies on the connection pool."""
    sql = sql.replace('?', _PH)
    guard = _lock if DB_BACKEND == 'sqlite' else contextlib.nullcontext()
    with guard, _conn() as c:
        cur = c.execute(sql, tuple(params))
        if fetch == 'one':
            r = cur.fetchone()
            return dict(r) if r is not None else None
        if fetch == 'all':
            return [dict(r) for r in cur.fetchall()]
        return None


def _hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), _PBKDF_ITERS)
    return salt, dk.hex()


# ── schema / seed ────────────────────────────────────────────────────────────

def init_db():
    """Create the users table + case-insensitive unique index (idempotent) and
    seed root/extreme. Works on both backends (the Postgres schema is also created
    by db/schema.sql at container init; this keeps single-node runs self-contained)."""
    if DB_BACKEND == 'postgres':
        _run("""CREATE TABLE IF NOT EXISTS users(
            id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            username   TEXT NOT NULL,
            salt       TEXT NOT NULL,
            pw_hash    TEXT NOT NULL,
            is_root    INTEGER NOT NULL DEFAULT 0,
            created_at DOUBLE PRECISION NOT NULL)""")
    else:
        _run("""CREATE TABLE IF NOT EXISTS users(
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT NOT NULL,
            salt       TEXT NOT NULL,
            pw_hash    TEXT NOT NULL,
            is_root    INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL)""")
    # Case-insensitive uniqueness via a functional index — portable, no CITEXT extension.
    _run("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_lower_username ON users(lower(username))")
    if not get_user('root'):
        create_user('root', is_root=True)


# ── user CRUD ────────────────────────────────────────────────────────────────

def get_user(username):
    return _run("SELECT * FROM users WHERE lower(username)=lower(?)", (username,), fetch='one')


def list_users():
    return _run("SELECT id, username, is_root, created_at FROM users ORDER BY id", fetch='all')


def create_user(username, is_root=False):
    username = (username or '').strip()
    if not username:
        raise ValueError('Username is required')
    if len(username) > 64:
        raise ValueError('Username too long (max 64)')
    salt, h = _hash(FIXED_PASSWORD)
    try:
        _run("INSERT INTO users(username, salt, pw_hash, is_root, created_at) "
             "VALUES(?,?,?,?,?)", (username, salt, h, 1 if is_root else 0, time.time()))
    except _INTEGRITY_ERRORS:
        raise ValueError(f'Username "{username}" already exists')
    return get_user(username)


def rename_user(old, new):
    new = (new or '').strip()
    if not new:
        raise ValueError('New username is required')
    if len(new) > 64:
        raise ValueError('Username too long (max 64)')
    if not get_user(old):
        raise ValueError('User not found')
    existing = get_user(new)
    if existing and existing['username'].lower() != old.lower():
        raise ValueError(f'Username "{new}" is already taken')
    try:
        _run("UPDATE users SET username=? WHERE lower(username)=lower(?)", (new, old))
    except _INTEGRITY_ERRORS:
        raise ValueError(f'Username "{new}" is already taken')
    _sess_rename(old, new)   # keep live sessions pointed at the renamed account
    return get_user(new)


def verify(username, password):
    u = get_user(username)
    if not u:
        return False
    _, calc = _hash(password, u['salt'])
    return hmac.compare_digest(calc, u['pw_hash'])


# ── sessions (in-memory OR Redis; same API) ──────────────────────────────────

def create_session(username):
    tok = secrets.token_urlsafe(32)
    if SESSION_BACKEND == 'redis':
        key = username.lower()
        _redis.setex(f"session:{tok}", _SESSION_TTL, username)
        _redis.sadd(f"utoks:{key}", tok)          # index tokens per user (for rename)
        _redis.expire(f"utoks:{key}", _SESSION_TTL)
    else:
        with _lock:
            _SESSIONS[tok] = {'username': username, 'created': time.time()}
    return tok


def session_user(token):
    """Resolve a session token → username, or None. The routing/isolation key
    every later phase (per-user state, IP leases) keys on."""
    if not token:
        return None
    if SESSION_BACKEND == 'redis':
        return _redis.get(f"session:{token}")     # None if missing/expired (TTL)
    with _lock:
        s = _SESSIONS.get(token)
        if not s:
            return None
        if time.time() - s['created'] > _SESSION_TTL:
            _SESSIONS.pop(token, None)
            return None
        return s['username']


def destroy_session(token):
    if not token:
        return
    if SESSION_BACKEND == 'redis':
        u = _redis.get(f"session:{token}")
        _redis.delete(f"session:{token}")
        if u:
            _redis.srem(f"utoks:{u.lower()}", token)
    else:
        with _lock:
            _SESSIONS.pop(token, None)


def _sess_rename(old, new):
    if SESSION_BACKEND == 'redis':
        setkey = f"utoks:{old.lower()}"
        for t in (_redis.smembers(setkey) or set()):
            if _redis.get(f"session:{t}") is not None:
                _redis.setex(f"session:{t}", _SESSION_TTL, new)
                _redis.sadd(f"utoks:{new.lower()}", t)
        _redis.expire(f"utoks:{new.lower()}", _SESSION_TTL)
        _redis.delete(setkey)
    else:
        with _lock:
            for s in _SESSIONS.values():
                if s['username'].lower() == old.lower():
                    s['username'] = new


# ── per-user data dir (used by Phase 1L/2 data-at-rest isolation) ────────────

def user_dir(username):
    """Return (creating if needed) a per-user data directory."""
    safe = ''.join(ch for ch in (username or '') if ch.isalnum() or ch in '-_') or 'user'
    d = os.path.join(_HERE, 'user_data', safe)
    os.makedirs(d, exist_ok=True)
    return d


if __name__ == '__main__':
    init_db()
    print(f'Backend: {backend_info()}')
    if DB_BACKEND == 'sqlite':
        print(f'DB file: {_DB_PATH}')
    for u in list_users():
        print(f"  #{u['id']:<3} {u['username']:<20} {'(root)' if u['is_root'] else ''}")
    print(f'\nAll accounts share password: {FIXED_PASSWORD!r}')
