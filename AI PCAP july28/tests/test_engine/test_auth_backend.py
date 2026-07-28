"""Phase 1P backend-selection contract.

The critical invariant: when Postgres/Redis is *requested* (DATABASE_URL / REDIS_URL
set) but the driver is missing or the server is unreachable, auth_db must FAIL LOUD
at import — never silently fall back to SQLite / in-memory. A silent downgrade would
give each replica its own local user table + session dict, splitting credentials and
logging users out at random.

Backend selection happens at import time, so we exercise it in a subprocess with a
clean environment (no module-caching games).
"""

import os
import sys
import subprocess

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _import_auth_db(env_overrides):
    env = {k: v for k, v in os.environ.items()}
    # start from a known-clean backend state, then apply overrides
    env.pop("DATABASE_URL", None)
    env.pop("REDIS_URL", None)
    env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "-c", "import auth_db"],
        cwd=REPO, env=env, capture_output=True, text=True,
    )


def test_sqlite_memory_default_imports_cleanly():
    """No DATABASE_URL / REDIS_URL → SQLite + in-memory, imports fine, no services."""
    r = _import_auth_db({})
    assert r.returncode == 0, r.stderr


def test_postgres_requested_but_unavailable_fails_loud():
    """DATABASE_URL set but driver missing (or server unreachable) → hard failure that
    explicitly refuses to fall back to SQLite. Never a silent downgrade.

    Port 1 is guaranteed-closed on loopback, so this is deterministic whether or not a
    real Postgres happens to be running locally."""
    r = _import_auth_db({"DATABASE_URL": "postgresql://u:p@127.0.0.1:1/nope"})
    assert r.returncode != 0, "requested Postgres but import succeeded — silent fallback?"
    assert "sqlite" in r.stderr.lower(), r.stderr  # message names what it refuses to do


def test_redis_requested_but_unavailable_fails_loud():
    """REDIS_URL set but driver missing (or server unreachable) → hard failure that
    refuses to fall back to in-memory sessions. Port 1 is guaranteed-closed."""
    r = _import_auth_db({"REDIS_URL": "redis://127.0.0.1:1/0"})
    assert r.returncode != 0, "requested Redis but import succeeded — silent fallback?"
    assert "redis" in r.stderr.lower(), r.stderr
