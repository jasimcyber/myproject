# Setup & Hosting Guide

Practical, copy-paste guide for running the AI Network Analyzer — from a laptop to a
hosted multi-user server. For the full multi-phase architecture and roadmap, see
[scaling-architecture.md](scaling-architecture.md).

> ## ⚠ Read this before hosting
> 1. **Internal / trusted network only.** Every account shares the password `extreme` —
>    login is a *workspace selector*, **not** access control. Anyone who can reach the
>    host and knows a username is in. Put it on a VPN / private LAN, firewall it, and
>    **never expose it to the public internet.** TLS (below) protects traffic in transit;
>    it does not add authentication.
> 2. **Run exactly ONE instance.** Per-user isolation and the switch-mirror lease live in
>    a single process's memory. A second instance cannot see the first's state — two users
>    on two instances will collide on the same switch (and each other's uploads). Many
>    users share **one** instance; that's the whole point of the login system. Horizontal
>    scale across instances needs a shared store — that's Phase 5, not yet built.

---

## What's implemented today

**Phase 0 — Authentication**
- Every request is gated: unauthenticated users are redirected to `/login` (pages) or get
  `401` (APIs / the terminal WebSocket, which was previously an open remote shell).
- `auth_db.py` — user accounts, PBKDF2-hashed passwords, seeded **root** account.
- Login / register / rename / logout; a logout control on the dashboard.
- **Every account shares the password `extreme`** (product requirement). This makes login a
  *workspace selector*, **not** an access-control boundary — anyone who knows a username can
  log in as it. Fine for an internal/trusted team; **not** safe for the public internet as-is
  (see Security below).

**Phase 1P — Pluggable persistence**
- The auth backend is chosen by environment variables, with an explicit **fail-loud** rule:
  | Env | Backend |
  |-----|---------|
  | `DATABASE_URL` unset | **SQLite** file (`users.db`) |
  | `DATABASE_URL` set | **Postgres** |
  | `REDIS_URL` unset | **in-memory** sessions (lost on restart) |
  | `REDIS_URL` set | **Redis** sessions |
- If a backend is *requested but unreachable* (bad URL, driver missing, server down), the app
  **refuses to start** rather than silently downgrading to SQLite — a downgraded replica would
  split the credential store.
- Bundled `docker-compose.yml` brings up Postgres + Redis + MinIO.

**Phase 1L — Live-capture switch arbitration**
- One physical switch mirror = one user at a time. A second user requesting a busy switch is
  told *"in use by another user"* and can join a waitlist; the holder is warned when someone
  is waiting and can **Extend** in 15-min steps, up to a 1-hour hard cap, then it hands over.
- Tunable via env: `LEASE_GRACE_SECONDS` (default 900), `LEASE_EXTEND_SECONDS` (900),
  `LEASE_MAX_SECONDS` (3600).

**Phase 2 — Per-user isolation** *(complete)*
- Each logged-in user gets an independent workspace: uploads, PCAP/CSV analysis, offline
  chat, and switch-capture state are all per-user. Concurrent users on the one instance no
  longer clobber each other. Freed on logout.
- On-disk too: uploads land in `test_pcaps/_users/<user>/`, switch captures in
  `captures/_users/<user>/`, so two users can't overwrite each other's bytes.
- **AI settings are per-user.** `POST /api/config` used to rebind the module globals, so
  one user switching backend changed it for everyone and a pasted Claude/OpenAI key was
  reused to bill every other user's requests. It now writes a per-user override;
  `--ai`/`--model`/`--claude-key` still set the *server default* that users inherit.
- **Chat history is per-user** — it was one shared list, so one user's questions landed in
  another's prompt context.
- **TCP relative Seq/Ack is parse-local.** The initial-sequence-number table was a single
  shared dict cleared per parse, so two captures parsed at the same time wiped each
  other's baselines and both showed wrong relative Seq — silently, with no error.
- Terminal helper scripts moved from fixed `/tmp/netscope_*` paths (world-readable, shared
  by every session, and they embed the switch IP/username) to a per-session `mkdtemp` dir
  removed on shell exit.

> **Still outstanding for a hardened deployment:** `/ws/terminal` is a real shell running as
> the service user — it can read every user's files on disk and bypasses all of the above.
> Gate or disable it before sharing the host. HTML-escaping of packet-derived strings in the
> rendered dashboard is also still pending; with views now per-user it is self-XSS rather
> than a cross-user path, but it should be closed before any wider exposure.

> **Multi-user is safe on ONE instance now.** Concurrent logins can each upload, analyze, and
> capture independently. The one boundary that is *not* real is the shared `extreme` password
> (see the warning at the top). Multiple *instances* still do not share state — run one.

---

## Choose a run mode

| Mode | Backends | Use when |
|------|----------|----------|
| **A — Local dev** | SQLite + in-memory | laptop, single user, zero setup |
| **B — Host + services** | Postgres + Redis (installed on host) | one server, app runs on the host |
| **C — Docker stack** | Postgres + Redis + MinIO (containers) | data services in containers |
| **D — Production (nginx + TLS + systemd)** | Mode B or C **+** reverse proxy & service | **hosting for a team — the real deploy** |

---

## Mode A — Local dev (zero infrastructure)

```bash
pip install -r requirements.txt
python3 AI_PCAP_merged.py --no-browser
# open the printed URL, log in as  root / extreme
```
Uses `users.db` (SQLite) and in-memory sessions. Nothing else to install.

---

## Mode B — Host with Postgres + Redis installed directly

Install the drivers and the servers on the host:

```bash
# Python drivers (validated on Python 3.14: psycopg 3.3.4, redis 8.0.1)
pip install -r requirements-scale.txt

# Servers
#   macOS:
brew install redis postgresql@16
#   Debian/Ubuntu:
#   sudo apt-get install redis-server postgresql-16

# Start them (macOS, as login services):
brew services start redis
brew services start postgresql@16
createdb pcap

# Harden: set a Redis password and a Postgres password (don't run open on a server)
redis-cli config set requirepass 'a-strong-redis-password'
psql -d pcap -c "ALTER USER \"$(whoami)\" WITH PASSWORD 'a-strong-pg-password';"
```

Point the app at them and run:
```bash
export DATABASE_URL="postgresql://$(whoami):a-strong-pg-password@localhost:5432/pcap"
export REDIS_URL="redis://:a-strong-redis-password@localhost:6379/0"
python3 AI_PCAP_merged.py --no-browser
#   startup prints:  Auth : login required — N user(s) [db=postgres, sessions=redis]
```

Make sure Postgres/Redis listen on **localhost only** (their defaults). Never bind them to a
public interface. Firewall 5432/6379 from the outside world.

---

## Mode C — Docker stack (recommended for hosting)

Prereqs: Docker + Docker Compose on the server.

```bash
# 1. configure secrets
cp .env.example .env
#    edit .env: set strong POSTGRES_PASSWORD, REDIS_PASSWORD, MINIO_ROOT_PASSWORD,
#    and matching DATABASE_URL / REDIS_URL.

# 2. bring up Postgres + Redis + MinIO
docker compose up -d
docker compose ps          # all healthy?

# 3. install the Python drivers for the app (the app still runs on the host here)
pip install -r requirements-scale.txt

# 4. run the app pointed at the stack
set -a; source .env; set +a          # exports DATABASE_URL / REDIS_URL
python3 AI_PCAP_merged.py --no-browser
```

**How the compose file is hardened (already done):**
- Postgres / Redis / MinIO ports are published to **`127.0.0.1` only** — reachable by the app
  on this host, invisible to the public internet and other machines.
- **Redis requires a password** (`--requirepass`, wired from `.env`). Redis has no auth by
  default; an open Redis on a reachable IP is a top breach vector.
- Postgres and MinIO require their passwords from `.env`.
- Postgres data, Redis AOF, and MinIO objects persist in named volumes across restarts.

> When you later containerize the **app** itself (Phase 5), delete the `ports:` blocks from
> `docker-compose.yml` entirely — the app container reaches the DBs by service name
> (`postgres`, `redis`, `minio`) over the internal network, so nothing needs the host at all.

---

## Mode D — Production behind nginx + TLS, run as a service (Linux)

The real hosting setup: the app runs as a **systemd service** bound to **loopback only**, and
**nginx terminates TLS** in front of it. Data services come from Mode B or C. Two files in
[`deploy/`](../deploy) drive this — `aipcap.service` and `nginx-aipcap.conf`.

```bash
# 0. data services first (Mode B on the host, or Mode C containers) — set DATABASE_URL /
#    REDIS_URL in .env accordingly. SQLite + in-memory also work for a small team.

# 1. lay the app down in a fixed location as a dedicated, unprivileged user, in a venv
#    (system `pip install` fails under PEP 668 on current Debian/Ubuntu — use a venv).
sudo useradd --system --create-home --home-dir /opt/aipcap aipcap
sudo rsync -a ./ /opt/aipcap/
sudo -u aipcap python3 -m venv /opt/aipcap/venv
sudo -u aipcap /opt/aipcap/venv/bin/pip install -r /opt/aipcap/requirements.txt \
                                                 -r /opt/aipcap/requirements-scale.txt
sudo install -m 600 -o aipcap -g aipcap .env /opt/aipcap/.env   # your real secrets

# 2. install + start the service (binds 127.0.0.1:8765, restarts on failure)
sudo cp deploy/aipcap.service /etc/systemd/system/aipcap.service
sudo systemctl daemon-reload && sudo systemctl enable --now aipcap
journalctl -u aipcap -f      # startup banner shows the active backends

# 3. TLS cert (internal CA, or self-signed for a private box)
sudo mkdir -p /etc/nginx/tls
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
     -keyout /etc/nginx/tls/aipcap.key -out /etc/nginx/tls/aipcap.crt \
     -subj "/CN=aipcap.internal.example"

# 4. reverse proxy — edit server_name/cert paths, then reload
sudo cp deploy/nginx-aipcap.conf /etc/nginx/conf.d/aipcap.conf
sudo nginx -t && sudo systemctl reload nginx

# 5. firewall: only 443 (and 80→443) from the trusted network reaches this box;
#    8765, 5432 (Postgres) and 6379 (Redis) must NOT be reachable from outside.
```

Now browse to `https://aipcap.internal.example/` and log in. Users open the **same** URL and
log in with their own usernames — one shared instance, isolated per user.

**What the proxy config handles for you** (all in `deploy/nginx-aipcap.conf`):
- **TLS termination** + HTTP→HTTPS redirect.
- **WebSocket upgrade** for the `/ws/terminal` endpoint.
- **Unbuffered SSE** for `/api/live/lease-events` (`proxy_buffering off`) so live "in
  use / your turn / reclaim" notifications arrive instantly.
- **`client_max_body_size 210m`** for large PCAP uploads (app caps at 200 MB).
- **Long timeouts** (`proxy_read_timeout 3600s`) so multi-minute captures and the terminal
  don't get cut off.

**Capture permissions:** live ERSPAN sniffs GRE off an interface (dumpcap/tcpdump), which needs
raw sockets. The unit grants `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` to the service so
it works **without running as root**. (`dumpcap`/`tcpdump` must be installed on the host.)

**Update / restart:** `sudo rsync -a ./ /opt/aipcap/ && sudo systemctl restart aipcap`.

---

## Configuration reference (`.env`)

| Variable | Purpose |
|----------|---------|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | compose Postgres creds |
| `REDIS_PASSWORD` | compose Redis auth password |
| `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` | compose MinIO creds |
| `DATABASE_URL` | app → Postgres. Unset ⇒ SQLite. Format `postgresql://user:pw@host:5432/db` |
| `REDIS_URL` | app → Redis. Unset ⇒ in-memory. Format `redis://:pw@host:6379/0` (leading colon = empty username) |
| `LEASE_GRACE_SECONDS` | live-capture: warn-and-hold window once another user is waiting (default 900 = 15 min) |
| `LEASE_EXTEND_SECONDS` | how much one "Extend" adds (default 900 = 15 min) |
| `LEASE_MAX_SECONDS` | absolute cap on how long anyone holds a switch (default 3600 = 1 hr) |

Command-line (not `.env`): **`--bind 127.0.0.1`** to listen on loopback only (required behind
nginx), **`--web-port N`** for the port, **`--no-browser`** for a headless server.

`.env` is gitignored; `.env.example` is the committed template. **Never commit real secrets.**

---

## Security checklist for a hosted server

- [ ] **Internal / trusted network only — never the public internet.** The shared `extreme`
      password is a workspace selector, not access control. Keep the box on a VPN / private LAN.
- [ ] **Run only ONE app instance.** Multiple instances don't share per-user state or the switch
      lease and will collide (Phase 5 is needed for horizontal scale).
- [ ] **App bound to loopback** (`--bind 127.0.0.1`), reachable only via nginx+TLS. Confirm
      `curl http://<host>:8765` from another machine is refused; only 443 is open.
- [ ] **Do not expose Postgres (5432) or Redis (6379)** beyond the host / private net; firewall them.
- [ ] Set strong `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `MINIO_ROOT_PASSWORD`.
- [ ] **`/ws/terminal` bypasses per-user isolation.** It's a real shell running as the `aipcap`
      service user, so any logged-in user can read every other user's files on disk
      (`test_pcaps/_users/*`, `captures/`, `user_data/`). Phase 2 isolates the in-app views, not
      a shell. For a shared deployment, **gate the terminal to an admin or disable it.** (Ask if
      you want this gated — it's a small change.)
- [ ] Back up the Postgres volume (`pg_dump`) and MinIO data; test a restore.
- [ ] TLS cert from your internal CA (or self-signed trusted by clients); renew before expiry.

---

## Managing the services

```bash
# The app service (Mode D — Linux/systemd)
sudo systemctl status aipcap        # is it up?
sudo systemctl restart aipcap       # after a code update
sudo systemctl stop aipcap
journalctl -u aipcap -f             # live logs / startup banner
sudo nginx -t && sudo systemctl reload nginx   # after editing the proxy config

# Docker stack (data services)
docker compose up -d            # start
docker compose ps               # status/health
docker compose logs -f postgres # logs
docker compose down             # stop (keeps volumes)
docker compose down -v          # stop AND delete data volumes (destructive)

# Host (brew) services — macOS dev box
brew services start|stop redis
brew services start|stop postgresql@16
# or ad-hoc:
redis-cli shutdown
pg_ctl -D /opt/homebrew/var/postgresql@16 stop
```

---

## Verifying it works

```bash
# 1. startup line shows the active backends:
#    Auth : login required — 1 user(s) [db=postgres, sessions=redis]

# 2. login works:
curl -s -X POST http://localhost:8765/api/auth/login \
  -H 'Content-Type: application/json' -d '{"username":"root","password":"extreme"}' -i | head -1

# 3. run the test suite (SQLite, hermetic):
python3 -m pytest tests/ -q          # expect all green

# 4. backend fail-loud contract:
python3 -m pytest tests/test_engine/test_auth_backend.py -q
```

---

## What each backend stores

| Data | SQLite mode | Postgres/Redis mode |
|------|-------------|---------------------|
| User accounts (username, salt, hash) | `users.db` | Postgres `users` table |
| Sessions (token → user) | in-memory dict (lost on restart) | Redis `session:*` keys (7-day TTL) |
| Analysis / uploads / captures | in-process (Phase 2 will externalize) | in-process (Phase 2 → MinIO/Postgres) |

---

*See also: [scaling-architecture.md](scaling-architecture.md) — full roadmap, per-phase plan,
failure modes, and the live-ERSPAN switch-lease design.*
