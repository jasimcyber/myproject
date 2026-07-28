# Scaling Architecture — Multi-User, Self-Hosted (docker-compose)

> Target: **hundreds of registered users using the dashboard in parallel**, running on
> our own server(s) — **no cloud**. Stack: **nginx + Postgres + Redis + MinIO + Celery**.
>
> This is the roadmap the single-node app grows into. It is staged: each phase is usable,
> and **Phase 0 (login) is being built first and is never wasted** — later phases only swap
> its storage backends (SQLite→Postgres, in-memory sessions→Redis).

---

## 0. Why the current design can't do this as-is

The app today keeps **all** analysis state in ~6 process globals (`ANALYSIS_DATA`,
`PCAP_SLOTS`, `ACTIVE_SLOT`, `_CHAT_HISTORY`, `MULTI_CAPTURE_*`, `_CAPTURE_STATE`),
referenced ~94 times in `AI_PCAP_merged.py`, and **parses PCAPs synchronously inside the
HTTP request**. That means:

- One shared state for the whole server → users clobber each other.
- Parsing is CPU-bound Python under the GIL → hundreds of parallel parses serialize.
- State lives in RAM in one process → can't fit hundreds of live captures, and can't run
  more than one app instance.

Fixing this is **two structural changes**, and everything else follows from them:

1. **State leaves the process** → Postgres (metadata) + MinIO (blobs) + Redis (sessions).
2. **Parsing leaves the request** → Celery job queue + a worker pool.

Once state is external and parsing is async, the web tier becomes **stateless** and scales
by running more replicas behind nginx.

---

## 1. Target topology

```
                          ┌─────────────────────────────────────────┐
        Users ── HTTPS ──▶│  nginx  (TLS, reverse proxy / LB,        │
                          │         big-upload streaming, WS proxy)  │
                          └───────┬───────────────┬──────────────────┘
                                  │ round-robin   │
                        ┌─────────▼──┐  ┌─────────▼──┐  ┌───────────┐
                        │  app       │  │  app       │  │  app  ... │   ← stateless replicas
                        │ (web tier) │  │ (web tier) │  │           │     (add more to scale)
                        └──┬───┬───┬─┘  └────────────┘  └───────────┘
              enqueue jobs │   │   │ read/write
                   ┌───────┘   │   └──────────────┐
                   ▼           ▼                  ▼
             ┌───────────┐ ┌──────────┐    ┌─────────────┐
             │  Redis    │ │ Postgres │    │   MinIO     │
             │ sessions  │ │ users,   │    │ PCAP files  │
             │ + cache   │ │ jobs,    │    │ + analysis  │
             │ + broker  │ │ metadata │    │   results   │
             └─────┬─────┘ └────┬─────┘    └──────┬──────┘
                   │ broker     │ status          │ blobs
                   ▼            ▼                  ▼
             ┌────────────────────────────────────────────┐
             │  Celery workers                            │
             │  • parse-pool   (CPU-bound PCAP parsing)   │  ← scale by CPU cores
             │  • capture-pool (live SSH/dumpcap capture) │  ← host/NIC-bound, few, pinned
             └────────────────────────────────────────────┘
```

---

## 2. What each tool does, and why

| Tool | Role here | Why this one |
|------|-----------|--------------|
| **nginx** | TLS termination, reverse proxy / load-balancer across app replicas, streams large PCAP uploads, proxies the `/ws/terminal` WebSocket | Battle-tested edge; `client_max_body_size` + long timeouts handle big captures |
| **app (web tier)** | Serves dashboard HTML/JSON, handles auth, enqueues parse jobs, reads results. **Holds no per-user analysis in RAM** | The existing `AI_PCAP_merged.py`, refactored to be stateless. Run N replicas |
| **Postgres** | Durable source of truth: `users`, `sessions` (optional mirror), `captures`/`jobs` metadata | Relational, transactional, survives restarts. **This is where user accounts live — not Redis** |
| **Redis** | Live sessions (token→user, with TTL), cache, **Celery broker + result backend**, rate-limiting | In-memory, TTL-native, shared across all app replicas |
| **MinIO** | Object storage for the big blobs: uploaded `.pcap` files and serialized analysis results | S3-compatible, self-hosted, keeps multi-hundred-MB blobs out of the DB and out of app RAM |
| **Celery** | Async task workers that do the heavy lifting off the request path | Mature Python job queue; scale workers independently of the web tier |

---

## 3. Where state lives (the data model)

**Postgres** (source of truth):
```
users     (id, username UNIQUE, salt, pw_hash, is_root, created_at)
captures  (id, owner_id → users, filename, minio_pcap_key, size, uploaded_at)
jobs      (id, capture_id → captures, owner_id, kind='parse',
           status='queued|running|done|error', progress, error,
           minio_result_key, created_at, finished_at)
```

**Redis** (ephemeral, keyed, TTL):
```
session:<token>        → username          (EXPIRE 7d)   ← the isolation/routing key
chat:<user>:<capture>  → recent AI turns   (EXPIRE 1d)   ← ex-`_CHAT_HISTORY`, per user
cache:analysis:<jobid> → small hot summary (EXPIRE 1h)
celery                 → broker queues + task results
ratelimit:<user>       → counters
```
> `_CHAT_HISTORY` (the AI conversation) is per-user state — it lives in Redis (ephemeral) or,
> if you want it durable, a `chat` table in Postgres. Either way it is **owner-scoped**, never
> a global.

**MinIO** (blobs, keyed by id):
```
bucket pcaps/     <owner>/<capture_id>.pcap
bucket results/   <owner>/<job_id>.json.gz     ← the full analysis, fetched by the dashboard
```

**Isolation is enforced by ownership + keys**, not by process boundaries: every query is
scoped `WHERE owner_id = <current user>`, and every MinIO key is namespaced by owner. User 1
literally cannot address user 2's blobs. This is what makes "user 1's changes don't affect
user 2" true even with a shared, stateless app tier.

---

## 4. Key flows

### 4a. Login / session (Phase 0 design, Redis-backed at scale)
```
POST /api/auth/login {username, password}
   app → verify against Postgres users (PBKDF2)
       → create_session(): token → username in Redis (SETEX)
       → Set-Cookie: session=<token>
Every later request:
   app reads cookie → session_user(token) → username   (one Redis GET, works on ANY replica)
```
The three session functions (`create_session` / `session_user` / `destroy_session`) are the
only code that touches the store — SQLite/in-memory now, Redis later, nothing else changes.

### 4b. Upload → async parse → result (the core change)
```
POST /upload (multipart, streamed through nginx to MinIO)
   app: create captures row, put pcap in MinIO, enqueue Celery parse job, return {job_id}
Celery parse worker:
   download pcap from MinIO → parse_all() + analyse() → gzip JSON → put in MinIO results/
   update jobs.status='done', minio_result_key=...
Dashboard:
   polls GET /api/job/<id>  → {status}
   on done: GET /api/analysis/<id> → app streams the result blob from MinIO
```
**Parsing never runs in an HTTP request thread again.** Web replicas stay responsive; the
parse pool scales by adding worker containers / cores.

### 4c. Live capture & terminal — the special cases
Live capture (SSH to EXOS switches, `dumpcap` on host NICs) and `/ws/terminal` are **not**
stateless CPU work — they're long-running and host/network-bound. They do **not** belong in
the generic stateless web tier:
- **capture-pool**: a *separate, small* Celery worker set pinned to hosts that actually have
  switch access / capture NICs. Capture writes its `.pcap` to MinIO, then hands off to the
  parse pool.
- **`/ws/terminal`**: this is a remote shell — a serious risk multiplied by hundreds of
  users. At this scale, **gate it hard behind auth + role, or disable it**. nginx must be
  configured to proxy the WebSocket `Upgrade` if kept.

---

## 5. Required app changes (in `AI_PCAP_merged.py`)

Honoring the repo constraints (no `src/` reorg, prefer patch-wrappers, keep the bundle
together):

1. **Auth layer** (`auth_db.py`) — Phase 0. DB access + session functions abstracted so the
   backend swaps SQLite→Postgres and dict→Redis without touching callers.
2. **Kill the globals** — replace direct reads/writes of the 6 state globals with a per-request
   context that loads/saves via Postgres+MinIO instead of module dicts. (This is the same
   "destroy the globals" surgery discussed for in-process isolation — just aimed at external
   storage.)
3. **Extract the parse pipeline into a Celery task** — `parse_all()` + `analyse()` move behind
   a task function that reads/writes MinIO and updates the `jobs` row.
4. **Make the web tier stateless** — every handler resolves `current_user` from the session and
   scopes all data access by `owner_id`. No module-level per-user state remains.
5. **Config via env** — DB/Redis/MinIO URLs, secrets, API keys out of source into env vars.
6. **Keep shared, read-only infra in-process** — the RAG/RFC indexes and embedding model stay
   per-replica (they're read-only and expensive); do **not** externalize those.

---

## 6. Build phases (mapped to this stack)

| Phase | Deliverable | Stack pieces |
|-------|-------------|--------------|
| **0 — Auth (now)** | SQLite users + login gate + sessions, single instance | app only |
| **1 — Externalize + async** | Users→Postgres, sessions→Redis, blobs→MinIO, parsing→Celery job | + Postgres, Redis, MinIO, Celery |
| **2 — Go horizontal** | Multiple app replicas behind nginx; parse worker pool; TLS | + nginx, more workers |
| **3 — Scale & operate** | Tune replicas/workers to load; capture-pool split; monitoring; real per-user passwords/roles | ops tooling |

**Phase 1 is the unlock — and by far the largest, riskiest piece.** Phases 0, 2, and 3 are
comparatively small; Phase 1 is the ~16k-line surgery on the monkey-patched monolith. It is not
just data plumbing: `make_html()` and other render paths read the state globals *directly*, so
killing the globals touches the rendering path too, not only storage. Budget accordingly —
Phase 1 alone dwarfs the other three combined.

### Two concurrency caveats (so the worker pool is sized right)
- **Viewer ≠ parser concurrency.** "Hundreds in parallel" is mostly people *viewing* results —
  cheap, stateless, the web replicas absorb it easily. Simultaneous *parses* are bounded by how
  fast people upload. Size the parse pool to concurrent parses, **not** to headcount.
- **The AI backend is its own bottleneck.** Hundreds of analyses each calling Ollama/Claude will
  queue on the *model*, independent of the parse pool. Local Ollama especially serializes. Plan
  AI capacity (Ollama cluster / hosted quota) separately from parse workers.

### Verify before Phase 1: Python 3.14 + Celery
The parse workers import `AI_PCAP_merged`'s pipeline, so **the whole worker side must run on
Python 3.14** (the engine's required version). 3.14 is very new — confirm `celery`, `kombu`,
`redis`, and `psycopg` actually import and run under it *before* committing to Celery. If Celery
lacks clean 3.14 support, fall back to **RQ** or a plain `multiprocessing`/subprocess pool. Treat
the queue tool as "verify first," not settled.

---

## 7. docker-compose skeleton

```yaml
services:
  nginx:
    image: nginx:stable
    ports: ["443:443", "80:80"]
    volumes: ["./nginx.conf:/etc/nginx/conf.d/default.conf:ro", "./certs:/certs:ro"]
    depends_on: [app]

  app:                      # scale: docker compose up --scale app=4
    build: .
    environment:
      - DATABASE_URL=postgresql://pcap:secret@postgres:5432/pcap
      - REDIS_URL=redis://redis:6379/0
      - MINIO_ENDPOINT=minio:9000
      - MINIO_ACCESS_KEY=...
      - MINIO_SECRET_KEY=...
      - CELERY_BROKER=redis://redis:6379/1
    depends_on: [postgres, redis, minio]

  worker:                   # scale: docker compose up --scale worker=8
    build: .
    command: celery -A tasks worker --concurrency=4 -Q parse
    environment: [ *same as app* ]
    depends_on: [redis, minio, postgres]

  capture-worker:           # few, pinned to hosts with NIC/switch access
    build: .
    command: celery -A tasks worker --concurrency=1 -Q capture
    network_mode: host      # needs real NIC access for dumpcap
    # deploy only on capture-capable hosts

  postgres:
    image: postgres:16
    environment: [POSTGRES_USER=pcap, POSTGRES_PASSWORD=secret, POSTGRES_DB=pcap]
    volumes: ["pgdata:/var/lib/postgresql/data"]

  redis:
    image: redis:7
    volumes: ["redisdata:/data"]

  minio:
    image: minio/minio
    command: server /data --console-address ":9001"
    environment: [MINIO_ROOT_USER=..., MINIO_ROOT_PASSWORD=...]
    volumes: ["miniodata:/data"]
    ports: ["9001:9001"]     # console

volumes: { pgdata: {}, redisdata: {}, miniodata: {} }
```

---

## 8. New Python dependencies (added to `requirements.txt`)

```
celery[redis]        # task queue + Redis broker
redis                # session store + cache client
psycopg[binary]      # Postgres driver   (or psycopg2-binary)
minio                # MinIO / S3 client (or boto3)
gunicorn             # only if the web tier is refactored to WSGI (see note)
```

**Serving note:** the current server is stdlib `http.server` (`ThreadingHTTPServer`). Two
options for the horizontal web tier:
- **Near-term:** run N containerized replicas of the existing server behind nginx — works once
  the app is stateless. Simplest, no rewrite.
- **Recommended later:** refactor request handling onto a WSGI/ASGI framework (Flask/FastAPI)
  run under gunicorn/uvicorn, for connection handling, timeouts, and robustness that
  `http.server` was explicitly never built for.

---

## 9. Open decisions

- **Web tier: keep `http.server` replicas, or refactor to Flask/FastAPI?** (Robustness vs. effort.)
- **`/ws/terminal`: gate behind role, or drop for multi-user?** (It's a remote shell.)
- **Auth realism:** shared `extreme` password is a *workspace selector*, not access control.
  For a genuinely multi-user internal tool, move to per-user passwords (schema already hashes)
  or SSO. Public exposure requires this.
- **Retention:** MinIO blobs (pcaps + results) grow without bound — need a lifecycle/cleanup policy.
- **Capture hosts:** which machines have switch/NIC access — determines where capture-pool runs.

---

## 10. Failure modes, corner cases & hardening

Ordered by how likely each is to actually take the system down. Tier 1 *crashes* you; Tier 2
*degrades* you; Tier 3 is silent *correctness/security* damage (often worse — no alarm fires).

### Tier 1 — will crash the app if unhandled

| # | Scenario | Why it hits *this* app | Mitigation |
|---|----------|------------------------|------------|
| 1 | **Worker OOM on a big PCAP** | `parse_all()`/`analyse()` hold the whole capture + derived structures in RAM. A 1–2 GB pcap can exceed a worker's memory → the OS OOM-kills it mid-job | Hard **max upload size** (reject early at nginx `client_max_body_size` + app check); per-container memory limits; Celery `--max-tasks-per-child=N` to recycle workers and bleak-proof them; size workers so `concurrency × peak-parse-RAM < host RAM` |
| 2 | **Poison-pill / malformed PCAP** | A corrupt or crafted capture throws deep in the parser. If unguarded it kills the worker; if the broker retries blindly it loops forever and clogs the queue | Wrap each job in try/except → mark `jobs.status='error'`, never crash the worker; **cap retries** (e.g. `max_retries=1`); Celery **hard time limit** (`task_time_limit`) so a hang can't pin a worker forever; dead-letter the job |
| 3 | **Postgres connection exhaustion** | Every app replica *and* every Celery worker opens DB connections. 4 apps × threads + 8 workers quickly blows past Postgres `max_connections` → new requests fail with "too many connections" | Put **PgBouncer** in front of Postgres (transaction pooling); cap pool size per process. This is the single most common scale-out crash |
| 4 | **Redis eviction kills sessions or the broker** | Sharing one Redis for sessions + cache + Celery broker with `maxmemory-policy allkeys-lru` → under pressure Redis evicts *session* keys (mass logout) or *broker* keys (lost jobs) | **Separate concerns**: broker on its own Redis DB/instance with `noeviction`; cache on `allkeys-lru`; enable **AOF persistence** so a Redis restart doesn't drop every session/job |
| 5 | **Disk full (MinIO / Postgres / logs)** | pcaps + results accumulate forever; jobs table and logs grow unbounded → disk fills → *everything* fails at once | **Retention policy** (MinIO lifecycle expiry on `pcaps/` and `results/`); per-user storage **quota**; log rotation; alert at 80% disk |
| 6 | **Startup / dependency race** | App or worker boots before Postgres/Redis/MinIO are ready, or two replicas run schema migration at once → crash loop or corrupt schema | Healthcheck-gated `depends_on`; ret/backoff on connect; run **migrations as a one-shot job**, never from the app replicas |

### Tier 2 — degrades / stalls under load

| # | Scenario | Mitigation |
|---|----------|------------|
| 7 | **Queue backpressure** — upload spike → thousands of jobs → results hours late, users think it's broken | Monitor **queue depth**; autoscale/limit workers; show the user their queue position; rate-limit uploads per user |
| 8 | **Head-of-line blocking** — one 20-min parse of a huge pcap stalls quick jobs behind it | **Separate queues by size** (`parse.small` / `parse.large`) with dedicated workers |
| 9 | **Duplicate parsing** — Celery `visibility_timeout` shorter than the longest parse → broker redelivers a still-running task | Set `visibility_timeout` > longest expected parse; make the task **idempotent** (keyed by capture id) |
| 10 | **AI backend is the bottleneck, not parsing** — hundreds of analyses queue on Ollama/Claude | **Timeout + circuit-breaker** on AI calls (already partly: analysis completes without AI); size Ollama cluster separately; degrade gracefully when AI is down |
| 11 | **Single-box resource contention** — nginx+app+PG+Redis+MinIO+Celery on one host; CPU-heavy parsing starves Postgres/Redis → cascading slowness | **cgroup/container CPU+mem limits** per service; pin parse workers to a CPU subset; ideally move Celery workers to a *second* machine |
| 12 | **WebSocket / capture leaks** — long-lived `/ws/terminal` and live-capture processes hold threads/fds/NICs; unreaped `dumpcap`/SSH procs pile up | Idle-timeout WS connections; ensure capture subprocesses are reaped; cap concurrent captures per switch/host |

### Tier 3 — silent correctness & security (no alarm — most dangerous)

| # | Scenario | Mitigation |
|---|----------|------------|
| 13 | **Missed global → cross-user data leak** | If Phase 1 misses even one module-level mutable-state site, two users silently share that slice → user 1 sees user 2's capture. No crash, no error | **Establish the real inventory by a sweep, don't assume it** (see note below); an automated **concurrent-two-user test** that asserts isolation |

> **The mutable-state surface is a Phase-1 finding, not a known constant.** The names cited in
> this doc — `ANALYSIS_DATA`, `PCAP_SLOTS`, `ACTIVE_SLOT`, `_CHAT_HISTORY`, `MULTI_CAPTURE_*`,
> `_CAPTURE_STATE` — are the *known* members, but the list came from grepping names we already
> knew. A first pass already surfaced others that need per-capture/per-user verification, e.g.
> **`_TCP_ISN = {}`** (a module-level dict that looks like per-flow state). Phase 1 must begin
> with a systematic sweep — `grep -nE '^_?[A-Za-z_]+ = (\{\}|\[\])' AI_PCAP_merged.py` — and
> classify each hit as *shared/read-only* (keep global) vs *per-capture/per-user* (must move
> into owner-scoped state). Treat the count as unknown until that sweep is done.
| 14 | **Session / cookie attacks** | Cookies without `Secure`/`HttpOnly`/`SameSite`; no CSRF protection on cookie-auth POSTs | Set all three cookie flags; add **CSRF tokens** (or strict `SameSite`); rotate session on login |
| 15 | **Shared `extreme` password = no real access control** | Anyone who knows a username is in | Fine for internal/workspace use; **must** move to per-user passwords or SSO before any public exposure (schema already hashes) |
| 16 | **Malicious upload** — path traversal via filename, zip/pcap bomb, huge decompression | Never use the user's filename as a storage key (we key by `owner/<id>`); validate magic bytes; size/entropy limits; scan before parse |
| 17 | **Lost work on deploy** — rolling restart kills in-flight parses | **Graceful shutdown** (finish or requeue running tasks); jobs are retryable by design |

### Tier 3b — AI cross-session isolation (the "shared model" question)

**Q: user 1 asks query 1 and user 2 asks query 2 against the same local model at the same
time — can the shared model tell them apart?**

**The model does not need to "tell them apart" — and cannot mix them at the model level.** A
local LLM (Ollama/llama.cpp) is **stateless per request**: each inference is an independent
call — you send a prompt, it returns a completion, it remembers *nothing* afterward. There is
no conversation memory *inside* the model. Two concurrent requests are two separate calls; even
when the server **batches** them, each sequence is processed in isolation — the model never
cross-attends between different requests' tokens. So the weights being shared is **safe**;
statelessness is a feature here.

**The real leak is in the app, not the model.** Cross-contamination happens if *your code*
builds user 2's prompt out of user 1's context. That is **exactly today's bug**: `_CHAT_HISTORY`
is a process **global**. Under two concurrent users it interleaves both conversations, so the
prompt you hand the model for user 2 contains user 1's turns — and the model faithfully answers
the polluted prompt. The model didn't fail to distinguish anything; you fed it mixed input.

| Risk | Where it lives | Fix |
|------|----------------|-----|
| Interleaved chat history | global `_CHAT_HISTORY` | **Per-user** history, owner-scoped (Redis `chat:<user>:<capture>` or a Postgres table); build each prompt *only* from that user's history + that user's capture |
| Wrong capture in prompt | global `ANALYSIS_DATA` read during prompt assembly | Prompt context must come from the request's `owner_id`-scoped data, never a global |
| Cache serves user 1's answer to user 2 | AI response cache keyed by question text | Cache key must include the **full user-scoped prompt/context hash**, not just the question |
| Streamed tokens routed to wrong client | app-level stream plumbing | Tie each stream to the requesting session's connection |
| Model throughput, not correctness | single Ollama instance serializes | Concurrency queues (higher latency, *not* mixing) → Ollama cluster / `OLLAMA_NUM_PARALLEL`, sized separately from parse workers |

One infra caveat so nobody re-introduces the leak: some inference servers offer **cross-request
prefix / KV-cache reuse** for throughput. Default Ollama does not share cache across users, so the
conclusion holds — but keep prompt/prefix caching **per-session, never shared**, or you hand one
user's cached context to another.

**Bottom line:** once chat history and prompt-context are per-user (Phase 1's "kill the globals"
work already covers `_CHAT_HISTORY`), a single shared local model serves hundreds of users
correctly. The isolation boundary is your prompt assembly, not the model.

### Rendering crash points (server *and* browser)

| Scenario | Why | Fix |
|----------|-----|-----|
| **`make_html()` builds a giant string for a huge capture** → app memory spike + multi-MB response | It renders the whole analysis into one HTML doc, reading globals directly | Cap rendered rows; paginate/virtualize; lazy-load detail via API; stream |
| **Browser chokes on millions of packets / big canvas charts** → client freeze/crash | DOM + canvas can't hold huge datasets | Server-side row limits; windowed/virtualized tables; downsample charts |
| **Stored XSS from capture contents** — packet fields (DNS names, HTTP headers, hostnames) are attacker-controlled and rendered into HTML/JS | A crafted pcap injects `<script>` that runs in every viewer's dashboard | **Escape every packet-derived string** in HTML *and* JS contexts; CSP header. High-priority and app-specific |

### Pipeline crash points

| Scenario | Fix |
|----------|-----|
| **Multi-stage AI pipeline** (`_pipeline_call_ai` steps 1→2→3): an early stage times out/fails and cascades | Each stage independent with fallback; partial results still render; never let one AI stage abort the whole analysis |
| **`tshark` subprocess** missing / times out / returns garbage | Tolerate absence (already partly); time-limit the subprocess; validate output before merge |
| **Half-completed job** (worker killed mid-pipeline) | Job stays `running` → stuck. Heartbeat + time limit → mark `error` and allow retry; render never reads a partial blob |
| **Encoding / binary payloads** in packet decode | Defensive decode with `errors='replace'`; never assume UTF-8 |

### The thing that saves you: observability

You cannot react to any of the above blind. **Before Phase 2, stand up:**
- **Healthchecks** on every service (compose `healthcheck:` + app `/healthz`, `/readyz`).
- **Metrics** — queue depth, worker liveness, parse duration, DB/Redis connections, disk % (Prometheus + Grafana, or at minimum Flower for Celery).
- **Error tracking** — Sentry or structured logs shipped centrally.
- **Alerts** — disk >80%, queue depth climbing, worker died, DB connections near max.

### Reality check for single-server self-hosting

One box running the whole stack is a **single point of failure** — if it dies, everything is
down, and there's no failover. That's an acceptable *starting* posture, but plan for:
- **Backups**: automated Postgres dumps + MinIO replication/backup, tested restores.
- **Capacity headroom**: parsing is spiky and CPU-hungry; leave slack or it will starve the
  datastores on the shared host.
- **A second machine** as the first scaling step (move Celery workers off the web/DB host).

---

## 11. Appendix — cross-user leak audit of the *current* code (all 4 input paths)

A concrete trace of where each input path writes shared (non-user-scoped) state today. Every row
is a place Phase 1 must convert to owner-scoped state or per-request storage. Severity =
**CRITICAL** (one user sees another's data/credentials), **HIGH** (data/file corruption between
users), **MED** (cross-user resource/DoS or concurrency corruption).

### Shared mutable-state inventory (the leak surface)

| Symbol | Location | Nature | Verdict |
|--------|----------|--------|---------|
| `ANALYSIS_DATA`, `PCAP_SLOTS`, `ACTIVE_SLOT` | `AI_PCAP_merged.py:9697–9699` | The active analysis, global | **per-user** |
| `_CHAT_HISTORY` | `:3993` | AI conversation, global | **per-user** |
| `_CAPTURE_STATE` | `:10692` | Switch-capture progress, single global dict | **per-user** |
| `_MULTI`, `MULTI_CAPTURE_STATES`, `MULTI_CAPTURE_MERGED` | `:13668`, `:11967–11968` | Multi-capture, keyed by **switch_ip not user** | **per-user** |
| `_SESSIONS` | `live_erspan.py:2605` | Live capture sessions, keyed by **switch_ip not user**, global cap 5 | **per-user** |
| `_TCP_ISN` | `:610` (cleared `:1071`) | Per-flow relative-seq baseline; `.clear()` mid-parse | **per-parse** (concurrency race) |
| `UPLOAD_DIR` (`test_pcaps/`), `captures/`, `/tmp/netscope_*.sh` | `:9700`, `:11249`, `:10392` | Shared filesystem locations | **per-user namespaced** |
| `_AI_STATE`, protocol-constant dicts, RAG indexes | various | Backend health / read-only lookups | **keep global (safe)** |

### Path 1 — Upload PCAP (`POST /upload`, handler `:10120+`)
| Leak | Evidence | Sev |
|------|----------|-----|
| Saved to **shared dir under the user's own filename** → two users uploading `capture.pcap` overwrite each other on disk | `safe_name = re.sub(...); save_path = UPLOAD_DIR/safe_name` `:10182–10185` | HIGH |
| `_reanalyse()` writes **global** `ANALYSIS_DATA`/`PCAP_SLOTS`/`ACTIVE_SLOT` → any user's dashboard then renders the *last* uploaded capture | `:9704–9714` | **CRITICAL** |
| `_purge_multi_switch_slots()` clears global `MULTI_CAPTURE_STATES` → user 2's upload wipes user 1's multi-switch view | `:9729–9730` | HIGH |

### Path 2 — Upload CSV (`POST /upload-trap-csv`, handler `:10218+`)
| Leak | Evidence | Sev |
|------|----------|-----|
| Same shared-dir + user-filename overwrite | `:10273–10277` | HIGH |
| Writes **global** `ANALYSIS_DATA`/`ACTIVE_SLOT` (synthesised trap analysis) → clobbers whatever any other user was viewing | `global ANALYSIS_DATA, ACTIVE_SLOT` `:10220` | **CRITICAL** |

### Path 3 — Packet capture from switch (`POST /api/capture`, SSH/SFTP)
| Leak | Evidence | Sev |
|------|----------|-----|
| Connection scripts written to **fixed `/tmp` paths** containing switch IP + credentials → concurrent captures overwrite each other → wrong-switch connect / credential exposure | `/tmp/netscope_connect.sh`, `_tconnect.sh` `:10392–10393`, `_bashrc` `:10557` | **CRITICAL** |
| `_CAPTURE_STATE` is one global dict; `GET /api/capture-status` returns it to **every** caller → user 2 sees user 1's capture phase / pcap path; two captures collide | `:10692`, served `:9857–9861` | HIGH |
| Downloaded pcap → `_reanalyse` → global `ANALYSIS_DATA` | `:11249` → `:9704` | **CRITICAL** |

### Path 4 — Live capture / ERSPAN (`/api/live/*`, `live_erspan.py`)
| Leak | Evidence | Sev |
|------|----------|-----|
| `list_live_sessions()` returns **all** sessions globally → a user's dashboard lists other users' switches, packet counts, session state | `_SESSIONS` `:2605`, listed `:2719`, endpoint `:14743` | **CRITICAL** |
| `_default_session()`: if exactly one capture is running, it's returned to **any** caller → a user with no capture sees someone else's live packets | `:2613–2618` | **CRITICAL** |
| Sessions keyed by `switch_ip` only → two users targeting the same switch share one session (packets + creds) | `_SESSIONS[switch_ip]` `:2687–2689` | **CRITICAL** |
| `live_stats` / `/api/live/packet` / `/api/live/download-pcap` read global `_SESSIONS` unscoped → any user can pull another's live data / pcap | `:14731`, `:14747`, `:14782` | **CRITICAL** |
| Global `MAX_CONCURRENT_SESSIONS = 5` shared across all users → one user running 5 captures blocks everyone else | `:2606`, `:2665–2667` | MED (cross-user DoS) |

### Cross-cutting (affects every path once parsing runs concurrently)
| Leak | Evidence | Sev |
|------|----------|-----|
| `_TCP_ISN.clear()` runs at the start of each parse; two concurrent parses (two users) reset each other's baselines → corrupted relative seq/ack in both outputs | `:610`, `:809–811`, `:1071` | MED (silent corruption) |
| `_CHAT_HISTORY` global → interleaved AI context across users (see §10 Tier 3b) | `:3993` | **CRITICAL** |

### The through-line
**Every path funnels into the same three globals** (`ANALYSIS_DATA` + the capture-session dicts +
`_CHAT_HISTORY`), and **two subsystems key their state by `switch_ip` instead of by user**
(`_SESSIONS`, `MULTI_CAPTURE_STATES`) — which is why targeting the same switch, or simply *any*
concurrent use, leaks. Phase 1's fix is uniform: **introduce an `owner_id`/session dimension into
every one of these keys and every shared file path**, and add the automated two-user isolation
test (§10) that asserts none of the above rows can happen.

---

## 12. Exhaustive Phase-1 change list (kill the globals → owner-scoped state)

**Total reference surface (actual counts, not estimates):**

| Symbol | Refs | File |
|--------|-----:|------|
| `_CAPTURE_STATE` | 41 | AI_PCAP_merged.py |
| `_MULTI` | 37 | AI_PCAP_merged.py |
| `ANALYSIS_DATA` | 37 | AI_PCAP_merged.py |
| `MULTI_CAPTURE_STATES` | 23 | AI_PCAP_merged.py |
| `PCAP_SLOTS` | 22 | AI_PCAP_merged.py |
| `_SESSIONS` | 19 | live_erspan.py |
| `ACTIVE_SLOT` | 13 | AI_PCAP_merged.py |
| `MULTI_CAPTURE_MERGED` | 9 | AI_PCAP_merged.py |
| `_CHAT_HISTORY` | 5 | AI_PCAP_merged.py |
| `_TCP_ISN` | 5 | AI_PCAP_merged.py |
| `UPLOAD_DIR` | 5 | AI_PCAP_merged.py |
| **≈ 216 sites** | | + filesystem paths |

You do **not** hand-edit 216 sites. The strategy is: build a per-request context + scoped-state
accessors *once*, point the ~6 globals at them, and then only the **write/reassignment sites** and
the **switch_ip-keyed stores** need real edits. Reads flow through the accessor unchanged.

### 12.1 Foundational primitives (new code, write first)

| # | Item | What |
|---|------|------|
| F1 | **`RequestContext`** | Resolved once per request from the session cookie → `{owner_id, username, session_id}`. Stored in a `contextvars.ContextVar` (survives into `async`/threads if you propagate it — see F2). |
| F2 | **Context propagation into workers** | Every `threading.Thread`/`Timer`/Celery task that touches state must capture `owner_id` at spawn and re-establish the context at entry. Grep: `grep -nE "threading\.Thread\|Timer\(\|\.start\(\)" AI_PCAP_merged.py live_erspan.py`. **This is the #1 silent-bug source** (background capture threads writing to the wrong owner). |
| F3 | **`StateStore` accessor** | `store.analysis(owner)`, `store.slots(owner)`, `store.active_slot(owner)`, `store.chat(owner,capture)`, `store.capture_state(owner)`. Backed by Postgres (metadata) + MinIO (blobs) + Redis (hot/ephemeral). |
| F4 | **Storage adapters** | `db.py` (Postgres via psycopg), `blobs.py` (MinIO), `cache.py` (Redis). Config from env. |
| F5 | **Owner-scoped filesystem** | `user_paths(owner)` → per-user upload/capture/temp dirs; replaces `UPLOAD_DIR` and the fixed `/tmp` and `captures/` paths. |

### 12.2 Per-symbol conversion

| Symbol | Read sites (mechanical, via accessor) | **Write/reassign sites (hand-edit)** | Target |
|--------|----------------------------------------|--------------------------------------|--------|
| `ANALYSIS_DATA` | 4704, 9712–9842, 9963–9967, 10315–10389, 10633–10673, 14523–14528 | **9704, 9815(.clear), 11262, 11279, 11871–11872, 13767–13769** | `store.analysis(owner)` (MinIO blob + Postgres ptr) |
| `PCAP_SLOTS` | 4894–4896, 9710–9818, 10208–10347, 12749–12843, 13750–14575 | **9726–9727, 9818(.clear), 11282, 11875** | `store.slots(owner)` |
| `ACTIVE_SLOT` (str — can't proxy) | 4701, 12844, 14351–14576 | **9704, 9714, 10317, 10350, 13771** (each `ACTIVE_SLOT = x`) | `store.active_slot(owner)` get/set helper — **all 13 sites edited** |
| `_CHAT_HISTORY` | 4608, 9951–9967 | **9972** (`= updated_history`) | `store.chat(owner, capture)` (Redis `chat:<owner>:<cap>`) |
| `_CAPTURE_STATE` | 9861, 9999, 10037–10045, 11022–11296 (41) | init 10692; all mutations in the capture routine | `store.capture_state(owner)` (Redis, TTL) |
| `_MULTI` | 13668–13848 (37) | init 13668; mutations in multi routine | `store.multi_state(owner)` |
| `MULTI_CAPTURE_STATES` / `_MERGED` | 9729–9821, 11967–12805, 13746–13786 | `.clear()`/`[switch_ip]=` sites | **key by `(owner, switch_ip)`** (see 12.3) |
| `_TCP_ISN` | 809–811 | **610 (def), 1071 (.clear)** | **parse-local**: pass an `isn={}` dict through `parse_all`/`analyse`, not a module global |
| `UPLOAD_DIR` | 9700, 10182, 10184, 10273, 10277 | — | `user_paths(owner).uploads`; sanitize filename **and** namespace by owner |

### 12.3 `switch_ip`-keyed stores → owner dimension + lock

- `live_erspan.py` `_SESSIONS: Dict[str, Session]` → **`Dict[Tuple[owner_id, switch_ip], Session]`**, and every accessor (`live_stats`, `list_live_sessions`, `_default_session`, `pause/resume/forget/cleanup_live`, `start_live`) takes `owner_id` and filters to that owner. 19 sites.
- `list_live_sessions()` must return **only the caller's** sessions.
- Delete `_default_session()`'s "return the only running session" fallback (`:2613–2618`) — it's a pure leak.
- `MAX_CONCURRENT_SESSIONS` (global 5) → split into **per-owner** limit + **global capacity** semaphore (§13).
- The exclusive physical resource (the switch itself) is arbitrated by the **lease manager in §13**, not by per-owner isolation.

### 12.4 Render side
- `make_html()` and JS `CTX`/`ANOM_*` module vars read the same roots — once `store.analysis(owner)`
  feeds `make_html`, the render path is correct. No separate per-user work, but **escape all
  packet-derived strings** (stored-XSS, §10) while you're in there.

### 12.5 Tests (the proof)
- `test_isolation_two_users`: two sessions, each uploads a *different* pcap concurrently; assert each
  `GET /` renders only its own capture; assert chat, slots, capture-state, live-sessions never cross.
- `test_concurrent_parse_tcp_isn`: two parallel parses produce identical relative-seq to their
  serial baselines (guards the `_TCP_ISN` fix).
- `test_worker_context`: a background capture thread writes to the spawning owner's state, not `_default`.

### 12.6 Ordered task list
1. F1–F5 primitives + `auth_db`→Postgres/Redis swap.
2. `_TCP_ISN` → parse-local (smallest, isolated; validates the pattern).
3. `ANALYSIS_DATA`/`PCAP_SLOTS`/`ACTIVE_SLOT` → `store.*` (+ MinIO blobs).
4. `_CHAT_HISTORY` → Redis per-owner.
5. `_CAPTURE_STATE`/`_MULTI` → `store.*` + **context propagation into capture threads (F2)**.
6. `_SESSIONS`/`MULTI_CAPTURE_STATES` → owner-keyed + §13 lease manager.
7. Filesystem → owner-namespaced; kill fixed `/tmp` paths.
8. Parsing → Celery task (§4b).
9. Isolation tests (§12.5) — gate the merge on these passing.

---

## 13. Switch-IP time-sharing — lock / lease / allocate design (Path 4)

**Why this is different from every other leak.** Analysis state you *isolate* (each user their own
copy). A physical switch is a **singleton exclusive resource** — one ERSPAN/mirror config at a time;
you can't give each user their own switch. So you **arbitrate** access with a **lease** (a lock with
a deadline), a **waitlist**, and **notifications** — exactly your idea.

### 13.1 Lock granularity: **one lease = one mirror session = `(switch_ip, source)`**

EXOS does not allow two simultaneous mirror sessions on the **same port/VLAN**, but *different*
ports/VLANs on the same switch may be mirrored at once (up to the switch's session limit). So the
lockable unit is a **mirror session**, identified by `(switch_ip, source)`:

- **`source`** = the mirrored **port or VLAN**, normalized **direction-independent** — `ingress`,
  `egress`, and `ingress-and-egress` of the same port all map to the **same** `source` key. A port
  is leased **as a whole**; it is never split by direction. Normalized form e.g. `port:1:1`, `vlan:100`.
- **Conflict = same `(switch_ip, source)`** — plain equality, *no* source-set intersection. Same
  port/VLAN while leased → queue + notify. Different port/VLAN on the same switch → allowed (subject
  to capacity).
- Direction (ingress/egress/both) is **lease metadata** used to build the switch config — not part of
  the lock key.

```
state machine per (switch_ip, source):
   FREE ──acquire──▶ LEASED(owner, source, direction, expires_at)
                        │  heartbeat  → extend expires_at (capped by max)
                        │  duration hit / stop / crash
                        ▼
                    RELEASING (switch cleanup: tear down THIS mirror session)
                        │  cleanup done
                        ▼
                    FREE ──▶ promote this source's waitlist head (grant claim window)
```

Three independent limits:
- **Per-session exclusive lock** — only one active lease per `(switch_ip, source)`.
- **Per-IP session capacity** — at most `max_mirror_sessions_per_ip` concurrent sessions on one switch
  (configurable = the switch's hardware mirror-instance limit). Replaces the old global `MAX_CONCURRENT_SESSIONS`.
- **Global capacity semaphore** — max total concurrent captures across all switches (analyzer/host bandwidth).

**Safety net for source overlap** (e.g. a port that sits inside an already-mirrored VLAN): the lock
keys on the *declared* source, so it won't predict a port-⊂-VLAN clash. If EXOS rejects the combo,
the switch-config step fails → the lease is rolled back / released and the error surfaced. Correctness
is still guaranteed by the switch; the lock just resolves the common exact-source conflict cleanly.

### 13.2 Storage (fits your stack)

> **Single-node note:** on one app process (Phase 1L) this store is an **in-memory dict + lock +
> reaper thread** behind an `acquire/renew/release/wait` interface. The Redis/Postgres backing below
> is the **multi-replica** form (Phase 5) — same interface, swapped implementation.

- **Redis = the enforcement point** (atomic, auto-expiring) — multi-replica:
  ```
  SET  lock:mirror:<ip>:<source>  <lease_token>  NX  PX <ttl_ms>   # acquire ONE session (atomic)
  # heartbeat renew (Lua: extend only if token matches):
  #   if redis.call('GET',k)==token then redis.call('PEXPIRE',k,ttl) end
  INCR cap:sessions:<ip>   (check <= max_mirror_sessions_per_ip)   # per-IP session capacity
  INCR cap:live_captures   (check <= global max)                  # global semaphore
  ZADD wait:<ip>:<source> <requested_at> <owner>                  # FIFO waitlist per source
  ```
- **Postgres = durable record + audit + waitlist of truth**:
  ```
  switch_leases (id, switch_ip, source, direction, owner_id, lease_token, state,
                 acquired_at, expires_at, max_expires_at, purpose,
                 UNIQUE(switch_ip, source) WHERE state != 'free')
  switch_waiters (id, switch_ip, source, owner_id, requested_at, requested_seconds,
                  state='waiting|granted|claimed|expired', granted_at)
  ```
  Redis enforces in real time; Postgres survives restarts and drives the reaper + UI ETAs.

### 13.3 The heartbeat is what makes it robust
The lease TTL is short (e.g. **90 s**); the capturing client heartbeats every **30 s** to extend it.
- Browser closes / worker crashes / network dies → heartbeats stop → lease **auto-expires ≤ 90 s** →
  switch freed. **Never rely on an explicit release alone** — that's how lock systems dead-lock.
- A **reaper** (Celery beat, every ~30 s) finds leases past `expires_at`, runs switch cleanup (the
  ERSPAN config may still be on the switch!), frees the lock, and promotes the waitlist.

### 13.4 Cleanup must hold the lock (the subtle race)
Releasing isn't instant: the ERSPAN/mirror config has to be **removed from the switch** before the
next user configures it, or their configs collide. So `RELEASING` **keeps the lock held** until
switch cleanup finishes, *then* transitions to `FREE`. The next user is granted only after `FREE`.

### 13.5 Waitlist + notification (your user1/user2 flow — same port on ip1)

Conflict happens only when the **same `(switch_ip, source)`** is requested. If user2 asks for a
*different* port/VLAN on ip1, they capture concurrently (capacity permitting) — no queue.

1. **user1** `POST /api/live/start {switch_ip: ip1, source: "port:1:1", direction: "both", duration: 15m}`
   → acquire `(ip1, port:1:1)` succeeds → `LEASED(user1, expires=T+15m)`; capture starts; heartbeats.
2. **user2** `POST /api/live/start {ip1, source: "port:1:1"}` (same port, any direction) → acquire fails
   → **409** `{busy, source: port:1:1, available_at: ~T+15m}` (do **not** leak user1's identity/creds —
   just the ETA). UI offers **"Notify me when this port is free."**
3. user2 clicks → `POST /api/live/wait {ip1, source: "port:1:1"}` → enqueued (position + ETA).
4. user1 stops (or lease expires) → `RELEASING` → tear down *that* mirror session → `FREE`.
5. Free event → pop the `(ip1, port:1:1)` waitlist head (user2) → mark `granted`, start a **claim
   window** (e.g. 60 s) → **push a notification** to user2.
6. user2 gets the notification → `POST /api/live/start {ip1, source: "port:1:1"}` within the window →
   acquires → captures. If the window lapses, skip to the next waiter so one absent user can't block it.

**Notification transport** (self-hosted): a per-user **SSE stream** `GET /api/live/lease-events`
(simplest — one-way server→client, auto-reconnect) or reuse a WebSocket. Fallback: client polls
`GET /api/live/lease-status?ip=ip1`. Across multiple app replicas, fan out via **Redis pub/sub** so
the free-event reaches whichever replica holds user2's SSE connection.

### 13.6 Duration, fairness, edge cases
- **Duration selection:** user requests seconds up front; granted `min(requested, MAX_LEASE)` (e.g.
  cap 30 min) so no one hogs ip1. Others see the ETA. **Warn the holder ~60 s before expiry** →
  "renew or wrap up"; renew extends up to `max_expires_at`, then hard stop + cleanup.
- **Reentrancy:** same owner re-requesting ip1 gets their existing lease (idempotent), not a conflict.
- **Admin override:** `force-release` (audited) for a stuck switch.
- **Multi-replica correctness:** at Phase 5 the lock lives in Redis/Postgres, never in-process — any
  replica enforces the same lease. On single-node (Phase 1L) the in-memory store behind the same
  interface is correct because there is only one process. (This is also why `_SESSIONS` must leave
  module scope, §12.3.)
- **Fairness option:** FIFO by default; add priority if some users/switches are privileged.

### 13.7 New endpoints
```
POST /api/live/start        {switch_ip, source, direction, duration}  → 200 lease | 409 busy{source, available_at}
POST /api/live/heartbeat    {switch_ip, source}   → extend lease (owner+token checked)
POST /api/live/stop         {switch_ip, source}   → release → cleanup → promote that source's waitlist
POST /api/live/wait         {switch_ip, source}   → join waitlist for that session → {position, eta}
GET  /api/live/lease-status {switch_ip, source?}  → {state, holder?, available_at, my_position}
GET  /api/live/lease-events (SSE)                 → push "session free / your turn / expiring soon"
```

---

## 14. Implementation phases (build plan, with Live-ERSPAN pulled forward)

Each phase is **independently shippable** with an **exit test** that gates the next. Dependency
spine: **identity → (live arbitration | persistence) → full isolation → async → horizontal →
hardening.** Live ERSPAN is reordered to **Phase 1L**, right after auth, because it needs only
Phase 0 + a small carve-out — not the full stack.

### Phase 0 — Auth foundation *(single node, no new infra)*
**Implement:** `auth_db.py` (SQLite `users`, PBKDF2, seed **root/extreme**, register/rename);
sessions behind `create/session/destroy` fns (in-memory); login gate in `Handler`; `/login`,
`/register`, auth API, cookie; `RequestContext` skeleton (owner per request).
**Exit test:** login/register/rename work; unauthed → redirect/401; `/ws/terminal` gated.
**Note:** no isolation yet — concurrent users still share analysis; say so to testers.

### Phase 1L — Live ERSPAN arbitration *(single node; needs only Phase 0 + a carve-out)*
**Goal:** parallel users time-share switch mirror sessions safely; live monitoring is per-user.
**Implement:**
- **Live-subsystem isolation carve-out** (the ~1/10 slice of Phase 2 that live capture needs):
  key `live_erspan._SESSIONS` by `(owner, switch_ip, source)`; scope `/api/live/*` to the caller;
  **delete** `_default_session()` fallback (`live_erspan.py:2613`); per-owner capture dir; replace
  fixed `/tmp/netscope_*.sh` with per-session temp files.
- **Lease manager (§13) behind an `acquire/renew/release/wait` interface**, backed **in-memory** now
  (dict + lock + reaper thread + in-process SSE). Lock unit = `(switch_ip, source)`, ingress/egress
  folded into `source`; per-IP `max_mirror_sessions_per_ip`; global cap.
- New endpoints (§13.7); `RELEASING` holds the lock through switch cleanup; heartbeat; 60 s claim window.
**Depends on:** Phase 0 only. **Exit test:** user1 leases `(ip1, port:1:1)`; user2 same port → `409`
+ queue → notified on release/expiry, claims within window; user2 on `port:1:2` captures concurrently;
killing user1's client frees the session within the TTL.
**Two honest seams (single-node):** (1) the in-memory lock is correct for **one** app process only —
at Phase 5 it swaps to the Redis/Postgres backing behind the *same* interface; (2) live *monitoring*
(stats/sessions/packets, inside the session object) is isolated, but the **post-capture analysis**
handoff still lands in the shared `ANALYSIS_DATA` global → that view stays cross-user until Phase 2.

### Phase 1P — Persistence backbone *(stand up the stateful services)*
**Implement:** `docker-compose` Postgres + Redis + MinIO; adapters `db.py`/`cache.py`/`blobs.py`;
migrations (one-shot job) for `users`, `sessions`, `captures`, `jobs`, `switch_leases`, `switch_waiters`;
swap auth SQLite→Postgres and sessions in-memory→Redis (only the 3 session fns change).
**Depends on:** Phase 0. *(Independent of 1L — can run in parallel.)*
**Exit test:** auth identical on Postgres+Redis; restart preserves users.

### Phase 2 — Full state isolation *(kill the remaining globals — the big one, §12)*
**Implement (order §12.6):** F2 context propagation into worker threads; F3 `StateStore` + F5
owner-namespaced FS; `_TCP_ISN`→parse-local; `ANALYSIS_DATA`/`PCAP_SLOTS`/`ACTIVE_SLOT`→`store.*`
(+MinIO); `_CHAT_HISTORY`→Redis; `_CAPTURE_STATE`/`_MULTI`→`store.*`; `MULTI_CAPTURE_STATES`→owner-keyed;
escape packet-derived strings in `make_html`/JS. **Also promotes 1L's live-lease store onto Redis/PG.**
**Depends on:** 1L + 1P. **Exit test:** `test_isolation_two_users`, `test_concurrent_parse_tcp_isn`,
`test_worker_context` (§12.5) green — including the post-capture analysis view now per-user.

### Phase 3 — Async parsing *(§4b)*
**Implement:** Celery (verify Python-3.14 support first, else RQ/subprocess) + `worker` container;
`parse_all()`+`analyse()`→task (MinIO in/out, `jobs` row); `/upload`→enqueue→`job_id`; poll + stream
result; time limits, `max-tasks-per-child`, poison-pill guard.
**Depends on:** Phase 2. **Exit test:** 1 GB pcap parses without blocking others; malformed pcap →
`job=error`, worker survives.

### Phase 4 — (folded) Live-lease → Redis/Postgres
Already specified: this is just Phase 2's promotion of the 1L lease store to the shared backing +
reaper on Celery beat + SSE fan-out via Redis pub/sub. No new feature — the multi-replica form of 1L.

### Phase 5 — Go horizontal *(nginx + N app replicas)*
**Implement:** nginx (TLS, LB, big-upload streaming, WS/SSE proxy); N replicas; PgBouncer; Redis
eviction split + AOF; scale parse pool, split `parse.small`/`parse.large`.
**Depends on:** 2–4. **Exit test:** kill a replica mid-session — other users unaffected; requests round-robin.

### Phase 6 — Observability & hardening *(production-ready, public)*
**Implement:** healthchecks/metrics/alerts (Prometheus+Grafana/Flower/Sentry); cookie flags+CSRF;
per-user passwords or SSO (retire shared `extreme`); upload validation; MinIO retention+quotas; backups;
per-container limits; graceful shutdown; **load test** (big + malformed pcap + ≥2 users).
**Depends on:** Phase 5.

### Dependency graph
```
0 Auth ─┬─▶ 1L Live-ERSPAN arbitration (single-node) ─┐
        └─▶ 1P Persistence backbone ─────────────────┴─▶ 2 Full isolation ─▶ 3 Async parse ─▶ 5 Horizontal ─▶ 6 Hardening
                                                        (2 also promotes 1L's lock to Redis/PG = "Phase 4")
```
**1L and 1P are independent after Phase 0** — do them in parallel if you have the hands. Live switch
time-sharing is usable at the end of **Phase 1L**, no persistence/async/horizontal required.

### Effort
0≈days · **1L≈1–2 weeks** (carve-out + lease manager) · 1P≈days · **2≈weeks** (dominates) ·
3≈week · 5≈week · 6≈ongoing.

---

*See also: [architecture.md](architecture.md) (patch-layer design), [deployment.md](deployment.md)
(current single-node run).*
