# Multi-Switch Live Capture (up to 5 concurrent switches)

## What changed

### `live_erspan.py`
- Replaced the single global `_SESSION` with a session table `_SESSIONS: Dict[switch_ip, LiveErspanSession]`, capped at `MAX_CONCURRENT_SESSIONS = 5`.
- All control/read functions now take an optional `switch_ip`:
  `start_live`, `live_stats`, `pause_live`, `resume_live`, `cleanup_live`, `stop_live`, `live_packet`, `is_running`.
  Omitting `switch_ip` keeps old single-switch behavior working unmodified (falls back to "the one running session" if there's exactly one).
- New `list_live_sessions()` — snapshot of every tracked switch at once (powers the dashboard's tab bar).
- New `forget_live(switch_ip)` — drop a finished session's slot.
- **Source isolation fix**: several switches mirroring ERSPAN to the same analyzer IP/interface would previously all be seen by every session's sniffer (no per-source filtering existed). Each sniffer now locks onto the first outer GRE source it sees and rejects any other source afterward (`_BaseSniffer._accept_and_lock`), so concurrent switches' traffic can't cross-contaminate each other's counters. An optional `source_ip_hint` (plumbed through `start_live` → `LiveErspanSession` → sniffer's `expected_src`) lets you pre-seed the expected source instead of racing on the first packet. Note: the `tcpdump` fallback backend has no per-packet source visibility and can't be isolated — fine for one switch, not recommended when running several at once.
- Added self-tests: 5-slot enforcement + 6th-switch rejection, duplicate-switch rejection, per-switch independent stats, cleanup freeing slots, and the source-isolation lock/reject logic.

### `AI_PCAP_merged.py`
- `/api/live/stats`, `/api/live/packet` (GET) and `/api/live/stop`, `/api/live/cleanup`, `/api/live/stop_capture`, `/api/live/resume` (POST) all accept `switch_ip` now (query string or JSON body).
- New `GET /api/live/sessions` — list every tracked switch + status, for the dashboard's tab bar.
- New `POST /api/live/forget` — dismiss a finished switch's tab.
- `/api/live/start` accepts an optional `source_ip_hint`.
- Frontend ("Live Switch Statistics"): the entry page now shows a strip of active switches (click to reopen), lets you start additional switches without stopping existing ones (up to 5), and the full-screen dashboard has a tab bar to jump between whichever switch you're capturing — each tab shows a live/paused/error dot. Stopping/cleaning up one switch keeps the others running and hops you to one of them (or back to the welcome page if none are left).

## Testing done
- `python3 live_erspan.py` — full self-test suite (incl. new multi-switch + isolation tests) passes.
- `python3 -m py_compile` on both files.
- Extracted and `node --check`'d the embedded JS for syntax errors.

## Not done (out of scope / flagged for you)
- The multi-switch **dashboard** is single-pane-with-tabs (one switch's live view at a time, fast to switch), not 5 simultaneous side-by-side panels. All 5 captures genuinely run concurrently server-side regardless of which tab is focused. Say the word if you'd rather have a true grid/side-by-side view — it's a bigger frontend rework.
- Didn't runtime-test the JS in a real browser (no network access in this sandbox to pull jsdom); syntax-checked and carefully reviewed instead.

---

# VLAN-based mirroring (added in a follow-up pass)

## What changed

### `live_erspan.py`
- `build_create_cmds(mirror_name, analyzer_ip, source_port="", direction=..., vlans=None)` now emits one `configure mirror <NAME> add vlan <name>` line per VLAN, in the order supplied, in addition to (or instead of) the existing `add port <PORT> <DIRECTION>` line. Sequence is: `create mirror...` → port line (if any) → one line per VLAN → `enable mirror...` — exactly the commands you asked for, one execution per VLAN name.
- `LiveErspanSession` and `start_live()` gained a `vlans: List[str]` parameter. A mirror can now be:
  - **port-only** (unchanged default, e.g. nothing given → falls back to port `1:1` exactly like before),
  - **VLAN-only** (pass `vlans=[...]`, leave `source_port` empty — no port line is sent at all), or
  - **port + VLAN(s) mixed** (EXOS supports multiple sources on one mirror instance).
- VLAN names are validated (`is_valid_vlan_name` — must start with a letter; letters/digits/`_`/`-` only) before anything is sent to the switch, and deduplicated in the order given (`dedupe_preserve_order`) since EXOS refuses to add the same VLAN twice.
- `snapshot()` now exposes `vlans` alongside `source_port` so the UI can show what's actually mirrored.
- New self-tests: single VLAN, multiple VLANs, VLAN+port mixed, VLAN name validation/injection-safety, dedupe, and `start_live` end-to-end (invalid VLAN rejected, duplicates deduped, VLAN-only skips the port default, and the old "give me nothing" case still defaults to port `1:1`).

### `AI_PCAP_merged.py`
- `/api/live/start` accepts `vlans` as either a JSON array or a comma/newline-separated string (so a plain textarea posting works too). If `vlans` are given and `source_port` is left blank, the API no longer forces the old `1:1` default — true VLAN-only mirrors are possible end-to-end.
- Entry-form UI: a new "VLAN mirror source(s)" field lets you add VLAN names one at a time (chips, removable with ×, Enter-to-add). The port field's label now notes "leave blank for VLAN-only mirroring." Both can be filled together for a mixed port+VLAN mirror.
- Dashboard status bar: a new VLAN chip appears next to the Port chip whenever the active switch's mirror has VLAN sources, showing the VLAN name(s); the Port chip hides itself for VLAN-only mirrors.

## Testing done
- `python3 live_erspan.py` — full self-test suite (incl. new VLAN tests) passes.
- `python3 -m py_compile` on both files; `node --check` on the extracted embedded JS.

