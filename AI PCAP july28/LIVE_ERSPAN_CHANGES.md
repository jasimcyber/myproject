# Live Switch Statistics (ERSPAN) — changes

Two files change; both are drop-in replacements for what you already run.

- `live_erspan.py` — sibling capture module (stdlib-only at import; scapy/paramiko loaded lazily).
- `AI_PCAP_merged.py` — the main app, with the live feature wired in and the new dashboard UI.

Nothing else in the app is touched: the normal pcap → parse → analyse → HTML pipeline is unchanged, and the live UI only appears on the welcome page.

## What it does

On the welcome page there's a **Live Switch Statistics (Experimental)** card. Enter a switch IP (+ user / password / source port / direction) and hit **Start Live Capture**. The app:

1. SSHes to the Extreme EXOS / Switch Engine switch and auto-detects this host's analyzer IP toward the switch.
2. Clears any stale `AI_CAPTURE` mirror, then runs exactly:
   - `create mirror AI_CAPTURE to remote-ip <ANALYZER_IP> from auto-source-ip ping-check on`
   - `configure mirror AI_CAPTURE add port <PORT> <DIRECTION>`
   - `enable mirror AI_CAPTURE`
3. Sniffs the mirrored GRE/ERSPAN traffic locally and opens a full-screen live dashboard.
4. On **Stop** (or Esc): `disable mirror` → `delete mirror` → `show mirror` to verify the switch is clean, then shows a cleanup banner.

## HTTP endpoints (unchanged contract)

- `POST /api/live/start` — body `{switch_ip,user,password,source_port,direction}`.
- `GET  /api/live/stats` — live snapshot (polled ~750 ms).
- `POST /api/live/stop`  — teardown + verification report.

## Backend enrichment (this revision)

The stats engine now feeds a rich UI:

- **Per-packet feed** — a rolling ring buffer of recent packets, each `{seq, ts, proto, src, dst, sport, dport, size, info}`. `seq` is monotonic so the browser de-dupes across polls.
- **L2 classification** in `parse_inner_frame()` — STP BPDUs (802.3/LLC), LACP & Marker (slow-protocols `0x8809`), LLDP, CDP, ARP (with `Who has X? Tell Y` / `X is at <mac>`), plus TCP flag strings (`51000→443 [SYN]`) and ICMP type names.
- **Histories** — `pps_history` and `bps_history` (60×1 s) for the rate chart.
- **`protocol_counts`**, **`sid`** (e.g. `ERSPAN-QCXF2`), and a **`decoded`** flag (false under the tcpdump fallback, where pps/bps stay accurate but inner frames aren't classified).

## UI

The dashboard is a faithful vanilla-JS port of the supplied React/recharts design (no build step, no external libraries): pulsing LIVE header with switch/port/session/anomaly badges, four KPI counters, a protocol-distribution sidebar and Top Flows, a dual-series (pkt/s + Mbps) rate chart on `<canvas>`, an SVG sequence-style **flow diagram** with per-host timelines and colour-coded protocol arrows, and a Wireshark-style **packet feed** with a live filter and pause.

## Preview

`live_ui_preview.html` is self-contained — open it in a browser to see the dashboard running against a mock data feed (no switch, no server). Stop/Start and the filter all work.

## Real-machine notes

- Live packet counting needs elevated capture on the analyzer host. With scapy or AF_PACKET (root/sudo) you get full decode + the feed and flow diagram. With the tcpdump fallback, pps/bps/totals are accurate but `decoded` is false, so the feed/flow panels stay minimal.
- Mirror bring-up and teardown happen over SSH regardless of capture backend.
- Worth a smoke test against a real switch to confirm its `show mirror` wording matches the cleanup heuristic in `mirror_present()`.

## Validation performed

`py_compile` + `pyflakes` clean; `python3 live_erspan.py` self-test passes (decap, stats, L2 classification, command builders, cleanup heuristic); end-to-end against a simulated EXOS switch (correct command order, enriched `/api/live/stats`, verified teardown); `node --check` on the injected JS; and a headless jsdom render confirming the dashboard populates (KPIs, feed, protocol bars, flow diagram) and the cleanup banner shows on stop.

---

# Reliability fixes (validated against the real lab capture)

A second pass fixed four decode/filter bugs and added the missing switch-side
validation, guided by a manually-verified capture (Extreme 5720, ERSPAN v1,
macOS/utun analyzer, inner STP/MSTP). All work is in `live_erspan.py`; the offline
PCAP path is untouched. Every change is covered by the module self-test
(`python3 live_erspan.py`) using synthetic fixtures + injected SSH — no hardware.

**Bug 1 — capture filter direction.** Sniffers now filter GRE on the analyzer
(outer *destination*), `dst host <analyzer_ip>`, never `src host <switch_ssh_ip>`.
`analyzer_ip` is plumbed through `_BaseSniffer`/`_select_sniffer`; the real outer
source is learned from the wire for diagnostics.

**Bug 2 — interface targeting (additive).** New `interface_for_ip()` /
`interfaces_for_ip()` (psutil) pick the capture interface for the analyzer IP,
with explicit zero/multiple-match handling; scapy is targeted with `iface=` on an
unambiguous match, else capture falls back to "any".

**Bug 3 — outer framing.** New `find_outer_ipv4()` detects raw-IP, macOS
DLT_NULL/loopback (either endianness), and Ethernet framing instead of assuming an
outer Ethernet header — fixing capture on utun-style interfaces.

**Bug 4 — ERSPAN Type I vs II.** `strip_erspan()` no longer assumes an 8-byte
Type II shim for GRE `0x88BE`; `_detect_erspan_hdr()` distinguishes Type I (no
shim) from Type II by testing where a valid Ethernet frame actually begins. This
is what lets the proven Type I / STP packet decode intact.

**Stage 1/2 + startup order (§10).** The analyzer IP is validated against local
interfaces (warn, don't fail); the receiver starts *before* the mirror is enabled;
the switch pings the analyzer before the mirror is created (unreachable → abort,
no mirror left behind); and a non-blocking watcher confirms the first packet or, on
timeout, records a diagnosable no-traffic state with a possible-causes list.

**Stage 4/5.** `classify_mirror_status()` turns `show mirror` into
`ABSENT/ERROR/DOWN/UP_ACTIVE/ENABLED/CREATED`; a DOWN-for-IP-forwarding mirror is
detected, the routed egress VLAN is resolved from `show iproute` (never assuming
Mgmt), and `enable ipforwarding vlan <vlan>` runs only behind the opt-in
`enable_ip_forwarding=True`. Whatever the app enables is tracked and *not*
auto-reverted (other traffic may depend on it). MPLS is never touched.

**L2 inner classification (§8).** STP/MSTP, LACP, Marker, LLDP, CDP, ARP and EAPOL
are classified with the real source/destination MACs (so the STP packet reports
`dst 01:80:c2:00:00:00`) and a human label in `info`.

**Diagnostics + cleanup (§11/§12/§16).** Per-stage counters
(`raw_gre_packets_received`, `erspan_packets_decoded`, `inner_frames_extracted`,
`normalization_failures`) and the last decode-failure reason are exposed via
`snapshot()`, alongside `capture_iface`, learned `outer_src`, `capture_confirmed`,
`no_traffic`, and `mirror_status`. `phase` gained additive states
(`starting_capture`, `validating_reachability`, `capture_confirmed`, `no_traffic`)
— still always a string, `error` unchanged. Teardown now retries once and escalates
with an explicit manual-removal instruction if the mirror is still present.

New optional knobs on `start_live` / `LiveErspanSession` (safe defaults):
`first_gre_timeout=8.0`, `enable_ip_forwarding=False`.
