# ERSPAN Live Capture — Handover / Context Prompt (updated)

Paste this at the start of a new session to resume work. It supersedes the
previous handover by folding in the **dumpcap capture-backend** work: a new
unprivileged, cross-platform (macOS + Ubuntu) sniffer that preserves full inner
ERSPAN decode. Everything is validated against synthetic fixtures + mocked SSH —
**no live switch has been tested yet.**

---

## 1. Project & environment

- App: `AI_PCAP_merged.py` — single-file `http.server` app (no Flask), ~676 KB.
  Real path on the user's machine: `/Users/hramaiah/Network-Packet-Analyser/`.
- Sibling module: `live_erspan.py` — the ERSPAN capture engine, lazily imported
  by the app; if absent the feature no-ops. Stdlib-only at import; paramiko /
  psutil / scapy imported lazily. **Now ~2289 lines** after this session.
- macOS, Python 3.14. paramiko (SSH), psutil (interface discovery), scapy
  optional. **NEW capture dependency: Wireshark's `dumpcap`** (see §5).
- Offline PCAP path and the `/v2` "Network Insights" dashboard are separate and
  stay untouched.
- Target: may later be **hosted on Ubuntu/Linux** — everything below is written
  to work on both macOS and Ubuntu with one code path.

## 2. This session — problem & solution

**Symptom:** "Mirror is up, but no ERSPAN packets have arrived… needs sudo +
scapy/tcpdump." **Diagnosis:** `sudo tshark -i any -f "ip proto 47"` DID capture
GRE on the Mac → packets arrive fine; the problem was purely **capture-side /
permissions**, not the switch or routing.

**Solution:** added a new preferred capture backend `_DumpcapSniffer` that shells
out to `dumpcap`. Two wins:
1. **No root.** dumpcap is the small, audited Wireshark capture binary; the OS
   grants capture rights to *it* (macOS: `access_bpf` group via ChmodBPF; Linux:
   `setcap` on dumpcap / `wireshark` group). The Python process stays unprivileged.
2. **Full decode.** UNLIKE the text-parsing `_TcpdumpSniffer` (counts only),
   dumpcap emits real pcap bytes, so every frame goes through `decap_erspan()` and
   inner-flow classification is preserved (same fidelity as the scapy backend).

## 3. The dumpcap backend (`live_erspan.py`) — DONE, self-test passes

Command it runs:
```
dumpcap -i <iface> -f "ip proto 47 and dst host <analyzer_ip>" -P -w - -s 0 -q
```
`-P` = classic libpcap format (trivial to parse), `-w -` = stream to stdout,
`-s 0` = full snaplen, `-f` = BPF capture filter (Bug 1: `dst host analyzer_ip`),
`-i` = the analyzer interface (Bug 2). Interface self-resolves via
`interface_for_ip(analyzer_ip)`, falling back to `any` when ambiguous.

**Cross-platform framing (the key subtlety):** `-i any` does NOT give Ethernet.
On Ubuntu it's `DLT_LINUX_SLL` (16-byte) / `DLT_LINUX_SLL2` (20-byte, newer
libpcap); on macOS it's `DLT_PKTAP` (variable-length). So the backend reads the
real link-layer type from dumpcap's pcap global header and strips per-linktype
deterministically (NOT content-sniffing) via `strip_link_to_ipv4(linktype, pkt)`:

| linktype | value | source |
|---|---|---|
| Ethernet (+802.1Q/QinQ) | 1 | en0 / eth0 / enpXsY (pinned iface) |
| DLT_NULL (AF word, either endian) | 0 | macOS utun / BSD loopback |
| DLT_RAW | 101 (also 12/14) | raw-IP tunnels |
| DLT_LINUX_SLL / SLL2 | 113 / 276 | Ubuntu `-i any` |
| DLT_PKTAP | 258 (also 149) | macOS `-i any` (best-effort) |

After the strip, it calls `decap_erspan(ipb, has_outer_eth=False)` (ipb already at
the outer IPv4 header) and reuses the proven `strip_ipv4/strip_gre/strip_erspan/
parse_inner_frame` downstream. It honors the same `_BaseSniffer` contract:
`_event()` counters, `_note_first()`, `on_packet(length, inner)`. stderr is
drained off-thread and surfaces permission/interface errors into `self.note`.
Capture-health note reads `dumpcap capturing (linktype N)` — N tells you which
framing path is active.

New module-level helpers added alongside the class: `strip_link_to_ipv4`,
`_read_exact`, `_parse_pcap_global_header`, `_looks_like_ipv4`, `LINKTYPE_*`
constants, `_PCAP_MAGIC`. No new imports needed (`struct` was already imported).

## 4. Integration points (exact)

- `_DumpcapSniffer` class + its helpers inserted **immediately before**
  `class _TcpdumpSniffer` (~line 878).
- `_select_sniffer` now tries dumpcap first (~line 1091):
  ```python
  for cls in (_DumpcapSniffer, _ScapySniffer, _AfPacketSniffer, _TcpdumpSniffer):
  ```
- **`AI_PCAP_merged.py` needs NO change** — it reaches the feature only through
  the lazy `import live_erspan as _live_erspan` and `start_live` / `live_stats` /
  `stop_live`. Backend selection lives entirely in `live_erspan.py`.
- Self-test (`python3 live_erspan.py`) extended with a `dumpcap link strip` case
  covering Ethernet / VLAN / NULL / RAW / SLL / SLL2 / PKTAP + a pcap-stream
  round-trip (both endiannesses). **ALL SELF-TESTS PASS.**

## 5. Capture permissions (one-time, per host)

**macOS** (`setcap` does NOT exist here — it's BPF device access):
```bash
brew install --cask wireshark                       # dumpcap + ChmodBPF helper
sudo dseditgroup -o edit -a "$USER" -t user access_bpf
# new login shell, then verify:
id -Gn | tr ' ' '\n' | grep access_bpf
dumpcap -D                                           # lists ifaces = unprivileged OK
```

**Ubuntu / Debian** (this is where the original `setcap` recipe applies):
```bash
sudo apt install wireshark tcpdump                   # answer "Yes" to non-root capture
sudo dpkg-reconfigure wireshark-common               # (if prompt missed) -> Yes
sudo usermod -aG wireshark "$USER"                   # then log out / in
getcap "$(which dumpcap)"                             # -> cap_net_admin,cap_net_raw=eip
# if caps missing:
sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"
```

## 6. requirements.txt (updated)

Added `psutil>=5.9.0` (interface discovery — was imported but missing from the
file) and `scapy>=2.5.0` (optional in-process fallback), plus a documented
system-prerequisites header (dumpcap/Wireshark install + the permission grants
above for both OSes). tcpdump = degraded fallback (counts, no inner decode).

## 7. Validation method (no hardware)

py_compile; `python3 live_erspan.py` plain-`assert` self-test (extended, all
pass); synthetic fixtures for every linktype + a classic-pcap byte-stream parse
in both endiannesses. In the sandbox `_select_sniffer` picks `afpacket` only
because dumpcap isn't installed there — on a host with Wireshark it picks
dumpcap first.

## 8. Deliverables (in /mnt/user-data/outputs)

- `live_erspan.py` — final, runnable, dumpcap backend integrated.
- `requirements.txt` — updated (pip deps + system prereqs).
- `dumpcap_sniffer.py` — standalone drop-in (now superseded by the integration;
  keep as reference; its `__main__` has the isolated framing self-test).
- `LIVE_ERSPAN_HANDOVER.md` — this file.

## 9. Open items / next steps

1. **Live-hardware validation (capture side, NEW):** confirm dumpcap is actually
   selected on the Mac (`dumpcap -D` unprivileged after the `access_bpf` step);
   confirm the linktype dumpcap reports for the interface the GRE lands on
   (`dumpcap -i <iface> -L`) matches expectations — ideally pin `capture_iface`
   to that interface so you stay on the deterministic Ethernet/NULL path rather
   than the best-effort SLL/PKTAP `-i any` path. Verify full inner decode (not
   just counts) now appears in the feed.
2. **Wire the 6 grayed sidebar items** (Overview / Traffic / Network Map /
   Protocols / Top Talkers / Anomalies) — still decorative `nav-i disabled`.
   Main pending UI task (unchanged from prior handover).
3. **Live-hardware validation (switch side, carry-over):** real `show mirror`
   wording vs `classify_mirror_status()`/`mirror_present()`; `show iproute`
   layout vs `parse_egress_vlan()`; SSH banner-reset retry actually resolves the
   connect issue.
4. Optional: make Stop feel instant (close shell immediately, teardown in
   background) — deferred; current synchronous flow is more accurate.

## 10. Guardrails (keep honoring)

No full-file rewrites; no hard-coded `utun4` / lab IPs in logic (fixtures OK);
GRE filtered on `dst host <analyzer_ip>`; don't assume Ethernet framing or an
8-byte ERSPAN shim; framing is decided from the pcap linktype (dumpcap) or
auto-detected (Bug 3), never assumed; don't let GRE tunnel endpoints reach the
flow builder; don't silently swallow decode failures; don't touch MPLS; don't
auto-revert IP forwarding; `phase` stays a string and `snapshot()` keys stay
backward-compatible; every hardware-dependent claim needs a mocked/synthetic
test shown as evidence.
