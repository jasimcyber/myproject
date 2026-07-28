# Workflow

## Single capture / upload
1. **Capture** from a switch (SSH+SFTP into EXOS/Switch Engine, primary; Telnet+TFTP fallback)
   or **upload** a `.pcap` / **import** a Trap CSV.
2. **Parse** — `read_pcap` → `parse_all` → `_parse_one` per frame. `packet_enhancements.py` and
   `protocol_extensions.py` enrich the result (TCP/UDP/ICMP detail, stream reassembly, and the
   IPv6 EtherType `0x86DD` + next-header protocol registry so VRRP/OSPFv3/ESP/GRE etc. get real
   names instead of numeric placeholders). EDP and other L2 frames are decoded too.
3. **Analyze** — `analyse()` aggregates protocol/byte counts, top talkers, services, ARP/TCP/ICMP
   stats, and a packet timeline.
4. **Detect anomalies** — base rules plus the `_patched_detect_anomalies` rule engine, then
   (if the AI backend is reachable) the `_pipeline_call_ai` multi-step AI pipeline for
   classification / flow / validation / root-cause. Unreachable AI is skipped fast.
5. **SNMP trap analysis** — `snmp_trap_analyzer.py` (with OID/MIB tables from `trap_oid_loader.py`
   and `knowledge_base/`) classifies and explains any SNMP traps, correlating them to the traffic.
6. **Render** — the classic detailed dashboard at `/?classic=1`, with the AI Analyst panel
   injected via `_inject_analyst()`.

## The dashboard tabs (classic detailed view)
The classic view (`make_html`) is the only analysis UI. Its tabs:
- **Overview** — headline metrics, risk level, trend charts.
- **Packet Summary** — searchable/filterable packet table + hex decode + plain-language per-packet
  explanations.
- **Protocol Flow Summary** — protocol mix and top talkers / conversations.
- **Anomaly Detection** — severity-ranked findings with plain-English AI summary.
- **Trap Analysis** — SNMP trap classification and correlation.
- **Terminal** — browser SSH/Telnet console (`/ws/terminal`) for live captures.

> The former modern `/v2` dashboard is **retired**: `/v2`, `/modern`, and `/dashboard` redirect
> to `/?classic=1`. A separate standalone **Network Insights** React dashboard is available at
> `/insights`.

## Multi-switch
Captures from several switches in parallel (one thread each), analyzes each, then builds a
**merged** analysis (every packet tagged with its source switch). It is driven through the
topology dock in the UI and the `/api/multi-capture*` / `/api/multi2-*` endpoints — there is no
separate `/multi` page.

## Live capture
`live_erspan.py` provides live ERSPAN capture with scapy / dumpcap / tcpdump backends behind the
`/api/live/*` endpoints (`start`, `stop_capture`, `stats`, `packet`, `sessions`, `resume`,
`forget`). A running or finished live capture can be saved with `/api/live/download-pcap`.

## Anomalies
Findings come from the analysis dict's anomaly result — each with a category, layer, title,
severity, detail, and evidence; severity counts feed the Overview risk level. The Anomaly
Detection tab renders them as severity-colored, filterable cards with an AI summary on top.

## Export
Analysis and packets can be exported via `/export/csv`, `/export/json`, and `/export/pcap`.
