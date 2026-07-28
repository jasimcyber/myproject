# CLAUDE.md — AI PCAP Analyzer

## Quick Start

```bash
pip install -r requirements.txt
python3 AI_PCAP_merged.py --no-browser
# Serves at http://localhost:8765/ (auto-picks the next free port if 8765 is busy)
```

Useful flags: `--model <name>`, `--ai <ollama|claude|openai>`, `--ollama-cluster a,b,c`,
`--web-port <n>`, `--pcap <file>`, `--switch <ip>`, `--auto-install-ollama`

## Critical Architecture Constraint

This is **not a normal source tree**. The analysis engine and its former runtime patch
layer have been **merged into a single ~16,200-line source file, `AI_PCAP_merged.py`**
(this is the entry point — `main()` + `if __name__ == '__main__'`). Earlier revisions
kept the engine in a source-less compiled `.pyc` (`AI_PCAP_final_ma12.cpython-314.pyc`)
with a thin launcher patching over it; that `.pyc` is gone and the source now lives in
`AI_PCAP_merged.py`. Historical note in [docs/architecture.md](docs/architecture.md).

**Runtime monkey-patching is still how much of the behavior is wired**, even though the
source is now editable in one place:
- `wireshark_parity.apply_all_patches(sys.modules[__name__])` patches the module at startup
- In-file `_patched_*` wrappers (e.g. `_patched_detect_anomalies`) wrap base functions
- Sibling modules are imported lazily *inside functions*, not at top level, so a symbol
  can be live via a local `from x import y` even though it looks unreferenced to grep
- A few guarded imports of internal modules that no longer ship (`flow_engine`,
  `anomaly_rules`, `protocol_request_response_analyzer`) fail gracefully in `try/except`

**Rules:**
- Never reorganize files into a `src/` tree — the launcher resolves paths relative to its own directory (`HERE`)
- All source files (`AI_PCAP_merged.py`, `packet_enhancements.py`, `snmp_trap_analyzer.py`, `protocol_extensions.py`, `wireshark_parity.py`, `live_erspan.py`, `knowledge_retriever.py`, `trap_oid_loader.py`) must remain in the project root alongside `__pycache__/`
- Prefer adding features as patch wrappers or new functions in `AI_PCAP_merged.py` over rewriting existing engine functions in place

## Project Layout

| Path | Purpose |
|------|---------|
| `AI_PCAP_merged.py` | Entry point + merged engine/patch layer (~16,200 lines) |
| `packet_enhancements.py` | TCP/UDP/ICMP enrichment, stream reassembly |
| `snmp_trap_analyzer.py` | SNMP trap classification engine |
| `trap_oid_loader.py` | SNMP trap OID/MIB lookup tables (used by `snmp_trap_analyzer.py`) |
| `protocol_extensions.py` | Extended protocol decoding |
| `wireshark_parity.py` | Wireshark compatibility layer (patches the main module at startup) |
| `live_erspan.py` | Live ERSPAN capture + sniffer backends (scapy/dumpcap/tcpdump) |
| `knowledge_retriever.py` | RFC text fetch for detected protocols (`retrieve_rfc_for_protocols`) |
| `frontend/components/` | Pure JS/CSS UI (no frameworks, no bundler) |
| `__pycache__/*.pyc` | Compiled bytecode of the source modules above (regenerated; do not hand-edit) |
| `sample_pcaps/` | Test captures organized by protocol |
| `captures/` | Live capture output directory |

> Note: `dumpcap_sniffer.py` in the root is a stale standalone copy of the `_DumpcapSniffer`
> that lives inside `live_erspan.py`; it is not imported anywhere.

## Frontend

- Pure JavaScript + CSS (no React, no build step)
- Canvas-based charts (no D3 or Chart.js)
- CSS custom properties for theming (`--acc`, `--bg`, `--text`)
- One analysis dashboard: the **classic detailed view** at `/?classic=1` (`/` redirects here once a capture is loaded). The former modern `/v2` dashboard is **retired** — `/v2`, `/modern`, and `/dashboard` all 302-redirect to `/?classic=1`. The `_build_v2_html`/`_v2_*` helpers are retained in the source but no longer routed. A separate standalone **Network Insights** React dashboard is served at `/insights` (`frontend/network-insights.html`). There is no `/multi` route; multi-switch is patched into the dashboard plus the `/api/multi-capture*` and `/api/multi2-*` endpoints.
- The AI Analyst panel is built by `_analyst_panel_html()` and added to a page with `_inject_analyst()`. **Any new dashboard must call `_inject_analyst()` on its finished HTML** — `tests/test_engine/test_analyst_panel.py` fails if one doesn't. The panel needs no host markup; `frontend/components/analyst-mount.js` builds its container and toggle when the page has no `#sb` sidebar.
- Fonts: IBM Plex Mono + Inter

## Testing

```bash
python3 -m pytest tests/
```

Test infrastructure is in `tests/` with `test_engine/` and `test_parsers/` subdirectories. Coverage is currently minimal.

## Network Capture

Captures from Extreme EXOS switches use SSH+SFTP (primary) or Telnet+TFTP (fallback). The capture file is downloaded then deleted from the switch. See recent commits for the SSH/SFTP implementation.

## Dependencies

Python 3.14+ required. Key packages: `paramiko` + `cryptography` (SSH), `scp`, `tftpy`
(Telnet/TFTP fallback), `psutil` (interface discovery), `scapy` (optional in-process
sniffer), `numpy`, `sentence-transformers` (optional — semantic search for the inline RAG
engine). Live capture also needs `dumpcap`/`tcpdump` installed at the OS level (see
`requirements.txt` header). Full list in `requirements.txt`.

## Documentation

- [Architecture](docs/architecture.md) — Patch layer design, module loading
- [Workflow](docs/workflow.md) — Data flow and pipeline
- [Deployment](docs/deployment.md) — Installation and setup
- [Dashboard UI skill](docs/skills/dashboard-ui.md)
- [Protocol parsing skill](docs/skills/protocol-parsing.md)
