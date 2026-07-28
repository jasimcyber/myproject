# Architecture

## The core fact: a merged engine with a runtime patch layer

The application used to be two pieces — a **source-less compiled engine** (`.pyc`) and a thin
launcher that monkey-patched it. That `.pyc` is **gone**. The engine and its former patch layer
are now **merged into a single ~16,200-line source file, `AI_PCAP_merged.py`**, which is the
entry point (`main()` + `if __name__ == '__main__'`).

Even though the source is now editable in one place, **runtime monkey-patching is still how much
of the behavior is wired**:

- `wireshark_parity.apply_all_patches(sys.modules[__name__])` patches the module at startup.
- In-file `_patched_*` wrappers (e.g. `_patched_detect_anomalies`) wrap base functions.
- Sibling modules are imported lazily *inside functions*, not at top level, so a symbol can be
  live via a local `from x import y` even though it looks unreferenced to grep.
- A few guarded imports of internal modules that no longer ship (`flow_engine`, `anomaly_rules`,
  `protocol_request_response_analyzer`) fail gracefully in `try/except`.

```
python3 AI_PCAP_merged.py
        │
        ├─ wireshark_parity.apply_all_patches(this_module)  → wraps parse/format functions
        ├─ in-file _patched_* wrappers wrap detect_anomalies / _do_GET / … at import time
        └─ main() → starts the threaded HTTP server
```

Because everything resolves **relative to the launcher's own directory** (`HERE = dirname(__file__)`),
`AI_PCAP_merged.py` + its sibling modules + `__pycache__/` form a **coupled bundle that must live
in one directory**. Splitting them into a `src/` tree breaks startup.

## Module map (what has source, and where)

| Module | Responsibility |
|---|---|
| `AI_PCAP_merged.py` | HTTP server (`Handler`/`do_GET`/`do_POST`), PCAP parser (`read_pcap`, `parse_all`, `_parse_one`), analyzer (`analyse`), anomaly detection (`detect_anomalies`), AI pipeline (`_pipeline_call_ai`, `_ask_ollama`/`_ask_claude`/`_ask_openai`), dashboard HTML (`make_html`, `_make_welcome_html`), AI Analyst panel (`_analyst_panel_html`, `_inject_analyst`) |
| `packet_enhancements.py` | TCP/UDP/ICMP enrichment, stream reassembly |
| `protocol_extensions.py` | Extended protocol decoding, incl. the IPv6 EtherType (`0x86DD`) + next-header protocol registry |
| `snmp_trap_analyzer.py` | SNMP trap classification engine |
| `trap_oid_loader.py` | SNMP trap OID/MIB lookup tables (used by `snmp_trap_analyzer.py`) |
| `wireshark_parity.py` | Wireshark compatibility layer; patches the main module at startup |
| `live_erspan.py` | Live ERSPAN capture + sniffer backends (scapy/dumpcap/tcpdump) |
| `knowledge_retriever.py` | RFC text fetch for detected protocols (`retrieve_rfc_for_protocols`) |

> `parsers/` in the root is a **stub package** (`__all__ = []`, "populated in Phase 2"). Its
> `registry_dispatch` integration point is not wired into `_parse_one()` today — treat the
> "modular parser package" as an aspirational target, not shipped code. Live parsing is done by
> `_parse_one()` in `AI_PCAP_merged.py` plus `packet_enhancements.py` and `protocol_extensions.py`.

## HTTP route map

| Route | Serves |
|---|---|
| `/` (with a loaded capture) | 302 → `/?classic=1` |
| `/?classic=1` | Classic detailed dashboard (`make_html`) — the only analysis UI |
| `/?new=1` | Capture / upload form (`_make_welcome_html`) |
| `/v2`, `/modern`, `/dashboard` | **Retired** — 302 → `/?classic=1` (`_build_v2_html`/`_v2_*` retained but unrouted) |
| `/insights` | Standalone Network Insights React dashboard (`frontend/network-insights.html`) |
| `/frontend/...` | Static JS/CSS components |
| `/api/live/*` | Live capture: `start`, `stop_capture`, `stats`, `packet`, `sessions`, `resume`, `forget`, `download-pcap` |
| `/api/multi-capture`, `/api/multi-capture-status`, `/api/multi2-*` | Multi-switch simultaneous capture |
| `/api/ollama-status`, `/api/ollama-cluster-status`, `/api/ollama-install` | AI backend health/install |
| `/api/capture-status`, `/reset` | Capture state |
| `/export/{csv,json,pcap}` | Export analysis / packets |
| `/ws/terminal` | Browser SSH/Telnet terminal websocket |

There is **no `/multi` page** — multi-switch is patched into the dashboard plus the API endpoints
above and the topology dock (`frontend/components/topology-dock.js`).

## Data flow

```
capture/upload → read_pcap → parse_all → _parse_one
              (+ packet_enhancements / protocol_extensions enrichment, incl. IPv6)
              → analyse → detect_anomalies (+ _patched rules + _pipeline_call_ai)
              → make_html  (classic dashboard, with _inject_analyst)
```

`analyse()` returns a dict with protocol/byte counts, talkers, services, timeline, anomaly
findings + summary, `all_packets[]`, and SNMP trap analysis. The classic page embeds JS globals
(packet list capped for the table, timeline, flow, and anomaly data) consumed by the pure-JS
frontend components.

## AI Analyst panel

The panel is built by `_analyst_panel_html()` and attached to a page with `_inject_analyst()`.
**Any new dashboard must call `_inject_analyst()` on its finished HTML** —
`tests/test_engine/test_analyst_panel.py` enforces this. The panel needs no host markup;
`frontend/components/analyst-mount.js` builds its container/toggle when the page has no `#sb`
sidebar. It offers Chat, RFC/EXOS, and MCP modes across the Ollama / Claude / OpenAI backends.

## The proposed `src/` split — still not possible

A `src/{capture,parser,analysis,snmp,dashboard,common}` layout remains a future-rewrite target
only. The launcher resolves every path relative to `HERE`, and the coupled monkey-patch wiring
depends on the flat layout. Do not reorganize the tree.
