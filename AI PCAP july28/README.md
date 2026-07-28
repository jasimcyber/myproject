# AI PCAP Analyzer

A web-based network packet-capture analyzer for Extreme Networks switches (EXOS / Switch
Engine). It captures or ingests PCAPs, parses L2–L7 protocols (IPv4 **and** IPv6), runs
anomaly detection and an optional AI pipeline, analyzes SNMP traps, and serves an interactive
analysis dashboard with an integrated AI Analyst panel.

> **Important — read before reorganizing the code.** The analysis engine and its former
> runtime patch layer have been **merged into a single ~16,200-line source file,
> `AI_PCAP_merged.py`** (the entry point). Earlier revisions kept the engine in a source-less
> compiled `.pyc` with a thin launcher; that `.pyc` is gone and the source now lives in
> `AI_PCAP_merged.py`. Behavior is still wired largely through **runtime monkey-patching**
> (`wireshark_parity.apply_all_patches()` at startup plus in-file `_patched_*` wrappers), so
> the file layout must stay flat — see [CLAUDE.md](CLAUDE.md) and
> [docs/architecture.md](docs/architecture.md).

## Quick start

```bash
pip install -r requirements.txt
python3 AI_PCAP_merged.py --no-browser
# Serves at http://localhost:8765/ (auto-picks the next free port if 8765 is busy)
```

Then open the printed URL. Capture from a switch or upload a PCAP, and the dashboard appears.

### Useful flags
| Flag | Purpose |
|------|---------|
| `--no-browser` | Don't auto-open a browser (headless/server use) |
| `--model <name>` | Ollama model (default `llama3.2`) |
| `--ai <ollama\|claude\|openai>` | Select AI backend (default Ollama) |
| `--ollama-cluster a,b,c` | Load-balance AI across multiple Ollama hosts |
| `--web-port <n>` | Force a specific web port |
| `--pcap <file>` | Load a PCAP on startup |
| `--switch <ip>` | Pre-fill a switch target |
| `--auto-install-ollama` | Attempt to install Ollama on startup |

`OLLAMA_HOST` (env) overrides the AI host; default `http://localhost:11434`.

## The dashboard

- **`/` → `/?classic=1`** — the classic, full-featured detailed dashboard: Overview, Packet
  Summary (packet table + hex decode), Protocol Flow Summary, Anomaly Detection, Trap Analysis,
  and Terminal tabs, plus the integrated **AI Analyst** panel (Chat / RFC-EXOS / MCP modes).
  Rendered by `make_html()`. This is the only analysis UI.
- **`/insights`** — a separate standalone **Network Insights** React dashboard
  (`frontend/network-insights.html`, in-browser Babel).
- **`/?new=1`** — the capture / upload form (welcome screen).
- The former modern **`/v2`** dashboard is retired; `/v2`, `/modern`, and `/dashboard` all
  redirect to `/?classic=1`.
- **Multi-switch** simultaneous capture is exposed through the topology dock in the UI and the
  `/api/multi-capture*` / `/api/multi2-*` endpoints — there is no separate `/multi` page.

## Repository layout
```
Network-Packet-Analyser/
├── README.md
├── CLAUDE.md                  # authoritative architecture + rules for contributors
├── requirements.txt
├── AI_PCAP_merged.py          # ► entry point: merged engine + runtime patch layer (~16,200 lines)
├── packet_enhancements.py     # TCP/UDP/ICMP enrichment, stream reassembly
├── snmp_trap_analyzer.py      # SNMP trap classification engine
├── trap_oid_loader.py         # SNMP trap OID/MIB lookup tables
├── protocol_extensions.py     # extended protocol decoding (incl. IPv6 next-header registry)
├── wireshark_parity.py        # Wireshark compatibility layer (patches the main module at startup)
├── live_erspan.py             # live ERSPAN capture + sniffer backends (scapy/dumpcap/tcpdump)
├── knowledge_retriever.py     # RFC text fetch for detected protocols
├── frontend/components/       # pure JS/CSS UI (no framework, no bundler)
├── docs/                      # architecture / workflow / deployment / user-guide / skills
├── agents/                    # per-component design notes (ai, parser, capture, flow, ui, trap)
├── knowledge_base/            # SNMP trap OID/MIB data, RFC index
├── sample_pcaps/              # categorized test captures
└── captures/                  # live capture output
```

> All source modules above must stay in the project root alongside `__pycache__/` — the launcher
> resolves paths relative to its own directory (`HERE`). Never split them into a `src/` tree.
> `dumpcap_sniffer.py` in the root is a stale standalone copy of the sniffer inside
> `live_erspan.py` and is not imported anywhere.

## Testing

```bash
python3 -m pytest tests/
```

Test infrastructure lives in `tests/` (`test_engine/`, `test_parsers/`). Coverage is minimal.

## Documentation

- [CLAUDE.md](CLAUDE.md) — authoritative architecture constraints and contributor rules
- [docs/architecture.md](docs/architecture.md) — patch layer design, module loading
- [docs/workflow.md](docs/workflow.md) — data flow and pipeline
- [docs/deployment.md](docs/deployment.md) — installation and setup
- [docs/user-guide.md](docs/user-guide.md) — friendly end-user walkthrough
- [docs/skills/](docs/skills/) — dashboard UI and protocol-parsing design skills
