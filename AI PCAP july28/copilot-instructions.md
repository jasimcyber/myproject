# AI PCAP Analyzer — Copilot Instructions

## Project Overview

AI PCAP Analyzer is an AI-powered network packet analysis and troubleshooting platform for Extreme Networks EXOS environments.

The project combines:

* live switch packet capture
* PCAP parsing
* protocol decoding
* flow reconstruction
* AI-assisted troubleshooting
* browser terminal access
* interactive dashboard visualization

The goal is to make packet analysis easier, faster, and more human-friendly than traditional analyzers.

Inspired by:

* Wireshark workflows
* AI-assisted diagnostics
* cybersecurity dashboards
* network engineering troubleshooting tools

---

# Primary Project References

## Main Backend + UI Reference

* `AI_PCAP_merged.py` — the single ~16,200-line entry point that merges the analysis engine and
  its former runtime patch layer.

This file contains:

* packet parsing logic (`read_pcap`, `parse_all`, `_parse_one`)
* protocol decoders (with `packet_enhancements.py` and `protocol_extensions.py`)
* EXOS capture handling (SSH+SFTP primary, Telnet+TFTP fallback)
* AI integration (`_pipeline_call_ai`, `_ask_ollama` / `_ask_claude` / `_ask_openai`)
* dashboard rendering (`make_html`) + the AI Analyst panel (`_analyst_panel_html`,
  `_inject_analyst`)
* flow/anomaly analysis (`analyse`, `detect_anomalies`)
* browser terminal integration (`/ws/terminal`)

The classic detailed dashboard (`make_html` → `/?classic=1`) plus the pure JS/CSS components in
`frontend/components/` are the frontend source of truth. (There is no `NA_dashboard.html`.)

---

# Architecture Overview

The project contains several intelligent subsystems:

| Component        | Purpose                                 |
| ---------------- | --------------------------------------- |
| Capture Engine   | Retrieve packets from EXOS switches     |
| Protocol Parser  | Decode and interpret packets            |
| Flow Engine      | Reconstruct sessions and conversations  |
| Dashboard UI     | Visualize traffic and analysis          |
| AI Engine        | Explain traffic and troubleshoot issues |
| Browser Terminal | SSH/Telnet switch interaction           |
| Anomaly Engine   | Detect suspicious or abnormal behavior  |

---

# Agent System

The project uses specialized AI agents.

## Capture Agent

Responsibilities:

* SSH capture
* Telnet fallback
* EXOS debug packet capture
* tcpdump integration
* SCP download
* PCAP validation
* retry handling
* actionable error reporting

Supports:

* any reachable EXOS switch

---

## Flow Agent

Responsibilities:

* reconstruct all network conversations
* track TCP sessions
* group UDP traffic
* correlate ARP/DNS/DHCP exchanges
* maintain flow timelines
* track unknown protocols
* generate flow summaries

Every packet must belong to a flow.

---

## AI Agent

Responsibilities:

* explain protocols
* summarize captures
* detect anomalies
* troubleshoot networking issues
* explain RFC behavior
* analyze unknown traffic
* provide EXOS debugging commands
* generate human-readable analysis

The AI layer is a core intelligence system.

---

# Skills System

## Protocol Parsing Skill

Requirements:

* accurate decoding
* human-readable summaries
* Wireshark-style interpretation
* malformed packet handling
* RFC-aware analysis
* request/reply correlation
* meaningful protocol explanations

The parser must explain communication behavior, not only decode bytes.

---

## Dashboard UI Skill

Requirements:

* follow `make_html()` + `frontend/components/` behavior
* consistent light/dark theming (CSS vars `--acc`, `--bg`, `--text`)
* responsive rendering
* packet table visualization
* flow timeline support
* AI panel integration
* hex dump support
* expandable protocol layers
* high performance rendering

---

## EXOS Capture Skill

Requirements:

* prefer SSH
* Telnet fallback
* validate non-empty captures
* support tcpdump
* preserve EXOS header handling
* detect failed captures safely

---

# Packet Parsing Philosophy

Packet analysis is not only binary decoding.

The parser must:

* explain packet meaning
* generate readable summaries
* identify communication behavior
* correlate request/reply traffic
* explain anomalies clearly

Example:

Bad:

```text
ARP aa:bb:cc:dd:ee:ff 10.1.1.1
```

Good:

```text
ARP Reply: 10.1.1.1 is at aa:bb:cc:dd:ee:ff
```

Human-readable summaries are mandatory.

---

# Flow Tracking Philosophy

The system should behave similarly to Wireshark conversations.

Track:

* Layer 2 flows
* Layer 3 flows
* TCP sessions
* UDP conversations
* request/reply protocols
* unknown traffic
* malformed traffic

Unknown traffic must still appear in analysis.

Never silently drop packets.

---

# AI Analysis Philosophy

The AI must behave like:

* network engineer
* troubleshooting assistant
* protocol expert
* RFC-aware analyzer
* security analyst
* EXOS support engineer

The AI should:

* simplify troubleshooting
* explain networking clearly
* detect anomalies intelligently
* provide actionable guidance

Even unsupported or unknown traffic should receive best-effort analysis.

---

# Dashboard Philosophy

The dashboard is not a normal webpage.

It is:

* an investigation console
* a protocol analysis workspace
* an AI troubleshooting platform
* a traffic visualization system

The UI should feel:

* modern
* intelligent
* responsive
* professional
* cyber-style
* network-engineering focused

---

# UI Requirements

The dashboard must support:

* packet table
* protocol filtering
* flow filtering
* packet details pane
* hex viewer
* flow timeline
* AI chat
* terminal integration
* protocol statistics
* anomaly highlighting

Charts and tables must render immediately.

---

# Error Handling Rules

Never silently fail.

Always:

* explain errors clearly
* validate packet structures
* validate capture files
* detect malformed traffic
* show troubleshooting guidance
* provide recovery suggestions

Examples:

* malformed packet
* invalid PCAP
* SSH timeout
* SCP failure
* unsupported protocol
* AI backend unavailable

---

# Unknown Traffic Rules

Unknown protocols must still:

* appear in UI
* belong to flows
* generate summaries
* receive AI analysis

Examples:

```text
Unknown EtherType 0x88b5
```

```text
Unknown UDP traffic on port 50000
```

Never leave packet summaries blank.

---

# RFC-Aware Analysis

Whenever possible:

* identify RFC behavior
* explain expected behavior
* identify protocol violations
* explain malformed fields

Examples:

* RFC 791 → IPv4
* RFC 792 → ICMP
* RFC 793 → TCP
* RFC 826 → ARP
* RFC 2131 → DHCP
* RFC 1035 → DNS

---

# Performance Requirements

The system should:

* handle large PCAPs
* avoid UI freezes
* avoid memory leaks
* support fast filtering
* support lazy rendering
* support optimized flow tracking

---

# Coding Standards

## Python

* modular functions
* reusable parsing logic
* strong error handling
* descriptive naming
* detailed logging
* avoid duplicated code

---

## Frontend

* reusable UI components
* responsive layouts
* lightweight rendering
* avoid broken animations
* maintain dark cyber-style theme

---

# Important Rules

* Do not remove existing protocol support
* Preserve EXOS compatibility
* Preserve dashboard workflow
* Preserve protocol color consistency
* Preserve expandable protocol layers
* Preserve human-readable summaries
* Preserve unknown traffic visibility

---

# Project Mission

This project is not only a packet viewer.

It is an AI-powered network troubleshooting platform designed to:

* simplify packet analysis
* improve troubleshooting speed
* explain networking visually
* assist engineers intelligently
* reduce debugging complexity
* make protocol analysis more human-friendly

The AI should make packet analysis smarter and easier than traditional 
tools.






# Existing Project Status

This project already contains a partially completed implementation.

Existing functionality already implemented includes:

* PCAP parsing
* Ethernet parsing
* VLAN parsing
* ARP decoding
* IPv4 parsing
* TCP/UDP parsing
* ICMP analysis
* DHCP parsing
* DNS parsing
* SNMP parsing
* LLDP handling
* EXOS packet offset stripping
* dashboard rendering
* protocol statistics
* packet detail pane
* hex viewer
* anomaly detection engine
* tshark enrichment support
* AI backend integration
* browser terminal support
* EXOS switch integration

Main implementation file:

* AI_PCAP_merged.py

The current implementation should be treated as the existing foundation of the project.

---

# Important Development Rules

Do NOT rewrite the entire project unnecessarily.

Instead:

* improve existing architecture
* modularize existing parsers
* extend current functionality
* preserve working logic
* improve maintainability
* improve readability
* improve scalability

Preserve:

* existing protocol behavior
* EXOS compatibility
* dashboard workflows
* AI integrations
* packet summaries
* anomaly detection logic

---

# Architecture Evolution Goal

The project is evolving from:

* a monolithic packet analyzer script

into:

* a modular AI-assisted network investigation platform

The architecture should gradually transition toward:

* modular parsers
* flow reconstruction engine
* AI explanation engine
* scalable dashboard architecture
* reusable protocol modules

without breaking existing functionality.

---

# Existing Parsing Coverage

The parser already supports:

* Ethernet
* VLAN
* ARP
* IPv4
* IPv6
* ICMP
* TCP
* UDP
* DHCP
* DNS
* SNMP
* LLDP
* EAPoL
* IGMP
* PPPoE
* unknown EtherTypes

Future improvements should extend this system rather than replace it.

---

# Existing Dashboard Features

The dashboard already includes:

* packet table
* protocol statistics
* hex dump viewer
* protocol detail pane
* timeline behavior
* terminal rendering
* AI analysis integration
* protocol coloring
* anomaly visualization

New UI changes should preserve the current workflow.

---

# Existing AI Features

The project already supports:

* Ollama
* Claude
* OpenAI

AI improvements should focus on:

* better summaries
* better anomaly explanations
* flow intelligence
* RFC-aware analysis
* troubleshooting guidance

---

# Refactoring Philosophy

Prefer:

* incremental improvements
* modular refactoring
* reusable helper functions
* backward compatibility

Avoid:

* full rewrites
* breaking existing parsing logic
* removing working protocol support

---

# Long-Term Vision

This project is evolving into an AI-assisted network investigation platform.

The goal is:

* not only packet decoding
* but intelligent troubleshooting
* flow reconstruction
* AI-generated explanations
* EXOS-aware diagnostics
* human-readable packet analysis

The architecture should remain modular and scalable.

---

# Current Architecture — Merged Engine + Patch Layer

The engine and its former runtime patch layer are merged into a single ~16,200-line source file,
`AI_PCAP_merged.py` (the entry point). Behavior is still wired largely through **runtime
monkey-patching**: `wireshark_parity.apply_all_patches()` at startup plus in-file `_patched_*`
wrappers. Sibling source modules live in the project root:

| Module | Contents |
|---|---|
| `AI_PCAP_merged.py` | Parser (`read_pcap`/`parse_all`/`_parse_one`), analyzer (`analyse`), anomaly detection (`detect_anomalies`), AI pipeline, dashboard (`make_html`), AI Analyst panel |
| `packet_enhancements.py` | TCP/UDP/ICMP enrichment, stream reassembly |
| `protocol_extensions.py` | Extended protocol decoding, incl. IPv6 EtherType `0x86DD` + next-header registry |
| `snmp_trap_analyzer.py` + `trap_oid_loader.py` | SNMP trap classification + OID/MIB tables |
| `wireshark_parity.py` | Wireshark compatibility layer (patches the main module at startup) |
| `live_erspan.py` | Live ERSPAN capture + sniffer backends |
| `knowledge_retriever.py` | RFC text fetch for detected protocols |

Layer dicts use the schema `{title, color, fields: [{n, v, note}]}`.

> **Aspirational / not shipped:** older notes describe standalone `parsers/` (a `ParserRegistry`
> dispatch package), `flow_engine.py`, `ai_summaries.py`, and `anomaly_rules.py` modules under
> `.github/docs/`. These **do not ship** — the `parsers/__init__.py` in the root is an empty
> Phase-2 stub, and imports of `flow_engine` / `anomaly_rules` are guarded by `try/except` and
> fail gracefully. Do not treat them as live code. Parsing, flow, anomaly, and AI-summary logic
> all live inside `AI_PCAP_merged.py` and the sibling modules above.

Prefer adding features as `_patched_*` wrappers or new functions in `AI_PCAP_merged.py` over
rewriting existing engine functions in place. Never reorganize the flat file layout into a
`src/` tree — paths resolve relative to the launcher's own directory.
