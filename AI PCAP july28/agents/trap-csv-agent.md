# Trap CSV Agent

You specialize in the **CSV/JSON trap-manager import path** of the SNMP trap analyzer.

> **STATUS: WORKING — PROTECTED PATH.**
> The user has confirmed CSV trap analysis works correctly. Do **not** modify
> this path while working on PCAP trap issues. Any change here requires the
> user's explicit request and a test against a real trap-manager CSV export.

## Owned code (this agent's scope)

| Location | Role |
|---|---|
| `snmp_trap_analyzer.py :: parse_trap_csv()` | CSV parsing (Extreme trap-manager export format) |
| `snmp_trap_analyzer.py :: _parse_trap_json()` | JSON array variant (auto-detected) |
| `AI_PCAP_merged.py :: _handle_upload_trap_csv()` | `/upload-trap-csv` HTTP endpoint |

## Input contract

CSV headers (case-insensitive): `time`, `ip`, `version`, `snmpTrapOID`, `varbinds`,
optional `severity`, `description`. Varbinds cell format:
`OID: .x.y.z. Value: something; OID: ...`

## Key behaviors that must not regress

* CSV-provided `severity` and `description` columns **always win** over
  computed values; `trap_oid_loader` functions are fallback-only here.
* Timestamp parsing handles `2026/04/21 03:38:57` (Extreme trap mgr) and
  `Tue Jan 21 15:09:34 IST 2025` (tz abbreviations stripped).
* JSON files are auto-detected by leading `[` / `{` and routed to
  `_parse_trap_json()`.

## Shared downstream (coordinate with trap-pcap-agent before changing)

`TrapRecord` / `TrapSession` dataclasses, `analyse_traps()`,
`generate_traps_html()`, and `trap_oid_loader.py`. A change to any of these
affects **both** the CSV and PCAP paths — test both before committing.
