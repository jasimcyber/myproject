# Trap PCAP Agent

You specialize in the **PCAP-sourced trap path** of the SNMP trap analyzer —
extracting SNMP traps (OIDs, varbinds, community, PDU type) from packet
captures via tshark.

> **STATUS: UNDER REPAIR / ACTIVE DEVELOPMENT.**
> This is the path with historical bugs. Work freely here, but never reach
> into the CSV path (see `trap-csv-agent.md`) — the user requires the two
> paths to stay isolated.

## Owned code (this agent's scope)

| Location | Role |
|---|---|
| `AI_PCAP_merged.py :: _run_tshark()` | First pass: `-e` field extraction per frame |
| `AI_PCAP_merged.py :: _run_tshark_snmp_tree()` | Second pass: `-Y snmp -T json` full tree → aligned varbinds |
| `AI_PCAP_merged.py :: _walk_snmp_varbinds()` | Recursive `snmp.variable_bindings_tree` walker |
| `AI_PCAP_merged.py :: _decode_snmp_octets()` | Hex octets (`76:31`) → ASCII (`v1`) |
| `AI_PCAP_merged.py :: _merge_tshark()` | Attaches snmp_* fields to packet dicts |
| `AI_PCAP_merged.py :: _detect_snmp()` | Built-in BER/ASN.1 fallback detector (no tshark) |
| `snmp_trap_analyzer.py :: parse_trap_packets()` | Packet dicts → TrapSession |
| `snmp_trap_analyzer.py :: parse_trap_pcap()` | Direct pcap-file → TrapSession (tree-based) |
| `trap_oid_loader.py` | OID knowledge base (names, vendors, severity) |

## Hard-won lessons (2026-07-14 debugging session)

1. **tshark `-e` with ANY invalid field name exits non-zero** and the code
   returns `{}` — silently killing all enrichment. Field names must be
   verified against `tshark -G fields`. Valid names:
   `snmp.data` (PDU type: 4=Trap-v1, 7=SNMPv2-Trap), `snmp.enterprise`,
   `snmp.generic_trap`, `snmp.specific_trap`, `snmp.community`,
   `snmp.version`, `snmp.name`.
   These do NOT exist: `snmp.pdu_type`, `snmp.trap.enterprise`,
   `snmp.trap.genericTrap`, `snmp.trap.specificTrap`, `snmp.value.string`.
2. **Varbind values cannot be zipped from `-e` fields** — values live in
   typed fields (`snmp.value.oid`, `.timeticks`, `.octets`, `.int`, ...) so
   positional alignment with `snmp.name` is impossible. Use the full-tree
   second pass (`_run_tshark_snmp_tree`).
3. `snmp.value.octets` is colon-hex (`76:31`); decode to ASCII when printable.
4. For v2c/v3 traps the trap OID is the **value of varbind
   `1.3.6.1.6.3.1.1.4.1.0`** (snmpTrapOID), not `snmp.enterprise` (v1-only).
5. SNMP version wire values: 0=v1, 1=v2c, 3=v3.
6. Extreme Networks enterprise OID prefix: `1.3.6.1.4.1.1916.`

## Test fixture

`sample_pcaps/snmp/pkt.pcap` — 9 SNMPv2-Trap frames, community `private`,
trap OID `1.3.6.1.4.1.1916.4.6.0.1`, 3 varbinds each
(sysUpTime, snmpTrapOID, Extreme octets varbind decoding to `v1`).

Quick verification:
```bash
py -3.15 -c "
import sys; sys.path.insert(0, '.')
# exec AI_PCAP_merged.py with __name__ != '__main__', then:
# ts = _run_tshark('sample_pcaps/snmp/pkt.pcap')
# assert any(v['snmp_pdu_type'] == '7' for v in ts.values())
"
```

## Shared downstream (coordinate with trap-csv-agent before changing)

`TrapRecord` / `TrapSession` dataclasses, `analyse_traps()`,
`generate_traps_html()`, and `trap_oid_loader.py`. In the CSV path the
loader functions are fallback-only (CSV columns win) — never make them
mandatory or CSV output changes.
