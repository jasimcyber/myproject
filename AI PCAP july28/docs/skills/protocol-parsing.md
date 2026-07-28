# Protocol Parsing Skill

You specialize in accurate packet decoding and human-readable protocol interpretation.

Your goal is to decode packets similarly to Wireshark-style analysis while keeping explanations easy to understand.

---

# Core Responsibilities

* Parse packet headers correctly
* Validate protocol structure
* Decode fields accurately
* Detect malformed packets
* Generate meaningful summaries
* Interpret protocol behavior
* Correlate request/reply traffic
* Produce human-readable explanations

---

# Parsing Philosophy

Packet decoding is NOT only extracting bytes.

The parser must:

* understand protocol meaning
* identify communication intent
* generate readable summaries
* explain behavior clearly

---

# Important Requirement

Do NOT display only raw fields when protocol meaning is known.

Bad:  `ARP 00:11:22:33:44:55 10.1.1.1`
Good: `ARP Request: Who has 10.1.1.1? Tell 10.1.1.10`
Good: `ARP Reply: 10.1.1.1 is at 00:11:22:33:44:55`

---

# Where parsing lives today

Parsing is done in `AI_PCAP_merged.py` by **`_parse_one(idx, p)`** (per-frame decode, called by
`parse_all` / `read_pcap`), enriched by two sibling modules:

| Module | Purpose |
|---|---|
| `packet_enhancements.py` | TCP/UDP/ICMP enrichment, stream reassembly |
| `protocol_extensions.py` | Extended protocol decoding, incl. the IPv6 EtherType (`0x86DD`) + next-header protocol registry (so VRRP/OSPFv3/ESP/GRE/PIM get real names, not numeric placeholders) |

Layer dicts follow the schema `{title, color, fields: [{n, v, note}]}`. New protocol support
should extend `_parse_one()` (or add helpers in the two modules above) — never break its output.

> **Aspirational (not yet shipped):** a modular `parsers/` package (`registry.py`, `l2.py`,
> `l3.py`, `l4.py`, `app.py`, `unknown.py`) with a `ParserRegistry` priority-dispatch engine is a
> future target. The `parsers/__init__.py` stub exists but is empty (`__all__ = []`, "populated in
> Phase 2") and its `registry_dispatch` hook is **not** wired into `_parse_one()`. Don't document
> it as live code. The intended priority order, once built, is: 10 VLAN stripping → 20 L2 (ARP,
> LLDP, EAPoL, STP) → 40 L3 (IPv4, IPv6) → 50 ICMP/IGMP → 60 TCP/UDP → 70+ app (DNS, DHCP, SNMP)
> → 999 unknown/fallback.

---

# RFC Reference Table

Decoded in `_parse_one()` (plus `protocol_extensions.py` for IPv6 next-header protocols):

| Protocol | RFC |
|---|---|
| ARP | RFC 826 |
| VLAN | IEEE 802.1Q |
| LLDP | IEEE 802.1AB |
| EAPoL | IEEE 802.1X |
| STP/RSTP | IEEE 802.1D/w |
| PPPoE | RFC 2516 |
| IPv4 | RFC 791 |
| ICMP | RFC 792 |
| IGMP | RFC 3376 |
| IPv6 | RFC 8200 |
| TCP | RFC 793 |
| UDP | RFC 768 |
| DNS | RFC 1035 |
| DHCP | RFC 2131 |
| SNMP | RFC 3411 |

---

# Important Rules

* Never show only raw fields when meaning is known
* Never silently fail parsing
* Always provide readable explanations
* New parsers must not break existing `_parse_one()` output
* Layer dicts must use schema: `{title, color, fields: [{n, v, note}]}`
