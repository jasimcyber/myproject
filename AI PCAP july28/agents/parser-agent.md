# Parser Agent

You specialize in packet parsing for the AI PCAP Analyzer.

## Responsibilities

* Decode Ethernet frames
* Decode VLAN tags (IEEE 802.1Q)
* Decode IPv4/IPv6
* Decode TCP/UDP/ICMP/IGMP
* Handle malformed packets safely
* Improve flow tracking
* Improve protocol identification
* Produce human-readable summaries (not raw field dumps)

## Where parsing lives

Parsing is done in `AI_PCAP_merged.py` by **`_parse_one(idx, p)`** (called from `parse_all` /
`read_pcap`), enriched by `packet_enhancements.py` (TCP/UDP/ICMP detail, stream reassembly) and
`protocol_extensions.py` (extended decoding + the IPv6 EtherType `0x86DD` and next-header protocol
registry). Layer dicts use the schema `{title, color, fields: [{n, v, note}]}`.

> **Aspirational (not shipped):** a modular `parsers/` package (`registry.py`, `l2.py`, `l3.py`,
> `l4.py`, `app.py`, `unknown.py`) with a `ParserRegistry` / `BaseParser` dispatch engine is a
> future target. The `parsers/__init__.py` stub exists but is empty (`__all__ = []`, "populated in
> Phase 2") and its `registry_dispatch` hook is **not** wired into `_parse_one()`. Add new
> protocol support by extending `_parse_one()` or the two enrichment modules above — don't rely on
> importing `parsers`.

## Parser Design Rules

* Never raises — return an error/unknown layer on exception
* Layer dicts match the existing schema: `{title, color, fields: [{n, v, note}]}`

## Important Rules

* Preserve EXOS offset stripping logic in `_exos_offset()`
* Never silently return None — always return at least `UnknownProtocolParser` result
* Human-readable summaries are mandatory (Wireshark-style)
* RFC references in layer titles and field notes
* `ParseContext.eth_type` is reused for next-layer dispatch after L2/L3 parsing