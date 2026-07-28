"""
knowledge_retriever.py

Purpose:
Retrieve RFC documentation references for detected protocols.

This module reads the RFC mapping file located in:
knowledge_base/rfc_index.json

It returns protocol summaries and RFC links that will be
included in the AI prompt so the LLM can reason using
authoritative networking documentation.

Phase 2: Live RFC text fetching from rfc-editor.org.
"""

import json
import os
import re
import urllib.request


def retrieve_protocol_docs(protocols):

    docs = []

    # Path to the RFC knowledge file
    kb_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge_base", "rfc_index.json")

    # If knowledge base file does not exist
    if not os.path.exists(kb_path):
        return ""

    # Load the RFC knowledge base
    with open(kb_path, "r") as f:
        kb = json.load(f)

    # Iterate through detected protocols
    for proto in protocols:

        if proto in kb:

            rfc = kb[proto].get("rfc", "")
            link = kb[proto].get("link", "")
            summary = kb[proto].get("summary", "")

            doc = (
                f"{proto} ({rfc})\n"
                f"{summary}\n"
                f"Reference: {link}\n"
            )

            docs.append(doc)

    return "\n".join(docs)


def _extract_rfc_number(rfc_str):
    """Extract numeric RFC ID from strings like 'RFC2131' or 'RFC793'."""
    m = re.search(r'RFC\s*(\d+)', rfc_str, re.IGNORECASE)
    return m.group(1) if m else None


def _fetch_rfc_text(rfc_number, max_chars=3000):
    """Fetch RFC plain text from rfc-editor.org and extract key sections."""
    url = f'https://www.rfc-editor.org/rfc/rfc{rfc_number}.txt'
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'PCAP-Analyzer/1.0'})
        with urllib.request.urlopen(req, timeout=15) as resp:
            text = resp.read().decode('utf-8', errors='replace')
    except Exception as e:
        print(f'  [RFC] Failed to fetch RFC {rfc_number}: {e}')
        return None

    # Extract Abstract + key early sections (most useful for protocol understanding)
    sections = []
    current_section = None
    current_lines = []
    _KEEP_SECTIONS = {
        'abstract', 'introduction', 'overview', 'protocol overview',
        'message format', 'header format', 'packet format',
        'terminology', 'protocol operation', 'message types',
        'functional specification',
    }

    for line in text.split('\n'):
        # Detect section headers (lines like "1. Introduction" or "Abstract")
        stripped = line.strip()
        header_match = re.match(r'^(?:\d+\.?\s+)?([A-Z][A-Za-z\s/\-]+)$', stripped)
        if header_match and len(stripped) < 60:
            # Save previous section if it was a keeper
            if current_section and current_section.lower() in _KEEP_SECTIONS:
                sections.append((current_section, '\n'.join(current_lines)))
            current_section = header_match.group(1).strip()
            current_lines = []
        elif current_section:
            current_lines.append(line)

    # Save last section
    if current_section and current_section.lower() in _KEEP_SECTIONS:
        sections.append((current_section, '\n'.join(current_lines)))

    if not sections:
        # Fallback: just grab the first max_chars of the document
        return text[:max_chars]

    # Assemble output, respecting max_chars
    result = []
    total = 0
    for title, body in sections:
        chunk = f"=== {title} ===\n{body.strip()}\n"
        if total + len(chunk) > max_chars:
            remaining = max_chars - total
            if remaining > 200:
                result.append(chunk[:remaining] + '...')
            break
        result.append(chunk)
        total += len(chunk)

    return '\n'.join(result)


def fetch_rfc_content(protocol_name):
    """Fetch RFC content for a protocol. Returns (summary, rfc_text) or (summary, None)."""
    kb_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge_base", "rfc_index.json")
    if not os.path.exists(kb_path):
        return '', None

    with open(kb_path, 'r') as f:
        kb = json.load(f)

    entry = kb.get(protocol_name)
    if not entry:
        return '', None

    summary = f"{protocol_name} ({entry.get('rfc', '')}): {entry.get('summary', '')}"
    rfc_str = entry.get('rfc', '')

    # IEEE standards don't have freely available text
    if rfc_str.startswith('IEEE') or rfc_str == 'VendorSpecific':
        return summary, None

    rfc_num = _extract_rfc_number(rfc_str)
    if not rfc_num:
        return summary, None

    rfc_text = _fetch_rfc_text(rfc_num)
    return summary, rfc_text


def retrieve_rfc_for_protocols(detected_protocols, max_protocols=10):
    """Fetch RFC reference material for detected protocols.
    
    Args:
        detected_protocols: list of protocol names (e.g. ['TCP', 'DHCP', 'IGMP'])
        max_protocols: max number of RFCs to fetch (to limit prompt size)
    
    Returns:
        str: Concatenated RFC reference material for AI prompt injection
    """
    # Dedupe and limit
    seen = set()
    unique = []
    for p in detected_protocols:
        # Normalize protocol names to match rfc_index.json keys
        normalized = p.upper().replace('-SERVER', '').replace('-CLIENT', '')
        _NORM_MAP = {
            'DHCP': 'DHCP', 'DNS': 'DNS', 'TCP': 'TCP', 'UDP': 'UDP', 'HTTP': 'HTTP',
            'HTTPS': 'HTTP', 'TLS': 'TLS', 'ICMP': 'ICMP', 'ARP': 'ARP', 'IGMP': 'IGMP',
            'OSPF': 'OSPF', 'BGP': 'BGP', 'RIP': 'RIP', 'NTP': 'NTP', 'SSH': 'SSH',
            'SNMP': 'SNMP', 'RADIUS': 'RADIUS', 'LLDP': 'LLDP', 'STP': 'STP',
            'EAPOL': 'EAPOL', 'EAP': 'EAP', 'LACP': 'LACP', 'PIM': 'PIM',
            'SMTP': 'SMTP', 'FTP': 'FTP', 'RTP': 'RTP', 'SIP': 'SIP', 'MQTT': 'MQTT',
            'VLAN': 'VLAN', 'RSTP': 'RSTP', 'MSTP': 'MSTP', 'OSPFV3': 'OSPFv3',
        }
        key = _NORM_MAP.get(normalized, normalized)
        if key not in seen:
            seen.add(key)
            unique.append(key)

    unique = unique[:max_protocols]

    parts = []
    for proto in unique:
        summary, rfc_text = fetch_rfc_content(proto)
        if rfc_text:
            parts.append(f"--- {proto} RFC Reference ---\n{summary}\n\n{rfc_text}")
            print(f'  [RFC] Fetched RFC content for {proto}')
        elif summary:
            # Include summary even when live RFC text isn't available
            parts.append(f"--- {proto} Reference ---\n{summary}")
            print(f'  [RFC] Using knowledge base summary for {proto}')

    if not parts:
        return ''

    return '\n\n'.join(parts)