"""
snmp_trap_analyzer.py — SNMP Trap analysis engine and HTML generator.

Consumes enriched packet dicts from AI_PCAP.py's pipeline (tshark-enriched).
Produces:
  - TrapRecord / TrapSession dataclasses
  - analyse_traps(session) → stats dict
  - generate_traps_html(trap_analysis) → self-contained HTML string
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional

try:
    from trap_oid_loader import (resolve_oid, resolve_trap_name, get_vendor, get_severity, GENERIC_TRAP_NAMES,
                                  decode_mau_status, decode_config_source,
                                  is_config_change_oid, is_stack_oid, is_cpu_oid, is_secure_version)
except ImportError:
    def resolve_oid(oid): return ''
    def resolve_trap_name(oid): return ''
    def get_vendor(oid): return 'Unknown'
    def get_severity(oid, generic_type=''): return 'Low'
    def decode_mau_status(v): return v
    def decode_config_source(v): return v
    def is_config_change_oid(o): return False
    def is_stack_oid(o): return False
    def is_cpu_oid(o): return False
    def is_secure_version(v): return v in ('v3','3')
    GENERIC_TRAP_NAMES = {'0':'coldStart','1':'warmStart','2':'linkDown','3':'linkUp',
                          '4':'authenticationFailure','5':'egpNeighborLoss','6':'enterpriseSpecific'}

PDU_TYPE_NAMES = {
    '0': 'GetRequest', '1': 'GetNextRequest', '2': 'GetResponse',
    '3': 'SetRequest',  '4': 'Trap-v1',        '5': 'GetBulkRequest',
    '6': 'InformRequest','7': 'Trap-v2',        '8': 'Report',
}

SNMP_VERSION_NAMES = {'0': 'v1', '1': 'v2c', '3': 'v3'}

# ── MIB Knowledge Base loader (Option A: pre-baked context for AI) ───────────
import os as _os
from pathlib import Path as _Path

_MIB_DESCRIPTIONS: dict = {}   # name → {desc, objects, mib_module}
_MIB_LOADED = False

def _load_mib_kb():
    """Parse NOTIFICATION-TYPE and key OBJECT-TYPE definitions from the MIB file.
    Also loads trap-descriptions.properties as fallback descriptions.
    Cached: runs once on first call."""
    global _MIB_DESCRIPTIONS, _MIB_LOADED
    if _MIB_LOADED:
        return
    _MIB_LOADED = True
    kb_dir = _Path(__file__).parent / 'knowledge_base'

    # 1) Parse NOTIFICATION-TYPE blocks from every MIB file in knowledge_base/.
    #    Drop any vendor MIB (.mib, .my, or *MIB*.txt) there to teach the tool
    #    new trap definitions — no code change needed.
    _mib_files = []
    if kb_dir.is_dir():
        for _pat in ('*.mib', '*.my', '*MIB*.txt', '*mib*.txt'):
            _mib_files.extend(kb_dir.glob(_pat))
    for mib_file in sorted(set(_mib_files)):
        try:
            text = mib_file.read_text(encoding='utf-8', errors='replace')
            # Match: name NOTIFICATION-TYPE ... ::= { parent N }
            pat = re.compile(
                r'(\S+)\s+NOTIFICATION-TYPE\b(.*?)::=\s*\{[^}]+\}',
                re.DOTALL)
            obj_pat = re.compile(r'OBJECTS\s*\{([^}]+)\}', re.DOTALL)
            desc_pat = re.compile(r'DESCRIPTION\s*\n\s*"(.*?)"', re.DOTALL)
            for m in pat.finditer(text):
                name = m.group(1).strip()
                # Skip false matches from IMPORTS lines
                if ',' in name or ' ' in name or len(name) > 80:
                    continue
                body = m.group(2)
                objects = []
                om = obj_pat.search(body)
                if om:
                    objects = [o.strip() for o in om.group(1).split(',') if o.strip()]
                desc = ''
                dm = desc_pat.search(body)
                if dm:
                    desc = ' '.join(dm.group(1).split())  # normalize whitespace
                _MIB_DESCRIPTIONS[name.lower()] = {
                    'name': name,
                    'desc': desc,
                    'objects': objects,
                    'type': 'NOTIFICATION-TYPE',
                }
            # Also parse OBJECT-TYPE definitions referenced by notifications
            referenced = set()
            for entry in _MIB_DESCRIPTIONS.values():
                for obj in entry.get('objects', []):
                    referenced.add(obj.lower())
            if referenced:
                ot_pat = re.compile(
                    r'(\S+)\s+OBJECT-TYPE\b(.*?)::=\s*\{[^}]+\}',
                    re.DOTALL)
                for m in ot_pat.finditer(text):
                    oname = m.group(1).strip()
                    if oname.lower() not in referenced:
                        continue
                    if ',' in oname or ' ' in oname or len(oname) > 80:
                        continue
                    body = m.group(2)
                    desc = ''
                    dm = desc_pat.search(body)
                    if dm:
                        desc = ' '.join(dm.group(1).split())
                    syn_m = re.search(r'SYNTAX\s+(\S+)', body)
                    syntax = syn_m.group(1) if syn_m else ''
                    _MIB_DESCRIPTIONS[oname.lower()] = {
                        'name': oname,
                        'desc': desc,
                        'syntax': syntax,
                        'type': 'OBJECT-TYPE',
                    }
            print(f'  [MIB-KB] Loaded {len(_MIB_DESCRIPTIONS)} definitions from {mib_file.name}')
        except Exception as e:
            print(f'  [MIB-KB] Warning: could not parse {mib_file}: {e}')

    # 2) Load every *.properties file in knowledge_base/ (OID→one-liner)
    #    e.g. trap-descriptions.properties (manual) and auto-generated files
    #    like extreme-traps-32.1.properties.
    for props_file in sorted(kb_dir.glob('*.properties')) if kb_dir.is_dir() else []:
        try:
            props_count = 0
            for line in props_file.read_text(encoding='utf-8', errors='replace').splitlines():
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                oid, desc = line.split('=', 1)
                oid = oid.strip()
                desc = desc.strip()
                # Store under OID key (won't overwrite MIB name-based entries)
                key = f'oid:{oid}'
                if key not in _MIB_DESCRIPTIONS:
                    _MIB_DESCRIPTIONS[key] = {
                        'name': oid, 'desc': desc, 'type': 'properties',
                    }
                    props_count += 1
            print(f'  [MIB-KB] Loaded {props_count} OID descriptions from {props_file.name}')
        except Exception as e:
            print(f'  [MIB-KB] Warning: could not parse {props_file}: {e}')


def get_mib_context_for_traps(session) -> str:
    """Build a compact MIB knowledge context string for the detected trap types.
    Returns a string suitable for injecting into the AI prompt."""
    _load_mib_kb()
    if not _MIB_DESCRIPTIONS:
        return ''

    # Collect unique trap type names and enterprise OIDs from the session
    trap_names = set()
    enterprise_oids = set()
    for t in session.traps:
        if t.pdu_type and t.pdu_type.lower() != 'enterprisespecific':
            trap_names.add(t.pdu_type.lower())
        if t.enterprise:
            enterprise_oids.add(t.enterprise)

    # Look up descriptions for each trap name
    context_lines = []
    seen = set()
    for name in sorted(trap_names):
        entry = _MIB_DESCRIPTIONS.get(name)
        if entry and entry['name'] not in seen:
            seen.add(entry['name'])
            line = f'- {entry["name"]}'
            if entry.get('objects'):
                line += f' (varbinds: {", ".join(entry["objects"])})'
            if entry.get('desc'):
                # Truncate long descriptions
                desc = entry['desc'][:200]
                if len(entry['desc']) > 200:
                    desc += '...'
                line += f': {desc}'
            context_lines.append(line)
            # Also add varbind object descriptions
            for obj in entry.get('objects', []):
                obj_entry = _MIB_DESCRIPTIONS.get(obj.lower())
                if obj_entry and obj_entry['name'] not in seen:
                    seen.add(obj_entry['name'])
                    odesc = obj_entry.get('desc', '')[:150]
                    syn = obj_entry.get('syntax', '')
                    oinfo = f'  - {obj_entry["name"]}'
                    if syn:
                        oinfo += f' ({syn})'
                    if odesc:
                        oinfo += f': {odesc}'
                    context_lines.append(oinfo)

    # Fallback: check enterprise OIDs against properties file
    for oid in sorted(enterprise_oids):
        key = f'oid:{oid}'
        entry = _MIB_DESCRIPTIONS.get(key)
        if entry and entry['name'] not in seen:
            seen.add(entry['name'])
            desc = entry['desc'][:200]
            context_lines.append(f'- OID {entry["name"]}: {desc}')

    if not context_lines:
        return ''

    # Cap total context to ~2000 chars to stay within token budget
    result = []
    total_len = 0
    for line in context_lines:
        if total_len + len(line) > 2000:
            result.append('  ... (additional definitions truncated)')
            break
        result.append(line)
        total_len += len(line)

    return 'MIB Knowledge Base (trap definitions from Extreme MIBs):\\n' + '\\n'.join(result)

SEV_BADGE = {
    'Critical': ('background:#ef4444;color:#fff',  '🔴'),
    'Warning':  ('background:#f59e0b;color:#000',  '🟡'),
    'Info':     ('background:#3b82f6;color:#fff',  '🔵'),
    'Low':      ('background:#E2E8F0;color:#475569','⚪'),
}


# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class TrapRecord:
    frame_id:     int
    timestamp:    float
    src_ip:       str
    dst_ip:       str
    version:      str          # v1 / v2c / v3
    community:    str
    pdu_type:     str          # Trap-v1 / Trap-v2 / InformRequest / etc.
    enterprise:   str          # enterprise OID string
    generic_type: str          # 0-6 for v1 standard traps, '' for v2
    specific_code: str         # enterprise-specific trap code
    description:  str          # resolved from OID DB
    vendor:       str
    severity:     str
    tshark_info:  str          # raw tshark Info column
    varbinds:     List[tuple]  # [(oid_name, value), ...] parsed by tshark
    port_name:    str          # extracted ifName/ifDescr from varbinds (e.g. '2:1', 'S28+CR4_3m')
    is_config_change: bool     # True for config save/change traps
    is_stack_event:   bool     # True for stacking OIDs
    is_cpu_event:     bool     # True for CPU utilization traps
    trap_name:    str = ''     # short MIB name (e.g. 'extremeFanfailed'), '' if unknown


@dataclass
class TrapSession:
    traps:          List[TrapRecord] = field(default_factory=list)
    agents:         Dict[str, int]   = field(default_factory=dict)  # ip → count
    managers:       Dict[str, int]   = field(default_factory=dict)  # ip → count
    communities:    Dict[str, int]   = field(default_factory=dict)  # str → count
    type_counts:    Dict[str, int]   = field(default_factory=dict)  # generic name → count
    vendor_counts:  Dict[str, int]   = field(default_factory=dict)  # vendor → count
    sev_counts:     Dict[str, int]   = field(default_factory=dict)  # sev → count
    pdu_counts:     Dict[str, int]   = field(default_factory=dict)  # pdu_type → count


# ── Parsing ──────────────────────────────────────────────────────────────────

# OID fragments that indicate an interface/port name varbind
_IFNAME_OID_FRAGMENTS = ('ifDescr', 'ifName', 'ifAlias',
                          '1.3.6.1.2.1.31.1.1.1.1',   # ifName MIB-II
                          '1.3.6.1.4.1.1916.1.4.13.1.1.1')  # extremePortName

# OID fragments that carry config-change source
_CFGSRC_OID_FRAGMENTS = ('extremeLastChangeConfigSource', 'extremeLastSaveConfigSource',
                          '1.3.6.1.4.1.1916.1.42.10.1.4', '1.3.6.1.4.1.1916.1.42.10.1.8')


def _extract_port_name(varbinds: list) -> str:
    """Return the first port/interface name found in varbinds, '' otherwise."""
    for oid, val in varbinds:
        if any(frag in oid for frag in _IFNAME_OID_FRAGMENTS):
            v = str(val).strip()
            # Accept slot:port format, cable name (S28+CR4_3m), plain ifDescr, …
            if v and v not in ('', '0', 'None'):
                return v
    return ''


def _extract_config_source(varbinds: list) -> str:
    """Return the decoded config source string from varbinds, '' if not present."""
    for oid, val in varbinds:
        if any(frag in oid for frag in _CFGSRC_OID_FRAGMENTS):
            try:
                from trap_oid_loader import decode_config_source
                return decode_config_source(str(val))
            except Exception:
                return str(val)
    return ''


def _extract_mau_status(varbinds: list) -> str:
    """Return MAU operational status from varbinds, '' if not present."""
    for oid, val in varbinds:
        if 'mauStatus' in oid or '1.3.6.1.2.1.26' in oid:
            try:
                from trap_oid_loader import decode_mau_status
                return decode_mau_status(str(val))
            except Exception:
                return str(val)
    return ''


def _build_short_varbind_summary(varbinds: list) -> str:
    """Return a one-line human-readable summary of the most interesting varbinds."""
    parts = []
    skip_frags = ('sysUpTime', '1.3.6.1.6.3.1.1.4.1', '1.3.6.1.6.3.1.1.4.3')
    for oid, val in varbinds[:6]:
        if any(f in oid for f in skip_frags):
            continue
        # Use the last component of a dotted OID as a short name
        short_oid = oid.split('.')[-1] if '.' in oid else oid
        parts.append(f'{short_oid}={val}')
    return '  '.join(parts[:4])


# ── PCAP trap parser (tshark-based) ─────────────────────────────────────────

def _find_tshark():
    """Locate tshark binary."""
    import shutil
    candidates = [
        shutil.which('tshark'),
        r'C:\Program Files\Wireshark\tshark.exe',
        r'C:\Program Files (x86)\Wireshark\tshark.exe',
        '/usr/bin/tshark', '/usr/local/bin/tshark', '/opt/homebrew/bin/tshark',
    ]
    for c in candidates:
        if c and _os.path.isfile(c):
            return c
    return None


def _extract_varbinds_from_tree(vb_tree: dict) -> list:
    """Extract (oid_name, value_str) pairs from tshark's variable_bindings_tree.

    Each key in the tree is like '1.3.6.1.2.1.2.1.0: 33' and the value is a dict
    with 'snmp.name' and one of 'snmp.value.int', 'snmp.value.string',
    'snmp.value.oid', 'snmp.value.counter', 'snmp.value.gauge', 'snmp.value.timeticks', etc.
    """
    result = []
    if not isinstance(vb_tree, dict):
        return result
    for _key, vb in vb_tree.items():
        if not isinstance(vb, dict):
            continue
        oid_name = vb.get('snmp.name', '')
        # Find value — try all known tshark value types
        val = ''
        for vk in ('snmp.value.string', 'snmp.value.int', 'snmp.value.oid',
                    'snmp.value.counter', 'snmp.value.gauge',
                    'snmp.value.timeticks', 'snmp.value.ipaddress',
                    'snmp.value.counter64', 'snmp.value.opaque',
                    'snmp.value.octets', 'snmp.value.bits'):
            if vk in vb:
                val = str(vb[vk])
                break
        if not val:
            # Fallback: grab any key that looks like a value
            for vk, vv in vb.items():
                if vk.startswith('snmp.value'):
                    val = str(vv)
                    break
        result.append((oid_name, val))
    return result


def parse_trap_pcap(pcap_path: str) -> TrapSession:
    """Parse SNMP trap packets directly from a PCAP/PCAPNG file using tshark.

    Uses full JSON dissection (``tshark -T json``, no ``-e`` flags) so that the
    field names are always valid regardless of tshark version.  The nested
    ``snmp.data_tree`` / ``snmp.trap_element`` structure is walked to extract
    enterprise OID, generic/specific types, community, version, and varbinds.

    Returns a TrapSession identical in shape to parse_trap_csv().
    """
    import subprocess, json as _json

    tshark = _find_tshark()
    if not tshark:
        print('  [parse_trap_pcap] tshark not found – cannot parse PCAP traps')
        return TrapSession()

    # Full JSON dissection with SNMP display filter (no -e flags)
    cmd = [tshark, '-r', pcap_path, '-Y', 'snmp', '-T', 'json']

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except FileNotFoundError:
        print('  [parse_trap_pcap] tshark binary not executable')
        return TrapSession()
    except subprocess.TimeoutExpired:
        print('  [parse_trap_pcap] tshark timed out (>180s)')
        return TrapSession()

    if result.returncode != 0:
        stderr = result.stderr.strip()
        if stderr:
            print(f'  [parse_trap_pcap] tshark error: {stderr[:200]}')
        return TrapSession()

    try:
        raw_json = _json.loads(result.stdout)
    except _json.JSONDecodeError:
        print('  [parse_trap_pcap] failed to parse tshark JSON output')
        return TrapSession()

    session = TrapSession()

    for pkt in raw_json:
        layers = pkt.get('_source', {}).get('layers', {})
        frame  = layers.get('frame', {})
        ip_l   = layers.get('ip', {})
        snmp   = layers.get('snmp', {})
        if not snmp or not isinstance(snmp, dict):
            continue

        # PDU type: snmp.data holds the numeric PDU type (4=Trap-v1, 7=Trap-v2)
        pdu_raw = str(snmp.get('snmp.data', ''))
        # Only process traps (pdu 4=Trap-v1, 7=SNMPv2-Trap)
        if pdu_raw not in ('4', '7'):
            continue

        frame_id   = int(frame.get('frame.number', '0'))
        ts_epoch   = float(frame.get('frame.time_epoch', '0'))
        src_ip     = ip_l.get('ip.src', '?')
        dst_ip     = ip_l.get('ip.dst', '?')
        version_raw = str(snmp.get('snmp.version', ''))
        community  = snmp.get('snmp.community', '')

        pdu_name     = PDU_TYPE_NAMES.get(pdu_raw, pdu_raw)
        version_name = SNMP_VERSION_NAMES.get(version_raw, version_raw or 'v2c')

        # Navigate nested tree: snmp → snmp.data_tree → snmp.trap_element (v1)
        # or snmp.data_tree → snmpV2_trap_element (v2c)
        data_tree = snmp.get('snmp.data_tree', {})
        if not isinstance(data_tree, dict):
            data_tree = {}

        # v1 traps: snmp.trap_element
        trap_el = data_tree.get('snmp.trap_element', {})
        if not isinstance(trap_el, dict):
            trap_el = {}
        # v2c traps: look for any key containing a dict with trap fields
        if not trap_el:
            for tk, tv in data_tree.items():
                if isinstance(tv, dict) and ('snmp.enterprise' in tv or
                    'snmp.variable_bindings_tree' in tv):
                    trap_el = tv
                    break

        enterprise = trap_el.get('snmp.enterprise', '')
        generic    = str(trap_el.get('snmp.generic_trap', ''))
        specific   = str(trap_el.get('snmp.specific_trap', ''))

        # Varbinds from the nested tree
        vb_tree = trap_el.get('snmp.variable_bindings_tree', {})
        varbinds = _extract_varbinds_from_tree(vb_tree)

        # For v2c/v3: snmpTrapOID in varbinds
        if not enterprise:
            for vb_name, vb_val in varbinds:
                if '1.3.6.1.6.3.1.1.4.1' in vb_name and vb_val:
                    enterprise = vb_val.lstrip('.')
                    break

        # Standard trap OID lookup
        lookup_oid = enterprise or ''
        if generic in ('0', '1', '2', '3', '4', '5'):
            _std = {'0': '1.3.6.1.6.3.1.1.5.1', '1': '1.3.6.1.6.3.1.1.5.2',
                    '2': '1.3.6.1.6.3.1.1.5.3', '3': '1.3.6.1.6.3.1.1.5.4',
                    '4': '1.3.6.1.6.3.1.1.5.5', '5': '1.3.6.1.6.3.1.1.5.6'}
            lookup_oid = _std.get(generic, lookup_oid)

        # Build tshark_info from varbinds summary
        info_parts = [f'{vb[0].split(".")[-1]}={vb[1]}' for vb in varbinds[:4] if vb[1]]
        info = f'{pdu_name} enterprise={enterprise} ' + ' '.join(info_parts)

        desc = resolve_oid(lookup_oid)
        if not desc:
            desc = info or 'SNMP trap'
        tname    = resolve_trap_name(lookup_oid)
        vendor   = get_vendor(enterprise or lookup_oid)
        severity = get_severity(lookup_oid, generic)

        port_name   = _extract_port_name(varbinds)
        cfg_change  = is_config_change_oid(lookup_oid)
        stack_event = is_stack_oid(lookup_oid)
        cpu_event   = is_cpu_oid(lookup_oid)

        rec = TrapRecord(
            frame_id=frame_id,
            timestamp=ts_epoch,
            src_ip=src_ip, dst_ip=dst_ip,
            version=version_name,
            community=community or '',
            pdu_type=pdu_name,
            enterprise=enterprise or '',
            generic_type=generic,
            specific_code=specific,
            description=desc,
            vendor=vendor,
            severity=severity,
            tshark_info=info,
            varbinds=varbinds,
            port_name=port_name,
            is_config_change=cfg_change,
            is_stack_event=stack_event,
            is_cpu_event=cpu_event,
            trap_name=tname,
        )
        session.traps.append(rec)

        # Aggregations
        session.agents[src_ip]       = session.agents.get(src_ip, 0) + 1
        session.managers[dst_ip]     = session.managers.get(dst_ip, 0) + 1
        session.communities[community] = session.communities.get(community, 0) + 1
        gname = tname or GENERIC_TRAP_NAMES.get(generic, pdu_name)
        session.type_counts[gname]   = session.type_counts.get(gname, 0) + 1
        session.vendor_counts[vendor] = session.vendor_counts.get(vendor, 0) + 1
        session.sev_counts[severity] = session.sev_counts.get(severity, 0) + 1
        session.pdu_counts[pdu_name] = session.pdu_counts.get(pdu_name, 0) + 1

    print(f'  [parse_trap_pcap] Extracted {len(session.traps)} trap(s) from {_os.path.basename(pcap_path)}')
    return session


def parse_trap_packets(packets: list) -> TrapSession:
    """Build a TrapSession from the enriched packet dicts produced by AI_PCAP.py pipeline."""
    session = TrapSession()

    for p in packets:
        proto = p.get('proto', '')
        has_snmp = p.get('snmp_pdu_type') or 'snmp' in p.get('tshark_protocols', '')
        if proto not in ('SNMP', 'SNMP-Trap') and not has_snmp:
            continue

        pdu_raw   = str(p.get('snmp_pdu_type', ''))
        community = p.get('snmp_community', '')
        enterprise = p.get('snmp_enterprise', '')
        generic   = str(p.get('snmp_generic', ''))
        specific  = str(p.get('snmp_specific', ''))
        version_raw = str(p.get('snmp_version', ''))

        pdu_name     = PDU_TYPE_NAMES.get(pdu_raw, pdu_raw or 'Unknown')
        version_name = SNMP_VERSION_NAMES.get(version_raw, version_raw or 'v2c')

        varbinds = p.get('snmp_varbinds', [])  # [(oid_name, value), ...] from tshark

        # For v2c/v3 traps, snmpTrapOID is in varbinds at .1.3.6.1.6.3.1.1.4.1.0
        # tshark puts it in snmp.trap.enterprise already; if not, try varbinds
        if not enterprise:
            for vb_name, vb_val in varbinds:
                if '1.3.6.1.6.3.1.1.4.1' in vb_name and vb_val:
                    enterprise = vb_val.lstrip('.')
                    break

        # Determine the best OID for description lookup
        lookup_oid = enterprise or ''
        # For standard traps (generic 0-5), use the well-known OID
        if generic in ('0','1','2','3','4','5'):
            _std = {'0':'1.3.6.1.6.3.1.1.5.1','1':'1.3.6.1.6.3.1.1.5.2',
                    '2':'1.3.6.1.6.3.1.1.5.3','3':'1.3.6.1.6.3.1.1.5.4',
                    '4':'1.3.6.1.6.3.1.1.5.5','5':'1.3.6.1.6.3.1.1.5.6'}
            lookup_oid = _std.get(generic, lookup_oid)

        # Fall back to tshark info column if we have no enterprise OID
        tshark_info = p.get('tshark_info', '')

        desc     = resolve_oid(lookup_oid)
        if not desc:
            desc = tshark_info or 'SNMP trap'
        tname    = resolve_trap_name(lookup_oid)
        vendor   = get_vendor(enterprise or lookup_oid)
        severity = get_severity(lookup_oid, generic)

        port_name      = _extract_port_name(varbinds)
        cfg_change     = is_config_change_oid(lookup_oid)
        stack_event    = is_stack_oid(lookup_oid)
        cpu_event      = is_cpu_oid(lookup_oid)

        src_ip = p.get('src_ip', p.get('src_mac', '?'))
        dst_ip = p.get('dst_ip', p.get('dst_mac', '?'))

        rec = TrapRecord(
            frame_id=p.get('id', 0),
            timestamp=p.get('ts', 0.0),
            src_ip=src_ip,
            dst_ip=dst_ip,
            version=version_name,
            community=community or '',
            pdu_type=pdu_name,
            enterprise=enterprise or '',
            generic_type=generic,
            specific_code=specific,
            description=desc,
            vendor=vendor,
            severity=severity,
            tshark_info=tshark_info,
            varbinds=varbinds,
            port_name=port_name,
            is_config_change=cfg_change,
            is_stack_event=stack_event,
            is_cpu_event=cpu_event,
            trap_name=tname,
        )
        session.traps.append(rec)

        # Aggregations
        session.agents[src_ip]       = session.agents.get(src_ip, 0) + 1
        session.managers[dst_ip]     = session.managers.get(dst_ip, 0) + 1
        session.communities[community] = session.communities.get(community, 0) + 1
        gname = tname or GENERIC_TRAP_NAMES.get(generic, pdu_name)
        session.type_counts[gname]   = session.type_counts.get(gname, 0) + 1
        session.vendor_counts[vendor] = session.vendor_counts.get(vendor, 0) + 1
        session.sev_counts[severity] = session.sev_counts.get(severity, 0) + 1
        session.pdu_counts[pdu_name] = session.pdu_counts.get(pdu_name, 0) + 1

    return session


# ── Analysis ─────────────────────────────────────────────────────────────────

def analyse_traps(session: TrapSession) -> dict:
    """Produce a statistics + correlation dict ready for the HTML generator."""
    total = len(session.traps)
    if total == 0:
        return {'total': 0, 'session': session, 'security_events': [],
                'link_flaps': [], 'auth_storms': [], 'cfg_storms': [],
                'stack_events': [], 'risk_score': 0, 'insecure_agents': [],
                'v3_count': 0, 'weak_communities': []}

    # ── Link flap detection: linkDown + linkUp pairs within 30 s from same agent
    # Match by generic_type OR by event name patterns
    _LINK_DOWN_EVENTS = {'linkdown', 'ipv6ifstatechange', 'pimneighborloss',
                          'extremeedpneighborremoved', 'extrememlagpeerdown',
                          'extremebfd.2.0.2', 'msdpbackwardtransition'}
    _LINK_UP_EVENTS   = {'linkup', 'extremeedpneighboradded', 'extrememlagpeerup',
                          'extremebfd.2.0.1', 'msdpestablished', 'bgpm2established'}

    link_down_times: Dict[str, list] = {}   # ip → [(ts, pdu_type, enterprise, trap_ref)]
    link_up_times:   Dict[str, list] = {}
    for t in session.traps:
        evt = t.pdu_type.lower()
        rec = (t.timestamp, t.pdu_type, t.enterprise, t)
        if t.generic_type == '2' or evt in _LINK_DOWN_EVENTS:
            link_down_times.setdefault(t.src_ip, []).append(rec)
        elif t.generic_type == '3' or evt in _LINK_UP_EVENTS:
            link_up_times.setdefault(t.src_ip, []).append(rec)

    link_flaps = []
    for ip, downs in link_down_times.items():
        ups = link_up_times.get(ip, [])
        used_ups = set()
        for d_ts, d_name, d_oid, d_trap in sorted(downs, key=lambda x: x[0]):
            for idx, (u_ts, u_name, u_oid, u_trap) in enumerate(sorted(ups, key=lambda x: x[0])):
                if idx in used_ups:
                    continue
                delta = u_ts - d_ts
                # Accept up after down (normal) or down after up (reverse-chronological CSV)
                if 0 < abs(delta) < 30:
                    link_flaps.append({'agent': ip,
                                       'down_ts': min(d_ts, u_ts),
                                       'up_ts': max(d_ts, u_ts),
                                       'delta_s': round(abs(delta), 2),
                                       'down_name': d_name,
                                       'up_name': u_name,
                                       'down_oid': d_oid,
                                       'up_oid': u_oid,
                                       '_down_trap': d_trap,
                                       '_up_trap': u_trap})
                    used_ups.add(idx)
                    break

    # ── Auth failure storm: ≥3 authFailure traps from same agent within 60 s
    auth_times: Dict[str, list] = {}  # ip → [(ts, trap_ref)]
    for t in session.traps:
        if t.generic_type == '4':
            auth_times.setdefault(t.src_ip, []).append((t.timestamp, t))

    auth_storms = []
    for ip, recs in auth_times.items():
        recs_sorted = sorted(recs, key=lambda x: x[0])
        ts_sorted = [r[0] for r in recs_sorted]
        window: list = []
        for ts in ts_sorted:
            window = [w for w in window if ts - w <= 60]
            window.append(ts)
            if len(window) >= 3 and not any(s['agent'] == ip for s in auth_storms):
                auth_storms.append({'agent': ip, 'count': len(ts_sorted),
                                    'first_ts': ts_sorted[0], 'last_ts': ts_sorted[-1],
                                    '_trap': recs_sorted[0][1]})

    # ── Config-change storm: ≥5 config-save/change traps from same agent in 60 s
    # (Real Extreme EXOS scenario: 16 config saves in 60 s = automated change or attack)
    cfg_times: Dict[str, list] = {}  # ip → [(ts, trap_ref)]
    cfg_source_last: Dict[str, str] = {}
    for t in session.traps:
        if t.is_config_change:
            cfg_times.setdefault(t.src_ip, []).append((t.timestamp, t))
            # Track latest config source for this agent
            src = _extract_config_source(t.varbinds)
            if src:
                cfg_source_last[t.src_ip] = src

    cfg_storms = []
    for ip, recs in cfg_times.items():
        recs_sorted = sorted(recs, key=lambda x: x[0])
        ts_sorted = [r[0] for r in recs_sorted]
        window2: list = []
        peak = 0
        for ts in ts_sorted:
            window2 = [w for w in window2 if ts - w <= 60]
            window2.append(ts)
            if len(window2) > peak:
                peak = len(window2)
        total_cfg = len(ts_sorted)
        if peak >= 5 and not any(s['agent'] == ip for s in cfg_storms):
            cfg_storms.append({
                'agent':     ip,
                'count':     total_cfg,
                'peak_in_60s': peak,
                'first_ts':  ts_sorted[0],
                'last_ts':   ts_sorted[-1],
                'source':    cfg_source_last.get(ip, ''),
                '_trap':     recs_sorted[0][1],
            })

    # ── Stack events: list each individual stacking trap
    stack_events: list = []
    for t in session.traps:
        if t.is_stack_event:
            # Prefer event name if meaningful, else use short OID description
            if t.pdu_type and t.pdu_type.lower() != 'enterprisespecific':
                name = t.pdu_type
            elif t.description:
                # Take first phrase of description as name
                name = t.description.split(',')[0].split('.')[0].strip()[:40]
            else:
                name = t.enterprise
            stack_events.append({
                'agent':   t.src_ip,
                'name':    name,
                'oid':     t.enterprise,
                'desc':    t.description,
                'port':    t.port_name,
                'ts':      t.timestamp,
                '_trap':   t,
            })

    # ── CPU utilization events: extract process, slot, util%, threshold
    import re as _re_cpu
    _UTIL_PAT = _re_cpu.compile(r'[Uu]tilization[:\s]*(\d+\.?\d*)')
    _THRESH_PAT = _re_cpu.compile(r'[Tt]hreshold[:\s]*(\d+\.?\d*)')
    _SLOT_PAT = _re_cpu.compile(r'[Ss]lot[:\s]*(\d+)')
    _PROC_PAT = _re_cpu.compile(r'[Pp]rocess\s+name\s+(\S+)')

    def _cpu_util_from_text(text: str) -> float:
        """Extract CPU utilization percentage from description/info text."""
        m = _UTIL_PAT.search(text)
        return float(m.group(1)) if m else -1.0

    def _cpu_info_from_varbinds(vb: list) -> dict:
        """Extract slot/process/util/threshold from varbinds."""
        info: dict = {}
        for oid, val in vb:
            ol = oid.lower()
            vl = str(val).strip()
            # Strip SNMP type prefixes like "STRING: ", "INTEGER: "
            if ':' in vl:
                vl_num = vl.split(':', 1)[1].strip()
            else:
                vl_num = vl
            if 'currentutilization' in ol or 'cpuload' in ol:
                try: info['util'] = float(vl_num)
                except ValueError: pass
            elif 'threshold' in ol:
                try: info['threshold'] = float(vl_num)
                except ValueError: pass
            elif 'slotid' in ol or 'slotnumber' in ol:
                info['slot'] = vl_num
            elif 'processname' in ol:
                info['process'] = vl_num
        return info

    cpu_events: list = []
    for t in session.traps:
        if not t.is_cpu_event:
            continue
        # Try to extract from varbinds first, then from description
        info = _cpu_info_from_varbinds(t.varbinds)
        combined = t.description + ' ' + t.tshark_info
        util = info.get('util', _cpu_util_from_text(combined))
        threshold = info.get('threshold', -1.0)
        m_t = _THRESH_PAT.search(combined)
        if threshold < 0 and m_t:
            threshold = float(m_t.group(1))
        slot = info.get('slot', '')
        if not slot:
            m_s = _SLOT_PAT.search(combined)
            if m_s: slot = m_s.group(1)
        process = info.get('process', '')
        if not process:
            m_p = _PROC_PAT.search(combined)
            if m_p: process = m_p.group(1)
        # Determine if this is a "back to normal" event
        is_normal = 'normal' in t.pdu_type.lower() or 'normal' in t.description.lower() or \
                    'fallen below' in t.description.lower() or 'falling' in t.description.lower()
        # CPU severity classification by utilization %
        if util >= 0:
            if util >= 80:
                cpu_sev = 'Critical'
            elif util >= 50:
                cpu_sev = 'Warning'
            elif is_normal:
                cpu_sev = 'Normal'
            else:
                cpu_sev = 'Elevated'
        else:
            cpu_sev = 'Normal' if is_normal else t.severity

        name = t.pdu_type if t.pdu_type.lower() != 'enterprisespecific' else \
               t.description.split(',')[0].split('.')[0].strip()[:40] if t.description else t.enterprise
        cpu_events.append({
            'agent':     t.src_ip,
            'name':      name,
            'process':   process,
            'slot':      slot,
            'util':      round(util, 1) if util >= 0 else None,
            'threshold': round(threshold, 1) if threshold >= 0 else None,
            'cpu_sev':   cpu_sev,
            'is_normal': is_normal,
            'ts':        t.timestamp,
            '_trap':     t,
        })

    # ── SNMPv3 coverage
    v3_count = sum(1 for t in session.traps if is_secure_version(t.version))

    # ── Insecure agents: agents that sent ANY v1 or v2c trap
    insecure_agent_set: set = set()
    for t in session.traps:
        if not is_secure_version(t.version):
            insecure_agent_set.add(t.src_ip)
    insecure_agents = sorted(insecure_agent_set)

    # ── Security events list (all Critical)
    security_events = [t for t in session.traps if t.severity == 'Critical']

    # ── Risk score 0-100
    risk = 0
    risk += min(len(security_events) * 15, 40)
    risk += min(len(link_flaps) * 10, 20)
    risk += min(len(auth_storms) * 15, 30)
    risk += min(len(cfg_storms) * 8, 16)
    cpu_critical = sum(1 for c in cpu_events if c['cpu_sev'] == 'Critical')
    risk += min(cpu_critical * 5, 15)
    if '' in session.communities or 'public' in session.communities:
        risk += 10
    if insecure_agents and not v3_count:
        risk += 8
    risk = min(risk, 100)

    # ── Community string warning
    weak_communities = [c for c in session.communities if c in ('', 'public', 'private')]

    return {
        'total':            total,
        'session':          session,
        'security_events':  security_events,
        'link_flaps':       link_flaps,
        'auth_storms':      auth_storms,
        'cfg_storms':       cfg_storms,
        'stack_events':     stack_events,
        'cpu_events':       cpu_events,
        'risk_score':       risk,
        'insecure_agents':  insecure_agents,
        'v3_count':         v3_count,
        'weak_communities': weak_communities,
    }


# ── HTML Generator ────────────────────────────────────────────────────────────

# ── CSV / JSON Trap Import ────────────────────────────────────────────────────

def _parse_trap_json(json_path: str) -> TrapSession:
    """Parse a JSON trap file into a TrapSession.

    Accepts:
      - JSON array of trap objects with keys like time/IP/version/snmpTrapOID/varbinds
      - tshark -T json output (array of {_source:{layers:{...}}})
    """
    import json as _json
    import re as _re
    from datetime import datetime

    # utf-8-sig: Windows tools (Excel, PowerShell Out-File) emit a UTF-8 BOM.
    # Left on plain utf-8 the BOM survives into the text and json.loads fails.
    with open(json_path, encoding='utf-8-sig', errors='replace') as fh:
        raw = _json.load(fh)

    if isinstance(raw, dict):
        raw = [raw]  # wrap single object
    if not isinstance(raw, list):
        return TrapSession()

    _TIME_FMTS = [
        '%a %b %d %H:%M:%S %Z %Y', '%a %b %d %H:%M:%S %Y',
        '%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S',
        '%Y/%m/%d %H:%M:%S',
        '%d/%m/%Y %H:%M:%S', '%m/%d/%Y %H:%M:%S',
    ]

    _STD_OIDS = {
        '1.3.6.1.6.3.1.1.5.1': '0', '1.3.6.1.6.3.1.1.5.2': '1',
        '1.3.6.1.6.3.1.1.5.3': '2', '1.3.6.1.6.3.1.1.5.4': '3',
        '1.3.6.1.6.3.1.1.5.5': '4', '1.3.6.1.6.3.1.1.5.6': '5',
    }
    _VER_MAP = {'1': 'v1', '2': 'v2c', '3': 'v3',
                'v1': 'v1', 'v2c': 'v2c', 'v3': 'v3',
                'snmpv1': 'v1', 'snmpv2c': 'v2c', 'snmpv3': 'v3'}

    def _to_ts(s):
        if not s or not isinstance(s, str):
            return 0.0
        s = s.strip()
        # Strip timezone abbreviations Python can't parse (IST, CST, PST, etc.)
        s = _re.sub(r'\b[A-Z]{2,5}\b', '', s).strip()
        s = _re.sub(r'\s+', ' ', s)
        for fmt in _TIME_FMTS:
            try:
                return datetime.strptime(s, fmt).timestamp()
            except ValueError:
                pass
        return 0.0

    def _parse_vb_str(vb_str):
        """Parse 'OID: .xxx. Value: yyy; ...' format."""
        result = []
        for chunk in _re.split(r'\bOID:\s*', vb_str):
            chunk = chunk.strip()
            if not chunk:
                continue
            m = _re.search(r'^(.*?)\.\s*Value:\s*(.*?)(?:;\s*$|$)', chunk, _re.DOTALL)
            if m:
                oid = m.group(1).strip().rstrip('.')
                val = m.group(2).strip().rstrip(';').strip()
                if oid:
                    result.append((oid, val))
        return result

    def _normalise_obj(obj):
        """Normalise a JSON object to a flat dict with standard keys.
        Handles both plain CSV-like JSON and tshark -T json format."""
        # tshark format: {_source: {layers: {field.name: [value], ...}}}
        layers = None
        if '_source' in obj and isinstance(obj.get('_source'), dict):
            layers = obj['_source'].get('layers', {})
        elif 'layers' in obj and isinstance(obj.get('layers'), dict):
            layers = obj['layers']

        if layers:
            def _lv(key):
                v = layers.get(key, [''])
                return v[0] if isinstance(v, list) and v else (v if isinstance(v, str) else '')
            return {
                'time':        _lv('frame.time') or _lv('timestamp'),
                'ip':          _lv('ip.src'),
                'version':     _lv('snmp.version'),
                'snmptrapoid': _lv('snmp.trap.enterprise') or _lv('snmpTrapOID'),
                'varbinds':    '',  # varbinds need special handling
                'community':   _lv('snmp.community'),
                'pdu_type':    _lv('snmp.pdu_type'),
                '_vb_names':   layers.get('snmp.name', []),
                '_vb_values':  layers.get('snmp.value.string', []),
            }

        # Plain JSON object — normalise keys to lowercase
        flat = {}
        for k, v in obj.items():
            flat[k.strip().lower()] = v if isinstance(v, str) else str(v) if v is not None else ''
        return flat

    session = TrapSession()
    base_ts = None
    row_idx = 0

    for obj in raw:
        if not isinstance(obj, dict):
            continue
        row = _normalise_obj(obj)

        ip       = (row.get('ip') or row.get('source') or row.get('agent') or '').strip()
        version  = (row.get('version') or '2').strip()
        oid_raw  = (row.get('snmptrapoid') or row.get('trapoid') or row.get('oid') or '').strip()
        vb_raw   = row.get('varbinds') or row.get('variables') or ''
        time_str = row.get('time') or row.get('datetime') or row.get('date') or ''
        community = row.get('community') or ''

        # Build varbinds
        if row.get('_vb_names'):
            varbinds = list(zip(row['_vb_names'], row.get('_vb_values', [])))
        elif isinstance(vb_raw, str) and vb_raw:
            varbinds = _parse_vb_str(vb_raw)
        elif isinstance(vb_raw, list):
            varbinds = [(str(v.get('oid', '')), str(v.get('value', '')))
                        for v in vb_raw if isinstance(v, dict)]
        else:
            varbinds = []

        ts = _to_ts(time_str)
        if base_ts is None and ts:
            base_ts = ts
        rel_ts = (ts - base_ts) if (base_ts and ts) else float(row_idx)

        enterprise   = oid_raw.lstrip('.').rstrip('.')
        version_str  = _VER_MAP.get(version.lower(), version)
        desc         = resolve_oid(enterprise) if enterprise else ''
        tname        = resolve_trap_name(enterprise) if enterprise else ''
        vendor       = get_vendor(enterprise)
        generic_type = _STD_OIDS.get(enterprise, '6')
        severity     = get_severity(enterprise, generic_type if generic_type != '6' else '')
        pdu_type     = tname or GENERIC_TRAP_NAMES.get(generic_type, 'enterpriseSpecific')
        port_name    = _extract_port_name(varbinds)
        cfg_change   = is_config_change_oid(enterprise)
        stack_event  = is_stack_oid(enterprise)
        cpu_event    = is_cpu_oid(enterprise)

        t = TrapRecord(
            frame_id=row_idx, timestamp=rel_ts, src_ip=ip, dst_ip='',
            version=version_str, community=community,
            pdu_type=pdu_type, enterprise=enterprise,
            generic_type=generic_type, specific_code='',
            description=desc, vendor=vendor, severity=severity,
            tshark_info='', varbinds=varbinds,
            port_name=port_name, is_config_change=cfg_change,
            is_stack_event=stack_event,
            is_cpu_event=cpu_event,
            trap_name=tname,
        )

        session.traps.append(t)
        session.agents[ip] = session.agents.get(ip, 0) + 1
        session.sev_counts[severity] = session.sev_counts.get(severity, 0) + 1
        session.vendor_counts[vendor] = session.vendor_counts.get(vendor, 0) + 1
        session.type_counts[pdu_type] = session.type_counts.get(pdu_type, 0) + 1
        if community:
            session.communities[community] = session.communities.get(community, 0) + 1
        row_idx += 1

    return session


def parse_trap_csv(csv_path: str) -> TrapSession:
    """Parse a trap-manager export (CSV or JSON) into a TrapSession.

    Supports:
      - CSV with headers: time, IP, version, snmpTrapOID, varbinds
      - JSON array of objects with similar keys (auto-detected)
    Compatible with the Extreme Networks trap manager CSV export format.
    """
    import csv as _csv
    import re as _re
    import json as _json
    from datetime import datetime

    # ── Auto-detect JSON vs CSV ────────────────────────────────────────────
    # utf-8-sig so a Windows BOM doesn't hide the leading '[' / '{' below.
    with open(csv_path, encoding='utf-8-sig', errors='replace') as fh:
        raw_text = fh.read(4096)        # peek at start of file
    raw_stripped = raw_text.lstrip()
    if raw_stripped.startswith('[') or raw_stripped.startswith('{'):
        # Looks like JSON — try parsing the full file
        return _parse_trap_json(csv_path)

    _TIME_FMTS = [
        '%a %b %d %H:%M:%S %Z %Y',   # "Tue Jan 21 15:09:34 IST 2025"
        '%a %b %d %H:%M:%S %Y',       # without tz
        '%Y-%m-%d %H:%M:%S',
        '%Y/%m/%d %H:%M:%S',          # "2026/04/21 03:38:57" (Extreme trap mgr)
        '%d/%m/%Y %H:%M:%S',
        '%m/%d/%Y %H:%M:%S',
    ]

    def _to_ts(s: str) -> float:
        s = s.strip()
        # Strip timezone abbreviations Python can't parse (IST, CST, PST, etc.)
        s = _re.sub(r'\b[A-Z]{2,5}\b', '', s).strip()
        s = _re.sub(r'\s+', ' ', s)  # collapse double spaces
        for fmt in _TIME_FMTS:
            try:
                return datetime.strptime(s, fmt).timestamp()
            except ValueError:
                pass
        return 0.0

    def _parse_varbinds(vb_str: str) -> list:
        """Parse 'OID: .xxx. Value: yyy; OID: ...' into [(oid, value), ...]"""
        result = []
        for chunk in _re.split(r'\bOID:\s*', vb_str):
            chunk = chunk.strip()
            if not chunk:
                continue
            m = _re.search(r'^(.*?)\.\s*Value:\s*(.*?)(?:;\s*$|$)', chunk, _re.DOTALL)
            if m:
                oid = m.group(1).strip().rstrip('.')
                val = m.group(2).strip().rstrip(';').strip()
                if oid:
                    result.append((oid, val))
        return result

    _STD_OIDS = {
        '1.3.6.1.6.3.1.1.5.1': '0', '1.3.6.1.6.3.1.1.5.2': '1',
        '1.3.6.1.6.3.1.1.5.3': '2', '1.3.6.1.6.3.1.1.5.4': '3',
        '1.3.6.1.6.3.1.1.5.5': '4', '1.3.6.1.6.3.1.1.5.6': '5',
    }
    _VER_MAP = {'1': 'v1', '2': 'v2c', '3': 'v3',
                'snmpv1': 'v1', 'snmpv2c': 'v2c', 'snmpv3': 'v3'}

    session  = TrapSession()
    base_ts  = None
    row_idx  = 0

    # utf-8-sig strips the BOM Excel-on-Windows writes for "CSV UTF-8". On plain
    # utf-8 the BOM became part of the FIRST header name ('\ufeffseverity'), and
    # .strip() does not remove it (U+FEFF isn't whitespace), so that column
    # silently went missing — Severity for Extreme exports, time for the generic
    # format. No-op for files without a BOM.
    with open(csv_path, newline='', encoding='utf-8-sig', errors='replace') as fh:
        raw_reader = _csv.reader(fh)
        raw_rows   = list(raw_reader)

    if not raw_rows:
        return session

    # Normalise header names: strip quotes and whitespace, lowercase
    headers = [h.strip().strip('"').lower() for h in raw_rows[0]]

    for raw_row in raw_rows[1:]:
        if not any(c.strip() for c in raw_row):
            continue
        row = {headers[i]: raw_row[i].strip().strip('"')
               for i in range(min(len(headers), len(raw_row)))}

        ip       = (row.get('ip') or row.get('source') or row.get('agent') or '').strip()
        version  = (row.get('version') or '2').strip()
        oid_raw  = (row.get('snmptrapoid') or row.get('trapoid') or row.get('oid') or '').strip()
        vb_raw   = row.get('varbinds') or row.get('variables') or ''
        time_str = row.get('time') or row.get('datetime') or row.get('date') or ''

        # ── Extreme Networks trap manager CSV format support ──────────────
        # Columns: Severity, Event Type, Category, Date/Time, Source, ...
        #          Event, Information, Enterprise, Trap Number, Description
        csv_event    = row.get('event', '').strip()
        csv_severity = row.get('severity', '').strip()
        csv_enterprise = row.get('enterprise', '').strip()
        csv_category = row.get('category', '').strip()
        csv_info     = row.get('information', '').strip()
        csv_desc     = row.get('description', '').strip()
        csv_trapnum  = row.get('trap number', '').strip()

        # Date/Time column (with slash in header)
        if not time_str:
            time_str = row.get('date/time', '').strip()

        # Version from Category like "SNMP v2"
        if not version or version == '2':
            if 'v1' in csv_category.lower():
                version = 'v1'
            elif 'v3' in csv_category.lower():
                version = 'v3'
            elif 'v2' in csv_category.lower():
                version = 'v2c'

        # Varbinds from Information column (tab-separated key=value pairs)
        if not vb_raw and csv_info:
            vb_raw = csv_info

        ts = _to_ts(time_str)
        if base_ts is None and ts:
            base_ts = ts
        rel_ts = (ts - base_ts) if (base_ts and ts) else float(row_idx)

        enterprise   = oid_raw.lstrip('.').rstrip('.')
        version_str  = _VER_MAP.get(version.lower(), version)

        # Parse varbinds — support both OID:Value format and tab-separated key=value
        if vb_raw and 'OID:' in vb_raw:
            varbinds = _parse_varbinds(vb_raw)
        elif vb_raw:
            varbinds = []
            for part in _re.split(r'\t+', vb_raw):
                part = part.strip()
                if '=' in part:
                    k, _, v = part.partition('=')
                    varbinds.append((k.strip(), v.strip()))
                elif part:
                    varbinds.append(('', part))
        else:
            varbinds = []

        # ── Derive fields from CSV columns when available ─────────────────
        # generic_type first (from event name or standard trap OID) so severity
        # classification can use it; tname = short MIB name resolved from OID
        _EVENT_GENERIC_MAP = {
            'linkdown': '2', 'linkup': '3',
            'coldstart': '0', 'warmstart': '1',
            'authenticationfailure': '4', 'authfailure': '4',
        }
        generic_type = _EVENT_GENERIC_MAP.get(csv_event.lower(), '6') if csv_event else \
                        _STD_OIDS.get(enterprise, '6')
        tname = resolve_trap_name(enterprise) if enterprise else ''

        # Use CSV-provided severity (map "Notice" to "Warning", "Error" to "Critical")
        _CSV_SEV_MAP = {'info': 'Info', 'notice': 'Warning', 'warning': 'Warning',
                        'error': 'Critical', 'critical': 'Critical', 'fatal': 'Critical'}
        if csv_severity:
            severity = _CSV_SEV_MAP.get(csv_severity.lower(), csv_severity.capitalize())
        else:
            severity = get_severity(enterprise, generic_type if generic_type != '6' else '')

        # Use CSV-provided enterprise as vendor
        _ENTERPRISE_VENDOR_MAP = {
            'extremenetworks': 'Extreme Networks EXOS',
            'bgpm2': 'IETF BGP',
            'ipv6mib': 'IETF IPv6',
            'pimmib': 'IETF PIM',
            'unknown enterprise': 'Unknown',
        }
        if csv_enterprise:
            vendor = _ENTERPRISE_VENDOR_MAP.get(csv_enterprise.lower().replace(' ', ''),
                                                 csv_enterprise)
        else:
            vendor = get_vendor(enterprise)

        # Use CSV-provided description
        if csv_desc:
            desc = csv_desc.strip('"').strip()
        elif enterprise:
            desc = resolve_oid(enterprise)
        else:
            desc = ''

        # Use event name as trap type / pdu_type; fall back to the resolved
        # MIB name so enterprise traps show e.g. 'extremeFanfailed' instead
        # of a generic 'enterpriseSpecific' label
        if csv_event:
            pdu_type = csv_event
            if not desc:
                desc = csv_event
        else:
            pdu_type = tname or GENERIC_TRAP_NAMES.get(generic_type, 'enterpriseSpecific')

        # Detect specific event types for correlation
        event_lower = csv_event.lower() if csv_event else ''
        cfg_change   = is_config_change_oid(enterprise) or 'configsave' in event_lower or 'configchange' in event_lower
        stack_event  = is_stack_oid(enterprise) or 'mlag' in event_lower or 'stack' in event_lower
        cpu_event    = is_cpu_oid(enterprise) or 'cpuutilization' in event_lower or 'cpuload' in event_lower
        port_name    = _extract_port_name(varbinds)

        t = TrapRecord(
            frame_id=row_idx, timestamp=rel_ts, src_ip=ip, dst_ip='',
            version=version_str, community='',
            pdu_type=pdu_type, enterprise=enterprise or csv_enterprise,
            generic_type=generic_type, specific_code='',
            description=desc, vendor=vendor, severity=severity,
            tshark_info=csv_info, varbinds=varbinds,
            port_name=port_name, is_config_change=cfg_change,
            is_stack_event=stack_event,
            is_cpu_event=cpu_event,
            trap_name=csv_event or tname,
        )

        session.traps.append(t)
        session.agents[ip] = session.agents.get(ip, 0) + 1
        session.sev_counts[severity] = session.sev_counts.get(severity, 0) + 1
        session.vendor_counts[vendor] = session.vendor_counts.get(vendor, 0) + 1
        session.type_counts[pdu_type] = session.type_counts.get(pdu_type, 0) + 1
        if version_str:
            session.pdu_counts[version_str] = session.pdu_counts.get(version_str, 0) + 1
        row_idx += 1

    return session


# ── HTML Generator helpers ────────────────────────────────────────────────────

def _esc(s: str) -> str:
    return (str(s).replace('&', '&amp;').replace('<', '&lt;')
                  .replace('>', '&gt;').replace('"', '&quot;'))


def _fmt_ts(ts: float) -> str:
    if ts == 0:
        return '—'
    m, s = divmod(ts, 60)
    h, m = divmod(int(m), 60)
    if h:
        return f'{h}h {m:02d}m {s:05.2f}s'
    if m:
        return f'{m}m {s:05.2f}s'
    return f'{s:.3f}s'


def generate_traps_html(trap_analysis: dict) -> str:
    """Return self-contained HTML for the Traps tab view."""

    if not trap_analysis or not trap_analysis.get('total', 0):
        return '''
<div style="--bg:#f0f4f8;--panel:#fff;--card:#f8fafc;--border:#d1d9e0;--text:#0f172a;--muted:#64748b;display:flex;flex-direction:column;align-items:center;justify-content:center;
            height:300px;color:#64748b;gap:12px;background:var(--bg)">
  <div style="font-size:40px">📡</div>
  <div style="font:700 16px var(--sans)">No SNMP Trap packets found</div>
  <div style="font:400 12px var(--sans)">Load a pcap containing UDP port 162 traffic</div>
</div>'''

    session: TrapSession = trap_analysis['session']
    total         = trap_analysis['total']
    risk          = trap_analysis['risk_score']
    flaps         = trap_analysis['link_flaps']
    storms        = trap_analysis['auth_storms']
    cfg_storms    = trap_analysis.get('cfg_storms', [])
    stack_events  = trap_analysis.get('stack_events', [])
    cpu_events    = trap_analysis.get('cpu_events', [])
    sec_events    = trap_analysis['security_events']
    weak_comm     = trap_analysis['weak_communities']
    insecure_agt  = trap_analysis.get('insecure_agents', [])
    v3_count      = trap_analysis.get('v3_count', 0)

    # ── Risk score color
    risk_color = '#ef4444' if risk >= 70 else '#f59e0b' if risk >= 30 else '#10b981'

    # ── Section 1: Stat cards ────────────────────────────────────────────────
    agents_count   = len(session.agents)
    managers_count = len(session.managers)
    crit_count     = session.sev_counts.get('Critical', 0)
    warn_count     = session.sev_counts.get('Warning', 0)

    cards_html = f'''
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;padding:14px 16px 0">
  <div class="card" style="padding:12px 14px">
    <div style="font:400 10px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.08em">Total Traps</div>
    <div style="font:700 28px var(--sans);color:var(--acc);margin-top:4px">{total:,}</div>
  </div>
  <div class="card" style="padding:12px 14px">
    <div style="font:400 10px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.08em">Agents (Senders)</div>
    <div style="font:700 28px var(--sans);color:#a78bfa;margin-top:4px">{agents_count}</div>
  </div>
  <div class="card" style="padding:12px 14px">
    <div style="font:400 10px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.08em">Critical Events</div>
    <div style="font:700 28px var(--sans);color:#ef4444;margin-top:4px">{crit_count}</div>
  </div>
  <div class="card" style="padding:12px 14px">
    <div style="font:400 10px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.08em">Warnings</div>
    <div style="font:700 28px var(--sans);color:#f59e0b;margin-top:4px">{warn_count}</div>
  </div>
  <div class="card" style="padding:12px 14px">
    <div style="font:400 10px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.08em">Risk Score</div>
    <div style="font:700 28px var(--sans);color:{risk_color};margin-top:4px">{risk}/100</div>
  </div>
  <div class="card" style="padding:12px 14px">
    <div style="font:400 10px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.08em">Link Flaps</div>
    <div style="font:700 28px var(--sans);color:{"#f59e0b" if flaps else "#10b981"};margin-top:4px">{len(flaps)}</div>
  </div>
  <div class="card" style="padding:12px 14px">
    <div style="font:400 10px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.08em">SNMPv3 / Total</div>
    <div style="font:700 28px var(--sans);color:{"#10b981" if v3_count == total else "#f59e0b" if v3_count > 0 else "#ef4444"};margin-top:4px">{v3_count}/{total}</div>
  </div>
</div>'''

    # ── Community string warning banner ─────────────────────────────────────
    banner_html = ''
    if weak_comm:
        listed = ', '.join(f'<code style="background:#FEF2F2;padding:1px 5px;border-radius:3px">'\
                           f'{_esc(c) if c else "(empty)"}</code>' for c in weak_comm)
        banner_html = f'''
<div style="margin:12px 16px 0;padding:10px 14px;background:#FEF2F2;border:1px solid #ef444455;
            border-radius:6px;display:flex;align-items:center;gap:10px">
  <span style="font-size:18px">⚠️</span>
  <div>
    <span style="font:700 12px var(--sans);color:#ef4444">Insecure Community Strings Detected: </span>
    {listed}
    <span style="font:400 11px var(--sans);color:#9ca3af;margin-left:6px">
      — SNMP v1/v2c community strings are transmitted in plaintext. Migrate to SNMPv3.
    </span>
  </div>
</div>'''

    # ── Section 2: Distribution charts (vendor + severity) ───────────────────
    vendor_rows = ''
    total_vendor = sum(session.vendor_counts.values()) or 1
    for v, cnt in sorted(session.vendor_counts.items(), key=lambda x: -x[1])[:8]:
        pct = cnt * 100 // total_vendor
        vendor_rows += (
            f'<tr>'
            f'<td style="padding:5px 8px;font:500 11px var(--sans);color:var(--text)">{_esc(v)}</td>'
            f'<td style="padding:5px 8px;width:120px">'
            f'  <div style="height:8px;border-radius:4px;background:#E2E8F0">'
            f'    <div style="width:{pct}%;height:100%;border-radius:4px;background:var(--acc)"></div>'
            f'  </div>'
            f'</td>'
            f'<td style="padding:5px 8px;font:700 11px var(--mono);color:var(--acc);text-align:right">{cnt}</td>'
            f'</tr>\n'
        )

    trap_type_rows = ''
    total_type = sum(session.type_counts.values()) or 1
    type_colors = {'coldStart':'#3b82f6','warmStart':'#60a5fa','linkDown':'#f59e0b',
                   'linkUp':'#10b981','authenticationFailure':'#ef4444',
                   'egpNeighborLoss':'#a78bfa','enterpriseSpecific':'#34d399'}
    for tname, cnt in sorted(session.type_counts.items(), key=lambda x: -x[1])[:10]:
        pct  = cnt * 100 // total_type
        col  = type_colors.get(tname, '#64748b')
        trap_type_rows += (
            f'<tr>'
            f'<td style="padding:5px 8px"><span style="display:inline-block;width:8px;height:8px;'
            f'border-radius:50%;background:{col};margin-right:6px"></span>'
            f'<span style="font:500 11px var(--sans);color:var(--text)">{_esc(tname)}</span></td>'
            f'<td style="padding:5px 8px;width:120px">'
            f'  <div style="height:8px;border-radius:4px;background:#E2E8F0">'
            f'    <div style="width:{pct}%;height:100%;border-radius:4px;background:{col}"></div>'
            f'  </div>'
            f'</td>'
            f'<td style="padding:5px 8px;font:700 11px var(--mono);color:{col};text-align:right">{cnt}</td>'
            f'</tr>\n'
        )

    charts_html = f'''
<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:12px 16px 0">
  <div class="card" style="padding:14px">
    <div style="font:700 11px var(--sans);text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:10px">By Vendor / Standard</div>
    <table style="width:100%;border-collapse:collapse">{vendor_rows}</table>
  </div>
  <div class="card" style="padding:14px">
    <div style="font:700 11px var(--sans);text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:10px">By Trap Type</div>
    <table style="width:100%;border-collapse:collapse">{trap_type_rows}</table>
  </div>
</div>'''

    # ── Section 3: Trap Events table ─────────────────────────────────────────
    MAX_ROWS = 500
    rows_html = ''
    for idx, t in enumerate(session.traps[:MAX_ROWS]):
        sev_style, sev_icon = SEV_BADGE.get(t.severity, SEV_BADGE['Low'])
        generic_label = (t.trap_name
                         or (GENERIC_TRAP_NAMES.get(t.generic_type, t.pdu_type)
                             if t.generic_type else t.pdu_type))
        # Strip the 'name — ' prefix from the description so the name is not
        # duplicated across the Type and Description columns
        desc_text = t.description
        if t.trap_name and desc_text.startswith(t.trap_name):
            desc_text = desc_text[len(t.trap_name):].lstrip(' —-:').strip() or t.description
        short_desc = _esc(desc_text[:100] + ('…' if len(desc_text) > 100 else ''))
        ent_short  = _esc(t.enterprise[-30:] if len(t.enterprise) > 30 else t.enterprise)
        port_cell  = f'<td class="mono" style="padding:5px 8px;color:#a78bfa;font-size:10px">{_esc(t.port_name)}</td>' if t.port_name else '<td style="padding:5px 8px;color:#334155">—</td>'
        # Encode varbinds as a JSON-safe string for the detail pane
        import json as _json
        vb_json = _esc(_json.dumps(t.varbinds))
        rows_html += (
            f'<tr class="trap-row" id="trap-r{idx}" '
            f'data-agent="{_esc(t.src_ip)}" data-ts="{t.timestamp}" '
            f'data-desc="{_esc(t.description)}" data-oid="{_esc(t.enterprise)}" '
            f'data-info="{_esc(t.tshark_info)}" data-vb="{vb_json}" '
            f'onclick="trapDetail(this)" style="cursor:pointer">'
            f'<td class="mono" style="padding:5px 8px;color:#64748b;white-space:nowrap">{_fmt_ts(t.timestamp)}</td>'
            f'<td class="mono" style="padding:5px 8px;color:var(--acc)">{_esc(t.src_ip)}</td>'
            f'<td style="padding:5px 8px;font:400 11px var(--sans);color:#9ca3af">{_esc(t.vendor)}</td>'
            f'{port_cell}'
            f'<td class="mono" style="padding:5px 8px;color:var(--text);max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{short_desc}</td>'
            f'<td style="padding:5px 8px;text-align:center">'
            f'  <span class="badge" style="{sev_style};padding:2px 6px;border-radius:4px;font:700 9px var(--sans)">'
            f'  {sev_icon} {_esc(t.severity)}</span></td>'
            f'<td style="padding:5px 8px;font:400 11px var(--sans);color:#64748b">{_esc(generic_label)}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#475569;font-size:10px">{ent_short}</td>'
            f'</tr>\n'
        )

    more_note = ''
    if len(session.traps) > MAX_ROWS:
        more_note = f'<div style="padding:8px 12px;color:#64748b;font:400 11px var(--sans)">Showing first {MAX_ROWS} of {len(session.traps):,} trap events.</div>'

    table_html = f'''
<div style="padding:12px 16px 0">
  <div class="card" style="padding:0">
    <div style="padding:12px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px">
      <span style="font:700 12px var(--sans);color:var(--text)">📋 Trap Events</span>
      <span style="font:400 10px var(--sans);color:var(--muted)">{len(session.traps):,} events</span>
      <input id="trap-filter" oninput="filterTraps(this.value)" placeholder="Filter…"
        style="margin-left:auto;background:#FFFFFF;border:1px solid var(--border);color:var(--text);
               padding:4px 8px;border-radius:4px;font:500 11px var(--mono);outline:none;width:180px">
    </div>
    <div style="overflow-x:auto;max-height:350px;overflow-y:auto">
      <table id="trap-table" style="width:100%;border-collapse:collapse;font-size:11px">
        <thead>
          <tr style="background:#F1F5F9;position:sticky;top:0;z-index:1">
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Time</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Agent IP</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Vendor</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Port</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Description</th>
            <th style="padding:6px 8px;text-align:center;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Severity</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Type</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Enterprise OID</th>
          </tr>
        </thead>
        <tbody id="trap-tbody">{rows_html}</tbody>
      </table>
    </div>
    {more_note}
  </div>
</div>
<!-- Row detail pane -->
<div id="trap-detail" style="display:none;margin:8px 16px;padding:12px 14px;background:#F1F5F9;
    border:1px solid var(--border);border-radius:6px;font:400 11px var(--mono);color:var(--text)"></div>'''

    # ── Section 4: Agents ────────────────────────────────────────────────────
    agent_rows = ''
    for ip, cnt in sorted(session.agents.items(), key=lambda x: -x[1])[:20]:
        # Find most common trap type from this agent
        agent_types: Dict[str, int] = {}
        for t in session.traps:
            if t.src_ip == ip:
                gn = t.trap_name or GENERIC_TRAP_NAMES.get(t.generic_type, t.pdu_type)
                agent_types[gn] = agent_types.get(gn, 0) + 1
        top_type = max(agent_types, key=agent_types.get) if agent_types else '—'
        vendor = get_vendor(next((t.enterprise for t in session.traps if t.src_ip == ip and t.enterprise), ''))
        sev_worst = next((t.severity for t in session.traps if t.src_ip == ip and t.severity == 'Critical'),
                    next((t.severity for t in session.traps if t.src_ip == ip and t.severity == 'Warning'), 'Info'))
        sev_style, sev_icon = SEV_BADGE.get(sev_worst, SEV_BADGE['Low'])
        agent_rows += (
            f'<tr>'
            f'<td class="mono" style="padding:6px 8px;color:var(--acc)">{_esc(ip)}</td>'
            f'<td style="padding:6px 8px;font:400 11px var(--sans);color:#9ca3af">{_esc(vendor)}</td>'
            f'<td style="padding:6px 8px;font:700 11px var(--mono);color:var(--text);text-align:right">{cnt}</td>'
            f'<td style="padding:6px 8px;font:400 11px var(--sans);color:#64748b">{_esc(top_type)}</td>'
            f'<td style="padding:6px 8px;text-align:center">'
            f'<span class="badge" style="{sev_style};padding:2px 6px;border-radius:4px;font:700 9px var(--sans)">'
            f'{sev_icon} {_esc(sev_worst)}</span></td>'
            f'</tr>\n'
        )

    agents_html = f'''
<div style="padding:12px 16px 0">
  <div class="card" style="padding:0">
    <div style="padding:12px 14px;border-bottom:1px solid var(--border)">
      <span style="font:700 12px var(--sans);color:var(--text)">📡 Agent Summary</span>
    </div>
    <div style="overflow-x:auto">
      <table style="width:100%;border-collapse:collapse;font-size:11px">
        <thead>
          <tr style="background:#F1F5F9">
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Agent IP</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Vendor</th>
            <th style="padding:6px 8px;text-align:right;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Traps</th>
            <th style="padding:6px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Top Type</th>
            <th style="padding:6px 8px;text-align:center;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Max Severity</th>
          </tr>
        </thead>
        <tbody>{agent_rows}</tbody>
      </table>
    </div>
  </div>
</div>'''

    # ── Section 5: Security ──────────────────────────────────────────────────
    import json as _json5

    def _evt_attrs(trap) -> str:
        """Build data-* attributes for a security table row from a TrapRecord."""
        vb = _esc(_json5.dumps(trap.varbinds)) if trap.varbinds else '[]'
        return (f'data-desc="{_esc(trap.description)}" '
                f'data-oid="{_esc(trap.enterprise)}" '
                f'data-info="{_esc(trap.tshark_info)}" '
                f'data-vb="{vb}" '
                f'data-agent="{_esc(trap.src_ip)}" data-ts="{trap.timestamp}" ')

    flap_rows = ''
    for f in flaps[:20]:
        oid_label = f.get('down_name', '') or f.get('down_oid', '')
        dt = f.get('_down_trap')
        attrs = _evt_attrs(dt) if dt else ''
        flap_rows += (
            f'<tr class="evt-row" style="cursor:pointer" title="Click to view trap details" {attrs}'
            f'onclick="showEventDetail(this)">'
            f'<td class="mono" style="padding:5px 8px;color:var(--acc)">{_esc(f["agent"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#e879f9">{_esc(oid_label)}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#94a3b8">{_fmt_ts(f["down_ts"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#10b981">{_fmt_ts(f["up_ts"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#f59e0b">{f["delta_s"]}s</td>'
            f'</tr>\n'
        )

    storm_rows = ''
    for s in storms[:10]:
        st = s.get('_trap')
        attrs = _evt_attrs(st) if st else ''
        storm_rows += (
            f'<tr class="evt-row" style="cursor:pointer" title="Click to view trap details" {attrs}'
            f'onclick="showEventDetail(this)">'
            f'<td class="mono" style="padding:5px 8px;color:var(--acc)">{_esc(s["agent"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#ef4444;font:700 12px var(--mono)">{s["count"]}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#94a3b8">{_fmt_ts(s["first_ts"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#94a3b8">{_fmt_ts(s["last_ts"])}</td>'
            f'</tr>\n'
        )

    cfg_storm_rows = ''
    for cs in cfg_storms[:10]:
        src_label = cs['source'] if cs['source'] else '—'
        ct = cs.get('_trap')
        attrs = _evt_attrs(ct) if ct else ''
        cfg_storm_rows += (
            f'<tr class="evt-row" style="cursor:pointer" title="Click to view trap details" {attrs}'
            f'onclick="showEventDetail(this)">'
            f'<td class="mono" style="padding:5px 8px;color:var(--acc)">{_esc(cs["agent"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#f59e0b;font:700 12px var(--mono)">{cs["count"]}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#ef4444">{cs["peak_in_60s"]}/60s</td>'
            f'<td style="padding:5px 8px;font:400 11px var(--sans);color:#9ca3af">{_esc(src_label)}</td>'
            f'</tr>\n'
        )

    stack_rows = ''
    for se in stack_events[:20]:
        name_label = se.get('name', '') or se.get('oid', '')
        desc_short = (se.get('desc', '') or '')[:60]
        port_label = se.get('port', '') or '—'
        stk = se.get('_trap')
        attrs = _evt_attrs(stk) if stk else ''
        stack_rows += (
            f'<tr class="evt-row" style="cursor:pointer" title="Click to view trap details" {attrs}'
            f'onclick="showEventDetail(this)">'
            f'<td class="mono" style="padding:5px 8px;color:var(--acc)">{_esc(se["agent"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#a78bfa">{_esc(name_label)}</td>'
            f'<td style="padding:5px 8px;color:#94a3b8;font:400 10px var(--sans);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{_esc(se.get("desc",""))}">{_esc(desc_short)}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#e879f9">{_esc(port_label)}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#64748b">{_fmt_ts(se["ts"])}</td>'
            f'</tr>\n'
        )

    # CPU utilization event rows
    _CPU_SEV_COLORS = {
        'Critical': '#ef4444', 'Warning': '#f59e0b',
        'Elevated': '#f97316', 'Normal': '#10b981',
    }
    cpu_rows = ''
    for ce in cpu_events:
        c_color = _CPU_SEV_COLORS.get(ce['cpu_sev'], '#94a3b8')
        util_str = f'{ce["util"]}%' if ce['util'] is not None else '—'
        thresh_str = f'{ce["threshold"]}%' if ce['threshold'] is not None else '—'
        proc_str = ce['process'] or '—'
        slot_str = ce['slot'] or '—'
        ct = ce.get('_trap')
        attrs = _evt_attrs(ct) if ct else ''
        # Event and Information from underlying trap
        event_str = ct.pdu_type if ct else ce.get('name', '—')
        info_str = ct.tshark_info if ct and ct.tshark_info else '—'
        # Truncate long info text for table display
        info_display = (info_str[:80] + '…') if len(info_str) > 80 else info_str
        # Utilization bar (visual indicator)
        bar_width = min(ce['util'], 100) if ce['util'] is not None and ce['util'] >= 0 else 0
        bar_color = c_color
        cpu_rows += (
            f'<tr class="evt-row" style="cursor:pointer" title="Click to view trap details" {attrs}'
            f'onclick="showEventDetail(this)">'
            f'<td class="mono" style="padding:5px 8px;color:var(--acc)">{_esc(ce["agent"])}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#a78bfa">{_esc(event_str)}</td>'
            f'<td style="padding:5px 8px;color:#94a3b8;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{_esc(info_str)}">{_esc(info_display)}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#94a3b8">{_esc(proc_str)}</td>'
            f'<td class="mono" style="padding:5px 8px;color:#64748b">{_esc(slot_str)}</td>'
            f'<td style="padding:5px 8px">'
            f'<div style="display:flex;align-items:center;gap:6px">'
            f'<div style="flex:1;height:6px;border-radius:3px;background:#E2E8F0;min-width:40px">'
            f'<div style="width:{bar_width}%;height:100%;border-radius:3px;background:{bar_color}"></div>'
            f'</div>'
            f'<span class="mono" style="color:{c_color};font:700 11px var(--mono);min-width:38px;text-align:right">{_esc(util_str)}</span>'
            f'</div></td>'
            f'<td class="mono" style="padding:5px 8px;color:#64748b">{_esc(thresh_str)}</td>'
            f'<td style="padding:5px 8px;text-align:center">'
            f'<span style="background:{c_color}22;color:{c_color};padding:2px 6px;border-radius:4px;font:700 9px var(--sans)">'
            f'{_esc(ce["cpu_sev"])}</span></td>'
            f'<td class="mono" style="padding:5px 8px;color:#64748b">{_fmt_ts(ce["ts"])}</td>'
            f'</tr>\n'
        )
    no_cpu = '<div style="padding:10px 8px;color:#64748b;font:400 11px var(--sans)">No CPU utilization events detected</div>'

    # CPU summary stats for the card header
    cpu_total = len(cpu_events)
    cpu_crit  = sum(1 for c in cpu_events if c['cpu_sev'] == 'Critical')
    cpu_warn  = sum(1 for c in cpu_events if c['cpu_sev'] == 'Warning')
    cpu_elev  = sum(1 for c in cpu_events if c['cpu_sev'] == 'Elevated')
    cpu_norm  = sum(1 for c in cpu_events if c['cpu_sev'] == 'Normal')
    max_util  = max((c['util'] for c in cpu_events if c['util'] is not None), default=0)

    # SNMPv3 coverage panel
    v3_pct = (v3_count * 100 // total) if total else 0
    v3_color = '#10b981' if v3_pct == 100 else '#f59e0b' if v3_pct > 0 else '#ef4444'
    v3_label = 'All traps use SNMPv3 ✓' if v3_pct == 100 else f'{v3_pct}% SNMPv3 — migrate remaining agents' if v3_pct > 0 else 'No SNMPv3 detected — all traps use insecure v1/v2c'
    insecure_list_html = ''
    if insecure_agt:
        items = ''.join(f'<li style="color:#f59e0b;font:400 11px var(--mono)">{_esc(ip)}</li>' for ip in insecure_agt[:10])
        if len(insecure_agt) > 10:
            items += f'<li style="color:#64748b;font:400 10px var(--sans)">…and {len(insecure_agt)-10} more</li>'
        insecure_list_html = f'<ul style="margin:6px 0 0 16px;padding:0;list-style:disc">{items}</ul>'

    no_flaps  = '<div style="padding:10px 8px;color:#64748b;font:400 11px var(--sans)">No link flaps detected ✓</div>'
    no_storms = '<div style="padding:10px 8px;color:#64748b;font:400 11px var(--sans)">No authentication storms detected ✓</div>'
    no_cfg    = '<div style="padding:10px 8px;color:#64748b;font:400 11px var(--sans)">No config change storms detected ✓</div>'
    no_stack  = '<div style="padding:10px 8px;color:#64748b;font:400 11px var(--sans)">No stacking events detected</div>'

    security_html = f'''
<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:12px 16px 0">
  <div class="card" style="padding:0">
    <div style="padding:10px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:6px">
      <span style="font:700 11px var(--sans);color:var(--text)">🔄 Link Flap Events</span>
      <span style="font:700 11px var(--mono);color:{"#f59e0b" if flaps else "#10b981"};margin-left:auto">{len(flaps)}</span>
    </div>
    {'<table style="width:100%;border-collapse:collapse;font-size:11px"><thead><tr style="background:#F1F5F9">'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Agent</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">OID / Event</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Link Down</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Link Up</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Duration</th>'
     '</tr></thead><tbody>' + flap_rows + '</tbody></table>' if flaps else no_flaps}
  </div>
  <div class="card" style="padding:0">
    <div style="padding:10px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:6px">
      <span style="font:700 11px var(--sans);color:var(--text)">🔒 Auth Failure Storms</span>
      <span style="font:700 11px var(--mono);color:{"#ef4444" if storms else "#10b981"};margin-left:auto">{len(storms)}</span>
    </div>
    {'<table style="width:100%;border-collapse:collapse;font-size:11px"><thead><tr style="background:#F1F5F9">'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Agent</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Count</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">First</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Last</th>'
     '</tr></thead><tbody>' + storm_rows + '</tbody></table>' if storms else no_storms}
  </div>
  <div class="card" style="padding:0">
    <div style="padding:10px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:6px">
      <span style="font:700 11px var(--sans);color:var(--text)">⚙️ Config Change Storms</span>
      <span style="font:700 11px var(--mono);color:{"#f59e0b" if cfg_storms else "#10b981"};margin-left:auto">{len(cfg_storms)}</span>
    </div>
    {'<table style="width:100%;border-collapse:collapse;font-size:11px"><thead><tr style="background:#F1F5F9">'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Agent</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Total</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Peak/60s</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Source</th>'
     '</tr></thead><tbody>' + cfg_storm_rows + '</tbody></table>' if cfg_storms else no_cfg}
  </div>
  <div class="card" style="padding:0">
    <div style="padding:10px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:6px">
      <span style="font:700 11px var(--sans);color:var(--text)">🔗 Stack Events</span>
      <span style="font:700 11px var(--mono);color:{"#a78bfa" if stack_events else "#10b981"};margin-left:auto">{len(stack_events)}</span>
    </div>
    {'<table style="width:100%;border-collapse:collapse;font-size:11px"><thead><tr style="background:#F1F5F9">'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Agent</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">OID / Event</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Description</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Port</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Time</th>'
     '</tr></thead><tbody>' + stack_rows + '</tbody></table>' if stack_events else no_stack}
  </div>
</div>
<div style="padding:8px 16px 0">
  <div class="card" style="padding:0">
    <div style="padding:10px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span style="font:700 11px var(--sans);color:var(--text)">🖥️ CPU Utilization Events</span>
      <span style="font:700 11px var(--mono);color:{"#ef4444" if cpu_crit else "#f59e0b" if cpu_warn else "#10b981"};margin-left:auto">{cpu_total}</span>
      {"" if not cpu_events else f'''<div style="display:flex;gap:8px;width:100%;margin-top:4px">
        <span style="font:400 10px var(--sans);color:#ef4444">● Critical: {cpu_crit}</span>
        <span style="font:400 10px var(--sans);color:#f59e0b">● Warning: {cpu_warn}</span>
        <span style="font:400 10px var(--sans);color:#f97316">● Elevated: {cpu_elev}</span>
        <span style="font:400 10px var(--sans);color:#10b981">● Normal: {cpu_norm}</span>
        <span style="font:400 10px var(--sans);color:#94a3b8;margin-left:auto">Peak: {max_util}%</span>
      </div>'''}
    </div>
    {'<div style="overflow-x:auto;max-height:400px;overflow-y:auto">'
     '<table style="width:100%;border-collapse:collapse;font-size:11px"><thead><tr style="background:#F1F5F9;position:sticky;top:0;z-index:1">'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Agent</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Event</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Information</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Process</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Slot</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Utilization</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Threshold</th>'
     '<th style="padding:5px 8px;text-align:center;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Severity</th>'
     '<th style="padding:5px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans);text-transform:uppercase">Time</th>'
     '</tr></thead><tbody>' + cpu_rows + '</tbody></table></div>' if cpu_events else no_cpu}
    {'' if not cpu_events else '''<div style="padding:10px 14px;border-top:1px solid var(--border)">
      <div style="font:700 10px var(--sans);color:var(--muted);text-transform:uppercase;margin-bottom:6px">Severity Classification Reference</div>
      <table style="width:100%;border-collapse:collapse;font-size:11px">
        <thead><tr style="background:#F1F5F9">
          <th style="padding:4px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans)">Severity</th>
          <th style="padding:4px 8px;text-align:left;color:var(--muted);font:700 9px var(--sans)">Condition</th>
        </tr></thead>
        <tbody>
          <tr><td style="padding:4px 8px"><span style="background:#ef444422;color:#ef4444;padding:2px 6px;border-radius:4px;font:700 9px var(--sans)">Critical</span></td>
              <td style="padding:4px 8px;color:#94a3b8">CPU utilization &ge; 80%</td></tr>
          <tr><td style="padding:4px 8px"><span style="background:#f59e0b22;color:#f59e0b;padding:2px 6px;border-radius:4px;font:700 9px var(--sans)">Warning</span></td>
              <td style="padding:4px 8px;color:#94a3b8">CPU utilization &ge; 50% and &lt; 80%</td></tr>
          <tr><td style="padding:4px 8px"><span style="background:#f9731622;color:#f97316;padding:2px 6px;border-radius:4px;font:700 9px var(--sans)">Elevated</span></td>
              <td style="padding:4px 8px;color:#94a3b8">CPU utilization &gt; threshold but &lt; 50%, not a back-to-normal trap</td></tr>
          <tr><td style="padding:4px 8px"><span style="background:#10b98122;color:#10b981;padding:2px 6px;border-radius:4px;font:700 9px var(--sans)">Normal</span></td>
              <td style="padding:4px 8px;color:#94a3b8">Device reports CPU has dropped below threshold (UtilizationNormal trap)</td></tr>
        </tbody>
      </table>
    </div>'''}
  </div>
</div>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:8px 16px 0">
  <div class="card" style="padding:14px">
    <div style="font:700 11px var(--sans);color:var(--text);margin-bottom:8px">🛡️ SNMPv3 Coverage</div>
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
      <div style="flex:1;height:10px;border-radius:5px;background:#E2E8F0">
        <div style="width:{v3_pct}%;height:100%;border-radius:5px;background:{v3_color};transition:width .4s"></div>
      </div>
      <span style="font:700 14px var(--mono);color:{v3_color};min-width:40px;text-align:right">{v3_pct}%</span>
    </div>
    <div style="font:400 11px var(--sans);color:#94a3b8">{v3_label}</div>
    {insecure_list_html}
  </div>
  <div class="card" style="padding:14px">
    <div style="font:700 11px var(--sans);color:var(--text);margin-bottom:8px">📊 Version Breakdown</div>
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="padding:4px 0;font:400 11px var(--sans);color:#94a3b8">SNMPv3 (secure)</td>
          <td style="padding:4px 0;text-align:right;font:700 11px var(--mono);color:#10b981">{v3_count}</td></tr>
      <tr><td style="padding:4px 0;font:400 11px var(--sans);color:#94a3b8">SNMPv1/v2c (insecure)</td>
          <td style="padding:4px 0;text-align:right;font:700 11px var(--mono);color:#f59e0b">{total - v3_count}</td></tr>
      <tr><td style="padding:4px 0;font:400 11px var(--sans);color:#94a3b8">Insecure agents</td>
          <td style="padding:4px 0;text-align:right;font:700 11px var(--mono);color:{"#ef4444" if insecure_agt else "#10b981"}">{len(insecure_agt)}</td></tr>
    </table>
  </div>
</div>'''

    # ── Section 6: AI Analysis button ────────────────────────────────────────
    # Build a structured context summary for the AI prompt
    agent_summary = ', '.join(f'{ip} ({cnt} traps)' for ip, cnt in
                              list(session.agents.items())[:5])
    type_summary  = ', '.join(f'{k}:{v}' for k, v in
                              sorted(session.type_counts.items(), key=lambda x: -x[1])[:6])
    vendor_summary = ', '.join(f'{k}:{v}' for k, v in
                               sorted(session.vendor_counts.items(), key=lambda x: -x[1])[:4])

    # Retrieve MIB knowledge context for detected trap types
    mib_context = get_mib_context_for_traps(session)

    # Per-trap-type breakdown (name + OID + count + KB description) so the AI
    # can summarise each learnt trap and explain why it occurs, grounded in
    # the uploaded ExtremeXOS/Switch Engine SNMP Traps Reference v32.1 docs
    _learnt: dict = {}
    for _t in session.traps:
        _key = _t.trap_name or _t.pdu_type or _t.enterprise or 'unknown'
        _e = _learnt.setdefault(_key, {'count': 0, 'oid': _t.enterprise, 'desc': _t.description})
        _e['count'] += 1
    _learnt_lines = []
    for _name, _e in sorted(_learnt.items(), key=lambda kv: -kv[1]['count'])[:15]:
        _d = (_e['desc'] or '').replace('"', "'").replace('\\', '/')[:220]
        _learnt_lines.append(f'- {_name} (OID: {_e["oid"] or "n/a"}, seen {_e["count"]}x): {_d}')
    learnt_summary = '\\n'.join(_learnt_lines)

    ai_prompt = (
        'You are an SNMP trap analyser. Analyse the traps learnt from this capture:\\n\\n'
        f'Total traps: {total}\\n'
        f'Top agents: {agent_summary}\\n'
        f'Trap types: {type_summary}\\n'
        f'Vendors: {vendor_summary}\\n'
        f'Link flap events: {len(flaps)}\\n'
        f'Auth failure storms: {len(storms)}\\n'
        f'Config change storms: {len(cfg_storms)}'
        + (f' (peak: {max(c["peak_in_60s"] for c in cfg_storms)}/60s)' if cfg_storms else '') + '\\n'
        f'Stack events detected: {len(stack_events)}\\n'
        f'CPU utilization events: {cpu_total}'
        + (f' (critical: {cpu_crit}, peak: {max_util}%)' if cpu_events else '') + '\\n'
        f'SNMPv3 traps: {v3_count}/{total} ({(v3_count*100//total) if total else 0}%)\\n'
        f'Insecure agents (v1/v2c): {len(insecure_agt)}\\n'
        f'Risk score: {risk}/100\\n'
        f'Weak communities: {", ".join(weak_comm) if weak_comm else "none"}\\n'
        + (f'\\nLearnt traps (name, OID, count, reference description from the '
           f'ExtremeXOS/Switch Engine SNMP Traps Reference v32.1):\\n{learnt_summary}\\n'
           if learnt_summary else '')
        + (f'\\n{mib_context}\\n' if mib_context else '')
        + '\\nProvide:\\n'
        '1. Summary of the learnt traps — for EACH trap type above: what it means and '
        'the reason it occurs, citing the reference description provided\\n'
        '2. Network health summary\\n'
        '3. Identified infrastructure events (link changes, stack events, restarts)\\n'
        '4. Config change analysis — normal maintenance or suspicious automation?\\n'
        '5. Security concerns and SNMP hardening recommendations\\n'
        '6. Most active agents and what they indicate\\n'
        '7. Recommended follow-up actions'
    )

    ai_section = f'''
<div style="padding:12px 16px 16px">
  <div class="card" style="padding:14px">
    <div style="font:700 12px var(--sans);color:var(--text);margin-bottom:10px">🤖 AI Trap Analyser</div>
    <div style="font:400 11px var(--sans);color:#9ca3af;margin-bottom:12px">
      Ask the local AI for a summary of the learnt traps and the reason each one occurs,
      referencing the SNMP Traps Reference (v32.1) knowledge base.
    </div>
    <button onclick="askTrapsAI()"
      style="background:linear-gradient(135deg,var(--acc),#0099cc);border:none;color:#000;
             padding:8px 18px;border-radius:6px;font:700 12px var(--sans);cursor:pointer">
      🤖 Ask AI trap analyser
    </button>
    <div id="trap-ai-resp" style="display:none;margin-top:12px;background:var(--bg2);border-radius:6px;padding:12px;max-height:500px;overflow-y:auto">
      <div id="trap-ai-content" class="sm" style="color:var(--text);line-height:1.7;font:400 11px var(--sans)"></div>
    </div>
  </div>
</div>
<script>
var _TRAP_AI_PROMPT = "{ai_prompt}";
function askTrapsAI(){{
  var resp=document.getElementById('trap-ai-resp');
  var content=document.getElementById('trap-ai-content');
  resp.style.display='block';
  content.innerHTML='<span style="color:var(--acc)">🔄 Analysing trap events…</span>';
  fetch('/api/chat',{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{prompt:_TRAP_AI_PROMPT,skip_rag:true}})}})
  .then(function(r){{return r.json();}})
  .then(function(d){{
    var txt=d.response||d.error||'No response';
    content.innerHTML=(typeof fmt==='function')?fmt(txt):txt.replace(/\\n/g,'<br>');
  }})
  .catch(function(e){{
    content.innerHTML='<span style="color:#ef4444">Error: '+e.message+'</span>';
  }});
}}
function trapDetail(row){{
  var d = document.getElementById('trap-detail');
  var rows = document.querySelectorAll('.trap-row');
  rows.forEach(function(r){{r.style.background='';}}); 
  row.style.background='#EEF2FF';
  var desc = row.getAttribute('data-desc');
  var oid  = row.getAttribute('data-oid');
  var info = row.getAttribute('data-info');
  var vbRaw = row.getAttribute('data-vb');
  var html = '<strong style="color:var(--acc)">Description:</strong> ' + (desc||'—') + '<br>';
  if(oid)  html += '<strong style="color:var(--acc)">Enterprise OID:</strong> <span style="color:#64748b">' + oid + '</span><br>';
  if(info) html += '<strong style="color:var(--acc)">tshark Info:</strong> <span style="color:#9ca3af">' + info + '</span><br>';
  // Render varbind table if available
  try {{
    var vb = JSON.parse(vbRaw || '[]');
    if(vb && vb.length > 0) {{
      html += '<div style="margin-top:8px"><strong style="color:var(--acc)">Varbinds:</strong>'
            + '<table style="margin-top:4px;border-collapse:collapse;font-size:10px;width:100%">'
            + '<tr style="background:#F1F5F9"><th style="padding:3px 8px;text-align:left;color:var(--muted)">OID / Name</th>'
            + '<th style="padding:3px 8px;text-align:left;color:var(--muted)">Value</th></tr>';
      for(var i=0;i<vb.length;i++) {{
        var name = vb[i][0]||'';
        var val  = vb[i][1]||'';
        html += '<tr style="border-bottom:1px solid #E2E8F0">'
              + '<td style="padding:3px 8px;color:#64748b;word-break:break-all">' + name + '</td>'
              + '<td style="padding:3px 8px;color:#0F172A;word-break:break-all">' + val  + '</td>'
              + '</tr>';
      }}
      html += '</table></div>';
    }}
  }} catch(e) {{}}
  d.innerHTML = html;
  d.style.display = 'block';
}}
function filterTraps(val){{
  val = val.toLowerCase();
  var rows = document.querySelectorAll('#trap-tbody .trap-row');
  rows.forEach(function(r){{
    r.style.display = r.innerText.toLowerCase().includes(val) ? '' : 'none';
  }});
}}
function scrollToTrap(agent, ts){{
  // no-op kept for backward compat
}}
function showEventDetail(row){{
  // Read full trap data embedded in the clicked security-table row
  var d = document.getElementById('trap-detail');
  // Clear previous highlights
  document.querySelectorAll('.evt-row').forEach(function(r){{r.style.background='';}});
  row.style.background='#EEF2FF';
  var desc = row.getAttribute('data-desc');
  var oid  = row.getAttribute('data-oid');
  var info = row.getAttribute('data-info');
  var vbRaw = row.getAttribute('data-vb');
  var html = '<strong style="color:var(--acc)">Description:</strong> ' + (desc||'\u2014') + '<br>';
  if(oid)  html += '<strong style="color:var(--acc)">Enterprise OID:</strong> <span style="color:#64748b">' + oid + '</span><br>';
  if(info) html += '<strong style="color:var(--acc)">tshark Info:</strong> <span style="color:#9ca3af">' + info + '</span><br>';
  try {{
    var vb = JSON.parse(vbRaw || '[]');
    if(vb && vb.length > 0) {{
      html += '<div style="margin-top:8px"><strong style="color:var(--acc)">Varbinds:</strong>'
            + '<table style="margin-top:4px;border-collapse:collapse;font-size:10px;width:100%">'
            + '<tr style="background:#F1F5F9"><th style="padding:3px 8px;text-align:left;color:var(--muted)">OID / Name</th>'
            + '<th style="padding:3px 8px;text-align:left;color:var(--muted)">Value</th></tr>';
      for(var i=0;i<vb.length;i++) {{
        html += '<tr style="border-bottom:1px solid #E2E8F0">'
              + '<td style="padding:3px 8px;color:#64748b;word-break:break-all">' + (vb[i][0]||'') + '</td>'
              + '<td style="padding:3px 8px;color:#0F172A;word-break:break-all">' + (vb[i][1]||'') + '</td>'
              + '</tr>';
      }}
      html += '</table></div>';
    }}
  }} catch(e) {{}}
  d.innerHTML = html;
  d.style.display = 'block';
  d.scrollIntoView({{behavior:'smooth',block:'nearest'}});
}}
</script>'''

    return (
        '<div style="--bg:#f0f4f8;--panel:#fff;--card:#f8fafc;--border:#d1d9e0;--text:#0f172a;--muted:#64748b;background:var(--bg);padding-top:4px">'
        + cards_html
        + banner_html
        + charts_html
        + table_html
        + agents_html
        + security_html
        + ai_section
        + '</div>'
    )
