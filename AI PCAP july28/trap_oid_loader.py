"""
trap_oid_loader.py — OID resolution knowledge base for the SNMP trap analyzer.

Provides the functions snmp_trap_analyzer.py imports:
    resolve_oid, get_vendor, get_severity, GENERIC_TRAP_NAMES,
    decode_mau_status, decode_config_source,
    is_config_change_oid, is_stack_oid, is_cpu_oid, is_secure_version

Self-contained: no external MIB files required. If knowledge_base/
trap-descriptions.properties exists it is merged in as extra descriptions.
"""

from __future__ import annotations
import os
import re

# ── Generic trap types (SNMPv1, RFC 1157) ────────────────────────────────────

GENERIC_TRAP_NAMES = {
    '0': 'coldStart', '1': 'warmStart', '2': 'linkDown', '3': 'linkUp',
    '4': 'authenticationFailure', '5': 'egpNeighborLoss', '6': 'enterpriseSpecific',
}

# ── Well-known OID → name/description table ──────────────────────────────────
# Keys are dotted OIDs without leading dot. Instance suffixes (.0, .N) are
# stripped during lookup, so '1.3.6.1.2.1.1.3.0' matches '1.3.6.1.2.1.1.3'.

TRAP_OID_NAMES = {
    # Standard SNMPv2 notifications (RFC 3418)
    '1.3.6.1.6.3.1.1.5.1': 'coldStart — device is reinitializing, config may have changed',
    '1.3.6.1.6.3.1.1.5.2': 'warmStart — device is reinitializing, config unchanged',
    '1.3.6.1.6.3.1.1.5.3': 'linkDown — an interface transitioned to down state',
    '1.3.6.1.6.3.1.1.5.4': 'linkUp — an interface transitioned to up state',
    '1.3.6.1.6.3.1.1.5.5': 'authenticationFailure — SNMP request with wrong community/credentials',
    '1.3.6.1.6.3.1.1.5.6': 'egpNeighborLoss — EGP peer down',
    # Standard varbind object OIDs
    '1.3.6.1.2.1.1.1': 'sysDescr',
    '1.3.6.1.2.1.1.3': 'sysUpTime',
    '1.3.6.1.2.1.1.5': 'sysName',
    '1.3.6.1.6.3.1.1.4.1': 'snmpTrapOID',
    '1.3.6.1.6.3.1.1.4.3': 'snmpTrapEnterprise',
    # IF-MIB (RFC 2863)
    '1.3.6.1.2.1.2.2.1.1': 'ifIndex',
    '1.3.6.1.2.1.2.2.1.2': 'ifDescr',
    '1.3.6.1.2.1.2.2.1.3': 'ifType',
    '1.3.6.1.2.1.2.2.1.7': 'ifAdminStatus',
    '1.3.6.1.2.1.2.2.1.8': 'ifOperStatus',
    '1.3.6.1.2.1.31.1.1.1.1': 'ifName',
    '1.3.6.1.2.1.31.1.1.1.18': 'ifAlias',
    # RMON alarms (RFC 2819)
    '1.3.6.1.2.1.16.0.1': 'risingAlarm — RMON threshold crossed (rising)',
    '1.3.6.1.2.1.16.0.2': 'fallingAlarm — RMON threshold crossed (falling)',
    # Entity MIB (RFC 4133)
    '1.3.6.1.2.1.47.2.0.1': 'entConfigChange — entity/hardware configuration changed',
    # BGP (RFC 4273)
    '1.3.6.1.2.1.15.7.1': 'bgpEstablished — BGP session reached Established',
    '1.3.6.1.2.1.15.7.2': 'bgpBackwardTransition — BGP session fell back from higher state',
    # OSPF (RFC 4750) — common ones
    '1.3.6.1.2.1.14.16.2.2': 'ospfNbrStateChange — OSPF neighbor state changed',
    '1.3.6.1.2.1.14.16.2.16': 'ospfIfStateChange — OSPF interface state changed',
    # LLDP (IEEE 802.1AB)
    '1.0.8802.1.1.2.0.0.1': 'lldpRemTablesChange — LLDP neighbor table changed',
}

# ── Enterprise number → vendor (IANA PEN) ────────────────────────────────────

VENDOR_ENTERPRISE = {
    '2':     'IBM',
    '9':     'Cisco',
    '11':    'HPE',
    '43':    '3Com',
    '171':   'D-Link',
    '318':   'APC',
    '674':   'Dell',
    '890':   'Zyxel',
    '1588':  'Brocade',
    '1872':  'Alteon',
    '1916':  'Extreme Networks',
    '1991':  'Foundry/Ruckus',
    '2011':  'Huawei',
    '2021':  'Net-SNMP (UCD)',
    '2272':  'Nortel',
    '2636':  'Juniper',
    '3375':  'F5',
    '4526':  'Netgear',
    '5624':  'Enterasys',
    '6486':  'Alcatel-Lucent',
    '6889':  'Avaya',
    '8072':  'Net-SNMP',
    '9303':  'PacketFront',
    '12356': 'Fortinet',
    '14823': 'Aruba',
    '14988': 'MikroTik',
    '25461': 'Palo Alto',
    '30065': 'Arista',
    '41112': 'Ubiquiti',
}

_ENTERPRISE_PREFIX = '1.3.6.1.4.1.'

# Optional extra descriptions from knowledge_base/trap-descriptions.properties
_EXTRA_DESCRIPTIONS: dict = {}
_EXTRA_LOADED = False


def _load_extra_descriptions():
    """Load every *.properties file in knowledge_base/ (OID = description).
    trap-descriptions.properties (hand-edited) is loaded LAST so manual
    entries override auto-generated ones."""
    global _EXTRA_LOADED
    if _EXTRA_LOADED:
        return
    _EXTRA_LOADED = True
    kb = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'knowledge_base')
    if not os.path.isdir(kb):
        return
    import glob
    files = sorted(glob.glob(os.path.join(kb, '*.properties')))
    # Hand-edited file wins: move it to the end of the load order
    manual = os.path.join(kb, 'trap-descriptions.properties')
    if manual in files:
        files.remove(manual)
        files.append(manual)
    for props in files:
        try:
            with open(props, encoding='utf-8', errors='replace') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#') or '=' not in line:
                        continue
                    oid, desc = line.split('=', 1)
                    _EXTRA_DESCRIPTIONS[oid.strip().lstrip('.')] = desc.strip()
        except OSError:
            pass


def _norm(oid: str) -> str:
    return (oid or '').strip().lstrip('.')


def resolve_oid(oid: str) -> str:
    """Resolve an OID to a human-readable name/description.
    Tries exact match, then progressively strips instance suffixes,
    then falls back to vendor-labelled description for enterprise OIDs."""
    oid = _norm(oid)
    if not oid:
        return ''
    _load_extra_descriptions()

    # Exact then suffix-stripped lookup against both tables
    parts = oid.split('.')
    for cut in range(len(parts), max(len(parts) - 3, 3), -1):
        candidate = '.'.join(parts[:cut])
        if candidate in _EXTRA_DESCRIPTIONS:
            return _EXTRA_DESCRIPTIONS[candidate]
        if candidate in TRAP_OID_NAMES:
            return TRAP_OID_NAMES[candidate]

    # Enterprise subtree → vendor-labelled generic description
    if oid.startswith(_ENTERPRISE_PREFIX):
        rest = oid[len(_ENTERPRISE_PREFIX):].split('.')
        vendor = VENDOR_ENTERPRISE.get(rest[0])
        suffix = '.'.join(rest[1:])
        if vendor:
            return f'{vendor} enterprise notification ({suffix})' if suffix else f'{vendor} enterprise OID'
    return ''


def resolve_trap_name(oid: str) -> str:
    """Resolve an OID to just its short MIB name (e.g. 'extremeFanfailed').
    Entries in the KB are stored as 'name — long description'; this returns
    only the name part. Returns '' when the OID is unknown."""
    full = resolve_oid(oid)
    if not full:
        return ''
    for sep in (' — ', ' - ', ': '):
        if sep in full:
            return full.split(sep, 1)[0].strip()
    # No separator: only treat as a name if it looks like one MIB identifier
    return full if re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', full) else ''


def get_vendor(oid: str) -> str:
    """Map an enterprise OID (1.3.6.1.4.1.<PEN>...) to a vendor name."""
    oid = _norm(oid)
    if oid.startswith(_ENTERPRISE_PREFIX):
        pen = oid[len(_ENTERPRISE_PREFIX):].split('.')[0]
        return VENDOR_ENTERPRISE.get(pen, f'Enterprise {pen}')
    if oid.startswith('1.3.6.1.6.3') or oid.startswith('1.3.6.1.2.1'):
        return 'IETF Standard'
    return 'Unknown'


_SEV_CRITICAL_RE = re.compile(
    r'fail|down|lost|loss|error|crit|overheat|over-temp|psu|power|fan|storm|'
    r'intru|attack|unauth|drop|loop|violat|mismatch|corrupt|exceed|threshold|'
    r'invalid|reboot', re.IGNORECASE)
_SEV_INFO_RE = re.compile(r'\bup\b|restore|normal|recover|establish|online', re.IGNORECASE)


def get_severity(oid: str, generic_type: str = '') -> str:
    """Classify severity as Critical / Warning / Info / Low.
    Uses the SNMPv1 generic type when present, else keywords in the
    resolved OID name."""
    g = str(generic_type)
    if g == '4':                 # authenticationFailure — security relevant
        return 'Critical'
    if g in ('0', '1', '2'):     # coldStart / warmStart / linkDown
        return 'Warning'
    if g in ('3', '5'):          # linkUp / egpNeighborLoss
        return 'Info'

    # Match keywords against the short trap NAME only — long MIB descriptions
    # contain phrases like 'left the down state' that would misclassify
    # benign traps (e.g. linkUp) as Critical.
    name = resolve_trap_name(oid) or _norm(oid)
    low = name.lower()
    if 'authenticationfailure' in low:
        return 'Critical'
    if 'linkdown' in low:
        return 'Warning'
    if 'linkup' in low:
        return 'Info'
    if 'coldstart' in low or 'warmstart' in low:
        return 'Warning'
    if _SEV_INFO_RE.search(name):
        return 'Info'
    if _SEV_CRITICAL_RE.search(name):
        return 'Critical'
    if name:
        return 'Info'
    return 'Low'


# ── Value decoders (used for specific Extreme/standard varbinds) ─────────────

def decode_mau_status(v: str) -> str:
    """RFC 4836 ifMauMediaAvailable-style status codes."""
    return {
        '1': 'other', '2': 'unknown', '3': 'available (link up)',
        '4': 'notAvailable (link down)', '5': 'remoteFault',
        '6': 'invalidSignal', '7': 'remoteJabber', '8': 'remoteLinkLoss',
        '9': 'remoteTest', '10': 'offline', '11': 'autoNegError',
    }.get(str(v).strip(), str(v))


def decode_config_source(v: str) -> str:
    """Common 'configuration change source' enumeration."""
    return {
        '1': 'unknown', '2': 'commandLine (CLI)', '3': 'snmp',
        '4': 'web/http', '5': 'script', '6': 'other-mgmt',
    }.get(str(v).strip(), str(v))


# ── Classifiers ──────────────────────────────────────────────────────────────

def is_config_change_oid(oid: str) -> bool:
    oid = _norm(oid)
    if oid.startswith('1.3.6.1.2.1.47.2.0.1'):   # entConfigChange
        return True
    name = resolve_oid(oid)
    return bool(name and re.search(r'config', name, re.IGNORECASE))


def is_stack_oid(oid: str) -> bool:
    name = resolve_oid(_norm(oid))
    return bool(name and re.search(r'stack', name, re.IGNORECASE))


def is_cpu_oid(oid: str) -> bool:
    name = resolve_oid(_norm(oid))
    return bool(name and re.search(r'cpu|utilization', name, re.IGNORECASE))


def is_secure_version(v: str) -> bool:
    return str(v).strip().lower() in ('v3', '3')
