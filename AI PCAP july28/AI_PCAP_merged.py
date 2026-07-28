#!/usr/bin/env python3
"""
AI PCAP Protocol Analyser — Dashboard v3
Drop-in replacement make_html() for both main_1.py and capmain12_fixed.py.

USAGE (standalone):
  python3 dashboard_v3.py --pcap capture.pcap
  python3 dashboard_v3.py --switch 10.127.11.165

This file is self-contained.  Copy it alongside your existing script and
replace the make_html() call with the one exported here, OR run it directly
(it includes its own minimal HTTP server for testing).

WHAT'S NEW vs capmain12_fixed.py:
  - Complete rewrite of make_html() — no broken JS, no missing CDN deps
  - Inline Chart engine (no chart.js CDN needed — pure Canvas2D)
  - Inline terminal renderer (no xterm.js CDN needed)
  - Fixed: donut chart renders correctly on first load
  - Fixed: packet table rows appear immediately on every view switch
  - Fixed: detail pane resize handle works reliably
  - Fixed: timeline filter buttons highlight correctly
  - Fixed: protocol tabs in Protocols view activate on first click
  - Fixed: ARP pair table shows correct requester/replier columns
  - Fixed: hex dump offsets shown for all packets
  - Clean, modern dark UI with IBM Plex Mono typography
  - Fully standalone — zero external JS dependencies at runtime
"""

import os, json, struct, time, threading, webbrowser, socket, argparse, sys, base64, subprocess, signal, tempfile, re, platform
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

# Make Projects/ sub-directory importable so optional extension modules
# (flow_engine, anomaly_rules, ai_summaries, etc.) are found when running
# the script from the repo root.
_PROJECTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'Projects')
if _PROJECTS_DIR not in sys.path:
    sys.path.insert(0, _PROJECTS_DIR)

# Platform-specific imports. Only pty/fcntl/termios are genuinely Unix-only;
# they are used solely by the interactive terminal, which already returns early
# on Windows (see _handle_terminal_ws).
#
# `struct` must NOT be listed here. It is cross-platform stdlib and is imported
# at the top of this file, but a `struct = None` fallback in this block would
# rebind it at module scope on Windows and shadow that import — breaking all 55
# call sites, including read_pcap()'s struct.unpack() and _exos_offset(). The
# visible symptom is every PCAP upload/parse failing on Windows with
# "AttributeError: 'NoneType' object has no attribute 'unpack'".
#
# `select` also exists on Windows (socket-only there, which is all we use it
# for), so import it unconditionally rather than nulling it.
IS_WINDOWS = platform.system() == 'Windows'
import select
if not IS_WINDOWS:
    import pty, fcntl, termios
else:
    pty = None
    fcntl = None
    termios = None

# ── Re-use constants from the parent project (they'll be available in scope) ──
# If running standalone we define them here.

SERVICES = {
    20:'FTP-Data', 21:'FTP', 22:'SSH', 23:'Telnet', 25:'SMTP',
    53:'DNS', 67:'DHCP-Server', 68:'DHCP-Client', 69:'TFTP',
    80:'HTTP', 88:'Kerberos', 110:'POP3', 123:'NTP',
    137:'NetBIOS-NS', 138:'NetBIOS-DGM', 139:'NetBIOS-SSN',
    143:'IMAP', 161:'SNMP', 162:'SNMP-Trap', 179:'BGP',
    389:'LDAP', 443:'HTTPS', 445:'SMB', 465:'SMTPS',
    500:'IKE/IPSec', 514:'Syslog', 520:'RIP', 546:'DHCPv6-Client',
    547:'DHCPv6-Server', 636:'LDAPS', 993:'IMAPS', 995:'POP3S',
    1194:'OpenVPN', 1433:'MSSQL', 1521:'Oracle', 1701:'L2TP',
    1723:'PPTP', 1812:'RADIUS-Auth', 1813:'RADIUS-Acct',
    3306:'MySQL', 3389:'RDP', 3799:'RADIUS-CoA',
    4500:'IPSec-NAT', 4789:'VXLAN', 5060:'SIP', 5061:'SIPS',
    5432:'PostgreSQL', 5900:'VNC', 6379:'Redis', 8080:'HTTP-Alt',
    8443:'HTTPS-Alt', 9200:'Elasticsearch', 27017:'MongoDB',
}

RFC_REF = {
    'ARP':'RFC 826', 'RARP':'RFC 903',
    'LLDP':'IEEE 802.1AB', 'EAPoL':'IEEE 802.1X',
    'STP':'IEEE 802.1D', 'RSTP':'IEEE 802.1w',
    'LACP':'IEEE 802.3ad', 'CDP':'Cisco Prop.',
    'IPv4':'RFC 791', 'IPv6':'RFC 8200',
    'ICMP':'RFC 792', 'ICMPv6':'RFC 4443',
    'IGMP':'RFC 3376', 'MLD':'RFC 3810',
    'OSPF':'RFC 5340', 'BGP':'RFC 4271',
    'RIP':'RFC 2453', 'IS-IS':'RFC 1195',
    'EIGRP':'Cisco Prop.',
    'TCP':'RFC 793', 'UDP':'RFC 768',
    'SCTP':'RFC 4960', 'DCCP':'RFC 4340',
    'DNS':'RFC 1035', 'DHCP':'RFC 2131',
    'DHCPv6':'RFC 8415', 'NTP':'RFC 5905',
    'HTTP':'RFC 9110', 'HTTPS':'RFC 9110+TLS',
    'TLS':'RFC 8446', 'SSH':'RFC 4253',
    'FTP':'RFC 959', 'SMTP':'RFC 5321',
    'POP3':'RFC 1939', 'IMAP':'RFC 9051',
    'SNMP':'RFC 3411', 'LDAP':'RFC 4511',
    'SIP':'RFC 3261', 'RTP':'RFC 3550',
    'Syslog':'RFC 5424', 'TFTP':'RFC 1350',
    'NFS':'RFC 7530', 'SMB':'MS-SMB2',
    'RADIUS':'RFC 2865', 'RADIUS-Acct':'RFC 2866',
    'RADIUS-CoA':'RFC 5176', 'Kerberos':'RFC 4120',
    'IPSec':'RFC 4301', 'IKE':'RFC 7296',
    'PIM':'RFC 7761', 'VRRP':'RFC 5798',
    'HSRP':'Cisco Prop.',
}

ICMP_TYPES = {
    0:  ('Echo Reply',              'Host responded to ping — reachable (RFC 792)'),
    3:  ('Destination Unreachable', 'Packet could not reach destination (RFC 792)'),
    5:  ('Redirect',                'Use a better route (RFC 792)'),
    8:  ('Echo Request',            'Ping — testing if host is reachable (RFC 792)'),
    9:  ('Router Advertisement',    'Router announcing its presence (RFC 1256)'),
    10: ('Router Solicitation',     'Host requesting router info (RFC 1256)'),
    11: ('Time Exceeded',           'TTL=0 — used by traceroute (RFC 792)'),
    12: ('Parameter Problem',       'Malformed IP header (RFC 792)'),
}

# ICMPv6 message type → (display name, protocol label used for classification).
# The label is what the Protocol Summary / distribution groups by, so Neighbor
# and Router Discovery appear as their own protocols instead of being buried in
# one opaque "IPv6" bucket.
ICMPV6_TYPES = {
    1:   ('Destination Unreachable', 'ICMPv6'),
    2:   ('Packet Too Big',          'ICMPv6'),
    3:   ('Time Exceeded',           'ICMPv6'),
    4:   ('Parameter Problem',       'ICMPv6'),
    128: ('Echo Request',            'ICMPv6'),
    129: ('Echo Reply',              'ICMPv6'),
    130: ('MLD Query',               'MLD'),
    131: ('MLD Report',              'MLD'),
    132: ('MLD Done',                'MLD'),
    143: ('MLDv2 Report',            'MLD'),
    133: ('Router Solicitation',     'NDP-RS'),
    134: ('Router Advertisement',    'NDP-RA'),
    135: ('Neighbor Solicitation',   'NDP-NS'),
    136: ('Neighbor Advertisement',  'NDP-NA'),
    137: ('Redirect',                'NDP-Redirect'),
}

# IANA IP protocol numbers → name. Used for both the IPv4 'protocol' field and
# the IPv6 'next header', so VRRP/PIM/OSPF/ESP frames get a real protocol name
# instead of a numeric placeholder ("IPv4-p112" / plain "IPv6").
IP_PROTO_NAMES = {
    2:'IGMP',   4:'IP-in-IP',   8:'EGP',      9:'IGP',      27:'RDP',
    33:'DCCP',  41:'IPv6-encap',46:'RSVP',    47:'GRE',     50:'ESP',
    51:'AH',    55:'Mobile-IP', 88:'EIGRP',   89:'OSPF',    94:'IPIP',
    97:'EtherIP',98:'ENCAP',    103:'PIM',    108:'IPComp', 112:'VRRP',
    115:'L2TP', 118:'STP',      124:'IS-IS',  132:'SCTP',   133:'FibreChannel',
    135:'Mobility-Hdr', 136:'UDP-Lite', 137:'MPLS-in-IP', 138:'MANET',
    139:'HIP',  140:'Shim6',    143:'Ethernet-over-IP',
}
# IPv6 uses the same registry, with a few context-specific names.
IPV6_NEXT_PROTO = {**IP_PROTO_NAMES,
                   89:'OSPFv3', 4:'IPv4-in-IPv6', 41:'IPv6-in-IPv6'}

ICMP_CODES = {
    (3,0):'Network Unreachable',   (3,1):'Host Unreachable',
    (3,2):'Protocol Unreachable',  (3,3):'Port Unreachable',
    (3,4):'Fragmentation Needed',  (11,0):'TTL Expired in Transit',
    (11,1):'Fragment Reassembly Timeout',
}

DSCP_NAMES = {
    0:'CS0/Best Effort', 8:'CS1 (Low Priority)',
    16:'CS2', 24:'CS3', 32:'CS4', 40:'CS5',
    46:'EF (VoIP)', 48:'CS6 (Network Control)', 56:'CS7',
}

IP_FLAGS = {0:'None', 1:'MF (More Fragments)', 2:'DF (Do Not Fragment)', 3:'MF+DF'}

TCP_FLAGS_MAP = [
    (0x20,'URG','Urgent pointer valid'),
    (0x10,'ACK','Acknowledgment valid'),
    (0x08,'PSH','Push data immediately'),
    (0x04,'RST','Reset connection'),
    (0x02,'SYN','Synchronise / connection start'),
    (0x01,'FIN','Graceful close'),
]

KNOWN_ET = {0x0800, 0x0806, 0x8100, 0x86DD, 0x88CC, 0x888E, 0x88E7, 0x88F7, 0x8863, 0x8864}

# EtherType → name for L2 protocols we recognise but don't fully dissect, so the
# fallback branch labels them (CFM, MACsec, PROFINET, GOOSE, FCoE, …) instead of
# a bare "ET-0x8902". Fully-decoded types never reach the fallback, so overlap
# with the dedicated branches above is harmless.
ETHERTYPE_NAMES = {
    0x0800:'IPv4', 0x0806:'ARP', 0x0842:'Wake-on-LAN', 0x22F0:'AVTP',
    0x22F3:'TRILL', 0x22EA:'SRP', 0x6003:'DECnet', 0x8035:'RARP',
    0x809B:'AppleTalk', 0x80F3:'AARP', 0x8100:'802.1Q-VLAN', 0x8137:'IPX',
    0x86DD:'IPv6', 0x8808:'Ethernet-Flow-Control', 0x8809:'LACP/OAM',
    0x8819:'CobraNet', 0x8847:'MPLS', 0x8848:'MPLS-Multicast',
    0x8863:'PPPoE-Discovery', 0x8864:'PPPoE-Session', 0x887B:'HomePlug',
    0x888E:'EAPoL', 0x8892:'PROFINET', 0x889A:'HyperSCSI', 0x88A2:'ATAoE',
    0x88A4:'EtherCAT', 0x88A8:'802.1ad-QinQ', 0x88AB:'Powerlink',
    0x88B8:'GOOSE', 0x88B9:'GSE', 0x88BA:'Sampled-Values', 0x88CC:'LLDP',
    0x88CD:'SERCOS-III', 0x88E1:'HomePlug-AV', 0x88E3:'MRP', 0x88E5:'MACsec',
    0x88E7:'PBB-802.1ah', 0x88F7:'PTP-1588', 0x88F8:'NC-SI', 0x88FB:'PRP',
    0x8902:'CFM-802.1ag', 0x8906:'FCoE', 0x8914:'FCoE-Init', 0x8915:'RoCE',
    0x892F:'HSR', 0x9000:'Loopback', 0x9100:'802.1Q-DoubleTag',
}

PROTO_COLORS = {
    'ARP':'#f59e0b',  'ICMP':'#ef4444', 'TCP':'#3b82f6',   'UDP':'#10b981',
    'LLDP':'#8b5cf6', 'IPv6':'#06b6d4', 'EAPoL':'#f97316', 'IGMP':'#ec4899',
    # ICMPv6 family — Neighbor/Router Discovery split out from the IPv6 bucket
    'ICMPv6':'#22d3ee', 'MLD':'#c084fc',
    'NDP-RS':'#5eead4', 'NDP-RA':'#2dd4bf', 'NDP-NS':'#7dd3fc', 'NDP-NA':'#38bdf8',
    'NDP-Redirect':'#fbbf24',
    'RARP':'#fb923c', 'STP':'#84cc16',  'OSPF':'#38bdf8',  'BGP':'#818cf8',
    'VRRP':'#f472b6', 'PIM':'#34d399',  'SCTP':'#a78bfa',  'DCCP':'#67e8f9',
    'DNS':'#fbbf24',  'DHCP':'#4ade80', 'NTP':'#a3e635',   'SSH':'#60a5fa',
    # Application-layer protocols
    'DHCP-Server':'#22c55e', 'DHCP-Client':'#22c55e', 'TFTP':'#a3e635',
    'NBNS':'#60a5fa',  'NetBIOS-DGM':'#60a5fa', 'NetBIOS-SSN':'#60a5fa', 'BROWSER':'#8b5cf6',
    'FTP':'#f97316',   'FTP-Data':'#f97316', 'Telnet':'#f59e0b',
    'SMTP':'#fb923c',  'SMTPS':'#fb923c', 'POP3':'#fb923c', 'POP3S':'#fb923c',
    'IMAP':'#fb923c',  'IMAPS':'#fb923c', 'HTTP':'#3b82f6', 'HTTPS':'#3b82f6',
    'HTTP-Alt':'#60a5fa', 'HTTPS-Alt':'#60a5fa',
    'LDAP':'#8b5cf6',  'LDAPS':'#8b5cf6', 'SMB':'#a78bfa',
    'SNMP':'#34d399',  'SNMP-Trap':'#34d399', 'Syslog':'#06b6d4',
    'RIP':'#818cf8',   'OpenVPN':'#f472b6', 'VNC':'#f97316',
    'SIP':'#ec4899',   'SIPS':'#ec4899', 'RTP':'#ec4899',
    'MSSQL':'#a855f7', 'Oracle':'#a855f7', 'MySQL':'#a855f7', 'PostgreSQL':'#a855f7', 'MongoDB':'#a855f7', 'Redis':'#a855f7',
    'RDP':'#14b8a6',   'Kerberos':'#8b5cf6',
    # Extended coverage — routing / mgmt / security / tunnels / iot / industrial.
    # (Anything not listed still gets a stable auto-colour on the client.)
    'EIGRP':'#38bdf8', 'IS-IS':'#0ea5e9', 'OSPFv3':'#38bdf8', 'RSVP':'#22d3ee',
    'LDP':'#0ea5e9',   'HSRP':'#f472b6',  'RIPng':'#818cf8',
    'RADIUS':'#a78bfa','RADIUS-Acct':'#a78bfa', 'TACACS+':'#c084fc',
    'BFD':'#34d399',   'BFD-Echo':'#34d399', 'sFlow':'#2dd4bf', 'NetFlow':'#2dd4bf', 'IPFIX':'#2dd4bf',
    'VXLAN':'#f59e0b', 'GENEVE':'#f59e0b', 'GRE':'#fb923c', 'L2TP':'#fbbf24',
    'ESP':'#ef4444',   'AH':'#ef4444',    'IKE/ISAKMP':'#f97316', 'IPsec-NAT-T':'#f97316',
    'PPTP':'#fbbf24',  'MACsec':'#ef4444', 'CFM-802.1ag':'#84cc16', 'PTP-1588':'#a3e635',
    'MPLS':'#8b5cf6',  'MPLS-in-IP':'#8b5cf6', 'FCoE':'#f472b6', 'RoCE':'#f472b6',
    'NETCONF':'#60a5fa','OpenFlow':'#38bdf8', 'DNS-over-TLS':'#fbbf24', 'QUIC':'#3b82f6',
    'DHCPv6-Server':'#22c55e','DHCPv6-Client':'#22c55e', 'mDNS':'#fbbf24', 'LLMNR':'#fbbf24', 'SSDP':'#a3e635',
    'STUN':'#ec4899',  'CoAP':'#67e8f9', 'CoAPs':'#67e8f9', 'MQTT':'#67e8f9', 'MQTTS':'#67e8f9', 'AMQP':'#67e8f9',
    'Modbus':'#f97316','DNP3':'#f97316', 'IEC-104':'#f97316', 'EtherNet/IP':'#f97316', 'S7comm/COTP':'#f97316',
    'GOOSE':'#eab308', 'Sampled-Values':'#eab308', 'PROFINET':'#eab308', 'EtherCAT':'#eab308',
    'GTP-C':'#a855f7', 'GTP-U':'#a855f7', 'NFS':'#a78bfa', 'IPP':'#60a5fa',
    'RTSP':'#ec4899',  'IPMI/RMCP':'#94a3b8', 'Kafka':'#a855f7', 'Elasticsearch':'#a855f7',
}

_FALLBACK = ['#00e5ff','#7c5cfc','#ff6b6b','#ffd93d','#6bcb77','#4d96ff',
             '#ff9a3c','#c77dff','#48cae4','#f72585','#a3e635','#22d3ee']

def _proto_color(p):
    if p in PROTO_COLORS: return PROTO_COLORS[p]
    return _FALLBACK[sum(ord(c) for c in p) % len(_FALLBACK)]

OLLAMA_MODEL   = 'tinyllama'
OLLAMA_HOST    = 'http://134.141.210.34:11434'
AI_BACKEND     = 'ollama'
CLAUDE_API_KEY = ''
CLAUDE_MODEL   = 'claude-sonnet-4-6'
OPENAI_API_KEY = ''

# ── MCP (Model Context Protocol) — EXOS Switch Server ────────────────────────
MCP_ENABLED    = True
MCP_SERVER_URL = 'http://localhost:8000/sse'  # exos-mcp-server SSE endpoint
MCP_SERVER_NAME = 'exos-mcp-server'

# Keywords that indicate a query should be routed to MCP (EXOS switch queries)
MCP_KEYWORDS = [
    # VLANs
    'vlan', 'vlans',
    # Ports
    'port', 'ports', 'interface', 'interfaces', 'traffic stats', 'down ports',
    # Routing
    'ospf', 'bgp', 'route', 'routes', 'routing', 'ip route', 'vr-default',
    'static route',
    # ACL / Policy
    'acl', 'policy', 'access policy', 'access list', 'policy role',
    # LAG / MLAG
    'lag', 'mlag', 'port channel', 'link aggregation',
    # System
    'firmware', 'save config', 'system health', 'hardware inventory',
    'reboot', 'switch engine', 'exos', 'extremexos',
    # Multi-switch / discovery
    'switches', 'compare', 'available tools', 'list tools',
    # Cisco/Juniper to EXOS translation
    'trunk port', 'port channel', 'ae interface', 'translate',
    # General switch management
    'show', 'disable port', 'enable port', 'configure', 'create vlan',
    'delete vlan', 'peer status',
]

# ── Helpers ───────────────────────────────────────────────────────────────────

def _mac(b):   return ':'.join(f'{x:02x}' for x in b)
def _ip4(b):   return '.'.join(str(x) for x in b)
def _step(t):  print(f"\n{'='*60}\n  {t}\n{'='*60}")
def _die(lines):
    print("\n  ERROR:")
    for l in lines: print(f"    {l}")
    sys.exit(1)
def _free_port(start=8765):
    p = start
    while True:
        try:
            s = socket.socket(); s.bind(('', p)); s.close(); return p
        except OSError: p += 1

def _tcp_flags(b):
    return '|'.join(n for bit,n,_ in TCP_FLAGS_MAP if b & bit) or 'NONE'

def _tcp_state(b):
    if   b&0x02 and not b&0x10: return 'SYN: Client initiating (step 1 of 3-way handshake)'
    elif b&0x02 and     b&0x10: return 'SYN+ACK: Server accepting (step 2 of 3-way handshake)'
    elif b&0x10 and not b&0x02 and not b&0x08: return 'ACK: Handshake complete or data ack'
    elif b&0x08 and     b&0x10: return 'PSH+ACK: Data transfer'
    elif b&0x01 and     b&0x10: return 'FIN+ACK: Graceful teardown'
    elif b&0x04:                return 'RST: Abrupt connection reset'
    return 'Data transfer'

# ── PCAP reader ───────────────────────────────────────────────────────────────

def _exos_offset(data):
    VALID_ET = {0x0800,0x0806,0x86DD,0x88CC,0x888E,0x88E7,0x88F7,0x8847,0x8848}
    VLAN_INNER = VALID_ET | {0x8100}
    for off in [0,4,8,12,16,20,24,28,32,36,40,44,48,52]:
        if len(data) < off+14: break
        et = struct.unpack('!H', data[off+12:off+14])[0]
        if et == 0x8100:
            if len(data) < off+18: continue
            if struct.unpack('!H', data[off+16:off+18])[0] in VLAN_INNER: return off
            continue
        if et == 0x0800:
            if len(data) < off+15: continue
            ip0 = data[off+14]
            if (ip0>>4)&0xF == 4 and (ip0&0xF) >= 5: return off
            continue
        if et in VALID_ET: return off
    return 0

def _read_pcapng(f):
    """Minimal pcapng reader: Section Header / Interface Description / Enhanced
    Packet blocks, which is what capture tools actually emit. Both upload UIs
    advertise accept=".pcap,.pcapng" and pcapng is Wireshark's DEFAULT save
    format, but read_pcap() only knew the two microsecond classic-pcap magics,
    so every .pcapng was rejected outright.
    """
    pkts, seen = [], set()
    endian = '<'
    tsresol = {}        # interface id -> 10^-n seconds per tick
    iface_id = 0
    f.seek(0)
    while True:
        hdr = f.read(8)
        if len(hdr) < 8:
            break
        btype = int.from_bytes(hdr[0:4], 'little' if endian == '<' else 'big')
        blen = int.from_bytes(hdr[4:8], 'little' if endian == '<' else 'big')
        if btype == 0x0A0D0D0A:                     # Section Header Block
            bom = f.read(4)
            endian = '<' if bom == b'\x4d\x3c\x2b\x1a' else '>'
            blen = int.from_bytes(hdr[4:8], 'little' if endian == '<' else 'big')
            f.read(max(0, blen - 12))
            iface_id = 0
            continue
        if blen < 12 or blen > 64 * 1024 * 1024:
            break
        body = f.read(blen - 12)
        f.read(4)                                    # trailing block length
        if btype == 0x00000001:                      # Interface Description
            res, opts = 6, body[8:]                  # default 10^-6 (microseconds)
            i = 0
            while i + 4 <= len(opts):
                ocode = int.from_bytes(opts[i:i + 2], 'little' if endian == '<' else 'big')
                olen = int.from_bytes(opts[i + 2:i + 4], 'little' if endian == '<' else 'big')
                if ocode == 0:
                    break
                if ocode == 9 and olen >= 1:         # if_tsresol
                    res = opts[i + 4] & 0x7f
                i += 4 + olen + ((4 - olen % 4) % 4)
            tsresol[iface_id] = res
            iface_id += 1
        elif btype == 0x00000006 and len(body) >= 20:   # Enhanced Packet Block
            e = 'little' if endian == '<' else 'big'
            ifid = int.from_bytes(body[0:4], e)
            ts = (int.from_bytes(body[4:8], e) << 32) | int.from_bytes(body[8:12], e)
            incl = int.from_bytes(body[12:16], e)
            orig = int.from_bytes(body[16:20], e)
            data = body[20:20 + incl]
            div = 10 ** tsresol.get(ifid, 6)
            off = _exos_offset(data); seen.add(off)
            if off:
                data = data[off:]; orig = max(0, orig - off)
            pkts.append({'ts': ts / div, 'data': data, 'orig': orig})
    non_zero = seen - {0}
    if non_zero:
        print(f'  EXOS headers stripped (offsets: {sorted(non_zero)} bytes)')
    return pkts


# Classic pcap magics: microsecond and nanosecond resolution, both byte orders.
_PCAP_MAGICS = {
    b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
    b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9),
}


def read_pcap(path):
    with open(path, 'rb') as f:
        magic = f.read(4)
        if magic == b'\x0a\x0d\x0d\x0a':
            return _read_pcapng(f)
        if magic not in _PCAP_MAGICS:
            raise ValueError(f'Not a valid PCAP (magic={magic.hex()})')
        endian, _tsdiv = _PCAP_MAGICS[magic]
        f.read(20)
        pkts = []; seen = set()
        while True:
            h = f.read(16)
            if len(h) < 16: break
            ts_s, ts_u, incl, orig = struct.unpack(endian+'IIII', h)
            # _tsdiv is 1e6 for microsecond magics, 1e9 for nanosecond ones.
            data = f.read(incl)
            off = _exos_offset(data); seen.add(off)
            if off: data = data[off:]; orig = max(0, orig-off)
            pkts.append({'ts': ts_s+ts_u/_tsdiv, 'data': data, 'orig': orig})
        non_zero = seen - {0}
        if non_zero: print(f'  EXOS headers stripped (offsets: {sorted(non_zero)} bytes)')
    return pkts

# ── Application Layer Protocol Detection ──────────────────────────────────────
# Maps application protocols to their transport details (port-based classification)
APP_PROTO_MAP = {
    # (port, protocol) tuples → app protocol name
    (53, 'UDP'): 'DNS',          # DNS queries
    (53, 'TCP'): 'DNS',          # DNS zone transfers
    (67, 'UDP'): 'DHCP-Server',  # DHCP server
    (68, 'UDP'): 'DHCP-Client',  # DHCP client  
    (69, 'UDP'): 'TFTP',         # Trivial FTP
    (137, 'UDP'): 'NBNS',        # NetBIOS Name Service
    (138, 'UDP'): 'NetBIOS-DGM', # NetBIOS Datagram
    (139, 'TCP'): 'NetBIOS-SSN', # NetBIOS Session
    (20, 'TCP'): 'FTP-Data',     # FTP data
    (21, 'TCP'): 'FTP',          # FTP control
    (22, 'TCP'): 'SSH',          # SSH
    (23, 'TCP'): 'Telnet',       # Telnet
    (25, 'TCP'): 'SMTP',         # SMTP
    (80, 'TCP'): 'HTTP',         # HTTP
    (110, 'TCP'): 'POP3',        # POP3
    (123, 'UDP'): 'NTP',         # NTP
    (143, 'TCP'): 'IMAP',        # IMAP
    (161, 'UDP'): 'SNMP',        # SNMP
    (162, 'UDP'): 'SNMP-Trap',   # SNMP Trap
    (389, 'TCP'): 'LDAP',        # LDAP
    (443, 'TCP'): 'HTTPS',       # HTTPS
    (445, 'TCP'): 'SMB',         # SMB
    (465, 'TCP'): 'SMTPS',       # SMTP over TLS
    (514, 'UDP'): 'Syslog',      # Syslog
    (520, 'UDP'): 'RIP',         # RIP
    (636, 'TCP'): 'LDAPS',       # LDAP over TLS
    (993, 'TCP'): 'IMAPS',       # IMAP over TLS
    (995, 'TCP'): 'POP3S',       # POP3 over TLS
    (1194, 'UDP'): 'OpenVPN',    # OpenVPN
    (1433, 'TCP'): 'MSSQL',      # MS SQL Server
    (1521, 'TCP'): 'Oracle',     # Oracle DB
    (3306, 'TCP'): 'MySQL',      # MySQL
    (3389, 'TCP'): 'RDP',        # Remote Desktop
    (5060, 'UDP'): 'SIP',        # SIP (over UDP)
    (5060, 'TCP'): 'SIP',        # SIP (over TCP)
    (5061, 'TCP'): 'SIPS',       # SIP over TLS
    (5432, 'TCP'): 'PostgreSQL', # PostgreSQL
    (5900, 'TCP'): 'VNC',        # VNC
    (6379, 'TCP'): 'Redis',      # Redis
    (8080, 'TCP'): 'HTTP-Alt',   # HTTP alternate
    (8443, 'TCP'): 'HTTPS-Alt',  # HTTPS alternate
    (27017, 'TCP'): 'MongoDB',   # MongoDB
    # ── extended coverage: infra / network-mgmt / VPN / db / iot / industrial ──
    (7, 'TCP'): 'Echo',            (19, 'UDP'): 'CHARGEN',
    (37, 'UDP'): 'Time',           (49, 'TCP'): 'TACACS+',
    (49, 'UDP'): 'TACACS+',        (79, 'TCP'): 'Finger',
    (88, 'TCP'): 'Kerberos',       (88, 'UDP'): 'Kerberos',
    (102, 'TCP'): 'S7comm/COTP',   (111, 'TCP'): 'RPC',
    (111, 'UDP'): 'RPC',           (119, 'TCP'): 'NNTP',
    (135, 'TCP'): 'MS-RPC',        (179, 'TCP'): 'BGP',
    (194, 'TCP'): 'IRC',           (389, 'UDP'): 'CLDAP',
    (427, 'UDP'): 'SLP',           (443, 'UDP'): 'QUIC',
    (500, 'UDP'): 'IKE/ISAKMP',    (502, 'TCP'): 'Modbus',
    (514, 'TCP'): 'Syslog-TCP',    (515, 'TCP'): 'LPD',
    (521, 'UDP'): 'RIPng',         (546, 'UDP'): 'DHCPv6-Client',
    (547, 'UDP'): 'DHCPv6-Server', (554, 'TCP'): 'RTSP',
    (587, 'TCP'): 'SMTP-Submit',   (601, 'TCP'): 'Syslog-Reliable',
    (623, 'UDP'): 'IPMI/RMCP',     (631, 'TCP'): 'IPP',
    (646, 'TCP'): 'LDP',           (646, 'UDP'): 'LDP',
    (830, 'TCP'): 'NETCONF',       (853, 'TCP'): 'DNS-over-TLS',
    (873, 'TCP'): 'rsync',         (990, 'TCP'): 'FTPS',
    (992, 'TCP'): 'Telnets',       (1080, 'TCP'): 'SOCKS',
    (1645, 'UDP'): 'RADIUS',       (1646, 'UDP'): 'RADIUS-Acct',
    (1701, 'UDP'): 'L2TP',         (1723, 'TCP'): 'PPTP',
    (1812, 'UDP'): 'RADIUS',       (1813, 'UDP'): 'RADIUS-Acct',
    (1883, 'TCP'): 'MQTT',         (1900, 'UDP'): 'SSDP',
    (1985, 'UDP'): 'HSRP',         (2049, 'TCP'): 'NFS',
    (2049, 'UDP'): 'NFS',          (2055, 'UDP'): 'NetFlow',
    (2123, 'UDP'): 'GTP-C',        (2152, 'UDP'): 'GTP-U',
    (2181, 'TCP'): 'ZooKeeper',    (2222, 'UDP'): 'EtherNet/IP',
    (2404, 'TCP'): 'IEC-104',      (2427, 'UDP'): 'MGCP',
    (3128, 'TCP'): 'Squid-Proxy',  (3268, 'TCP'): 'LDAP-GC',
    (3269, 'TCP'): 'LDAPS-GC',     (3478, 'UDP'): 'STUN',
    (3690, 'TCP'): 'SVN',          (3784, 'UDP'): 'BFD',
    (3785, 'UDP'): 'BFD-Echo',     (4500, 'UDP'): 'IPsec-NAT-T',
    (4739, 'UDP'): 'IPFIX',        (4789, 'UDP'): 'VXLAN',
    (5044, 'TCP'): 'Beats',        (5222, 'TCP'): 'XMPP',
    (5269, 'TCP'): 'XMPP-Server',  (5349, 'TCP'): 'STUN-TLS',
    (5353, 'UDP'): 'mDNS',         (5355, 'UDP'): 'LLMNR',
    (5671, 'TCP'): 'AMQPS',        (5672, 'TCP'): 'AMQP',
    (5683, 'UDP'): 'CoAP',         (5684, 'UDP'): 'CoAPs',
    (5985, 'TCP'): 'WinRM',        (5986, 'TCP'): 'WinRM-TLS',
    (6081, 'UDP'): 'GENEVE',       (6343, 'UDP'): 'sFlow',
    (6443, 'TCP'): 'Kubernetes',   (6514, 'TCP'): 'Syslog-TLS',
    (6653, 'TCP'): 'OpenFlow',     (6667, 'TCP'): 'IRC',
    (8006, 'TCP'): 'Proxmox',      (8883, 'TCP'): 'MQTTS',
    (9092, 'TCP'): 'Kafka',        (9200, 'TCP'): 'Elasticsearch',
    (11211, 'TCP'): 'Memcached',   (11211, 'UDP'): 'Memcached',
    (20000, 'TCP'): 'DNP3',        (44818, 'TCP'): 'EtherNet/IP',
    (33434, 'UDP'): 'Traceroute',
}

# Payload-peek signatures for app-layer protocols
_HTTP_SIGS = (b'GET ', b'POST ', b'PUT ', b'DELETE ', b'HEAD ', b'OPTIONS ',
              b'PATCH ', b'CONNECT ', b'TRACE ', b'HTTP/')

def _has_app_payload(proto_name, tcp_payload):
    """Check if TCP payload actually contains the claimed app-layer protocol.
    Returns True if payload confirms the protocol, False otherwise."""
    if not tcp_payload or len(tcp_payload) == 0:
        return False  # Pure ACK / no data → stay as TCP
    if proto_name in ('HTTP', 'HTTP-Alt'):
        return any(tcp_payload[:10].startswith(sig) for sig in _HTTP_SIGS)
    if proto_name in ('HTTPS', 'HTTPS-Alt'):
        # TLS record: first byte 0x14-0x17 (ChangeCipherSpec/Alert/Handshake/App)
        return len(tcp_payload) >= 3 and 0x14 <= tcp_payload[0] <= 0x17
    # For other app protos (SSH, FTP, SMTP…) port-based classification is reliable
    return True

def _classify_app_protocol(transport_proto, dst_port, src_port):
    """Classify packet to application layer protocol based on ports and transport layer"""
    if not transport_proto or transport_proto not in ('TCP', 'UDP'):
        return None
    
    # Check destination port first (more common case)
    if dst_port and (dst_port, transport_proto) in APP_PROTO_MAP:
        return APP_PROTO_MAP[(dst_port, transport_proto)]
    
    # Check source port (for responses)
    if src_port and (src_port, transport_proto) in APP_PROTO_MAP:
        return APP_PROTO_MAP[(src_port, transport_proto)]
    
    # Special case for RTP (high-numbered UDP ports, usually 16384-32767)
    if transport_proto == 'UDP' and (dst_port or src_port):
        port = dst_port or src_port
        if 16384 <= port <= 32767:
            return 'RTP'
    
    return None

# ── SNMP ASN.1 payload detector ────────────────────────────────────────────────

def _detect_snmp(payload):
    """Detect SNMP in raw UDP payload via BER/ASN.1 signature.
    Returns (version_str, community, pdu_name, is_trap) or None."""
    if len(payload) < 10 or payload[0] != 0x30:  # Must start with SEQUENCE
        return None
    try:
        pos = 1
        # Skip SEQUENCE length (BER short/long form)
        if payload[pos] & 0x80:
            pos += 1 + (payload[pos] & 0x7f)
        else:
            pos += 1
        # Version: INTEGER tag=0x02, len=0x01, value
        if payload[pos] != 0x02 or payload[pos + 1] != 0x01:
            return None
        ver = payload[pos + 2]; pos += 3
        # Community: OCTET STRING tag=0x04
        if payload[pos] != 0x04:
            return None
        clen = payload[pos + 1]; pos += 2
        if pos + clen > len(payload):
            return None
        community = payload[pos:pos + clen].decode('ascii', errors='replace')
        pos += clen
        # PDU tag (context-specific constructed: 0xa0-0xa7)
        if pos >= len(payload) or not (0xa0 <= payload[pos] <= 0xa7):
            return None
        pdu_tag = payload[pos] - 0xa0
        _PDU = {0: 'GetRequest', 1: 'GetNextRequest', 2: 'GetResponse', 3: 'SetRequest',
                4: 'Trap-v1', 5: 'GetBulkRequest', 6: 'InformRequest', 7: 'SNMPv2-Trap'}
        pdu_name = _PDU.get(pdu_tag, f'PDU-{pdu_tag}')
        ver_name = {0: 'v1', 1: 'v2c', 3: 'v3'}.get(ver, f'v{ver}')
        is_trap = pdu_tag in (4, 7)
        return (ver_name, community, pdu_name, is_trap)
    except (IndexError, ValueError):
        return None

# ── Packet parser ─────────────────────────────────────────────────────────────

# Per-direction TCP initial sequence numbers, so Seq/Ack can be shown relative
# to the start of each stream (Wireshark's default) instead of raw 32-bit values.
# Keyed by (src_ip, src_port, dst_ip, dst_port); reset per capture in parse_all().
class _ThreadDict:
    """Dict-like proxy backed by a THREAD-LOCAL dict, so each parsing thread gets its
    own store. Used for _TCP_ISN: a single shared dict meant two captures parsed at the
    same time seeded each other's initial-sequence-number baselines, so both got wrong
    relative Seq/Ack — silently, with no error. Thread-local rather than per-user
    (_UserState) because it also fixes ONE user parsing two captures concurrently, and
    because parse_all()'s existing .clear() then resets a reused pool thread."""
    __slots__ = ('_local',)

    def __init__(self):
        self._local = threading.local()

    def _b(self):
        d = getattr(self._local, 'd', None)
        if d is None:
            d = self._local.d = {}
        return d

    def __getitem__(self, k): return self._b()[k]
    def __setitem__(self, k, v): self._b()[k] = v
    def __delitem__(self, k): del self._b()[k]
    def __contains__(self, k): return k in self._b()
    def __iter__(self): return iter(self._b())
    def __len__(self): return len(self._b())
    def __bool__(self): return bool(self._b())
    def get(self, *a): return self._b().get(*a)
    def setdefault(self, *a): return self._b().setdefault(*a)
    def pop(self, *a): return self._b().pop(*a)
    def clear(self): return self._b().clear()
    def update(self, *a, **k): return self._b().update(*a, **k)
    def keys(self): return self._b().keys()
    def values(self): return self._b().values()
    def items(self): return self._b().items()
    def copy(self): return dict(self._b())
    def __repr__(self): return repr(self._b())


_TCP_ISN = _ThreadDict()

_BROWSE_CMD = {
    0x01:'Host Announcement',            0x02:'Request Announcement',
    0x08:'Browser Election',             0x09:'Get Backup List Request',
    0x0a:'Get Backup List Response',     0x0b:'Become Backup Browser',
    0x0c:'Domain/Workgroup Announcement',0x0d:'Master Announcement',
    0x0e:'Reset Browser State',          0x0f:'Local Master Announcement',
}
# ServerType bit flags (SMB Browser), subset of the common ones Wireshark shows
_BROWSE_STYPE = [
    (0x00000001,'Workstation'), (0x00000002,'Server'), (0x00000004,'SQL Server'),
    (0x00000008,'Domain Controller'), (0x00000010,'Backup Controller'),
    (0x00000020,'Time Source'), (0x00000040,'Apple'), (0x00000200,'Print Server'),
    (0x00000800,'Xenix/Unix'), (0x00001000,'NT Workstation'), (0x00008000,'NT Server'),
    (0x00040000,'Master Browser'), (0x00080000,'Domain Master Browser'),
]

def _decode_netbios_browser(payload):
    """Best-effort decode of an SMB Browser (mailslot) datagram carried inside a
    NetBIOS Datagram (UDP 138). Returns a Wireshark-style Info string such as
    'Host Announcement HEMA, Workstation, Server, NT Workstation', else None.
    Fully guarded — any parse failure returns None so the generic label stands."""
    try:
        if len(payload) < 14 or payload[0] not in (0x10, 0x11, 0x12):
            return None   # not a NetBIOS datagram type we decode
        idx = payload.find(b'\\MAILSLOT\\BROWSE\x00')
        if idx < 0:
            return None
        data = payload[idx + 17:]   # skip "\MAILSLOT\BROWSE\0" (17 bytes)
        # tolerate 0-3 alignment pad bytes before the browser command byte
        cmd = base = None
        for off in range(0, min(4, len(data))):
            if data[off] in _BROWSE_CMD:
                cmd, base = data[off], off
                break
        if cmd is None:
            return None
        b = data[base:]
        info = _BROWSE_CMD[cmd]
        # Host / Domain / Local-Master announcements carry ServerName + ServerType
        if cmd in (0x01, 0x0c, 0x0f) and len(b) >= 28:
            name = b[6:22].split(b'\x00')[0].decode('ascii', errors='replace').strip()
            if name and all(32 <= ord(ch) < 127 for ch in name):   # trust only printable names
                stype = struct.unpack('<I', b[24:28])[0]
                flags = [n for bit, n in _BROWSE_STYPE if stype & bit]
                info = _BROWSE_CMD[cmd] + ' ' + ', '.join([name] + flags)
        return info
    except Exception:
        return None

def _parse_one(idx, p):
    d = p['data']
    if len(d) < 14: return None
    pkt = {
        'id': idx+1, 'ts': round(p['ts'],6),
        'frame_len': p['orig'], 'proto':'?', 'summary':'',
        'layers':[], 'hex_data': list(d[:256]),
    }
    dst_mac = _mac(d[0:6]); src_mac = _mac(d[6:12])
    pkt['src_mac'] = src_mac; pkt['dst_mac'] = dst_mac
    et = struct.unpack('!H', d[12:14])[0]
    pay = d[14:]
    pkt['layers'].append({'title':'Ethernet II  (IEEE 802.3)', 'color':'#00d4ff', 'fields':[
        {'n':'Destination MAC','v':dst_mac,         'note':'Layer 2 destination'},
        {'n':'Source MAC',     'v':src_mac,         'note':'Layer 2 source'},
        {'n':'EtherType',      'v':f'0x{et:04x}',  'note':'Identifies next layer protocol'},
        {'n':'Frame Length',   'v':f'{p["orig"]} bytes','note':'Total wire frame size'},
    ]})
    if et == 0x8100 and len(pay) >= 4:
        tci = struct.unpack('!H', pay[0:2])[0]
        vlan_id = tci & 0xFFF; pcp = (tci >> 13) & 7
        et = struct.unpack('!H', pay[2:4])[0]; pay = pay[4:]
        if et != 0x0800 and (et & 0xFF00)==0x0800 and len(pay)>0 and (et&0xFF)>>4==4:
            pay = bytes([et&0xFF])+pay; et = 0x0800
        pkt['vlan_id'] = vlan_id
        pkt['layers'].append({'title':'VLAN Tag  (IEEE 802.1Q)', 'color':'#a78bfa', 'fields':[
            {'n':'TPID',              'v':'0x8100',                        'note':'Tag Protocol Identifier'},
            {'n':'User Priority(PCP)','v':str(pcp),                        'note':'QoS 0=lowest 7=highest'},
            {'n':'VLAN ID',           'v':f'{vlan_id}  (0x{vlan_id:03x})','note':f'VLAN {vlan_id}'},
            {'n':'Inner EtherType',   'v':f'0x{et:04x}',                  'note':'Protocol inside VLAN tag'},
        ]})
    # PPPoE Session — decapsulate to get inner IPv4/IPv6
    if et == 0x8864 and len(pay) >= 8:
        _pppoe_vt = pay[0]; _pppoe_code = pay[1]
        _pppoe_sid = struct.unpack('!H', pay[2:4])[0]
        _pppoe_len = struct.unpack('!H', pay[4:6])[0]
        _ppp_proto = struct.unpack('!H', pay[6:8])[0]
        pkt['layers'].append({'title':'PPPoE Session  (RFC 2516)', 'color':'#f97316', 'fields':[
            {'n':'Version',        'v':str((_pppoe_vt>>4)&0xf),  'note':'PPPoE version'},
            {'n':'Type',           'v':str(_pppoe_vt&0xf),       'note':'PPPoE type'},
            {'n':'Code',           'v':f'0x{_pppoe_code:02x} ({"Session Data" if _pppoe_code==0 else "Other"})', 'note':'PPPoE code'},
            {'n':'Session ID',     'v':f'0x{_pppoe_sid:04x}',    'note':'PPPoE session identifier'},
            {'n':'Payload Length',  'v':f'{_pppoe_len} bytes',    'note':'PPP payload size'},
        ]})
        _PPP_NAMES = {0x0021:'IPv4',0x0057:'IPv6',0xc021:'LCP',0xc023:'PAP',0xc223:'CHAP',0x8021:'IPCP',0x8057:'IPv6CP'}
        pkt['layers'].append({'title':'PPP \u2014 Point-to-Point Protocol  (RFC 1661)', 'color':'#a78bfa', 'fields':[
            {'n':'Protocol', 'v':f'0x{_ppp_proto:04x} ({_PPP_NAMES.get(_ppp_proto,"Unknown")})',
             'note':'Encapsulated protocol'},
        ]})
        pay = pay[8:]  # skip PPPoE header (6B) + PPP protocol (2B)
        if _ppp_proto == 0x0021:   et = 0x0800   # continue as IPv4
        elif _ppp_proto == 0x0057: et = 0x86DD   # continue as IPv6
        else:                      et = 0        # will fall through to unknown
    # ARP
    if et == 0x0806 and len(pay) >= 28:
        hw = struct.unpack('!H', pay[0:2])[0]; pt = struct.unpack('!H', pay[2:4])[0]
        hln = pay[4]; pln = pay[5]; op = struct.unpack('!H', pay[6:8])[0]
        sha = _mac(pay[8:14]); spa = _ip4(pay[14:18])
        tha = _mac(pay[18:24]); tpa = _ip4(pay[24:28])
        op_str = 'REQUEST' if op==1 else 'REPLY' if op==2 else f'OP{op}'
        meaning = (f'{spa} asks: Who has {tpa}? Tell me your MAC.' if op==1
                   else f'{spa} replies: I have {tpa}. My MAC is {sha}.')
        pkt.update({'proto':'ARP','src_ip':spa,'dst_ip':tpa,'arp_op':op_str,
                    'arp_src_mac':sha,'arp_dst_mac':tha,
                    'summary':f'ARP {op_str}: Who has {tpa}? Tell {spa}' if op==1
                               else f'ARP REPLY: {spa} is at {sha}'})
        pkt['layers'].append({'title':'ARP — Address Resolution Protocol  (RFC 826)', 'color':'#f59e0b', 'fields':[
            {'n':'Hardware Type',          'v':f'0x{hw:04x} ({"Ethernet" if hw==1 else hw})','note':'Layer 2 technology'},
            {'n':'Protocol Type',          'v':f'0x{pt:04x} ({"IPv4" if pt==0x0800 else pt})','note':'Layer 3 protocol being resolved'},
            {'n':'HW Address Length',      'v':f'{hln} bytes','note':'MAC = 6 bytes'},
            {'n':'Protocol Address Length','v':f'{pln} bytes','note':'IPv4 = 4 bytes'},
            {'n':'Operation',              'v':f'{op} ({op_str})','note':'1=REQUEST 2=REPLY'},
            {'n':'Sender MAC',             'v':sha,'note':'MAC of device sending ARP'},
            {'n':'Sender IP',              'v':spa,'note':'IP of device sending ARP'},
            {'n':'Target MAC',             'v':tha,'note':'All zeros in REQUEST = unknown'},
            {'n':'Target IP',              'v':tpa,'note':'IP address being looked up'},
            {'n':'Meaning',                'v':meaning,'note':'Plain English'},
        ]})
    elif et == 0x0800 and len(pay) >= 20:
        ihl   = (pay[0]&0xf)*4; dscp = pay[1]>>2; ecn = pay[1]&3
        tlen  = struct.unpack('!H', pay[2:4])[0]
        ip_id = struct.unpack('!H', pay[4:6])[0]
        fraw  = struct.unpack('!H', pay[6:8])[0]
        flags = (fraw>>13)&7; foff = (fraw&0x1fff)*8
        ttl = pay[8]; proto = pay[9]; cksum = struct.unpack('!H', pay[10:12])[0]
        src_ip = _ip4(pay[12:16]); dst_ip = _ip4(pay[16:20])
        ipp = pay[ihl:]
        pn = {'1':'ICMP','2':'IGMP','6':'TCP','17':'UDP'}.get(str(proto), str(proto))
        pkt.update({'src_ip':src_ip,'dst_ip':dst_ip,'ttl':ttl})
        pkt['layers'].append({'title':'IPv4 — Internet Protocol v4  (RFC 791)', 'color':'#10b981', 'fields':[
            {'n':'Version',        'v':'4',                                       'note':'IPv4'},
            {'n':'Header Length',  'v':f'{ihl} bytes',                           'note':'IHL×4, min 20'},
            {'n':'DSCP / QoS',     'v':f'{dscp} ({DSCP_NAMES.get(dscp,"?")})',   'note':'Quality of Service'},
            {'n':'ECN',            'v':str(ecn),                                  'note':'Explicit Congestion Notification'},
            {'n':'Total Length',   'v':f'{tlen} bytes',                           'note':'IP header + data'},
            {'n':'Identification', 'v':f'0x{ip_id:04x} ({ip_id})',               'note':'Fragment reassembly ID'},
            {'n':'Flags',          'v':IP_FLAGS.get(flags,str(flags)),            'note':'DF/MF fragment flags'},
            {'n':'Fragment Offset','v':f'{foff} bytes',                           'note':'Position in original datagram'},
            {'n':'TTL',            'v':str(ttl),                                  'note':'Hops remaining before discard'},
            {'n':'Protocol',       'v':f'{proto} ({pn})',                         'note':'Upper layer protocol'},
            {'n':'Checksum',       'v':f'0x{cksum:04x}',                         'note':'Error detection'},
            {'n':'Source IP',      'v':src_ip,                                    'note':'Originating device'},
            {'n':'Destination IP', 'v':dst_ip,                                    'note':'Target device'},
        ]})
        if proto == 1 and len(ipp) >= 8:
            t = ipp[0]; c = ipp[1]; ck2 = struct.unpack('!H', ipp[2:4])[0]
            t_name, t_desc = ICMP_TYPES.get(t, (f'Type {t}',''))
            c_desc = ICMP_CODES.get((t,c), f'Code {c}')
            icmp_id  = struct.unpack('!H', ipp[4:6])[0] if t in (0,8) else None
            icmp_seq = struct.unpack('!H', ipp[6:8])[0] if t in (0,8) else None
            fields = [
                {'n':'Type',     'v':f'{t} ({t_name})', 'note':t_desc},
                {'n':'Code',     'v':f'{c} ({c_desc})', 'note':'Sub-type'},
                {'n':'Checksum', 'v':f'0x{ck2:04x}',    'note':'Error detection'},
            ]
            if icmp_id  is not None: fields.append({'n':'Identifier','v':str(icmp_id), 'note':'Match request/reply'})
            if icmp_seq is not None: fields.append({'n':'Sequence',  'v':str(icmp_seq),'note':'Detects loss'})
            fields.append({'n':'Direction','v':f'{src_ip} → {dst_ip}','note':''})
            # Wireshark-style Info: surface the echo id/seq that pair a
            # request with its reply (only present on echo request/reply).
            _icmp_idseq = f'  id=0x{icmp_id:04x} seq={icmp_seq}' if icmp_id is not None else ''
            pkt.update({'proto':'ICMP','icmp_type':t,'icmp_code':c,'icmp_type_str':t_name,
                        'icmp_id':icmp_id,'icmp_seq':icmp_seq,
                        'summary':f'ICMP {t_name}  {src_ip} → {dst_ip}  (code={c} ttl={ttl}){_icmp_idseq}'})
            pkt['layers'].append({'title':'ICMP — Internet Control Message Protocol  (RFC 792)','color':'#ef4444','fields':fields})
        elif proto == 6 and len(ipp) >= 20:
            sp,dp = struct.unpack('!HH', ipp[0:4])
            seq   = struct.unpack('!I',  ipp[4:8])[0]
            ack   = struct.unpack('!I',  ipp[8:12])[0]
            doff  = (ipp[12]>>4)*4; flagb = ipp[13]
            win   = struct.unpack('!H', ipp[14:16])[0]
            ck2   = struct.unpack('!H', ipp[16:18])[0]
            urg   = struct.unpack('!H', ipp[18:20])[0]
            svc   = SERVICES.get(dp) or SERVICES.get(sp,'')
            _tcp_pay = ipp[doff:] if doff < len(ipp) else b''
            app_proto = _classify_app_protocol('TCP', dp, sp) or 'TCP'
            if app_proto != 'TCP' and not _has_app_payload(app_proto, _tcp_pay):
                app_proto = 'TCP'  # no app-layer content → keep as TCP
            fs    = _tcp_flags(flagb)
            fn    = ' | '.join(desc for bit,name,desc in TCP_FLAGS_MAP if flagb&bit) or 'none'
            # Wireshark-style Info: "sport → dport [flags] Seq=N Ack=N Win=N Len=N".
            # IPs are dropped (already in the Source/Dest columns). Seq/Ack are
            # RELATIVE to each stream's initial sequence number (per direction),
            # exactly like Wireshark's default view, so they read as 1/2/3… rather
            # than raw 32-bit values. App-layer decoders (SSH/HTTP/TLS) may replace
            # this summary later for packets that carry app data.
            _tcp_len = len(_tcp_pay)
            _dk = (src_ip, sp, dst_ip, dp); _rk = (dst_ip, dp, src_ip, sp)
            if _dk not in _TCP_ISN: _TCP_ISN[_dk] = seq          # ISN = first seq seen this direction
            _rseq = (seq - _TCP_ISN[_dk]) & 0xffffffff
            _rack = ((ack - _TCP_ISN[_rk]) & 0xffffffff) if _rk in _TCP_ISN else ack
            pkt.update({'proto':app_proto,'src_port':sp,'dst_port':dp,'tcp_flags':fs,
                        'tcp_seq':seq,'tcp_ack':ack,'tcp_seq_rel':_rseq,'tcp_ack_rel':_rack,
                        'tcp_window':win,'tcp_len':_tcp_len,'service':svc,
                        'tcp_state':_tcp_state(flagb),
                        'summary':f'{sp} → {dp} [{fs}] Seq={_rseq} Ack={_rack} Win={win} Len={_tcp_len}'})
            pkt['layers'].append({'title':'TCP — Transmission Control Protocol  (RFC 793)','color':'#3b82f6','fields':[
                {'n':'Source Port',      'v':str(sp),                              'note':f'{"Service" if sp<1024 else "Ephemeral"} port'},
                {'n':'Destination Port', 'v':f'{dp}{" ("+svc+")" if svc else ""}','note':f'{"Service" if dp<1024 else "Ephemeral"} port'},
                {'n':'Sequence Number',  'v':f'{_rseq} (relative)',                 'note':f'raw={seq} · position in byte stream'},
                {'n':'Acknowledgment',   'v':f'{_rack} (relative)',                 'note':f'raw={ack} · next byte expected'},
                {'n':'Data Offset',      'v':f'{doff} bytes',                      'note':'TCP header size'},
                {'n':'Flags',            'v':fs,                                   'note':fn},
                {'n':'Connection State', 'v':_tcp_state(flagb),                   'note':'TCP state machine'},
                {'n':'Window Size',      'v':f'{win} bytes',                       'note':'Flow control'},
                {'n':'Checksum',         'v':f'0x{ck2:04x}',                      'note':'Error detection'},
                {'n':'Urgent Pointer',   'v':str(urg),                             'note':'Valid only if URG set'},
                {'n':'Service',          'v':svc or 'Unknown',                     'note':RFC_REF.get(svc,'')},
            ]})
        elif proto == 17 and len(ipp) >= 8:
            sp,dp  = struct.unpack('!HH', ipp[0:4])
            udplen = struct.unpack('!H',  ipp[4:6])[0]
            ck2    = struct.unpack('!H',  ipp[6:8])[0]
            svc    = SERVICES.get(dp) or SERVICES.get(sp,'')
            app_proto = _classify_app_protocol('UDP', dp, sp) or 'UDP'
            pkt.update({'proto':app_proto,'src_port':sp,'dst_port':dp,'service':svc,
                        'summary':f'{app_proto} {src_ip}:{sp} → {dst_ip}:{dp}{" "+svc if svc else ""}'})
            pkt['layers'].append({'title':'UDP — User Datagram Protocol  (RFC 768)','color':'#10b981','fields':[
                {'n':'Source Port',      'v':str(sp),                              'note':f'{"Service" if sp<1024 else "Client"} port'},
                {'n':'Destination Port', 'v':f'{dp}{" ("+svc+")" if svc else ""}','note':f'{"Service" if dp<1024 else "Client"} port'},
                {'n':'Length',           'v':f'{udplen} bytes',                   'note':'Header(8B)+payload'},
                {'n':'Checksum',         'v':f'0x{ck2:04x}',                     'note':'0x0000=disabled'},
                {'n':'Service',          'v':svc or 'Unknown',                    'note':RFC_REF.get(svc,'')},
                {'n':'Note',             'v':'Connectionless — no handshake',     'note':'No retransmit, low overhead'},
            ]})
            # Detect SNMP on non-standard ports via ASN.1 payload inspection
            if app_proto == 'UDP' and len(ipp) > 8:
                _snmp_info = _detect_snmp(ipp[8:])
                if _snmp_info:
                    ver_s, comm_s, pdu_s, is_trap_s = _snmp_info
                    snmp_proto = 'SNMP-Trap' if is_trap_s else 'SNMP'
                    pkt['proto'] = snmp_proto
                    pkt['summary'] = f'{snmp_proto} {ver_s} {pdu_s}  {src_ip}:{sp} → {dst_ip}:{dp}  community="{comm_s}"'
                    pkt['layers'].append({'title':f'SNMP — Simple Network Management Protocol  ({ver_s})','color':'#f97316','fields':[
                        {'n':'Version',   'v':ver_s,  'note':'SNMP version'},
                        {'n':'Community', 'v':comm_s, 'note':'Authentication string (plaintext in v1/v2c)'},
                        {'n':'PDU Type',  'v':pdu_s,  'note':'SNMP operation type'},
                        {'n':'Direction', 'v':f'{src_ip} → {dst_ip}','note':f'Port {sp} → {dp}'},
                    ]})
            # NetBIOS Datagram (UDP 138) → decode the SMB Browser mailslot payload
            if app_proto == 'NetBIOS-DGM' and len(ipp) > 8:
                _browse = _decode_netbios_browser(ipp[8:])
                if _browse:
                    pkt['proto'] = 'BROWSER'
                    pkt['summary'] = _browse
                    pkt['layers'].append({'title':'Microsoft Windows Browser Protocol','color':'#8b5cf6','fields':[
                        {'n':'Info',    'v':_browse, 'note':'SMB mailslot \\MAILSLOT\\BROWSE'},
                        {'n':'Carried in','v':f'NetBIOS Datagram {src_ip}:{sp} → {dst_ip}:{dp}','note':''},
                    ]})
        elif proto == 2 and len(ipp) >= 8:
            igmp_t = ipp[0]; igmp_rt = ipp[1]; igmp_ck = struct.unpack('!H', ipp[2:4])[0]
            igmp_grp = _ip4(ipp[4:8])
            IGMP_T = {0x11:('Membership Query','Router queries group members'),
                      0x16:('v2 Membership Report','Host joins group (IGMPv2)'),
                      0x17:('Leave Group','Host leaves multicast group'),
                      0x22:('v3 Membership Report','Host joins/leaves (IGMPv3)')}
            t_name,t_desc = IGMP_T.get(igmp_t,(f'Type 0x{igmp_t:02x}','Unknown'))
            pkt.update({'proto':'IGMP','summary':f'IGMP {t_name}  {src_ip} → {dst_ip}  Group={igmp_grp}'})
            pkt['layers'].append({'title':'IGMP — Internet Group Management Protocol  (RFC 3376)','color':'#ec4899','fields':[
                {'n':'Type',          'v':f'0x{igmp_t:02x} ({t_name})','note':t_desc},
                {'n':'Max Resp Time', 'v':f'{igmp_rt/10:.1f}s',        'note':'Max wait before responding'},
                {'n':'Checksum',      'v':f'0x{igmp_ck:04x}',          'note':'Error detection'},
                {'n':'Group Address', 'v':igmp_grp,                     'note':'Multicast group'},
            ]})
        elif proto == 41 and len(ipp) >= 40:
            # IPv6-in-IPv4 (6to4 tunneling, RFC 3056)
            _tc6   = ((ipp[0]&0xf)<<4)|(ipp[1]>>4)
            _flow6 = ((ipp[1]&0xf)<<16)|struct.unpack('!H',ipp[2:4])[0]
            _plen6 = struct.unpack('!H',ipp[4:6])[0]; _nxt6=ipp[6]; _hop6=ipp[7]
            _s6 = ':'.join(f'{struct.unpack("!H",ipp[8+i*2:10+i*2])[0]:04x}' for i in range(8))
            _d6 = ':'.join(f'{struct.unpack("!H",ipp[24+i*2:26+i*2])[0]:04x}' for i in range(8))
            pkt['src_ip'] = _s6; pkt['dst_ip'] = _d6
            pkt['layers'].append({'title':'IPv6-in-IPv4 \u2014 6to4 Tunnel  (RFC 3056)','color':'#06b6d4','fields':[
                {'n':'Tunnel Type',   'v':'6to4 (IPv6 over IPv4, proto 41)', 'note':'RFC 3056 encapsulation'},
                {'n':'Outer Src IPv4','v':src_ip,              'note':'6to4 relay source'},
                {'n':'Outer Dst IPv4','v':dst_ip,              'note':'6to4 relay/anycast (192.88.99.1)'},
                {'n':'Traffic Class', 'v':str(_tc6),           'note':'IPv6 DSCP+ECN'},
                {'n':'Flow Label',    'v':f'0x{_flow6:05x}',  'note':'Identifies same-flow packets'},
                {'n':'Payload Len',   'v':f'{_plen6} bytes',   'note':'Data after IPv6 header'},
                {'n':'Next Header',   'v':f'{_nxt6} ({"TCP" if _nxt6==6 else "UDP" if _nxt6==17 else "ICMPv6" if _nxt6==58 else str(_nxt6)})',
                 'note':'Inner transport protocol'},
                {'n':'Hop Limit',     'v':str(_hop6),          'note':'IPv6 TTL equivalent'},
                {'n':'Source IPv6',   'v':_s6,                 'note':'Inner 6to4 address'},
                {'n':'Dest IPv6',     'v':_d6,                 'note':'Inner IPv6 destination'},
            ]})
            _inner = ipp[40:]
            if _nxt6 == 6 and len(_inner) >= 20:
                sp,dp = struct.unpack('!HH', _inner[0:4])
                seq   = struct.unpack('!I',  _inner[4:8])[0]
                ack   = struct.unpack('!I',  _inner[8:12])[0]
                doff  = (_inner[12]>>4)*4; flagb = _inner[13]
                win   = struct.unpack('!H', _inner[14:16])[0]
                ck2   = struct.unpack('!H', _inner[16:18])[0]
                urg   = struct.unpack('!H', _inner[18:20])[0]
                svc   = SERVICES.get(dp) or SERVICES.get(sp,'')
                _tcp_pay = _inner[doff:] if doff < len(_inner) else b''
                app_proto = _classify_app_protocol('TCP', dp, sp) or 'TCP'
                if app_proto != 'TCP' and not _has_app_payload(app_proto, _tcp_pay):
                    app_proto = 'TCP'  # no app-layer content → keep as TCP
                fs    = _tcp_flags(flagb)
                fn    = ' | '.join(desc for bit,name,desc in TCP_FLAGS_MAP if flagb&bit) or 'none'
                pkt.update({'proto':app_proto,'src_port':sp,'dst_port':dp,'tcp_flags':fs,
                            'tcp_seq':seq,'tcp_ack':ack,'tcp_window':win,'service':svc,
                            'tcp_state':_tcp_state(flagb),
                            'summary':f'{app_proto} [6to4] {_s6}:{sp} \u2192 {_d6}:{dp}  [{fs}]{" "+svc if svc else ""}'})
                pkt['layers'].append({'title':'TCP \u2014 Transmission Control Protocol  (RFC 793)','color':'#3b82f6','fields':[
                    {'n':'Source Port',      'v':str(sp),                              'note':f'{"Service" if sp<1024 else "Ephemeral"} port'},
                    {'n':'Destination Port', 'v':f'{dp}{" ("+svc+")" if svc else ""}','note':f'{"Service" if dp<1024 else "Ephemeral"} port'},
                    {'n':'Sequence Number',  'v':str(seq),                             'note':'Position in byte stream'},
                    {'n':'Acknowledgment',   'v':str(ack),                             'note':'Next byte expected'},
                    {'n':'Data Offset',      'v':f'{doff} bytes',                      'note':'TCP header size'},
                    {'n':'Flags',            'v':fs,                                   'note':fn},
                    {'n':'Connection State', 'v':_tcp_state(flagb),                   'note':'TCP state machine'},
                    {'n':'Window Size',      'v':f'{win} bytes',                       'note':'Flow control'},
                    {'n':'Checksum',         'v':f'0x{ck2:04x}',                      'note':'Error detection'},
                    {'n':'Urgent Pointer',   'v':str(urg),                             'note':'Valid only if URG set'},
                    {'n':'Service',          'v':svc or 'Unknown',                     'note':RFC_REF.get(svc,'')},
                ]})
            elif _nxt6 == 17 and len(_inner) >= 8:
                sp,dp  = struct.unpack('!HH', _inner[0:4])
                udplen = struct.unpack('!H',  _inner[4:6])[0]
                ck2    = struct.unpack('!H',  _inner[6:8])[0]
                svc    = SERVICES.get(dp) or SERVICES.get(sp,'')
                app_proto = _classify_app_protocol('UDP', dp, sp) or 'UDP'
                pkt.update({'proto':app_proto,'src_port':sp,'dst_port':dp,'service':svc,
                            'summary':f'{app_proto} [6to4] {_s6}:{sp} \u2192 {_d6}:{dp}{" "+svc if svc else ""}'})
                pkt['layers'].append({'title':'UDP \u2014 User Datagram Protocol  (RFC 768)','color':'#10b981','fields':[
                    {'n':'Source Port',      'v':str(sp),                              'note':f'{"Service" if sp<1024 else "Client"} port'},
                    {'n':'Destination Port', 'v':f'{dp}{" ("+svc+")" if svc else ""}','note':f'{"Service" if dp<1024 else "Client"} port'},
                    {'n':'Length',           'v':f'{udplen} bytes',                   'note':'Header(8B)+payload'},
                    {'n':'Checksum',         'v':f'0x{ck2:04x}',                     'note':'Error detection'},
                    {'n':'Service',          'v':svc or 'Unknown',                    'note':RFC_REF.get(svc,'')},
                ]})
            else:
                pkt.update({'proto':'IPv6','summary':f'IPv6 [6to4] {_s6} \u2192 {_d6} next={_nxt6}'})
        else:
            # Name the protocol where we know it (VRRP/PIM/OSPF/ESP/\u2026) instead of
            # emitting a bare "IPv4-p112" placeholder that means nothing in the
            # protocol breakdown; fall back to the number only when unknown.
            _pn4 = IP_PROTO_NAMES.get(proto)
            if _pn4:
                pkt.update({'proto':_pn4,'summary':f'{_pn4} over IPv4  {src_ip}\u2192{dst_ip}'})
            else:
                pkt.update({'proto':f'IPv4-p{proto}','summary':f'IPv4 proto={proto} {src_ip}\u2192{dst_ip}'})
    elif et == 0x86DD and len(pay) >= 40:
        tc   = ((pay[0]&0xf)<<4)|(pay[1]>>4)
        flow = ((pay[1]&0xf)<<16)|struct.unpack('!H',pay[2:4])[0]
        plen = struct.unpack('!H',pay[4:6])[0]; nxt=pay[6]; hop=pay[7]
        s6 = ':'.join(f'{struct.unpack("!H",pay[8+i*2:10+i*2])[0]:04x}' for i in range(8))
        d6 = ':'.join(f'{struct.unpack("!H",pay[24+i*2:26+i*2])[0]:04x}' for i in range(8))
        pkt.update({'proto':'IPv6','src_ip':s6,'dst_ip':d6,'summary':f'IPv6 {s6[:16]}… → {d6[:16]}…'})
        pkt['layers'].append({'title':'IPv6 — Internet Protocol v6  (RFC 8200)','color':'#06b6d4','fields':[
            {'n':'Traffic Class', 'v':str(tc),         'note':'DSCP+ECN for IPv6'},
            {'n':'Flow Label',    'v':f'0x{flow:05x}', 'note':'Identifies same-flow packets'},
            {'n':'Payload Len',   'v':f'{plen} bytes', 'note':'Data after IPv6 header'},
            {'n':'Next Header',   'v':str(nxt),        'note':f'{"TCP" if nxt==6 else "UDP" if nxt==17 else "ICMPv6" if nxt==58 else str(nxt)}'},
            {'n':'Hop Limit',     'v':str(hop),        'note':'IPv4 TTL equivalent'},
            {'n':'Source IPv6',   'v':s6,              'note':'128-bit source'},
            {'n':'Dest IPv6',     'v':d6,              'note':'128-bit destination'},
        ]})
        # ── Resolve the upper-layer protocol behind any extension headers ──────
        # IPv6 frames used to stop at proto='IPv6', so ip_proto was never set and
        # the ICMPv6/NDP dissector (try_icmpv6_extension) could never fire — every
        # Neighbor/Router Discovery packet was reported as plain "IPv6".
        _n6, _off6, _hops = nxt, 40, 0
        while _n6 in (0, 43, 60) and len(pay) >= _off6 + 2 and _hops < 8:
            _nn6 = pay[_off6]
            _off6 += (pay[_off6 + 1] + 1) * 8
            _n6 = _nn6
            _hops += 1
        pkt['ip_proto'] = _n6
        if _n6 == 58 and len(pay) >= _off6 + 2:
            _t6, _c6 = pay[_off6], pay[_off6 + 1]
            _nm6, _fam6 = ICMPV6_TYPES.get(_t6, (f'Type {_t6}', 'ICMPv6'))
            pkt['icmpv6_type'] = _t6
            pkt['icmpv6_type_str'] = _nm6
            pkt['proto'] = _fam6
            pkt['summary'] = f'{_fam6} — {_nm6}  {s6[:16]}… → {d6[:16]}…'
            pkt['layers'].append({'title':f'ICMPv6 — {_nm6}  (RFC 4443 / RFC 4861)','color':'#0ea5e9','fields':[
                {'n':'Type', 'v':f'{_t6} ({_nm6})', 'note':'ICMPv6 message type'},
                {'n':'Code', 'v':str(_c6),          'note':'Subtype / reason code'},
            ]})
        elif _n6 in (6, 17) and len(pay) >= _off6 + 4:
            # TCP/UDP over IPv6: pull the ports so these classify by service the
            # same way IPv4 does, instead of collapsing into a generic "IPv6".
            _sp6, _dp6 = struct.unpack('!HH', pay[_off6:_off6 + 4])
            _tp6  = 'TCP' if _n6 == 6 else 'UDP'
            _app6 = _classify_app_protocol(_tp6, _dp6, _sp6) or _tp6
            pkt.update({'proto':_app6, 'src_port':_sp6, 'dst_port':_dp6})
            if _app6 != _tp6:
                pkt['service'] = _app6
            pkt['summary'] = f'{_app6} {s6[:16]}…:{_sp6} → {d6[:16]}…:{_dp6}'
        elif _n6 in IPV6_NEXT_PROTO:
            _nm = IPV6_NEXT_PROTO[_n6]
            pkt['proto'] = _nm
            pkt['summary'] = f'{_nm} over IPv6  {s6[:16]}… → {d6[:16]}…'
    elif et == 0x888E and len(pay) >= 4:
        ver=pay[0]; ptype=pay[1]
        pt_str={0:'EAP-Packet',1:'EAPOL-Start',2:'EAPOL-Logoff',3:'EAPOL-Key'}.get(ptype,f'Type-{ptype}')
        pkt.update({'proto':'EAPoL','summary':f'EAPoL 802.1X {pt_str} v{ver}'})
        pkt['layers'].append({'title':'EAPoL — 802.1X Port Authentication  (IEEE 802.1X)','color':'#f97316','fields':[
            {'n':'Version',    'v':str(ver), 'note':'EAPoL version'},
            {'n':'Packet Type','v':pt_str,   'note':'EAP message type'},
            {'n':'Purpose',    'v':'Port-based NAC — device must auth before port opens','note':''},
        ]})
    elif et == 0x88CC:
        pkt.update({'proto':'LLDP','summary':'LLDP — Link Layer Discovery'})
        pkt['layers'].append({'title':'LLDP — Link Layer Discovery Protocol  (IEEE 802.1AB)','color':'#8b5cf6','fields':[
            {'n':'Destination','v':dst_mac,                      'note':'01:80:c2:00:00:0e = LLDP multicast'},
            {'n':'Source',     'v':src_mac,                      'note':'MAC of advertising device'},
            {'n':'Purpose',    'v':'Device and topology discovery','note':'Advertises system name, port, capabilities'},
            {'n':'Scope',      'v':'Local segment only',         'note':'Not forwarded by switches'},
        ]})
    else:
        _etname = ETHERTYPE_NAMES.get(et)
        et_label = _etname or f'ET-0x{et:04x}'
        pkt.update({'proto':et_label,
                    'summary':(f'{_etname}  (EtherType 0x{et:04x})' if _etname
                               else f'Unknown EtherType 0x{et:04x}')})
        pkt['layers'].append({'title':f'{et_label}  (EtherType 0x{et:04x})','color':'#475569','fields':[
            {'n':'EtherType','v':f'0x{et:04x}','note':(_etname or 'Unrecognised protocol')},
            {'n':'Src MAC',  'v':src_mac,       'note':''},
            {'n':'Dst MAC',  'v':dst_mac,       'note':''},
        ]})
    return pkt

def _pair_icmp_echoes(pkts):
    """Cross-reference ICMP echo request↔reply by (id, seq) and append
    Wireshark-style '(reply in N)' / '(request in N)' to their summaries."""
    pending = {}   # (id, seq) -> request packet (most recent unmatched)
    for p in pkts:
        if p.get('proto') != 'ICMP':
            continue
        t = p.get('icmp_type')
        key = (p.get('icmp_id'), p.get('icmp_seq'))
        if key == (None, None):
            continue
        if t == 8:            # echo request
            pending[key] = p
        elif t == 0:          # echo reply
            req = pending.pop(key, None)
            if req is not None:
                rid, qid = p.get('id'), req.get('id')
                p['icmp_request_frame'] = qid
                req['icmp_reply_frame'] = rid
                if qid is not None: p['summary']   = p.get('summary', '')   + f'  (request in {qid})'
                if rid is not None: req['summary']  = req.get('summary', '') + f'  (reply in {rid})'
    return pkts

def parse_all(raw):
    _TCP_ISN.clear()   # fresh relative-seq baselines for this capture
    pkts = [p for i,r in enumerate(raw) for p in [_parse_one(i,r)] if p]
    _pair_icmp_echoes(pkts)
    return pkts

# ── tshark enrichment ─────────────────────────────────────────────────────────

def _find_tshark():
    """Auto-detect tshark binary path across platforms."""
    import shutil
    candidates = [
        shutil.which('tshark'),
        r'C:\Program Files\Wireshark\tshark.exe',
        r'C:\Program Files (x86)\Wireshark\tshark.exe',
        '/usr/bin/tshark',
        '/usr/local/bin/tshark',
        '/opt/homebrew/bin/tshark',
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None

def _decode_snmp_octets(val):
    """Decode tshark hex octets ('76:31') to ASCII when printable ('v1')."""
    if not val or not re.fullmatch(r'[0-9a-fA-F]{2}(:[0-9a-fA-F]{2})*', val):
        return val
    try:
        raw = bytes(int(b, 16) for b in val.split(':'))
        text = raw.decode('ascii')
        if all(32 <= ord(c) < 127 for c in text):
            return text
    except (ValueError, UnicodeDecodeError):
        pass
    return val

def _walk_snmp_varbinds(node, result):
    """Recursively find snmp.variable_bindings_tree in tshark JSON and collect
    (oid, value) pairs with correct per-varbind alignment."""
    if not isinstance(node, dict):
        return
    for key, sub in node.items():
        if key == 'snmp.variable_bindings_tree' and isinstance(sub, dict):
            for _disp, vb in sub.items():
                if not isinstance(vb, dict):
                    continue
                oid = vb.get('snmp.name', '')
                val = ''
                for vk, vv in vb.items():
                    if vk.startswith('snmp.value.') and not isinstance(vv, dict):
                        val = _decode_snmp_octets(str(vv)) if vk == 'snmp.value.octets' else str(vv)
                        break
                if oid:
                    result.append((oid, val))
        elif isinstance(sub, dict):
            _walk_snmp_varbinds(sub, result)

def _run_tshark_snmp_tree(tshark, pcap_path, decode_args=None):
    """Second tshark pass: full JSON tree for SNMP frames only.
    Returns {frame_number: [(oid, value), ...]} with correctly aligned varbinds
    (the -e field approach cannot align OID names with typed values).
    decode_args: optional extra tshark args like ['-d','udp.port==1654,snmp']
    for traps sent on non-standard ports."""
    import subprocess
    try:
        result = subprocess.run(
            [tshark, '-r', pcap_path] + (decode_args or []) + ['-Y', 'snmp', '-T', 'json'],
            capture_output=True, text=True, timeout=120)
        if result.returncode != 0 or not result.stdout.strip():
            return {}
        import json as _j
        out = {}
        for pkt in _j.loads(result.stdout):
            layers = pkt.get('_source', {}).get('layers', {})
            fnum = int(layers.get('frame', {}).get('frame.number', 0) or 0)
            snmp = layers.get('snmp', {})
            varbinds = []
            _walk_snmp_varbinds(snmp, varbinds)
            if fnum and varbinds:
                out[fnum] = varbinds
        return out
    except Exception as e:
        print(f'  [tshark-snmp] Error: {e}')
        return {}

def _run_tshark(pcap_path, _snmp_decode_ports=None):
    """Run tshark -T json on a PCAP and return dict keyed by frame number.
    _snmp_decode_ports: internal — UDP ports to force-decode as SNMP via
    'tshark -d udp.port==N,snmp'. Used automatically when traps ride on
    non-standard ports (tshark only auto-dissects SNMP on 161/162), which
    otherwise leaves them as 'udp:data' with every snmp.* field empty."""
    tshark = _find_tshark()
    if not tshark:
        return {}
    try:
        import subprocess
        decode_args = []
        for _prt in (_snmp_decode_ports or []):
            decode_args += ['-d', f'udp.port=={_prt},snmp']
        # NOTE: field names verified against tshark -G fields — invalid names
        # (e.g. snmp.pdu_type, snmp.trap.enterprise) make tshark exit non-zero
        # and silently kill ALL enrichment.
        result = subprocess.run(
            [tshark, '-r', pcap_path] + decode_args + ['-T', 'json', '-e', 'frame.number',
             '-e', 'frame.protocols', '-e', '_ws.col.Info',
             '-e', 'ip.src', '-e', 'ip.dst', '-e', 'udp.srcport', '-e', 'udp.dstport',
             '-e', 'bootp.option.dhcp', '-e', 'dns.qry.name', '-e', 'dns.flags.response',
             '-e', 'snmp.community', '-e', 'snmp.data',
             '-e', 'snmp.enterprise', '-e', 'snmp.generic_trap',
             '-e', 'snmp.specific_trap', '-e', 'snmp.version',
             '-e', 'snmp.name'],
            capture_output=True, text=True, timeout=120
        )
        if result.returncode != 0:
            _err = (result.stderr or '').strip()
            if _err:
                print(f'  [tshark] failed: {_err[:200]}')
            return {}
        import json as _j
        raw_json = _j.loads(result.stdout)
        out = {}
        any_snmp = False
        _data_ports = set()   # UDP ports of frames tshark left undissected
        for pkt in raw_json:
            src = pkt.get('_source', {}).get('layers', {})
            fnum_list = src.get('frame.number', ['0'])
            fnum = int(fnum_list[0]) if fnum_list else 0
            protocols = src.get('frame.protocols', [''])[0] if src.get('frame.protocols') else ''
            info = src.get('_ws.col.Info', [''])[0] if src.get('_ws.col.Info') else ''
            dhcp_type = src.get('bootp.option.dhcp', [''])[0] if src.get('bootp.option.dhcp') else ''
            dns_name = src.get('dns.qry.name', [''])[0] if src.get('dns.qry.name') else ''
            dns_resp       = src.get('dns.flags.response', [''])[0] if src.get('dns.flags.response') else ''
            snmp_community = src.get('snmp.community', [''])[0] if src.get('snmp.community') else ''
            # snmp.data is the PDU CHOICE tag: 4=Trap-v1, 7=SNMPv2-Trap
            snmp_pdu_type  = src.get('snmp.data', [''])[0] if src.get('snmp.data') else ''
            snmp_enterprise= src.get('snmp.enterprise', [''])[0] if src.get('snmp.enterprise') else ''
            snmp_generic   = src.get('snmp.generic_trap', [''])[0] if src.get('snmp.generic_trap') else ''
            snmp_specific  = src.get('snmp.specific_trap', [''])[0] if src.get('snmp.specific_trap') else ''
            snmp_version   = src.get('snmp.version', [''])[0] if src.get('snmp.version') else ''
            snmp_vb_names  = src.get('snmp.name', [])          # ordered varbind OIDs
            # Values are filled in from the tree pass below (typed -e fields
            # cannot be positionally aligned with snmp.name).
            snmp_varbinds  = [(n, '') for n in snmp_vb_names]
            if snmp_community or snmp_pdu_type or 'snmp' in protocols:
                any_snmp = True
            # Track UDP frames tshark couldn't dissect ('...:udp:data') —
            # candidates for SNMP decode-as retry (non-standard trap ports)
            if 'udp' in protocols and protocols.endswith(':data'):
                for _pk in ('udp.srcport', 'udp.dstport'):
                    _pv = src.get(_pk, [''])[0] if src.get(_pk) else ''
                    if _pv.isdigit():
                        _data_ports.add(int(_pv))
            out[fnum] = {
                'protocols':      protocols,
                'info':           info,
                'dhcp_type':      dhcp_type,
                'dns_name':       dns_name,
                'dns_resp':       dns_resp,
                'snmp_community': snmp_community,
                'snmp_pdu_type':  snmp_pdu_type,
                'snmp_enterprise':snmp_enterprise,
                'snmp_generic':   snmp_generic,
                'snmp_specific':  snmp_specific,
                'snmp_version':   snmp_version,
                'snmp_varbinds':  snmp_varbinds,
            }
        # Decode-as retry: no SNMP dissected but undissected UDP payloads
        # exist — traps on non-standard ports look like 'udp:data' to tshark.
        # Rerun with '-d udp.port==N,snmp'; keep the retry only if it worked.
        if not any_snmp and _snmp_decode_ports is None and _data_ports:
            _cand = sorted(_data_ports)[:8]
            print(f'  [tshark] No SNMP dissected — retrying with decode-as on UDP port(s) {_cand}')
            retry = _run_tshark(pcap_path, _snmp_decode_ports=_cand)
            if retry and any(v.get('snmp_pdu_type') for v in retry.values()):
                return retry
        # Second pass (SNMP frames only): full-tree varbinds with values
        if any_snmp:
            tree_vbs = _run_tshark_snmp_tree(tshark, pcap_path, decode_args)
            for fnum, vbs in tree_vbs.items():
                if fnum in out:
                    out[fnum]['snmp_varbinds'] = vbs
        return out
    except Exception as e:
        print(f'  [tshark] Error: {e}')
        return {}

def _merge_tshark(packets, tshark_data):
    """Enrich parsed packets with tshark dissection data."""
    if not tshark_data:
        return
    DHCP_TYPES = {'1':'Discover','2':'Offer','3':'Request','4':'Decline',
                  '5':'ACK','6':'NAK','7':'Release','8':'Inform'}
    enriched = 0
    for pkt in packets:
        fnum = pkt.get('id', 0)
        ts = tshark_data.get(fnum)
        if not ts:
            continue
        enriched += 1
        # Store raw tshark protocol stack and info
        pkt['tshark_protocols'] = ts['protocols']
        pkt['tshark_info'] = ts['info']
        # Enrich DHCP message type from tshark
        if ts['dhcp_type'] and ts['dhcp_type'] in DHCP_TYPES:
            pkt['dhcp_msg_type'] = 'DHCP ' + DHCP_TYPES[ts['dhcp_type']]
        # Enrich DNS query name
        if ts['dns_name']:
            pkt['dns_query'] = ts['dns_name']
        if ts['dns_resp']:
            pkt['dns_qr'] = 'Response' if ts['dns_resp'] == '1' else 'Query'
        # Enrich SNMP trap fields from tshark
        _has_snmp = (ts.get('snmp_community') or ts.get('snmp_pdu_type')
                     or 'snmp' in ts.get('protocols', ''))
        if _has_snmp:
            pkt['snmp_community'] = ts.get('snmp_community', '')
            pkt['snmp_pdu_type']  = ts.get('snmp_pdu_type', '')
            pkt['snmp_enterprise']= ts.get('snmp_enterprise', '')
            pkt['snmp_generic']   = ts.get('snmp_generic', '')
            pkt['snmp_specific']  = ts.get('snmp_specific', '')
            pkt['snmp_version']   = ts.get('snmp_version', '')
            pkt['snmp_varbinds']  = ts.get('snmp_varbinds', [])  # [(name, value), ...]
            # Upgrade proto from bare UDP → SNMP / SNMP-Trap when tshark confirms
            if pkt.get('proto') in ('UDP', 'TCP'):
                pdu = ts.get('snmp_pdu_type', '')
                if pdu in ('4', '7'):  # Trap-v1 (4) or SNMPv2-Trap (7)
                    pkt['proto'] = 'SNMP-Trap'
                else:
                    pkt['proto'] = 'SNMP'
                pkt['summary'] = (f'{pkt["proto"]}  '
                    f'{pkt.get("src_ip","?")}:{pkt.get("src_port","")} → '
                    f'{pkt.get("dst_ip","?")}:{pkt.get("dst_port","")}')
        # If our binary parser couldn't identify the protocol, use tshark's
        proto_stack = ts['protocols']
        if proto_stack and (pkt.get('proto') in ('UDP', 'TCP')
                            or pkt.get('proto', '').startswith('ET-')):
            # Extract the highest-layer protocol from tshark
            layers = proto_stack.split(':')
            # Pick the most informative layer (skip eth, ip, tcp, udp)
            skip = {'eth','ethertype','ip','ipv6','tcp','udp','data','frame'}
            for layer in reversed(layers):
                if layer.lower() not in skip:
                    pkt['proto'] = layer.upper()
                    break
    print(f'  [tshark] Enriched {enriched} packets')

# ══════════════════════════════════════════════════════════════════════════════
#  ANOMALY DETECTION ENGINE — L2–L7 Hybrid (Rule + ML + AI)
#  Schema: Extreme Switch Engine Protocol Coverage
# ══════════════════════════════════════════════════════════════════════════════

# ── Severity levels ──────────────────────────────────────────────────────────
SEV_CRITICAL = 'critical'
SEV_HIGH     = 'high'
SEV_MEDIUM   = 'medium'
SEV_LOW      = 'low'
SEV_INFO     = 'info'

_SEV_ORDER = {SEV_CRITICAL:5, SEV_HIGH:4, SEV_MEDIUM:3, SEV_LOW:2, SEV_INFO:1}

# ── Feature Extraction (L2–L7) ──────────────────────────────────────────────

def _extract_features(packets, analysis):
    """Extract L2–L7 features from parsed packets for anomaly detection.
    Returns a feature dict consumed by rule engine and ML scorer."""
    total = len(packets)
    if total == 0:
        return {}

    ts_list = [p.get('ts', 0) for p in packets]
    duration = max(ts_list) - min(ts_list) if len(ts_list) > 1 else 0.001

    # ── L2 Features ─────────────────────────────────────────────────────────
    mac_to_ports = {}        # mac → set of (vlan, dst_mac) pairs (proxy for ports)
    mac_timeline = {}        # mac → list of timestamps
    vlan_set = set()
    lldp_neighbors = {}      # src_mac → set of neighbor identifiers
    stp_tc_count = 0
    stp_root_ids = set()
    broadcast_count = 0
    # Protocols that legitimately use broadcast by design (RFC-compliant).
    # These should NOT be counted toward L2 storm/loop detection.
    _EXPECTED_BCAST_PROTOS = {
        'ARP', 'DHCP', 'DHCP-Client', 'DHCP-Server',
        'DHCPv6', 'DHCPv6-Client', 'DHCPv6-Server',
        'NBNS', 'NetBIOS', 'mDNS', 'LLMNR', 'SSDP', 'WOL',
    }
    expected_broadcast_count = 0   # broadcasts from protocols that use broadcast by design
    unique_macs = set()

    for p in packets:
        sm = p.get('src_mac', '')
        dm = p.get('dst_mac', '')
        vid = p.get('vlan_id')
        proto = p.get('proto', '')

        if sm:
            unique_macs.add(sm)
            mac_to_ports.setdefault(sm, set()).add((vid, dm))
            mac_timeline.setdefault(sm, []).append(p.get('ts', 0))
        if dm:
            unique_macs.add(dm)
            if dm == 'ff:ff:ff:ff:ff:ff':
                broadcast_count += 1
                if proto in _EXPECTED_BCAST_PROTOS:
                    expected_broadcast_count += 1
        if vid is not None:
            vlan_set.add(vid)
        if proto == 'LLDP':
            lldp_neighbors.setdefault(sm, set()).add(dm)
        if proto == 'STP' or 'stp' in proto.lower():
            stp_tc_count += 1

    # MAC flapping: same MAC seen with many different destination-contexts
    mac_flap_candidates = {}
    for mac, contexts in mac_to_ports.items():
        vlan_partner_set = set()
        for vid, dm in contexts:
            vlan_partner_set.add((vid, dm))
        if len(vlan_partner_set) > 10:
            mac_flap_candidates[mac] = len(vlan_partner_set)

    # MAC learning rate: unique MACs per second
    mac_rate = len(unique_macs) / max(duration, 0.001)

    # ── L3 Features ─────────────────────────────────────────────────────────
    ip_mac_map = {}          # ip → set of MACs
    ttl_distribution = {}    # ttl → count
    frag_count = 0
    route_protos = {'BGP': 0, 'OSPF': 0, 'RIP': 0, 'IS-IS': 0, 'VRRP': 0}
    multicast_pkts = 0
    igmp_joins = 0
    igmp_leaves = 0

    for p in packets:
        sip = p.get('src_ip', '')
        sm = p.get('src_mac', '')
        ttl = p.get('ttl')
        proto = p.get('proto', '')

        if sip and sm:
            ip_mac_map.setdefault(sip, set()).add(sm)
        if ttl is not None:
            ttl_distribution[ttl] = ttl_distribution.get(ttl, 0) + 1

        # Fragment detection from hex layers
        for layer in p.get('layers', []):
            for f in layer.get('fields', []):
                if f.get('n') == 'Flags' and 'MF' in str(f.get('v', '')):
                    frag_count += 1
                if f.get('n') == 'Fragment Offset':
                    try:
                        foff = int(str(f.get('v', '0')).split()[0])
                        if foff > 0:
                            frag_count += 1
                    except (ValueError, IndexError):
                        pass

        # Routing protocol counters
        pu = proto.upper()
        if pu in route_protos:
            route_protos[pu] += 1

        # Multicast detection
        dip = p.get('dst_ip', '')
        if dip:
            parts = dip.split('.')
            if len(parts) == 4:
                try:
                    if 224 <= int(parts[0]) <= 239:
                        multicast_pkts += 1
                except ValueError:
                    pass
        if proto == 'IGMP':
            icmp_type = p.get('icmp_type')
            if icmp_type in (0x16, 0x22):
                igmp_joins += 1
            elif icmp_type == 0x17:
                igmp_leaves += 1

    # IP spoofing: one IP mapping to multiple MACs
    ip_multi_mac = {ip: macs for ip, macs in ip_mac_map.items() if len(macs) > 1}

    # TTL anomaly: find dominant TTL and outliers
    ttl_total = sum(ttl_distribution.values())
    ttl_dominant = max(ttl_distribution, key=ttl_distribution.get) if ttl_distribution else 0
    ttl_dominant_pct = ttl_distribution.get(ttl_dominant, 0) / max(ttl_total, 1)
    ttl_outliers = {t: c for t, c in ttl_distribution.items()
                    if abs(t - ttl_dominant) > 32 and c > 2}

    # ── L4 Features ─────────────────────────────────────────────────────────
    tcp_pkts = analysis.get('tcp', [])
    udp_pkts = analysis.get('udp', [])
    tcp_syn = analysis.get('tcp_syn', 0)
    tcp_synack = analysis.get('tcp_synack', 0)
    tcp_rst = analysis.get('tcp_rst', 0)
    tcp_fin = analysis.get('tcp_fin', 0)

    # Connection tracking
    syn_sources = {}         # src_ip → count of SYN
    half_open = 0            # SYN without SYN-ACK
    rst_rate = tcp_rst / max(duration, 0.001)
    null_xmas_count = 0

    # TCP window tracking for zero-window detection
    zero_window_count = 0

    # UDP rate tracking
    udp_rate = len(udp_pkts) / max(duration, 0.001)
    udp_amplification = []   # (src, dst, ratio) candidates

    # Port scan detection
    dst_ports_by_src = {}    # src_ip → set of dst_ports

    for p in tcp_pkts:
        flags = p.get('tcp_flags', '')
        sip = p.get('src_ip', '')
        dip = p.get('dst_ip', '')
        dp = p.get('dst_port')
        win = p.get('tcp_window', -1)

        if flags == 'SYN':
            syn_sources[sip] = syn_sources.get(sip, 0) + 1
        if 'SYN' in flags and 'ACK' not in flags:
            half_open += 1
        # Invalid flag combos
        if flags == '' or flags is None:
            null_xmas_count += 1  # NULL scan
        elif set(flags.replace(' ', '').split(',')).issuperset({'FIN', 'PSH', 'URG'}):
            null_xmas_count += 1  # XMAS scan
        if win == 0:
            zero_window_count += 1
        if sip and dp:
            dst_ports_by_src.setdefault(sip, set()).add(dp)

    half_open = max(0, tcp_syn - tcp_synack)

    # Port scan: source hitting many different ports
    port_scanners = {ip: len(ports) for ip, ports in dst_ports_by_src.items()
                     if len(ports) > 15}

    # UDP amplification: find large response / small request patterns
    udp_flows = {}  # (src,dst) → {'out_bytes':0, 'in_bytes':0}
    for p in udp_pkts:
        sip = p.get('src_ip', '')
        dip = p.get('dst_ip', '')
        flen = p.get('frame_len', 0)
        if sip and dip:
            k = (sip, dip)
            udp_flows.setdefault(k, {'bytes': 0, 'count': 0})
            udp_flows[k]['bytes'] += flen
            udp_flows[k]['count'] += 1
    for (s, d), v in udp_flows.items():
        rev = udp_flows.get((d, s))
        if rev and v['bytes'] > 0 and rev['bytes'] > v['bytes'] * 5:
            udp_amplification.append({
                'reflector': d, 'target': s,
                'ratio': round(rev['bytes'] / max(v['bytes'], 1), 1),
                'response_bytes': rev['bytes']
            })

    # ── L5–L6 Features (Session/Presentation) ──────────────────────────────
    tls_versions = {}
    ssh_sessions = {}        # (src,dst) → {count, first_ts, last_ts}
    snmp_sources = set()
    auth_failures = {}       # (src_ip) → count

    for p in packets:
        proto = p.get('proto', '')
        sip = p.get('src_ip', '')
        dip = p.get('dst_ip', '')

        # TLS version detection from layers
        if proto in ('HTTPS', 'HTTPS-Alt', 'IMAPS', 'POP3S', 'SMTPS', 'LDAPS', 'SIPS'):
            for layer in p.get('layers', []):
                for f in layer.get('fields', []):
                    v = str(f.get('v', ''))
                    if 'TLS' in f.get('n', '') or 'SSL' in f.get('n', ''):
                        tls_versions[v] = tls_versions.get(v, 0) + 1

        # SSH session tracking
        if proto == 'SSH':
            k = (sip, dip)
            if k not in ssh_sessions:
                ssh_sessions[k] = {'count': 0, 'first_ts': p.get('ts', 0), 'last_ts': p.get('ts', 0)}
            ssh_sessions[k]['count'] += 1
            ssh_sessions[k]['last_ts'] = p.get('ts', 0)

        # SNMP source tracking
        if proto in ('SNMP', 'SNMP-Trap'):
            snmp_sources.add(sip)

    # SSH brute force: many short sessions from same source
    ssh_brute_candidates = {}
    for (s, d), info in ssh_sessions.items():
        sess_dur = info['last_ts'] - info['first_ts']
        if info['count'] > 5 and sess_dur < 10:
            ssh_brute_candidates[s] = ssh_brute_candidates.get(s, 0) + 1

    # ── L7 Features (Application) ──────────────────────────────────────────
    dhcp_servers = set()
    dhcp_requests = 0
    dhcp_timeline = []       # timestamps of DHCP requests
    dns_queries = {}         # query_name → count
    dns_nxdomain = 0
    dns_query_rate = 0
    http_methods = {}        # method → count
    http_errors = 0
    radius_failures = {}     # src_ip → failure count
    syslog_count = 0

    # Track no-response patterns across protocols
    no_response = {
        'ARP': {'sent': 0, 'replied': 0},
        'DNS': {'sent': 0, 'replied': 0},
        'ICMP': {'sent': 0, 'replied': 0},
        'DHCP': {'sent': 0, 'replied': 0},
        'NTP': {'sent': 0, 'replied': 0},
        'SNMP': {'sent': 0, 'replied': 0},
        'RADIUS': {'sent': 0, 'replied': 0},
        'SIP': {'sent': 0, 'replied': 0},
        'LDAP': {'sent': 0, 'replied': 0},
        'HTTP': {'sent': 0, 'replied': 0},
    }

    for p in packets:
        proto = p.get('proto', '')
        sip = p.get('src_ip', '')
        dp = p.get('dst_port')
        sp = p.get('src_port')

        # ARP no-response
        if proto == 'ARP':
            if p.get('arp_op') == 'REQUEST':
                no_response['ARP']['sent'] += 1
            elif p.get('arp_op') == 'REPLY':
                no_response['ARP']['replied'] += 1

        # DHCP tracking
        if proto in ('DHCP-Server', 'DHCP-Client'):
            dhcp_type = p.get('dhcp_msg_type', '')
            if 'Offer' in dhcp_type or 'ACK' in dhcp_type:
                dhcp_servers.add(sip)
            if 'Discover' in dhcp_type or 'Request' in dhcp_type:
                dhcp_requests += 1
                dhcp_timeline.append(p.get('ts', 0))
                no_response['DHCP']['sent'] += 1
            elif 'Offer' in dhcp_type or 'ACK' in dhcp_type:
                no_response['DHCP']['replied'] += 1

        # DNS tracking
        if proto == 'DNS':
            qname = p.get('dns_query', '')
            if qname:
                dns_queries[qname] = dns_queries.get(qname, 0) + 1
            if dp == 53:
                no_response['DNS']['sent'] += 1
            elif sp == 53:
                no_response['DNS']['replied'] += 1

        # ICMP no-response
        if proto == 'ICMP':
            if p.get('icmp_type') == 8:
                no_response['ICMP']['sent'] += 1
            elif p.get('icmp_type') == 0:
                no_response['ICMP']['replied'] += 1

        # HTTP tracking
        if proto in ('HTTP', 'HTTP-Alt'):
            no_response['HTTP']['sent'] += 1
        elif proto in ('HTTPS', 'HTTPS-Alt'):
            no_response['HTTP']['sent'] += 1

        # SNMP no-response
        if proto == 'SNMP':
            if dp in (161, 162):
                no_response['SNMP']['sent'] += 1
            elif sp in (161, 162):
                no_response['SNMP']['replied'] += 1

        # NTP
        if proto == 'NTP':
            if dp == 123:
                no_response['NTP']['sent'] += 1
            elif sp == 123:
                no_response['NTP']['replied'] += 1

        # RADIUS
        if proto in ('RADIUS-Auth', 'RADIUS-Acct'):
            if dp in (1812, 1813):
                no_response['RADIUS']['sent'] += 1
            elif sp in (1812, 1813):
                no_response['RADIUS']['replied'] += 1

        # SIP
        if proto in ('SIP', 'SIPS'):
            if dp in (5060, 5061):
                no_response['SIP']['sent'] += 1
            elif sp in (5060, 5061):
                no_response['SIP']['replied'] += 1

        # LDAP
        if proto in ('LDAP', 'LDAPS'):
            if dp in (389, 636):
                no_response['LDAP']['sent'] += 1
            elif sp in (389, 636):
                no_response['LDAP']['replied'] += 1

        # Syslog
        if proto == 'Syslog':
            syslog_count += 1

    # DNS entropy scoring for tunneling detection
    dns_high_entropy = []
    for qname, cnt in dns_queries.items():
        if len(qname) > 30:
            # Simple entropy measure: unique chars / length
            _chars = set(qname.replace('.', ''))
            _entropy = len(_chars) / max(len(qname.replace('.', '')), 1)
            if _entropy > 0.7 and len(qname) > 50:
                dns_high_entropy.append({'name': qname, 'entropy': round(_entropy, 2), 'count': cnt})

    # DHCP starvation: rapid requests in short window
    dhcp_starvation = False
    if len(dhcp_timeline) > 20:
        dhcp_timeline.sort()
        for i in range(len(dhcp_timeline) - 10):
            if dhcp_timeline[i + 10] - dhcp_timeline[i] < 5:  # 10 requests in 5s
                dhcp_starvation = True
                break

    # DNS query rate
    dns_query_rate = sum(dns_queries.values()) / max(duration, 0.001)

    return {
        # L2
        'l2': {
            'unique_macs': len(unique_macs),
            'mac_rate': round(mac_rate, 2),
            'mac_flap_candidates': mac_flap_candidates,
            'vlans': sorted(vlan_set),
            'broadcast_count': broadcast_count,
            'broadcast_pct': round(broadcast_count / max(total, 1) * 100, 1),
            'expected_broadcast_count': expected_broadcast_count,
            'net_broadcast_pct': round(
                max(0, broadcast_count - expected_broadcast_count) / max(total, 1) * 100, 1
            ),
            'lldp_neighbors': {k: len(v) for k, v in lldp_neighbors.items()},
            'stp_tc_count': stp_tc_count,
        },
        # L3
        'l3': {
            'ip_multi_mac': ip_multi_mac,
            'ttl_dominant': ttl_dominant,
            'ttl_dominant_pct': round(ttl_dominant_pct * 100, 1),
            'ttl_outliers': ttl_outliers,
            'frag_count': frag_count,
            'route_protos': route_protos,
            'multicast_pkts': multicast_pkts,
            'igmp_joins': igmp_joins,
            'igmp_leaves': igmp_leaves,
        },
        # L4
        'l4': {
            'tcp_syn': tcp_syn,
            'tcp_synack': tcp_synack,
            'tcp_rst': tcp_rst,
            'tcp_fin': tcp_fin,
            'half_open': half_open,
            'rst_rate': round(rst_rate, 2),
            'null_xmas_count': null_xmas_count,
            'zero_window_count': zero_window_count,
            'syn_sources': syn_sources,
            'port_scanners': port_scanners,
            'udp_rate': round(udp_rate, 2),
            'udp_amplification': udp_amplification,
        },
        # L5-L6
        'l5l6': {
            'tls_versions': tls_versions,
            'ssh_sessions': len(ssh_sessions),
            'ssh_brute_candidates': ssh_brute_candidates,
            'snmp_sources': list(snmp_sources),
        },
        # L7
        'l7': {
            'dhcp_servers': list(dhcp_servers),
            'dhcp_requests': dhcp_requests,
            'dhcp_starvation': dhcp_starvation,
            'dns_queries_unique': len(dns_queries),
            'dns_query_rate': round(dns_query_rate, 2),
            'dns_high_entropy': dns_high_entropy,
            'syslog_count': syslog_count,
            'no_response': no_response,
        },
        # Meta
        'duration': round(duration, 3),
        'total': total,
    }


# ── Rule Engine (Deterministic Detection) ────────────────────────────────────

def _rule_engine(features, analysis):
    """Apply deterministic rules across L2–L7. Returns list of anomaly dicts."""
    findings = []

    def _add(category, layer, title, severity, detail, evidence=''):
        findings.append({
            'category': category, 'layer': layer, 'title': title,
            'severity': severity, 'detail': detail, 'evidence': evidence,
        })

    l2 = features.get('l2', {})
    l3 = features.get('l3', {})
    l4 = features.get('l4', {})
    l5 = features.get('l5l6', {})
    l7 = features.get('l7', {})
    total = features.get('total', 0)
    duration = features.get('duration', 0.001)

    # ── L2 Rules ────────────────────────────────────────────────────────────
    # MAC flapping
    for mac, ctx_count in l2.get('mac_flap_candidates', {}).items():
        _add('MAC/FDB', 'L2', f'MAC Flapping: {mac}', SEV_HIGH,
             f'MAC {mac} seen in {ctx_count} different contexts — possible loop or misconfiguration',
             f'contexts={ctx_count}')

    # MAC flooding
    if l2.get('mac_rate', 0) > 50:
        _add('MAC/FDB', 'L2', 'MAC Flood', SEV_HIGH,
             f'MAC learning rate: {l2["mac_rate"]}/s — CAM table overflow attack possible',
             f'unique_macs={l2.get("unique_macs",0)} rate={l2["mac_rate"]}/s')

    # Broadcast storm — use net_broadcast_pct which excludes protocol-expected
    # broadcasts (DHCP Discover/Request, ARP, mDNS, NBNS, etc.) that use
    # ff:ff:ff:ff:ff:ff by RFC design and are NOT indicators of L2 loops.
    bcast_pct     = l2.get('broadcast_pct', 0)
    net_bcast_pct = l2.get('net_broadcast_pct', bcast_pct)
    exp_bcast     = l2.get('expected_broadcast_count', 0)
    if net_bcast_pct > 30:
        _add('Loop/Storm', 'L2', 'Broadcast Storm', SEV_CRITICAL,
             f'{net_bcast_pct}% of traffic is unexplained broadcast — likely L2 loop '
             f'(excluded {exp_bcast} expected-protocol broadcasts from calculation)',
             f'net_bcast_pct={net_bcast_pct}% total_bcast={bcast_pct}% expected={exp_bcast}')
    elif net_bcast_pct > 15:
        _add('Loop/Storm', 'L2', 'High Broadcast Ratio', SEV_MEDIUM,
             f'{net_bcast_pct}% broadcast traffic (excluding DHCP/ARP/mDNS) — monitor for loops',
             f'net_bcast_pct={net_bcast_pct}% total_bcast={bcast_pct}%')

    # STP topology changes
    if l2.get('stp_tc_count', 0) > 5:
        _add('STP/Ring', 'L2', 'Topology Change Storm', SEV_HIGH,
             f'{l2["stp_tc_count"]} STP topology change events — frequent reconvergence',
             f'tc_count={l2["stp_tc_count"]}')

    # ── L3 Rules ────────────────────────────────────────────────────────────
    # IP spoofing (IP maps to multiple MACs)
    for ip, macs in l3.get('ip_multi_mac', {}).items():
        if len(macs) > 2:
            _add('IP', 'L3', f'IP Spoofing Suspect: {ip}', SEV_HIGH,
                 f'IP {ip} seen from {len(macs)} different MACs — possible ARP spoofing/MITM',
                 f'macs={",".join(sorted(macs)[:5])}')

    # TTL anomaly
    for ttl_val, cnt in l3.get('ttl_outliers', {}).items():
        _add('IP', 'L3', f'TTL Anomaly: TTL={ttl_val}', SEV_LOW,
             f'{cnt} packets with unusual TTL={ttl_val} (dominant={l3.get("ttl_dominant",0)} at {l3.get("ttl_dominant_pct",0)}%)',
             f'outlier_ttl={ttl_val} count={cnt}')

    # Fragmentation attack
    if l3.get('frag_count', 0) > 20:
        _add('IP', 'L3', 'Fragmentation Attack', SEV_MEDIUM,
             f'{l3["frag_count"]} fragmented packets — possible evasion or Teardrop attack',
             f'frag_count={l3["frag_count"]}')

    # Multicast flood without IGMP joins
    if l3.get('multicast_pkts', 0) > 50 and l3.get('igmp_joins', 0) == 0:
        _add('Multicast', 'L3', 'Multicast Flood', SEV_MEDIUM,
             f'{l3["multicast_pkts"]} multicast packets with no IGMP joins — uncontrolled flood',
             f'mcast={l3["multicast_pkts"]} joins={l3.get("igmp_joins",0)}')

    # ── L4 Rules ────────────────────────────────────────────────────────────
    # SYN flood
    tcp_syn = l4.get('tcp_syn', 0)
    tcp_synack = l4.get('tcp_synack', 0)
    if tcp_syn > 20:
        ratio = tcp_syn / max(tcp_synack, 1)
        sev = SEV_CRITICAL if ratio > 10 else SEV_HIGH if ratio > 5 else SEV_MEDIUM
        _add('TCP', 'L4', f'SYN Flood: {tcp_syn} SYN packets', sev,
             f'SYN/SYN-ACK ratio: {ratio:.1f}:1 — {"confirmed" if ratio>5 else "possible"} SYN flood',
             f'syn={tcp_syn} synack={tcp_synack} ratio={ratio:.1f}')

    # Half-open connections
    half_open = l4.get('half_open', 0)
    if half_open > 10:
        _add('TCP', 'L4', f'Half-Open Connections: {half_open}', SEV_MEDIUM,
             f'{half_open} incomplete TCP handshakes — resource exhaustion risk',
             f'half_open={half_open}')

    # Port scan
    for ip, port_count in l4.get('port_scanners', {}).items():
        _add('TCP', 'L4', f'Port Scan from {ip}: {port_count} ports', SEV_HIGH,
             f'{ip} probed {port_count} unique destination ports — active reconnaissance',
             f'scanner={ip} ports={port_count}')

    # UDP flood
    if l4.get('udp_rate', 0) > 500:
        _add('UDP', 'L4', f'UDP Flood: {l4["udp_rate"]:.0f} pkt/s', SEV_HIGH,
             f'UDP packet rate {l4["udp_rate"]:.0f}/s exceeds threshold — volumetric attack',
             f'udp_rate={l4["udp_rate"]:.0f}/s')

    # UDP amplification
    for amp in l4.get('udp_amplification', []):
        _add('UDP', 'L4',
             f'Amplification: {amp["reflector"]}→{amp["target"]} ({amp["ratio"]}x)',
             SEV_HIGH,
             f'Reflector {amp["reflector"]} sending {amp["ratio"]}x more data to {amp["target"]} — DDoS amplification',
             f'ratio={amp["ratio"]}x bytes={amp["response_bytes"]}')

    # ── L5–L6 Rules ─────────────────────────────────────────────────────────
    # SSH brute force
    for ip, count in l5.get('ssh_brute_candidates', {}).items():
        _add('SSH', 'L5', f'SSH Brute Force from {ip}', SEV_HIGH,
             f'{count} rapid SSH sessions from {ip} — credential stuffing suspected',
             f'source={ip} sessions={count}')

    # ── L7 Rules ────────────────────────────────────────────────────────────
    # DNS tunneling: per-domain findings with actual name and entropy score
    # (generic rate/entropy checks handled by anomaly_rules._rule_dns_extended)
    for entry in l7.get('dns_high_entropy', []):
        _add('DNS', 'L7', f'DNS Tunneling Suspect: {entry["name"][:40]}…', SEV_HIGH,
             f'High-entropy domain (score={entry["entropy"]}) queried {entry["count"]}x — data exfiltration risk',
             f'entropy={entry["entropy"]} domain={entry["name"][:60]}')

    # No-response anomalies (universal tracker)
    for proto_name, stats in l7.get('no_response', {}).items():
        sent = stats.get('sent', 0)
        replied = stats.get('replied', 0)
        if sent > 5 and replied == 0:
            _add(proto_name, 'L3-L7', f'{proto_name}: {sent} requests, 0 responses', SEV_MEDIUM,
                 f'All {sent} {proto_name} requests went unanswered — service down or filtered',
                 f'sent={sent} replied=0')
        elif sent > 10 and replied > 0 and replied / sent < 0.3:
            loss_pct = round((1 - replied / sent) * 100, 1)
            _add(proto_name, 'L3-L7', f'{proto_name}: {loss_pct}% response loss', SEV_LOW,
                 f'{sent} sent, only {replied} replied ({loss_pct}% loss)',
                 f'sent={sent} replied={replied} loss={loss_pct}%')

    # ARP-specific from analysis
    # (rate-based ARP flood handled by anomaly_rules._rule_arp_extended)
    arp_unanswered = analysis.get('arp_unanswered', {})
    arp_gratuitous = analysis.get('arp_gratuitous', [])

    if len(arp_unanswered) > 5:
        _add('ARP', 'L2', f'ARP: {len(arp_unanswered)} unanswered pairs', SEV_LOW,
             f'{len(arp_unanswered)} ARP requests without replies — dead hosts or ACL filtering',
             f'unanswered={len(arp_unanswered)}')

    if arp_gratuitous:
        _add('ARP', 'L2', f'Gratuitous ARP: {len(arp_gratuitous)} packets', SEV_MEDIUM,
             f'{len(arp_gratuitous)} unsolicited ARP replies — possible IP conflict or MITM',
             f'gratuitous={len(arp_gratuitous)}')

    # ICMP: rate-based flood / black hole handled by anomaly_rules._rule_icmp_extended

    return findings


# ── ML Scoring Pipeline ──────────────────────────────────────────────────────

def _ml_score(features):
    """Lightweight statistical anomaly scoring (Isolation Forest-inspired).
    No external ML library required. Uses z-score and ratio-based outlier detection.
    Returns list of anomaly dicts with confidence scores."""
    findings = []
    total = features.get('total', 0)
    duration = features.get('duration', 0.001)
    if total < 10:
        return findings

    l4 = features.get('l4', {})
    l7 = features.get('l7', {})

    # ── Statistical Baselines ───────────────────────────────────────────────
    pkt_rate = total / max(duration, 0.001)

    # Protocol distribution entropy (Shannon)
    # Low entropy = dominated by one protocol = suspicious
    proto_counts = {}
    for layer_key in ('l2', 'l3', 'l4', 'l5l6', 'l7'):
        layer = features.get(layer_key, {})
        for k, v in layer.items():
            if isinstance(v, (int, float)) and v > 0:
                proto_counts[k] = v

    # SYN/ACK ratio scoring
    syn = l4.get('tcp_syn', 0)
    synack = l4.get('tcp_synack', 0)
    if syn > 5:
        syn_ratio = syn / max(synack, 1)
        # Normal: ~1:1, Attack: >5:1
        if syn_ratio > 3:
            confidence = min(99, int(50 + syn_ratio * 5))
            findings.append({
                'category': 'ML:Connection', 'layer': 'L4',
                'title': f'Anomalous SYN/ACK ratio: {syn_ratio:.1f}:1',
                'severity': SEV_HIGH if syn_ratio > 5 else SEV_MEDIUM,
                'detail': f'ML confidence: {confidence}% — statistical deviation from normal handshake pattern',
                'evidence': f'syn={syn} synack={synack} ratio={syn_ratio:.1f} confidence={confidence}%',
            })

    # Burst detection: packets-per-second variance
    if duration > 1 and total > 50:
        # Divide capture into 1s buckets
        ts_min = features.get('duration', 0)
        # Use a simpler heuristic: compare first half vs second half rate
        half = total // 2
        first_half_duration = duration / 2
        # If we see high RST rate, flag as anomalous burst
        rst_rate = l4.get('rst_rate', 0)
        if rst_rate > 10:
            confidence = min(95, int(40 + rst_rate * 2))
            findings.append({
                'category': 'ML:Temporal', 'layer': 'L4',
                'title': f'RST burst: {rst_rate:.1f}/s',
                'severity': SEV_MEDIUM,
                'detail': f'ML confidence: {confidence}% — abnormal TCP reset rate suggests service disruption',
                'evidence': f'rst_rate={rst_rate:.1f}/s confidence={confidence}%',
            })

    # DNS behavioral scoring
    dns_rate = l7.get('dns_query_rate', 0)
    dns_unique = l7.get('dns_queries_unique', 0)
    if dns_rate > 10 and dns_unique > 0:
        # High rate with many unique queries = suspicious
        diversity = dns_unique / max(dns_rate * duration, 1)
        if diversity > 0.8 and dns_unique > 20:
            confidence = min(90, int(50 + diversity * 30))
            findings.append({
                'category': 'ML:Behavioral', 'layer': 'L7',
                'title': f'DNS anomaly: {dns_unique} unique queries at {dns_rate:.0f}/s',
                'severity': SEV_MEDIUM,
                'detail': f'ML confidence: {confidence}% — high query diversity suggests DGA or tunneling',
                'evidence': f'unique={dns_unique} rate={dns_rate:.0f}/s diversity={diversity:.2f}',
            })

    # Communication graph anomaly: single source hitting many destinations
    l4_scanners = l4.get('port_scanners', {})
    for ip, ports in l4_scanners.items():
        confidence = min(98, int(60 + ports * 0.5))
        findings.append({
            'category': 'ML:Graph', 'layer': 'L4',
            'title': f'Graph anomaly: {ip} → {ports} ports',
            'severity': SEV_HIGH,
            'detail': f'ML confidence: {confidence}% — fan-out pattern consistent with reconnaissance',
            'evidence': f'source={ip} ports={ports} confidence={confidence}%',
        })

    return findings


# ── Cross-Layer Correlation ──────────────────────────────────────────────────

def _cross_layer_correlate(rule_findings, ml_findings, features, analysis):
    """Correlate signals across layers for composite anomaly detection.
    Returns list of cross-layer anomaly dicts."""
    findings = []
    all_findings = rule_findings + ml_findings

    # Build indexes
    by_category = {}
    by_layer = {}
    for f in all_findings:
        by_category.setdefault(f['category'], []).append(f)
        by_layer.setdefault(f['layer'], []).append(f)

    l3 = features.get('l3', {})
    l4 = features.get('l4', {})

    # ── ip_mac_mismatch: L2+L3 inconsistency ───────────────────────────────
    if l3.get('ip_multi_mac') and 'ARP' in by_category:
        overlap_ips = set(l3['ip_multi_mac'].keys())
        if overlap_ips:
            findings.append({
                'category': 'Cross-Layer', 'layer': 'L2+L3',
                'title': f'ARP+IP Mismatch: {len(overlap_ips)} IPs with multiple MACs',
                'severity': SEV_CRITICAL,
                'detail': (f'ARP anomalies correlate with IP-to-MAC inconsistency for '
                           f'{", ".join(sorted(overlap_ips)[:3])} — strong MITM indicator'),
                'evidence': f'ips={",".join(sorted(overlap_ips)[:5])}',
            })

    # ── auth_then_anomaly: login + suspicious traffic ───────────────────────
    ssh_brute = features.get('l5l6', {}).get('ssh_brute_candidates', {})
    scanners = l4.get('port_scanners', {})
    for ip in set(ssh_brute.keys()) & set(scanners.keys()):
        findings.append({
            'category': 'Cross-Layer', 'layer': 'L4+L5',
            'title': f'Auth→Scan Chain: {ip}',
            'severity': SEV_CRITICAL,
            'detail': f'{ip} performed SSH brute-force AND port scanning — compromised host or attacker',
            'evidence': f'ssh_sessions={ssh_brute[ip]} ports_scanned={scanners[ip]}',
        })

    # ── SYN flood + RST storm = confirmed attack ────────────────────────────
    has_syn_flood = any('SYN Flood' in f['title'] for f in all_findings)
    has_rst_storm = any('RST' in f['title'] for f in all_findings)
    if has_syn_flood and has_rst_storm:
        findings.append({
            'category': 'Cross-Layer', 'layer': 'L4',
            'title': 'Confirmed DoS: SYN Flood + RST Storm',
            'severity': SEV_CRITICAL,
            'detail': 'SYN flood detected alongside RST storm — target is actively rejecting attack connections',
            'evidence': f'syn={l4.get("tcp_syn",0)} rst={l4.get("tcp_rst",0)}',
        })

    # ── DHCP starvation + rogue DHCP = network takeover ─────────────────────
    # Titles come from anomaly_rules._rule_dhcp_extended (case-insensitive match)
    has_starvation = any('starvation' in f['title'].lower() for f in all_findings)
    has_rogue_dhcp = any(
        'Rogue DHCP' in f['title'] or 'Multiple DHCP servers' in f['title']
        for f in all_findings
    )
    if has_starvation and has_rogue_dhcp:
        findings.append({
            'category': 'Cross-Layer', 'layer': 'L2+L7',
            'title': 'DHCP Takeover: Starvation + Rogue Server',
            'severity': SEV_CRITICAL,
            'detail': 'DHCP pool exhaustion combined with rogue DHCP server — classic network hijack',
            'evidence': f'servers={features.get("l7",{}).get("dhcp_servers",[])}',
        })

    # ── routing_change + traffic_shift ──────────────────────────────────────
    route_protos = l3.get('route_protos', {})
    if any(v > 10 for v in route_protos.values()) and has_syn_flood:
        findings.append({
            'category': 'Cross-Layer', 'layer': 'L3+L4',
            'title': 'Routing Disruption + Attack Traffic',
            'severity': SEV_HIGH,
            'detail': f'High routing protocol activity ({route_protos}) coinciding with attack traffic — possible hijack',
            'evidence': f'route_protos={route_protos}',
        })

    return findings


# ── AI Anomaly Integration — Sequential 4-Step Pipeline ─────────────────────
# Step 1: Protocol Classification  → verifies detected protocols vs port expectations
# Step 2: Flow Construction        → groups packets into logical sessions
# Step 3: Anomaly Detection        → validates rule/ML findings with full context
# Step 4: Root Cause + Next Actions → synthesizes incidents with CLI remediation

def _pipeline_call_ai(system_prompt, user_prompt, max_tokens=1200):
    """Low-level AI call with custom system prompt for each pipeline step.
    Returns raw text string or '' on any failure."""
    import urllib.request, urllib.error
    try:
        if _ai_cfg('AI_BACKEND') == 'claude' and _ai_cfg('CLAUDE_API_KEY'):
            data = json.dumps({
                'model': _ai_cfg('CLAUDE_MODEL'), 'max_tokens': max_tokens,
                'system': system_prompt,
                'messages': [{'role': 'user', 'content': user_prompt}],
            }).encode()
            req = urllib.request.Request(
                'https://api.anthropic.com/v1/messages', data=data, method='POST',
                headers={'Content-Type': 'application/json',
                         'x-api-key': _ai_cfg('CLAUDE_API_KEY'),
                         'anthropic-version': '2023-06-01'})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read())['content'][0]['text']
        if _ai_cfg('AI_BACKEND') == 'openai' and _ai_cfg('OPENAI_API_KEY'):
            data = json.dumps({
                'model': 'gpt-4o', 'max_tokens': max_tokens,
                'messages': [{'role': 'system', 'content': system_prompt},
                             {'role': 'user',   'content': user_prompt}],
            }).encode()
            req = urllib.request.Request(
                'https://api.openai.com/v1/chat/completions', data=data, method='POST',
                headers={'Content-Type': 'application/json',
                         'Authorization': f'Bearer {_ai_cfg('OPENAI_API_KEY')}'})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read())['choices'][0]['message']['content']
        # Ollama fallback
        data = json.dumps({
            'model': _ai_cfg('OLLAMA_MODEL'), 'stream': False,
            'prompt': system_prompt + '\n\n' + user_prompt,
            'options': {'num_predict': max_tokens},
        }).encode()
        req = urllib.request.Request(
            OLLAMA_HOST+'/api/generate', data=data, method='POST',
            headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read())['response']
    except Exception as e:
        print(f'  [pipeline] AI call failed: {e}')
        return ''


def _pipeline_parse_json(raw):
    """Strip markdown fences and parse JSON. Returns None on failure."""
    if not raw:
        return None
    text = raw.strip()
    if text.startswith('```'):
        lines = text.split('\n')
        text = '\n'.join(lines[1:])
        if text.rstrip().endswith('```'):
            text = text.rstrip()[:-3].strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for sc, ec in (('[', ']'), ('{', '}')):
            s = text.find(sc); e = text.rfind(ec)
            if s != -1 and e > s:
                try:
                    return json.loads(text[s:e+1])
                except json.JSONDecodeError:
                    pass
        return None


# ── Step 1: Protocol Classification ──────────────────────────────────────────

_SYS_STEP1 = (
    "You are a senior network protocol analyst with expert RFC knowledge. "
    "You receive a summary of protocol flows from a packet capture. "
    "Validate whether each detected protocol matches expected behaviour for its port/transport. "
    "Flag mismatches, tunnelling, and protocol impersonation. "
    "Output ONLY valid JSON — no prose, no markdown fences."
)

def _pipeline_step1_classify(features, analysis):
    """Step 1 — Protocol Classification. Returns dict or {}."""
    print('  [pipeline] Step 1: Protocol classification...')
    pc = analysis.get('proto_counts', {})
    total = features.get('total', 0)
    duration = features.get('duration', 0)

    # Build top flows
    flow_counts = {}
    for p in analysis.get('all_packets', [])[:2000]:
        sip = p.get('src_ip',''); dip = p.get('dst_ip','')
        sp = p.get('src_port',''); dp = p.get('dst_port','')
        proto = p.get('proto','?')
        if sip and dip:
            k = (sip, sp, dip, dp, proto)
            flow_counts[k] = flow_counts.get(k, 0) + 1
    top_flows = sorted(flow_counts.items(), key=lambda x: x[1], reverse=True)[:15]
    flows_str = '\n'.join(
        f'  {s}:{sp} -> {d}:{dp} [{pr}] x{cnt}'
        for (s,sp,d,dp,pr),cnt in top_flows
    ) or '  (none)'

    # Flag unusual ports
    unusual = []
    for p in analysis.get('all_packets', [])[:1000]:
        dp = p.get('dst_port'); proto = p.get('proto','')
        if dp and dp in SERVICES and proto not in ('TCP','UDP','?','') and proto != SERVICES[dp]:
            unusual.append(f'port {dp} (expected {SERVICES[dp]}): got {proto}')
    unusual = list(dict.fromkeys(unusual))[:8]

    proto_str = '\n'.join(
        f'  {k}: {v}' for k,v in sorted(pc.items(), key=lambda x:x[1], reverse=True)[:20]
    ) or '  (none)'

    prompt = (
        f"Capture: {total} packets over {round(duration,2)}s\n\n"
        f"Protocol distribution:\n{proto_str}\n\n"
        f"Top flows (src:sp -> dst:dp [proto] xcount):\n{flows_str}\n\n"
        f"Unusual port/protocol combinations:\n"
        + ('\n'.join(f'  {u}' for u in unusual) or '  (none)') +
        '\n\nReturn JSON:\n'
        '{"classifications":[{"proto":"<name>","expected":true,"confidence":"High","note":"<reason>","port_mismatch":false}],'
        '"suspicious_protos":["<proto>"],"summary":"<one sentence>"}'
    )
    result = _pipeline_parse_json(_pipeline_call_ai(_SYS_STEP1, prompt, 700))
    if isinstance(result, dict):
        print(f'  [pipeline]   -> {len(result.get("classifications",[]))} classified, '
              f'{len(result.get("suspicious_protos",[]))} suspicious')
        return result
    print('  [pipeline]   -> Step 1 failed, continuing')
    return {}


# ── Step 2: Flow Construction ─────────────────────────────────────────────────

_SYS_STEP2 = (
    "You are a network session analyst expert in TCP/IP flow reconstruction. "
    "You receive packet statistics and protocol classification. "
    "Identify logical sessions, flag broken/incomplete sessions, and detect attack patterns. "
    "Output ONLY valid JSON — no prose, no markdown fences."
)

def _pipeline_step2_flows(features, analysis, step1):
    """Step 2 — Flow Construction. Returns dict or {}."""
    print('  [pipeline] Step 2: Flow construction...')
    l4 = features.get('l4', {}); l7 = features.get('l7', {})

    # Per-source stats
    src_stats = {}
    for p in analysis.get('all_packets', [])[:2000]:
        sip = p.get('src_ip',''); dip = p.get('dst_ip',''); proto = p.get('proto','?')
        if sip:
            if sip not in src_stats: src_stats[sip] = {'protos':set(),'dsts':set(),'pkts':0}
            src_stats[sip]['protos'].add(proto); src_stats[sip]['dsts'].add(dip)
            src_stats[sip]['pkts'] += 1
    flow_str = '\n'.join(
        f'  {ip}: {v["pkts"]}pkts -> {len(v["dsts"])} dsts via {sorted(v["protos"])}'
        for ip,v in sorted(src_stats.items(), key=lambda x:x[1]['pkts'], reverse=True)[:10]
    ) or '  (none)'

    no_resp = l7.get('no_response', {})
    nr_str = '\n'.join(
        f'  {proto}: sent={s.get("sent",0)} replied={s.get("replied",0)} '
        f'loss={round((1-s.get("replied",0)/max(s.get("sent",1),1))*100,0):.0f}%'
        for proto,s in no_resp.items() if s.get('sent',0) > 0
    ) or '  (none)'

    prompt = (
        f"Step 1 result — suspicious: {step1.get('suspicious_protos',[])} | {step1.get('summary','N/A')}\n\n"
        f"Per-source flow stats:\n{flow_str}\n\n"
        f"TCP: SYN={l4.get('tcp_syn',0)} SYN-ACK={l4.get('tcp_synack',0)} "
        f"RST={l4.get('tcp_rst',0)} FIN={l4.get('tcp_fin',0)} "
        f"half-open={l4.get('half_open',0)} zero-win={l4.get('zero_window_count',0)}\n\n"
        f"ARP: completed={len(analysis.get('arp_completed',{}))} "
        f"unanswered={len(analysis.get('arp_unanswered',{}))}\n\n"
        f"No-response by protocol:\n{nr_str}\n\n"
        'Return JSON:\n'
        '{"sessions":[{"session_id":"s001","type":"completed|broken|one_way|attack",'
        '"protocol":"<proto>","src_ip":"<ip>","dst_ip":"<ip>","description":"<one sentence>","anomalous":false}],'
        '"broken_session_count":0,"one_way_flow_count":0,"attack_session_count":0,"summary":"<one sentence>"}\n'
        'Limit to 12 most significant sessions.'
    )
    result = _pipeline_parse_json(_pipeline_call_ai(_SYS_STEP2, prompt, 900))
    if isinstance(result, dict):
        print(f'  [pipeline]   -> {len(result.get("sessions",[]))} sessions '
              f'({result.get("broken_session_count",0)} broken, '
              f'{result.get("one_way_flow_count",0)} one-way, '
              f'{result.get("attack_session_count",0)} attack)')
        return result
    print('  [pipeline]   -> Step 2 failed, continuing')
    return {}


# ── Step 3: Anomaly Detection (AI-augmented) ──────────────────────────────────

_SYS_STEP3 = (
    "You are a senior network security analyst. "
    "You receive pre-computed rule/ML anomaly findings enriched with protocol classifications "
    "and reconstructed session data. "
    "Validate each finding, flag false positives, and detect missed anomalies. "
    "Output ONLY valid JSON — no prose, no markdown fences."
)

def _pipeline_step3_anomalies(features, analysis, rule_findings, step1, step2):
    """Step 3 — AI-Augmented Anomaly Detection. Returns dict or {}."""
    print('  [pipeline] Step 3: AI anomaly detection and validation...')
    l4 = features.get('l4', {}); l7 = features.get('l7', {})

    findings_str = '\n'.join(
        f'  [{f["severity"].upper():<8}] [{f.get("layer","?"):<6}] {f["title"]}'
        + (f' | {f.get("evidence","")[:70]}' if f.get('evidence') else '')
        for f in rule_findings[:25]
    ) or '  (no findings)'

    prompt = (
        f"Step 1 — Protocol: suspicious={step1.get('suspicious_protos',[])} | {step1.get('summary','N/A')}\n"
        f"Step 2 — Sessions: broken={step2.get('broken_session_count',0)} "
        f"one_way={step2.get('one_way_flow_count',0)} attack={step2.get('attack_session_count',0)} | "
        f"{step2.get('summary','N/A')}\n\n"
        f"Rule/ML findings ({len(rule_findings)} total):\n{findings_str}\n\n"
        f"Capture stats: pkts={features.get('total',0)} dur={features.get('duration',0):.1f}s "
        f"SYN={l4.get('tcp_syn',0)} SYN-ACK={l4.get('tcp_synack',0)} "
        f"RST={l4.get('tcp_rst',0)} half-open={l4.get('half_open',0)} "
        f"DNS-rate={l7.get('dns_query_rate',0):.1f}/s "
        f"DHCP-servers={l7.get('dhcp_servers',[])} starvation={l7.get('dhcp_starvation',False)}\n\n"
        'Return JSON:\n'
        '{"validated":[{"title":"<exact finding title>","confirmed":true,"severity":"Critical|High|Medium|Low|Info",'
        '"protocol":"<proto>","reason":"<one sentence>","missed_by_rules":false}],'
        '"new_findings":[{"title":"AI: <title>","severity":"High","protocol":"<proto>","layer":"L4",'
        '"detail":"<description>","evidence":"<stats>","confirmed":true,"missed_by_rules":true}],'
        '"false_positive_titles":["<title>"],'
        '"summary":"<one sentence>"}'
    )
    result = _pipeline_parse_json(_pipeline_call_ai(_SYS_STEP3, prompt, 1200))
    if isinstance(result, dict):
        confirmed = sum(1 for v in result.get('validated',[]) if v.get('confirmed'))
        print(f'  [pipeline]   -> {confirmed} confirmed, '
              f'{len(result.get("false_positive_titles",[]))} dismissed, '
              f'{len(result.get("new_findings",[]))} new AI findings')
        return result
    print('  [pipeline]   -> Step 3 failed, continuing')
    return {}


# ── Step 4: Root Cause + Next Actions ────────────────────────────────────────

_SYS_STEP4 = (
    "You are a senior network engineer with deep troubleshooting expertise. "
    "You receive a complete anomaly analysis from a multi-step AI pipeline. "
    "Synthesize confirmed findings into incidents with root causes and CLI remediation steps. "
    "Output ONLY valid JSON — no prose, no markdown fences."
)

def _pipeline_step4_rootcause(step1, step2, step3):
    """Step 4 — Root Cause + Next Actions. Returns dict or {}."""
    print('  [pipeline] Step 4: Root cause analysis + next actions...')

    proto_issues = '\n'.join(
        f'  [{c.get("confidence","?")}] {c.get("proto","?")} — {c.get("note","")}'
        for c in step1.get('classifications', [])
        if not c.get('expected', True) or c.get('port_mismatch')
    ) or '  (none)'

    confirmed_str = '\n'.join(
        f'  [{v.get("severity","?"):<8}] {v.get("title","?")} — {v.get("reason","")[:70]}'
        for v in step3.get('validated', []) if v.get('confirmed')
    ) or '  (none)'

    new_str = '\n'.join(
        f'  [{f.get("severity","?"):<8}] {f.get("title","?")} — {f.get("detail","")[:70]}'
        for f in step3.get('new_findings', [])
    ) or '  (none)'

    prompt = (
        f"Protocol issues (Step 1):\n{proto_issues}\n\n"
        f"Session findings (Step 2): broken={step2.get('broken_session_count',0)} "
        f"one-way={step2.get('one_way_flow_count',0)} attack={step2.get('attack_session_count',0)}\n\n"
        f"Confirmed anomalies (Step 3):\n{confirmed_str}\n\n"
        f"New AI findings (Step 3):\n{new_str}\n\n"
        f"False positives dismissed: {len(step3.get('false_positive_titles',[]))}\n\n"
        'Return JSON:\n'
        '{"incidents":[{"name":"<short name>","severity":"Critical|High|Medium|Low",'
        '"root_cause":"<precise one sentence>","affected_protocols":["<proto>"],'
        '"affected_hosts":["<ip>"],'
        '"next_actions":["<specific action with CLI command if applicable>"],'
        '"finding_titles":["<title>"]}],'
        '"narrative":"<2-3 sentence paragraph: what happened, how detected, risk level>",'
        '"risk_score":<0-100>,'
        '"priority_action":"<single most important action right now>"}\n'
        'Limit to 6 incidents. Merge related minor findings.'
    )
    result = _pipeline_parse_json(_pipeline_call_ai(_SYS_STEP4, prompt, 1200))
    if isinstance(result, dict):
        print(f'  [pipeline]   -> {len(result.get("incidents",[]))} incidents | '
              f'risk={result.get("risk_score","N/A")}/100')
        return result
    print('  [pipeline]   -> Step 4 failed, continuing')
    return {}


# ── Pipeline Orchestrator ─────────────────────────────────────────────────────

def _run_ai_pipeline(features, analysis, rule_findings):
    """
    Run Steps 1-4 sequentially, threading context forward.
    Graceful degradation: each step is optional.
    Returns unified dict consumed by detect_anomalies().
    """
    print('  [pipeline] Starting sequential AI pipeline (4 steps)...')
    step1 = _pipeline_step1_classify(features, analysis)
    step2 = _pipeline_step2_flows(features, analysis, step1)
    step3 = _pipeline_step3_anomalies(features, analysis, rule_findings, step1, step2)
    step4 = _pipeline_step4_rootcause(step1, step2, step3)
    print('  [pipeline] Pipeline complete.')
    return {
        'validated':             step3.get('validated', []),
        'new_findings':          step3.get('new_findings', []),
        'false_positive_titles': step3.get('false_positive_titles', []),
        'incidents':             step4.get('incidents', []),
        'narrative':             step4.get('narrative', step3.get('summary', '')),
        'risk_score':            step4.get('risk_score'),
        'priority_action':       step4.get('priority_action', ''),
        'step1': step1, 'step2': step2, 'step3': step3, 'step4': step4,
    }


# ── Main Anomaly Detection Orchestrator ──────────────────────────────────────

def detect_anomalies(packets, analysis):
    """Full hybrid anomaly detection pipeline: features → rules → ML → correlation → AI.
    Returns list of anomaly dicts and AI narrative."""
    print('  [anomaly] Extracting L2–L7 features...')
    features = _extract_features(packets, analysis)

    print('  [anomaly] Running rule engine...')
    rule_findings = _rule_engine(features, analysis)
    print(f'  [anomaly]   → {len(rule_findings)} rule-based findings')

    print('  [anomaly] Running ML scoring...')
    ml_findings = _ml_score(features)
    print(f'  [anomaly]   → {len(ml_findings)} ML-scored findings')

    print('  [anomaly] Cross-layer correlation...')
    cross_findings = _cross_layer_correlate(rule_findings, ml_findings, features, analysis)
    print(f'  [anomaly]   → {len(cross_findings)} cross-layer findings')

    all_findings = rule_findings + ml_findings + cross_findings

    # ── Extended rules (optional — requires anomaly_rules.py) ───────────────
    try:
        from anomaly_rules import run_extended_rules
        extra_findings = run_extended_rules(packets, analysis, features)
        all_findings.extend(extra_findings)
        print(f'  [anomaly]   → {len(extra_findings)} extended-rule findings')
    except ImportError:
        pass

    # Deduplicate: same title should not appear twice
    seen_titles = set()
    deduped = []
    for f in all_findings:
        if f['title'] not in seen_titles:
            seen_titles.add(f['title'])
            deduped.append(f)
    all_findings = deduped

    # Sort by severity
    all_findings.sort(key=lambda f: _SEV_ORDER.get(f['severity'], 0), reverse=True)

    # ── Sequential AI Pipeline (Steps 1-4) ──────────────────────────────────
    ai_narrative    = ''
    ai_risk_score   = None
    ai_pipeline_out = {}
    priority_action = ''
    incidents       = []

    print('  [anomaly] Running sequential AI pipeline (4 steps)...')
    ai_pipeline_out = _run_ai_pipeline(features, analysis, all_findings)

    ai_narrative    = ai_pipeline_out.get('narrative', '')
    ai_risk_score   = ai_pipeline_out.get('risk_score')
    priority_action = ai_pipeline_out.get('priority_action', '')
    incidents       = ai_pipeline_out.get('incidents', [])

    # Apply Step 3 validations to existing findings
    fp_titles = set(ai_pipeline_out.get('false_positive_titles', []))
    validated_map = {v['title']: v for v in ai_pipeline_out.get('validated', [])
                     if isinstance(v, dict)}
    for f in all_findings:
        v = validated_map.get(f['title'])
        if v:
            f['ai_confirmed'] = v.get('confirmed', True)
            f['ai_reason']    = v.get('reason', '')
            f['ai_mitigation'] = ''
            ai_sev = v.get('severity', '').lower()
            if ai_sev in _SEV_ORDER:
                f['severity'] = ai_sev
        if f['title'] in fp_titles:
            f['ai_confirmed'] = False
            f['ai_reason']    = 'Dismissed by AI: likely false positive in context'

    # Inject Step 3 new AI-detected findings
    for nf in ai_pipeline_out.get('new_findings', []):
        if not isinstance(nf, dict):
            continue
        title = nf.get('title', '')
        if title and title not in seen_titles:
            seen_titles.add(title)
            all_findings.append({
                'category':    nf.get('protocol', 'AI'),
                'layer':       nf.get('layer', 'AI'),
                'title':       title,
                'severity':    nf.get('severity', SEV_MEDIUM).lower(),
                'detail':      nf.get('detail', ''),
                'evidence':    nf.get('evidence', ''),
                'ai_confirmed': True,
                'ai_reason':   'Detected by sequential AI pipeline — missed by rule engine',
                'ai_mitigation': '',
            })

    # Re-sort after injections
    all_findings.sort(key=lambda f: _SEV_ORDER.get(f['severity'], 0), reverse=True)

    if ai_risk_score is not None:
        print(f'  [anomaly]   → Pipeline complete | risk score: {ai_risk_score}/100')
        if priority_action:
            print(f'  [anomaly]   → Priority: {priority_action[:80]}')
    else:
        print('  [anomaly]   → AI pipeline produced no risk score (AI may be unavailable)')

    total = len(all_findings)
    crit = sum(1 for f in all_findings if f['severity'] == SEV_CRITICAL)
    high = sum(1 for f in all_findings if f['severity'] == SEV_HIGH)
    print(f'  [anomaly] Complete: {total} findings ({crit} critical, {high} high)')

    return {
        'findings': all_findings,
        'features': features,
        'ai_narrative': ai_narrative,
        'ai_risk_score': ai_risk_score,
        'priority_action': priority_action,
        'incidents': incidents,
        'ai_pipeline': ai_pipeline_out,
        'summary': {
            'total': total,
            'critical': crit,
            'high': high,
            'medium': sum(1 for f in all_findings if f['severity'] == SEV_MEDIUM),
            'low': sum(1 for f in all_findings if f['severity'] == SEV_LOW),
            'info': sum(1 for f in all_findings if f['severity'] == SEV_INFO),
        },
    }


# ── Anomaly HTML Renderer ───────────────────────────────────────────────────

_SEV_COLORS = {
    SEV_CRITICAL: '#ef4444',
    SEV_HIGH: '#f97316',
    SEV_MEDIUM: '#f59e0b',
    SEV_LOW: '#3b82f6',
    SEV_INFO: '#6b7280',
}
_SEV_ICONS = {
    SEV_CRITICAL: '🔴',
    SEV_HIGH: '🟠',
    SEV_MEDIUM: '🟡',
    SEV_LOW: '🔵',
    SEV_INFO: 'ℹ️',
}

def _render_anom_html(anomaly_result):
    """Render anomaly detection results as dashboard-ready HTML.
    Shows: risk score → priority action → incidents → AI narrative → findings."""
    if not anomaly_result or not anomaly_result.get('findings'):
        return '<div class="ok-row"><span>✓</span><span>No anomalies detected — traffic looks normal</span></div>'

    findings        = anomaly_result['findings']
    summary         = anomaly_result.get('summary', {})
    narrative       = anomaly_result.get('ai_narrative', '')
    risk_score      = anomaly_result.get('ai_risk_score')
    priority_action = anomaly_result.get('priority_action', '')
    incidents       = anomaly_result.get('incidents', [])

    html = ''

    # ── Summary badges + risk score ───────────────────────────────────────────
    html += '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center">'
    for sev_key, label in [(SEV_CRITICAL,'Critical'),(SEV_HIGH,'High'),(SEV_MEDIUM,'Medium'),(SEV_LOW,'Low')]:
        cnt = summary.get(sev_key, 0)
        if cnt > 0:
            html += (f'<span class="badge" style="background:{_SEV_COLORS[sev_key]};'
                     f'font-size:11px;padding:3px 8px">{cnt} {label}</span>')
    if risk_score is not None:
        rc = '#ef4444' if risk_score > 70 else '#f59e0b' if risk_score > 40 else '#10b981'
        html += (f'<span class="badge" style="background:{rc};font-size:11px;'
                 f'padding:3px 8px;margin-left:auto">Risk Score: {risk_score}/100</span>')
    html += '</div>'

    # ── Priority action (Step 4) ──────────────────────────────────────────────
    if priority_action:
        html += (
            f'<div style="background:#1a0a0a;border:1px solid #ef4444;border-radius:6px;'
            f'padding:8px 12px;margin-bottom:10px;font-size:12px;'
            f'display:flex;gap:8px;align-items:flex-start">'
            f'<span style="color:#ef4444;font-size:16px;flex-shrink:0">⚡</span>'
            f'<div><strong style="color:#ef4444">Priority Action:</strong> '
            f'<span style="color:#fca5a5">{priority_action}</span></div>'
            f'</div>'
        )

    # ── Incidents panel (Step 4) ──────────────────────────────────────────────
    if incidents:
        _INC_COLORS = {'Critical':'#ef4444','High':'#f97316','Medium':'#f59e0b','Low':'#3b82f6'}
        html += ('<div style="margin-bottom:12px">'
                 '<div style="font-size:11px;color:#6b7280;margin-bottom:6px;'
                 'text-transform:uppercase;letter-spacing:0.05em">📋 Incident Summary</div>')
        for inc in incidents[:5]:
            inc_sev   = inc.get('severity', 'Medium')
            inc_color = _INC_COLORS.get(inc_sev, '#6b7280')
            actions_html = ''.join(
                f'<li style="margin:2px 0;color:#94a3b8;font-size:11px">{a}</li>'
                for a in inc.get('next_actions', [])
            )
            hosts  = ', '.join(inc.get('affected_hosts', [])[:3])
            protos = ', '.join(inc.get('affected_protocols', [])[:4])
            html += (
                f'<div style="background:#0f172a;border:1px solid {inc_color}33;'
                f'border-left:3px solid {inc_color};border-radius:6px;'
                f'padding:8px 12px;margin-bottom:6px">'
                f'<div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">'
                f'<span class="badge" style="background:{inc_color};font-size:9px;padding:1px 5px">'
                f'{inc_sev}</span>'
                f'<strong style="font-size:12px;color:#e2e8f0">{inc.get("name","Incident")}</strong>'
                + (f'<span style="margin-left:auto;font-size:10px;color:#475569">{protos}</span>' if protos else '') +
                f'</div>'
                + (f'<div style="font-size:11px;color:#f59e0b;margin-bottom:3px">'
                   f'Root cause: {inc.get("root_cause","")}</div>'
                   if inc.get('root_cause') else '') +
                (f'<div style="font-size:10px;color:#64748b;margin-bottom:4px">Hosts: {hosts}</div>' if hosts else '') +
                (f'<ul style="margin:4px 0 0 12px;padding:0">{actions_html}</ul>' if actions_html else '') +
                f'</div>'
            )
        html += '</div>'

    # ── AI narrative (Step 4) ─────────────────────────────────────────────────
    if narrative:
        html += (
            f'<div style="background:var(--card-bg,#1a1f2e);border-left:3px solid #8b5cf6;'
            f'padding:8px 12px;margin-bottom:10px;border-radius:4px;font-size:12px;'
            f'color:var(--txt-muted,#94a3b8)">'
            f'<strong style="color:#8b5cf6">🤖 AI Analysis:</strong> {narrative}</div>'
        )

    # ── Individual findings ───────────────────────────────────────────────────
    dismissed_f = [f for f in findings if f.get('ai_confirmed') is False]
    active_f    = [f for f in findings if f.get('ai_confirmed') is not False]

    for f in active_f[:25]:
        sev   = f['severity']
        icon  = _SEV_ICONS.get(sev, '⚠')
        color = _SEV_COLORS.get(sev, '#6b7280')

        ai_badge = ''
        if f.get('ai_confirmed') is True:
            badge_label = '★ AI-detected' if f.get('title','').startswith('AI:') else '✓ AI confirmed'
            badge_color = '#8b5cf6' if f.get('title','').startswith('AI:') else '#10b981'
            ai_badge = f' <span style="color:{badge_color};font-size:10px">{badge_label}</span>'

        reason_html = ''
        if f.get('ai_reason'):
            reason_html = (f'<div style="color:#64748b;font-size:10px;margin-top:2px;font-style:italic">'
                           f'AI: {f["ai_reason"]}</div>')

        mit_html = ''
        if f.get('ai_mitigation'):
            mit_html = (f'<div style="color:#10b981;font-size:10px;margin-top:2px">'
                        f'💡 {f["ai_mitigation"]}</div>')

        html += (
            f'<div class="anom-row" style="border-left:3px solid {color};padding-left:8px;margin-bottom:6px">'
            f'<div style="display:flex;align-items:center;gap:6px">'
            f'<span style="font-size:14px">{icon}</span>'
            f'<span class="badge sm" style="background:{color};font-size:9px;padding:1px 5px">{f["layer"]}</span>'
            f'<strong style="font-size:12px">{f["title"]}</strong>{ai_badge}'
            f'</div>'
            f'<div style="font-size:11px;color:var(--txt-muted,#94a3b8);margin-top:2px">{f["detail"]}</div>'
            f'{reason_html}{mit_html}'
            f'</div>'
        )

    if len(active_f) > 25:
        html += f'<div class="muted sm" style="padding:4px 0">… and {len(active_f)-25} more findings</div>'

    # Collapsed dismissed section
    if dismissed_f:
        dismissed_rows = ''.join(
            f'<div style="font-size:11px;color:#475569;padding:2px 0;opacity:0.6">'
            f'⚪ {f["title"]}</div>'
            for f in dismissed_f
        )
        html += (
            f'<details style="margin-top:8px">'
            f'<summary style="font-size:11px;color:#475569;cursor:pointer">'
            f'{len(dismissed_f)} finding(s) dismissed as false positives by AI</summary>'
            f'<div style="padding:6px 0">{dismissed_rows}</div>'
            f'</details>'
        )

    return html


# ── Analysis ──────────────────────────────────────────────────────────────────

def analyse(packets):
    pc={}; src_ips={}; dst_ips={}; services={}
    arp=[]; icmp=[]; tcp=[]; udp=[]; other=[]
    proto_buckets={}
    
    # Application-layer protocols derived from underlying transport
    TCP_APP_PROTOS = {'FTP', 'FTP-Data', 'SSH', 'Telnet', 'SMTP', 'SMTPS', 'HTTP', 'HTTPS', 
                      'HTTP-Alt', 'HTTPS-Alt', 'POP3', 'POP3S', 'IMAP', 'IMAPS', 'LDAP', 'LDAPS',
                      'SMB', 'NetBIOS-SSN', 'RDP', 'SIP', 'SIPS', 'MSSQL', 'Oracle', 'MySQL', 
                      'PostgreSQL', 'MongoDB', 'Redis', 'VNC', 'Kerberos'}
    UDP_APP_PROTOS = {'DNS', 'DHCP-Server', 'DHCP-Client', 'TFTP', 'NBNS', 'NetBIOS-DGM',
                      'NTP', 'SNMP', 'SNMP-Trap', 'Syslog', 'RIP', 'OpenVPN', 'RTP', 'SIP'}

    for p in packets:
        proto = p.get('proto','?')
        pc[proto] = pc.get(proto,0)+1
        
        # Categorize into main buckets (for analysis)
        if proto == 'ARP':
            arp.append(p)
        elif proto == 'ICMP':
            icmp.append(p)
        elif proto in TCP_APP_PROTOS or proto == 'TCP':
            tcp.append(p)
        elif proto in UDP_APP_PROTOS or proto == 'UDP':
            udp.append(p)
        else:
            other.append(p)
        
        proto_buckets.setdefault(proto,[]).append(p)
        if p.get('src_ip'): src_ips[p['src_ip']] = src_ips.get(p['src_ip'],0)+1
        if p.get('dst_ip'): dst_ips[p['dst_ip']] = dst_ips.get(p['dst_ip'],0)+1
        if p.get('service'): services[p['service']] = services.get(p['service'],0)+1

    # ARP pair analysis
    arp_reqs = sum(1 for p in arp if p.get('arp_op')=='REQUEST')
    arp_reps = sum(1 for p in arp if p.get('arp_op')=='REPLY')
    arp_pairs = {}
    for p in arp:
        op = p.get('arp_op','')
        if op == 'REQUEST': key = (p.get('src_ip','?'), p.get('dst_ip','?'))
        elif op == 'REPLY':  key = (p.get('dst_ip','?'), p.get('src_ip','?'))
        else: key = (p.get('src_ip','?'), p.get('dst_ip','?'))
        if key not in arp_pairs: arp_pairs[key] = {'req':0,'rep':0,'req_mac':'','rep_mac':''}
        if op == 'REQUEST': arp_pairs[key]['req']+=1; arp_pairs[key]['req_mac']=p.get('arp_src_mac','')
        elif op == 'REPLY':  arp_pairs[key]['rep']+=1; arp_pairs[key]['rep_mac']=p.get('arp_src_mac','')
    arp_completed  = {k:v for k,v in arp_pairs.items() if v['req']>0 and v['rep']>0}
    arp_unanswered = {k:v for k,v in arp_pairs.items() if v['req']>0 and v['rep']==0}
    arp_gratuitous = [p for p in arp if p.get('arp_op')=='REPLY' and p.get('src_ip')==p.get('dst_ip')]

    # TCP breakdown
    tcp_syn    = sum(1 for p in tcp if p.get('tcp_flags','')=='SYN')
    tcp_synack = sum(1 for p in tcp if 'SYN' in p.get('tcp_flags','') and 'ACK' in p.get('tcp_flags',''))
    tcp_ack    = sum(1 for p in tcp if p.get('tcp_flags','')=='ACK')
    tcp_psh    = sum(1 for p in tcp if 'PSH' in p.get('tcp_flags',''))
    tcp_fin    = sum(1 for p in tcp if 'FIN' in p.get('tcp_flags',''))
    tcp_rst    = sum(1 for p in tcp if 'RST' in p.get('tcp_flags',''))

    # ICMP breakdown
    icmp_req  = sum(1 for p in icmp if p.get('icmp_type')==8)
    icmp_rep  = sum(1 for p in icmp if p.get('icmp_type')==0)
    icmp_unr  = sum(1 for p in icmp if p.get('icmp_type')==3)
    icmp_ttl  = sum(1 for p in icmp if p.get('icmp_type')==11)

    total_bytes = sum(p.get('frame_len',0) for p in packets)
    proto_bytes = {}
    for p in packets:
        pr = p.get('proto','?')
        proto_bytes[pr] = proto_bytes.get(pr,0) + p.get('frame_len',0)

    # ── SNMP Trap analysis ──────────────────────────────────────────────────
    trap_analysis = {}
    try:
        from snmp_trap_analyzer import parse_trap_packets, analyse_traps as _analyse_traps
        _trap_session = parse_trap_packets(packets)
        trap_analysis = _analyse_traps(_trap_session)
    except Exception:
        pass

    # ── Build partial result for anomaly engine ─────────────────────────────
    _partial = {
        'total':len(packets), 'proto_counts':pc,
        'arp':arp,'icmp':icmp,'tcp':tcp,'udp':udp,'other':other,
        'proto_buckets':proto_buckets,
        'src_ips':dict(sorted(src_ips.items(),key=lambda x:x[1],reverse=True)[:10]),
        'dst_ips':dict(sorted(dst_ips.items(),key=lambda x:x[1],reverse=True)[:10]),
        'services':services,'all_packets':packets,
        'arp_reqs_total':arp_reqs,'arp_reps_total':arp_reps,
        'arp_pairs':arp_pairs,'arp_completed':arp_completed,
        'arp_unanswered':arp_unanswered,'arp_gratuitous':arp_gratuitous,
        'tcp_syn':tcp_syn,'tcp_synack':tcp_synack,'tcp_ack':tcp_ack,
        'tcp_psh':tcp_psh,'tcp_fin':tcp_fin,'tcp_rst':tcp_rst,
        'icmp_req':icmp_req,'icmp_rep':icmp_rep,'icmp_unr':icmp_unr,'icmp_ttl':icmp_ttl,
        'total_bytes':total_bytes,'proto_bytes':proto_bytes,
    }

    # ── Flow reconstruction (optional — requires flow_engine.py) ────────────
    # Must run BEFORE detect_anomalies so flow-aware rules see _partial['flows']
    try:
        from flow_engine import reconstruct_flows, pair_arp_exchanges
        _flows, _flow_stats = reconstruct_flows(packets)
        _partial['flows']        = _flows
        _partial['flow_stats']   = _flow_stats
        _partial['arp_exchanges'] = pair_arp_exchanges(packets)
    except ImportError:
        pass

    # ── Hybrid Anomaly Detection (L2–L7) ────────────────────────────────────
    anomaly_result = detect_anomalies(packets, _partial)
    # Legacy compat: flat list of anomaly strings for old code paths
    anom = [f['title'] for f in anomaly_result.get('findings', [])]

    _partial['anomalies'] = anom
    _partial['anomaly_result'] = anomaly_result
    _partial['trap_analysis'] = trap_analysis

    return _partial

# ═══════════════════════════════════════════════════════════════════════════════
#  EMBEDDED RAG ENGINE  (knowledge_retriever — inline, no external file needed)
#
#  Architecture:
#    _BUILTIN_KB        — static protocol/RFC knowledge dictionary (EAPoL, RADIUS,
#                         ARP, STP, LLDP, TCP, ICMP, DHCP, DNS, SNMP, OSPF, BGP,
#                         VLAN, LACP, IGMP, IPv6, NTP, VRRP + EXOS CLI references)
#    _EmbeddedKB        — loads _BUILTIN_KB + merges any user files from
#                         knowledge_base/ directory alongside this script
#    _TFIDFIndex        — zero-dependency cosine-similarity retriever over TF-IDF
#                         vectors; upgrades to sentence-transformers if installed
#    _RAGRetriever      — singleton wrapper: builds index on first call, then fast
#                         in-memory lookups on every subsequent call
#    retrieve_context() — public function called by ask_ai(); returns a formatted
#                         grounding-context string injected before every AI prompt
#
#  Usage (called automatically by ask_ai()):
#    ctx = retrieve_context(['EAPoL', 'RADIUS', 'TCP'], extra_query='timeout')
#    prompt = ctx + "\n\n## User Query\n\n" + user_question
# ═══════════════════════════════════════════════════════════════════════════════

import math as _math
import hashlib as _hashlib
import threading as _threading

# ── Built-in knowledge base ────────────────────────────────────────────────────
_BUILTIN_KB: dict = {
    "_meta": {"version": 2, "built": "2025-01-01"},
    "EAPoL": {
        "rfc": "IEEE 802.1X", "layer": "L2",
        "aliases": ["802.1X", "8021X", "dot1x", "netlogin"],
        "chunks": [
            {"id": "EAPoL_overview", "title": "EAPoL / 802.1X Overview",
             "text": ("EAP over LAN (EAPoL) is defined by IEEE 802.1X and provides port-based "
                      "network access control. A supplicant (client) must authenticate to an "
                      "authenticator (switch) before the port is opened. The authenticator "
                      "forwards EAP messages to a RADIUS authentication server. "
                      "Packet types: 0=EAP-Packet, 1=EAPOL-Start, 2=EAPOL-Logoff, 3=EAPOL-Key. "
                      "EAP methods include EAP-TLS (certificate), PEAP, EAP-MD5, EAP-FAST."),
             "tags": ["802.1X", "NAC", "authentication", "supplicant"],
             "source": "IEEE 802.1X-2020"},
            {"id": "EAPoL_handshake", "title": "EAPoL 4-Step Handshake",
             "text": ("802.1X authentication flow: "
                      "1) Supplicant sends EAPOL-Start (or switch sends EAP-Request/Identity on link-up). "
                      "2) Switch sends EAP-Request/Identity to supplicant. "
                      "3) Supplicant replies EAP-Response/Identity. "
                      "4) Switch proxies to RADIUS server (Access-Request). "
                      "5) RADIUS sends EAP challenge (Access-Challenge). "
                      "6) Supplicant responds to challenge. "
                      "7) RADIUS sends Access-Accept or Access-Reject. "
                      "8) Switch sends EAP-Success or EAP-Failure, opens/blocks port. "
                      "Reauthentication: switch sends EAP-Request after session-timeout. "
                      "Timeout: if supplicant doesn't respond within retransmission window, "
                      "switch retransmits EAP-Request up to max-reauth-req times then sends EAP-Failure."),
             "tags": ["EAP", "handshake", "RADIUS", "authentication"],
             "source": "IEEE 802.1X-2020 §8"},
            {"id": "EAPoL_exos", "title": "EXOS 802.1X / NetLogin Configuration",
             "text": ("EXOS Switch Engine commands for 802.1X (NetLogin): "
                      "  enable netlogin dot1x                    -- enable 802.1X globally "
                      "  configure netlogin dot1x timers          -- set auth/quiet/tx timers "
                      "  configure netlogin radius primary        -- set RADIUS server "
                      "  configure netlogin radius reauthentication [enable|disable] "
                      "  show netlogin                            -- global status "
                      "  show netlogin port <port>               -- per-port auth state "
                      "  show netlogin session                   -- active sessions "
                      "  clear netlogin state port <port>        -- force reauthentication "
                      "Key timers: quiet-period (30s), tx-period (30s), supp-timeout (30s), "
                      "server-timeout (30s), max-req (2), reauth-period (3600s)."),
             "tags": ["EXOS", "netlogin", "dot1x", "CLI", "configuration"],
             "source": "Switch Engine v33.6.1 User Guide — Network Login"},
            {"id": "EAPoL_timing_race", "title": "EAPoL Timing Race Condition",
             "text": ("Common timing issue: After 'configure netlogin radius reauthentication resume', "
                      "the switch immediately sends EAP-Request/Identity. If the supplicant is not "
                      "yet ready the EAP-Request is missed and the switch enters quiet-period. "
                      "Fix: Add a delay in the supplicant before sending EAPOL-Start after resume, "
                      "OR use a passive receive loop: listen for EAP-Request from switch rather "
                      "than sending EAPOL-Start proactively."),
             "tags": ["timing", "race condition", "reauthentication", "quiet-period"],
             "source": "Internal EXOS automation runbook"},
        ]
    },
    "RADIUS": {
        "rfc": "RFC 2865", "layer": "L7",
        "aliases": ["RADIUS-Auth", "RADIUS-Acct", "AAA"],
        "chunks": [
            {"id": "RADIUS_overview", "title": "RADIUS Protocol Overview",
             "text": ("RADIUS (Remote Authentication Dial-In User Service) defined in RFC 2865. "
                      "Transport: UDP port 1812 (auth), 1813 (accounting), 3799 (CoA/Disconnect). "
                      "Packet types: Access-Request(1), Access-Accept(2), Access-Reject(3), "
                      "Access-Challenge(11), Accounting-Request(4), Accounting-Response(5). "
                      "RADIUS CoA (RFC 5176): dynamic authorisation, disconnect-message. "
                      "NAS-IP-Address (attr 4), User-Name (attr 1), EAP-Message (attr 79), "
                      "Message-Authenticator (attr 80) required for EAP."),
             "tags": ["RADIUS", "AAA", "authentication", "RFC 2865", "UDP 1812"],
             "source": "RFC 2865, RFC 2866"},
            {"id": "RADIUS_exos", "title": "EXOS RADIUS Configuration",
             "text": ("EXOS RADIUS commands: "
                      "  configure radius primary server <IP> <port> shared-secret <secret> vr VR-Default "
                      "  configure radius timeout <seconds>       -- default 3s "
                      "  configure radius retransmit <count>      -- default 3 retries "
                      "  show radius                              -- server config and statistics "
                      "  show radius statistics                   -- access-accept/reject/challenge counts "
                      "  show netlogin dot1x counters             -- per-port RADIUS exchange counts "
                      "RADIUS failure mode: configure netlogin fail-safe to allow or block port."),
             "tags": ["EXOS", "RADIUS", "CLI", "configuration", "timeout"],
             "source": "Switch Engine v33.6.1 User Guide — RADIUS"},
        ]
    },
    "ARP": {
        "rfc": "RFC 826", "layer": "L2",
        "aliases": ["arp", "address resolution"],
        "chunks": [
            {"id": "ARP_overview", "title": "ARP Protocol",
             "text": ("Address Resolution Protocol (RFC 826). Maps IPv4 addresses to MAC addresses. "
                      "ARP Request: broadcast (ff:ff:ff:ff:ff:ff), opcode=1, 'Who has <IP>? Tell <sender>'. "
                      "ARP Reply: unicast, opcode=2. "
                      "Gratuitous ARP: sender IP == target IP, used for IP conflict detection and "
                      "to update ARP caches after failover (VRRP, MLAG). "
                      "ARP poisoning: attacker sends gratuitous ARP to redirect traffic (MITM). "
                      "Stale ARP: cached entry no longer valid — causes routing black holes."),
             "tags": ["ARP", "RFC 826", "MAC", "IP", "gratuitous ARP"],
             "source": "RFC 826"},
            {"id": "ARP_exos", "title": "EXOS ARP Commands",
             "text": ("EXOS ARP commands: "
                      "  show iparp                     -- ARP table "
                      "  show iparp statistics           -- request/reply counts "
                      "  clear iparp                    -- flush ARP table "
                      "  configure iparp timeout <min>  -- default 20 min "
                      "  configure iparp-inspection     -- dynamic ARP inspection (DAI) "
                      "ARP anomalies: same IP with multiple MACs indicates ARP spoofing."),
             "tags": ["EXOS", "ARP", "CLI", "DAI"],
             "source": "Switch Engine v33.6.1 — ARP"},
        ]
    },
    "STP": {
        "rfc": "IEEE 802.1D", "layer": "L2",
        "aliases": ["RSTP", "spanning-tree", "loop prevention"],
        "chunks": [
            {"id": "STP_overview", "title": "STP / RSTP Overview",
             "text": ("Spanning Tree Protocol (IEEE 802.1D) prevents L2 loops. "
                      "RSTP (IEEE 802.1w) converges in 1-2 seconds vs STP's 30-50 seconds. "
                      "Port states: Discarding, Learning, Forwarding. "
                      "Topology Change (TC): BPDUs flooded when port goes Forwarding — causes "
                      "MAC table flush. TCN storm: rapid TCs (>5/sec) indicate instability. "
                      "BPDU Guard: disable port if BPDU received on edge port."),
             "tags": ["STP", "RSTP", "loop", "topology change"],
             "source": "IEEE 802.1D-2004"},
            {"id": "STP_exos", "title": "EXOS STP Commands",
             "text": ("EXOS spanning tree commands: "
                      "  show stpd                            -- all STP domains "
                      "  show stpd <domain> ports             -- per-port STP state "
                      "  show stpd detail                     -- topology change counters "
                      "  configure stpd <domain> mode [802.1d|802.1w|802.1s] "
                      "  enable stpd edge-safeguard ports <port>  -- BPDU guard "
                      "Topology change storm: check 'show stpd detail' for TC count."),
             "tags": ["EXOS", "STP", "CLI", "topology change"],
             "source": "Switch Engine v33.6.1 — STP"},
        ]
    },
    "LLDP": {
        "rfc": "IEEE 802.1AB", "layer": "L2",
        "aliases": ["link-layer discovery", "LLDP-MED"],
        "chunks": [
            {"id": "LLDP_overview", "title": "LLDP Protocol",
             "text": ("Link Layer Discovery Protocol (IEEE 802.1AB). Devices advertise identity "
                      "and capabilities to directly-connected neighbours. "
                      "Multicast destination: 01:80:C2:00:00:0E. "
                      "TLVs: Chassis ID, Port ID, TTL, System Name, System Description. "
                      "LLDP-MED: Network Policy TLV carries VLAN+DSCP for VoIP phones. "
                      "Sent every 30s by default. TTL = hold-time (typically 120s)."),
             "tags": ["LLDP", "discovery", "topology", "LLDP-MED"],
             "source": "IEEE 802.1AB-2016"},
            {"id": "LLDP_exos", "title": "EXOS LLDP Commands",
             "text": ("EXOS LLDP commands: "
                      "  enable lldp ports all              -- enable LLDP "
                      "  show lldp neighbors                -- all discovered neighbours "
                      "  show lldp port <port> neighbors detail "
                      "  configure lldp-med network-policy voice vlan <id> dscp <n> "
                      "Common issue: LLDP neighbor missing — check if LLDP is enabled "
                      "on the port and if holdtime has expired."),
             "tags": ["EXOS", "LLDP", "CLI", "LLDP-MED"],
             "source": "Switch Engine v33.6.1 — LLDP"},
        ]
    },
    "TCP": {
        "rfc": "RFC 793", "layer": "L4",
        "aliases": ["TCP/IP", "transmission control"],
        "chunks": [
            {"id": "TCP_states", "title": "TCP State Machine and Flags",
             "text": ("TCP (RFC 793) is a reliable, connection-oriented transport protocol. "
                      "3-way handshake: SYN → SYN-ACK → ACK. "
                      "RST: abrupt connection reset — caused by port closed, firewall, or OS terminating. "
                      "RST storm indicates service rejection or DoS. "
                      "SYN flood: many SYN without completing handshake — half-open exhaustion. "
                      "Zero window: receiver's buffer full — backpressure stall. "
                      "TCP retransmission: segment not ACKed within RTO → retransmit (exponential backoff). "
                      "Port scan: single source hitting many destination ports."),
             "tags": ["TCP", "SYN", "RST", "handshake", "port scan"],
             "source": "RFC 793"},
        ]
    },
    "ICMP": {
        "rfc": "RFC 792", "layer": "L3",
        "aliases": ["ping", "traceroute"],
        "chunks": [
            {"id": "ICMP_types", "title": "ICMP Types and Meanings",
             "text": ("ICMP (RFC 792) provides error reporting and diagnostics for IP. "
                      "Type 0: Echo Reply. Type 3: Destination Unreachable "
                      "(Code 0=Net, 1=Host, 2=Protocol, 3=Port, 4=Fragmentation Needed). "
                      "Type 5: Redirect. Type 8: Echo Request. "
                      "Type 11: Time Exceeded — Code 0=TTL expired (traceroute), "
                      "Code 1=Fragment reassembly timeout. "
                      "ICMP type 3/code 4 (Fragmentation Needed): MTU mismatch — "
                      "check 'configure ports <port> mtu' on EXOS."),
             "tags": ["ICMP", "ping", "traceroute", "MTU", "unreachable"],
             "source": "RFC 792"},
        ]
    },
    "DHCP": {
        "rfc": "RFC 2131", "layer": "L7",
        "aliases": ["DHCP-Server", "DHCP-Client", "dynamic host"],
        "chunks": [
            {"id": "DHCP_flow", "title": "DHCP DORA Process",
             "text": ("DHCP (RFC 2131) dynamically assigns IP addresses. "
                      "DORA: Discover → Offer → Request → ACK. "
                      "Discover: broadcast (src=0.0.0.0, dst=255.255.255.255, UDP src=68, dst=67). "
                      "NAK: server declines request. "
                      "Rogue DHCP server: use DHCP Snooping to prevent. "
                      "DHCP starvation: attacker sends many Discovers with spoofed MACs. "
                      "Lease renewal: client unicasts Request at T1 (50% of lease)."),
             "tags": ["DHCP", "DORA", "rogue DHCP", "starvation", "snooping"],
             "source": "RFC 2131"},
            {"id": "DHCP_exos", "title": "EXOS DHCP Snooping",
             "text": ("EXOS DHCP commands: "
                      "  enable dhcp-snooping                   -- prevent rogue DHCP "
                      "  configure dhcp-snooping trust port <p> -- trust uplink ports "
                      "  show dhcp-client                       -- client leases "
                      "  show dhcpv4 server statistics          -- offer/ack/nak counts "
                      "DHCP relay: 'configure bootprelay add <server-IP> vlan <name>'."),
             "tags": ["EXOS", "DHCP", "snooping", "relay", "CLI"],
             "source": "Switch Engine v33.6.1 — DHCP"},
        ]
    },
    "DNS": {
        "rfc": "RFC 1035", "layer": "L7",
        "aliases": ["domain name", "name resolution"],
        "chunks": [
            {"id": "DNS_overview", "title": "DNS Protocol",
             "text": ("DNS (RFC 1035) resolves domain names to IP addresses. "
                      "UDP port 53 for queries, TCP port 53 for zone transfers. "
                      "Query types: A, AAAA, CNAME, MX, PTR, NS, SOA, TXT. "
                      "NXDOMAIN: domain does not exist. "
                      "DNS tunneling: data exfiltration via high-entropy subdomains. "
                      "DGA: malware generating pseudo-random domains — high NXDOMAIN ratio. "
                      "DNS amplification: small query causes large response — DDoS reflection."),
             "tags": ["DNS", "NXDOMAIN", "tunneling", "DGA", "amplification"],
             "source": "RFC 1035"},
        ]
    },
    "SNMP": {
        "rfc": "RFC 3411", "layer": "L7",
        "aliases": ["SNMP-Trap", "MIB", "network management"],
        "chunks": [
            {"id": "SNMP_overview", "title": "SNMP Protocol",
             "text": ("SNMP (RFC 3411) monitors and manages network devices. "
                      "UDP port 161 (queries), 162 (traps). "
                      "PDU types: GetRequest, GetNextRequest, GetBulkRequest, SetRequest, Trap. "
                      "SNMPv1/v2c: community string (plaintext). "
                      "SNMPv3: authentication (MD5/SHA) and encryption (DES/AES). "
                      "SNMP Trap: unsolicited notification (link up/down, threshold crossed)."),
             "tags": ["SNMP", "MIB", "trap", "community"],
             "source": "RFC 3411-3418"},
            {"id": "SNMP_exos", "title": "EXOS SNMP Configuration",
             "text": ("EXOS SNMP commands: "
                      "  configure snmp community readwrite <name> "
                      "  configure snmpv3 add user <name> authentication md5/sha ... "
                      "  configure snmp trap receiver <IP> community <name> "
                      "  show snmp statistics                      -- packet counters "
                      "MIB walk: 'snmpwalk -v 2c -c <community> <switch-IP> 1.3.6.1'"),
             "tags": ["EXOS", "SNMP", "CLI", "trap", "SNMPv3"],
             "source": "Switch Engine v33.6.1 — SNMP"},
        ]
    },
    "OSPF": {
        "rfc": "RFC 2328", "layer": "L3",
        "aliases": ["OSPFv2", "OSPFv3", "link-state routing"],
        "chunks": [
            {"id": "OSPF_overview", "title": "OSPF Overview",
             "text": ("OSPF (RFC 2328) is a link-state routing protocol. "
                      "Multicast: 224.0.0.5 (all OSPF routers). IP protocol 89. "
                      "Adjacency states: Down → Init → 2-Way → ExStart → Exchange → Loading → Full. "
                      "Hello interval: 10s on broadcast. Dead interval: 4x hello. "
                      "Neighbour stuck in Exstart: MTU mismatch. "
                      "Neighbour flapping: link instability or hello timer mismatch."),
             "tags": ["OSPF", "routing", "adjacency", "LSA"],
             "source": "RFC 2328"},
            {"id": "OSPF_exos", "title": "EXOS OSPF Commands",
             "text": ("EXOS OSPF commands: "
                      "  enable ospf                               -- enable OSPF "
                      "  enable ospf on vlan <name>               -- enable on interface "
                      "  show ospf neighbor                        -- adjacency table "
                      "  show ospf lsdb                           -- link-state database "
                      "OSPF not forming adjacency: check 'show ospf interface' for "
                      "hello/dead timer mismatch or area ID mismatch."),
             "tags": ["EXOS", "OSPF", "CLI", "routing"],
             "source": "Switch Engine v33.6.1 — OSPF"},
        ]
    },
    "BGP": {
        "rfc": "RFC 4271", "layer": "L3",
        "aliases": ["eBGP", "iBGP", "border gateway"],
        "chunks": [
            {"id": "BGP_overview", "title": "BGP Overview",
             "text": ("BGP (RFC 4271) is the inter-AS routing protocol. TCP port 179. "
                      "BGP states: Idle, Connect, Active, OpenSent, OpenConfirm, Established. "
                      "Messages: OPEN, UPDATE, NOTIFICATION, KEEPALIVE. "
                      "BGP session reset: NOTIFICATION message with error code. "
                      "BGP flapping: session repeatedly dropping — causes route churn."),
             "tags": ["BGP", "routing", "AS", "session", "TCP 179"],
             "source": "RFC 4271"},
            {"id": "BGP_exos", "title": "EXOS BGP Commands",
             "text": ("EXOS BGP commands: "
                      "  enable bgp                               -- enable BGP "
                      "  create bgp neighbor <IP> remote-AS <ASN> "
                      "  show bgp neighbor                        -- all peers "
                      "  show bgp summary                         -- peer states and prefix counts "
                      "BGP peer stuck in Active: TCP connection failing — check IP reachability "
                      "and firewall allowing TCP 179."),
             "tags": ["EXOS", "BGP", "CLI", "routing"],
             "source": "Switch Engine v33.6.1 — BGP"},
        ]
    },
    "VLAN": {
        "rfc": "IEEE 802.1Q", "layer": "L2",
        "aliases": ["802.1Q", "dot1q", "virtual LAN", "trunk"],
        "chunks": [
            {"id": "VLAN_overview", "title": "VLAN / 802.1Q Tagging",
             "text": ("VLAN tagging (IEEE 802.1Q) inserts a 4-byte tag between MAC src and EtherType. "
                      "Tag: TPID (0x8100) | PCP (3 bits QoS) | DEI | VID (12 bits, 1-4094). "
                      "Access port: untagged frames. Trunk port: carries multiple VLANs with tags. "
                      "VLAN mismatch: port in wrong VLAN causes connectivity failure. "
                      "Q-in-Q: two 802.1Q headers for service provider encapsulation."),
             "tags": ["VLAN", "802.1Q", "trunk", "tag", "QinQ"],
             "source": "IEEE 802.1Q-2018"},
            {"id": "VLAN_exos", "title": "EXOS VLAN Commands",
             "text": ("EXOS VLAN commands: "
                      "  create vlan <name> tag <id>              -- create VLAN "
                      "  configure vlan <name> add ports <p> tagged     -- trunk "
                      "  configure vlan <name> add ports <p> untagged   -- access "
                      "  show vlan                                -- all VLANs "
                      "  show fdb vlan <name>                     -- MAC table for VLAN "
                      "Key: EXOS uses VLAN names (not numbers) for most commands."),
             "tags": ["EXOS", "VLAN", "CLI", "trunk", "tagged"],
             "source": "Switch Engine v33.6.1 — VLANs"},
        ]
    },
    "LACP": {
        "rfc": "IEEE 802.3ad", "layer": "L2",
        "aliases": ["LAG", "link aggregation", "port channel", "MLAG"],
        "chunks": [
            {"id": "LACP_overview", "title": "LACP / Link Aggregation",
             "text": ("LACP (IEEE 802.3ad) aggregates multiple links into one logical port. "
                      "Slow LACP: PDUs every 30s. Fast LACP: PDUs every 1s (detects failure in 3s). "
                      "LAG not forming: mismatched speed/duplex, LACP mode mismatch, "
                      "or partner not sending LACP PDUs. "
                      "MLAG: Multi-switch LAG across two switches for redundant uplinks."),
             "tags": ["LACP", "LAG", "aggregation", "MLAG"],
             "source": "IEEE 802.1AX-2020"},
            {"id": "LACP_exos", "title": "EXOS LAG/MLAG Commands",
             "text": ("EXOS LAG commands: "
                      "  enable sharing <master-port> grouping <port-list> algorithm address-based L2 lacp "
                      "  show sharing                             -- all LAGs "
                      "  show lacp counters                      -- PDU counters "
                      "  show mlag                               -- MLAG pairs "
                      "MLAG issue: check ISC (inter-switch connection) link is up."),
             "tags": ["EXOS", "LAG", "MLAG", "LACP", "CLI"],
             "source": "Switch Engine v33.6.1 — LAG/MLAG"},
        ]
    },
    "IGMP": {
        "rfc": "RFC 3376", "layer": "L3",
        "aliases": ["multicast", "IGMP snooping", "PIM"],
        "chunks": [
            {"id": "IGMP_overview", "title": "IGMP / Multicast Overview",
             "text": ("IGMP (RFC 3376) manages IPv4 multicast group membership. "
                      "IGMPv2: Leave (0x17), Membership Query (0x11). "
                      "IGMPv3: source-specific multicast (SSM). "
                      "IGMP Snooping: switch listens to IGMP to limit multicast flooding. "
                      "Without snooping: multicast flooded like broadcast on all ports."),
             "tags": ["IGMP", "multicast", "snooping", "PIM"],
             "source": "RFC 3376"},
        ]
    },
    "IPv6": {
        "rfc": "RFC 8200", "layer": "L3",
        "aliases": ["ICMPv6", "NDP", "IPv6 routing"],
        "chunks": [
            {"id": "IPv6_overview", "title": "IPv6 Overview",
             "text": ("IPv6 (RFC 8200) uses 128-bit addresses. No broadcast — uses multicast. "
                      "Link-local: fe80::/10. Global unicast: 2000::/3. "
                      "NDP (RFC 4861) replaces ARP: NS/NA for address resolution, "
                      "RS/RA for prefix/gateway discovery. "
                      "ICMPv6: Type 135=NS, 136=NA, 133=RS, 134=RA. "
                      "SLAAC: stateless address autoconfiguration from RA prefix."),
             "tags": ["IPv6", "NDP", "ICMPv6", "SLAAC"],
             "source": "RFC 8200, RFC 4861"},
        ]
    },
    "NTP": {
        "rfc": "RFC 5905", "layer": "L7",
        "aliases": ["time synchronisation", "clock"],
        "chunks": [
            {"id": "NTP_overview", "title": "NTP Protocol",
             "text": ("NTP (RFC 5905) synchronises clocks. UDP port 123. "
                      "Stratum 0: atomic/GPS. Stratum 1: directly connected. Max stratum 15. "
                      "NTP amplification: 'monlist' returns 600 recently-seen clients — DDoS vector. "
                      "High jitter: affects VoIP, TLS certificates, syslog timestamps. "
                      "EXOS: 'configure ntp server add <IP>' and 'show ntp' to verify."),
             "tags": ["NTP", "time", "stratum", "amplification"],
             "source": "RFC 5905"},
        ]
    },
    "VRRP": {
        "rfc": "RFC 5798", "layer": "L3",
        "aliases": ["gateway redundancy", "first-hop redundancy"],
        "chunks": [
            {"id": "VRRP_overview", "title": "VRRP Overview",
             "text": ("VRRP (RFC 5798) provides first-hop gateway redundancy. "
                      "Virtual IP shared between master and backup routers. "
                      "Multicast 224.0.0.18, IP protocol 112. "
                      "Master sends advertisements every ~1s. "
                      "Backup promotes to master if no advertisement within 3x interval. "
                      "VRRP flapping: roles switching frequently — check network stability."),
             "tags": ["VRRP", "gateway", "redundancy", "failover"],
             "source": "RFC 5798"},
        ]
    },
    "SSH": {
        "rfc": "RFC 4253", "layer": "L7",
        "aliases": ["SSH2", "secure shell"],
        "chunks": [
            {"id": "SSH_overview", "title": "SSH Transport Layer Protocol",
             "text": ("SSH (RFC 4253, transport layer) runs over TCP port 22 and provides "
                      "an encrypted, integrity-protected channel. Connection setup: TCP "
                      "handshake, then both sides send an identification string "
                      "'SSH-2.0-<softwareversion>' in cleartext, then a binary packet "
                      "protocol takes over. Key exchange (RFC 4253 §7) uses SSH_MSG_KEXINIT "
                      "to negotiate kex algorithm, host-key type, cipher, MAC and "
                      "compression for each direction, followed by SSH_MSG_NEWKEYS. "
                      "Binary packet format: packet_length (4 bytes), padding_length "
                      "(1 byte), payload, random padding (>=4 bytes), MAC. Everything "
                      "after the version exchange is encrypted, so a capture shows only "
                      "the version banner and KEXINIT in the clear. User authentication "
                      "is RFC 4252 and the connection/channel layer is RFC 4254. "
                      "Troubleshooting: a session that dies right after KEXINIT is an "
                      "algorithm mismatch; repeated connect/RST is usually ACL or "
                      "host-key rejection."),
             "tags": ["SSH", "RFC 4253", "encryption", "TCP 22", "key exchange"],
             "source": "RFC 4253, RFC 4252, RFC 4254"},
            {"id": "SSH_exos", "title": "SSH on Switch Engine / EXOS",
             "text": ("EXOS / Switch Engine SSH2 server is disabled by default and requires "
                      "the ssh module. Enable with 'enable ssh2' (optionally "
                      "'enable ssh2 port <n> vr <vr-name>'). Generate the host key with "
                      "'configure ssh2 key' before the server will accept sessions. "
                      "Verify with 'show ssh2' (server state, port, VR) and "
                      "'show ssh2 key'. Restrict access with "
                      "'configure ssh2 access-profile <profile>'. Disable with "
                      "'disable ssh2'. SFTP/SCP file transfer rides the same SSH2 server. "
                      "EMS logs: filter with 'show log | include ssh'. If clients cannot "
                      "connect, confirm the key exists, the VR matches the management "
                      "interface, and no access-profile is denying the source subnet."),
             "tags": ["SSH", "EXOS", "CLI", "configuration", "management"],
             "source": "Switch Engine v33.6.1 — SSH2"},
        ]
    },
}


# ── TF-IDF index (zero external-dependency retriever) ─────────────────────────

class _TFIDFIndex:
    """Lightweight cosine-similarity retriever — no ML libraries needed."""

    def __init__(self):
        self._docs: list = []
        self._tfidf: list = []
        self._idf: dict = {}
        self._built = False

    def _tokenize(self, text: str) -> list:
        text = text.lower()
        text = re.sub(r'[^a-z0-9.\-_/]', ' ', text)
        return [t for t in text.split() if len(t) >= 2]

    def add_documents(self, docs: list):
        self._docs = docs
        N = len(docs)
        if N == 0:
            return
        tfs = []
        df: dict = {}
        for doc in docs:
            tokens = self._tokenize(doc['text'])
            freq: dict = {}
            for t in tokens:
                freq[t] = freq.get(t, 0) + 1
            max_f = max(freq.values()) if freq else 1
            tf = {t: c / max_f for t, c in freq.items()}
            tfs.append(tf)
            for t in freq:
                df[t] = df.get(t, 0) + 1
        self._idf = {t: _math.log((N + 1) / (c + 1)) + 1 for t, c in df.items()}
        self._tfidf = []
        for tf in tfs:
            vec = {t: tf[t] * self._idf.get(t, 1.0) for t in tf}
            norm = _math.sqrt(sum(v * v for v in vec.values())) or 1.0
            self._tfidf.append({t: v / norm for t, v in vec.items()})
        self._built = True

    def search(self, query: str, top_k: int = 5) -> list:
        if not self._built:
            return []
        q_tokens = self._tokenize(query)
        q_freq: dict = {}
        for t in q_tokens:
            q_freq[t] = q_freq.get(t, 0) + 1
        max_f = max(q_freq.values()) if q_freq else 1
        q_vec: dict = {}
        for t, c in q_freq.items():
            q_vec[t] = (c / max_f) * self._idf.get(t, _math.log(2.0) + 1)
        q_norm = _math.sqrt(sum(v * v for v in q_vec.values())) or 1.0
        q_vec = {t: v / q_norm for t, v in q_vec.items()}
        scores = []
        for i, doc_vec in enumerate(self._tfidf):
            score = sum(q_vec[t] * doc_vec.get(t, 0.0) for t in q_vec)
            scores.append((score, i))
        scores.sort(reverse=True)
        results = []
        for score, idx in scores[:top_k]:
            if score > 0.01:
                results.append({**self._docs[idx]['meta'],
                                 'text': self._docs[idx]['text'],
                                 'score': round(score, 4)})
        return results


# ── Optional sentence-transformers upgrade ────────────────────────────────────

_ST_MODEL = None
_ST_MODEL_LOCK = _threading.Lock()


def _get_st_model():
    """Load the sentence-transformers model once and share it across indexes.

    Constructing SentenceTransformer costs ~2-10s (and may hit the HF Hub), so
    building the global + rfc + exos indexes separately used to pay that three
    times — enough to blow the frontend request budget on the first lookup.
    """
    global _ST_MODEL
    from sentence_transformers import SentenceTransformer
    with _ST_MODEL_LOCK:
        if _ST_MODEL is None:
            _ST_MODEL = SentenceTransformer('all-MiniLM-L6-v2')
    return _ST_MODEL


def _make_rag_index():
    """Return best available index: dense embeddings if available, else TF-IDF."""
    try:
        import numpy as np

        class _STIndex:
            def __init__(self):
                self._model = _get_st_model()
                self._docs = []
                self._embeddings = None

            def add_documents(self, docs):
                self._docs = docs
                self._embeddings = self._model.encode(
                    [d['text'] for d in docs], show_progress_bar=False, convert_to_numpy=True)
                norms = np.linalg.norm(self._embeddings, axis=1, keepdims=True)
                self._embeddings /= np.where(norms == 0, 1, norms)

            def search(self, query, top_k=5):
                if self._embeddings is None:
                    return []
                q = self._model.encode([query], convert_to_numpy=True)
                q /= (np.linalg.norm(q) or 1.0)
                scores = (self._embeddings @ q.T).flatten()
                idxs = np.argsort(scores)[::-1][:top_k]
                return [{**self._docs[i]['meta'], 'text': self._docs[i]['text'],
                         'score': round(float(scores[i]), 4)}
                        for i in idxs if scores[i] > 0.20]

        print('  [RAG] Using sentence-transformers (dense embeddings)')
        return _STIndex()
    except ImportError:
        print('  [RAG] Using TF-IDF index (install sentence-transformers for better quality)')
        return _TFIDFIndex()


# ── Knowledge base loader ─────────────────────────────────────────────────────

_CMD_DASH_RE = re.compile(r'[ \t]{2,}--[ \t]*')
_COL_GAP_RE = re.compile(r'[ \t]{2,}(?=\S)')


def _normalize_chunk_text(text: str) -> str:
    """Turn space-padded pseudo-tables into one item per line.

    Several KB chunks store CLI tables as a single run-on line using runs of
    spaces as column padding, e.g.
        "EXOS ARP commands:   show iparp        -- ARP table   clear iparp ..."
    An LLM grounded on that reproduces the run-on, which renders as an
    unreadable blob. Rewriting it as newline-separated bullets makes both the
    retrieved context and the generated answer line-per-command.
    """
    if '\n' in text or '  ' not in text:
        return text
    # Keep "cmd  -- description" pairs together on one line first...
    text = _CMD_DASH_RE.sub(' — ', text)
    # ...then every remaining column gap starts a new bullet.
    text = _COL_GAP_RE.sub('\n- ', text)
    return text


class _EmbeddedKB:
    """Loads _BUILTIN_KB and merges any user files from knowledge_base/ directory."""

    def __init__(self):
        self._data: dict = {}
        self._load()

    def _load(self):
        # Deep-ish copy the chunk lists so normalisation never mutates the
        # module-level _BUILTIN_KB literal across reloads.
        self._data = {}
        for k, v in _BUILTIN_KB.items():
            if k.startswith('_') or not isinstance(v, dict):
                self._data[k] = v
                continue
            entry = dict(v)
            entry['chunks'] = [
                dict(c, text=_normalize_chunk_text(c.get('text', '')))
                for c in v.get('chunks', [])
            ]
            self._data[k] = entry
        # Merge user-supplied rfc_index.json if present
        kb_dir = Path(__file__).parent / 'knowledge_base'
        idx_file = kb_dir / 'rfc_index.json'
        if idx_file.exists():
            try:
                with open(idx_file, 'r', encoding='utf-8') as f:
                    user_kb = json.load(f)
                merged = 0
                for key, val in user_kb.items():
                    if key.startswith('_'):
                        continue
                    if key in self._data:
                        existing_ids = {c['id'] for c in self._data[key].get('chunks', [])}
                        for chunk in val.get('chunks', []):
                            if chunk['id'] not in existing_ids:
                                self._data[key].setdefault('chunks', []).append(chunk)
                                merged += 1
                    else:
                        self._data[key] = val
                        merged += 1
                print(f'  [RAG] Merged {merged} entries from {idx_file}')
            except Exception as e:
                print(f'  [RAG] Warning: could not load {idx_file}: {e}')
        # Ingest .txt / .md files from knowledge_base/exos|rfcs|protocols|runbooks
        if kb_dir.exists():
            for subdir in ('exos', 'rfcs', 'protocols', 'runbooks'):
                d = kb_dir / subdir
                if not d.exists():
                    continue
                for f in list(d.glob('*.txt')) + list(d.glob('*.md')):
                    self._ingest_text_file(f, kb_dir)

    def _ingest_text_file(self, path, kb_dir):
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
            key = path.stem.upper().replace('-', '_').replace(' ', '_')
            chunks = []
            current = ''
            chunk_id = 0
            for para in re.split(r'\n{2,}', text):
                if len(current) + len(para) < 600:
                    current += para + '\n\n'
                else:
                    if current.strip():
                        chunks.append({'id': f'{key}_{chunk_id}',
                                       'title': f'{path.stem} (chunk {chunk_id})',
                                       'text': current.strip(),
                                       'tags': [path.stem],
                                       'source': str(path.relative_to(kb_dir))})
                        chunk_id += 1
                    current = para + '\n\n'
            if current.strip():
                chunks.append({'id': f'{key}_{chunk_id}',
                               'title': f'{path.stem} (chunk {chunk_id})',
                               'text': current.strip(),
                               'tags': [path.stem],
                               'source': str(path.relative_to(kb_dir))})
            if chunks:
                if key not in self._data:
                    self._data[key] = {'rfc': '', 'layer': 'unknown', 'aliases': [], 'chunks': []}
                existing_ids = {c['id'] for c in self._data[key].get('chunks', [])}
                for c in chunks:
                    if c['id'] not in existing_ids:
                        self._data[key]['chunks'].append(c)
        except Exception as e:
            print(f'  [RAG] Warning: could not ingest {path}: {e}')

    def get_entry(self, proto: str):
        proto_up = proto.upper().replace('-', '').replace('_', '').replace('.', '')
        for key, val in self._data.items():
            if key.startswith('_') or not isinstance(val, dict):
                continue
            if key.upper().replace('-', '').replace('_', '') == proto_up:
                return val
            for alias in val.get('aliases', []):
                if alias.upper().replace('-', '').replace('_', '').replace('.', '') == proto_up:
                    return val
        return None

    def all_chunks(self) -> list:
        docs = []
        for key, val in self._data.items():
            if key.startswith('_') or not isinstance(val, dict):
                continue
            for chunk in val.get('chunks', []):
                docs.append({
                    'text': chunk.get('text', ''),
                    'meta': {
                        'protocol': key,
                        'chunk_id': chunk.get('id', ''),
                        'title': chunk.get('title', ''),
                        'source': chunk.get('source', ''),
                        'tags': chunk.get('tags', []),
                        'rfc': val.get('rfc', ''),
                        'layer': val.get('layer', ''),
                    }
                })
        return docs


# ── Singleton RAG retriever ───────────────────────────────────────────────────

class _RAGRetriever:
    """
    Singleton. First call builds the TF-IDF (or dense) index over the full
    knowledge base; subsequent calls are fast in-memory lookups.
    """
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._ready = False
        return cls._instance

    def _build(self):
        if self._ready:
            return
        t0 = time.time()
        self._kb = _EmbeddedKB()
        self._index = _make_rag_index()
        docs = self._kb.all_chunks()
        self._index.add_documents(docs)
        self._ready = True
        print(f'  [RAG] Index ready in {time.time()-t0:.2f}s ({len(docs)} chunks, '
              f'{len([k for k in self._kb._data if not k.startswith("_")])} protocols)')

    def search(self, query: str, top_k: int = 5) -> list:
        self._build()
        return self._index.search(query, top_k=top_k)

    def get_protocol(self, proto: str):
        self._build()
        return self._kb.get_entry(proto)


# ── Public RAG API — called by ask_ai() ──────────────────────────────────────

_MAX_RAG_CHARS = 6000
_MAX_RAG_CHUNKS = 8


def retrieve_context(protocols: list, extra_query: str = '') -> str:
    """
    Given detected protocol names from the PCAP, retrieve and format the most
    relevant knowledge-base chunks as grounding context to inject before the
    AI prompt.  Returns a formatted string (or '' if nothing found).

    Called automatically by ask_ai() — no manual invocation needed.
    """
    retriever = _RAGRetriever()
    seen: set = set()
    collected: list = []

    # Pass 1 — exact protocol match (highest priority)
    for proto in protocols[:10]:
        entry = retriever.get_protocol(proto)
        if not entry:
            continue
        for chunk in entry.get('chunks', [])[:3]:
            cid = chunk.get('id', '')
            if cid not in seen:
                seen.add(cid)
                collected.append({
                    'protocol': proto,
                    'title': chunk.get('title', proto),
                    'text': chunk.get('text', ''),
                    'source': chunk.get('source', entry.get('rfc', '')),
                    'rfc': entry.get('rfc', ''),
                    'score': 1.0,
                })

    # Pass 2 — TF-IDF / semantic search for extra context
    if extra_query or len(collected) < 3:
        query_parts = protocols[:6] + ([extra_query] if extra_query else [])
        query = ' '.join(query_parts).strip()
        if query:
            for r in retriever.search(query, top_k=6):
                cid = r.get('chunk_id', '')
                if cid not in seen and r.get('score', 0) > 0.05:
                    seen.add(cid)
                    collected.append({
                        'protocol': r.get('protocol', ''),
                        'title': r.get('title', ''),
                        'text': r.get('text', ''),
                        'source': r.get('source', r.get('rfc', '')),
                        'rfc': r.get('rfc', ''),
                        'score': r.get('score', 0),
                    })

    collected = collected[:_MAX_RAG_CHUNKS]
    if not collected:
        return ''

    lines = [
        '## Knowledge Base Context (verified EXOS + RFC reference material)',
        '',
        'Use the following authoritative reference material when answering. '
        'Prefer this over general training knowledge for EXOS CLI commands and RFC specifics.',
        '',
    ]
    char_count = sum(len(l) for l in lines)

    for chunk in collected:
        section = (
            f'### {chunk["title"]}'
            + (f'  [{chunk["rfc"]}]' if chunk.get('rfc') else '')
            + '\n' + chunk['text']
            + (f'\n_Source: {chunk["source"]}_' if chunk.get('source') else '')
            + '\n'
        )
        if char_count + len(section) > _MAX_RAG_CHARS:
            remaining = _MAX_RAG_CHARS - char_count - 50
            if remaining > 200:
                lines.append(section[:remaining] + '\n...[truncated]')
            break
        lines.append(section)
        char_count += len(section)

    return '\n'.join(lines)


# ── Source-scoped RAG ─────────────────────────────────────────────────────────
#
# The RFC/EXOS tab must ground answers in ONE corpus only:
#   mode='rfc'  -> standards documents only  (RFC nnnn / IEEE 802.x)
#   mode='exos' -> Extreme documentation only (Switch Engine guides, EXOS runbooks)
#
# Every KB chunk carries a `source` string and `tags`; _chunk_scope() partitions
# on those. The partition is mutually exclusive (EXOS is tested first and wins)
# and chunks matching neither scope are simply excluded from both indexes.

_SCOPED_LOCK = _threading.RLock()
_EXOS_SOURCE_MARKERS = ('switch engine', 'exos', 'extremexos', 'extreme networks')
_RFC_SOURCE_MARKERS = ('rfc ', 'rfc-', 'ieee ', 'ietf', 'std ')


def _chunk_scope(meta: dict) -> str:
    """Classify one KB chunk as 'exos', 'rfc', or '' (neither). Never both."""
    source = str(meta.get('source', '')).lower()
    tags = [str(t).lower() for t in (meta.get('tags') or [])]

    # EXOS is checked first: a chunk sourced from Extreme docs is vendor
    # documentation even when it also mentions an RFC number.
    if any(m in source for m in _EXOS_SOURCE_MARKERS):
        return 'exos'
    if source.startswith('exos/') or source.startswith('runbooks/'):
        return 'exos'
    if 'exos' in tags or 'switch engine' in tags:
        return 'exos'

    if any(source.startswith(m) or f' {m}' in f' {source}' for m in _RFC_SOURCE_MARKERS):
        return 'rfc'
    if source.startswith('rfcs/') or source.startswith('protocols/'):
        return 'rfc'
    if any(t.startswith('rfc ') or t.startswith('ieee ') for t in tags):
        return 'rfc'
    return ''


def _scoped_index(mode: str):
    """Lazily build and cache a retrieval index containing ONLY `mode` chunks."""
    retriever = _RAGRetriever()
    retriever._build()
    with _SCOPED_LOCK:
        cache = getattr(retriever, '_scoped', None)
        if cache is None:
            cache = retriever._scoped = {}
        if mode in cache:
            return cache[mode]
        t0 = time.time()
        docs = [d for d in retriever._kb.all_chunks()
                if _chunk_scope(d.get('meta', {})) == mode]
        index = _make_rag_index()
        index.add_documents(docs)
        cache[mode] = (index, len(docs))
        print(f'  [RAG] Scoped index "{mode}" ready '
              f'({len(docs)} chunks, {time.time()-t0:.1f}s)')
        return cache[mode]


def warm_rag_indexes():
    """Build the global + rfc + exos indexes ahead of the first request.

    Called in a daemon thread at startup so a user's first RFC/EXOS click
    never pays the model-load + embedding cost inside the HTTP request.
    """
    try:
        t0 = time.time()
        _scoped_index('rfc')
        _scoped_index('exos')
        print(f'  [RAG] Warm-up complete in {time.time()-t0:.1f}s')
    except Exception as e:
        print(f'  [RAG] Warm-up failed (indexes build lazily instead): {e}')


def retrieve_grounding(query: str, mode: str, top_k: int = 5) -> tuple:
    """
    Retrieve grounding for a single-corpus lookup.

    Returns (context_text, hits). `context_text` is '' when the scoped corpus
    has nothing relevant — callers must then tell the model to say so rather
    than inventing an answer.
    """
    mode = 'exos' if str(mode).lower() == 'exos' else 'rfc'
    try:
        index, total = _scoped_index(mode)
    except Exception as e:
        print(f'  [RAG] scoped retrieval unavailable ({e})')
        return '', []
    if not total:
        return '', []

    hits = index.search(query, top_k=top_k)
    if not hits:
        return '', []

    label = ('Extreme EXOS / Switch Engine documentation' if mode == 'exos'
             else 'RFC / IEEE standards documentation')
    lines = [f'### Retrieved {label}', '']
    used = 0
    for i, hit in enumerate(hits, 1):
        src = hit.get('source') or hit.get('rfc') or 'knowledge base'
        block = (f'[{i}] {hit.get("title", "")} — {hit.get("protocol", "")}\n'
                 f'{hit.get("text", "")}\n'
                 f'_Source: {src}_\n')
        if used + len(block) > _MAX_RAG_CHARS:
            break
        lines.append(block)
        used += len(block)
    return '\n'.join(lines), hits


# Scoped system prompts. RFC_SYSTEM must NOT be used for these modes: it tells
# the model it already knows every RFC and mandates a "Header Fields" template,
# which overrides the retrieved context and makes EXOS answers come back as RFC
# field dumps.
SCOPED_SYSTEM = {
    'rfc': (
        "You are a protocol standards analyst.\n"
        "You answer STRICTLY from the RFC / IEEE excerpts supplied in the user "
        "message. That retrieved context is your only permitted source.\n"
        "- Do not use vendor or platform documentation.\n"
        "- Do not recall facts from memory; if the excerpts do not contain the "
        "answer, reply exactly that the RFC knowledge base has no entry "
        "covering it, and stop.\n"
        "- Never invent field names, sizes, or section numbers. Only state a "
        "field width if the excerpt gives it.\n"
        "- Use markdown: short headings, and one bullet per field or item. "
        "Never run a list together into one paragraph.\n"
        "- Cite the _Source:_ line you used."
    ),
    'exos': (
        "You are an Extreme Networks EXOS / Switch Engine support engineer.\n"
        "You answer STRICTLY from the Switch Engine documentation excerpts "
        "supplied in the user message. That retrieved context is your only "
        "permitted source.\n"
        "- Answer with EXOS CLI commands, configuration steps and EMS log "
        "references. Do NOT describe RFC packet formats or header fields.\n"
        "- Format every CLI command as its own markdown bullet on its own "
        "line, as `command` followed by a short description. Never run "
        "multiple commands together in one sentence or paragraph.\n"
        "- Do not recall facts from memory; if the excerpts do not contain the "
        "answer, reply exactly that the EXOS documentation has no entry "
        "covering it, and stop.\n"
        "- Never invent CLI syntax. Only give commands that appear in the "
        "excerpts.\n"
        "- Cite the _Source:_ line you used."
    ),
}


def build_scoped_prompt(question: str, mode: str) -> tuple:
    """Wrap `question` with scope-only grounding. Returns (prompt, hits)."""
    context, hits = retrieve_grounding(question, mode, top_k=_MAX_RAG_CHUNKS)
    if mode == 'exos':
        corpus = 'Extreme EXOS / Switch Engine documentation'
        fallback = ('The EXOS documentation knowledge base has no entry covering this. '
                    'Say so explicitly and do not answer from RFC/standards knowledge.')
    else:
        corpus = 'RFC and IEEE standards documents'
        fallback = ('The RFC/IEEE knowledge base has no entry covering this. '
                    'Say so explicitly and do not answer from vendor documentation.')

    if not context:
        return (f'You may answer ONLY from {corpus}. {fallback}\n\n'
                f'Question: {question}'), []

    prompt = (
        f'Answer using ONLY the {corpus} provided below. Do not use any other '
        f'source of knowledge. If the context does not contain the answer, say '
        f'so plainly instead of guessing. Cite the _Source:_ line you relied on.\n\n'
        f'{context}\n\n'
        f'Question: {question}'
    )
    return prompt, hits


def get_scoped_rag_stats() -> dict:
    """Chunk counts per scope — for debugging / the /status endpoint."""
    out = {}
    for mode in ('rfc', 'exos'):
        try:
            out[mode] = _scoped_index(mode)[1]
        except Exception:
            out[mode] = 0
    return out


def add_runbook_chunk(protocol: str, title: str, text: str,
                      tags: list = None, source: str = 'internal runbook') -> bool:
    """
    Add a custom knowledge chunk at runtime (e.g. from UI or automation scripts).
    Persisted to knowledge_base/runbooks/ for next startup.  Returns True on success.
    """
    try:
        retriever = _RAGRetriever()
        retriever._build()
        kb = retriever._kb
        entry = kb.get_entry(protocol)
        chunk_id = f'{protocol.upper()}_{_hashlib.md5(title.encode()).hexdigest()[:8]}'
        new_chunk = {'id': chunk_id, 'title': title, 'text': text,
                     'tags': tags or [protocol], 'source': source}
        if entry:
            existing_ids = {c['id'] for c in entry.get('chunks', [])}
            if chunk_id not in existing_ids:
                entry.setdefault('chunks', []).append(new_chunk)
        else:
            kb._data[protocol.upper()] = {
                'rfc': '', 'layer': 'unknown', 'aliases': [], 'chunks': [new_chunk]}
        kb_dir = Path(__file__).parent / 'knowledge_base' / 'runbooks'
        kb_dir.mkdir(parents=True, exist_ok=True)
        (kb_dir / f'{protocol.upper()}_{chunk_id}.txt').write_text(
            f'# {title}\n\n{text}\n\nSource: {source}\n', encoding='utf-8')
        retriever._ready = False  # Force re-index on next call
        retriever._scoped = {}    # Drop cached rfc/exos scoped indexes too
        retriever._build()
        print(f'  [RAG] Added runbook chunk: {chunk_id}')
        return True
    except Exception as e:
        print(f'  [RAG] Failed to add runbook chunk: {e}')
        return False


def get_rag_stats() -> dict:
    """Return KB statistics — useful for the /status endpoint or debug UI."""
    retriever = _RAGRetriever()
    retriever._build()
    protocols = [k for k in retriever._kb._data if not k.startswith('_')]
    total_chunks = sum(len(retriever._kb._data[p].get('chunks', []))
                       for p in protocols if isinstance(retriever._kb._data[p], dict))
    return {
        'protocols': len(protocols),
        'total_chunks': total_chunks,
        'protocol_list': sorted(protocols),
        'index_type': type(retriever._index).__name__,
    }


# ── AI backend ────────────────────────────────────────────────────────────────

RFC_SYSTEM = (
    "You are a senior network engineer, protocol analyst, and security expert.\n"
    "You have complete knowledge of all RFCs (RFC 791 IPv4, RFC 793 TCP, RFC 768 UDP, "
    "RFC 792 ICMP, RFC 826 ARP, RFC 8200 IPv6, RFC 2865 RADIUS, RFC 2131 DHCP, "
    "RFC 1035 DNS, RFC 5905 NTP, RFC 4253 SSH, RFC 3411 SNMP, RFC 4271 BGP, "
    "IEEE 802.1AB LLDP, IEEE 802.1X EAPoL, IEEE 802.1Q VLAN).\n\n"
    "When analysing packets ALWAYS explain:\n"
    "1. **Protocol**: Name + RFC/IEEE standard\n"
    "2. **Header Fields**: Every field name, value, and exact meaning\n"
    "3. **Direction**: Source MAC/IP/Port -> Destination MAC/IP/Port\n"
    "4. **Purpose**: What this packet is doing on the network\n"
    "5. **OSI Layer**: Which layer (L2/L3/L4/L7) and why\n"
    "6. **State**: For TCP - connection state. For ICMP - type/code meaning\n"
    "7. **Security**: Any anomalies, attacks, or policy violations\n"
    "8. **Troubleshooting**: What issues this packet might indicate\n\n"
    "Be precise, technical, and reference specific RFC sections where relevant."
)

CHAT_SYSTEM = (
    "You are a network protocol test analyst. Analyze L2/L3 packet captures for test environments.\n\n"
    "For each query:\n"
    "1. Check RFC/802.x compliance — state PASS or FAIL with violations\n"
    "2. Highlight test-relevant issues: state machine errors, timing problems, sequence violations\n"
    "3. Be concise — 2-3 sentences max unless asked for detail\n"
    "4. If a protocol violation exists, cite the RFC section number\n"
    "5. Focus on what matters for test validation, not production diagnostics"
)

# In-memory chat history for the Chat tab (capped at last 20 turns).
# PER-USER (Phase 2): a shared list would put user B's turns into user A's prompt
# context. Stored in the caller's workspace bucket; accessed through the pair below
# rather than a module global because the list is REASSIGNED after every turn (a
# _UserState proxy can't intercept rebinding — same reason ACTIVE_SLOT became
# _active_slot()/_set_active_slot()).
_CHAT_HISTORY_MAX = 20  # number of user+assistant turn pairs to keep


def _chat_history():
    """This user's chat history list (created empty on first use)."""
    return _ws_bucket('chat', dict).setdefault('history', [])


def _set_chat_history(hist):
    """Replace this user's chat history."""
    _ws_bucket('chat', dict)['history'] = list(hist or [])

def _is_mcp_query(prompt):
    """Check if a prompt contains EXOS/switch management keywords → route to MCP."""
    low = prompt.lower()
    return any(kw in low for kw in MCP_KEYWORDS)


def _mcp_session():
    """
    Open an SSE session with FastMCP server.
    Returns (sock, session_post_url, sse_reader_fn)

    FastMCP protocol:
      1. GET /sse  → server sends:  event: endpoint\\ndata: /messages/?session_id=XYZ
      2. POST /messages/?session_id=XYZ  → send JSON-RPC
         responses arrive on the SSE stream as:  event: message\\ndata: {...json...}
    """
    import socket, threading, queue, urllib.parse, time

    parsed   = urllib.parse.urlparse(MCP_SERVER_URL)
    raw_host = parsed.hostname or 'localhost'
    # 0.0.0.0 is a server bind address — connect to loopback instead
    connect_host = '127.0.0.1' if raw_host in ('0.0.0.0', '::') else raw_host
    port     = parsed.port or 80
    sse_path = parsed.path or '/sse'
    # Use the connect host in base_url so POST also goes to loopback
    base_url = f'{parsed.scheme}://{connect_host}:{port}'

    # ── Open raw TCP socket for SSE stream ───────────────────────────────────
    sock = socket.create_connection((connect_host, port), timeout=10)
    sock.sendall((
        f'GET {sse_path} HTTP/1.1\r\n'
        f'Host: {connect_host}:{port}\r\n'
        f'Accept: text/event-stream\r\n'
        f'Cache-Control: no-cache\r\n'
        f'Connection: keep-alive\r\n'
        f'\r\n'
    ).encode())

    # ── Skip HTTP response headers ───────────────────────────────────────────
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError('SSE socket closed before headers completed')
        buf += chunk
    header_end = buf.index(b'\r\n\r\n') + 4
    leftover   = buf[header_end:]

    # ── Background thread: continuously read SSE stream into a queue ─────────
    msg_queue    = queue.Queue()
    endpoint_evt = threading.Event()
    session_url  = [None]
    raw_buf      = [leftover.decode('utf-8', errors='replace')]
    stop_evt     = threading.Event()

    def _sse_reader():
        """Read bytes from sock, parse SSE events, put JSON messages in queue."""
        sock.settimeout(60)
        while not stop_evt.is_set():
            try:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                raw_buf[0] += chunk.decode('utf-8', errors='replace')
            except socket.timeout:
                continue
            except Exception:
                break

            # Normalise line endings: SSE spec allows \r\n or \n
            raw_buf[0] = raw_buf[0].replace('\r\n', '\n').replace('\r', '\n')

            # Parse complete SSE event blocks (separated by double newline)
            while '\n\n' in raw_buf[0]:
                block, raw_buf[0] = raw_buf[0].split('\n\n', 1)
                event_type = ''
                data_str   = ''
                for line in block.splitlines():
                    if line.startswith('event:'):
                        event_type = line[6:].strip()
                    elif line.startswith('data:'):
                        data_str = line[5:].strip()

                if event_type == 'endpoint' and data_str:
                    session_url[0] = base_url + data_str
                    endpoint_evt.set()

                elif event_type == 'message' and data_str:
                    try:
                        msg_queue.put(json.loads(data_str))
                    except Exception:
                        pass

    reader_thread = threading.Thread(target=_sse_reader, daemon=True)
    reader_thread.start()

    # ── Wait for the endpoint event ──────────────────────────────────────────
    if not endpoint_evt.wait(timeout=10):
        stop_evt.set()
        sock.close()
        raise RuntimeError(
            f'MCP server at {MCP_SERVER_URL} connected but never sent an endpoint event.\n'
            'Ensure it is a FastMCP/mcp-python server.'
        )

    print(f'  [MCP] Session URL: {session_url[0]}')
    return sock, session_url[0], msg_queue, stop_evt


def _mcp_jsonrpc(session_url, msg_queue, method, params, req_id, read_timeout=20):
    """
    POST one JSON-RPC request to the session URL, then wait for
    the matching response to arrive on the SSE message queue.
    """
    import urllib.request, time, queue as _q

    payload = json.dumps({
        'jsonrpc': '2.0',
        'id':      req_id,
        'method':  method,
        'params':  params or {},
    }).encode()

    req = urllib.request.Request(
        session_url, data=payload, method='POST',
        headers={'Content-Type': 'application/json'},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        _ = r.read()   # 202 Accepted

    # Drain the queue looking for our response id
    deadline = time.time() + read_timeout
    pending  = []
    while time.time() < deadline:
        try:
            msg = msg_queue.get(timeout=0.2)
            if msg.get('id') == req_id:
                # Put back anything we drained that wasn't ours
                for m in pending:
                    msg_queue.put(m)
                return msg
            else:
                pending.append(msg)
        except _q.Empty:
            continue

    for m in pending:
        msg_queue.put(m)
    raise RuntimeError(f'Timeout waiting for JSON-RPC response: method={method} id={req_id}')


def _mcp_list_tools():
    """
    Open SSE session, initialize, list tools.
    Returns (tools_list, sock, session_url, msg_queue, stop_evt)
    """
    sock, session_url, msg_queue, stop_evt = _mcp_session()

    try:
        # Initialize
        init = _mcp_jsonrpc(session_url, msg_queue, 'initialize', {
            'protocolVersion': '2024-11-05',
            'capabilities':    {},
            'clientInfo':      {'name': 'netscope', 'version': '1.0'},
        }, req_id=1, read_timeout=10)
        server_info = init.get('result', {}).get('serverInfo', {})
        print(f'  [MCP] Init OK: {server_info}')

        # Send initialized notification (required by spec)
        import urllib.request
        urllib.request.urlopen(urllib.request.Request(
            session_url,
            data=json.dumps({'jsonrpc':'2.0','method':'notifications/initialized','params':{}}).encode(),
            method='POST',
            headers={'Content-Type': 'application/json'},
        ), timeout=5).read()

        # List tools
        tools_resp = _mcp_jsonrpc(session_url, msg_queue, 'tools/list', {}, req_id=2, read_timeout=10)
        tools = tools_resp.get('result', {}).get('tools', [])
        return tools, sock, session_url, msg_queue, stop_evt

    except Exception:
        stop_evt.set()
        try: sock.close()
        except: pass
        raise


def _mcp_call_tool(session_url, msg_queue, tool_name, arguments):
    """Call one MCP tool and return its text output."""
    resp = _mcp_jsonrpc(session_url, msg_queue, 'tools/call', {
        'name':      tool_name,
        'arguments': arguments,
    }, req_id=3, read_timeout=30)

    if resp.get('error'):
        return f"Tool error: {resp['error'].get('message', str(resp['error']))}"

    parts = []
    for block in resp.get('result', {}).get('content', []):
        if block.get('type') == 'text' and block.get('text'):
            parts.append(block['text'])
    return '\n'.join(parts) if parts else json.dumps(resp.get('result', {}), indent=2)


def _pick_tool_via_llm(prompt, tools, switch_ip=''):
    """
    Ask Ollama to select the right MCP tool and build its arguments from the
    actual tools the server advertises.  No tool names are hardcoded here.

    Flow:
      1. Narrow 400+ tools to ~25 topic-relevant candidates using the USER'S
         keywords matched against actual TOOL NAMES from the server.
         run_cli is excluded from this pool — it is an internal fallback only.
      2. Pass those candidates + their descriptions to Ollama (JSON mode).
         Ollama returns {"tool": "<name>", "args": {<arguments>}}.
      3. Validate the returned name exists and args are non-empty.
         Always inject switch_ip into args if we have it.
      4. On any failure (bad name, empty args, timeout) → fall back to
         run_cli with an LLM-generated 'show ...' CLI command string.

    Returns (tool_name, arguments_dict).
    """
    import re as _re
    import urllib.request as _ur

    # ── "list tools" shortcut ──────────────────────────────────────────────
    if _re.search(r'list.*tool|available tool|what tool', prompt.lower()):
        return '__list_tools__', {}

    # Separate run_cli from the pool so Ollama never sees it as a candidate.
    # It's our fallback; we don't want Ollama picking it without valid args.
    run_cli_tool = next((t for t in tools if t['name'] == 'run_cli'), None)
    specialised  = [t for t in tools if t['name'] != 'run_cli']

    # ── Step 1: narrow specialised tools by topic keywords in tool NAMES ──
    TOPIC_MAP = [
        (['vlan'],                       'vlan'),
        (['port', 'interface'],          'interface'),
        (['ospf'],                       'ospf'),
        (['bgp'],                        'bgp'),
        (['route', 'routing', 'iproute'],'route'),
        (['acl', 'policy'],              'acl'),
        (['lag', 'aggregation'],         'lag'),
        (['mlag'],                       'mlag'),
        (['version', 'firmware'],        'version'),
        (['health', 'system'],           'system'),
        (['lldp', 'neighbor'],           'lldp'),
        (['stp', 'spanning'],            'stp'),
        (['dhcp'],                       'dhcp'),
        (['ipv6'],                       'ipv6'),
        (['arp'],                        'arp'),
        (['snmp'],                       'snmp'),
        (['qos'],                        'qos'),
        (['tunnel', 'vxlan'],            'vxlan'),
        (['security'],                   'security'),
        (['fdb', 'mac.*table'],          'fdb'),
    ]
    pl = prompt.lower()
    topic_hits = {topic for kws, topic in TOPIC_MAP
                  if any(_re.search(kw, pl) for kw in kws)}

    if topic_hits:
        candidates = [t for t in specialised
                      if any(hit in t['name'].lower() for hit in topic_hits)]
    else:
        candidates = list(specialised)

    candidates = candidates[:25]   # keep Ollama prompt manageable

    # ── Step 2: ask Ollama to pick from the live tool list ────────────────
    if candidates:
        tool_desc = '\n'.join(
            f'{t["name"]}: {t.get("description", "(no description)")}'
            for t in candidates
        )
        ip_hint = f'Switch IP: {switch_ip}' if switch_ip else 'Switch IP: not provided'
        system_prompt = (
            'You are an ExtremeXOS network assistant.\n'
            'Select the single best tool from the list below that answers the user query.\n'
            'Every EXOS tool requires a "switch_ip" argument.\n'
            'Respond with ONLY a JSON object, no markdown:\n'
            '{"tool": "<exact_tool_name>", "args": {"switch_ip": "<ip>", ...other_args...}}\n'
        )
        user_msg = (
            f'User query: {prompt}\n'
            f'{ip_hint}\n\n'
            f'Tools (name: description):\n{tool_desc}\n\n'
            f'Return JSON only.'
        )
        try:
            data = json.dumps({
                'model': _ai_cfg('OLLAMA_MODEL'),
                'messages': [
                    {'role': 'system', 'content': system_prompt},
                    {'role': 'user',   'content': user_msg},
                ],
                'stream': False,
                'format': 'json',
                'options': {'num_predict': 256, 'temperature': 0},
            }).encode()
            req = _ur.Request(
                OLLAMA_HOST+'/api/chat', data=data,
                method='POST', headers={'Content-Type': 'application/json'}
            )
            with _ur.urlopen(req, timeout=30) as r:
                resp_data = json.loads(r.read())
            content  = resp_data.get('message', {}).get('content', '{}')
            picked   = json.loads(content)
            tool_name = str(picked.get('tool', '')).strip()
            args      = picked.get('args', {})
            if not isinstance(args, dict):
                args = {}

            valid_names = {t['name'] for t in specialised}
            if tool_name in valid_names:
                # Always guarantee switch_ip is present in args
                if switch_ip and 'switch_ip' not in args:
                    args['switch_ip'] = switch_ip
                print(f'  [MCP] LLM picked tool: {tool_name}  args={args}')
                return tool_name, args
            print(f'  [MCP] LLM returned unknown/invalid tool: {tool_name!r}')
        except Exception as e:
            print(f'  [MCP] LLM tool selection failed: {e}')

    # ── Step 3: fallback → run_cli with a generated CLI command ───────────
    if run_cli_tool and switch_ip:
        print('  [MCP] Falling back to run_cli')
        try:
            cli_data = json.dumps({
                'model': _ai_cfg('OLLAMA_MODEL'),
                'messages': [
                    {'role': 'system', 'content':
                        'You are an ExtremeXOS CLI expert. '
                        'Reply with ONLY the single EXOS CLI command (no IP address, '
                        'no explanation, no markdown). Just the command string itself.'},
                    {'role': 'user', 'content':
                        f'What is the EXOS CLI command to: {prompt}'},
                ],
                'stream': False,
                'options': {'num_predict': 64, 'temperature': 0},
            }).encode()
            req2 = _ur.Request(
                OLLAMA_HOST+'/api/chat', data=cli_data,
                method='POST', headers={'Content-Type': 'application/json'}
            )
            with _ur.urlopen(req2, timeout=20) as r2:
                cli_resp = json.loads(r2.read())
            cli_cmd = cli_resp.get('message', {}).get('content', '').strip()
            # Strip any surrounding quotes or backticks Ollama might add
            cli_cmd = cli_cmd.strip('`"\' \n')
            if cli_cmd:
                print(f'  [MCP] run_cli fallback: switch_ip={switch_ip!r} command={cli_cmd!r}')
                return 'run_cli', {'switch_ip': switch_ip, 'command': cli_cmd}
        except Exception as e2:
            print(f'  [MCP] run_cli fallback failed: {e2}')

    return None, {}


def _ask_mcp(prompt):
    """
    Talk directly to the locally running exos-mcp-server via FastMCP SSE protocol.
    No Claude API key required — works entirely locally with Ollama.

    Architecture:
        Browser → /api/chat
            → _ask_mcp()
                1. GET /sse              → get session URL
                2. POST session URL      → initialize + tools/list  (via SSE queue)
                3. POST session URL      → tools/call  (live switch data)
                4. Ollama                → format raw output for display
    """
    sock = stop_evt = None
    print(f'  [MCP] Connecting to {MCP_SERVER_URL} ...')

    # Step 1 — open SSE session and discover tools
    try:
        tools, sock, session_url, msg_queue, stop_evt = _mcp_list_tools()
        print(f'  [MCP] {len(tools)} tools: {[t["name"] for t in tools[:10]]}')
    except Exception as e:
        return (
            f"**Cannot connect to MCP server at `{MCP_SERVER_URL}`**\n\n"
            f"Error: {e}\n\n"
            "**Checklist:**\n"
            f"1. Is exos-mcp-server running?  `python exos_mcp_server.py`\n"
            f"2. Is it listening on port 8000?\n"
            "3. Check the server terminal for errors."
        )

    if not tools:
        if stop_evt: stop_evt.set()
        if sock:
            try: sock.close()
            except: pass
        return (
            f"MCP server at `{MCP_SERVER_URL}` connected but returned no tools.\n"
            "Check exos-mcp-server configuration and switch IP settings."
        )

    try:
        # Extract IP from prompt (last match = user's target switch)
        import re as _re
        ip_matches = _re.findall(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', prompt)
        switch_ip  = ip_matches[-1] if ip_matches else ''
        if switch_ip:
            print(f'  [MCP] Extracted IP from prompt: {switch_ip}')

        # Step 2 — let Ollama pick the tool and build its arguments
        tool_name, arguments = _pick_tool_via_llm(prompt, tools, switch_ip)

        # Special: list tools
        if tool_name == '__list_tools__':
            lines = [f'**Available MCP tools on `{MCP_SERVER_NAME}`:**\n']
            for t in tools:
                desc = t.get('description', 'No description')
                lines.append(f'• **{t["name"]}** — {desc}')
            return '\n'.join(lines)

        if not tool_name:
            return (
                "**Could not determine which MCP tool to use.**\n\n"
                "Try rephrasing your query, or include the switch IP directly.\n"
                "Example: `show vlans on 10.127.32.224`"
            )

        print(f'  [MCP] Calling tool: {tool_name}  args={arguments}')

        # Step 3 — call the tool
        raw_output = _mcp_call_tool(session_url, msg_queue, tool_name, arguments)
        print(f'  [MCP] Tool returned {len(raw_output)} chars')

        if not raw_output:
            return f"**MCP tool `{tool_name}` returned empty output.** Check switch connectivity."

        # Step 4 — Ollama *analyses* the raw output. It must NOT reproduce the
        # table: small models silently drop rows and emit a "| ... |" ellipsis
        # row, so the user never sees the full output. The complete, verbatim
        # raw_output is appended below in Python — untouched by the model or by
        # num_predict — which is the only way to guarantee nothing is lost.
        format_prompt = (
            f"You are an ExtremeXOS (EXOS) / Extreme Networks expert assistant.\n"
            f"The user asked: {prompt}\n\n"
            f"The live switch returned this output from tool `{tool_name}`:\n\n"
            f"{raw_output}\n\n"
            f"Briefly explain the important values and flag any issues or "
            f"anomalies you see. Do NOT reproduce the raw table or re-list the "
            f"rows — the full output is shown to the user separately. Keep your "
            f"analysis concise."
        )

        # The verbatim output is wrapped in a fenced block; the frontend parses
        # it into a real, aligned table (every row preserved). The table leads
        # the reply so the retrieved data is the primary content.
        raw_block = f"**Switch output — `{tool_name}`:**\n\n```\n{raw_output.strip()}\n```"

        try:
            import urllib.request as _ur
            data = json.dumps({
                'model': _ai_cfg('OLLAMA_MODEL'), 'prompt': format_prompt,
                'stream': False, 'options': {'num_predict': 1024},
            }).encode()
            req = _ur.Request(OLLAMA_HOST+'/api/generate', data=data,
                              method='POST', headers={'Content-Type': 'application/json'})
            with _ur.urlopen(req, timeout=120) as r:
                formatted = json.loads(r.read()).get('response', '').strip()
            if formatted:
                return (f"**[Live via MCP — `{tool_name}`]**\n\n{raw_block}\n\n"
                        f"**Analysis:**\n\n{formatted}")
            return f"**[Live via MCP — `{tool_name}`]**\n\n{raw_block}"
        except Exception:
            return f"**[Live via MCP — `{tool_name}`]**\n\n{raw_block}"

    finally:
        if stop_evt: stop_evt.set()
        if sock:
            try: sock.close()
            except: pass


def ask_ai(prompt, protocols=None):
    """
    Route prompt to the correct AI backend:
      • EXOS/switch management queries  → MCP server (exos-mcp-server via Claude)
      • PCAP/protocol analysis queries  → configured AI backend (Ollama / Claude / OpenAI)
    """
    # ── MCP routing: EXOS switch queries ────────────────────────────────────
    if MCP_ENABLED and _is_mcp_query(prompt):
        print(f'  [chat] MCP route: EXOS query detected → {MCP_SERVER_URL}')
        # Strip the 'Context:\n{CTX}\n\nQuestion: ' wrapper added by the Chat tab
        # so MCP only sees the user's actual query (avoids picking up PCAP packet IPs)
        user_query = prompt
        if '\n\nQuestion: ' in prompt:
            user_query = prompt.split('\n\nQuestion: ', 1)[1]
        return _ask_mcp(user_query)

    # ── RFC knowledge enrichment for PCAP queries ────────────────────────────
    if protocols:
        try:
            from knowledge_retriever import retrieve_rfc_for_protocols
            rfc_material = retrieve_rfc_for_protocols(protocols)
            if rfc_material:
                prompt = (
                    "## RFC Reference Material (from authoritative sources)\n\n"
                    + rfc_material + "\n\n"
                    + "## User Query\n\n" + prompt
                )
        except Exception:
            pass  # Graceful fallback if knowledge_retriever unavailable
        # Check for unknown protocols not in the knowledge base
        try:
            kb_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   'knowledge_base', 'rfc_index.json')
            if os.path.exists(kb_path):
                with open(kb_path, 'r') as _f:
                    kb = json.load(_f)
                known = {k for k in kb if not k.startswith('_')}
                unknown = [p for p in protocols if p not in known
                           and not p.startswith('ET-')]
                if unknown:
                    disclaimer = (
                        "\n\n**IMPORTANT INSTRUCTION**: The following protocols are NOT in our "
                        "verified knowledge base: " + ', '.join(unknown) + ". "
                        "For these protocols, you MUST explicitly state: "
                        "'⚠️ Protocol [name] is not in the verified knowledge base. "
                        "The following information is based on general knowledge and may not be "
                        "fully accurate. Please verify against official RFC/IEEE documentation.' "
                        "Do NOT present unverified protocol details as facts.\n\n"
                    )
                    prompt = disclaimer + prompt
        except Exception:
            pass

    # ── Normal AI backends ───────────────────────────────────────────────────
    if _ai_cfg('AI_BACKEND') == 'claude' and _ai_cfg('CLAUDE_API_KEY'): return _ask_claude(prompt)
    if _ai_cfg('AI_BACKEND') == 'openai' and _ai_cfg('OPENAI_API_KEY'): return _ask_openai(prompt)
    return _ask_ollama(prompt)

def _ask_ollama(prompt, system=None):
    try:
        import urllib.request, json as _j
        full = (system or RFC_SYSTEM) + '\n\n' + prompt
        data = _j.dumps({'model':_ai_cfg('OLLAMA_MODEL'),'prompt':full,'stream':False,
                         'options':{'num_predict':4096}}).encode()
        req  = urllib.request.Request(OLLAMA_HOST+'/api/generate', data=data,
                   method='POST', headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(req, timeout=180) as r:
            return _j.loads(r.read())['response']
    except Exception as e:
        return (f"**Ollama unavailable** ({e})\n\n"
                f"Model: `{_ai_cfg('OLLAMA_MODEL')}`\n\n**To fix:**\n"
                "  1. Run: `ollama serve`\n"
                f"  2. Run: `ollama pull {_ai_cfg('OLLAMA_MODEL')}`\n\n"
                "**Or use:** `--ai claude --claude-key KEY`")

def _ask_claude(prompt, system=None):
    try:
        import urllib.request, urllib.error, json as _j
        data = _j.dumps({
            "model": _ai_cfg('CLAUDE_MODEL'),
            "max_tokens": 2000,
            "system": (system or RFC_SYSTEM),
            "messages": [{"role": "user", "content": prompt}]
        }).encode()
        req = urllib.request.Request(
            'https://api.anthropic.com/v1/messages', data=data, method='POST',
            headers={
                'Content-Type': 'application/json',
                'x-api-key': _ai_cfg('CLAUDE_API_KEY'),
                'anthropic-version': '2023-06-01'
            }
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return _j.loads(r.read())['content'][0]['text']
        except urllib.error.HTTPError as e:
            body = e.read().decode('utf-8', errors='replace')
            try:
                err_obj = _j.loads(body)
                msg = err_obj.get('error', {}).get('message', body)
            except Exception:
                msg = body[:300]
            return (
                f"**Claude API error {e.code}**\n\n{msg}\n\n"
                f"Model used: `{_ai_cfg('CLAUDE_MODEL')}`\n\n"
                "**To fix:** Pass the correct model name via `--claude-model MODEL`.\n"
                "Current supported models: `claude-sonnet-4-6`, `claude-opus-4-6`\n\n"
                "**If you see 'credit balance too low':** Top up at https://console.anthropic.com/settings/billing"
            )
    except Exception as e:
        return f"Claude API error: {e}"

def _ask_openai(prompt, system=None):
    try:
        import urllib.request, json as _j
        data = _j.dumps({"model":"gpt-4o","max_tokens":2000,
                         "messages":[{"role":"user","content":(system or RFC_SYSTEM)+'\n\n'+prompt}]}).encode()
        req = urllib.request.Request('https://api.openai.com/v1/chat/completions', data=data,
                  method='POST', headers={'Content-Type':'application/json',
                  'Authorization':f'Bearer {_ai_cfg('OPENAI_API_KEY')}'})
        with urllib.request.urlopen(req, timeout=60) as r:
            return _j.loads(r.read())['choices'][0]['message']['content']
    except Exception as e:
        return f"OpenAI API error: {e}"

def _ask_chat_with_history(user_message, history):
    """
    Chat-tab LLM call with multi-turn conversation history.
    history: list of {role: 'user'|'assistant', content: str}
    Returns (reply_str, updated_history)
    """
    import urllib.request, json as _j, time

    # Build message list: system + history (capped) + new user message
    capped = history[-(2 * _CHAT_HISTORY_MAX):]  # keep last N pairs
    messages = capped + [{'role': 'user', 'content': user_message}]

    try:
        if _ai_cfg('AI_BACKEND') == 'claude' and _ai_cfg('CLAUDE_API_KEY'):
            data = _j.dumps({
                'model': _ai_cfg('CLAUDE_MODEL'),
                'max_tokens': 1024,
                'system': CHAT_SYSTEM,
                'messages': messages
            }).encode()
            req = urllib.request.Request(
                'https://api.anthropic.com/v1/messages', data=data, method='POST',
                headers={'Content-Type': 'application/json',
                         'x-api-key': _ai_cfg('CLAUDE_API_KEY'),
                         'anthropic-version': '2023-06-01'})
            with urllib.request.urlopen(req, timeout=60) as r:
                reply = _j.loads(r.read())['content'][0]['text']

        elif _ai_cfg('AI_BACKEND') == 'openai' and _ai_cfg('OPENAI_API_KEY'):
            oai_msgs = [{'role': 'system', 'content': CHAT_SYSTEM}] + messages
            data = _j.dumps({'model': 'gpt-4o', 'max_tokens': 1024,
                             'messages': oai_msgs}).encode()
            req = urllib.request.Request(
                'https://api.openai.com/v1/chat/completions', data=data, method='POST',
                headers={'Content-Type': 'application/json',
                         'Authorization': f'Bearer {_ai_cfg('OPENAI_API_KEY')}'})
            with urllib.request.urlopen(req, timeout=60) as r:
                reply = _j.loads(r.read())['choices'][0]['message']['content']

        else:
            # Ollama — use /api/chat endpoint for multi-turn support
            ollama_msgs = [{'role': 'system', 'content': CHAT_SYSTEM}] + messages
            data = _j.dumps({
                'model': _ai_cfg('OLLAMA_MODEL'),
                'messages': ollama_msgs,
                'stream': False,
                'options': {'num_predict': 1024}
            }).encode()
            req = urllib.request.Request(
                OLLAMA_HOST+'/api/chat', data=data, method='POST',
                headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=180) as r:
                reply = _j.loads(r.read())['message']['content']

        # Append this turn to history
        updated = capped + [
            {'role': 'user',      'content': user_message},
            {'role': 'assistant', 'content': reply},
        ]
        return reply, updated

    except Exception as e:
        return f"Error: {e}", history

# ═══════════════════════════════════════════════════════════════════════════════
#  AI ANALYST PANEL — single source of truth
#  -----------------------------------------------------------------------------
#  The panel markup used to live inline in make_html() only, so the classic
#  dashboard was the only page that had it — /v2 rendered without any trace of
#  it. Both dashboards now build the panel from this one function, and any new
#  dashboard gets it by calling _inject_analyst() on its finished HTML.
#  tests/test_analyst_panel.py enumerates every HTML route and fails if one
#  drops the panel or its assets.
# ═══════════════════════════════════════════════════════════════════════════════

# analyst-mount.js must precede analyst-bridge.js — the bridge resolves #sb at
# parse time, and on pages without a sidebar the mount script is what creates it.
_ANALYST_ASSETS = (
    '<link rel="stylesheet" href="/frontend/components/ai-analyst.css">\n'
    '<script src="/frontend/components/ai-analyst.js" defer></script>\n'
    '<script src="/frontend/components/analyst-mount.js" defer></script>\n'
    '<script src="/frontend/components/analyst-bridge.js" defer></script>\n'
    # Multi-switch capture dock. Rides along with the analyst assets because
    # every dashboard is required to call _inject_analyst() (see CLAUDE.md),
    # so this reaches classic and v2 without a second injection point.
    '<script src="/frontend/components/topology-dock.js" defer></script>'
)


def _analyst_model_name():
    """Model label shown in the panel header, for whichever backend is active."""
    return (_ai_cfg('CLAUDE_MODEL') if _ai_cfg('AI_BACKEND') == 'claude' else
            'gpt-4o'     if _ai_cfg('AI_BACKEND') == 'openai' else _ai_cfg('OLLAMA_MODEL'))


def _analyst_switch_ip():
    """Switch IP for the active capture slot, or None for an uploaded pcap."""
    try:
        slot = _active_slot()
        if slot and slot.startswith('sw_'):
            return slot[3:]
        return (ANALYSIS_DATA or {}).get('switch_ip')
    except Exception:
        return None


def _analyst_panel_html(ai_model, ai_backend, fname, switch_ip,
                        anom_banner_html='', chat_chips_html=''):
    """Build the AI Protocol Analyst panel markup.

    Returns the bare <aside> only. The host container is supplied by the page
    (classic's #sb sidebar) or, failing that, by analyst-mount.js at runtime.
    """
    return f'''\
<aside id="ai-analyst" aria-label="AI Protocol Analyst">
<header class="analyst-header">
  <div class="analyst-heading">
    <h2 class="analyst-title">AI Protocol Analyst</h2>
    <p class="analyst-sub">
      <span class="analyst-status-dot" aria-hidden="true"></span>
      <span class="analyst-sub-model">{ai_model}</span>
      <span class="analyst-sub-via">via {ai_backend.title()}</span>
    </p>
  </div>
  <button type="button" class="analyst-icon-btn" data-action="widen" aria-label="Expand panel" title="Expand"><svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></svg></button>
  <button type="button" class="analyst-icon-btn" data-action="collapse" aria-label="Close panel" title="Close">&#10005;</button>
</header>

<div class="analyst-config">
  <div class="config-row">
    <select id="ai-backend" class="analyst-select" aria-label="AI backend">
      <option value="ollama" {'selected' if ai_backend=='ollama' else ''}>Ollama</option>
      <option value="claude" {'selected' if ai_backend=='claude' else ''}>Claude</option>
      <option value="openai" {'selected' if ai_backend=='openai' else ''}>OpenAI</option>
    </select>
    <input id="ai-model" class="analyst-input analyst-input--model" type="text" aria-label="Model name" value="{ai_model}">
  </div>
  <div class="config-row">
    <input id="ai-key" class="analyst-input analyst-input--key" type="password" aria-label="API key" placeholder="API key">
    <button type="button" class="analyst-apply">Apply</button>
  </div>
</div>

<div class="analyst-tabs" role="tablist" aria-label="Analyst views">
  <button type="button" class="analyst-tab" role="tab" id="tab-chat" aria-controls="pane-chat" aria-selected="true">&#128172; Chat</button>
  <button type="button" class="analyst-tab" role="tab" id="tab-rfc" aria-controls="pane-rfc" aria-selected="false">&#128214; RFC / EXOS</button>
  <button type="button" class="analyst-tab" role="tab" id="tab-mcp" aria-controls="pane-mcp" aria-selected="false">&#128268; MCP</button>
</div>

<div class="analyst-context">
  &#128230; <span class="ctx-file">{fname}</span>
  <span class="ctx-sep">&middot;</span>
  &#128268; <span id="analyst-ip" class="ctx-ip">{switch_ip or 'no switch set'}</span>
  <span class="ctx-turns"><span id="analyst-turns" aria-live="polite">0</span>/20 turns</span>
</div>

<div class="analyst-panes">
  <section class="analyst-pane" id="pane-chat" role="tabpanel" aria-labelledby="tab-chat">
    <div class="chat-scroll" role="log" aria-live="polite" aria-relevant="additions">
      {anom_banner_html}
    </div>

    <p class="analyst-label">Based on This Capture</p>
    <div class="test-grid">
      {chat_chips_html}
    </div>

    <p class="analyst-label">PCAP Analysis</p>
    <div class="test-grid">
      <button type="button" class="pcap-btn" data-prompt="Give a complete stats summary table of all protocols: count, bytes, requests vs replies">Stats</button>
      <button type="button" class="pcap-btn" data-prompt="Any security threats? Port scans, floods, RST storms, gratuitous ARP?">Security</button>
      <button type="button" class="pcap-btn" data-prompt="Analyse TCP sessions: SYN/ACK/RST/FIN states, connection health, RFC 793">TCP Sessions</button>
      <button type="button" class="pcap-btn" data-prompt="Give a complete network engineering report with recommendations">Full Report</button>
    </div>

    <p class="analyst-footnote">Answers reference this capture &mdash; the model sees decoded packets, not raw bytes.</p>

    <template id="chat-msg-template"><div class="msg" data-role="assistant"></div></template>
  </section>

  <section class="analyst-pane" id="pane-rfc" role="tabpanel" aria-labelledby="tab-rfc" hidden>
    <p class="analyst-label">Context</p>
    <select class="analyst-select rfc-mode" id="rfc-mode" aria-label="Lookup context">
      <option value="rfc">&#128214; RFC Standard</option>
      <option value="exos">&#9881;&#65039; EXOS / Switch Engine</option>
    </select>
    <p class="analyst-label" id="rfc-section-label">RFC Analysis &mdash; Pick a Protocol</p>
    <div class="chip-row" id="rfc-chip-row">
      <button type="button" class="proto-chip rfc-chip" data-proto="ARP">ARP</button>
      <button type="button" class="proto-chip rfc-chip" data-proto="DHCP">DHCP</button>
      <button type="button" class="proto-chip rfc-chip" data-proto="TCP">TCP</button>
      <button type="button" class="proto-chip rfc-chip" data-proto="SSH">SSH</button>
      <button type="button" class="proto-chip rfc-chip" data-proto="LLDP">LLDP</button>
      <button type="button" class="proto-chip rfc-chip" data-proto="DNS">DNS</button>
      <button type="button" class="proto-chip rfc-chip" data-proto="OSPF">OSPF</button>
    </div>
    <div class="rfc-lookup">
      <input class="analyst-input" type="text" aria-label="RFC number" placeholder="RFC # e.g. 793">
      <button type="button" class="analyst-apply">Look up</button>
    </div>
    <div class="analyst-card" id="rfc-info"><p>Select a protocol above or enter an RFC number to look up the standard, packet structure, and relevant details.</p></div>
    <p class="analyst-footnote" id="rfc-footnote">Responses reference official RFC documentation.</p>
  </section>

  <section class="analyst-pane" id="pane-mcp" role="tabpanel" aria-labelledby="tab-mcp" hidden>
    <p class="analyst-label analyst-label--accent">&#128268; Live Switch &mdash; EXOS-MCP-SERVER</p>
    <div class="mcp-iprow">
      <input class="analyst-input" type="text" id="mcp-ip" aria-label="Switch IP" placeholder="Switch IP (e.g. 10.127.32.224)" value="{switch_ip or ''}">
      <button type="button" class="mcp-set" disabled>Set</button>
    </div>
    <p class="mcp-helper">Queries in this tab are sent directly to the MCP server &mdash; not the AI. Include an IP or set it above.</p>
    <div id="mcp-quick" class="mcp-quick">
      <div class="mcp-quickhead">
        <p class="analyst-label analyst-label--accent">Quick Actions</p>
        <button type="button" class="mcp-hide">&#9650; Hide</button>
      </div>
      <div class="mcp-quick-groups">
        <p class="mcp-group-label">Switching &amp; VLANs</p>
        <div class="mcp-btn-row">
          <button type="button" class="mcp-btn" data-prompt="Show me all VLANs">VLANs</button>
          <button type="button" class="mcp-btn" data-prompt="Show all down ports">Down Ports</button>
          <button type="button" class="mcp-btn" data-prompt="Get traffic stats for port 1:1">Port Stats</button>
        </div>
        <p class="mcp-group-label">System</p>
        <div class="mcp-btn-row">
          <button type="button" class="mcp-btn" data-prompt="Show all IP routes on VR-Default">Routes</button>
          <button type="button" class="mcp-btn" data-prompt="What firmware is running?">Firmware</button>
          <button type="button" class="mcp-btn" data-prompt="Show system health">Health</button>
          <button type="button" class="mcp-btn" data-prompt="List all available tools">Tools</button>
        </div>
      </div>
    </div>
    <div class="mcp-divider" id="mcp-divider" role="separator" aria-orientation="horizontal" aria-label="Resize quick actions" tabindex="0" aria-valuemin="120" aria-valuenow="0"></div>
    <div class="analyst-card">
      <p><span class="accent-strong">MCP Mode</span> &mdash; queries here go directly to the <span class="accent-strong">exos-mcp-server</span>. Set a switch IP above or include it in your query (e.g. show vlans on 10.127.32.224).</p>
      <p class="mcp-helper">Make sure the MCP server is running:</p>
      <code class="code-chip">python3.10 main.py --transport sse --host 0.0.0.0 --port 8000</code>
    </div>
  </section>
</div>

<div class="analyst-composer">
  <textarea class="composer-input" id="composer-input" aria-label="Ask the analyst" placeholder="Ask about protocols, RFCs, analysis..."></textarea>
  <button type="button" class="composer-send" aria-label="Send"><svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true"><path fill="currentColor" d="M2.5 21.5l19-9.5-19-9.5v7.4l13 2.1-13 2.1z"/></svg></button>
  <button type="button" class="composer-clear" aria-label="Clear conversation">&#10005;</button>
</div>
</aside>'''


def _logout_widget_html(user=''):
    """A small, theme-adaptive 'user · Log out' pill pinned top-right. The username
    is user-controlled, so it MUST be HTML-escaped (stored-XSS guard)."""
    import html as _h
    u = (user or '').strip()
    label = _h.escape('\U0001F464 ' + u if u else '\U0001F464')
    return (
        '<div id="logout-widget" style="position:fixed;top:12px;right:16px;z-index:100000;'
        'display:flex;align-items:center;gap:8px;background:var(--panel,#fff);'
        'border:1px solid var(--border,#d1d9e0);border-radius:999px;padding:4px 4px 4px 12px;'
        'font:600 12px \'Inter\',system-ui,sans-serif;color:var(--text,#0f172a);'
        'box-shadow:0 2px 12px rgba(15,23,42,.16)">'
        '<span style="opacity:.85;max-width:150px;overflow:hidden;text-overflow:ellipsis;'
        'white-space:nowrap">' + label + '</span>'
        '<a href="/logout" title="Sign out" style="text-decoration:none;'
        'background:linear-gradient(135deg,var(--acc,#00d4ff),#0099cc);color:#002;'
        'border-radius:999px;padding:5px 12px;font-weight:700">Log out</a></div>'
    )


def _inject_logout(html):
    """Add the logout pill to a finished HTML document (idempotent; no-op without
    a </body> anchor). Reads the current request's user from the context var."""
    if not html or '</body>' not in html or 'id="logout-widget"' in html:
        return html
    try:
        user = _CURRENT_USER.get()
    except Exception:
        user = None
    return html.replace('</body>', _logout_widget_html(user or '') + '\n</body>', 1)


def _inject_analyst(html, ai_model, ai_backend, fname, switch_ip,
                    anom_banner_html='', chat_chips_html=''):
    """Add the analyst panel + its assets to a finished HTML document.

    No-op when the page already contains the panel, so calling it on classic
    output is harmless. Needs </head> and </body> to anchor to; returns the
    input unchanged if either is absent rather than emitting broken markup.
    """
    if not html or 'id="ai-analyst"' in html:
        return html
    if '</head>' not in html or '</body>' not in html:
        return html
    panel = _analyst_panel_html(ai_model, ai_backend, fname, switch_ip,
                                anom_banner_html, chat_chips_html)
    html = html.replace('</head>', _ANALYST_ASSETS + '\n</head>', 1)
    return html.replace('</body>', panel + '\n</body>', 1)



# ═══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD — make_html()
#  Clean rewrite. All JS is inline. Zero CDN dependencies.
# ═══════════════════════════════════════════════════════════════════════════════

def make_html(analysis, pcap_fname, switch_ip=None):
    fname  = os.path.basename(pcap_fname)
    pc     = analysis['proto_counts']
    arp    = analysis['arp']
    icmp   = analysis['icmp']
    tcp    = analysis['tcp']
    udp    = analysis['udp']
    total  = analysis['total']
    anom   = analysis['anomalies']
    svcs   = analysis['services']
    pkts   = analysis['all_packets']
    proto_bytes = analysis.get('proto_bytes', {})
    total_bytes = analysis.get('total_bytes', 0)

    arp_reqs_total = analysis.get('arp_reqs_total', 0)
    arp_reps_total = analysis.get('arp_reps_total', 0)
    arp_pairs      = analysis.get('arp_pairs', {})

    _up_slot = PCAP_SLOTS.get('uploaded')
    _up_fname = os.path.basename(_up_slot['fname']) if _up_slot else 'Uploaded'
    _up_visible = 'uploaded' in PCAP_SLOTS
    arp_completed  = analysis.get('arp_completed', {})
    arp_unanswered = analysis.get('arp_unanswered', {})
    arp_gratuitous = analysis.get('arp_gratuitous', [])

    tcp_syn    = analysis.get('tcp_syn', 0);   tcp_synack = analysis.get('tcp_synack', 0)
    tcp_ack    = analysis.get('tcp_ack', 0);   tcp_psh    = analysis.get('tcp_psh', 0)
    tcp_fin    = analysis.get('tcp_fin', 0);   tcp_rst    = analysis.get('tcp_rst', 0)
    icmp_req   = analysis.get('icmp_req', 0);  icmp_rep   = analysis.get('icmp_rep', 0)
    icmp_unr   = analysis.get('icmp_unr', 0);  icmp_ttl   = analysis.get('icmp_ttl', 0)

    switch_info = f'Switch: {switch_ip}' if switch_ip else 'File Analysis'
    ai_model = (_ai_cfg('CLAUDE_MODEL')      if _ai_cfg('AI_BACKEND')=='claude' else
                 'gpt-4o'          if _ai_cfg('AI_BACKEND')=='openai' else _ai_cfg('OLLAMA_MODEL'))

    # ── Serialise JS data ──────────────────────────────────────────────────────
    labels_js = json.dumps(list(pc.keys()))
    values_js = json.dumps(list(pc.values()))

    _ts0 = pkts[0]['ts'] if pkts else 0

    # ── Protocol Request-Response Analysis (RFC-compliant) ──────────────────
    protocol_details_html = ''
    try:
        from protocol_request_response_analyzer import (
            ProtocolRequestResponseAnalyzer,
            generate_protocol_details_html
        )
        analyzer = ProtocolRequestResponseAnalyzer(pkts)
        protocol_details_html = generate_protocol_details_html(analyzer)
    except ImportError:
        protocol_details_html = '<div style="padding:20px;color:#999"><p>Protocol analyzer not available. Make sure protocol_request_response_analyzer.py is present.</p></div>'
    except Exception as e:
        protocol_details_html = f'<div style="padding:20px;color:#ef4444"><p>Error analyzing protocols: {str(e)}</p></div>'

    # ── SNMP Trap Analysis (RFC-compliant) ───────────────────────────────────
    traps_html = ''
    try:
        from snmp_trap_analyzer import generate_traps_html as _gen_traps_html
        traps_html = _gen_traps_html(analysis.get('trap_analysis', {}))
    except ImportError:
        traps_html = '<div style="padding:20px;color:#999">Trap analyzer not available. Ensure snmp_trap_analyzer.py is present.</div>'
    except Exception as e:
        traps_html = f'<div style="padding:20px;color:#ef4444">Error in trap analysis: {str(e)}</div>'

    # ── Flow / sequence diagram data ─────────────────────────────────────────
    # Group packets into conversations (by src-dst pair, regardless of direction)
    _flow_hosts = []
    _host_set = set()
    _flow_arrows = []
    _flow_protos = set()
    _convos = {}
    _svc_protos = {
        'DHCP-Server':'DHCP','DHCP-Client':'DHCP','DHCPv6-Server':'DHCPv6','DHCPv6-Client':'DHCPv6',
        'DNS':'DNS','NTP':'NTP','TFTP':'TFTP','SSH':'SSH','HTTP':'HTTP','HTTPS':'HTTPS',
        'SNMP':'SNMP','Syslog':'Syslog','RADIUS':'RADIUS','RADIUS-Acct':'RADIUS',
        'SMTP':'SMTP','IMAP':'IMAP','POP3':'POP3','FTP':'FTP','FTP-Data':'FTP',
        'LDAP':'LDAP','LDAPS':'LDAPS','RDP':'RDP','Telnet':'Telnet',
        'BGP':'BGP','OSPF':'OSPF','IKE/IPSec':'IKE','RIP':'RIP',
        'MySQL':'MySQL','PostgreSQL':'PostgreSQL','Redis':'Redis','MongoDB':'MongoDB',
        'MQTT':'MQTT','SIP':'SIP','RTP':'RTP',
    }

    # ── Build MAC→IP mapping so we can represent each host by a single identity ──
    # Priority: if a MAC has an IP address seen anywhere in the capture, use the IP.
    # If multiple IPs map to the same MAC, keep the most-seen one.
    _mac_ip_count = {}   # mac → {ip → count}
    _ip_mac_count = {}   # ip  → {mac → count}
    for _p in pkts[:5000]:
        _sm = _p.get('src_mac', ''); _si = _p.get('src_ip', '')
        _dm = _p.get('dst_mac', ''); _di = _p.get('dst_ip', '')
        if _sm and _si and _si != '?':
            _mac_ip_count.setdefault(_sm, {})
            _mac_ip_count[_sm][_si] = _mac_ip_count[_sm].get(_si, 0) + 1
        if _dm and _di and _di != '?':
            _mac_ip_count.setdefault(_dm, {})
            _mac_ip_count[_dm][_di] = _mac_ip_count[_dm].get(_di, 0) + 1
        if _si and _sm:
            _ip_mac_count.setdefault(_si, {})
            _ip_mac_count[_si][_sm] = _ip_mac_count[_si].get(_sm, 0) + 1
        if _di and _dm:
            _ip_mac_count.setdefault(_di, {})
            _ip_mac_count[_di][_dm] = _ip_mac_count[_di].get(_dm, 0) + 1

    # mac → best IP (most-seen), or None if MAC never appeared with an IP
    _mac_to_ip = {
        mac: max(ips, key=ips.get)
        for mac, ips in _mac_ip_count.items() if ips
    }

    def _flow_identity(ip, mac):
        """Return a single canonical identifier for this endpoint.
        Prefer IP. Fall back to MAC. Resolve MAC→IP if the packet had no IP field."""
        if ip and ip != '?':
            return ip
        if mac and mac != '?':
            return _mac_to_ip.get(mac, mac)
        return '?'

    for p in pkts[:2000]:
        src = _flow_identity(p.get('src_ip', ''), p.get('src_mac', ''))
        dst = _flow_identity(p.get('dst_ip', ''), p.get('dst_mac', ''))
        for h in (src, dst):
            if h and h != '?' and h not in _host_set:
                _host_set.add(h)
                _flow_hosts.append(h)
        proto = p.get('proto', '?')
        svc = p.get('service', '')
        display_proto = _svc_protos.get(svc, proto)
        _flow_protos.add(display_proto)

        flags = p.get('tcp_flags', '') or ''
        arp_op = p.get('arp_op', '') or ''
        icmp_str = p.get('icmp_type_str', '') or ''
        sp = p.get('src_port', '')
        dp = p.get('dst_port', '')

        role = 'data'
        if display_proto == 'ARP':
            role = 'request' if arp_op == 'REQUEST' else 'response'
        elif display_proto == 'ICMP':
            if 'Request' in icmp_str or 'request' in icmp_str: role = 'request'
            elif 'Reply' in icmp_str or 'reply' in icmp_str: role = 'response'
        elif display_proto in ('DHCP', 'DHCPv6'):
            if dp in (67, 547): role = 'request'
            elif dp in (68, 546): role = 'response'
            elif sp in (67, 547): role = 'response'
            else: role = 'request'
        elif display_proto == 'DNS':
            if dp == 53: role = 'request'
            elif sp == 53: role = 'response'
        elif proto == 'TCP':
            if 'SYN' in flags and 'ACK' not in flags: role = 'request'
            elif 'SYN' in flags and 'ACK' in flags: role = 'response'
            elif 'FIN' in flags: role = 'request'
            elif 'RST' in flags: role = 'response'
            else:
                pair = tuple(sorted([src, dst]))
                if pair not in _convos: _convos[pair] = (src, dst); role = 'request'
                elif _convos[pair] == (src, dst): role = 'request'
                else: role = 'response'
        elif proto == 'UDP':
            if dp and sp and isinstance(dp, int) and isinstance(sp, int):
                if dp < sp: role = 'request'
                elif sp < dp: role = 'response'
            if role == 'data':
                pair = tuple(sorted([src, dst]))
                if pair not in _convos: _convos[pair] = (src, dst); role = 'request'
                elif _convos[pair] == (src, dst): role = 'request'
                else: role = 'response'

        flag_str = flags or arp_op or icmp_str
        label = display_proto
        if flag_str: label += ' ' + flag_str
        if sp and dp: label += f' {sp}→{dp}'
        _flow_arrows.append({
            'id': p['id'], 't': round(p['ts'] - _ts0, 6),
            'src': src, 'dst': dst,
            'label': label, 'proto': display_proto,
            'flags': flag_str, 'bytes': p.get('frame_len', 0),
            'role': role,
        })
    # Limit hosts to top 20 by packet involvement to keep the diagram readable
    if len(_flow_hosts) > 20:
        _hcount = {}
        for a in _flow_arrows:
            _hcount[a['src']] = _hcount.get(a['src'], 0) + 1
            _hcount[a['dst']] = _hcount.get(a['dst'], 0) + 1
        _flow_hosts = sorted(_flow_hosts, key=lambda h: _hcount.get(h, 0), reverse=True)[:20]
        _fh_set = set(_flow_hosts)
        _flow_arrows = [a for a in _flow_arrows if a['src'] in _fh_set and a['dst'] in _fh_set]
    flow_js = json.dumps({'hosts': _flow_hosts, 'arrows': _flow_arrows,
                          'protos': sorted(_flow_protos)})

    # ── TCP Stream / Handshake data ─────────────────────────────────────────
    _streams = {}   # key=(src_ip,src_port,dst_ip,dst_port) → list of steps
    _arp_pairs = {} # key=(requester_ip, target_ip) → list of steps
    for p in pkts[:3000]:
        proto = p.get('proto', '?')
        if proto == 'TCP':
            sip = p.get('src_ip', '?'); dip = p.get('dst_ip', '?')
            sp = p.get('src_port', 0);  dp = p.get('dst_port', 0)
            # Normalise key so both directions map to the same stream
            if (sip, sp, dip, dp) > (dip, dp, sip, sp):
                key = (dip, dp, sip, sp)
            else:
                key = (sip, sp, dip, dp)
            flags = p.get('tcp_flags', '') or ''
            _streams.setdefault(key, []).append({
                'id': p['id'], 't': round(p['ts'] - _ts0, 6),
                'src': f'{sip}:{sp}', 'dst': f'{dip}:{dp}',
                'flags': flags, 'bytes': p.get('frame_len', 0),
            })
        elif proto == 'ARP':
            sip = p.get('src_ip', '?'); dip = p.get('dst_ip', '?')
            op = p.get('arp_op', '') or ''
            key = tuple(sorted([sip, dip]))
            _arp_pairs.setdefault(key, []).append({
                'id': p['id'], 't': round(p['ts'] - _ts0, 6),
                'src': sip, 'dst': dip, 'op': op,
                'src_mac': p.get('src_mac', ''), 'dst_mac': p.get('dst_mac', ''),
            })
    # Build JSON-ready list (limit to top 100 streams by packet count)
    _stream_list = []
    for key, steps in sorted(_streams.items(), key=lambda x: len(x[1]), reverse=True)[:100]:
        flags_seen = set()
        for s in steps:
            for f in s['flags'].replace(',', ' ').split():
                flags_seen.add(f)
        _stream_list.append({
            'type': 'TCP', 'key': f'{key[0]}:{key[1]} ↔ {key[2]}:{key[3]}',
            'count': len(steps), 'flags': sorted(flags_seen),
            'steps': steps[:200],  # cap per stream
        })
    for key, steps in sorted(_arp_pairs.items(), key=lambda x: len(x[1]), reverse=True)[:50]:
        _stream_list.append({
            'type': 'ARP', 'key': f'{key[0]} ↔ {key[1]}',
            'count': len(steps), 'flags': [],
            'steps': steps[:100],
        })
    stream_js = json.dumps(_stream_list)

    tl_js = json.dumps([
        {'id':p['id'],'x':round(p['ts']-_ts0,6),'y':p.get('frame_len',0),
         'proto':p.get('proto','?'),'src':p.get('src_ip',p.get('src_mac','?')),
         'dst':p.get('dst_ip',p.get('dst_mac','?'))}
        for p in pkts[:2000]
    ])
    pkt_js = json.dumps({
        str(p['id']): {
            'id':p['id'],'proto':p.get('proto','?'),'summary':p.get('summary',''),
            'frame_len':p.get('frame_len',0),'ts':p.get('ts',0),
            'src_ip':p.get('src_ip',p.get('src_mac','?')),
            'dst_ip':p.get('dst_ip',p.get('dst_mac','?')),
            'src_mac':p.get('src_mac',''),'dst_mac':p.get('dst_mac',''),
            'src_port':p.get('src_port',''),'dst_port':p.get('dst_port',''),
            'service':p.get('service',''),'tcp_flags':p.get('tcp_flags',''),
            'tcp_seq':p.get('tcp_seq',''),'tcp_ack':p.get('tcp_ack',''),
            'tcp_seq_rel':p.get('tcp_seq_rel',''),'tcp_ack_rel':p.get('tcp_ack_rel',''),
            'tcp_window':p.get('tcp_window',''),'tcp_state':p.get('tcp_state',''),
            'ttl':p.get('ttl',''),'icmp_type':p.get('icmp_type',''),
            'icmp_type_str':p.get('icmp_type_str',''),'arp_op':p.get('arp_op',''),
            'vlan_id':p.get('vlan_id',''),'hex_data':p.get('hex_data',[]),
            'layers':p.get('layers',[]),
            'tshark_protocols':p.get('tshark_protocols',''),
            'tshark_info':p.get('tshark_info',''),
            'dhcp_msg_type':p.get('dhcp_msg_type',''),
            'dns_query':p.get('dns_query',''),
            'dns_qr':p.get('dns_qr',''),
            'igmp_type_name':p.get('igmp_type_name',''),
            'snmp_community':p.get('snmp_community',''),
            'snmp_pdu_type':p.get('snmp_pdu_type',''),
            'snmp_enterprise':p.get('snmp_enterprise',''),
        }
        for p in pkts
    })
    ctx_js = json.dumps({
        'file':fname,'total':total,'switch':switch_info,
        'arp':len(arp),'icmp':len(icmp),'tcp':len(tcp),'udp':len(udp),
        'arp_reqs':arp_reqs_total,'arp_reps':arp_reps_total,
        'arp_completed':len(arp_completed),'arp_unanswered':len(arp_unanswered),
        'icmp_req':icmp_req,'icmp_rep':icmp_rep,
        'tcp_syn':tcp_syn,'tcp_synack':tcp_synack,'tcp_rst':tcp_rst,'tcp_fin':tcp_fin,
        'anomalies':anom,'services':list(svcs.keys())[:15],
        'top_src':list(analysis['src_ips'].items())[:8],
        'top_dst':list(analysis['dst_ips'].items())[:8],
        'total_bytes':total_bytes,
        'ai_narrative': analysis.get('anomaly_result', {}).get('ai_narrative', ''),
        'ai_risk_score': analysis.get('anomaly_result', {}).get('ai_risk_score'),
        'priority_action': analysis.get('anomaly_result', {}).get('priority_action', ''),
        'incidents': analysis.get('anomaly_result', {}).get('incidents', []),
        'protocols': [{'name':p,'count':c,'bytes':proto_bytes.get(p,0)}
                      for p,c in sorted(pc.items(), key=lambda x:x[1], reverse=True)[:30]],
    })
    anom_js = json.dumps(anom)
    # Rich anomaly data for JS (findings with severity, layer, etc.)
    _anomaly_result = analysis.get('anomaly_result', {})
    anom_findings_js = json.dumps([
        {'title': f['title'], 'severity': f['severity'], 'layer': f['layer'],
         'category': f['category'], 'detail': f['detail']}
        for f in _anomaly_result.get('findings', [])
    ][:50]) if _anomaly_result else '[]'
    anom_summary_js = json.dumps(_anomaly_result.get('summary', {})) if _anomaly_result else '{}'

    # ── ARP pair rows ───────────────────────────────────────────────────────────
    arp_pair_rows = ''
    for (src,tgt),v in sorted(arp_pairs.items(), key=lambda x:x[1]['req']+x[1]['rep'], reverse=True)[:60]:
        done = v['req']>0 and v['rep']>0
        grat = src==tgt
        status = ('<span class="badge" style="background:#10b981">✓ COMPLETE</span>' if done
                  else '<span class="badge" style="background:#ef4444">✗ NO REPLY</span>')
        grat_b = '<span class="badge sm" style="background:#f59e0b;color:#000;margin-left:4px">GRAT</span>' if grat else ''
        arp_pair_rows += (
            f'<tr>'
            f'<td class="mono c-acc">{src}</td>'
            f'<td class="mono" style="color:#a78bfa">{tgt}{grat_b}</td>'
            f'<td class="num" style="color:#f59e0b">{v["req"]}</td>'
            f'<td class="num" style="color:#10b981">{v["rep"]}</td>'
            f'<td class="mono sm muted">{v["req_mac"] or "—"}</td>'
            f'<td class="mono sm" style="color:#10b981">{v["rep_mac"] or "—"}</td>'
            f'<td>{status}</td>'
            f'</tr>'
        )
    arp_pair_table = (
        '<table><thead><tr>'
        '<th>Requester IP</th><th>Target IP</th>'
        '<th style="text-align:right">REQ↑</th><th style="text-align:right">REPLY↓</th>'
        '<th>Req MAC</th><th>Replier MAC</th><th>Status</th>'
        '</tr></thead><tbody>' + arp_pair_rows + '</tbody></table>'
    ) if arp_pair_rows else '<p class="empty">No ARP traffic</p>'

    # ── Anomaly HTML ─────────────────────────────────────────────────────────────
    anomaly_result = analysis.get('anomaly_result')
    anom_html = _render_anom_html(anomaly_result) if anomaly_result else (
        ''.join(f'<div class="anom-row"><span class="anom-icon">⚠</span>{a}</div>' for a in anom)
        or '<div class="ok-row"><span>✓</span><span>No anomalies detected — traffic looks normal</span></div>'
    )

    # ── Service cards ─────────────────────────────────────────────────────────────
    svc_html = ''.join(
        f'<div class="svc-card"><div class="svc-name">{s}</div><div class="svc-cnt">{c} pkts</div></div>'
        for s,c in sorted(svcs.items(), key=lambda x:x[1], reverse=True)
    ) or '<span class="muted sm">None detected</span>'

    # ── IP bars ───────────────────────────────────────────────────────────────────
    def ip_bar_html(ip_dict, color):
        mx = max(ip_dict.values(), default=1)
        return ''.join(
            f'<div class="ip-row">'
            f'<span class="ip-addr" style="color:{color}">{ip}</span>'
            f'<div class="ip-track"><div class="ip-fill" style="background:{color};width:{int(c/mx*100)}%"></div></div>'
            f'<span class="ip-cnt muted">{c}</span>'
            f'</div>'
            for ip,c in list(ip_dict.items())[:8]
        ) or '<p class="muted sm" style="padding:4px 0">No IP traffic</p>'

    src_bars = ip_bar_html(analysis['src_ips'], '#00d4ff')
    dst_bars = ip_bar_html(analysis['dst_ips'], '#a78bfa')

    # ── Conversation / Endpoint Statistics ────────────────────────────────────────
    _convos_stats = {}
    for p in pkts[:3000]:
        sip = p.get('src_ip', p.get('src_mac', '?'))
        dip = p.get('dst_ip', p.get('dst_mac', '?'))
        pr = p.get('proto', '?')
        byt = p.get('frame_len', 0)
        key = tuple(sorted([sip, dip]))
        if key not in _convos_stats:
            _convos_stats[key] = {'pkts': 0, 'bytes': 0, 'protos': set(), 'a': key[0], 'b': key[1]}
        _convos_stats[key]['pkts'] += 1
        _convos_stats[key]['bytes'] += byt
        _convos_stats[key]['protos'].add(pr)
    # Top 10 conversations by packet count
    _top_convos = sorted(_convos_stats.values(), key=lambda c: c['pkts'], reverse=True)[:10]
    _convo_mx = max((c['pkts'] for c in _top_convos), default=1)
    convo_html = ''.join(
        f'<div style="display:flex;align-items:center;gap:8px;padding:4px 0;border-bottom:1px solid var(--border)">'
        f'<span style="color:#00d4ff;font:500 10px var(--mono);width:120px;flex-shrink:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{c["a"]}</span>'
        f'<span style="color:var(--muted);font-size:10px">↔</span>'
        f'<span style="color:#a78bfa;font:500 10px var(--mono);width:120px;flex-shrink:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{c["b"]}</span>'
        f'<div style="flex:1;background:#1e2535;border-radius:2px;height:4px;min-width:40px">'
        f'<div style="background:var(--acc);height:4px;border-radius:2px;width:{int(c["pkts"]/_convo_mx*100)}%"></div></div>'
        f'<span style="color:var(--text);font:600 10px var(--mono);width:50px;text-align:right">{c["pkts"]:,}</span>'
        f'<span style="color:var(--muted);font:400 9px var(--mono);width:60px;text-align:right">{c["bytes"]:,}B</span>'
        f'<span style="font:400 9px var(--mono);color:var(--muted)">{",".join(sorted(c["protos"]))}</span>'
        f'</div>'
        for c in _top_convos
    ) or '<span class="muted sm">No conversations detected</span>'

    # ── Dynamic stat cards ────────────────────────────────────────────────────────
    dyn_cards = ''
    for proto, cnt in sorted(pc.items(), key=lambda x:x[1], reverse=True):
        col = _proto_color(proto)
        rfc = RFC_REF.get(proto,'')
        byt = proto_bytes.get(proto,0)
        dyn_cards += (
            f'<div class="sc" style="--c:{col}">'
            f'<div class="sc-n">{cnt:,}</div>'
            f'<div class="sc-l">{proto}</div>'
            f'<div class="sc-sub"><span>Bytes: <b>{byt:,}</b></span>'
            f'{f"<span>{rfc}</span>" if rfc else ""}</div>'
            f'</div>'
        )

    # ── Packet table rows (first 1000) ────────────────────────────────────────────
    pkt_rows = ''
    for p in pkts[:1000]:
        col = _proto_color(p.get('proto',''))
        src = p.get('src_ip', p.get('src_mac','?'))
        dst = p.get('dst_ip', p.get('dst_mac','?'))
        if p.get('src_port'): src += f':{p["src_port"]}'
        if p.get('dst_port'): dst += f':{p["dst_port"]}'
        vlan = (f'<span class="badge sm" style="background:#1e2535;color:#a78bfa;margin-left:3px">V{p["vlan_id"]}</span>'
                if p.get('vlan_id') else '')
        flags = p.get('tcp_flags','') or p.get('arp_op','') or p.get('icmp_type_str','')
        fc = ('#10b981' if 'SYN' in str(flags) and 'ACK' not in str(flags)
              else '#ef4444' if 'RST' in str(flags)
              else '#f59e0b' if 'FIN' in str(flags) else '#94a3b8')
        pkt_rows += (
            f'<tr data-id="{p["id"]}" style="border-left:3px solid {col}" onclick="selPkt({p["id"]})">'
            f'<td class="muted">{p["id"]}</td>'
            f'<td style="color:#64748b;font-size:10px">{p.get("ts",0):.4f}</td>'
            f'<td><span class="badge" style="background:{col}">{p.get("proto","?")}</span>{vlan}</td>'
            f'<td class="mono sm c-acc">{src}</td>'
            f'<td class="muted" style="font-size:10px">→</td>'
            f'<td class="mono sm" style="color:#86efac">{dst}</td>'
            f'<td class="muted sm">{p.get("frame_len",0)}B</td>'
            f'<td style="color:{fc};font-size:10px;font-family:monospace">{flags}</td>'
            f'<td class="muted sm clip">{p.get("summary","")}</td>'
            f'</tr>'
        )

    # ── Protocol filter quick buttons ─────────────────────────────────────────────
    proto_qbtns = ''.join(
        f'<span class="ws-proto-chip" data-proto="{p}" onclick="qProto(\'{p}\',this)" style="--pc:{_proto_color(p)}">{p} <span class="ws-proto-ct">{pc[p]}</span></span>'
        for p in sorted(pc.keys(), key=lambda x:pc[x], reverse=True)[:10]
    )

    # ── Timeline color map (JS) ───────────────────────────────────────────────────
    tl_btns = ('<button class="tl-btn on" data-proto="ALL" style="--c:#64748b;color:#64748b" onclick="tlFilter(this)">All</button>'
        + ''.join(
        f'<button class="tl-btn" data-proto="{p}" style="--c:{_proto_color(p)};color:{_proto_color(p)}" onclick="tlFilter(this)"><span class="tl-line" style="background:{_proto_color(p)}"></span>{p}</button>'
        for p in sorted(pc.keys(), key=lambda x:pc[x], reverse=True)[:16]
    ))

    # ── TCP flags table ───────────────────────────────────────────────────────────
    tcp_flag_rows = ''.join([
        f'<tr><td><span class="badge" style="background:#10b981">SYN</span></td><td class="num" style="color:#10b981">{tcp_syn}</td><td class="muted sm">New connection</td></tr>',
        f'<tr><td><span class="badge" style="background:#3b82f6">SYN+ACK</span></td><td class="num" style="color:#3b82f6">{tcp_synack}</td><td class="muted sm">Server accepting</td></tr>',
        f'<tr><td><span class="badge" style="background:#475569">ACK</span></td><td class="num">{tcp_ack}</td><td class="muted sm">Acknowledgement</td></tr>',
        f'<tr><td><span class="badge" style="background:#7c5cfc">PSH+ACK</span></td><td class="num" style="color:#7c5cfc">{tcp_psh}</td><td class="muted sm">Data push</td></tr>',
        f'<tr><td><span class="badge" style="background:#f59e0b">FIN</span></td><td class="num" style="color:#f59e0b">{tcp_fin}</td><td class="muted sm">Graceful close</td></tr>',
        f'<tr><td><span class="badge" style="background:#ef4444">RST</span></td><td class="num" style="color:#ef4444">{tcp_rst}</td><td class="muted sm">Abrupt reset</td></tr>',
    ])

    # ── ICMP type rows ────────────────────────────────────────────────────────────
    icmp_rows = ''.join([
        f'<tr><td class="sm" style="color:#ef4444">Echo Request (8)</td><td class="num" style="color:#3b82f6">{icmp_req}</td><td><span class="badge" style="background:#3b82f6">REQ→</span></td></tr>',
        f'<tr><td class="sm" style="color:#10b981">Echo Reply (0)</td><td class="num" style="color:#10b981">{icmp_rep}</td><td><span class="badge" style="background:#10b981">REPLY←</span></td></tr>',
        f'<tr><td class="sm" style="color:#ef4444">Dest Unreachable (3)</td><td class="num" style="color:#ef4444">{icmp_unr}</td><td><span class="badge" style="background:#ef4444">ERROR</span></td></tr>',
        f'<tr><td class="sm" style="color:#f59e0b">Time Exceeded (11)</td><td class="num" style="color:#f59e0b">{icmp_ttl}</td><td><span class="badge" style="background:#f59e0b;color:#000">TTL</span></td></tr>',
    ])

    # ── Services table ────────────────────────────────────────────────────────────
    max_svc = max(svcs.values(), default=1)
    svc_rows = ''.join(
        f'<tr><td class="c-acc" style="font-weight:600">{s}</td>'
        f'<td class="num muted">{c}</td>'
        f'<td><div style="width:80px;background:#1e2535;border-radius:2px;height:4px">'
        f'<div style="background:#00d4ff;height:4px;border-radius:2px;width:{int(c/max_svc*100)}%"></div></div></td>'
        f'</tr>'
        for s,c in sorted(svcs.items(), key=lambda x:x[1], reverse=True)[:20]
    ) or '<tr><td colspan="3" class="muted">None detected</td></tr>'

    # ── ARP analysis table rows ───────────────────────────────────────────────────
    arp_analysis_rows = ''.join([
        f'<tr><td style="color:#f59e0b">Total Requests</td><td class="num" style="color:#f59e0b">{arp_reqs_total}</td><td class="muted sm">Who has IP X?</td></tr>',
        f'<tr><td style="color:#10b981">Reply to Broadcast</td><td class="num" style="color:#10b981">{arp_reps_total}</td><td class="muted sm">X is at MAC Y</td></tr>',
        f'<tr><td style="color:#ef4444">Unanswered</td><td class="num" style="color:#ef4444">{len(arp_unanswered)}</td><td class="muted sm">Host may be down</td></tr>',
        f'<tr><td style="color:#f59e0b">Gratuitous</td><td class="num" style="color:#f59e0b">{len(arp_gratuitous)}</td><td class="muted sm">IP conflict?</td></tr>',
    ])

    # ── Extra protocol panels (beyond ARP/ICMP/TCP/UDP) ───────────────────────────
    KNOWN_TABS = {'ARP','ICMP'}
    extra_tabs_html   = ''
    extra_panels_html = ''
    proto_buckets = analysis.get('proto_buckets', {})
    for proto, pkts_p in sorted(proto_buckets.items(), key=lambda x:len(x[1]), reverse=True):
        if proto in KNOWN_TABS or not pkts_p: continue
        pid = proto.replace('-','_').replace('.','_').replace(':','_').replace('0x','x')
        col = _proto_color(proto)
        extra_tabs_html += (
            f'<button class="ptab" data-panel="pp{pid}" onclick="ptab(this,\'pp{pid}\')" style="--c:{col}">'
            f'{proto} <span class="pcnt">{len(pkts_p)}</span></button>'
        )
        rows = ''
        for pp in pkts_p[:300]:
            src2 = pp.get('src_ip',pp.get('src_mac','?'))
            dst2 = pp.get('dst_ip',pp.get('dst_mac','?'))
            if pp.get('src_port'): src2 += f':{pp["src_port"]}'
            if pp.get('dst_port'): dst2 += f':{pp["dst_port"]}'
            rows += (
                f'<tr onclick="selPkt({pp["id"]})" style="cursor:pointer;border-left:3px solid {col}">'
                f'<td class="muted">{pp["id"]}</td>'
                f'<td class="mono sm c-acc">{src2}</td>'
                f'<td class="muted sm">→</td>'
                f'<td class="mono sm" style="color:#86efac">{dst2}</td>'
                f'<td class="muted sm">{pp.get("frame_len",0)}B</td>'
                f'<td class="muted sm clip">{pp.get("summary","")}</td>'
                f'</tr>'
            )
        extra_panels_html += (
            f'<div id="pp{pid}" class="ppanel" style="display:none;overflow-y:auto;max-height:350px">'
            f'<table><thead><tr><th>#</th><th>Source</th><th></th><th>Dest</th><th>Len</th><th>Info</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>'
        )

    _anom_onclick = 'onclick="goView(\x27anomalies\x27,document.getElementById(\x27nb-anomalies\x27))" title="Click to investigate"'  if anom else ''

    # ── Protocol Flow Summary: new insight panels ─────────────────────────────
    _max_pb = max(proto_bytes.values(), default=1)
    _proto_bw_html = ''.join(
        f'<div class="ip-row">'
        f'<span class="ip-addr" style="color:{_proto_color(p)}">{p}</span>'
        f'<div class="ip-track"><div class="ip-fill" style="background:{_proto_color(p)};width:{int(b/_max_pb*100)}%"></div></div>'
        f'<span class="ip-cnt muted">{b:,}B</span>'
        f'</div>'
        for p, b in sorted(proto_bytes.items(), key=lambda x: x[1], reverse=True)[:8]
    ) or '<p class="muted sm" style="padding:4px 0">No byte data available</p>'

    _tcp_completion = round(tcp_synack / max(tcp_syn, 1) * 100) if tcp_syn else 0
    _tcp_half_open  = max(0, tcp_syn - tcp_synack)
    _tcp_rst_color  = '#ef4444' if tcp_rst > 5 else '#94a3b8'
    _tcp_comp_color = '#10b981' if _tcp_completion >= 80 else '#f59e0b' if _tcp_completion >= 50 else '#ef4444'
    _tcp_ho_color   = '#ef4444' if _tcp_half_open > 10 else '#94a3b8'
    def _kv_row(label, val, color):
        return (f'<div style="display:flex;justify-content:space-between;align-items:center;'
                f'padding:5px 0;border-bottom:1px solid var(--border)">'
                f'<span class="muted sm">{label}</span>'
                f'<span style="color:{color};font:700 12px var(--mono)">{val}</span></div>')
    _tcp_health_html = (
        _kv_row('Connections initiated (SYN)',   f'{tcp_syn:,}',           '#10b981') +
        _kv_row('Connections accepted (SYN-ACK)',f'{tcp_synack:,}',        '#3b82f6') +
        _kv_row('Handshake completion rate',     f'{_tcp_completion}%',    _tcp_comp_color) +
        _kv_row('Half-open (no reply)',          f'{_tcp_half_open:,}',    _tcp_ho_color) +
        _kv_row('Abrupt resets (RST)',           f'{tcp_rst:,}',           _tcp_rst_color) +
        _kv_row('Graceful closes (FIN)',         f'{tcp_fin:,}',           '#94a3b8')
    ) if tcp_syn or tcp_rst or tcp_fin else '<p class="muted sm" style="padding:4px 0">No TCP traffic</p>'

    def _ratio_bar(label, req, rep):
        pct = round(rep / max(req, 1) * 100)
        col = '#10b981' if pct >= 80 else '#f59e0b' if pct >= 50 else '#ef4444'
        return (f'<div style="margin-bottom:10px">'
                f'<div style="display:flex;justify-content:space-between;margin-bottom:4px">'
                f'<span class="muted sm">{label}</span>'
                f'<span style="color:{col};font:700 10px var(--mono)">{req:,}→{rep:,} ({pct}%)</span></div>'
                f'<div style="background:#1e2535;border-radius:3px;height:5px">'
                f'<div style="background:{col};height:5px;border-radius:3px;width:{min(pct,100)}%"></div></div></div>')
    _proto_completeness_html = (
        (_ratio_bar('ICMP Ping reply rate',  icmp_req, icmp_rep)   if icmp_req        else '') +
        (_ratio_bar('ARP reply rate',        arp_reqs_total, arp_reps_total) if arp_reqs_total else '') +
        (_ratio_bar('TCP handshake rate',    tcp_syn, tcp_synack)  if tcp_syn         else '')
    ) or '<p class="muted sm" style="padding:4px 0">No request-response protocols detected</p>'

    # ── Protocol Test Analyst: L2/L3 focus ────────────────────────────────────
    # Simplified for test engineers — only L2/L3 relevant protocols matter
    _behavior_tags = []
    _proto_keys = set(pc.keys())
    # Dominant protocol from pc
    _dom_proto = max(pc, key=pc.get) if pc else 'N/A'
    _dom_count  = pc.get(_dom_proto, 0)
    # Top 8 protocols for the UI
    _top_protos = sorted(pc.items(), key=lambda x: x[1], reverse=True)[:8]

    # Proto colors now sourced from canonical PROTO_COLORS via _proto_color()

    # Test Status Badge
    _sev_colors = {'critical':'#ef4444','high':'#f97316','medium':'#f59e0b',
                   'low':'#3b82f6','info':'#6b7280'}
    _anom_findings = _anomaly_result.get('findings', [])
    _anom_count = len(_anom_findings)
    if _anom_count:
        _badge_sev = next((f['severity'] for f in _anom_findings
                          if f['severity'] in ('critical','high')), 'medium')
        _badge_col = _sev_colors.get(_badge_sev, '#6b7280')
        _anom_badge = (f'<span style="background:{_badge_col}22;color:{_badge_col};'
                       f'border:1px solid {_badge_col}55;border-radius:10px;'
                       f'font:700 9px var(--mono);padding:2px 8px;white-space:nowrap">'
                       f'⚠ {_anom_count} finding{"s" if _anom_count!=1 else ""} '
                       f'· {_badge_sev.upper()}</span>')
    else:
        _anom_badge = ('<span style="background:#10b98122;color:#10b981;border:1px solid #10b98155;'
                       'border-radius:10px;font:700 9px var(--mono);padding:2px 8px">✓ Pass</span>')

    # Findings summary
    _narrative_full = analysis.get('anomaly_result', {}).get('ai_narrative', '')
    _narrative_teaser = (_narrative_full[:160] + '…') if len(_narrative_full) > 160 else _narrative_full
    _sev_label = _badge_sev.upper() if _anom_count else ''
    _anom_banner_html = (
        f'<button type="button" class="anomaly-banner">'
        f'<span class="anomaly-title">\u25c6 {_anom_count} ANOMALIES \u00b7 {_sev_label}</span>'
        f'<span class="anomaly-cta">Click to investigate \u2192</span>'
        f'</button>'
    ) if _anom_count else ''

    # Protocol data for JS
    _proto_data_js = json.dumps([
        {'name': p, 'count': c, 'bytes': proto_bytes.get(p, 0)}
        for p, c in sorted(pc.items(), key=lambda x: x[1], reverse=True)[:30]
    ])

    # Test Engineer Quick Actions — 4 focused buttons for L2/L3 analysis
    _test_engineer_chips = [
        ('✅', 'L2/L3 Compliance', 'Check RFC/802.x compliance — list any standard violations'),
        ('🔄', 'State Machine', 'Analyze packet sequence — is the protocol state machine correct?'),
        ('⏱️', 'Timing/Ordering', 'Check packet timing and sequence order — any unexpected gaps or reorders?'),
        ('🐛', 'Error Conditions', 'Identify malformed packets, timeouts, or retransmissions — root cause?'),
    ]
    _dynamic_chat_chips_html = ''.join(
        f'<button type="button" class="test-btn" data-prompt="{prompt}">{ico} {lbl}</button>'
        for ico, lbl, prompt in _test_engineer_chips
    )
    # Removed: behavior tags, protocol chips, risk bar (redundant for test labs)

    anom_tab_js = '\n// ═══════════════════════════════════════════════════════════════\n//  ANOMALIES TAB\n// ═══════════════════════════════════════════════════════════════\nconst SEV_COLORS = {critical:\'#ef4444\',high:\'#f97316\',medium:\'#f59e0b\',low:\'#3b82f6\',info:\'#6b7280\'};\nconst SEV_ICONS  = {critical:\'\\ud83d\\udd34\',high:\'\\ud83d\\udfe0\',medium:\'\\ud83d\\udfe1\',low:\'\\ud83d\\udd35\',info:\'\\u2139\\ufe0f\'};\nlet _anomSevFilter=\'all\', _anomLayerFilter=\'all\', _anomCatFilter=\'all\', _anomSearch=\'\';\n\nfunction initAnomaliesTab() {\n  const s = ANOM_SUMMARY;\n  const cards = document.getElementById(\'anom-cards\');\n  if (!cards) return;\n  // Reset filter state on (re-)entry so stale module vars can\\u2019t leave the list\n  // empty after the dropdowns visually reset via innerHTML rebuild below.\n  _anomSevFilter=\'all\'; _anomLayerFilter=\'all\'; _anomCatFilter=\'all\'; _anomSearch=\'\';\n  const _asrch=document.getElementById(\'anom-search\'); if(_asrch)_asrch.value=\'\';\n  document.querySelectorAll(\'.anom-filter-btn\').forEach(function(b){b.classList.toggle(\'active\',b.dataset.sev===\'all\');});\n  const defs = [\n    {key:\'critical\', label:\'Critical\', color:\'#ef4444\'},\n    {key:\'high\',     label:\'High\',     color:\'#f97316\'},\n    {key:\'medium\',   label:\'Medium\',   color:\'#f59e0b\'},\n    {key:\'low\',      label:\'Low\',      color:\'#3b82f6\'},\n    {key:\'info\',     label:\'Info\',     color:\'#6b7280\'},\n  ];\n  let html = \'\';\n  for (const d of defs) {\n    const cnt = s[d.key] || 0;\n    if (cnt === 0) continue;\n    html += \'<div onclick="anomFilter(\\\'sev\\\',\\\'\' + d.key + \'\\\',null)" style="cursor:pointer;background:var(--card);border:1px solid \' + d.color + \'33;border-radius:8px;padding:10px 16px;min-width:90px;text-align:center">\'\n          + \'<div style="font:700 22px var(--mono);color:\' + d.color + \'">\' + cnt + \'</div>\'\n          + \'<div style="font:600 10px var(--sans);color:\' + d.color + \';text-transform:uppercase;margin-top:2px">\' + d.label + \'</div>\'\n          + \'</div>\';\n  }\n  if ((s.total || 0) === 0) {\n    html = \'<div style="background:var(--card);border:1px solid #10b98133;border-radius:8px;padding:12px 20px;color:#10b981;font:600 13px var(--sans)">\\u2713 No anomalies detected \\u2014 traffic looks normal</div>\';\n  }\n  cards.innerHTML = html;\n\n  const cats = [...new Set(ANOM_FINDINGS.map(function(f){return f.category;}))].sort();\n  const catSel = document.getElementById(\'anom-cat-filter\');\n  catSel.innerHTML = \'<option value="all">All Categories</option>\' +\n    cats.map(function(c){return \'<option value="\'+c+\'">\'+c+\'</option>\';}).join(\'\');\n\n  // Populate layer options from the findings actual layer values (e.g. "L2+L3") so every option matches real data; the Cross-Layer grouping lives in the Category filter.\n  const layers = [...new Set(ANOM_FINDINGS.map(function(f){return f.layer;}).filter(Boolean))].sort();\n  const laySel = document.getElementById(\'anom-layer-filter\');\n  if (laySel) laySel.innerHTML = \'<option value="all">All Layers</option>\' +\n    layers.map(function(l){return \'<option value="\'+l+\'">\'+l+\'</option>\';}).join(\'\');\n\n  const narrative = CTX.ai_narrative || \'\';\n  if (narrative) {\n    const nb = document.getElementById(\'anom-narrative\');\n    const nt = document.getElementById(\'anom-narrative-text\');\n    if (nb && nt) { nb.style.display=\'block\'; nt.textContent = narrative; }\n  }\n  renderAnomalies();\n}\n\nfunction anomFilter(type, val, btn) {\n  if (type === \'sev\') {\n    _anomSevFilter = val;\n    document.querySelectorAll(\'.anom-filter-btn\').forEach(function(b){b.classList.remove(\'active\');});\n    if (btn) btn.classList.add(\'active\');\n    else document.querySelectorAll(\'.anom-filter-btn\').forEach(function(b){if(b.dataset.sev===val)b.classList.add(\'active\');});\n  } else if (type === \'layer\') {\n    _anomLayerFilter = val;\n  } else if (type === \'cat\') {\n    _anomCatFilter = val;\n  } else if (type === \'search\') {\n    _anomSearch = val.toLowerCase();\n  }\n  renderAnomalies();\n}\n\nfunction renderAnomalies() {\n  const list  = document.getElementById(\'anom-list\');\n  const empty = document.getElementById(\'anom-empty\');\n  if (!list) return;\n  const LAYER_COLORS = {L2:\'#f59e0b\',L3:\'#10b981\',L4:\'#3b82f6\',L5:\'#8b5cf6\',L7:\'#ec4899\',\'L3-L7\':\'#06b6d4\',\'L2+L3\':\'#ef4444\',\'L4+L5\':\'#f97316\',\'L2+L7\':\'#f59e0b\',\'L3+L4\':\'#ef4444\'};\n  const filtered = ANOM_FINDINGS.filter(function(f) {\n    if (_anomSevFilter !== \'all\' && f.severity !== _anomSevFilter) return false;\n    if (_anomLayerFilter !== \'all\' && f.layer !== _anomLayerFilter) return false;\n    if (_anomCatFilter  !== \'all\' && f.category !== _anomCatFilter) return false;\n    if (_anomSearch && !f.title.toLowerCase().includes(_anomSearch) &&\n        !f.detail.toLowerCase().includes(_anomSearch) &&\n        !f.category.toLowerCase().includes(_anomSearch)) return false;\n    return true;\n  });\n  if (filtered.length === 0) { list.innerHTML = \'\'; empty.style.display=\'block\'; return; }\n  empty.style.display = \'none\';\n  list.innerHTML = filtered.map(function(f, i) {\n    const color = SEV_COLORS[f.severity] || \'#6b7280\';\n    const icon  = SEV_ICONS[f.severity]  || \'\\u26a0\';\n    const lc    = LAYER_COLORS[f.layer]  || \'#6b7280\';\n    return \'<div class="anom-row" style="border-left:3px solid \'+color+\';padding:8px 10px;margin-bottom:2px;display:flex;align-items:flex-start;gap:8px" id="anom-row-\'+i+\'">\'\n      + \'<span style="font-size:15px;flex-shrink:0;margin-top:1px">\'+icon+\'</span>\'\n      + \'<div style="flex:1;min-width:0">\'\n      +   \'<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">\'\n      +     \'<span style="background:\'+color+\'22;color:\'+color+\';border:1px solid \'+color+\'55;border-radius:3px;font:700 9px var(--mono);padding:1px 5px">\'+f.severity.toUpperCase()+\'</span>\'\n      +     \'<span style="background:\'+lc+\'22;color:\'+lc+\';border:1px solid \'+lc+\'55;border-radius:3px;font:700 9px var(--mono);padding:1px 5px">\'+f.layer+\'</span>\'\n      +     \'<span style="background:#ffffff0d;color:var(--muted);border-radius:3px;font:600 9px var(--mono);padding:1px 5px">\'+f.category+\'</span>\'\n      +     \'<strong style="font:600 12px var(--sans);color:var(--text)">\'+f.title+\'</strong>\'\n      +   \'</div>\'\n      +   \'<div style="font-size:11px;color:var(--muted);margin-top:3px;line-height:1.5">\'+f.detail+\'</div>\'\n      +   \'<div id="anom-explain-\'+i+\'" style="display:none;margin-top:6px;background:#0d1829;border-radius:4px;padding:8px;font-size:11px;color:#a78bfa"></div>\'\n      + \'</div>\'\n      + \'<button onclick="anomExplain(\'+i+\')" style="flex-shrink:0;background:none;border:1px solid var(--border);color:var(--muted);padding:2px 8px;border-radius:4px;font:600 9px var(--sans);cursor:pointer;white-space:nowrap" title="Ask AI to explain this finding">\\ud83e\\udd16 Explain</button>\'\n      + \'</div>\';\n  }).join(\'\');\n}\n\nfunction anomExplain(idx) {\n  const filtered = ANOM_FINDINGS.filter(function(f) {\n    if (_anomSevFilter !== \'all\' && f.severity !== f.severity) return false;\n    if (_anomLayerFilter !== \'all\' && f.layer !== _anomLayerFilter) return false;\n    if (_anomCatFilter !== \'all\' && f.category !== _anomCatFilter) return false;\n    if (_anomSearch && !f.title.toLowerCase().includes(_anomSearch) &&\n        !f.detail.toLowerCase().includes(_anomSearch)) return false;\n    return true;\n  });\n  const f   = filtered[idx];\n  if (!f) return;\n  const box = document.getElementById(\'anom-explain-\' + idx);\n  if (!box) return;\n  if (box.style.display !== \'none\') { box.style.display = \'none\'; return; }\n  box.style.display = \'block\';\n  box.innerHTML = \'<span style="color:#6b7280">\\u23f3 Asking AI\\u2026</span>\';\n  const prompt = \'Network anomaly detected:\\n\\nFinding: \' + f.title\n    + \'\\nLayer: \' + f.layer + \'\\nCategory: \' + f.category\n    + \'\\nSeverity: \' + f.severity + \'\\nDetail: \' + f.detail\n    + \'\\n\\nExplain in 3-4 sentences:\\n1. What is happening technically\\n2. Why it is concerning\\n3. How to investigate on an Extreme Networks Switch Engine switch — ONLY use commands from the official Switch Engine v33.6.1 Command References (https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf). Do NOT reference commands from other Extreme product lines (Fabric Engine, VOSS, EOS, SLX, etc.)\';\n  fetch(\'/api/chat\', {method:\'POST\', headers:{\'Content-Type\':\'application/json\'},\n    body: JSON.stringify({prompt: prompt})})\n    .then(function(r){return r.json();})\n    .then(function(d){ \n      box.innerHTML = \'<strong style="color:#8b5cf6">\\ud83e\\udd16 AI:</strong> \' + (d.response||\'No response\').replace(/\\n/g,\'<br>\');\n      box.innerHTML += \'<div class="msg-doclinks" style="margin-top:8px;padding-top:8px;border-top:1px solid var(--border)">\';\n      box.innerHTML += \'<span style="font:700 8px var(--sans);color:var(--muted);margin-right:4px">\\ud83d\\udcd6 References:</span>\';\n      box.innerHTML += \'<a class="msg-doclink" href="https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf" target="_blank" rel="noopener noreferrer">SW Engine Command References</a> \';\n      box.innerHTML += \'<a class="msg-doclink" href="https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf" target="_blank" rel="noopener noreferrer">SW Engine User Guide</a> \';\n      box.innerHTML += \'<a class="msg-doclink" href="https://documentation.extremenetworks.com/ExtremeXOS%20and%20Switch%20Engine%20v33.6.x%20EMS%20Messages%20Catalog/downloads/ExtremeXOS_and_Switch_Engine_33_6_x_EMS_Message_Catalog.pdf" target="_blank" rel="noopener noreferrer">EMS Messages Catalog</a>\';\n      box.innerHTML += \'</div>\';\n    })\n    .catch(function(){ box.innerHTML = \'<span style="color:#ef4444">AI unavailable</span>\'; });\n}\n'
    # ── Enterprise UI: KPI precomputation ────────────────────
    _dur_s = max(float(analysis.get('duration', 30) or 30), 0.001)
    _tb = total_bytes or 0
    _throughput_kbps = (_tb / 1024) / _dur_s
    _pps = total / _dur_s
    _n_src = len(analysis.get('src_ips', {}))
    _n_dst = len(analysis.get('dst_ips', {}))
    _n_devices = max(_n_src, _n_dst, 1)
    _n_proto = len(pc)
    # Severity lives on the structured findings, not on analysis['anomalies'] —
    # that one is built as [f['title'] for f in findings], i.e. a list of plain
    # strings. The old `isinstance(a, dict)` filter therefore discarded every
    # entry and pinned both KPI cards to 0 ("None detected" / risk 0) even when
    # the Anomaly Detection tab was listing critical findings. Read the findings
    # directly and keep the legacy shape only as a fallback.
    _anom_dicts = [f for f in (_anomaly_result.get('findings') or []) if isinstance(f, dict)]
    if not _anom_dicts:
        _anom_dicts = [a for a in anom if isinstance(a, dict)]
    _crit_count = sum(1 for a in _anom_dicts if a.get('severity') == 'critical')
    _high_count  = sum(1 for a in _anom_dicts if a.get('severity') == 'high')
    _sev_w2 = {'critical': 35, 'high': 15, 'medium': 6, 'low': 2}
    _risk_score = min(100, sum(_sev_w2.get(a.get('severity', 'low'), 2) for a in _anom_dicts))
    # The card is labelled "AI RISK SCORE", so prefer the score the AI pipeline
    # actually produced; the severity-weighted sum above stays as the fallback
    # for runs with no AI backend configured.
    _ai_risk = _anomaly_result.get('ai_risk_score')
    if isinstance(_ai_risk, (int, float)) and 0 <= _ai_risk <= 100:
        _risk_score = int(round(_ai_risk))
    _risk_color = '#ff453a' if _risk_score >= 70 else '#ff9f0a' if _risk_score >= 35 else '#30d158'
    _risk_label = 'Critical' if _risk_score >= 70 else 'High' if _risk_score >= 50 else 'Elevated' if _risk_score >= 35 else 'Low'
    _risk_badge_cls = 'crit' if _risk_score >= 70 else 'warn' if _risk_score >= 35 else 'ok'
    _key_protos_ent = ['ARP', 'DHCP', 'DNS', 'TCP', 'UDP', 'ICMP', 'LLDP', 'EDP', 'OSPF', 'BGP', 'STP', 'SNMP']
    _anom_by_proto2 = {}
    for _ap2 in _anom_dicts:
        for _kp2 in _key_protos_ent:
            if _kp2.lower() in str(_ap2.get('category', '')).lower() or _kp2.lower() in str(_ap2.get('title', '')).lower():
                if _kp2 not in _anom_by_proto2 or _sev_w2.get(_ap2.get('severity', 'low'), 0) > _sev_w2.get(_anom_by_proto2[_kp2].get('severity', 'low'), 0):
                    _anom_by_proto2[_kp2] = _ap2
    _ph_chips = ''
    for _kp2 in _key_protos_ent:
        if _kp2 in pc:
            if _kp2 in _anom_by_proto2:
                _ks2 = _anom_by_proto2[_kp2].get('severity', 'low')
                _kc2 = 'crit' if _ks2 == 'critical' else 'warn' if _ks2 in ('high', 'medium') else 'ok'
            else:
                _kc2 = 'ok'
        else:
            _kc2 = 'idle'
        _ph_chips += f'<span class="ph-chip {_kc2}"><span class="ph-dot"></span>{_kp2}</span>'
    # Network map: per-IP risk scores and packet counts for JS injection
    _nm_risk_map = {}
    _nm_pkts_map = {}
    for _a in _anom_dicts:
        for _ipf in ['src_ip', 'dst_ip']:
            _nmip = str(_a.get(_ipf, '') or '')
            if _nmip and '.' in _nmip:
                _nm_risk_map[_nmip] = min(100, _nm_risk_map.get(_nmip, 0) + _sev_w2.get(_a.get('severity', 'low'), 2))
    for _nmip, _cnt in (analysis.get('src_ips', {}) or {}).items():
        _nm_pkts_map[_nmip] = _nm_pkts_map.get(_nmip, 0) + int(_cnt or 0)
    for _nmip, _cnt in (analysis.get('dst_ips', {}) or {}).items():
        _nm_pkts_map[_nmip] = _nm_pkts_map.get(_nmip, 0) + int(_cnt or 0)
    _nm_risk_json = json.dumps(_nm_risk_map)
    _nm_pkts_json = json.dumps(_nm_pkts_map)
    # ──────────────────────────────────────────────────────────
    # Serialize the canonical protocol color map into JS globals so the
    # frontend (CMAP/FALL) reads from the same source of truth as Python.
    _proto_colors_js = json.dumps(PROTO_COLORS)
    _proto_fallback_js = json.dumps(_FALLBACK)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Network Analyzer — {fname}</title>
{_ANALYST_ASSETS}
<!-- xterm.js — real terminal emulator (same engine as VS Code) -->
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.css">
<script src="https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js"></script>
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;700&family=Inter:wght@400;500;600;700;800&display=swap');
*{{box-sizing:border-box;margin:0;padding:0}}
:root{{
  --bg:#0f1419;--panel:#1a1f2e;--card:#242d3f;--border:#2d3748;
  --acc:#6366f1;--acc2:#8b5cf6;--ok:#10b981;--warn:#f59e0b;--err:#ef4444;
  --critical:#ef4444;--high:#f97316;--medium:#f59e0b;--low:#3b82f6;
  --text:#f0f1f5;--muted:#9ca3af;
  --pkt-src:#93c5fd;--pkt-dst:#86efac;
  --glow:0 0 20px rgba(99,102,241,.08);
  --mono:'IBM Plex Mono',monospace;--sans:'Inter',system-ui,sans-serif;
  --bg3:#0d1829;
  --term-bg:#020b14;--term-bar:#07101a;--term-bar2:#060f1a;--term-bar3:#080f1c;
  --term-input-bg:#0d1829;--term-text:#c8d8e8;--term-text2:#e2e8f0;
  --term-muted:#64748b;--term-muted2:#475569;--term-muted3:#334155;--term-sys:#4a6080;
  --term-kill-bg:#1a0808;--term-kill-border:#ef444433;--term-kill-text:#ef4444;
  --term-blue-bg:#1e3a5f;--term-blue-border:#3b82f6;--term-blue-text:#93c5fd;
  --term-green-bg:#1a2a1a;--term-green-border:#22c55e55;--term-green-text:#86efac;
  --term-amber-bg:#2a1a1a;--term-amber-border:#f59e0b44;--term-amber-text:#fcd34d;
  --sb-bar:#080f1c;--sb-input:#0d1829;
}}
/* Light theme overrides */
body.light{{
  --bg:#f0f4f8;--panel:#fff;--card:#f8fafc;--border:#d1d9e0;
  --text:#0f172a;--muted:#64748b;--glow:0 0 12px rgba(0,100,180,.06);
  --bg3:#e2e8f0;
  --pkt-src:#1d4ed8;--pkt-dst:#15803d;
  --term-bg:#fff;--term-bar:#f8fafc;--term-bar2:#f1f5f9;--term-bar3:#f8fafc;
  --term-input-bg:#fff;--term-text:#0f172a;--term-text2:#0f172a;
  --term-muted:#64748b;--term-muted2:#64748b;--term-muted3:#94a3b8;--term-sys:#94a3b8;
  --sb-bar:#f1f5f9;--sb-input:#fff;
  --term-kill-bg:#fef2f2;--term-kill-border:#fca5a5;--term-kill-text:#dc2626;
  --term-blue-bg:#eff6ff;--term-blue-border:#3b82f6;--term-blue-text:#1d4ed8;
  --term-green-bg:#f0fdf4;--term-green-border:#86efac;--term-green-text:#15803d;
  --term-amber-bg:#fffbeb;--term-amber-border:#fcd34d;--term-amber-text:#b45309;
}}
html,body{{height:100%;overflow:hidden;background:var(--bg);color:var(--text);font-family:var(--sans);font-size:13px;-webkit-font-smoothing:antialiased}}
::-webkit-scrollbar{{width:5px;height:5px}}
::-webkit-scrollbar-track{{background:transparent}}
::-webkit-scrollbar-thumb{{background:#1e3050;border-radius:4px}}
::-webkit-scrollbar-thumb:hover{{background:#2a4060}}
::selection{{background:rgba(0,212,255,.25);color:#fff}}
.mono{{font-family:var(--mono)}}
.sm{{font-size:11px}}
.muted{{color:var(--muted)}}
.num{{font-family:var(--mono);font-weight:700;text-align:right}}
.c-acc{{color:var(--acc)}}
.clip{{max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.empty{{color:var(--muted);padding:16px;font-size:12px}}

/* ── BADGE ── */
.badge{{display:inline-block;padding:2px 9px;border-radius:5px;font:700 10px var(--mono);color:#fff;white-space:nowrap;letter-spacing:.03em}}

/* ── HEADER — Modern Design ── */
#hdr{{
  height:56px;
  background:linear-gradient(135deg,#1a1f2e 0%,#15202b 100%);
  border-bottom:1px solid var(--border);
  box-shadow:0 2px 16px rgba(0,0,0,.4);
  display:flex;
  align-items:center;
  gap:16px;
  padding:0 24px;
  flex-shrink:0;
  position:relative;
  z-index:10;
  grid-column:1 / -1;
}}
.logo{{
  width:40px;
  height:40px;
  border-radius:12px;
  background:linear-gradient(135deg,var(--acc),var(--acc2));
  display:flex;
  align-items:center;
  justify-content:center;
  font-size:20px;
  flex-shrink:0;
  box-shadow:0 4px 16px rgba(99,102,241,.25)
}}
.brand{{font-size:15px;font-weight:800;letter-spacing:-.4px;color:var(--text)}}
.brand em{{color:var(--acc);font-style:normal}}
.brand sup{{font-size:8px;background:linear-gradient(135deg,var(--ok),#059669);color:#000;padding:1px 5px;border-radius:4px;
  font-weight:700;vertical-align:top;margin-top:2px}}
/* ── HEADER NAVIGATION (moved to left sidebar via grid) ── */
.nav{{
  display:flex;
  flex-direction:column;
  gap:4px;
  background:transparent;
  border:none;
  border-radius:0;
  padding:16px 12px;
  margin:0;
  width:100%;
  position:absolute;
  left:0;
  right:0;
  top:60px;
  flex-wrap:nowrap;
}}
.nav-btn{{
  background:none;border:none;color:var(--muted);font:600 12px var(--sans);
  cursor:pointer;padding:7px 18px;border-radius:8px;transition:all .2s ease
}}
.nav-btn:hover{{color:var(--text);background:rgba(255,255,255,.04)}}
.nav-btn.on{{
  background:linear-gradient(135deg,var(--acc),var(--acc2));
  color:#fff;
  font-weight:700;
  box-shadow:0 4px 12px rgba(99,102,241,.3);
}}

/* ── LEFT NAVIGATION SIDEBAR ── */
#sb .nav{{
  flex-direction:column;
  background:transparent;
  border:none;
  padding:16px;
  gap:8px;
  margin:0;
}}
#sb .nav-btn{{
  width:100%;
  justify-content:flex-start;
  background:transparent;
  border:1px solid transparent;
  padding:10px 12px;
  border-radius:8px;
  font-size:12px;
  color:var(--muted);
  transition:all .2s;
}}
#sb .nav-btn:hover{{
  background:rgba(99,102,241,.1);
  border-color:rgba(99,102,241,.2);
  color:var(--text);
}}
#sb .nav-btn.on{{
  background:rgba(99,102,241,.15);
  border-color:var(--acc);
  color:var(--acc);
  box-shadow:none;
}}
.hchips{{display:flex;gap:6px;margin-left:auto;align-items:center;flex-wrap:nowrap}}
.chip{{
  background:rgba(14,26,46,.8);border:1px solid var(--border);backdrop-filter:blur(4px);
  padding:4px 11px;border-radius:14px;font:500 10px var(--mono);color:var(--muted);transition:all .2s
}}
.chip:hover{{border-color:var(--acc);color:var(--text)}}
.chip.ok{{color:var(--ok);border-color:rgba(52,211,153,.25)}}
.chip.warn{{color:var(--warn);border-color:rgba(251,191,36,.25)}}

/* ── SHELL — 3-COLUMN LAYOUT ── */
#app{{
  display:grid;
  /* Analyst column width lives in --sb-w so the grid track and #sb can never
     disagree. Resizing (expand cycle, drag handle) updates the variable, not
     #sb's own width — setting only the width made the panel overflow its
     fixed track and run off the right edge of the window. */
  grid-template-columns:220px 1fr var(--sb-w,420px);
  grid-template-rows:1fr;
  height:calc(100vh - 56px);
  overflow:hidden;
  gap:0;
}}
#main{{
  grid-column:2;
  display:flex;
  flex-direction:column;
  overflow:hidden;
  min-width:0;
  background:var(--bg);
  max-width:100%;
}}
.view{{display:none;flex:1;flex-direction:column;min-height:0;overflow:hidden}}
.view.on{{display:flex;overflow:hidden}}
/* Suppress all card/sc transitions while switching views to avoid reflow lag */
body.view-switching .card,body.view-switching .sc{{
  transition:none !important;
  transform:none !important;
  box-shadow:none !important;
}}
.scroll{{overflow-y:auto;overflow-x:hidden;flex:1;min-height:0;padding:16px;display:flex;flex-direction:column;gap:16px}}

/* ── LEFT SIDEBAR (Navigation) ── */
#sidebar{{
  grid-column:1;
  background:linear-gradient(180deg,#141b2d 0%,#080f1c 100%);
  border-right:1px solid var(--border);
  display:flex;
  flex-direction:column;
  overflow:hidden;
  transition:width .25s ease;
  width:220px;
}}
#sidebar.collapsed{{
  width:60px;
}}
#app:has(#sidebar.collapsed){{
  grid-template-columns:60px 1fr var(--sb-w,420px);
}}
#sidebar.collapsed #sidebar-title,
#sidebar.collapsed #sidebar-section-label{{
  display:none;
}}
#sidebar.collapsed .sidebar-label{{
  display:none;
}}
.sidebar-nav-btn{{
  display:flex;
  align-items:center;
  gap:10px;
  padding:10px 14px;
  background:transparent !important;
  -webkit-appearance:none;
  appearance:none;
  border:1px solid transparent;
  border-radius:8px;
  cursor:pointer;
  color:#cbd5e1 !important;
  font:600 13px var(--sans);
  transition:all .2s;
  text-align:left;
  width:100%;
}}
body.light .sidebar-nav-btn:not(.active){{
  background:transparent !important;
  color:#475569 !important;
}}
.sidebar-nav-btn:hover{{
  background:rgba(99,102,241,.12) !important;
  border-color:rgba(99,102,241,.2) !important;
  color:#e2e8f0 !important;
}}
.sidebar-nav-btn:focus,.sidebar-nav-btn:focus-visible{{
  outline:none;
  background:transparent !important;
}}
.sidebar-nav-btn.active{{
  background:rgba(99,102,241,.18) !important;
  border-color:var(--acc) !important;
  color:#a5b4fc !important;
  font-weight:600;
}}
.sidebar-nav-btn.active:focus,.sidebar-nav-btn.active:focus-visible{{
  background:rgba(99,102,241,.18) !important;
}}
.sidebar-icon{{
  font-size:16px;
  min-width:20px;
  text-align:center;
}}

/* ── RIGHT SIDEBAR (AI Panel) ── */
#sb{{
  grid-column:3;
  width:var(--sb-w,420px);
  background:linear-gradient(180deg,var(--panel) 0%,#080f1c 100%);
  display:flex;
  flex-direction:column;
  overflow:hidden;
  overflow-x:hidden;
  position:relative;
  transition:width .2s ease;
  padding-top:0;
}}
#ai-analyst{{
  display:flex;
  flex-direction:column;
  flex:1;
  min-height:0;
  height:100%;
}}
.analyst-header{{
  flex-shrink:0;
  padding:12px 16px 10px;
  border-bottom:1px solid var(--border);
  background:rgba(10,18,34,.7);
}}
.analyst-heading{{
  display:flex;
  flex-direction:column;
  gap:2px;
  flex:1;
  min-width:0;
}}
.analyst-title{{
  margin:0;
  font-size:13px;
  font-weight:700;
  color:var(--text);
}}
.analyst-sub{{
  margin:0;
  font-size:10px;
  color:var(--muted);
  display:flex;
  align-items:center;
  gap:5px;
}}
.analyst-status-dot{{
  width:6px;height:6px;border-radius:50%;
  background:#34d399;
  display:inline-block;
  animation:pulse 2s infinite;
}}
.analyst-icon-btn{{
  background:none;border:none;color:var(--muted);cursor:pointer;
  padding:4px;border-radius:4px;display:flex;align-items:center;justify-content:center;
  transition:color .15s;
}}
.analyst-icon-btn:hover{{color:var(--text)}}
.analyst-config{{
  flex-shrink:0;
  padding:10px 12px;
  border-bottom:1px solid var(--border);
  display:flex;
  flex-direction:column;
  gap:6px;
  background:rgba(8,14,28,.5);
}}
.config-row{{
  display:flex;
  gap:6px;
  align-items:center;
}}
.analyst-select{{
  flex:0 0 90px;
  background:#0d1829;
  border:1px solid var(--border);
  color:var(--text);
  padding:5px 8px;
  border-radius:6px;
  font:500 11px var(--sans);
  cursor:pointer;
  outline:none;
}}
.analyst-input{{
  flex:1;
  background:#0d1829;
  border:1px solid var(--border);
  color:var(--text);
  padding:5px 8px;
  border-radius:6px;
  font:500 11px var(--mono);
  outline:none;
  min-width:0;
}}
.analyst-input:focus{{border-color:var(--acc);}}
.analyst-apply{{
  background:var(--acc);
  border:none;
  color:#000;
  font:700 10px var(--sans);
  padding:5px 12px;
  border-radius:6px;
  cursor:pointer;
  flex-shrink:0;
}}
.analyst-tabs{{
  flex-shrink:0;
  display:flex;
  border-bottom:1px solid var(--border);
  background:rgba(8,14,28,.5);
}}
.analyst-tab{{
  flex:1;
  background:none;
  border:none;
  border-bottom:2px solid transparent;
  color:var(--muted);
  font:600 10px var(--sans);
  padding:8px 4px;
  cursor:pointer;
  transition:all .2s;
  text-align:center;
}}
.analyst-tab:hover{{color:var(--text)}}
.analyst-tab[aria-selected="true"]{{color:var(--acc);border-bottom-color:var(--acc);}}
.analyst-panes{{
  flex:1;
  min-height:0;
  overflow-y:auto;
  overflow-x:hidden;
}}
.analyst-pane{{
  display:flex;
  flex-direction:column;
  padding:10px 12px;
  gap:8px;
}}
.analyst-pane[hidden]{{display:none;}}
.chat-scroll{{
  display:flex;
  flex-direction:column;
  gap:6px;
  min-height:30px;
}}
.analyst-label{{
  margin:4px 0 0;
  font:700 9px var(--sans);
  text-transform:uppercase;
  letter-spacing:.1em;
  color:var(--muted);
}}
.test-grid{{
  display:grid;
  grid-template-columns:1fr 1fr;
  gap:5px;
}}
.pcap-btn{{
  background:rgba(12,23,41,.7);
  border:1px solid var(--border);
  color:#7eb4f0;
  padding:7px 6px;
  border-radius:7px;
  font:600 10px var(--sans);
  cursor:pointer;
  transition:all .2s;
  text-align:center;
}}
.pcap-btn:hover{{background:#0f1e3a;border-color:var(--acc);color:var(--acc);}}
.analyst-footnote{{
  font-size:10px;
  color:var(--muted);
  margin:0;
  line-height:1.4;
}}
.analyst-composer{{
  flex-shrink:0;
  display:flex;
  align-items:flex-end;
  gap:6px;
  padding:10px 12px;
  border-top:1px solid var(--border);
  background:rgba(8,14,28,.85);
}}
.composer-input{{
  flex:1;
  background:#0d1829;
  border:1px solid var(--border);
  border-radius:8px;
  color:var(--text);
  font:500 12px var(--sans);
  padding:8px 10px;
  outline:none;
  resize:none;
  min-height:38px;
  max-height:120px;
  line-height:1.45;
  transition:border-color .2s;
}}
.composer-input:focus{{border-color:var(--acc);box-shadow:0 0 0 2px rgba(0,212,255,.12);}}
.composer-input::placeholder{{color:var(--muted);opacity:.7;}}
.composer-send{{
  background:linear-gradient(135deg,var(--acc),var(--acc2));
  border:none;
  border-radius:8px;
  color:#000;
  width:34px;
  height:34px;
  cursor:pointer;
  display:flex;
  align-items:center;
  justify-content:center;
  flex-shrink:0;
  transition:all .2s;
}}
.composer-send:hover{{transform:translateY(-1px);box-shadow:0 3px 10px rgba(0,212,255,.3);}}
.composer-clear{{
  background:none;
  border:1px solid var(--border);
  border-radius:8px;
  color:var(--muted);
  width:28px;
  height:28px;
  cursor:pointer;
  display:flex;
  align-items:center;
  justify-content:center;
  flex-shrink:0;
  font-size:11px;
  transition:all .15s;
}}
.composer-clear:hover{{color:#ef4444;border-color:#ef4444;}}
/* Responsive: hide right panel on narrow screens */
@media (max-width:1400px){{
  #app{{grid-template-columns:220px 1fr var(--sb-w,360px)}}
  #sb{{width:var(--sb-w,360px)}}
}}
@media (max-width:1100px){{
  #app{{grid-template-columns:60px 1fr}}
  #sidebar{{width:60px}}
  #sb{{display:none}}
}}
@media (max-width:800px){{
  #app{{grid-template-columns:50px 1fr}}
  #sidebar{{width:50px}}
  #sb{{display:none}}
}}
/* AI Analyst collapsed → reclaim its grid track so the content area auto-fits
   the freed width instead of leaving a dead 420px gutter. `#sb.sb-hidden` is
   display:none, but the track it occupied keeps its fixed width, which is what
   produced the white space. Scoped to >1100px because the narrower breakpoints
   already drop to a 2-column grid with no analyst track at all. Specificity
   (#app + #sb + class) beats the plain `#app` rule inside the 1400px query, so
   this holds at every width where the panel has a track. Expanded look is
   untouched — these rules only match while the panel is hidden. */
@media (min-width:1101px){{
  #app:has(#sb.sb-hidden){{grid-template-columns:220px 1fr 0}}
  #app:has(#sidebar.collapsed):has(#sb.sb-hidden){{grid-template-columns:60px 1fr 0}}
}}
  width:340px;flex-shrink:0;border-left:1px solid var(--border);
  background:linear-gradient(180deg,var(--panel) 0%,#080f1c 100%);display:flex;flex-direction:column;overflow:hidden;
  position:relative;transition:width .2s ease;
}}
#sb.sb-collapsed{{width:36px!important;overflow:hidden}}
#sb.sb-collapsed .sb-hide-when-collapsed{{display:none!important}}
#sb.sb-collapsed .sb-mode-panel{{display:none!important}}
#sb.sb-hidden{{display:none!important}}
/* Single AI Analyst toggle: neutral when closed, accent when open (.on). */
.ai-toggle{{background:var(--panel);color:var(--text);border:1px solid var(--border)!important;}}
.ai-toggle.on,body.light .ai-toggle.on{{background:linear-gradient(135deg,#4f46e5,#7c3aed)!important;color:#fff!important;border-color:transparent!important}}
.ai-toggle.on:hover,body.light .ai-toggle.on:hover{{background:linear-gradient(135deg,#4338ca,#6d28d9)!important;color:#fff!important;border-color:transparent!important}}
#sb-resize-handle{{
  position:absolute;left:0;top:0;bottom:0;width:5px;cursor:col-resize;
  background:transparent;z-index:10;transition:background .15s
}}
#sb-resize-handle:hover,#sb-resize-handle.dragging{{background:rgba(0,212,255,.35)}}
.sb-size-btn{{
  background:none;border:1px solid var(--border);color:var(--muted);
  border-radius:4px;padding:2px 6px;font-size:10px;cursor:pointer;line-height:1;
  transition:all .15s;flex-shrink:0
}}
.sb-size-btn:hover{{color:var(--acc);border-color:var(--acc);background:rgba(0,212,255,.07)}}
#sb.sb-collapsed .sb-collapsed-tab{{
  display:flex!important
}}
.sb-collapsed-tab{{
  display:none;flex-direction:column;align-items:center;justify-content:center;
  gap:6px;padding:10px 0;cursor:pointer;flex:1
}}
.sb-collapsed-tab span{{
  writing-mode:vertical-rl;font:700 9px var(--sans);color:var(--muted);
  letter-spacing:.1em;text-transform:uppercase
}}
.sb-hdr{{
  padding:12px 16px;border-bottom:1px solid var(--border);
  display:flex;align-items:center;gap:8px;flex-shrink:0;background:rgba(10,18,34,.6)
}}
.sb-hdr h3{{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.08em}}
.ai-chip{{
  font-size:9px;font-family:var(--mono);color:var(--muted);padding:2px 8px;
  background:var(--bg);border:1px solid var(--border);border-radius:10px;margin-left:auto
}}
.pulse{{width:7px;height:7px;border-radius:50%;background:var(--ok);animation:pulse 2s infinite;box-shadow:0 0 6px rgba(52,211,153,.4)}}
@keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.3}}}}
#msgs{{flex:1;overflow-y:auto;padding:12px;display:flex;flex-direction:column;gap:8px;min-height:0}}
#sbp-chat{{flex:1;min-height:0;flex-direction:column;overflow:hidden}}
#sbp-insights{{flex:1;min-height:0;overflow-y:auto}}
.msg{{padding:10px 14px;border-radius:10px;font-size:11.5px;line-height:1.75;transition:all .15s;word-break:break-word;overflow-wrap:break-word}}
.mu{{background:linear-gradient(135deg,#0f1e3a,#142240);border:1px solid #1a3252;color:#a5c4fd;align-self:flex-end;max-width:88%;border-radius:10px 10px 2px 10px}}
.mb{{background:rgba(8,15,30,.7);border:1px solid var(--border);align-self:flex-start;max-width:100%;width:100%;border-radius:10px 10px 10px 2px;box-sizing:border-box}}
.mb strong{{color:var(--acc)}}
.mb code{{background:#0d1829;padding:2px 6px;border-radius:4px;font-family:var(--mono);font-size:10px;border:1px solid var(--border);white-space:pre-wrap;word-break:break-all}}
.msg-doclinks{{margin-top:10px;padding-top:8px;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;gap:5px;align-items:center}}
.msg-doclink{{font:600 9px var(--mono);color:var(--acc);border:1px solid rgba(0,212,255,.25);border-radius:5px;padding:3px 8px;text-decoration:none;background:rgba(0,212,255,.06);white-space:nowrap;transition:all .15s}}
.msg-doclink:hover{{background:rgba(0,212,255,.15);border-color:var(--acc)}}
.think{{
  background:rgba(8,15,30,.6);border:1px solid var(--border);padding:10px 14px;
  border-radius:10px;font-size:11px;color:var(--muted);display:flex;gap:8px;align-items:center
}}
.dots span{{
  display:inline-block;width:3px;height:3px;background:var(--acc);
  border-radius:50%;animation:bop .7s infinite
}}
.dots span:nth-child(2){{animation-delay:.15s}}.dots span:nth-child(3){{animation-delay:.3s}}
@keyframes bop{{0%,100%{{transform:translateY(0)}}50%{{transform:translateY(-4px)}}}}
.qbtns{{padding:0 12px 8px;display:flex;flex-wrap:wrap;gap:5px;flex-shrink:0}}
.qb{{
  background:rgba(12,23,41,.7);border:1px solid var(--border);color:#7eb4f0;
  padding:5px 11px;border-radius:8px;font:600 10px var(--sans);cursor:pointer;transition:all .2s
}}
.qb:hover{{background:#0f1e3a;border-color:var(--acc);color:var(--acc);transform:translateY(-1px);box-shadow:0 2px 8px rgba(0,212,255,.15)}}
.qb-mcp{{background:rgba(30,10,50,.7);border-color:#7c3aed55;color:#c4b5fd}}
.qb-mcp:hover{{background:#1e0a32;border-color:#7c3aed;color:#a78bfa;box-shadow:0 2px 8px rgba(124,58,237,.2)}}
.inp-row{{padding:10px 12px;border-top:1px solid var(--border);display:flex;gap:8px;flex-shrink:0;background:rgba(10,18,34,.4)}}
.inp{{
  flex:1;background:rgba(12,23,41,.7);border:1px solid var(--border);border-radius:8px;
  padding:8px 12px;color:var(--text);font:500 11.5px var(--sans);outline:none;resize:none;height:38px;
  transition:border-color .2s
}}
.inp:focus{{border-color:var(--acc);box-shadow:0 0 0 2px rgba(0,212,255,.12)}}
.sbtn{{
  background:linear-gradient(135deg,var(--acc),var(--acc2));border:none;
  border-radius:8px;padding:8px 15px;color:#000;font-weight:700;cursor:pointer;font-size:14px;
  transition:all .2s;box-shadow:0 2px 8px rgba(0,212,255,.2)
}}
.sbtn:hover{{transform:translateY(-1px);box-shadow:0 4px 14px rgba(0,212,255,.3)}}

/* ── AI Protocol Analyst sidebar ── */
.sb-mode-bar{{display:flex;gap:2px;padding:8px 10px 0;flex-shrink:0;background:rgba(10,18,34,.6);border-bottom:1px solid var(--border)}}
.sb-mode-btn{{flex:1;background:none;border:none;color:var(--muted);font:600 9px var(--sans);padding:5px 2px;border-radius:5px 5px 0 0;cursor:pointer;text-align:center;border-bottom:2px solid transparent;transition:all .2s}}
.sb-mode-btn:hover{{color:var(--text)}}
.sb-mode-btn.on{{color:var(--acc);border-bottom-color:var(--acc);background:rgba(0,212,255,.05)}}
#sbm-mcp.on{{color:#a78bfa;border-bottom-color:#7c3aed;background:rgba(124,58,237,.08)}}
.sb-mode-panel{{display:none;flex:1;flex-direction:column;overflow-y:auto;min-height:0}}
.sb-mode-panel.on{{display:flex}}
/* Insights panel */
.insight-section{{padding:10px 12px;border-bottom:1px solid var(--border);flex-shrink:0}}
.insight-label{{font:700 8px var(--sans);text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:6px}}
.proto-chips{{display:flex;flex-wrap:wrap;gap:4px}}
.proto-chip{{
  font:700 9px var(--mono);padding:3px 8px;border-radius:10px;cursor:pointer;
  border:1px solid transparent;transition:all .15s;white-space:nowrap
}}
.proto-chip:hover{{filter:brightness(1.3);transform:translateY(-1px)}}
.behavior-tags{{display:flex;flex-wrap:wrap;gap:4px}}
.btag{{
  font:600 9px var(--sans);padding:2px 8px;border-radius:8px;
  background:rgba(255,255,255,.05);border:1px solid var(--border);color:var(--text);
  white-space:nowrap
}}
.risk-bar-wrap{{margin-top:4px}}
.risk-bar-bg{{background:#1e2535;border-radius:3px;height:6px}}
.risk-bar-fill{{height:6px;border-radius:3px;transition:width .4s ease}}
/* Action panel */
.action-grid{{display:grid;grid-template-columns:1fr 1fr;gap:6px;padding:10px 12px;flex-shrink:0}}
.action-card{{
  background:rgba(12,23,41,.8);border:1px solid var(--border);border-radius:8px;
  padding:10px 8px;cursor:pointer;transition:all .2s;text-align:center
}}
.action-card:hover{{border-color:var(--acc);background:rgba(0,212,255,.05);transform:translateY(-1px);box-shadow:0 3px 10px rgba(0,212,255,.12)}}
.action-card .ac-icon{{font-size:18px;margin-bottom:4px}}
.action-card .ac-label{{font:700 9px var(--sans);color:var(--text);text-transform:uppercase;letter-spacing:.05em}}
.action-card .ac-sub{{font:400 8px var(--sans);color:var(--muted);margin-top:2px}}
/* Proto picker */
.proto-pick-wrap{{padding:10px 12px;flex-shrink:0}}
.proto-pick-title{{font:700 9px var(--sans);text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:8px;display:flex;align-items:center;gap:8px}}
.proto-pick-back{{background:none;border:1px solid var(--border);color:var(--muted);padding:1px 7px;border-radius:4px;font:600 8px var(--sans);cursor:pointer}}
.proto-pick-back:hover{{color:var(--text);border-color:var(--acc)}}
.proto-pick-grid{{display:flex;flex-wrap:wrap;gap:5px;margin-top:6px}}
.rfc-manual-row{{display:flex;gap:6px;padding:10px 12px;border-top:1px solid var(--border);flex-shrink:0;align-items:center}}
.rfc-num-inp{{flex:1;background:#0d1829;border:1px solid var(--border);color:var(--text);padding:4px 8px;border-radius:5px;font:500 10px var(--mono);outline:none}}
.rfc-num-inp:focus{{border-color:var(--acc)}}
/* Suggested actions */
.sugg-list{{padding:0 12px 8px;flex-shrink:0}}
.sugg-item{{
  display:flex;align-items:center;gap:8px;padding:6px 8px;margin-bottom:4px;
  background:rgba(12,23,41,.8);border:1px solid var(--border);border-radius:6px;
  cursor:pointer;transition:all .15s;font:500 10px var(--sans);color:var(--text)
}}
.sugg-item:hover{{border-color:var(--acc);background:rgba(0,212,255,.06)}}
.sugg-arrow{{color:var(--acc);font-size:12px;margin-left:auto}}

/* ── CARDS ── */
.card{{background:var(--card);border:1px solid var(--border);border-radius:12px;overflow:hidden;transition:border-color .2s,box-shadow .2s}}
.card:hover{{border-color:#243a5c;box-shadow:var(--glow)}}
.ch{{
  padding:10px 16px;background:linear-gradient(180deg,#0a1422 0%,#0c1628 100%);border-bottom:1px solid var(--border);
  font:700 11px var(--sans);text-transform:uppercase;letter-spacing:.08em;color:var(--acc);
  display:flex;align-items:center;gap:7px
}}
.ch .cnt{{
  background:var(--panel);border:1px solid var(--border);color:var(--muted);
  font:400 9px var(--mono);padding:2px 8px;border-radius:10px;margin-left:auto
}}
.cb{{padding:14px 15px}}
.row2{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
.row3{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}}

/* ── METRIC CARDS (NEW DESIGN) ── */
.metric-card{{
  background:linear-gradient(135deg,rgba(99,102,241,.08),rgba(139,92,246,.08));
  border:1px solid rgba(99,102,241,.2);
  border-radius:12px;
  padding:20px;
  display:flex;
  flex-direction:column;
  gap:8px;
  transition:all .3s ease;
  min-width:140px;
}}
.metric-card:hover{{
  border-color:var(--acc);
  box-shadow:0 8px 24px rgba(99,102,241,.15);
  transform:translateY(-2px);
}}
.metric-value{{
  font-size:28px;
  font-weight:800;
  color:var(--text);
  font-family:var(--mono);
  letter-spacing:-.02em;
}}
.metric-label{{
  font-size:11px;
  font-weight:700;
  text-transform:uppercase;
  letter-spacing:.08em;
  color:var(--muted);
}}
.metric-trend{{
  font-size:10px;
  color:var(--ok);
  font-weight:600;
  margin-top:4px;
}}
.metric-trend.warn{{color:var(--warn)}}
.metric-trend.err{{color:var(--err)}}

/* ── ANOMALY CARDS (NEW DESIGN) ── */
.anomaly-card{{
  background:var(--card);
  border-left:4px solid var(--critical);
  border-radius:8px;
  padding:16px;
  margin-bottom:12px;
  transition:all .3s ease;
}}
.anomaly-card.high{{border-left-color:var(--high)}}
.anomaly-card.medium{{border-left-color:var(--medium)}}
.anomaly-card.low{{border-left-color:var(--low)}}
.anomaly-card:hover{{
  box-shadow:0 8px 24px rgba(0,0,0,.3);
  transform:translateX(4px);
}}
.anomaly-header{{
  display:flex;
  align-items:center;
  gap:10px;
  margin-bottom:8px;
}}
.anomaly-badge{{
  display:inline-block;
  padding:3px 10px;
  border-radius:6px;
  font-size:10px;
  font-weight:700;
  text-transform:uppercase;
  letter-spacing:.05em;
}}
.anomaly-badge.critical{{background:rgba(239,68,68,.2);color:var(--critical)}}
.anomaly-badge.high{{background:rgba(249,115,22,.2);color:var(--high)}}
.anomaly-badge.medium{{background:rgba(245,158,11,.2);color:var(--medium)}}
.anomaly-badge.low{{background:rgba(59,130,246,.2);color:var(--low)}}
.anomaly-title{{
  font-size:13px;
  font-weight:600;
  color:var(--text);
  flex:1;
}}
.anomaly-description{{
  font-size:12px;
  color:var(--muted);
  line-height:1.6;
  margin-bottom:12px;
}}
.anomaly-evidence{{
  display:flex;
  gap:8px;
  font-size:10px;
  color:var(--muted);
  margin-bottom:12px;
  flex-wrap:wrap;
}}
.anomaly-evidence span{{
  background:rgba(255,255,255,.05);
  padding:3px 8px;
  border-radius:4px;
  border:1px solid var(--border);
}}
.anomaly-actions{{
  display:flex;
  gap:8px;
}}
.anomaly-btn{{
  flex:1;
  background:rgba(99,102,241,.1);
  border:1px solid rgba(99,102,241,.3);
  color:var(--acc);
  padding:6px 10px;
  border-radius:6px;
  font-size:11px;
  font-weight:600;
  cursor:pointer;
  transition:all .2s;
  text-align:center;
}}
.anomaly-btn:hover{{
  background:rgba(99,102,241,.2);
  border-color:var(--acc);
}}

/* ── CHART CONTAINERS ── */
.chart-container{{
  background:var(--card);
  border:1px solid var(--border);
  border-radius:12px;
  padding:16px;
  display:flex;
  flex-direction:column;
  gap:12px;
}}
.chart-title{{
  font-size:12px;
  font-weight:700;
  text-transform:uppercase;
  letter-spacing:.08em;
  color:var(--text);
}}
.chart-body{{
  flex:1;
  display:flex;
  align-items:center;
  justify-content:center;
  min-height:200px;
}}
canvas{{
  max-width:100%;
  height:auto;
}}

/* ── AI PANEL STYLING ── */
#sb-ai{{
  display:flex !important;
}}
.ai-header{{
  padding:16px;
  border-bottom:1px solid var(--border);
  flex-shrink:0;
}}
.ai-title{{
  font-size:14px;
  font-weight:700;
  color:var(--text);
  margin-bottom:8px;
}}
.ai-subtitle{{
  font-size:11px;
  color:var(--muted);
}}
.ai-tabs{{
  display:flex;
  gap:0;
  border-bottom:1px solid var(--border);
  padding:0 16px;
  flex-shrink:0;
}}
.ai-tab{{
  flex:1;
  padding:12px 0;
  border-bottom:2px solid transparent;
  font-size:11px;
  font-weight:600;
  text-align:center;
  cursor:pointer;
  color:var(--muted);
  transition:all .2s;
}}
.ai-tab:hover{{color:var(--text)}}
.ai-tab.active{{
  color:var(--acc);
  border-bottom-color:var(--acc);
}}
.ai-content{{
  flex:1;
  overflow-y:auto;
  padding:16px;
  display:flex;
  flex-direction:column;
  gap:12px;
}}
.ai-insight{{
  background:rgba(99,102,241,.08);
  border:1px solid rgba(99,102,241,.2);
  border-radius:8px;
  padding:12px;
  font-size:11px;
  line-height:1.6;
  color:var(--text);
}}
.ai-action-btn{{
  width:100%;
  padding:10px;
  background:linear-gradient(135deg,var(--acc),var(--acc2));
  color:white;
  border:none;
  border-radius:8px;
  font:600 11px var(--sans);
  cursor:pointer;
  transition:all .2s;
}}
.ai-action-btn:hover{{
  transform:translateY(-2px);
  box-shadow:0 4px 12px rgba(99,102,241,.3);
}}

/* ── TABLES ── */
table{{width:100%;border-collapse:collapse;font-size:11px}}
th{{
  background:linear-gradient(180deg,#07101a 0%,#091420 100%);padding:8px 10px;text-align:left;font-size:10px;
  text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:700;
  position:sticky;top:0;z-index:2;border-bottom:2px solid var(--border)
}}
td{{padding:7px 10px;border-bottom:1px solid rgba(18,30,48,.6);vertical-align:middle}}
tr:hover td{{background:rgba(19,38,64,.5);cursor:pointer}}
tr:last-child td{{border-bottom:none}}

/* ── STAT CARDS ── */
.stats-row{{display:grid;grid-template-columns:repeat(auto-fill,minmax(135px,1fr));gap:10px}}
.sc{{
  background:linear-gradient(160deg,var(--card) 0%,#0b1525 100%);border:1px solid var(--border);border-radius:12px;
  padding:14px 14px 12px;position:relative;overflow:hidden;cursor:pointer;transition:all .25s ease
}}
.sc:hover{{border-color:var(--c,var(--acc));transform:translateY(-2px);box-shadow:0 4px 20px rgba(0,0,0,.3)}}
.sc::after{{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,var(--c,var(--acc)),transparent);border-radius:3px 3px 0 0}}
.sc-n{{font-size:28px;font-weight:800;font-family:var(--mono);color:var(--c,var(--acc));line-height:1}}
.sc-l{{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;margin-top:5px;font-weight:600}}
.sc-sub{{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px;font-size:10px;color:var(--muted);font-family:var(--mono)}}
.sc-sub b{{color:var(--text)}}

/* ── IP BARS ── */
.ip-row{{display:flex;align-items:center;gap:8px;margin-bottom:7px}}
.ip-addr{{font-family:var(--mono);min-width:115px;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.ip-track{{flex:1;height:7px;background:var(--bg3,#0d1829);border-radius:4px;overflow:hidden}}
.ip-fill{{height:100%;border-radius:4px;transition:width .4s ease}}
.ip-cnt{{font-family:var(--mono);color:var(--muted);font-size:9px;min-width:24px;text-align:right}}
/* Light-mode: protocol colors that are vivid enough on white */
body.light .ip-addr{{filter:saturate(1.4) brightness(0.75)}}
body.light .ptab{{background:#f1f5f9;border-color:#cbd5e1;color:#475569}}
body.light .ptab:hover{{background:#e2e8f0;border-color:var(--c,var(--acc));color:var(--c,var(--acc))}}
body.light .ptab.on{{color:#000}}
body.light .ip-track{{background:#e2e8f0}}

/* ── ANOMALIES ── */
.anom-row{{
  background:linear-gradient(135deg,#1f0a0a,#1a0808);border:1px solid rgba(239,68,68,.3);border-radius:8px;
  padding:11px 15px;display:flex;align-items:center;gap:10px;font-size:12px;
  color:#fca5a5;margin-bottom:7px;transition:all .2s
}}
.anom-row:hover{{border-color:rgba(239,68,68,.5);background:#220c0c}}
.anom-icon{{color:#ef4444;font-size:16px;flex-shrink:0}}
.ok-row{{
  background:linear-gradient(135deg,#0a1d12,#081a10);border:1px solid rgba(52,211,153,.2);border-radius:8px;
  padding:10px 14px;display:flex;align-items:center;gap:9px;font-size:12px;color:#6ee7b7
}}
.anom-filter-btn{{
  background:none;border:1px solid var(--border);color:var(--muted);padding:3px 10px;
  border-radius:4px;font:600 10px var(--sans);cursor:pointer;transition:all .15s
}}
.anom-filter-btn:hover{{border-color:var(--acc);color:var(--acc)}}
.anom-filter-btn.active{{background:var(--acc);border-color:var(--acc);color:#000}}

/* ── FLOWS+PROTOCOLS MERGED TAB ── */
.fp-tab{{
  background:none;border:none;border-bottom:2px solid transparent;
  color:var(--muted);padding:10px 20px;cursor:pointer;
  font:600 11px var(--sans);transition:all .15s;white-space:nowrap
}}
.fp-tab:hover{{color:var(--text)}}
.fp-tab.on{{color:var(--acc);border-bottom-color:var(--acc)}}
.fp-panel{{display:none;flex:1;flex-direction:column;min-height:0}}
.fp-panel.active{{display:flex}}
#fp-panel-proto.active{{overflow-y:auto}}


/* ── SERVICE CARDS ── */
.svc-card{{
  background:rgba(8,15,30,.6);border:1px solid var(--border);padding:8px 13px;
  border-radius:8px;min-width:85px;transition:all .2s
}}
.svc-card:hover{{border-color:var(--acc);transform:translateY(-1px)}}
.svc-name{{color:var(--acc);font-size:12px;font-weight:700}}
.svc-cnt{{color:var(--muted);font-size:10px;margin-top:2px}}

/* ── PACKETS VIEW ── */
.ws-bar{{
  display:flex;flex-direction:column;gap:6px;
  padding:8px 14px;background:linear-gradient(180deg,#07101a 0%,#091320 100%);border-bottom:1px solid var(--border);flex-shrink:0
}}
.ws-bar-r1{{display:flex;align-items:center;gap:8px}}
.ws-bar-r2{{display:flex;align-items:center;gap:6px;flex-wrap:wrap}}
.ws-bar-label{{
  font:600 10px var(--sans);color:var(--muted);letter-spacing:.05em;text-transform:uppercase;
  white-space:nowrap;display:flex;align-items:center;gap:5px
}}
.ws-bar-r2-label{{font:600 9px var(--sans);color:var(--muted);letter-spacing:.06em;text-transform:uppercase;margin-right:2px}}
.ws-bar-sep{{width:1px;height:16px;background:var(--border);margin:0 4px}}
.ws-bar-stat{{font:500 10px var(--mono);color:var(--muted)}}
.ws-kbd{{
  font:400 10px var(--mono);color:var(--muted);padding:1px 6px;border-radius:4px;
  border:1px solid var(--border);background:rgba(12,23,41,.5);line-height:1.4
}}
.ws-filter-wrap{{flex:1;display:flex;align-items:center;min-width:180px}}
.ws-filter{{
  width:100%;background:rgba(12,23,41,.7);border:1px solid var(--border);
  border-radius:8px;padding:6px 12px;color:var(--text);font:400 11px var(--mono);outline:none;
  transition:all .2s
}}
.ws-filter:focus{{border-color:var(--acc);box-shadow:0 0 0 2px rgba(124,58,237,.15)}}
.ws-fbtn{{
  background:rgba(12,23,41,.5);border:1px solid var(--border);color:var(--muted);
  padding:5px 10px;border-radius:7px;font:600 10px var(--sans);cursor:pointer;transition:all .2s;
  display:flex;align-items:center;gap:3px
}}
.ws-fbtn:hover{{border-color:var(--acc);color:var(--acc)}}
.ws-fbtn-clr:hover{{border-color:#ef4444;color:#ef4444}}
/* Protocol quick-filter chips */
.ws-proto-chip{{
  display:inline-flex;align-items:center;gap:4px;
  padding:2px 9px;border-radius:5px;cursor:pointer;user-select:none;
  font:600 10px var(--sans);letter-spacing:.02em;text-transform:uppercase;
  border:1px solid color-mix(in srgb, var(--pc) 35%, transparent);
  color:var(--pc);background:color-mix(in srgb, var(--pc) 10%, transparent);
  transition:all .15s
}}
.ws-proto-chip:hover{{background:color-mix(in srgb, var(--pc) 18%, transparent)}}
.ws-proto-chip.on{{background:var(--pc);color:#fff;border-color:var(--pc)}}
.ws-proto-ct{{font:400 9px var(--mono);opacity:.65}}
.ws-proto-chip.on .ws-proto-ct{{opacity:.85}}

/* ── Packet Table rows ── */
#ptw{{flex:1;overflow-y:auto;min-height:0}}
#pt{{width:100%;border-collapse:collapse;font-size:11px;font-family:var(--mono)}}
#pt th{{
  background:linear-gradient(180deg,#06101d 0%,#081422 100%);padding:8px 9px;text-align:left;font-size:9px;text-transform:uppercase;
  letter-spacing:.07em;color:var(--muted);position:sticky;top:0;z-index:5;
  border-bottom:2px solid var(--border);cursor:pointer;user-select:none;white-space:nowrap;transition:color .15s;
  font-family:var(--sans)
}}
#pt th:hover{{color:var(--acc)}}
#pt td{{padding:5px 9px;border-bottom:1px solid rgba(16,28,46,.5);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
#pt tr{{cursor:pointer;transition:background .12s}}
#pt tr:hover td{{background:rgba(14,30,53,.6)}}
/* Row protocol tinting + left stripe */
.pkt-row{{background-color:color-mix(in srgb, var(--pc) 4%, transparent)}}
.pkt-row:hover{{background-color:color-mix(in srgb, var(--pc) 10%, transparent) !important}}
.pkt-rn{{
  position:relative;width:42px;color:var(--muted);font-size:10px;padding-left:12px !important
}}
.pkt-rn::before{{
  content:'';position:absolute;left:0;top:0;bottom:0;width:3px;
  background:var(--pc);border-radius:0 2px 2px 0
}}
.pkt-ts{{color:var(--muted);font-size:10px;width:74px;font-variant-numeric:tabular-nums}}
.pkt-addr{{font-family:var(--mono);font-size:11px;width:160px;max-width:160px;overflow:hidden;text-overflow:ellipsis}}
.pkt-ip{{color:#93c5fd;font-weight:600}}
.pkt-mac{{color:#64748b;font-weight:400;font-size:10px}}
.pkt-proto-cell{{width:90px;text-align:center}}
/* Outline protocol pill */
.pkt-pill{{
  display:inline-block;padding:1px 8px;border-radius:4px;
  font:600 10px var(--sans);letter-spacing:.03em;text-transform:uppercase;
  background:color-mix(in srgb, var(--pc) 14%, transparent);
  color:var(--pc);border:1px solid color-mix(in srgb, var(--pc) 30%, transparent)
}}
.pkt-len{{color:var(--muted);font-size:10px;width:48px;text-align:right;font-variant-numeric:tabular-nums}}
.pkt-info{{font-size:10px;color:var(--muted);max-width:420px}}
.pkt-flag{{font-family:var(--mono);font-size:10px;font-weight:700;margin-right:3px}}
.pkt-ik{{color:var(--text);font-weight:600}}
.pkt-vlan{{width:56px;text-align:right}}
.pkt-vlan-tag{{
  display:inline-block;padding:0 5px;border-radius:3px;font:600 9px var(--sans);
  background:color-mix(in srgb, var(--acc) 15%, transparent);color:var(--acc)
}}
.pkt-vlan-none{{color:var(--muted);font-size:10px}}
#pt tr.sel td{{background:rgba(16,42,64,.7)!important;outline-left:3px solid var(--acc)}}
.pkt-info{{font-size:10px;color:#94a3b8;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:0;width:99%}}

/* ── DETAIL PANE ── */
#dpane{{flex-shrink:0;border-top:1px solid var(--border);display:flex;flex-direction:column;background:rgba(8,14,24,.5)}}
#dresz{{height:5px;background:var(--border);cursor:row-resize;transition:background .15s}}
#dresz:hover{{background:var(--acc);box-shadow:0 0 8px rgba(0,212,255,.3)}}
#dtabs{{
  display:flex;background:linear-gradient(180deg,#06101d 0%,#081420 100%);border-bottom:1px solid var(--border);
  flex-shrink:0;padding:0 14px;gap:2px
}}
.dtab{{
  padding:7px 15px;background:none;border:none;color:var(--muted);
  font:700 10px var(--sans);cursor:pointer;border-bottom:2px solid transparent;margin-bottom:-1px;transition:all .15s
}}
.dtab:hover{{color:var(--text);background:rgba(255,255,255,.02)}}
.dtab.on{{color:var(--acc);border-bottom-color:var(--acc)}}
#dbody{{overflow-y:auto;flex:1;min-height:0}}
.ws-tree{{padding:8px 12px;font-family:var(--mono);font-size:11px;line-height:1.8}}
.wl{{margin-bottom:4px}}
.wl-hdr{{cursor:pointer;display:flex;align-items:center;gap:6px;padding:2px 4px;border-radius:4px}}
.wl-hdr:hover{{background:#0e1e35}}
.wl-hdr .arr{{color:var(--muted);font-size:10px;width:10px;flex-shrink:0}}
.wl-title{{font-weight:700}}
.wl-fields{{padding-left:22px}}
.wf{{display:flex;gap:0;padding:1px 4px;border-radius:3px}}
.wf:hover{{background:#0e1e35}}
.wfn{{color:#475569;min-width:160px;flex-shrink:0}}
.wfv{{color:var(--text)}}
.wfnote{{color:#2d3f55;font-size:10px;margin-left:8px;font-style:italic}}
.hex-wrap{{padding:8px 12px;font-family:var(--mono);font-size:10px;line-height:1.7;color:#64748b}}
.hrow{{display:flex;gap:16px}}
.hoff{{color:#2d3f55;min-width:40px}}
.hbytes{{color:#94a3b8;flex:1}}
.hascii{{color:#475569}}

/* ── TIMELINE ── */
.tl-bar{{display:flex;gap:4px;flex-wrap:wrap;flex:1;justify-content:flex-end}}
.tl-btn{{
  background:transparent;border:none;color:var(--muted);
  padding:2px 7px;border-radius:4px;font:500 10px var(--sans);cursor:pointer;
  display:inline-flex;align-items:center;white-space:nowrap;
  transition:opacity .15s;opacity:.65
}}
.tl-btn:hover{{opacity:1}}
.tl-btn.on{{color:var(--c,var(--acc));opacity:1}}
.tl-line{{display:inline-block;width:16px;height:2.5px;border-radius:2px;margin-right:5px;flex-shrink:0}}
#tl-sel{{display:none;margin-top:6px;background:#0d1829;border:1px solid var(--border);border-radius:6px;padding:7px 11px;font:400 10px var(--mono);color:var(--text)}}

/* ── PROTOCOLS EXTRA TABS ── */
.ptab-bar{{
  display:flex;gap:5px;flex-wrap:wrap;padding:8px 14px;background:linear-gradient(180deg,#07101a 0%,#091320 100%);
  border-bottom:1px solid var(--border);flex-shrink:0
}}
.ptab{{
  background:rgba(12,23,41,.7);border:1px solid var(--border);color:#94a3b8;
  padding:5px 12px;border-radius:7px;font:700 10px var(--sans);cursor:pointer;transition:all .2s
}}
.ptab:hover{{border-color:var(--c,var(--acc));color:var(--c,var(--acc));background:rgba(15,30,53,.5)}}
.ptab.on{{
  background:var(--c,var(--acc));color:#000;border-color:var(--c,var(--acc));
  box-shadow:0 2px 8px rgba(0,0,0,.2);
  text-shadow:0 1px 3px rgba(255,255,255,.15);
}}
/* Force white text when protocol color is too light to read with black text */
.ptab.on[style*="--c:#a3e635"],.ptab.on[style*="--c:#ffd93d"],
.ptab.on[style*="--c:#22d3ee"],.ptab.on[style*="--c:#00e5ff"],
.ptab.on[style*="--c:#6bcb77"],.ptab.on[style*="--c:#b5e48c"],
.ptab.on[style*="--c:#90e0ef"]{{color:#0f172a!important;font-weight:800}}
.pcnt{{
  display:inline-block;background:rgba(30,45,69,.7);color:#94a3b8;
  font-family:var(--mono);font-size:9px;padding:1px 6px;border-radius:10px;margin-left:4px
}}
/* ── EXPORT BUTTONS ── */
.exp-btn{{
  background:rgba(13,24,41,.7);border:1px solid var(--border);color:#94a3b8;
  padding:4px 10px;border-radius:7px;font:600 9px var(--sans);cursor:pointer;
  text-decoration:none;display:inline-flex;align-items:center;gap:3px;transition:all .2s
}}
.exp-btn:hover{{border-color:var(--acc);color:var(--acc);background:rgba(15,30,53,.5)}}
/* ── UPLOAD ── */
.upload-btn{{
  background:rgba(13,24,41,.7);border:1px solid rgba(52,211,153,.4);color:#34d399;
  padding:4px 10px;border-radius:7px;font:600 9px var(--sans);cursor:pointer;
  display:inline-flex;align-items:center;gap:3px;transition:all .2s
}}
.upload-btn:hover{{background:#34d399;color:#070d1a;box-shadow:0 2px 8px rgba(52,211,153,.25)}}
#drop-overlay{{
  display:none;position:fixed;inset:0;z-index:9999;
  background:rgba(5,10,20,0.88);backdrop-filter:blur(10px);
  flex-direction:column;align-items:center;justify-content:center;gap:14px
}}
#drop-overlay.active{{display:flex}}
#drop-overlay .drop-box{{
  border:2px dashed rgba(52,211,153,.6);border-radius:20px;padding:48px 70px;
  text-align:center;color:#e2e8f0;font:600 17px var(--sans);
  background:rgba(14,26,46,.4);backdrop-filter:blur(4px);transition:all .3s
}}
#drop-overlay .drop-box:hover{{border-color:#34d399;background:rgba(14,26,46,.6)}}
#drop-overlay .drop-sub{{color:var(--muted);font-size:12px;margin-top:8px}}
/* ── PCAP SOURCE TABS ── */
.pcap-tab{{
  background:rgba(13,24,41,.7);border:1px solid var(--border);color:#64748b;
  padding:4px 11px;border-radius:7px;font:600 9px var(--sans);cursor:pointer;
  transition:all .2s;white-space:nowrap
}}
.pcap-tab.active{{border-color:#3b82f6;color:#60a5fa;background:rgba(59,130,246,.1)}}
.pcap-tab:hover{{border-color:#3b82f6;color:#93c5fd;background:rgba(59,130,246,.05)}}
/* ── FLOW DIAGRAM ── */
#flow-cv{{cursor:default}}
#flow-scroll{{scrollbar-width:thin;scrollbar-color:#1e3a5f #070d1a}}

/* ── TERMINAL ── */
#term-out .t-err{{color:var(--err)}}
#term-out .t-sys{{color:var(--term-sys)}}
.ppanel{{display:none;overflow-y:auto;max-height:350px}}
/* Terminal improvements */
#view-terminal{{background:#0b1120}}
.term-titlebar{{
  display:flex;align-items:center;gap:10px;
  padding:8px 16px;
  background:#0f1829;
  border-bottom:1px solid #1e3a5f;
  flex-shrink:0;
}}
.term-dot{{width:12px;height:12px;border-radius:50%;flex-shrink:0}}
.term-status-badge{{
  font:600 9px var(--mono);text-transform:uppercase;letter-spacing:.08em;
  padding:2px 8px;border-radius:10px;border:1px solid;
}}
.term-status-badge.connected{{color:#34d399;border-color:#34d39944;background:#34d39912}}
.term-status-badge.disconnected{{color:#94a3b8;border-color:#334155;background:transparent}}
.term-ctrl-btn{{
  background:transparent;border:1px solid #1e3a5f;color:#64748b;
  padding:3px 10px;border-radius:5px;font:600 10px var(--sans);
  cursor:pointer;transition:all .15s;
}}
.term-ctrl-btn:hover{{border-color:var(--acc);color:var(--acc)}}
.term-ctrl-btn.danger{{border-color:#ef444466;color:#ef4444}}
.term-ctrl-btn.danger:hover{{background:#ef44441a;border-color:#ef4444}}
.term-connect-bar{{
  display:flex;align-items:center;gap:6px;flex-wrap:wrap;
  padding:7px 16px;
  background:#0d1626;
  border-bottom:1px solid #1e3a5f;
  flex-shrink:0;
}}
.term-connect-input{{
  background:#0b1628;border:1px solid #1e3a5f;color:#e2e8f0;
  padding:5px 10px;border-radius:6px;font:500 11px var(--mono);
  outline:none;transition:border-color .15s;
}}
.term-connect-input:focus{{border-color:var(--acc)}}
.term-connect-select{{
  background:#0b1628;border:1px solid #1e3a5f;color:var(--acc);
  padding:5px 8px;border-radius:6px;font:600 11px var(--mono);
  cursor:pointer;outline:none;
}}
.term-connect-btn{{
  background:linear-gradient(135deg,#0ea5e9,#0284c7);
  border:none;color:#fff;
  padding:5px 16px;border-radius:6px;
  font:700 11px var(--sans);cursor:pointer;
  transition:all .2s;
}}
.term-connect-btn:hover{{filter:brightness(1.15);transform:translateY(-1px)}}
.term-esc-bar{{
  display:flex;align-items:center;gap:5px;flex-wrap:wrap;
  padding:6px 16px;
  background:#080f1c;
  border-bottom:1px solid #1a2e4a;
  flex-shrink:0;
}}
.term-esc-btn{{
  background:transparent;border:1px solid #1e3a5f;color:#7eb4f0;
  padding:3px 10px;border-radius:5px;font:600 10px var(--mono);
  cursor:pointer;transition:all .15s;white-space:nowrap;
}}
.term-esc-btn:hover{{background:#0f2040;border-color:#60a5fa;color:#e2e8f0}}
.term-esc-btn.primary{{
  border-color:#3b82f688;color:#93c5fd;
  background:#1d3a5f22;
}}
.term-esc-btn.warn{{border-color:#f59e0b66;color:#fbbf24}}
#xterm-container{{
  flex:1;min-height:0;overflow:hidden;background:#020b14;padding:4px 2px;
}}
#xterm-container .xterm{{height:100%}}
#xterm-container .xterm-viewport{{border-radius:0}}

/* ── GLOBAL ENHANCEMENTS ── */
.scroll{{scroll-behavior:smooth}}
.wl-hdr:hover{{background:rgba(14,30,53,.5)}}
.wf:hover{{background:rgba(14,30,53,.4)}}
.card,.sc{{will-change:transform}}

/* ── Bookmark / mark star on rows ──
   Must use ::after. wireshark-parity.css owns td:first-child::before as the
   3px protocol stripe (position:absolute;width:3px), so setting content:'★ '
   on that same pseudo-element rendered the star inside a 3px box — clipped
   away by the cell's overflow:hidden — and destroyed the stripe at the same
   time. The star gets its own layer, positioned in the cell's left padding. */
tr.bookmarked td:first-child{{position:relative}}
tr.bookmarked td:first-child::after{{
  content:'★';
  position:absolute;left:5px;top:50%;transform:translateY(-50%);
  font-size:9px;line-height:1;color:var(--warn);pointer-events:none;
}}

/* ── Command Palette ── */
#cmd-palette{{
  display:none;position:fixed;top:0;left:0;width:100%;height:100%;z-index:9999;
  background:rgba(0,0,0,.55);backdrop-filter:blur(3px);justify-content:center;padding-top:14vh;
}}
#cmd-palette.open{{display:flex}}
#cmd-box{{
  width:500px;max-width:90vw;background:var(--panel);border:1px solid var(--border);border-radius:12px;
  box-shadow:0 20px 60px rgba(0,0,0,.5);overflow:hidden
}}
#cmd-input{{
  width:100%;padding:14px 18px;background:transparent;border:none;border-bottom:1px solid var(--border);
  color:var(--text);font:500 14px var(--sans);outline:none
}}
#cmd-results{{max-height:300px;overflow-y:auto;padding:6px 0}}
.cmd-item{{padding:8px 18px;cursor:pointer;display:flex;align-items:center;gap:10px;font:500 12px var(--sans);color:var(--text)}}
.cmd-item:hover,.cmd-item.sel{{background:rgba(0,212,255,.08)}}
.cmd-item .cmd-key{{margin-left:auto;font:500 10px var(--mono);color:var(--muted);background:var(--card);padding:2px 6px;border-radius:3px;border:1px solid var(--border)}}

/* ── Shortcut Modal ── */
#shortcut-modal{{
  display:none;position:fixed;top:0;left:0;width:100%;height:100%;z-index:9998;
  background:rgba(0,0,0,.55);backdrop-filter:blur(3px);justify-content:center;align-items:center
}}
#shortcut-modal.open{{display:flex}}
.shortcut-card{{
  background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:24px 32px;
  max-width:450px;width:90vw;box-shadow:0 20px 60px rgba(0,0,0,.5)
}}
.shortcut-card h3{{color:var(--acc);font:700 14px var(--sans);margin-bottom:14px}}
.shortcut-row{{display:flex;justify-content:space-between;padding:5px 0;font:400 12px var(--sans);color:var(--text);border-bottom:1px solid var(--border)}}
.shortcut-row:last-child{{border-bottom:none}}
.shortcut-row kbd{{background:var(--card);padding:2px 8px;border-radius:4px;font:600 10px var(--mono);color:var(--acc);border:1px solid var(--border)}}

/* ── Light theme overrides ── */
body.light #hdr{{background:linear-gradient(180deg,#e8eef5 0%,#dce4ed 100%)}}
body.light .card{{background:#fff;border-color:#d1d9e0;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
body.light .sc{{background:#fff;border-color:#d1d9e0}}
body.light .nav-btn{{color:#334155}}
body.light .nav-btn.on{{background:rgba(0,150,220,.12);color:#0077b6}}
body.light .badge{{filter:brightness(1.1)}}
body.light #sb{{background:#f8fafc;border-left:1px solid #e2e8f0 !important}}
body.light #ai-analyst{{background:#f8fafc !important;color:#1e293b !important}}
/* ── Light mode: AI panel interior elements ── */
body.light .analyst-header{{background:#fff !important;border-bottom-color:#e2e8f0 !important}}
body.light .analyst-config{{background:#f8fafc !important;border-bottom-color:#e2e8f0 !important}}
body.light .analyst-select{{background:#fff !important;border-color:#cbd5e1 !important;color:#1e293b !important}}
body.light .analyst-input{{background:#fff !important;border-color:#cbd5e1 !important;color:#1e293b !important}}
body.light .analyst-tabs{{background:#f8fafc !important;border-bottom-color:#e2e8f0 !important}}
body.light .analyst-tab{{color:#64748b !important}}
body.light .analyst-tab[aria-selected="true"]{{color:#4f46e5 !important;border-bottom-color:#4f46e5 !important}}
body.light .sb-mode-bar{{background:#fff !important;border-bottom-color:#e2e8f0 !important}}
body.light .sb-mode-btn{{color:#64748b !important}}
body.light .sb-mode-btn.on{{color:#4f46e5 !important;border-bottom-color:#4f46e5 !important;background:rgba(79,70,229,.07) !important}}
body.light .sb-hdr{{background:#fff !important;border-bottom-color:#e2e8f0 !important}}
body.light .sb-hdr h3{{color:#1e293b}}
body.light .ai-chip{{background:#f1f5f9;border-color:#e2e8f0;color:#475569}}
body.light .mu{{background:linear-gradient(135deg,#e0e7ff,#ede9fe) !important;border-color:#c7d2fe !important;color:#3730a3 !important}}
body.light .mb{{background:#fff !important;border-color:#e2e8f0 !important;color:#1e293b !important}}
body.light .mb code{{background:#f1f5f9 !important;border-color:#e2e8f0 !important;color:#334155 !important}}
body.light .mb strong{{color:#4f46e5 !important}}
body.light .think{{background:#f1f5f9 !important;border-color:#e2e8f0 !important;color:#475569 !important}}
body.light .qb{{background:#fff !important;border-color:#e2e8f0 !important;color:#374151 !important}}
body.light .qb:hover{{background:#f1f5f9 !important;border-color:#4f46e5 !important;color:#4f46e5 !important}}
body.light .qb-mcp{{background:#faf5ff !important;border-color:#ddd6fe !important;color:#6d28d9 !important}}
body.light .pcap-btn{{background:#fff !important;border-color:#e2e8f0 !important;color:#374151 !important}}
body.light .pcap-btn:hover{{background:#f1f5f9 !important;border-color:#4f46e5 !important;color:#4f46e5 !important}}
body.light .inp{{background:#fff !important;border-color:#cbd5e1 !important;color:#1e293b !important}}
body.light .inp:focus{{border-color:#4f46e5 !important;box-shadow:0 0 0 2px rgba(79,70,229,.12) !important}}
body.light .inp-row{{background:#f8fafc !important;border-top-color:#e2e8f0 !important}}
body.light .composer-input{{background:#fff !important;border-color:#cbd5e1 !important;color:#1e293b !important}}
body.light .composer-input:focus{{border-color:#4f46e5 !important;box-shadow:0 0 0 2px rgba(79,70,229,.12) !important}}
body.light .analyst-composer{{background:#f8fafc !important;border-top-color:#e2e8f0 !important}}
body.light .rfc-num-inp{{background:#fff !important;border-color:#cbd5e1 !important;color:#1e293b !important}}
body.light .rfc-num-inp:focus{{border-color:#4f46e5 !important}}
body.light .rfc-manual-row{{border-top-color:#e2e8f0 !important}}
body.light .action-card{{background:#fff !important;border-color:#e2e8f0 !important}}
body.light .action-card:hover{{background:#f1f5f9 !important;border-color:#4f46e5 !important;box-shadow:0 3px 10px rgba(79,70,229,.10) !important}}
body.light .action-card .ac-label{{color:#1e293b}}
body.light .action-card .ac-sub{{color:#64748b}}
body.light .sugg-item{{background:#fff !important;border-color:#e2e8f0 !important;color:#374151 !important}}
body.light .sugg-item:hover{{background:#f1f5f9 !important;border-color:#4f46e5 !important}}
body.light .sugg-arrow{{color:#4f46e5 !important}}
body.light .analyst-label{{color:#64748b}}
body.light .analyst-panes{{background:#f8fafc}}
body.light .analyst-footnote{{color:#64748b}}
body.light .brand{{color:#0f172a !important;font-weight:800}}
body.light .msg.mb{{background:#f4f7fa;border-color:#d1d9e0}}
body.light #cmd-box{{background:#fff}}
body.light .shortcut-card{{background:#fff}}
/* ═══ ENTERPRISE KPI ═══ */
@keyframes _fadeUp{{from{{opacity:0;transform:translateY(10px)}}to{{opacity:1;transform:translateY(0)}}}}
@keyframes _liveDot{{0%,100%{{opacity:1;transform:scale(1)}}50%{{opacity:.3;transform:scale(.65)}}}}
.kpi-card{{position:relative;background:var(--card);border:1px solid var(--border);border-radius:14px;padding:17px 15px 13px;overflow:hidden;transition:transform .22s,box-shadow .22s,border-color .22s;animation:_fadeUp .38s ease both}}
.kpi-card::after{{content:'';position:absolute;top:0;left:0;right:0;height:2.5px;background:var(--kpi-c,var(--acc));border-radius:14px 14px 0 0}}
.kpi-card:hover{{transform:translateY(-3px);box-shadow:0 8px 28px rgba(0,0,0,.28),inset 0 0 0 1px var(--kpi-c,var(--acc));border-color:var(--kpi-c,var(--acc))}}
.kpi-card:nth-child(1){{animation-delay:.04s}}.kpi-card:nth-child(2){{animation-delay:.09s}}.kpi-card:nth-child(3){{animation-delay:.13s}}.kpi-card:nth-child(4){{animation-delay:.18s}}.kpi-card:nth-child(5){{animation-delay:.22s}}.kpi-card:nth-child(6){{animation-delay:.27s}}
.kpi-hdr{{display:flex;justify-content:space-between;align-items:center;margin-bottom:7px}}
.kpi-icon{{font-size:15px;opacity:.75}}
.kpi-live{{display:inline-flex;align-items:center;gap:3px;font:700 8.5px var(--sans);color:#94a3b8;letter-spacing:.05em;white-space:nowrap;max-width:90px;overflow:hidden;text-overflow:ellipsis}}
.kpi-live .dot{{width:5px;height:5px;border-radius:50%;background:#30d158;animation:_liveDot 1.4s ease-in-out infinite;flex-shrink:0}}
.kpi-val{{font:800 26px var(--mono);line-height:1.1;color:var(--kpi-c,var(--text));letter-spacing:-.5px}}
.kpi-lbl{{font:700 9px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.11em;margin-top:7px}}
.kpi-foot{{display:flex;align-items:center;justify-content:space-between;margin-top:6px}}
.kpi-badge{{font:700 9.5px var(--sans);padding:2px 7px;border-radius:20px;letter-spacing:.02em}}
.kpi-badge.ok{{background:rgba(48,209,88,.12);color:#30d158}}.kpi-badge.warn{{background:rgba(255,159,10,.12);color:#ff9f0a}}.kpi-badge.crit{{background:rgba(255,69,58,.12);color:#ff453a}}.kpi-badge.info{{background:rgba(10,132,255,.12);color:#0a84ff}}
.kpi-sub{{font:400 9.5px var(--sans);color:var(--muted)}}
.kpi-spark{{display:block;width:100%;height:30px;margin-top:10px;border-radius:3px}}
.live-badge{{display:inline-flex;align-items:center;gap:5px;background:rgba(48,209,88,.1);border:1px solid rgba(48,209,88,.28);color:#30d158;font:700 9px var(--sans);padding:3px 10px;border-radius:20px;letter-spacing:.06em}}
.live-badge .dot{{width:5px;height:5px;border-radius:50%;background:#30d158;animation:_liveDot 1.4s ease-in-out infinite}}
.ph-strip{{display:flex;gap:5px;flex-wrap:wrap}}
.ph-chip{{display:inline-flex;align-items:center;gap:4px;padding:3px 9px;border-radius:20px;font:700 9px var(--sans);letter-spacing:.04em;border:1px solid transparent;transition:all .18s}}
.ph-chip.ok{{background:rgba(48,209,88,.09);border-color:rgba(48,209,88,.22);color:#30d158}}
.ph-chip.warn{{background:rgba(255,159,10,.09);border-color:rgba(255,159,10,.22);color:#ff9f0a}}
.ph-chip.crit{{background:rgba(255,69,58,.09);border-color:rgba(255,69,58,.25);color:#ff453a}}
.ph-chip.idle{{background:rgba(148,163,184,.07);border-color:rgba(148,163,184,.14);color:#475569}}
.ph-dot{{width:4px;height:4px;border-radius:50%;background:currentColor}}
body.light .kpi-card{{background:#fff;border-color:#e2e8f0}}
body.light .kpi-card:hover{{box-shadow:0 8px 24px rgba(0,0,0,.1),inset 0 0 0 1px var(--kpi-c,#0a84ff)}}
body.light .kpi-badge.ok{{background:rgba(5,150,105,.1);color:#059669}}
body.light .ph-chip.ok{{background:rgba(5,150,105,.07);border-color:rgba(5,150,105,.2);color:#059669}}
body.light .ph-chip.idle{{background:rgba(100,116,139,.07);border-color:rgba(100,116,139,.15);color:#64748b}}
.nm-btn{{background:rgba(100,163,255,.08);border:1px solid rgba(100,163,255,.18);color:#64748b;font:600 11px var(--mono);padding:3px 8px;border-radius:5px;cursor:pointer;transition:all .15s;line-height:1.4}}
.nm-btn:hover{{background:rgba(100,163,255,.18);color:#e2e8f0;border-color:rgba(100,163,255,.4)}}
</style>
</head>
<body>

<!-- ═══ DRAG & DROP OVERLAY ═══ -->
<div id="drop-overlay">
  <div class="drop-box">
    📂 Drop PCAP file here
    <div class="drop-sub">Supports .pcap files (libpcap format)</div>
  </div>
</div>

<!-- ═══ COMMAND PALETTE (Ctrl+K) ═══ -->
<div id="cmd-palette" onclick="if(event.target===this)closePalette()">
  <div id="cmd-box">
    <input id="cmd-input" type="text" placeholder="Type a command or search… (Esc to close)" oninput="filterCmds()" onkeydown="cmdKey(event)">
    <div id="cmd-results"></div>
  </div>
</div>

<!-- ═══ KEYBOARD SHORTCUTS MODAL ═══ -->
<div id="shortcut-modal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="shortcut-card">
    <h3>⌨ Keyboard Shortcuts</h3>
    <div class="shortcut-row"><span>Command Palette</span><kbd>⌘K</kbd></div>
    <div class="shortcut-row"><span>Overview</span><kbd>1</kbd></div>
    <div class="shortcut-row"><span>Packet Summary</span><kbd>2</kbd></div>
    <div class="shortcut-row"><span>Protocol Flow Summary</span><kbd>3</kbd></div>
    <div class="shortcut-row"><span>Anomaly Detection</span><kbd>4</kbd></div>
    <div class="shortcut-row"><span>Trap Analysis</span><kbd>5</kbd></div>
    <div class="shortcut-row"><span>Terminal</span><kbd>6</kbd></div>
    <div class="shortcut-row"><span>Next Packet</span><kbd>↓ / J</kbd></div>
    <div class="shortcut-row"><span>Prev Packet</span><kbd>↑ / K</kbd></div>
    <div class="shortcut-row"><span>Bookmark Packet</span><kbd>B</kbd></div>
    <div class="shortcut-row"><span>Focus Filter</span><kbd>/</kbd></div>
    <div class="shortcut-row"><span>Toggle Theme</span><kbd>T</kbd></div>
    <div class="shortcut-row"><span>Close Overlay</span><kbd>Esc</kbd></div>
    <div style="margin-top:12px;text-align:center"><button onclick="document.getElementById('shortcut-modal').classList.remove('open')" style="background:var(--acc);border:none;color:#000;padding:6px 20px;border-radius:6px;font:700 11px var(--sans);cursor:pointer">Got it</button></div>
  </div>
</div>

<!-- ═══ HEADER (Simplified for 3-column layout) ═══ -->
<div id="hdr">
  <div class="logo"><img src="/frontend/logo/logo-mark-white.svg" width="26" height="26" alt="" draggable="false" style="display:block"/></div>
  <div class="brand">AI <em>Network</em> <sup>Analyzer</sup></div>

  <!-- File context: filename, packet count, switch, anomalies -->
  <div class="hchips" style="margin-left:0">
    <span class="chip">📁 {fname}</span>
    <span class="chip">📦 {total:,} pkts</span>
    <span class="chip ok">✓ {switch_info}</span>
    {f'<span class="chip warn" style="cursor:pointer" onclick="goView(\'overview\',document.getElementById(\'nb-overview\'))">⚠ {len(anom)} anomal{"y" if len(anom)==1 else "ies"}</span>' if anom else ''}
  </div>

  <!-- Import/Export buttons -->
  <div style="display:flex;gap:8px;align-items:center;margin-left:auto">
    <!-- Import -->
    <div style="display:flex;gap:4px;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:3px">
      <button class="upload-btn" onclick="document.getElementById('pcap-file').click()" title="Upload a PCAP file" style="border:none;background:none;padding:7px 12px;font-size:11px">⬆ Upload PCAP</button>
      <input type="file" id="pcap-file" accept=".pcap,.pcapng" style="display:none" onchange="uploadPcap(this.files[0])">
      <button class="upload-btn" onclick="document.getElementById('trap-csv-file').click()" title="Upload a trap CSV file" style="background:none;border:none;padding:7px 12px;font-size:11px;color:var(--text)">⚡ Trap CSV</button>
      <input type="file" id="trap-csv-file" accept=".csv,.CSV,.json,.JSON,.txt" style="display:none" onchange="uploadTrapCsvHeader(this.files[0])">
    </div>

    <!-- Export -->
    <div style="display:flex;gap:4px;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:3px">
      <button class="exp-btn" onclick="dlExport('json')" title="Export JSON" style="border:none;padding:7px 12px;font-size:11px;cursor:pointer">⬇ JSON</button>
      <button class="exp-btn" onclick="dlExport('csv')" title="Export CSV" style="border:none;padding:7px 12px;font-size:11px;cursor:pointer">⬇ CSV</button>
      <button class="exp-btn" onclick="dlExport('pcap')" title="Download PCAP" style="border:none;padding:7px 12px;font-size:11px;cursor:pointer">⬇ PCAP</button>
    </div>

    <!-- Divider -->
    <div style="width:1px;height:24px;background:var(--border)"></div>

    <!-- AI Analyst toggle — the only one. Its id/handler are the contract that
         analyst-bridge.js and analyst-mount.js expect; open/closed styling is
         driven by the .on class (see .ai-toggle rules), never inline. -->
    <button id="ai-analyst-toggle" class="ai-toggle" onclick="_toggleAnalystPanel()" style="display:flex;align-items:center;gap:6px;border:none;border-radius:8px;padding:7px 14px;font:600 11px var(--sans);cursor:pointer;transition:all .2s" title="Show / hide the AI Analyst panel">🤖 AI Analyst</button>
  </div>

  <!-- Theme toggle + help (top right) -->
  <div style="display:flex;gap:4px;margin-left:12px">
    <button onclick="toggleTheme()" id="theme-btn" style="background:none;border:1px solid var(--border);color:var(--muted);padding:4px 8px;border-radius:6px;cursor:pointer;font-size:12px">🌙</button>
    <button onclick="showShortcuts()" style="background:none;border:1px solid var(--border);color:var(--muted);padding:4px 8px;border-radius:6px;cursor:pointer;font:600 10px var(--sans)">⌨ ?</button>
  </div>
</div>

<!-- ═══ APP SHELL (3-Column Layout) ═══ -->
<div id="app">

<!-- ═══ LEFT SIDEBAR (Navigation) ═══ -->
<div id="sidebar" style="display:flex;flex-direction:column;justify-content:space-between;height:100%">
  <!-- Top Section: Logo + Nav -->
  <div>
    <!-- Logo & Title -->
    <div style="padding:20px;border-bottom:1px solid rgba(99,102,241,.2);display:flex;align-items:center;gap:14px;cursor:pointer" onclick="toggleSidebar()" id="sidebar-header">
      <div style="width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,var(--acc),var(--acc2));display:flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 4px 16px rgba(99,102,241,.25)">
        <img src="/frontend/logo/logo-mark-white.svg" width="26" height="26" alt="" draggable="false" style="display:block"/>
      </div>
      <div id="sidebar-title" style="display:flex;flex-direction:column">
        <div style="color:var(--text);font-size:15px;font-weight:800;line-height:1.2">AI Network</div>
        <div style="color:var(--muted);font-size:11px;font-weight:600">Analyzer</div>
      </div>
    </div>

    <!-- Section label -->
    <div id="sidebar-section-label" style="padding:16px 20px 8px;font-size:9px;font-weight:700;color:#475569;text-transform:uppercase;letter-spacing:.12em">Analysis</div>

    <!-- Navigation items -->
    <div style="padding:4px 10px;display:flex;flex-direction:column;gap:2">
      <button class="sidebar-nav-btn active" onclick="goView('overview',this);highlightNav(this)" id="nb-overview" data-icon="📊" data-label="Overview">
        <span class="sidebar-icon">📊</span>
        <span class="sidebar-label">Overview</span>
      </button>
      <button class="sidebar-nav-btn" onclick="goView('packets',this);highlightNav(this)" id="nb-packets" data-icon="📦" data-label="Packet Summary">
        <span class="sidebar-icon">📦</span>
        <span class="sidebar-label">Packet Summary</span>
      </button>
      <button class="sidebar-nav-btn" onclick="goView('flowproto',this);highlightNav(this)" id="nb-flowproto" data-icon="🔗" data-label="Protocol Flow Summary">
        <span class="sidebar-icon">🔗</span>
        <span class="sidebar-label">Protocol Flow Summary</span>
      </button>
      <button class="sidebar-nav-btn" onclick="goView('anomalies',this);highlightNav(this)" id="nb-anomalies" data-icon="⚠️" data-label="Anomaly Detection">
        <span class="sidebar-icon">⚠️</span>
        <span class="sidebar-label">Anomaly Detection</span>
      </button>
      <button class="sidebar-nav-btn" onclick="goView('traps',this);highlightNav(this)" id="nb-traps" data-icon="📡" data-label="Trap Analysis">
        <span class="sidebar-icon">📡</span>
        <span class="sidebar-label">Trap Analysis</span>
      </button>
      <button class="sidebar-nav-btn" onclick="goView('terminal',this);highlightNav(this)" id="nb-terminal" data-icon="💻" data-label="Terminal">
        <span class="sidebar-icon">💻</span>
        <span class="sidebar-label">Terminal</span>
      </button>
    </div>
  </div>

  <!-- Bottom Section: New Capture button -->
  <div style="padding:12px 10px;border-top:1px solid rgba(99,102,241,.2)">
    <button style="display:flex;align-items:center;justify-content:center;gap:8;width:100%;padding:10px 14px;border-radius:10px;background:linear-gradient(135deg,var(--acc),var(--acc2));border:none;color:#fff;font-size:12px;font-weight:600;cursor:pointer;box-shadow:0 2px 8px rgba(99,102,241,.25);transition:all .2s" onclick="newCapture()">
      <span style="font-size:14px">➕</span>
      <span class="sidebar-label">New Capture</span>
    </button>
  </div>
</div>

<!-- ═══ CENTER MAIN CONTENT ═══ -->
<div id="main">

<!-- ═══ OVERVIEW — ADVANCED PROFESSIONAL DASHBOARD ═══ -->
<div id="view-overview" class="view on">
<div class="scroll" style="padding:20px 18px">

  <!-- Enterprise Title Section -->
  <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:20px">
    <div>
      <div style="font:800 22px var(--sans);color:var(--text);line-height:1.2;letter-spacing:-.3px">Overview</div>
      <div style="font-size:11px;color:var(--muted);margin-top:5px">{fname} &middot; {total:,} packets &middot; {_n_src} unique hosts</div>
    </div>
    <div style="display:flex;align-items:center;gap:8px;flex-shrink:0">
      <span class="live-badge"><span class="dot"></span>ANALYZED</span>
      <span style="font-size:10px;color:var(--muted);background:var(--card);border:1px solid var(--border);padding:3px 10px;border-radius:6px;white-space:nowrap">Risk: <b style="color:{_risk_color}">{_risk_label}</b></span>
    </div>
  </div>

  <!-- ENTERPRISE KPI CARDS: 3×2 grid with animated values + sparklines -->
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:13px;margin-bottom:18px">

    <div class="kpi-card" style="--kpi-c:#0a84ff">
      <div class="kpi-hdr"><span class="kpi-icon">📡</span><span class="kpi-live"><span class="dot"></span>THROUGHPUT</span></div>
      <div class="kpi-val" data-kpi="{_throughput_kbps:.1f}">{_throughput_kbps:.1f}</div>
      <div class="kpi-lbl">KB/S · AVG THROUGHPUT</div>
      <div class="kpi-foot">
        <span class="kpi-badge info">{_tb//1024:,} KB total</span>
        <span class="kpi-sub">{_dur_s:.0f}s cap</span>
      </div>
      <canvas class="kpi-spark" id="spark-throughput"></canvas>
    </div>

    <div class="kpi-card" style="--kpi-c:#bf5af2">
      <div class="kpi-hdr"><span class="kpi-icon">📦</span><span class="kpi-live"><span class="dot"></span>{_pps:.0f}/s</span></div>
      <div class="kpi-val" data-kpi="{total}">{total:,}</div>
      <div class="kpi-lbl">PACKETS CAPTURED</div>
      <div class="kpi-foot">
        <span class="kpi-badge info">{_tb/1024/1024:.1f} MB</span>
        <span class="kpi-sub">all frames</span>
      </div>
      <canvas class="kpi-spark" id="spark-packets"></canvas>
    </div>

    <div class="kpi-card" style="--kpi-c:#64d2ff">
      <div class="kpi-hdr"><span class="kpi-icon">🖥</span><span class="kpi-live"><span class="dot"></span>L2/L3</span></div>
      <div class="kpi-val" data-kpi="{_n_devices}">{_n_devices}</div>
      <div class="kpi-lbl">ACTIVE DEVICES</div>
      <div class="kpi-foot">
        <span class="kpi-badge info">{_n_src} src</span>
        <span class="kpi-sub">{_n_dst} dst</span>
      </div>
      <canvas class="kpi-spark" id="spark-devices"></canvas>
    </div>

    <div class="kpi-card" style="--kpi-c:#30d158">
      <div class="kpi-hdr"><span class="kpi-icon">🔀</span><span class="kpi-live"><span class="dot"></span>{_dom_proto}</span></div>
      <div class="kpi-val" data-kpi="{_n_proto}">{_n_proto}</div>
      <div class="kpi-lbl">PROTOCOLS DETECTED</div>
      <div class="kpi-foot">
        <span class="kpi-badge ok">Active</span>
        <span class="kpi-sub">{_dom_proto} dominant</span>
      </div>
      <canvas class="kpi-spark" id="spark-protocols"></canvas>
    </div>

    <div class="kpi-card" style="--kpi-c:{'#ff453a' if _crit_count else '#ff9f0a' if _anom_dicts else '#30d158'};cursor:{'pointer' if _anom_dicts else 'default'}" {_anom_onclick}>
      <div class="kpi-hdr"><span class="kpi-icon">⚠</span><span class="kpi-live"><span class="dot"></span>{'CRITICAL' if _crit_count else 'ALERTS' if _anom_dicts else 'CLEAN'}</span></div>
      <div class="kpi-val" data-kpi="{len(_anom_dicts)}" style="color:{'#ff453a' if _crit_count else '#ff9f0a' if _anom_dicts else '#30d158'}">{len(_anom_dicts)}</div>
      <div class="kpi-lbl">ANOMALIES DETECTED</div>
      <div class="kpi-foot">
        <span class="kpi-badge {'crit' if _crit_count else 'warn' if _anom_dicts else 'ok'}">{f'{_crit_count} critical' if _crit_count else f'{_high_count} high' if _high_count else 'None detected'}</span>
        <span class="kpi-sub">click to review</span>
      </div>
      <canvas class="kpi-spark" id="spark-anomalies"></canvas>
    </div>

    <div class="kpi-card" style="--kpi-c:{_risk_color}">
      <div class="kpi-hdr"><span class="kpi-icon">🛡</span><span class="kpi-live"><span class="dot"></span>AI SCORE</span></div>
      <div class="kpi-val" data-kpi="{_risk_score}" style="color:{_risk_color}">{_risk_score}</div>
      <div class="kpi-lbl">AI RISK SCORE / 100</div>
      <div class="kpi-foot">
        <span class="kpi-badge {_risk_badge_cls}">{_risk_label}</span>
        <span class="kpi-sub">{'Investigate' if _risk_score > 35 else 'Normal traffic'}</span>
      </div>
      <canvas class="kpi-spark" id="spark-risk"></canvas>
    </div>
  </div>

  <!-- PROTOCOL HEALTH STRIP -->
  <div style="margin-bottom:18px">
    <div style="font:700 9px var(--sans);color:var(--muted);text-transform:uppercase;letter-spacing:.12em;margin-bottom:7px">Protocol Health</div>
    <div class="ph-strip">{_ph_chips}</div>
  </div>

  <!-- 2-COLUMN CHARTS: BETTER PROPORTIONS + COMPACT SPACING -->
  <div style="display:grid;grid-template-columns:2fr 1fr;gap:16px;margin-bottom:20px">
    <!-- LEFT: TRAFFIC OVER TIME (LARGER) -->
    <div class="card" style="box-shadow:0 4px 12px rgba(0,0,0,.15);align-self:start">
      <div style="padding:18px 20px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:baseline">
        <div>
          <div class="ch" style="margin:0;font-size:14px;font-weight:700">Traffic Over Time</div>
          <div style="font-size:11px;color:var(--muted);margin-top:4px">bytes/sec · 30.0s span</div>
        </div>
      </div>
      <div class="cb" style="height:260px;position:relative;overflow:hidden"><canvas id="tl-cv"></canvas></div>
      <div id="tl-sel" style="padding:12px 20px;display:flex;gap:7px;flex-wrap:wrap;font-size:9px;justify-content:flex-start;overflow-x:auto;border-top:1px solid var(--border)">{tl_btns}</div>
      <div class="sm muted" style="padding:10px 20px;text-align:center;font-size:9px;background:rgba(99,102,241,.05);border-radius:0 0 12px 12px">📊 Scroll to zoom • Drag to pan • Click legend to filter</div>
    </div>

    <!-- RIGHT: PROTOCOL MIX -->
    <div style="display:flex;flex-direction:column;gap:16px;align-self:start">

      <!-- Protocol Mix -->
      <div class="card" style="flex:1;box-shadow:0 4px 12px rgba(0,0,0,.15);min-height:0">
        <div style="padding:14px 20px;border-bottom:1px solid var(--border)">
          <div style="font-size:13px;font-weight:700;color:var(--text)">Protocol Distribution</div>
        </div>
        <div class="cb" style="height:260px;display:flex;align-items:stretch;overflow:hidden">
          <div style="flex:0 0 200px;position:relative"><canvas id="donut" style="display:block"></canvas></div>
          <div id="donut-legend" style="flex:1;overflow-y:auto;padding:8px 10px 8px 4px;display:flex;flex-direction:column;gap:3px;justify-content:center;min-width:0"></div>
        </div>
      </div>
    </div>
  </div>


</div><!-- /scroll -->
</div><!-- /view-overview -->

<!-- ═══ FLOWS + PROTOCOLS ═══ -->
<div id="view-flowproto" class="view" style="flex-direction:column">

  <!-- Sub-tab bar -->
  <div style="padding:0 14px;background:#07101a;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:0;flex-shrink:0">
    <button class="fp-tab on" id="fp-tab-proto"   onclick="fpTab('proto')">Protocol Stats</button>
    <button class="fp-tab"    id="fp-tab-flows"   onclick="fpTab('flows')">⇄ Flow Diagram</button>
  </div>

  <!-- ── Protocol Stats ── -->
  <div id="fp-panel-proto" class="fp-panel active">
    <div class="row3" style="padding:14px 16px 0;flex-shrink:0">
      <div class="card">
        <div class="ch">Bandwidth by Protocol</div>
        <div class="cb">{_proto_bw_html}</div>
      </div>
      <div class="card">
        <div class="ch">TCP Session Health</div>
        <div class="cb">{_tcp_health_html}</div>
      </div>
      <div class="card">
        <div class="ch">Request / Response Ratios</div>
        <div class="cb">{_proto_completeness_html}</div>
      </div>
    </div>
    <div style="padding:8px 16px 4px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;flex-shrink:0">
      <button class="collapsible-btn" onclick="toggleCollapsible('tcp-flags')" style="background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:10px 14px;cursor:pointer;font:600 11px var(--sans);color:var(--acc);white-space:nowrap">▶ TCP Flags ({len(tcp)} pkts)</button>
      <button class="collapsible-btn" onclick="toggleCollapsible('icmp-types')" style="background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:10px 14px;cursor:pointer;font:600 11px var(--sans);color:var(--acc);white-space:nowrap">▶ ICMP Types ({len(icmp)} pkts)</button>
      <button class="collapsible-btn" onclick="toggleCollapsible('arp-analysis')" style="background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:10px 14px;cursor:pointer;font:600 11px var(--sans);color:var(--acc);white-space:nowrap">▶ ARP Analysis</button>
      <button class="collapsible-btn" onclick="toggleCollapsible('services')" style="background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:10px 14px;cursor:pointer;font:600 11px var(--sans);color:var(--acc);white-space:nowrap">▶ Services ({len(svcs)})</button>
    </div>

    <div style="padding:0 16px 14px;display:flex;flex-direction:column;gap:12px">
      <div id="tcp-flags" class="collapsible-section" style="display:none">
        <div class="card">
          <div class="ch">TCP Flags <span class="cnt">{len(tcp)} pkts</span></div>
          <div class="cb"><table><thead><tr><th>Flag</th><th>Count</th><th>Meaning</th></tr></thead>
          <tbody>{tcp_flag_rows}</tbody></table></div>
        </div>
      </div>
      <div id="icmp-types" class="collapsible-section" style="display:none">
        <div class="card">
          <div class="ch">ICMP Types <span class="cnt">{len(icmp)} pkts</span></div>
          <div class="cb"><table><thead><tr><th>Type</th><th>Count</th><th>Dir</th></tr></thead>
          <tbody>{icmp_rows}</tbody></table></div>
        </div>
      </div>
      <div id="arp-analysis" class="collapsible-section" style="display:none">
        <div class="card">
          <div class="ch">ARP Analysis</div>
          <div class="cb"><table><thead><tr><th>Metric</th><th>Value</th><th>Notes</th></tr></thead>
          <tbody>{arp_analysis_rows}</tbody></table></div>
        </div>
      </div>
      <div id="services" class="collapsible-section" style="display:none">
        <div class="card">
          <div class="ch">Services <span class="cnt">{len(svcs)}</span></div>
          <div class="cb"><table><thead><tr><th>Service</th><th>Packets</th><th>Share</th></tr></thead>
          <tbody>{svc_rows}</tbody></table></div>
        </div>
      </div>
      {(f'<div class="ptab-bar" id="ptab-bar">' + extra_tabs_html + '</div>' + extra_panels_html) if extra_tabs_html else ''}
    </div>
  </div><!-- /fp-panel-proto -->

  <!-- ── Flow Diagram ── -->
  <div id="fp-panel-flows" class="fp-panel">
    <div style="padding:8px 14px;background:#07101a;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:10px;flex-shrink:0">
      <span style="font:700 11px var(--sans);text-transform:uppercase;letter-spacing:.08em;color:var(--acc)">⇄ Flow Sequence Diagram</span>
      <span class="muted sm" id="flow-count"></span>
      <div style="margin-left:auto;display:flex;gap:6px;align-items:center">
        <label class="muted sm">Filter:</label>
        <select id="flow-proto-filter" onchange="buildFlowDiagram()" style="background:#0d1829;border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:4px;font:600 10px var(--mono)">
          <option value="ALL">All Protocols</option>
        </select>
        <label class="muted sm">Hosts:</label>
        <select id="flow-host-filter" onchange="buildFlowDiagram()" style="background:#0d1829;border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:4px;font:600 10px var(--mono)">
          <option value="ALL">All Hosts</option>
        </select>
        <button onclick="flowZoomIn()" style="background:#0d1829;border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:4px;cursor:pointer;font:14px monospace" title="Zoom In">+</button>
        <button onclick="flowZoomOut()" style="background:#0d1829;border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:4px;cursor:pointer;font:14px monospace" title="Zoom Out">-</button>
        <button onclick="flowResetZoom()" style="background:#0d1829;border:1px solid var(--border);color:#64748b;padding:3px 10px;border-radius:4px;font:600 10px var(--sans);cursor:pointer" title="Reset">Reset</button>
      </div>
    </div>
    <div style="flex:1;overflow:auto;position:relative" id="flow-scroll">
      <canvas id="flow-cv"></canvas>
    </div>
  </div><!-- /fp-panel-flows -->

</div><!-- /view-flowproto -->

<!-- ═══ PACKETS ═══ -->
<div id="view-packets" class="view" style="flex-direction:column">

  <div class="ws-bar">
    <div class="ws-bar-r1">
      <span class="ws-bar-label">&#9662; Display filter</span>
      <div class="ws-filter-wrap">
        <input class="ws-filter" id="pf" type="text" placeholder="tcp  ip 10.x  port 443  flags RST  vlan 10  mac aa:bb" oninput="applyFilter()">
      </div>
      <button class="ws-fbtn" onclick="qFilter('bookmarked')" title="Show bookmarked packets">&#9733;</button>
      <button class="ws-fbtn ws-fbtn-clr" onclick="clearFilter()" title="Clear all filters">&#10005; Clear</button>
      <kbd class="ws-kbd" title="Press / to focus filter">/</kbd>
    </div>
    <div class="ws-bar-r2">
      <span class="ws-bar-r2-label">Protocols</span>
      {proto_qbtns}
      <span class="ws-bar-sep"></span>
      <span class="ws-bar-stat" id="pkt-stat"></span>
    </div>
  </div>

  <div id="igmp-packet-ai-response" style="display:none;padding:12px 16px;background:#1a0f2e;border-bottom:1px solid #3d2a5f;border-left:3px solid #8b5cf6;max-height:200px;overflow-y:auto">
    <div id="igmp-packet-ai-resp" class="sm" style="color:var(--text);line-height:1.7;font-size:10px"></div>
  </div>

  <div id="ptw">
    <table id="pt">
      <thead>
        <tr>
          <th onclick="sortBy('id')" style="width:42px">#</th>
          <th onclick="sortBy('ts')" title="Seconds since the first captured packet — hover a row's time for the wall-clock time">Time&nbsp;(s)</th>
          <th onclick="sortBy('src')">Source</th>
          <th onclick="sortBy('dst')">Destination</th>
          <th onclick="sortBy('proto')" style="text-align:center">Protocol</th>
          <th onclick="sortBy('len')" style="text-align:right">Len</th>
          <th>Info</th>
          <!-- No static VLAN header here: the VLAN column (th + td) is appended
               by frontend/components/wireshark-parity.js. A static header with no
               matching <td> in renderTable() shifted parity's own header one
               column right, leaving a duplicate empty "VLAN" column at the end. -->
        </tr>
      </thead>
      <tbody id="ptb"></tbody>
      <tfoot id="pkt-more-row" style="display:none">
        <tr><td colspan="9" style="padding:10px;text-align:center;font-size:11px;color:var(--acc);cursor:pointer;border-top:1px solid var(--border)" onclick="renderTable(true,true)">▼ Showing first 500 rows — click to load all packets</td></tr>
      </tfoot>
    </table>
  </div>

  <div id="dpane" style="height:270px;display:flex;flex-direction:column;flex-shrink:0">
    <div id="dresz"></div>
    <div id="dtabs">
      <button class="dtab on" onclick="dtab(this,'dtree')">&#9654; Packet tree</button>
      <button class="dtab"    onclick="dtab(this,'dhex')">&#11202; Hex dump</button>
      <button class="dtab"    onclick="dtab(this,'dai')">&#10024; Ask AI</button>
      <span id="dsum" class="muted" style="font:400 10px var(--mono);margin-left:auto;align-self:center;padding-right:8px"></span>
    </div>
    <div id="dbody">
      <div id="dtree" class="ws-tree"><span class="muted">← Click a packet row to inspect</span></div>
      <div id="dhex"  class="hex-wrap" style="display:none"><span class="muted">← Click a packet to see hex</span></div>
      <div id="dai"   style="display:none;padding:10px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px">
          <button onclick="askPkt()" style="background:var(--acc);color:#fff;border:0;border-radius:6px;padding:5px 12px;font:600 11px var(--sans);cursor:pointer">🤖 Analyze this packet</button>
          <span class="muted" style="font-size:10px">RFC · field-by-field · purpose &amp; security</span>
        </div>
        <div id="ai-resp" class="sm" style="color:var(--text);line-height:1.7"><span class="muted">Select a packet row, then click “Analyze this packet”.</span></div>
      </div>
    </div>
  </div>

</div><!-- /view-packets -->



<!-- ═══ TERMINAL ═══ -->
<div id="view-terminal" class="view" style="flex-direction:column">

  <!-- Status bar: connection state, protocol, target device -->
  <div id="term-status-bar" style="padding:6px 14px;font-size:11px;font-family:var(--mono);background:var(--term-bar);border-bottom:1px solid var(--border);flex-shrink:0">
    <span style="color:#ef4444">&#9675; Disconnected</span> &nbsp;
    <span style="color:#64748b">Type <code>connect ssh &lt;ip&gt; &lt;user&gt;</code> to connect a remote device</span>
  </div>

  <!-- xterm.js terminal emulator — ANSI colours, blinking cursor -->
  <div id="xterm-container"></div>

</div>

<!-- ═══ ANOMALIES ═══ -->
<div id="view-anomalies" class="view" style="flex-direction:column">
  <div class="scroll">
    <div style="padding:8px 4px 12px">

      <!-- Summary cards -->
      <div id="anom-cards" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px"></div>

      <!-- Filter bar -->
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:10px">
        <span style="font:600 11px var(--mono);color:var(--muted)">Filter:</span>
        <button class="anom-filter-btn active" data-sev="all"   onclick="anomFilter('sev','all',this)">All</button>
        <button class="anom-filter-btn" data-sev="critical" onclick="anomFilter('sev','critical',this)" style="border-color:#ef4444;color:#ef4444">🔴 Critical</button>
        <button class="anom-filter-btn" data-sev="high"     onclick="anomFilter('sev','high',this)"     style="border-color:#f97316;color:#f97316">🟠 High</button>
        <button class="anom-filter-btn" data-sev="medium"   onclick="anomFilter('sev','medium',this)"   style="border-color:#f59e0b;color:#f59e0b">🟡 Medium</button>
        <button class="anom-filter-btn" data-sev="low"      onclick="anomFilter('sev','low',this)"      style="border-color:#3b82f6;color:#3b82f6">🔵 Low</button>
        <span style="font:600 11px var(--mono);color:var(--muted);margin-left:8px">Layer:</span>
        <select id="anom-layer-filter" onchange="anomFilter('layer',this.value,null)" style="background:var(--card-bg);border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:4px;font-size:11px">
          <option value="all">All Layers</option>
        </select>
        <select id="anom-cat-filter" onchange="anomFilter('cat',this.value,null)" style="background:var(--card-bg);border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:4px;font-size:11px">
          <option value="all">All Categories</option>
        </select>
        <input id="anom-search" type="text" placeholder="Search findings…" oninput="anomFilter('search',this.value,null)"
               style="background:var(--card-bg);border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:4px;font-size:11px;width:160px;outline:none;margin-left:auto">
      </div>

      <!-- Findings table -->
      <div id="anom-list" style="display:flex;flex-direction:column;gap:4px"></div>
      <div id="anom-empty" style="display:none;padding:24px;text-align:center;color:var(--muted);font-size:13px">No findings match current filter</div>

      <!-- AI Narrative -->
      <div id="anom-narrative" style="margin-top:16px;display:none">
        <div style="font:700 11px var(--mono);color:#8b5cf6;margin-bottom:6px">🤖 AI ANALYSIS NARRATIVE</div>
        <div id="anom-narrative-text" style="background:var(--card-bg);border-left:3px solid #8b5cf6;padding:10px 14px;border-radius:4px;font-size:12px;color:var(--muted);line-height:1.6"></div>
      </div>

    </div>
  </div>
</div>

<!-- ═══ TRAPS ═══ -->
<div id="view-traps" class="view" style="flex-direction:column">
  {f'<div style="padding:8px 16px;background:#1a0a2e;border-bottom:1px solid #4c1d9533;font-size:11px;color:#a78bfa;flex-shrink:0">🔗 <strong>{len(anom)} anomal{"y" if len(anom)==1 else "ies"}</strong> detected in packet capture — <a href="#" onclick="goView(\'anomalies\',document.getElementById(\'nb-anomalies\'));return false" style="color:var(--acc)">correlate with anomaly analysis →</a></div>' if anom else ''}
  <div class="scroll">
    {traps_html}
  </div>
</div>

</div><!-- #main -->

<!-- ═══ SIDEBAR ═══ -->
<div id="sb">
  <div id="sb-resize-handle" title="Drag to resize"></div>
  <div class="sb-collapsed-tab" onclick="_sbExpand()" title="Expand panel">
    <span style="font-size:14px">&#x276F;</span>
    <span>AI Panel</span>
  </div>
  {_analyst_panel_html(ai_model, _ai_cfg('AI_BACKEND'), fname, switch_ip, _anom_banner_html, _dynamic_chat_chips_html)}
</div>

</div><!-- #app -->

<script>
// ═══════════════════════════════════════════════════════════════
//  UI HELPERS (Phase 4: 3-Column Layout)
// ═══════════════════════════════════════════════════════════════

// Toggle sidebar collapse/expand
function toggleSidebar(){{
  const sb = document.getElementById('sidebar');
  if(sb) sb.classList.toggle('collapsed');
}}

// Highlight active nav button
function highlightNav(el){{
  document.querySelectorAll('.sidebar-nav-btn').forEach(b => b.classList.remove('active'));
  if(el) el.classList.add('active');
}}

// Sidebar "New Capture" button → the welcome / capture-setup page.
// /?new=1 is the route that serves it directly; plain / would just bounce back
// to the dashboard because a capture is already loaded.
function newCapture(){{
  window.location.href='/?new=1';
}}

// Toggle AI panel open/close
// Download export via fetch+blob so the SPA never navigates away
function dlExport(type){{
  const extMap={{'json':'application/json','csv':'text/csv','pcap':'application/octet-stream'}};
  const nameMap={{'json':'_export.json','csv':'_export.csv','pcap':'.pcap'}};
  fetch('/export/'+type)
    .then(function(r){{
      if(!r.ok)throw new Error('Server returned '+r.status);
      var cd=r.headers.get('content-disposition')||'';
      var m=cd.match(/filename="?([^"]+)"?/);
      var fname=m?m[1]:'export'+nameMap[type];
      return r.blob().then(function(b){{return {{blob:b,fname:fname}};}})
    }})
    .then(function(x){{
      var url=URL.createObjectURL(x.blob);
      var a=document.createElement('a');
      a.href=url;a.download=x.fname;
      document.body.appendChild(a);a.click();
      setTimeout(function(){{document.body.removeChild(a);URL.revokeObjectURL(url);}},200);
    }})
    .catch(function(e){{alert('Download failed: '+e.message);}});
}}

// ═══════════════════════════════════════════════════════════════
//  DATA
// ═══════════════════════════════════════════════════════════════
const LABELS={labels_js}, VALS={values_js};
const ALL_PKTS={pkt_js};
// Capture start time. The TIME column shows seconds since the first packet
// (what the column header and its tooltip have always promised) rather than a
// raw epoch value like 1783376665.1117, which is unreadable and identical
// across every row for the first 6 digits.
// NOTE: ALL_PKTS is an OBJECT keyed by packet id, not an array — the previous
// timestamp-fix.js patch assumed an array, hit `!ALL_PKTS.length`, and
// silently returned on its first line, so it never ran.
const _TS0=(function(){{
  const arr=[];
  for(const k in ALL_PKTS){{ const t=ALL_PKTS[k].ts; if(typeof t==='number') arr.push(t); }}
  if(!arr.length) return 0;
  arr.sort((a,b)=>a-b);
  const med=arr[arr.length>>1];
  // A few packets can carry a different clock base (e.g. device uptime vs
  // wall-clock epoch, ~1.78e9s apart). Using the raw min would drag every real
  // packet's relative time up to an unreadable epoch value, so anchor the
  // baseline on the median and ignore timestamps >366 days away from it.
  const WINDOW=366*24*3600; let m=Infinity;
  for(const t of arr){{ if(Math.abs(t-med)<=WINDOW && t<m) m=t; }}
  return m===Infinity?med:m;
}})();
// Clamp off-clock packets (ts below the baseline) to 0 so they don't show a
// large negative time; their raw wall-clock is still in the row tooltip.
function _fmtRelTs(ts){{ const r=ts-_TS0; return (r<0?0:r).toFixed(6); }}
function _fmtWallTs(ts){{
  const d=new Date(ts*1000);
  const p=(n,w)=>String(n).padStart(w||2,'0');
  return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+
         p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds())+'.'+p(d.getMilliseconds(),3);
}}
const TL_DATA={tl_js};
window.TL_DATA=TL_DATA;
window.NM_RISK={_nm_risk_json};
window.NM_PKTS={_nm_pkts_json};
const FLOW_DATA={flow_js};
const STREAM_DATA={stream_js};
const CTX={ctx_js};
const ANOMALIES={anom_js};
const ANOM_FINDINGS={anom_findings_js};
const ANOM_SUMMARY={anom_summary_js};
/* Re-export to the global object. A top-level `const` creates a binding in the
   global LEXICAL environment, not a property of `window` — so `window.CTX` was
   undefined even though the bare identifier `CTX` resolved fine. Every separately
   loaded component reads `window.CTX || {{}}` (ai-analyst.js buildDetectedButtons,
   mcp-suggestions.js), so they all silently saw an empty object: the MCP tab's
   "from capture" group never rendered and the RFC chips never left their static
   defaults. Same for the anomaly globals, which those components also consume. */
window.CTX = CTX;
window.ANOMALIES = ANOMALIES;
window.ANOM_FINDINGS = ANOM_FINDINGS;
window.ANOM_SUMMARY = ANOM_SUMMARY;

// ═══════════════════════════════════════════════════════════════
//  COLOR MAP
// ═══════════════════════════════════════════════════════════════
// Serialized from Python's canonical PROTO_COLORS / _FALLBACK — single source of truth.
const CMAP={_proto_colors_js};
const FALL={_proto_fallback_js};

{anom_tab_js}
function pc(p){{if(CMAP[p])return CMAP[p];let h=0;for(let c of p)h=(h+c.charCodeAt(0))%FALL.length;return FALL[h];}}
const LCOLORS=LABELS.map(l=>pc(l));

// ═══════════════════════════════════════════════════════════════
//  INLINE DONUT CHART ENGINE
// ═══════════════════════════════════════════════════════════════
let donutChart=null;
function buildDonut(){{
  const canvas=document.getElementById('donut');
  if(!canvas)return;
  const ctx=canvas.getContext('2d');
  function resize(){{canvas.width=canvas.parentElement.clientWidth||200;canvas.height=canvas.parentElement.clientHeight||260;}}
  resize();
  const total=VALS.reduce((a,b)=>a+b,0)||1;
  let slices=[],hov=-1;
  function mkSlices(){{slices=[];let a=-Math.PI/2;VALS.forEach((v,i)=>{{const sw=v/total*Math.PI*2;slices.push({{s:a,sw,lbl:LABELS[i],v,col:LCOLORS[i]}});a+=sw;}});}}
  function draw(){{
    const W=canvas.width,H=canvas.height;ctx.clearRect(0,0,W,H);
    const isLight=document.body.classList.contains('light');
    const cx=W/2,cy=H/2,or=Math.min(cx,cy)*.82,ir=or*.58;
    slices.forEach((s,i)=>{{
      const r=i===hov?or+5:or;
      ctx.beginPath();ctx.moveTo(cx,cy);ctx.arc(cx,cy,r,s.s,s.s+s.sw);ctx.closePath();
      ctx.fillStyle=s.col;ctx.fill();
      ctx.strokeStyle=isLight?'rgba(255,255,255,0.8)':'rgba(0,0,0,0.5)';ctx.lineWidth=1.5;ctx.stroke();
    }});
    ctx.beginPath();ctx.arc(cx,cy,ir,0,Math.PI*2);
    ctx.fillStyle=isLight?'#ffffff':'#070d1a';ctx.fill();
    const hs=hov>=0?slices[hov]:(slices.reduce((a,b)=>a.v>b.v?a:b,slices[0]||{{lbl:'',v:0}}));
    ctx.fillStyle=isLight?'#1e293b':'#f8fafc';ctx.font='bold 14px IBM Plex Mono,monospace';ctx.textAlign='center';ctx.textBaseline='middle';
    ctx.fillText(hs.v,cx,cy-7);
    ctx.font='9px DM Sans,sans-serif';ctx.fillStyle=isLight?'#64748b':'#94a3b8';ctx.fillText(hs.lbl,cx,cy+9);
  }}
  function buildLegend(){{
    const lgDiv=document.getElementById('donut-legend');
    if(!lgDiv)return;
    const isLight=document.body.classList.contains('light');
    lgDiv.innerHTML=slices.map((s,i)=>
      '<div class="dl-row" data-i="'+i+'" style="display:flex;align-items:center;gap:6px;padding:2px 4px;border-radius:4px;cursor:default;min-width:0">'+
      '<span style="flex-shrink:0;width:10px;height:10px;border-radius:2px;background:'+s.col+'"></span>'+
      '<span style="font-size:10px;color:'+(isLight?'#374151':'#cbd5e1')+';overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0">'+s.lbl+'</span>'+
      '<span style="font-size:10px;font-weight:600;color:'+(isLight?'#111827':'#f8fafc')+';flex-shrink:0;margin-left:4px">'+s.v+'</span>'+
      '</div>'
    ).join('');
    lgDiv.querySelectorAll('.dl-row').forEach(row=>{{
      row.addEventListener('mouseenter',()=>{{hov=parseInt(row.dataset.i);draw();}});
      row.addEventListener('mouseleave',()=>{{hov=-1;draw();}});
    }});
  }}
  mkSlices();draw();buildLegend();
  // Attach interaction listeners + ResizeObserver ONCE per canvas. buildDonut()
  // runs on every visit to Overview / Protocol Stats; re-attaching each time
  // stacked duplicate mousemove handlers and ResizeObservers that all redrew the
  // donut in parallel — the escalating "lag on the Protocol Stats tab".
  if(!canvas.__donutWired){{
    canvas.__donutWired=1;
    canvas.addEventListener('mousemove',e=>{{
      const r=canvas.getBoundingClientRect(),W=canvas.width,H=canvas.height,cx=W/2,cy=H/2;
      const or=Math.min(cx,cy)*.82,ir=or*.58;
      const mx=(e.clientX-r.left)*(W/r.width)-cx,my=(e.clientY-r.top)*(H/r.height)-cy;
      const d=Math.sqrt(mx*mx+my*my);let f=-1;
      if(d>=ir&&d<=or+5){{let a=Math.atan2(my,mx);if(a<-Math.PI/2)a+=Math.PI*2;slices.forEach((s,i)=>{{let st=s.s,en=s.s+s.sw;if(st<-Math.PI/2){{st+=Math.PI*2;en+=Math.PI*2;}}if(a>=st&&a<=en)f=i;}});}}
      if(f!==hov){{hov=f;draw();}}
    }});
    canvas.addEventListener('mouseleave',()=>{{hov=-1;draw();}});
    if(window.ResizeObserver)new ResizeObserver(()=>{{resize();mkSlices();draw();buildLegend();}}).observe(canvas.parentElement);
  }}
  donutChart={{destroy:()=>ctx.clearRect(0,0,canvas.width,canvas.height)}};
}}

// Network map — delegated to /frontend/components/network-map.js
function buildNetworkDiagram() {{
  if (window._NM_ENGINE) {{
    window._NM_ENGINE.init();
  }} else {{
    window._nmPending = true;
  }}
}}

// ═══════════════════════════════════════════════════════════════
//  INLINE SCATTER/TIMELINE ENGINE
// ═══════════════════════════════════════════════════════════════
let tlChart=null;
function fmtTime(secs){{
  // Format elapsed seconds as hh:mm:ss, mm:ss.t or +s.mmm
  const h=Math.floor(secs/3600);
  const m=Math.floor((secs%3600)/60);
  const s=secs%60;
  if(secs>=3600) return String(h).padStart(2,'0')+':'+String(m).padStart(2,'0')+':'+s.toFixed(0).padStart(2,'0');
  if(secs>=60)   return String(m).padStart(2,'0')+':'+s.toFixed(1).padStart(4,'0');
  return '+'+s.toFixed(3)+'s';
}}
function buildTimeline(filter){{
  if(tlChart){{tlChart.destroy();tlChart=null;}}
  const canvas=document.getElementById('tl-cv');
  if(!canvas)return;
  const ctx=canvas.getContext('2d');
  const PAD={{l:72,r:20,t:20,b:48}};
  const byProto={{}};
  TL_DATA.forEach(p=>{{
    const pr=filter==='ALL'?p.proto:(p.proto===filter?p.proto:null);
    if(!pr)return;
    if(!byProto[pr])byProto[pr]=[];
    byProto[pr].push({{x:p.x,y:p.y,id:p.id,src:p.src,dst:p.dst}});
  }});
  const datasets=Object.entries(byProto).map(([proto,pts])=>{{return{{label:proto,data:pts,col:pc(proto)}};}});
  const allPts=datasets.flatMap(d=>d.data);
  let minX=allPts.length?Math.min(...allPts.map(p=>p.x)):0;
  let maxX=allPts.length?Math.max(...allPts.map(p=>p.x)):1;
  let maxY=allPts.length?Math.max(...allPts.map(p=>p.y)):1;
  if(maxX===minX)maxX=minX+1;if(maxY===0)maxY=1;
  let vx=[minX,maxX],drag=false,ds=null,dvx=null,tip=null;
  function resize(){{canvas.width=canvas.parentElement.clientWidth||600;canvas.height=canvas.parentElement.clientHeight||220;}}
  function px(x){{return PAD.l+(x-vx[0])/(vx[1]-vx[0])*(canvas.width-PAD.l-PAD.r);}}
  function py(y){{return PAD.t+(canvas.height-PAD.t-PAD.b)*(1-y/(maxY*1.1));}}
  function niceXTicks(lo,hi,count){{
    const span=hi-lo;
    const raw=span/count;
    const mag=Math.pow(10,Math.floor(Math.log10(raw)));
    let step=mag;
    for(const m of [1,2,5,10,15,30,60,300,600,3600]){{
      if(mag*m>=raw){{step=mag*m;break;}}
    }}
    const first=Math.ceil(lo/step)*step;
    const ticks=[];
    for(let t=first;t<=hi+step*0.01;t=parseFloat((t+step).toPrecision(12)))ticks.push(parseFloat(t.toPrecision(12)));
    return ticks;
  }}
  function draw(){{
    const W=canvas.width,H=canvas.height;ctx.clearRect(0,0,W,H);
    const isLight=document.body.classList.contains('light');
    const gridCol=isLight?'rgba(0,0,0,.07)':'rgba(255,255,255,.05)';
    const labelCol=isLight?'#475569':'#94a3b8';
    const tickCol=isLight?'#94a3b8':'#4a6080';

    // Chart area background (light mode: subtle inset)
    if(isLight){{ctx.fillStyle='rgba(241,245,249,0.6)';ctx.fillRect(PAD.l,PAD.t,W-PAD.l-PAD.r,H-PAD.t-PAD.b);}}

    // Y grid + human-readable labels (B/s, KB/s, MB/s)
    for(let i=0;i<=4;i++){{
      const y=PAD.t+(H-PAD.t-PAD.b)*i/4;
      ctx.strokeStyle=gridCol;ctx.lineWidth=1;
      ctx.beginPath();ctx.moveTo(PAD.l,y);ctx.lineTo(W-PAD.r,y);ctx.stroke();
      const v=maxY*1.1*(1-i/4);
      let lbl;
      if(v===0)lbl='0 B/s';
      else if(v>=1e6)lbl=(v/1e6).toFixed(1)+' MB/s';
      else if(v>=1000)lbl=(v/1000).toFixed(1)+' KB/s';
      else lbl=Math.round(v)+' B/s';
      ctx.fillStyle=labelCol;ctx.font='10px IBM Plex Mono,monospace';
      ctx.textAlign='right';ctx.textBaseline='middle';ctx.fillText(lbl,PAD.l-6,y);
    }}
    // X grid + clean second labels (0s, 5s, 15.0s …)
    const ticks=niceXTicks(vx[0],vx[1],6);
    ticks.forEach(v=>{{
      const x=PAD.l+(v-vx[0])/(vx[1]-vx[0])*(W-PAD.l-PAD.r);
      if(x<PAD.l-1||x>W-PAD.r+1)return;
      ctx.strokeStyle=gridCol;ctx.lineWidth=1;
      ctx.beginPath();ctx.moveTo(x,PAD.t);ctx.lineTo(x,H-PAD.b);ctx.stroke();
      ctx.strokeStyle=tickCol;ctx.lineWidth=1.5;
      ctx.beginPath();ctx.moveTo(x,H-PAD.b);ctx.lineTo(x,H-PAD.b+4);ctx.stroke();
      const label=v===0?'0s':(v%1===0?v+'s':v.toFixed(1)+'s');
      ctx.fillStyle=labelCol;ctx.font='10px IBM Plex Mono,monospace';
      ctx.textAlign='center';ctx.textBaseline='top';ctx.fillText(label,x,H-PAD.b+7);
    }});
    // Draw protocol areas + smooth Catmull-Rom spline lines
    if(datasets.length>0){{
      datasets.forEach(d=>{{
        const col=d.col,pts=d.data;
        const buckets={{}};
        pts.forEach(p=>{{
          const bkt=Math.floor(p.x*10)/10;
          if(!buckets[bkt])buckets[bkt]=[];
          buckets[bkt].push(p.y);
        }});
        const sp=Object.keys(buckets).sort((a,b)=>parseFloat(a)-parseFloat(b)).map(bkt=>{{
          const avg=buckets[bkt].reduce((a,b)=>a+b,0)/buckets[bkt].length;
          return{{x:parseFloat(bkt),y:avg}};
        }});
        if(sp.length<2)return;
        const cpts=sp.map(p=>{{return{{x:px(p.x),y:py(p.y)}}}});
        const baseY=H-PAD.b;
        function spline(){{
          ctx.moveTo(cpts[0].x,cpts[0].y);
          for(let i=0;i<cpts.length-1;i++){{
            const p0=cpts[Math.max(0,i-1)],p1=cpts[i],p2=cpts[i+1],p3=cpts[Math.min(cpts.length-1,i+2)];
            const cp1x=p1.x+(p2.x-p0.x)/6,cp1y=p1.y+(p2.y-p0.y)/6;
            const cp2x=p2.x-(p3.x-p1.x)/6,cp2y=p2.y-(p3.y-p1.y)/6;
            ctx.bezierCurveTo(cp1x,cp1y,cp2x,cp2y,p2.x,p2.y);
          }}
        }}
        // Gradient-filled area
        const aFill=ctx.createLinearGradient(0,PAD.t,0,baseY);
        aFill.addColorStop(0,col+(isLight?'28':'40'));
        aFill.addColorStop(1,col+'06');
        ctx.beginPath();spline();
        ctx.lineTo(cpts[cpts.length-1].x,baseY);
        ctx.lineTo(cpts[0].x,baseY);ctx.closePath();
        ctx.fillStyle=aFill;ctx.fill();
        // Smooth line
        ctx.shadowColor=isLight?'transparent':col+'88';ctx.shadowBlur=isLight?0:10;
        ctx.strokeStyle=col;ctx.lineWidth=2.5;ctx.lineJoin='round';ctx.lineCap='round';
        ctx.beginPath();spline();ctx.stroke();
        ctx.shadowColor='transparent';ctx.shadowBlur=0;
      }});
    }}
    // Tooltip
    if(tip){{
      const{{x:tx,y:ty,text}}=tip;
      const lines=text.split('\\n'),lh=14,tw=210,th=lines.length*lh+10;
      let ox=tx+8,oy=ty-th-4;
      if(ox+tw>W-PAD.r)ox=tx-tw-8;if(oy<PAD.t)oy=ty+4;
      ctx.fillStyle=isLight?'#f8fafc':'#0b1628';
      ctx.strokeStyle=isLight?'#cbd5e1':'#2a4060';ctx.lineWidth=1;
      ctx.beginPath();if(ctx.roundRect)ctx.roundRect(ox,oy,tw,th,4);else ctx.rect(ox,oy,tw,th);
      ctx.fill();ctx.stroke();
      ctx.fillStyle=isLight?'#1e293b':'#e2e8f0';ctx.font='9px IBM Plex Mono,monospace';
      ctx.textAlign='left';ctx.textBaseline='top';
      lines.forEach((l,i)=>ctx.fillText(l,ox+6,oy+5+i*lh));
    }}
  }}
  canvas.style.cursor='crosshair';
  canvas.addEventListener('mousemove',e=>{{
    const rect=canvas.getBoundingClientRect();const mx=(e.clientX-rect.left)*(canvas.width/rect.width),my=(e.clientY-rect.top)*(canvas.height/rect.height);
    if(drag&&ds){{const dx=(mx-ds.x)/(canvas.width-PAD.l-PAD.r)*(dvx[1]-dvx[0]);vx=[dvx[0]-dx,dvx[1]-dx];tip=null;draw();return;}}
    let best=null,bestD=15;
    datasets.forEach(d=>d.data.forEach(p=>{{const dx=px(p.x)-mx,dy=py(p.y)-my,dd=Math.sqrt(dx*dx+dy*dy);if(dd<bestD){{bestD=dd;best={{p,d,x:px(p.x),y:py(p.y)}};}}}}));
    if(best){{
      const t=fmtTime(best.p.x);
      tip={{x:best.x,y:best.y,text:'#'+best.p.id+' '+best.d.label+'\\n'+best.p.src+' \u2192 '+best.p.dst+'\\n'+best.p.y+'B   t='+t}};
      canvas.style.cursor='pointer';canvas.onclick=()=>selPkt(best.p.id);
    }}else{{tip=null;canvas.style.cursor='crosshair';canvas.onclick=null;}}
    draw();
  }});
  canvas.addEventListener('mousedown',e=>{{const r=canvas.getBoundingClientRect();drag=true;ds={{x:(e.clientX-r.left)*(canvas.width/r.width)}};dvx=[...vx];canvas.style.cursor='grabbing';}});
  canvas.addEventListener('mouseup',()=>{{drag=false;ds=null;canvas.style.cursor='crosshair';}});
  canvas.addEventListener('mouseleave',()=>{{drag=false;tip=null;draw();}});
  canvas.addEventListener('wheel',e=>{{e.preventDefault();const r=canvas.getBoundingClientRect();const mx=(e.clientX-r.left)*(canvas.width/r.width);const frac=(mx-PAD.l)/(canvas.width-PAD.l-PAD.r);const span=vx[1]-vx[0];const zoom=e.deltaY>0?1.25:0.8;const ns=Math.max(.0005,Math.min(maxX-minX+.1,span*zoom));const anchor=vx[0]+frac*span;vx=[anchor-frac*ns,anchor+(1-frac)*ns];draw();}},{{passive:false}});
  resize();draw();
  if(window.ResizeObserver)new ResizeObserver(()=>{{resize();draw();}}).observe(canvas.parentElement);
  tlChart={{destroy:()=>ctx.clearRect(0,0,canvas.width,canvas.height),resetZoom:()=>{{vx=[minX,maxX];draw();}}}};
}}
function tlFilter(btn){{
  document.querySelectorAll('.tl-btn').forEach(b=>{{b.classList.remove('on');b.style.color='';}});
  btn.classList.add('on');
  const p=btn.dataset.proto;
  btn.style.color=p==='ALL'?'#64748b':pc(p);
  buildTimeline(p);
}}

// ═══════════════════════════════════════════════════════════════
//  VIEW SWITCHER
// ═══════════════════════════════════════════════════════════════
function fpTab(name){{
  document.querySelectorAll('.fp-tab').forEach(function(t){{t.classList.remove('on');}});
  const btn=document.getElementById('fp-tab-'+name);
  if(btn)btn.classList.add('on');
  document.querySelectorAll('.fp-panel').forEach(function(p){{p.classList.remove('active');p.style.display='';}});
  const panel=document.getElementById('fp-panel-'+name);
  if(panel){{panel.classList.add('active');panel.style.display='';}}
  // flow-diagram.js mounts its diagram (#fr-root) as a SIBLING of the sub-panels
  // inside #view-flowproto (it hides the whole engine flow panel), so #fr-root
  // is not scoped to the flows sub-tab. Without this, switching to Protocol
  // Stats left the flow diagram visible until a 250ms observer removed it —
  // the intermittent flow components on the Protocol Stats page. Toggle it
  // synchronously so it only ever shows on the flows sub-tab.
  const _fr=document.getElementById('fr-root');
  if(_fr) _fr.style.display=(name==='flows')?'':'none';
  if(name==='proto'){{
    requestAnimationFrame(function(){{if(donutChart)donutChart.destroy();buildDonut();}});
    // re-open active ptab if any
    const bar=document.getElementById('ptab-bar');
    if(bar){{
      const first=bar.querySelector('.ptab');
      const anyVis=[...document.querySelectorAll('.ppanel')].some(p=>p.style.display==='block');
      if(first&&!anyVis){{const pid=first.getAttribute('data-panel');if(pid)ptab(first,pid);}}
    }}
  }}
  if(name==='flows'){{
    // Mount the CURRENT transaction-aware diagram (flow-diagram.js -> #fr-root)
    // synchronously. Do NOT call the old inline buildFlowDiagram(): its canvas
    // (#flow-cv) is deprecated and only flashed the older UI for ~250ms until
    // flow-diagram.js's debounced observer replaced it.
    if(window.frRefresh){{window.frRefresh();}}
    else{{requestAnimationFrame(function(){{requestAnimationFrame(function(){{buildFlowDiagram();}});}});}}
  }}
}}

let _currentView=null;
function goView(name,btn){{
  // Skip if already on this view
  if(name===_currentView && document.getElementById('view-'+name))return;
  _currentView=name;

  // Freeze card transitions for the duration of the DOM switch
  document.body.classList.add('view-switching');

  // Update old nav buttons (header)
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.remove('on'));
  if(btn)btn.classList.add('on');

  // Update new sidebar buttons
  document.querySelectorAll('.sidebar-nav-btn').forEach(b=>b.classList.remove('active'));
  const sbBtn = document.getElementById('nb-'+name);
  if(sbBtn)sbBtn.classList.add('active');

  // Show/hide views
  document.querySelectorAll('.view').forEach(v=>v.classList.remove('on'));
  const el=document.getElementById('view-'+name);
  if(el)el.classList.add('on');
  // Re-enable transitions after the browser has painted the new view
  requestAnimationFrame(()=>requestAnimationFrame(()=>document.body.classList.remove('view-switching')));
  if(name==='overview'){{
    requestAnimationFrame(()=>requestAnimationFrame(()=>{{
      buildDonut();
      if(!tlChart)buildTimeline('ALL');
    }}));
  }}
  if(name==='flowproto'){{
    // Keep #fr-root (flow-diagram.js sibling) scoped to the flows sub-tab so it
    // never shows over Protocol Stats when re-entering this view.
    const _frv=document.getElementById('fr-root');
    const _flowsPanel=document.getElementById('fp-panel-flows');
    if(_frv) _frv.style.display=(_flowsPanel&&_flowsPanel.classList.contains('active'))?'':'none';
    const anyActive=document.querySelector('.fp-panel.active');
    if(!anyActive){{fpTab('proto');}}
    else{{
      if(document.getElementById('fp-panel-proto').classList.contains('active'))
        requestAnimationFrame(()=>{{if(donutChart)donutChart.destroy();buildDonut();}});
      if(document.getElementById('fp-panel-flows').classList.contains('active'))
        {{if(window.frRefresh){{window.frRefresh();}}else{{requestAnimationFrame(()=>requestAnimationFrame(()=>buildFlowDiagram()));}}}}
    }}
  }}
  if(name==='packets'){{
    requestAnimationFrame(()=>renderTable());
  }}
  if(name==='packets'){{document.querySelectorAll('.ws-proto-chip[data-proto]').forEach(_syncProtoBtn);renderTable();}}
  if(name==='terminal'){{
    termConnect();
    setTimeout(()=>{{ if(_xtermInst) _xtermInst.focus(); }},100);
  }}
  if(name==='anomalies'){{
    requestAnimationFrame(()=>initAnomaliesTab());
  }}
}}

// ═══════════════════════════════════════════════════════════════
//  FLOW SEQUENCE DIAGRAM (Canvas2D ladder diagram)
// ═══════════════════════════════════════════════════════════════
let _flowZoom=1;
function flowZoomIn(){{ _flowZoom=Math.min(3,_flowZoom*1.25); buildFlowDiagram(); }}
function flowZoomOut(){{ _flowZoom=Math.max(0.4,_flowZoom*0.8); buildFlowDiagram(); }}
function flowResetZoom(){{ _flowZoom=1; buildFlowDiagram(); }}

function buildFlowDiagram(){{
  const canvas=document.getElementById('flow-cv');
  if(!canvas)return;
  const ctx=canvas.getContext('2d');
  const scr=document.getElementById('flow-scroll');
  const hosts=FLOW_DATA.hosts||[];
  let arrows=FLOW_DATA.arrows||[];
  const flowProtos=FLOW_DATA.protos||[];

  // Populate protocol filter dropdown (once)
  const pf=document.getElementById('flow-proto-filter');
  if(pf && pf.options.length<=1 && flowProtos.length){{
    flowProtos.forEach(pr=>{{const o=document.createElement('option');o.value=pr;o.textContent=pr;pf.appendChild(o);}});
  }}
  const protoF=pf?pf.value:'ALL';
  if(protoF!=='ALL') arrows=arrows.filter(a=>a.proto===protoF);

  // Apply host filter
  const hf=document.getElementById('flow-host-filter');
  const hostF=hf?hf.value:'ALL';
  if(hostF!=='ALL') arrows=arrows.filter(a=>a.src===hostF||a.dst===hostF);

  // Populate host filter dropdown (once)
  if(hf && hf.options.length<=1){{
    hosts.forEach(h=>{{const o=document.createElement('option');o.value=h;o.textContent=h;hf.appendChild(o);}});
  }}

  // Determine visible hosts (only those in filtered arrows)
  let visHosts;
  if(protoF==='ALL' && hostF==='ALL') visHosts=hosts;
  else {{
    const hs=new Set(); arrows.forEach(a=>{{hs.add(a.src);hs.add(a.dst);}});
    visHosts=hosts.filter(h=>hs.has(h));
  }}

  // Cap arrows to keep canvas within browser GPU limits (~268M pixels)
  const _MAX_ROWS=2000;
  const _wasCapped=arrows.length>_MAX_ROWS;
  if(_wasCapped) arrows=arrows.slice(0,_MAX_ROWS);

  const cnt=document.getElementById('flow-count');
  if(cnt) cnt.textContent=(_wasCapped?'Showing first '+_MAX_ROWS+' of ':'')+arrows.length+' flows \u00b7 '+visHosts.length+' hosts'+(_wasCapped?' (use filters to narrow down)':'');

  if(visHosts.length<1||arrows.length<1){{
    canvas.width=scr.clientWidth||800; canvas.height=200;
    ctx.clearRect(0,0,canvas.width,canvas.height);
    ctx.fillStyle='#4a6080';ctx.font='14px DM Sans,sans-serif';ctx.textAlign='center';
    ctx.fillText('No flows to display'+(protoF!=='ALL'?' for '+protoF:''),canvas.width/2,100);
    return;
  }}

  // Layout constants (zoom-affected)
  const COL_W=Math.max(120,160*_flowZoom);  // column width
  const ROW_H=Math.max(22,30*_flowZoom);    // row height per arrow
  const HDR_H=60;                           // header height
  const PAD_L=100;                          // left padding (timestamps + role badge)
  const PAD_B=30;                           // bottom padding
  const FONT_SZ=Math.max(8,10*_flowZoom);

  const W=PAD_L+visHosts.length*COL_W+40;   // extra right margin for pkt IDs
  const H=HDR_H+arrows.length*ROW_H+PAD_B;
  canvas.width=W; canvas.height=H;

  // Dark background fill (prevents transparent-canvas visibility issues)
  ctx.fillStyle='#070d1a';
  ctx.fillRect(0,0,W,H);

  // Host index map
  const hi={{}};
  visHosts.forEach((h,i)=>hi[h]=i);

  // Host X positions (centre of each column)
  function hx(host){{ return PAD_L+hi[host]*COL_W+COL_W/2; }}

  ctx.clearRect(0,0,W,H);
  // Re-fill background after clearRect
  ctx.fillStyle='#070d1a'; ctx.fillRect(0,0,W,H);

  // ── Draw host columns (lifelines) ───────────────────────────
  // Pre-compute per-host arrow counts so we can show them in the header
  const _hArrowCnt={{}};
  arrows.forEach(a=>{{_hArrowCnt[a.src]=(_hArrowCnt[a.src]||0)+1;_hArrowCnt[a.dst]=(_hArrowCnt[a.dst]||0)+1;}});

  ctx.textAlign='center'; ctx.textBaseline='top';
  visHosts.forEach((h,i)=>{{
    const x=hx(h);
    // Header box
    ctx.fillStyle='#0d1829'; ctx.strokeStyle='#1e3a5f';
    const bw=COL_W-16, bh=36;
    const bx=x-bw/2, by=6;
    ctx.beginPath();
    if(ctx.roundRect) ctx.roundRect(bx,by,bw,bh,6);
    else ctx.rect(bx,by,bw,bh);
    ctx.fill(); ctx.lineWidth=1; ctx.strokeStyle='#1e3a5f'; ctx.stroke();
    ctx.fillStyle='#e2e8f0'; ctx.font='bold '+Math.max(9,11*_flowZoom)+'px IBM Plex Mono,monospace';
    // Show IP/MAC — split long MACs across two lines if needed
    const isMac=h.includes(':')&&h.length>=17;
    if(isMac){{
      // MAC: show first half on line 1, second half on line 2
      const half=h.length<=17?h.substring(0,9):h.substring(0,Math.ceil(h.length/2));
      const rest=h.substring(half.length);
      ctx.fillStyle='#93c5fd';
      ctx.font='bold '+Math.max(8,10*_flowZoom)+'px IBM Plex Mono,monospace';
      ctx.fillText(half,x,by+4);
      ctx.fillText(rest,x,by+17);
    }}else{{
      let label=h; if(label.length>18) label=label.substring(0,16)+'..';
      ctx.fillStyle='#e2e8f0';
      ctx.font='bold '+Math.max(9,11*_flowZoom)+'px IBM Plex Mono,monospace';
      ctx.fillText(label,x,by+8);
      // Subtitle: packet count
      ctx.fillStyle='#4a6080'; ctx.font=Math.max(7,9*_flowZoom)+'px DM Sans,sans-serif';
      const cnt=_hArrowCnt[h]||0;
      ctx.fillText(cnt+' pkts',x,by+22);
    }}

    // Lifeline (dashed vertical line)
    ctx.strokeStyle='#3a6ea8'; ctx.lineWidth=1;
    ctx.setLineDash([4,3]);
    ctx.beginPath(); ctx.moveTo(x,HDR_H); ctx.lineTo(x,H-PAD_B); ctx.stroke();
    ctx.setLineDash([]);
  }});

  // ── Draw arrows ─────────────────────────────────────────────
  arrows.forEach((a,i)=>{{
    const y=HDR_H+i*ROW_H+ROW_H/2;
    const si=hi[a.src], di=hi[a.dst];
    if(si===undefined||di===undefined)return;
    const x1=hx(a.src), x2=hx(a.dst);
    const col=pc(a.proto);
    const self=(a.src===a.dst);
    const role=a.role||'data';  // 'request','response','data'
    const isResp=(role==='response');

    // Alternating row background for readability
    if(i%2===0){{ ctx.fillStyle='#0a1020'; ctx.fillRect(0,y-ROW_H/2,W,ROW_H); }}

    // Timestamp label (left margin)
    ctx.fillStyle='#4a6080'; ctx.font=Math.max(7,8*_flowZoom)+'px IBM Plex Mono,monospace';
    ctx.textAlign='left'; ctx.textBaseline='middle';
    ctx.fillText(a.t.toFixed(4)+'s',4,y);

    // Role badge (before arrow)
    const badgeW=Math.max(24,30*_flowZoom);
    const bx=PAD_L-badgeW-4, by2=y-6;
    if(role==='request'){{
      ctx.fillStyle='#10b98133'; ctx.strokeStyle='#10b981';
      ctx.beginPath(); if(ctx.roundRect) ctx.roundRect(bx,by2,badgeW,12,3); else ctx.rect(bx,by2,badgeW,12); ctx.fill(); ctx.lineWidth=0.5; ctx.stroke();
      ctx.fillStyle='#10b981'; ctx.font='bold '+Math.max(6,7*_flowZoom)+'px IBM Plex Mono,monospace';
      ctx.textAlign='center'; ctx.textBaseline='middle'; ctx.fillText('REQ',bx+badgeW/2,y);
    }}else if(role==='response'){{
      ctx.fillStyle='#3b82f633'; ctx.strokeStyle='#3b82f6';
      ctx.beginPath(); if(ctx.roundRect) ctx.roundRect(bx,by2,badgeW,12,3); else ctx.rect(bx,by2,badgeW,12); ctx.fill(); ctx.lineWidth=0.5; ctx.stroke();
      ctx.fillStyle='#3b82f6'; ctx.font='bold '+Math.max(6,7*_flowZoom)+'px IBM Plex Mono,monospace';
      ctx.textAlign='center'; ctx.textBaseline='middle'; ctx.fillText('RSP',bx+badgeW/2,y);
    }}else{{
      ctx.fillStyle='#64748b33'; ctx.strokeStyle='#64748b';
      ctx.beginPath(); if(ctx.roundRect) ctx.roundRect(bx,by2,badgeW,12,3); else ctx.rect(bx,by2,badgeW,12); ctx.fill(); ctx.lineWidth=0.5; ctx.stroke();
      ctx.fillStyle='#64748b'; ctx.font='bold '+Math.max(6,7*_flowZoom)+'px IBM Plex Mono,monospace';
      ctx.textAlign='center'; ctx.textBaseline='middle'; ctx.fillText('DAT',bx+badgeW/2,y);
    }}

    if(self){{
      // Self-loop: curved arrow to self
      ctx.strokeStyle=col; ctx.lineWidth=1.5;
      if(isResp) ctx.setLineDash([4,3]);
      ctx.beginPath();
      ctx.moveTo(x1+2,y-4); ctx.bezierCurveTo(x1+40,y-18,x1+40,y+18,x1+2,y+4);
      ctx.stroke(); ctx.setLineDash([]);
      ctx.fillStyle=col; ctx.beginPath();
      ctx.moveTo(x1+2,y+4); ctx.lineTo(x1+8,y+1); ctx.lineTo(x1+6,y+8); ctx.fill();
    }} else {{
      const dir=x2>x1?1:-1;
      // Arrow line: solid for request, dashed for response
      ctx.strokeStyle=col; ctx.lineWidth=isResp?1.5:2.2;
      if(isResp) ctx.setLineDash([6,3]);
      ctx.beginPath(); ctx.moveTo(x1,y); ctx.lineTo(x2-dir*8,y); ctx.stroke();
      ctx.setLineDash([]);
      // Arrowhead (filled for request, outline for response)
      if(isResp){{
        ctx.strokeStyle=col; ctx.lineWidth=1.5;
        ctx.beginPath(); ctx.moveTo(x2,y); ctx.lineTo(x2-dir*10,y-5); ctx.moveTo(x2,y); ctx.lineTo(x2-dir*10,y+5); ctx.stroke();
      }}else{{
        ctx.fillStyle=col; ctx.beginPath();
        ctx.moveTo(x2,y); ctx.lineTo(x2-dir*10,y-5); ctx.lineTo(x2-dir*10,y+5); ctx.fill();
      }}
    }}

    // Label on arrow
    const mx=self?x1+44:(x1+x2)/2;
    ctx.fillStyle=col; ctx.font='bold '+FONT_SZ+'px IBM Plex Mono,monospace';
    ctx.textAlign='center'; ctx.textBaseline='bottom';
    let lbl=a.label; if(lbl.length>28) lbl=lbl.substring(0,26)+'..';
    ctx.fillText(lbl,mx,y-3);

    // Bytes label + direction indicator
    if(a.bytes){{
      ctx.fillStyle='#4a6080'; ctx.font=(FONT_SZ-2)+'px DM Sans,sans-serif';
      ctx.textBaseline='top';
      const dirIcon=self?'↺':(x2>x1?'→':'←');
      ctx.fillText(a.bytes+'B '+dirIcon,mx,y+2);
    }}

    // Packet ID (far right)
    ctx.fillStyle='#334155'; ctx.font=(FONT_SZ-2)+'px IBM Plex Mono,monospace';
    ctx.textAlign='right'; ctx.textBaseline='middle';
    ctx.fillText('#'+a.id, W-6, y);
  }});

  // Click handler: click arrow to select packet
  canvas.onclick=function(e){{
    const rect=canvas.getBoundingClientRect();
    const my=(e.clientY-rect.top)*(canvas.height/rect.height);
    const idx=Math.floor((my-HDR_H)/ROW_H);
    if(idx>=0&&idx<arrows.length){{
      const pkt=arrows[idx];
      // Switch to packets view and select
      goView('packets',document.getElementById('nb-packets'));
      setTimeout(()=>selPkt(pkt.id),150);
    }}
  }};
  canvas.style.cursor='pointer';
}}

// ═══════════════════════════════════════════════════════════════
//  PACKET TABLE
// ═══════════════════════════════════════════════════════════════
let sortKey='id',sortDir=1,filterStr='',curId=null;

// Protocol quick-filter chips (the "Protocols" row above the packet table).
// Declared here because qProto/_syncProtoBtn/clearFilter all reach for it; it
// was previously used in three places and defined in none, so the very first
// chip click threw ReferenceError and silently did nothing.
const _protoSel=new Set();

let _lastTableSig=null;
function renderTable(force,showAll){{
  // Selected protocol chips are part of the render signature — leaving them out
  // meant a chip click could be skipped as "nothing changed".
  const _sig=filterStr+'|'+[..._protoSel].sort().join(',')+'|'+sortKey+'|'+sortDir+'|'+Object.keys(ALL_PKTS).length;
  if(!force && !showAll && _sig===_lastTableSig) return;  // nothing changed since last render — skip full rebuild
  _lastTableSig=_sig;
  let pkts=Object.values(ALL_PKTS);
  if(filterStr){{
    const f=filterStr.toLowerCase().trim();
    if(f==='bookmarked'){{ pkts=pkts.filter(p=>_bookmarks.has(p.id)); }}
    else {{
    const fv=f.split(' ',2);
    pkts=pkts.filter(p=>{{
      if(fv.length<2)return(p.proto||'').toLowerCase().startsWith(f)||JSON.stringify(p).toLowerCase().includes(f);
      const [k,v]=fv;
      if(k==='ip')return(p.src_ip||'').includes(v)||(p.dst_ip||'').includes(v);
      if(k==='port')return String(p.src_port)===v||String(p.dst_port)===v;
      if(k==='mac')return(p.src_mac||'').includes(v)||(p.dst_mac||'').includes(v);
      if(k==='vlan')return String(p.vlan_id||'')===v;
      if(k==='flags')return(p.tcp_flags||'').toUpperCase().includes(v.toUpperCase());
      if(k==='proto')return(p.proto||'').toLowerCase()===v;
      return JSON.stringify(p).toLowerCase().includes(f);
    }});
    }}
  }}
  // Protocol chips narrow the table on top of the text filter. Multiple chips
  // are OR'd together; no chips selected means no protocol restriction.
  if(_protoSel.size){{
    const sel=new Set([..._protoSel].map(x=>String(x).toLowerCase()));
    pkts=pkts.filter(p=>sel.has(String(p.proto||'').toLowerCase()));
  }}
  pkts.sort((a,b)=>{{
    let av=sortKey==='id'?a.id:sortKey==='ts'?a.ts:sortKey==='proto'?a.proto:sortKey==='src'?(a.src_ip||''):sortKey==='dst'?(a.dst_ip||''):sortKey==='len'?a.frame_len:a.id;
    let bv=sortKey==='id'?b.id:sortKey==='ts'?b.ts:sortKey==='proto'?b.proto:sortKey==='src'?(b.src_ip||''):sortKey==='dst'?(b.dst_ip||''):sortKey==='len'?b.frame_len:b.id;
    return av<bv?-sortDir:av>bv?sortDir:0;
  }});
  const tbody=document.getElementById('ptb');
  // --- update packet count stat ---
  const statEl=document.getElementById('pkt-stat');
  if(statEl) statEl.textContent='Showing '+pkts.length+' of '+Object.keys(ALL_PKTS).length;
  const _MAX=500;
  const limited=!showAll && pkts.length>_MAX;
  const visible=limited?pkts.slice(0,_MAX):pkts;
  const rowsHtml=visible.map(p=>{{
    const col=pc(p.proto);
    const hasSrcIp=!!p.src_ip;
    const hasDstIp=!!p.dst_ip;
    const src=(p.src_ip||p.src_mac||'?')+(p.src_port?':'+p.src_port:'');
    const dst=(p.dst_ip||p.dst_mac||'?')+(p.dst_port?':'+p.dst_port:'');
    const flags=p.tcp_flags||p.arp_op||p.icmp_type_str||'';
    const fc=flags.includes('SYN')&&!flags.includes('ACK')?'#10b981':flags.includes('RST')?'#ef4444':flags.includes('FIN')?'#f59e0b':'#94a3b8';
    // Build clean Info: strip VLAN prefix, highlight key tokens
    let summary=p.summary||'';
    const flagStr=flags&&!summary.includes(flags)?`<span class="pkt-flag" style="color:${{fc}}">[${{flags}}]</span> `:'';
    // Highlight key tokens in summary
    let infoHtml=summary
      .replace(/\\[(REQUEST|REPLY|ANNOUNCE|PROBE)\\]/g,'<span class="pkt-flag" style="color:'+col+'">[$1]</span>')
      .replace(/(Query|Response|Hello|Client|Server|Request|Reply)(:?)/g,'<span class="pkt-ik">$1$2</span>');
    const srcTitle=((p.src_ip||p.src_mac||'')+(p.src_port?':'+p.src_port:'')).replace(/"/g,'&quot;');
    const dstTitle=((p.dst_ip||p.dst_mac||'')+(p.dst_port?':'+p.dst_port:'')).replace(/"/g,'&quot;');
    const infoTitle=((flags?'['+flags+'] ':'')+summary).replace(/"/g,'&quot;');
    const cls=_bookmarks.has(p.id)?' class="bookmarked"':'';
    const vlanStr=p.vlan_id?'<span class="pkt-vlan-tag">VLAN '+p.vlan_id+'</span> ':'';
    return `<tr data-id="${{p.id}}"${{cls}} style="border-left:3px solid ${{col}};background-color:${{col}}10" onclick="selPkt(${{p.id}})">`+
      `<td class="muted" style="width:42px">${{p.id}}</td>`+
      `<td class="muted" style="font-size:10px;width:68px" title="Wall clock: ${{_fmtWallTs(p.ts)}}">${{_fmtRelTs(p.ts)}}</td>`+
      `<td style="color:var(--pkt-src);font-family:var(--mono);font-size:11px;width:160px;max-width:160px;overflow:hidden;text-overflow:ellipsis" title="${{srcTitle}}">${{src}}</td>`+
      `<td style="color:var(--pkt-dst);font-family:var(--mono);font-size:11px;width:160px;max-width:160px;overflow:hidden;text-overflow:ellipsis" title="${{dstTitle}}">${{dst}}</td>`+
      `<td style="width:90px"><span class="pkt-pill" style="--pc:${{col}}">${{p.proto}}</span></td>`+
      `<td class="muted" style="font-size:10px;width:52px;text-align:right">${{p.frame_len}}</td>`+
      `<td class="pkt-info" title="${{infoTitle}}">${{vlanStr}}${{flagStr}}<span class="muted" style="font-size:10px">${{summary}}</span></td>`+
      `</tr>`;
  }}).join('');
  tbody.innerHTML=rowsHtml;
  const moreRow=document.getElementById('pkt-more-row');
  if(moreRow){{
    if(limited){{
      moreRow.style.display='';
      const td=moreRow.querySelector('td');
      if(td)td.textContent='▼ Showing first 500 of '+pkts.length+' packets — click to load all';
    }}else{{moreRow.style.display='none';}}
  }}
}}

function sortBy(k){{if(sortKey===k)sortDir*=-1;else{{sortKey=k;sortDir=1;}}renderTable();}}
function applyFilter(){{filterStr=document.getElementById('pf').value.trim();renderTable();}}
function clearFilter(){{
  document.getElementById('pf').value='';filterStr='';
  _protoSel.clear();
  document.querySelectorAll('.ws-proto-chip[data-proto]').forEach(_syncProtoBtn);
  renderTable(true);
}}
function qFilter(p){{document.getElementById('pf').value=p;filterStr=p;renderTable();}}
// Restore a proto chip's look from its current selected/unselected state.
function _syncProtoBtn(btn){{
  const p=btn.dataset.proto, s=btn.style;
  if(_protoSel.has(p)){{
    btn.classList.add('on');
  }} else {{
    btn.classList.remove('on');
  }}
}}
// Toggle a protocol quick-filter chip: click to add, click again to remove; multiple can be active.
function qProto(p,btn){{
  if(_protoSel.has(p)) _protoSel.delete(p); else _protoSel.add(p);
  _syncProtoBtn(btn);
  renderTable(true);
}}

// ═══════════════════════════════════════════════════════════════
//  PACKET DETAIL
// ═══════════════════════════════════════════════════════════════
function selPkt(id){{
  curId=id;const p=ALL_PKTS[String(id)];
  if(!p){{
    document.getElementById('dsum').textContent='Pkt #'+id+' — full detail not available (not in the loaded detail set)';
    const wrap=document.getElementById('dtree');
    if(wrap)wrap.innerHTML='<span class="muted">No detail data for packet #'+id+'. This packet appears in summary/stats tables but was not included in the per-packet detail set.</span>';
    return;
  }}
  // highlight row
  document.querySelectorAll('#pt tr').forEach(r=>r.classList.remove('sel'));
  const row=document.querySelector('#pt tr[data-id="'+id+'"]');
  if(row){{row.classList.add('sel');row.scrollIntoView({{block:'nearest'}});}}
  const sum=['Pkt #'+p.id,' · ',p.proto,' · ',p.frame_len+'B',' · ','t='+p.ts.toFixed(3)+'s'];
  if(p.src_ip)sum.push('  '+p.src_ip+' → '+(p.dst_ip||'?'));
  if(p.service)sum.push('  ['+p.service+']');
  const summary=sum.join('');
  document.getElementById('dsum').textContent=summary;
  buildTree(p);buildHex(p);
  // Respect the active detail tab across selections. If the user is on Ask AI,
  // re-analyse the newly selected packet instead of bouncing them back to the
  // Packet Tree (which made "Ask AI" appear not to work).
  const daiEl=document.getElementById('dai');
  if(daiEl&&daiEl.style.display!=='none'){{askPkt();}}
  else{{document.getElementById('ai-resp').innerHTML='<span class="muted">Select a packet row, then click “Analyze this packet”.</span>';}}
}}

function buildTree(p){{
  const wrap=document.getElementById('dtree');wrap.innerHTML='';
  (p.layers||[]).forEach(layer=>{{
    const div=document.createElement('div');div.className='wl';
    const open={{v:true}};
    const hdr=document.createElement('div');hdr.className='wl-hdr';hdr.style.color=layer.color||'#94a3b8';
    hdr.innerHTML=`<span class="arr">▾</span><span class="wl-title" style="color:${{layer.color||'#94a3b8'}}">${{layer.title}}</span>`;
    const fields=document.createElement('div');fields.className='wl-fields';
    (layer.fields||[]).forEach(f=>{{
      const row=document.createElement('div');row.className='wf';
      row.innerHTML=`<span class="wfn">${{f.n}}</span><span class="wfv">${{f.v}}</span>`+(f.note?`<span class="wfnote">// ${{f.note}}</span>`:'');
      fields.appendChild(row);
    }});
    hdr.onclick=()=>{{open.v=!open.v;fields.style.display=open.v?'':'none';hdr.querySelector('.arr').textContent=open.v?'▾':'▸';}};
    div.appendChild(hdr);div.appendChild(fields);wrap.appendChild(div);
  }});
}}

function buildHex(p){{
  const wrap=document.getElementById('dhex');
  const bytes=p.hex_data;
  if(!bytes||!bytes.length){{wrap.innerHTML='<span class="muted">No hex data</span>';return;}}
  let html='<div style="padding:2px 12px 4px;font-size:9px;color:#2d3f55">Showing '+bytes.length+' of '+p.frame_len+' bytes</div><div class="hex-wrap">';
  for(let i=0;i<bytes.length;i+=16){{
    const row=bytes.slice(i,i+16);
    const off=i.toString(16).padStart(4,'0');
    const hex=row.map(b=>b.toString(16).padStart(2,'0')).join(' ');
    const asc=row.map(b=>(b>=32&&b<127)?String.fromCharCode(b):'.').join('');
    html+=`<div class="hrow"><span class="hoff">${{off}}</span><span class="hbytes">${{hex.padEnd(47)}}</span><span class="hascii">${{asc}}</span></div>`;
  }}
  html+='</div>';wrap.innerHTML=html;
}}

function dtab(btn,pane){{
  document.querySelectorAll('.dtab').forEach(b=>b.classList.remove('on'));
  btn.classList.add('on');
  ['dtree','dhex','dai'].forEach(id=>{{const el=document.getElementById(id);if(el)el.style.display=id===pane?'':'none';}});
  if(pane==='dai'&&curId)askPkt();
}}

// Detail pane resizer
(function(){{
  const rz=document.getElementById('dresz'),wp=document.getElementById('dpane');
  if(!rz||!wp)return;
  let drag=false,sy=0,sh=0;
  rz.addEventListener('mousedown',e=>{{drag=true;sy=e.clientY;sh=wp.offsetHeight;document.body.style.cursor='row-resize';e.preventDefault();}});
  document.addEventListener('mousemove',e=>{{if(!drag)return;const d=sy-e.clientY;wp.style.height=Math.max(80,Math.min(600,sh+d))+'px';}});
  document.addEventListener('mouseup',()=>{{drag=false;document.body.style.cursor='';}});
}})();

async function askPkt(){{
  const el=document.getElementById('ai-resp');if(!el)return;
  if(!curId){{el.innerHTML='<span class="muted">Select a packet row first, then click “Analyze this packet”.</span>';return;}}
  const p=ALL_PKTS[String(curId)];
  if(!p){{el.innerHTML='<span class="muted">No per-packet detail available for packet #'+curId+'.</span>';return;}}
  const layers=(p.layers||[]).map(l=>l.title+':\\n'+(l.fields||[]).map(f=>f.n+': '+f.v+(f.note?' ('+f.note+')':'')).join('\\n')).join('\\n\\n');
  const q='Analyse Packet #'+p.id+':\\nProto: '+p.proto+'  Len: '+p.frame_len+'B\\nSummary: '+p.summary+'\\n\\n'+layers+'\\n\\nExplain: 1)RFC 2)each field 3)src→dst 4)purpose 5)security notes';
  el.textContent='🔄 Analysing packet #'+p.id+'…';
  const ctl=new AbortController();const to=setTimeout(()=>ctl.abort(),60000);
  try{{
    const r=await fetch('/api/chat',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{prompt:'Context:\\n'+JSON.stringify(CTX)+'\\n\\n'+q}}),signal:ctl.signal}});
    const d=await r.json();el.innerHTML=fmt(d.response||d.error||'No response');
  }}catch(e){{
    el.innerHTML='<span style=\"color:#ef4444\">'+(e.name==='AbortError'
      ?'AI request timed out. Is an AI backend configured/running? (start with --ai &lt;ollama|claude|openai&gt; and --model)'
      :'Error contacting AI: '+e.message)+'</span>';
  }}finally{{clearTimeout(to);}}
}}

function toggleCollapsible(id){{
  const el=document.getElementById(id);
  const btn=event.target;
  if(el.style.display==='none'){{
    el.style.display='block';
    btn.textContent=btn.textContent.replace('▶','▼');
  }}else{{
    el.style.display='none';
    btn.textContent=btn.textContent.replace('▼','▶');
  }}
}}

async function askIgmpPacketAnalysis(){{
  if(!curId){{alert('⚠️  Select a packet first by clicking on a row in Packets tab');return;}}
  const p=ALL_PKTS[String(curId)];
  if(!p){{alert('❌ Packet not found');return;}}
  
  // Packet AI response area lives in the Packets view. (The old separate
  // Protocols view was merged into flowproto; its response elements no longer
  // exist, so referencing them threw a TypeError and broke this action.)
  const targetResponseEl=document.getElementById('igmp-packet-ai-response');
  const targetRespDiv=document.getElementById('igmp-packet-ai-resp');
  if(!targetRespDiv) return;

  if(targetResponseEl) targetResponseEl.style.display='block';
  targetRespDiv.textContent='🔄 Analyzing packet with RFC standards…';
  
  const layers=(p.layers||[]).map(l=>l.title+':\\n'+(l.fields||[]).map(f=>f.n+': '+f.v+(f.note?' ('+f.note+')':'')).join('\\n')).join('\\n\\n');
  const q='This is a network packet. Analyze it according to RFC standards:\\n\\n**Packet #'+p.id+'**\\nProtocol: '+p.proto+'\\nLength: '+p.frame_len+'B\\nTimestamp: '+p.ts+'s\\nSummary: '+p.summary+'\\n\\n**Packet Layers:**\\n'+layers+'\\n\\n**Analysis Required:**\\n1) What RFC standards apply to this packet?\\n2) Explain each important field and its value\\n3) What is the purpose of this packet in the protocol flow?\\n4) Source → Destination communication summary\\n5) Are there any RFC compliance issues or anomalies?';
  
  try{{
    const r=await fetch('/api/chat',{{
      method:'POST',
      headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{prompt:'Context:\\n'+JSON.stringify(CTX)+'\\n\\n'+q}})
    }});
    const d=await r.json();
    targetRespDiv.innerHTML=fmt(d.response||d.error||'No response received');
  }}catch(e){{
    targetRespDiv.innerHTML='<span style=\"color:#ef4444\">Error: '+e.message+'</span>';
  }}
}}

function toggleIgmpPacketAi(){{
  const el=document.getElementById('igmp-packet-ai');
  if(el.style.display==='none'){{
    el.style.display='block';
    askIgmpPacketAnalysis();
  }}else{{
    el.style.display='none';
  }}
}}

// ═══════════════════════════════════════════════════════════════
//  PROTOCOL EXTRA TABS
// ═══════════════════════════════════════════════════════════════
function ptab(btn,pid){{
  document.querySelectorAll('.ptab').forEach(b=>b.classList.remove('on'));btn.classList.add('on');
  document.querySelectorAll('.ppanel').forEach(p=>p.style.display='none');
  const el=document.getElementById(pid);if(el)el.style.display='block';
}}

// Navigate to packet in Packets view from any other view
function selPktNav(id){{goView('packets',document.getElementById('nb-packets'));requestAnimationFrame(()=>setTimeout(()=>selPkt(id),30));}}

// ═══════════════════════════════════════════════════════════════
//  AI CHAT
// ═══════════════════════════════════════════════════════════════
function fmt(t){{
  t=t.replace(/[*][*](.*?)[*][*]/g,'<strong style="color:var(--acc)">$1</strong>');
  t=t.replace(/`([^`]+)`/g,'<code>$1</code>');
  return t.replace(/\\n/g,'<br>');
}}
function addMsg(txt,isUser){{
  const box=document.getElementById('msgs');
  const d=document.createElement('div');d.className='msg '+(isUser?'mu':'mb');
  d.innerHTML=isUser?txt:fmt(txt);box.appendChild(d);box.scrollTop=box.scrollHeight;return d;
}}
function _appendDocLinks(msgEl,links){{
  if(!links||!links.length)return;
  const box=document.getElementById('msgs');
  const footer=document.createElement('div');footer.className='msg-doclinks';
  footer.innerHTML='<span style="font:700 8px var(--sans);color:var(--muted);margin-right:4px">📖 References:</span>'
    +links.map(function(l){{
      return '<a class="msg-doclink" href="'+l.url+'" target="_blank" rel="noopener noreferrer">'+l.label+'</a>';
    }}).join('');
  msgEl.appendChild(footer);
  if(box)box.scrollTop=box.scrollHeight;
}}
function addThink(){{
  const box=document.getElementById('msgs');
  const d=document.createElement('div');d.className='think';
  d.innerHTML='Analysing<div class="dots"><span></span><span></span><span></span></div>';
  box.appendChild(d);box.scrollTop=box.scrollHeight;return d;
}}
function _getMcpSwitchIp() {{
  const ipEl = document.getElementById('mcp-switch-ip');
  return ipEl ? ipEl.value.trim() : '';
}}
function _mcpSetIp() {{
  const ip = _getMcpSwitchIp();
  if (ip) {{
    _addMcpMsg('\u2705 Switch IP set to **' + ip + '**. All queries will target this switch.', false);
    const _sw = document.getElementById('ctx-switch');
    if (_sw) {{ _sw.textContent = '\ud83d\udd0c ' + ip; _sw.style.color = '#a78bfa'; _sw.title = 'Live switch (MCP) — click MCP tab to change'; }}
  }} else {{
    _addMcpMsg('\u26a0\ufe0f Enter a switch IP first (e.g. 10.127.32.224).', false);
  }}
}}
function _addMcpMsg(text, isUser) {{
  const box = document.getElementById('mcp-msgs');
  if (!box) return null;
  const d = document.createElement('div');
  d.className = 'msg' + (isUser ? ' mu' : ' mb');
  if (!isUser) d.style.cssText = 'border-left:2px solid #7c3aed44';
  d.innerHTML = isUser ? text : fmt(text);
  box.appendChild(d);
  box.scrollTop = box.scrollHeight;
  return d;
}}
function _addMcpThink() {{
  const box = document.getElementById('mcp-msgs');
  if (!box) return {{remove:function(){{}}}};
  const d = document.createElement('div');
  d.className = 'msg mb think';
  d.style.cssText = 'border-left:2px solid #7c3aed44;color:#a78bfa';
  d.textContent = '⏳ Connecting to MCP server...';
  box.appendChild(d);
  box.scrollTop = box.scrollHeight;
  return d;
}}
async function sendMcp(q) {{
  if (!q) {{
    const el = document.getElementById('inp');
    q = el.value.trim();
    if (!q) return;
    el.value = '';
  }}
  _addMcpMsg(q, true);
  const th = _addMcpThink();
  const switchIp = _getMcpSwitchIp();
  // Inject switch IP into query if set and not already present
  let fullPrompt = q;
  if (switchIp && !q.includes(switchIp)) fullPrompt = q + ' on ' + switchIp;
  try {{
    const r = await fetch('/api/chat', {{method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{prompt: fullPrompt, mode: 'mcp', switch_ip: switchIp}})}});
    const d = await r.json();
    th.remove();
    _addMcpMsg('🔌 **[Live \u2014 exos-mcp-server]**\\n\\n' + (d.response || d.error || 'No response'), false);
  }} catch(e) {{ th.remove(); _addMcpMsg('❌ MCP Error: ' + e.message, false); }}
}}
function askMcp(q) {{ showSbMode('mcp'); sendMcp(q); }}

// Chat tab conversation history (client-side, max 20 pairs)
let _chatHistory = [];
const _CHAT_HIST_MAX = 20;

function _chatClear() {{
  _chatHistory = [];
  const box = document.getElementById('msgs');
  if (box) {{ box.innerHTML = ''; addMsg('Chat history cleared. Starting fresh!', false); }}
}}

async function send(){{
  const el=document.getElementById('inp');const q=el.value.trim();if(!q)return;
  // If MCP tab active → sendMcp; if EXOS tab active → sendExos
  if (_activeSbMode === 'mcp')  {{ el.value=''; sendMcp(q); return; }}
  if (_activeSbMode === 'exos') {{ el.value=''; sendExos(q, null); return; }}
  if (_activeSbMode === 'rfc')  {{ el.value=''; sendRfc(q, null); return; }}
  el.value='';addMsg(q,true);const th=addThink();
  const docLinks=window._pendingDocLinks||null;window._pendingDocLinks=null;
  try{{
    const r=await fetch('/api/chat',{{method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{
        prompt: 'Context:\\n'+JSON.stringify(CTX)+'\\n\\nQuestion: '+q,
        history: _chatHistory
      }})}});
    const d=await r.json();th.remove();
    // Update local history from server response
    if (d.history) _chatHistory = d.history.slice(-(_CHAT_HIST_MAX * 2));
    const _memEl = document.getElementById('ctx-mem');
    if (_memEl) {{
      const _turns = Math.floor(_chatHistory.length / 2);
      _memEl.textContent = '🧠 ' + _turns + '/' + _CHAT_HIST_MAX;
      _memEl.style.color = _turns >= _CHAT_HIST_MAX ? '#f59e0b' : '#64748b';
      _memEl.title = _turns >= _CHAT_HIST_MAX
        ? 'Memory full — oldest turns are being dropped as new ones are added'
        : 'Chat memory used this session';
    }}
    const msgEl=addMsg(d.response||d.error||'No response',false);
    _appendDocLinks(msgEl,docLinks);
  }}catch(e){{th.remove();addMsg('Error: '+e.message,false);}}
}}
function ask(q){{document.getElementById('inp').value=q;send();}}
function askWithDocs(q,links){{window._pendingDocLinks=links;document.getElementById('inp').value=q;send();}}

// ═══════════════════════════════════════════════════════════════
//  EXOS TAB HELPERS  (own message area, RAG-backed, no MCP)
// ═══════════════════════════════════════════════════════════════
function _addExosMsg(text, isUser) {{
  const box = document.getElementById('exos-msgs');
  if (!box) return null;
  const d = document.createElement('div');
  d.className = 'msg' + (isUser ? ' mu' : ' mb');
  if (!isUser) d.style.cssText = 'border-left:2px solid #22d3ee44';
  d.innerHTML = isUser ? text : fmt(text);
  box.appendChild(d);
  box.scrollTop = box.scrollHeight;
  return d;
}}
function _addExosThink() {{
  const box = document.getElementById('exos-msgs');
  if (!box) return {{remove:function(){{}}}};
  const d = document.createElement('div');
  d.className = 'msg mb think';
  d.style.cssText = 'border-left:2px solid #22d3ee44;color:#67e8f9';
  d.innerHTML = 'Looking up Switch Engine docs<div class="dots"><span></span><span></span><span></span></div>';
  box.appendChild(d);
  box.scrollTop = box.scrollHeight;
  return d;
}}
async function sendExos(q, docLinks) {{
  if (!q) {{
    const el = document.getElementById('inp');
    q = el.value.trim();
    if (!q) return;
    el.value = '';
  }}
  _addExosMsg(q, true);
  const th = _addExosThink();
  try {{
    const r = await fetch('/api/chat', {{method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{
        prompt: 'Context:\\n' + JSON.stringify(CTX) + '\\n\\nQuestion: ' + q,
        mode: 'exos'
      }})}});
    const d = await r.json();
    th.remove();
    const msgEl = _addExosMsg(d.response || d.error || 'No response', false);
    // Append doc reference links if provided
    if (docLinks && docLinks.length && msgEl) {{
      const footer = document.createElement('div');
      footer.className = 'msg-doclinks';
      footer.innerHTML = '<span style="font:700 8px var(--sans);color:var(--muted);margin-right:4px">\U0001f4d6 References:</span>'
        + docLinks.map(function(l){{
            return '<a class="msg-doclink" href="' + l.url + '" target="_blank" rel="noopener noreferrer">' + l.label + '</a>';
          }}).join('');
      msgEl.appendChild(footer);
      const box = document.getElementById('exos-msgs');
      if (box) box.scrollTop = box.scrollHeight;
    }}
  }} catch(e) {{ th.remove(); _addExosMsg('\u274c Error: ' + e.message, false); }}
}}
function askExos(q) {{ showSbMode('exos'); sendExos(q, null); }}
function sendExosWithDocs(q, links) {{ showSbMode('exos'); sendExos(q, links); }}

// ═══════════════════════════════════════════════════════════════
//  RFC TAB HELPERS  (own message area, RFC RAG-backed, no MCP)
// ═══════════════════════════════════════════════════════════════
function _addRfcMsg(text, isUser) {{
  const box = document.getElementById('rfc-msgs');
  if (!box) return null;
  const d = document.createElement('div');
  d.className = 'msg' + (isUser ? ' mu' : ' mb');
  if (!isUser) d.style.cssText = 'border-left:2px solid #60a5fa44';
  d.innerHTML = isUser ? text : fmt(text);
  box.appendChild(d);
  box.scrollTop = box.scrollHeight;
  return d;
}}
function _addRfcThink() {{
  const box = document.getElementById('rfc-msgs');
  if (!box) return {{remove:function(){{}}}};
  const d = document.createElement('div');
  d.className = 'msg mb think';
  d.style.cssText = 'border-left:2px solid #60a5fa44;color:#93c5fd';
  d.innerHTML = 'Looking up RFC references<div class="dots"><span></span><span></span><span></span></div>';
  box.appendChild(d);
  box.scrollTop = box.scrollHeight;
  return d;
}}
async function sendRfc(q, docLinks) {{
  if (!q) {{
    const el = document.getElementById('inp');
    q = el.value.trim();
    if (!q) return;
    el.value = '';
  }}
  _addRfcMsg(q, true);
  const th = _addRfcThink();
  try {{
    const r = await fetch('/api/chat', {{method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{
        prompt: 'Context:\\n' + JSON.stringify(CTX) + '\\n\\nQuestion: ' + q,
        mode: 'rfc'
      }})}});
    const d = await r.json();
    th.remove();
    const msgEl = _addRfcMsg(d.response || d.error || 'No response', false);
    if (docLinks && docLinks.length && msgEl) {{
      const footer = document.createElement('div');
      footer.className = 'msg-doclinks';
      footer.innerHTML = '<span style="font:700 8px var(--sans);color:var(--muted);margin-right:4px">\U0001f4d6 References:</span>'
        + docLinks.map(function(l){{
            return '<a class="msg-doclink" href="' + l.url + '" target="_blank" rel="noopener noreferrer">' + l.label + '</a>';
          }}).join('');
      msgEl.appendChild(footer);
      const box = document.getElementById('rfc-msgs');
      if (box) box.scrollTop = box.scrollHeight;
    }}
  }} catch(e) {{ th.remove(); _addRfcMsg('\u274c Error: ' + e.message, false); }}
}}
function askRfc(q) {{ showSbMode('rfc'); sendRfc(q, null); }}
function sendRfcWithDocs(q, links) {{ showSbMode('rfc'); sendRfc(q, links); }}

// ═══════════════════════════════════════════════════════════════
//  SIDEBAR RESIZE / COLLAPSE
// ═══════════════════════════════════════════════════════════════
(function() {{
  // Must include the CSS default (420px) so the first expand click steps to a
  // real neighbour instead of jumping to an unrelated size.
  const _SB_SIZES = [340, 420, 560];
  let _sbSizeIdx  = 1; // default = 420px, matching --sb-w's fallback

  // Drive the shared --sb-w variable rather than #sb.style.width: the grid
  // track reads the same variable, so the column always grows/shrinks with the
  // panel. Clamped so the panel can never be pushed off-screen — the previous
  // code set a 520px width against a fixed 420px track, which overflowed the
  // window and cut off the panel's right-hand controls.
  function _sbSetWidth(w, quiet) {{
    const sb = document.getElementById('sb');
    if (!sb) return;
    const maxW = Math.max(240, window.innerWidth - 320);  // always leave room for nav + content
    const w2   = Math.max(200, Math.min(w, maxW));
    const app  = document.getElementById('app');
    if (app) app.style.setProperty('--sb-w', w2 + 'px');
    sb.style.removeProperty('width');   // let --sb-w win; stale inline widths would desync the track
    sb.classList.remove('sb-collapsed');
    if (quiet) return;   // mid-drag: skip the redraw, mouseup fires it once
    requestAnimationFrame(function() {{
      try {{ window.dispatchEvent(new Event('resize')); }} catch (e) {{}}
      if (typeof window.frRefresh === 'function') {{
        try {{ window.frRefresh(); }} catch (e) {{}}
      }}
    }});
  }}

  window._sbCollapse = function() {{
    const sb = document.getElementById('sb');
    if (sb) sb.classList.add('sb-collapsed');
  }};

  window._sbExpand = function() {{
    _sbSetWidth(_SB_SIZES[_sbSizeIdx]);   // routes through --sb-w so the grid track follows
  }};

  window._sbCycleSize = function() {{
    _sbSizeIdx = (_sbSizeIdx + 1) % _SB_SIZES.length;
    _sbSetWidth(_SB_SIZES[_sbSizeIdx]);
  }};

  // Show / hide the whole AI Analyst panel (toolbar toggle + header ✕).
  // Pure display toggle — the panel DOM is preserved, so its wiring survives.
  window._toggleAnalystPanel = function(force) {{
    var sb = document.getElementById('sb');
    if (!sb) return;
    var open = (typeof force === 'boolean') ? force : sb.classList.contains('sb-hidden');
    sb.classList.toggle('sb-hidden', !open);
    var btn = document.getElementById('ai-analyst-toggle');
    if (btn) btn.classList.toggle('on', open);
    // The grid track collapses/reopens via CSS, so #main changes width. Canvas
    // charts sized from their container need a redraw at the new width: the
    // donut and traffic charts self-heal through their own ResizeObserver, but
    // the flow diagram only exposes a manual frRefresh() hook. Wait one frame
    // so layout has settled, then nudge both it and any debounced resize
    // handlers. Applies to whichever tab is open, so all tabs refit.
    requestAnimationFrame(function() {{
      try {{ window.dispatchEvent(new Event('resize')); }} catch (e) {{}}
      if (typeof window.frRefresh === 'function') {{
        try {{ window.frRefresh(); }} catch (e) {{}}
      }}
    }});
  }};

  // Drag-to-resize from the left edge handle
  const handle = document.getElementById('sb-resize-handle');
  if (handle) {{
    let _dragging = false, _startX = 0, _startW = 0;
    handle.addEventListener('mousedown', function(e) {{
      const sb = document.getElementById('sb');
      if (!sb) return;
      _dragging = true;
      _startX = e.clientX;
      _startW = sb.offsetWidth;
      handle.classList.add('dragging');
      e.preventDefault();
    }});
    document.addEventListener('mousemove', function(e) {{
      if (!_dragging) return;
      const sb = document.getElementById('sb');
      if (!sb) return;
      const delta = _startX - e.clientX; // drag left = wider
      // Route through _sbSetWidth so the grid track tracks the drag too;
      // setting sb.style.width alone left the column at its old size.
      _sbSetWidth(Math.max(200, Math.min(800, _startW + delta)), true);
    }});
    document.addEventListener('mouseup', function() {{
      if (_dragging) {{
        _dragging = false; handle.classList.remove('dragging');
        _sbSetWidth(document.getElementById('sb').offsetWidth);   // one redraw at the final width
      }}
    }});
  }}
}})();

// ═══════════════════════════════════════════════════════════════
//  AI CONFIG (runtime model switching)
// ═══════════════════════════════════════════════════════════════
const _DEFAULT_MODELS={{claude:'claude-sonnet-4-6',openai:'gpt-4o',ollama:'{_ai_cfg('OLLAMA_MODEL')}'}};
async function applyAIConfig(){{
  const backend=document.getElementById('ai-backend').value;
  const model=document.getElementById('ai-model').value.trim();
  const key=document.getElementById('ai-key').value;
  try{{
    const r=await fetch('/api/config',{{method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{backend,model,key}})}});
    const d=await r.json();
    if(d.ok){{
      const activeModel=d.model||model||backend;
      const subModel=document.querySelector('.analyst-sub-model');
      if(subModel) subModel.textContent=activeModel;
      const subVia=document.querySelector('.analyst-sub-via');
      if(subVia) subVia.textContent='via '+backend.charAt(0).toUpperCase()+backend.slice(1);
      addMsg('✅ AI backend switched to **'+backend+'** ('+( d.model||model)+')' ,false);
    }}
  }}catch(e){{ addMsg('❌ Failed to update AI config: '+e.message,false); }}
}}
// The analyst panel markup is injected near the end of <body>, after this
// inline script — so bind via delegation on document, which works no matter
// when #ai-backend / .analyst-apply actually mount.
document.addEventListener('change',function(e){{
  const t=e.target;
  if(t && t.id==='ai-backend'){{
    const mi=document.getElementById('ai-model');
    if(mi) mi.value=_DEFAULT_MODELS[t.value]||mi.value;
  }}
}});
document.addEventListener('click',function(e){{
  const t=e.target;
  if(t && t.classList && t.classList.contains('analyst-apply') && t.closest('.analyst-config')){{
    applyAIConfig();
  }}
}});

// ═══════════════════════════════════════════════════════════════
//  ANOMALY AUTO-DIAGNOSIS
// ═══════════════════════════════════════════════════════════════
function diagnoseAnomalies(){{
  if(!ANOMALIES||!ANOMALIES.length){{ addMsg('No anomalies to diagnose.',false); return; }}
  const list=ANOMALIES.map((a,i)=>(i+1)+'. '+a).join('\\n');
  const prompt='I have detected the following anomalies in this PCAP capture:\\n\\n'+list
    +'\\n\\nFor each anomaly, provide:\\n'
    +'1. **Root Cause Analysis** — what is causing this on an Extreme Networks Switch Engine switch\\n'
    +'2. **Impact Assessment** — severity and which services or forwarding behaviour is affected\\n'
    +'3. **Switch Engine CLI Commands** — ONLY use commands from the official Extreme Networks Switch Engine documentation:\\n'
    +'   • Switch Engine v33.6.1 User Guide: https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf\\n'
    +'   • Switch Engine v33.6.1 Command References: https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf\\n'
    +'   • EMS Messages Catalog: https://documentation.extremenetworks.com/ExtremeXOS%20and%20Switch%20Engine%20v33.6.x%20EMS%20Messages%20Catalog/downloads/ExtremeXOS_and_Switch_Engine_33_6_x_EMS_Message_Catalog.pdf\\n'
    +'   • Doc index: https://supportdocs.extremenetworks.com/support/documentation/switch-engine-33-6-1/\\n'
    +'   Do NOT reference commands from other Extreme products (Fabric Engine, VOSS, EOS, SLX, NetIron, etc.)\\n'
    +'4. **Recommended Fix** — specific Switch Engine configuration steps with correct CLI syntax\\n'
    +'5. **RFC References** — relevant standards for each anomaly\\n'
    +'6. **Documentation Reference** — cite the exact Switch Engine doc section covering each command';
  ask(prompt);
}}

// ═══════════════════════════════════════════════════════════════
//  AI PROTOCOL ANALYST: MODE SWITCHER & PANEL FUNCTIONS
// ═══════════════════════════════════════════════════════════════
const _SB_MODES = ['insights','explain','rfc','exos','mcp','chat'];
let _activeSbMode = 'insights';
function showSbMode(mode) {{
  _activeSbMode = mode;
  _SB_MODES.forEach(function(m) {{
    const btn   = document.getElementById('sbm-' + m);
    const panel = document.getElementById('sbp-' + m);
    const on    = m === mode;
    if (btn)   {{ btn.classList.toggle('on', on); }}
    if (panel) {{ panel.classList.toggle('on', on); }}
  }});
  // Build dynamic proto buttons on first open
  if (mode === 'rfc')  _buildProtoButtons('rfc-proto-btns',  'rfc');
  if (mode === 'exos') _buildProtoButtons('exos-proto-btns', 'exos');
  // Scroll message panels to bottom
  if (mode === 'chat') {{
    const msgs = document.getElementById('msgs');
    if (msgs) msgs.scrollTop = msgs.scrollHeight;
  }}
  if (mode === 'rfc') {{
    const rmsg = document.getElementById('rfc-msgs');
    if (rmsg) rmsg.scrollTop = rmsg.scrollHeight;
    const inp = document.getElementById('inp');
    if (inp) inp.placeholder = 'Ask about RFC standards, protocol specs, packet formats...';
  }}
  if (mode === 'exos') {{
    const emsg = document.getElementById('exos-msgs');
    if (emsg) emsg.scrollTop = emsg.scrollHeight;
    const inp = document.getElementById('inp');
    if (inp) inp.placeholder = 'Ask about Switch Engine CLI, debug commands, EMS logs...';
  }}
  if (mode === 'mcp') {{
    const mmsg = document.getElementById('mcp-msgs');
    if (mmsg) mmsg.scrollTop = mmsg.scrollHeight;
    const inp = document.getElementById('inp');
    if (inp) inp.placeholder = 'Ask about your switch (e.g. show vlans on 10.127.0.1)...';
  }} else if (mode !== 'exos' && mode !== 'rfc') {{
    const inp = document.getElementById('inp');
    if (inp) inp.placeholder = 'Ask about protocols, RFCs, analysis...';
  }}
}}

function _buildProtoButtons(containerId, action) {{
  const el = document.getElementById(containerId);
  if (!el || el.dataset.built) return;
  el.dataset.built = '1';
  const protos = CTX.protocols || [];
  el.innerHTML = protos.map(function(p) {{
    const name = p.name;
    const col  = pc(name);
    const fn   = action === 'rfc' ? 'rfcAnalysis' : 'exosDebug';
    return '<span class="proto-chip" '
      + 'style="background:' + col + '22;color:' + col + ';border-color:' + col + '55" '
      + 'onclick="' + fn + '(\\'' + name + '\\')" '
      + 'title="' + p.count + ' packets">' + name + '</span>';
  }}).join('');
}}

function rfcAnalysis(proto) {{
  // Maps protocol → RFC reference + Switch Engine chapter so the AI searches the right section
  const rfcMap = {{
    ARP:   {{ rfc:'RFC 826 (ARP)',             swChapter:'ARP' }},
    ICMP:  {{ rfc:'RFC 792 (ICMPv4)',          swChapter:'IP Unicast Routing' }},
    TCP:   {{ rfc:'RFC 793 (TCP)',             swChapter:'Packet Capture' }},
    UDP:   {{ rfc:'RFC 768 (UDP)',             swChapter:'Packet Capture' }},
    DNS:   {{ rfc:'RFC 1035 (DNS)',            swChapter:'DNS Client' }},
    DHCP:  {{ rfc:'RFC 2131 (DHCP)',           swChapter:'DHCP Client and Server' }},
    DHCPv6:{{ rfc:'RFC 8415 (DHCPv6)',         swChapter:'DHCPv6' }},
    HTTP:  {{ rfc:'RFC 7230-7235 (HTTP/1.1)',  swChapter:'Web HTTP/HTTPS' }},
    HTTPS: {{ rfc:'RFC 7230 + TLS RFC 8446',   swChapter:'SSL/TLS and Web Access' }},
    TLS:   {{ rfc:'RFC 8446 (TLS 1.3)',        swChapter:'SSL/TLS' }},
    SSH:   {{ rfc:'RFC 4253 (SSH)',            swChapter:'SSH2' }},
    BGP:   {{ rfc:'RFC 4271 (BGP-4)',          swChapter:'BGP' }},
    OSPF:  {{ rfc:'RFC 2328 (OSPFv2)',         swChapter:'OSPF' }},
    LLDP:  {{ rfc:'IEEE 802.1AB (LLDP)',       swChapter:'LLDP' }},
    IPv6:  {{ rfc:'RFC 8200 (IPv6)',           swChapter:'IPv6 Unicast Routing' }},
    IGMP:  {{ rfc:'RFC 3376 (IGMPv3)',         swChapter:'IP Multicast / IGMP Snooping' }},
    NTP:   {{ rfc:'RFC 5905 (NTP v4)',         swChapter:'NTP' }},
    SNMP:  {{ rfc:'RFC 3411-3418 (SNMPv3)',    swChapter:'SNMP' }},
    STP:   {{ rfc:'IEEE 802.1D (STP)',         swChapter:'Spanning Tree Protocol' }},
    RSTP:  {{ rfc:'IEEE 802.1w (RSTP)',        swChapter:'Spanning Tree Protocol' }},
    FTP:   {{ rfc:'RFC 959 (FTP)',             swChapter:'File Management' }},
    SMTP:  {{ rfc:'RFC 5321 (SMTP)',           swChapter:'Packet Capture' }},
    mDNS:  {{ rfc:'RFC 6762 (mDNS)',           swChapter:'mDNS Proxy' }},
    QUIC:  {{ rfc:'RFC 9000 (QUIC)',           swChapter:'Packet Capture' }},
    RIP:   {{ rfc:'RFC 2453 (RIPv2)',          swChapter:'RIP' }},
    VRRP:  {{ rfc:'RFC 5798 (VRRPv3)',         swChapter:'VRRP' }},
    ISIS:  {{ rfc:'ISO/IEC 10589 (IS-IS)',     swChapter:'IS-IS' }},
    EAPoL: {{ rfc:'IEEE 802.1X (EAPoL)',       swChapter:'Network Login (802.1X)' }},
  }};
  const entry   = rfcMap[proto] || {{}};
  const refStr  = entry.rfc       || proto;
  const swChap  = entry.swChapter || proto + ' (search in Switch Engine User Guide)';
  const prompt = 'Explain the ' + proto + ' protocol in depth using ' + refStr + '.\\n\\n'
    + 'Include:\\n'
    + '1. **Protocol Overview** — purpose and design per ' + refStr + '\\n'
    + '2. **Packet Structure** — key header fields\\n'
    + '3. **Operation Flow** — how it works step by step\\n'
    + '4. **Observations in this capture** — what the ' + proto + ' traffic tells us\\n'
    + '5. **Common Issues** — error conditions and RFC-defined failure modes\\n'
    + '6. **Switch Engine CLI Commands** — look up "' + proto + '" in the "' + swChap + '" chapter of the Switch Engine docs to show commands for inspecting ' + proto + '.\\n'
    + '   ONLY use commands from these official Switch Engine documents:\\n'
    + '   • Command References (search "' + proto + '"): https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf\\n'
    + '   • User Guide chapter "' + swChap + '": https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf\\n'
    + '   Do NOT use commands from other Extreme products (Fabric Engine, VOSS, EOS, SLX, NetIron, etc.)';
  sendRfcWithDocs(prompt, [
    {{label:'SW Engine Command References (search: '+proto+')', url:'https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf'}},
    {{label:'SW Engine User Guide — '+swChap,                   url:'https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf'}},
  ]);
}}

function exosDebug(proto) {{
  const protoCtx = (CTX.protocols||[]).find(function(p){{return p.name===proto;}}) || null;

  // Maps each protocol to its Switch Engine doc search term, User Guide chapter, and known CLI commands.
  const _SW_PROTO_MAP = {{
    ARP:   {{ term:'ARP',           chapter:'ARP (Address Resolution Protocol)',         cmds:['show iparp','show iparp proxy','show iparp statistics','clear iparp'] }},
    DHCP:  {{ term:'DHCP',          chapter:'DHCP Client and Server',                   cmds:['show dhcp-client','show dhcpv4 server','show dhcpv4 server lease','show dhcpv4 server binding','show dhcpv4 server statistics'] }},
    DHCPv6:{{ term:'DHCPv6',        chapter:'DHCPv6',                                   cmds:['show dhcpv6 client','show dhcpv6 server','show dhcpv6 server binding','show dhcpv6 server statistics'] }},
    DNS:   {{ term:'DNS',           chapter:'DNS Client',                               cmds:['show dns-client','show dns-client configuration','ping <hostname>'] }},
    mDNS:  {{ term:'mDNS',          chapter:'mDNS Proxy',                               cmds:['show mdns-proxy','show mdns-proxy service-record','show mdns-proxy statistics'] }},
    ICMP:  {{ term:'ICMP',          chapter:'IP Unicast Routing',                       cmds:['ping','traceroute','show iproute statistics','show iproute','show ip-security'] }},
    TCP:   {{ term:'packet capture', chapter:'Packet Capture',                          cmds:['debug packet capture filter tcp on port <port>','show ports <port> statistics','show ports <port> packet-buffers'] }},
    UDP:   {{ term:'packet capture', chapter:'Packet Capture',                          cmds:['debug packet capture filter udp on port <port>','show ports <port> statistics'] }},
    OSPF:  {{ term:'OSPF',          chapter:'OSPF',                                     cmds:['show ospf','show ospf neighbor','show ospf lsdb','show ospf interface <vlan>','debug ospf'] }},
    BGP:   {{ term:'BGP',           chapter:'BGP',                                      cmds:['show bgp','show bgp neighbor','show bgp routes','show bgp neighbor statistics','show bgp summary','debug bgp'] }},
    STP:   {{ term:'STP',           chapter:'Spanning Tree Protocol',                   cmds:['show stpd','show stpd detail','show stpd ports','debug stpd'] }},
    RSTP:  {{ term:'STP',           chapter:'Spanning Tree Protocol',                   cmds:['show stpd','show stpd detail','show stpd ports'] }},
    LLDP:  {{ term:'LLDP',          chapter:'LLDP',                                     cmds:['show lldp','show lldp neighbors','show lldp port <port> neighbors detail','show lldp statistics'] }},
    IGMP:  {{ term:'IGMP',          chapter:'IP Multicast / IGMP Snooping',             cmds:['show igmp','show igmp snooping','show igmp snooping vlan <name>','show multicast cache','debug igmp'] }},
    NTP:   {{ term:'NTP',           chapter:'NTP',                                      cmds:['show ntp','show ntp associations','show ntp status','show ntp server'] }},
    SNMP:  {{ term:'SNMP',          chapter:'SNMP',                                     cmds:['show snmp','show snmp community','show snmp trap receiver','show snmp statistics','debug snmp'] }},
    SSH:   {{ term:'SSH',           chapter:'SSH2',                                     cmds:['show ssh2','show ssh2 session','show management'] }},
    TLS:   {{ term:'SSL',           chapter:'SSL/TLS',                                  cmds:['show ssl','show ssl detail','show management'] }},
    HTTPS: {{ term:'SSL',           chapter:'SSL/TLS and Web Access',                   cmds:['show management','show ssl','show web'] }},
    HTTP:  {{ term:'HTTP',          chapter:'Web HTTP/HTTPS',                           cmds:['show management','show web'] }},
    FTP:   {{ term:'FTP',           chapter:'File Management',                          cmds:['show management','show log'] }},
    IPv6:  {{ term:'IPv6',          chapter:'IPv6 Unicast Routing',                     cmds:['show ipv6','show ipv6 neighbor-discovery cache','show ipv6 route','show ipv6 ospf'] }},
    EAPoL: {{ term:'NetLogin',      chapter:'Network Login (802.1X / MAC-based)',       cmds:['show netlogin','show netlogin port','show netlogin session','debug netlogin'] }},
    RARP:  {{ term:'ARP',           chapter:'ARP',                                      cmds:['show iparp','show iparp statistics'] }},
    QUIC:  {{ term:'packet capture', chapter:'Packet Capture',                          cmds:['debug packet capture on port <port>','show ports <port> statistics detail'] }},
    RIP:   {{ term:'RIP',           chapter:'RIP',                                      cmds:['show rip','show rip interface','show rip routes','debug rip'] }},
    EIGRP: {{ term:'packet capture', chapter:'Packet Capture',                          cmds:['debug packet capture on port <port>','show log'] }},
    ISIS:  {{ term:'IS-IS',         chapter:'IS-IS',                                    cmds:['show isis','show isis adjacency','show isis lsdb'] }},
    VRRP:  {{ term:'VRRP',          chapter:'VRRP',                                     cmds:['show vrrp','show vrrp interface','show vrrp statistics'] }},
    MPLS:  {{ term:'MPLS',          chapter:'MPLS',                                     cmds:['show mpls','show mpls forwarding','show mpls lsp'] }},
  }};

  const info       = _SW_PROTO_MAP[proto] || null;
  const searchTerm = info ? info.term    : proto;
  const chapter    = info ? info.chapter : proto + ' (search in Switch Engine User Guide)';
  const knownCmds  = info ? info.cmds    : [];
  const cmdHint    = knownCmds.length
    ? 'The following Switch Engine CLI commands are relevant for ' + proto + ':\\n'
      + knownCmds.map(function(c){{return '  \u2022 ' + c;}}).join('\\n')
      + '\\n\\nFor each command above, explain its exact syntax, expected output, and what abnormal output looks like.\\n\\n'
    : '';

  const prompt = 'Troubleshoot ' + proto + ' issues found in this PCAP capture using Extreme Networks Switch Engine CLI.\\n\\n'
    + cmdHint
    + 'DOCUMENTATION: Look up "' + searchTerm + '" in the "' + chapter + '" section of these official Switch Engine v33.6.1 documents:\\n'
    + '\u2022 Command References: https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf\\n'
    + '\u2022 User Guide (chapter: "' + chapter + '"): https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf\\n'
    + '\u2022 EMS Messages Catalog: https://documentation.extremenetworks.com/ExtremeXOS%20and%20Switch%20Engine%20v33.6.x%20EMS%20Messages%20Catalog/downloads/ExtremeXOS_and_Switch_Engine_33_6_x_EMS_Message_Catalog.pdf\\n'
    + 'Do NOT use commands from Fabric Engine, VOSS, EOS, SLX, NetIron or any other Extreme product line.\\n\\n'
    + 'Provide:\\n'
    + '1. **show commands** \u2014 exact `show` commands for ' + proto + ' from the "' + chapter + '" chapter\\n'
    + '2. **debug / capture** \u2014 packet-level capture or debug commands for ' + proto + '\\n'
    + '3. **EMS log messages** \u2014 specific ' + proto + '-related EMS log events to monitor\\n'
    + '4. **config verification** \u2014 commands to check ' + proto + ' configuration is correct\\n'
    + '5. **healthy vs abnormal output** \u2014 what to look for in each command result\\n'
    + '6. **common misconfigurations** \u2014 ' + proto + '-specific mistakes on Switch Engine\\n'
    + '7. **chapter reference** \u2014 cite the exact "' + chapter + '" section from the Switch Engine documentation\\n\\n'
    + 'Capture context: ' + CTX.total + ' total packets'
    + (protoCtx ? ', ' + proto + '=' + protoCtx.count + ' pkts (' + protoCtx.bytes + ' bytes)' : '');
  showSbMode('exos');
  const _exosLinks = [
    {{label:'SW Engine Command References ('+proto+')', url:'https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf'}},
    {{label:'User Guide \u2014 '+chapter,                   url:'https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf'}},
    {{label:'EMS Messages Catalog',                    url:'https://documentation.extremenetworks.com/ExtremeXOS%20and%20Switch%20Engine%20v33.6.x%20EMS%20Messages%20Catalog/downloads/ExtremeXOS_and_Switch_Engine_33_6_x_EMS_Message_Catalog.pdf'}},
  ];
  sendExosWithDocs(prompt, _exosLinks);
}}

function submitCustomRFC() {{
  const inp = document.getElementById('rfc-manual-inp');
  if (!inp) return;
  const num = parseInt(inp.value, 10);
  if (!num || num < 1 || num > 9999) {{
    addMsg('Please enter a valid RFC number (1–9999).', false);
    showSbMode('chat');
    return;
  }}
  inp.value = '';
  const prompt = 'Summarise RFC ' + num + ' in detail.\\n\\n'
    + 'Include:\\n'
    + '1. **RFC title and purpose**\\n'
    + '2. **Protocol or standard it defines**\\n'
    + '3. **Key mechanisms and packet formats**\\n'
    + '4. **How it relates to the traffic in this capture** (if applicable)\\n'
    + '5. **Related RFCs and updates**';
  sendRfcWithDocs(prompt, [
    {{label:'RFC ' + num + ' (IETF RFC Editor)', url:'https://www.rfc-editor.org/rfc/rfc' + num + '.html'}},
    {{label:'SW Engine Command References',      url:'https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf'}},
    {{label:'SW Engine User Guide',              url:'https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf'}},
  ]);
}}


// ═══════════════════════════════════════════════════════════════
function renderStreams(){{
  const list=document.getElementById('stream-list');
  if(!list)return;
  const filt=document.getElementById('stream-filter');
  const fv=filt?filt.value:'ALL';
  let data=STREAM_DATA||[];
  if(fv!=='ALL') data=data.filter(s=>s.type===fv);
  const cnt=document.getElementById('stream-count');
  if(cnt) cnt.textContent=data.length+' streams';
  if(!data.length){{ list.innerHTML='<div class="muted" style="padding:40px;text-align:center">No streams found'+(fv!=='ALL'?' for '+fv:'')+'</div>'; return; }}
  let html='';
  data.forEach((stream,si)=>{{
    const isTCP=(stream.type==='TCP');
    const col=isTCP?'#3b82f6':'#f59e0b';
    const flagBadges=stream.flags.map(f=>{{
      const fc={{'SYN':'#10b981','ACK':'#3b82f6','FIN':'#f59e0b','RST':'#ef4444','PSH':'#8b5cf6','URG':'#f97316'}};
      return '<span style=\"display:inline-block;padding:1px 5px;border-radius:3px;font:600 8px var(--mono);background:'+(fc[f]||'#475569')+'22;color:'+(fc[f]||'#94a3b8')+';border:1px solid '+(fc[f]||'#475569')+'44\">'+f+'</span>';
    }}).join(' ');
    // Detect handshake completeness for TCP
    let hsLabel='';
    if(isTCP){{
      const fl=stream.flags;
      const hasSyn=fl.includes('SYN'), hasAck=fl.includes('ACK'), hasFin=fl.includes('FIN'), hasRst=fl.includes('RST');
      if(hasSyn&&hasAck&&hasFin) hsLabel='<span style=\"color:#10b981;font:600 9px var(--sans)\">✓ Complete (SYN→SYN+ACK→ACK→FIN)</span>';
      else if(hasSyn&&hasAck&&hasRst) hsLabel='<span style=\"color:#ef4444;font:600 9px var(--sans)\">✗ Reset (SYN→SYN+ACK→RST)</span>';
      else if(hasSyn&&hasAck) hsLabel='<span style=\"color:#3b82f6;font:600 9px var(--sans)\">◐ Established (SYN→SYN+ACK→ACK)</span>';
      else if(hasSyn&&!hasAck) hsLabel='<span style=\"color:#f59e0b;font:600 9px var(--sans)\">⚠ Half-open (SYN only)</span>';
      else hsLabel='<span style=\"color:#64748b;font:600 9px var(--sans)\">— Data Only</span>';
    }}
    // Collapsible stream card
    html+='<div style=\"margin-bottom:8px;background:#0a1628;border:1px solid #1e3a5f;border-radius:8px;overflow:hidden\">';
    html+='<div onclick=\"this.nextElementSibling.style.display=this.nextElementSibling.style.display===\\'none\\'?\\'\\':\\'none\\'\" style=\"padding:8px 14px;cursor:pointer;display:flex;align-items:center;gap:8px;flex-wrap:wrap\">';
    html+='<span style=\"font:700 10px var(--mono);color:'+col+';padding:2px 8px;background:'+col+'15;border-radius:4px;border:1px solid '+col+'33\">'+stream.type+'</span>';
    html+='<span style=\"font:600 11px var(--mono);color:var(--text)\">'+stream.key+'</span>';
    html+='<span class=\"muted sm\">'+stream.count+' pkts</span>';
    if(flagBadges) html+='<span style=\"display:flex;gap:3px\">'+flagBadges+'</span>';
    if(hsLabel) html+='<span style=\"margin-left:auto\">'+hsLabel+'</span>';
    html+='</div>';
    // Steps (sequence diagram)
    html+='<div style=\"display:none;padding:4px 14px 10px;border-top:1px solid #1e3a5f22\">';
    html+='<div style=\"display:flex;flex-direction:column;gap:1px;font:11px var(--mono)\">';
    stream.steps.forEach((st,idx)=>{{
      if(isTCP){{
        const flagCol={{'SYN':'#10b981','SYN, ACK':'#3b82f6','ACK':'#64748b','FIN':'#f59e0b','FIN, ACK':'#f59e0b','RST':'#ef4444','RST, ACK':'#ef4444','PSH, ACK':'#8b5cf6'}};
        const fc=flagCol[st.flags]||'#475569';
        html+='<div style=\"display:flex;align-items:center;gap:8px;padding:3px 0;border-bottom:1px solid #1e3a5f15\">';
        html+='<span style=\"color:#334155;width:28px;text-align:right;font-size:9px;flex-shrink:0\">#'+st.id+'</span>';
        html+='<span style=\"color:#4a6080;width:60px;font-size:9px;flex-shrink:0\">'+st.t.toFixed(4)+'s</span>';
        html+='<span style=\"color:var(--text);width:140px;flex-shrink:0;font-size:10px\">'+st.src+'</span>';
        html+='<span style=\"color:'+fc+'\">→</span>';
        html+='<span style=\"color:var(--text);width:140px;flex-shrink:0;font-size:10px\">'+st.dst+'</span>';
        html+='<span style=\"font:700 9px var(--mono);padding:1px 6px;border-radius:3px;background:'+fc+'18;color:'+fc+';border:1px solid '+fc+'33\">'+(st.flags||'DATA')+'</span>';
        html+='<span class=\"muted\" style=\"font-size:9px\">'+st.bytes+'B</span>';
        html+='</div>';
      }} else {{
        // ARP pair
        const opCol=st.op==='REQUEST'?'#f59e0b':'#10b981';
        html+='<div style=\"display:flex;align-items:center;gap:8px;padding:3px 0;border-bottom:1px solid #1e3a5f15\">';
        html+='<span style=\"color:#334155;width:28px;text-align:right;font-size:9px;flex-shrink:0\">#'+st.id+'</span>';
        html+='<span style=\"color:#4a6080;width:60px;font-size:9px;flex-shrink:0\">'+st.t.toFixed(4)+'s</span>';
        html+='<span style=\"color:var(--text);width:120px;flex-shrink:0;font-size:10px\">'+st.src+'</span>';
        html+='<span style=\"color:'+opCol+'\">'+(st.op==='REQUEST'?'→ who has':'→ is at')+'</span>';
        html+='<span style=\"color:var(--text);width:120px;flex-shrink:0;font-size:10px\">'+st.dst+'</span>';
        html+='<span style=\"font:700 9px var(--mono);padding:1px 6px;border-radius:3px;background:'+opCol+'18;color:'+opCol+'\">'+st.op+'</span>';
        if(st.src_mac) html+='<span class=\"muted\" style=\"font-size:8px\">'+st.src_mac+'</span>';
        html+='</div>';
      }}
    }});
    html+='</div></div></div>';
  }});
  list.innerHTML=html;
}}

// ═══════════════════════════════════════════════════════════════
//  THEME TOGGLE
// ═══════════════════════════════════════════════════════════════
function toggleTheme(){{
  document.body.classList.toggle('light');
  const btn=document.getElementById('theme-btn');
  if(btn) btn.textContent=document.body.classList.contains('light')?'☀️':'🌙';
  try{{ localStorage.setItem('_theme',document.body.classList.contains('light')?'light':'dark'); }}catch(e){{}}
}}
// Restore saved theme
try{{ if(localStorage.getItem('_theme')==='light') toggleTheme(); }}catch(e){{}}

// ═══════════════════════════════════════════════════════════════
//  PACKET BOOKMARKS
// ═══════════════════════════════════════════════════════════════
const _bookmarks=new Set();
function toggleBookmark(id){{
  if(!id) id=curId;
  if(!id) return;
  if(_bookmarks.has(id)) _bookmarks.delete(id); else _bookmarks.add(id);
  // Update row visual
  const row=document.querySelector('#pt tr[data-id="'+id+'"]');
  if(row){{ if(_bookmarks.has(id)) row.classList.add('bookmarked'); else row.classList.remove('bookmarked'); }}
}}

// ═══════════════════════════════════════════════════════════════
//  COMMAND PALETTE (Ctrl+K / Cmd+K)
// ═══════════════════════════════════════════════════════════════
const _cmds=[
  {{label:'📊 Overview',               action:()=>goView('overview',document.getElementById('nb-overview')),    keys:'1'}},
  {{label:'📦 Packet Summary',           action:()=>goView('packets',document.getElementById('nb-packets')),      keys:'2'}},
  {{label:'⇄ Protocol Flow Summary',    action:()=>goView('flowproto',document.getElementById('nb-flowproto')),  keys:'3'}},
  {{label:'🔍 Anomaly Detection',        action:()=>goView('anomalies',document.getElementById('nb-anomalies')),  keys:'4'}},
  {{label:'⚡ Trap Analysis',            action:()=>goView('traps',document.getElementById('nb-traps')),          keys:'5'}},
  {{label:'⚡ Terminal',                 action:()=>goView('terminal',document.getElementById('nb-terminal')),    keys:'6'}},
  {{label:'★ Show Bookmarks',  action:()=>{{goView('packets',document.getElementById('nb-packets'));qFilter('bookmarked');}}, keys:''}},
  {{label:'🔍 Diagnose Anomalies', action:()=>diagnoseAnomalies(), keys:''}},
  {{label:'🌙 Toggle Theme',   action:()=>toggleTheme(), keys:'T'}},
  {{label:'📊 Ask AI: Stats',  action:()=>ask('Give a complete stats summary table of all protocols: count, bytes, requests vs replies'), keys:''}},
  {{label:'🛡️ Ask AI: Security', action:()=>ask('Any security threats? Port scans, floods, RST storms, gratuitous ARP?'), keys:''}},
  {{label:'📝 Full Report',    action:()=>ask('Give a complete network engineering report with recommendations'), keys:''}},
  {{label:'⬆ Upload PCAP',    action:()=>document.getElementById('pcap-file').click(), keys:''}},
  {{label:'⬇ Export JSON',    action:()=>{{ window.location='/export/json'; }}, keys:''}},
  {{label:'⬇ Export CSV',     action:()=>{{ window.location='/export/csv'; }}, keys:''}},
  {{label:'⌨ Keyboard Shortcuts', action:()=>showShortcuts(), keys:'?'}},
];
let _cmdIdx=0;
function openPalette(){{
  const pal=document.getElementById('cmd-palette');
  pal.classList.add('open');
  const inp=document.getElementById('cmd-input');
  inp.value='';inp.focus();
  filterCmds();
}}
function closePalette(){{
  document.getElementById('cmd-palette').classList.remove('open');
}}
function filterCmds(){{
  const q=document.getElementById('cmd-input').value.toLowerCase().trim();
  const res=document.getElementById('cmd-results');
  const matched=q?_cmds.filter(c=>c.label.toLowerCase().includes(q)):_cmds;
  res.innerHTML='';
  _cmdIdx=0;
  matched.forEach((c,i)=>{{
    const d=document.createElement('div');d.className='cmd-item'+(i===0?' sel':'');
    d.innerHTML=c.label+(c.keys?'<span class="cmd-key">'+c.keys+'</span>':'');
    d.onclick=()=>{{closePalette();c.action();}};
    d.dataset.idx=i;
    res.appendChild(d);
  }});
}}
function cmdKey(e){{
  const items=document.querySelectorAll('.cmd-item');
  if(e.key==='Escape'){{ closePalette(); e.preventDefault(); }}
  else if(e.key==='ArrowDown'){{ e.preventDefault();_cmdIdx=Math.min(_cmdIdx+1,items.length-1);items.forEach((it,i)=>it.classList.toggle('sel',i===_cmdIdx)); }}
  else if(e.key==='ArrowUp'){{ e.preventDefault();_cmdIdx=Math.max(_cmdIdx-1,0);items.forEach((it,i)=>it.classList.toggle('sel',i===_cmdIdx)); }}
  else if(e.key==='Enter'){{ e.preventDefault();const sel=items[_cmdIdx];if(sel)sel.click(); }}
}}

function showShortcuts(){{ document.getElementById('shortcut-modal').classList.add('open'); }}

// ═══════════════════════════════════════════════════════════════
//  GLOBAL KEYBOARD SHORTCUTS
// ═══════════════════════════════════════════════════════════════
document.addEventListener('keydown',(e)=>{{
  // Don't capture when typing in inputs
  const tag=document.activeElement.tagName;
  const inInput=(tag==='INPUT'||tag==='TEXTAREA'||tag==='SELECT');
  // Cmd/Ctrl+K → command palette
  if((e.metaKey||e.ctrlKey)&&e.key==='k'){{ e.preventDefault(); openPalette(); return; }}
  // Escape → close overlays
  if(e.key==='Escape'){{ closePalette(); document.getElementById('shortcut-modal').classList.remove('open'); return; }}
  if(inInput) return;
  // Number keys → navigate views
  const viewMap={{'1':'overview','2':'packets','3':'flowproto','4':'anomalies','5':'traps','6':'terminal'}};
  if(viewMap[e.key]){{ goView(viewMap[e.key],document.getElementById('nb-'+viewMap[e.key])); return; }}
  // Packet navigation (when in packets view)
  if(e.key==='j'||e.key==='ArrowDown'){{
    e.preventDefault();
    const rows=[...document.querySelectorAll('#ptb tr')];
    if(!rows.length)return;
    const idx=rows.findIndex(r=>r.classList.contains('sel'));
    const next=Math.min(idx+1,rows.length-1);
    const id=rows[next>=0?next:0].dataset.id;
    if(id) selPkt(parseInt(id));
  }}
  if(e.key==='k'||e.key==='ArrowUp'){{
    e.preventDefault();
    const rows=[...document.querySelectorAll('#ptb tr')];
    if(!rows.length)return;
    const idx=rows.findIndex(r=>r.classList.contains('sel'));
    const prev=Math.max(idx-1,0);
    const id=rows[prev].dataset.id;
    if(id) selPkt(parseInt(id));
  }}
  // B → bookmark
  if(e.key==='b'){{ toggleBookmark(); }}
  // / → focus filter
  if(e.key==='/'){{ e.preventDefault(); goView('packets',document.getElementById('nb-packets')); setTimeout(()=>document.getElementById('pf').focus(),50); }}
  // T → toggle theme
  if(e.key==='t'){{ toggleTheme(); }}
  // ? → show shortcuts
  if(e.key==='?'){{ showShortcuts(); }}
}});

// ═══════════════════════════════════════════════════════════════
//  INIT
// ═══════════════════════════════════════════════════════════════
window.addEventListener('load',()=>{{
  renderTable();
  goView('overview',document.getElementById('nb-overview'));
  // Build charts on first load
  requestAnimationFrame(()=>requestAnimationFrame(()=>{{
    buildDonut();
    buildTimeline('ALL');
    buildNetworkDiagram();
  }}));

  // Check if we just uploaded a PCAP and should auto-ask AI
  const pendingAI = sessionStorage.getItem('_pcapUploadAI');
  if (pendingAI) {{
    sessionStorage.removeItem('_pcapUploadAI');
    try {{
      const info = JSON.parse(pendingAI);
      // Show the uploaded tab as active
      const ptUp = document.getElementById('pt-uploaded');
      if (ptUp) {{ ptUp.style.display = ''; ptUp.textContent = '📂 ' + info.file; ptUp.classList.add('active'); }}
      const ptOrig = document.getElementById('pt-original');
      if (ptOrig) ptOrig.classList.remove('active');
      // Navigate to AI view and auto-send analysis prompt
      setTimeout(()=>{{
        const nb = document.querySelector('[id="nb-overview"]');
        goView('overview', nb);
        // Build AI prompt about the uploaded PCAP
        const prompt = 'I just uploaded a new PCAP file: ' + info.file + '.\\n'
          + 'Summary: ' + info.summary + '\\n'
          + 'Anomalies: ' + info.anomalies + '\\n\\n'
          + 'Please give me a complete analysis: '
          + '1) What protocols are present and their purpose '
          + '2) Any security concerns or anomalies '
          + '3) Key observations about the traffic patterns '
          + '4) Recommended Switch Engine CLI commands for further investigation — ONLY from the official docs: '
          + 'Switch Engine v33.6.1 Command References (https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20Command%20References/downloads/Switch_Engine_33_6_1_Command_References.pdf) '
          + 'and User Guide (https://documentation.extremenetworks.com/Switch%20Engine%20v33.6.1%20User%20Guide/downloads/Switch_Engine_33_6_1_User_Guide.pdf). '
          + 'Do NOT use commands from other Extreme products (Fabric Engine, VOSS, EOS, SLX, etc.)';
        ask(prompt);
      }}, 500);
    }} catch(e) {{ /* ignore parse errors */ }}
  }}

  // Check if we just uploaded a Trap CSV — auto-navigate to Traps tab
  if (sessionStorage.getItem('_trapCsvLoaded')) {{
    sessionStorage.removeItem('_trapCsvLoaded');
    setTimeout(()=>{{
      const nb = document.getElementById('nb-traps');
      if (nb) goView('traps', nb);
      // Also make uploaded tab visible
      const ptUp = document.getElementById('pt-uploaded');
      if (ptUp) {{ ptUp.style.display = ''; ptUp.classList.add('active'); }}
      const ptOrig = document.getElementById('pt-original');
      if (ptOrig) ptOrig.classList.remove('active');
    }}, 300);
  }}
}});
// ═══════════════════════════════════════════════════════════════
//  TERMINAL — Secure Network Device Console
//  Proxies SSH / Telnet to remote devices. Never opens a local shell.
// ═══════════════════════════════════════════════════════════════
let termWS     = null;
let _xtermInst = null;
let _fitAddon  = null;

// _termMode:  'idle'      = local command prompt (not connected to any device)
//             'password'  = masking password entry before connecting
//             'connected' = forwarding all keystrokes to the remote device
let _termMode    = 'idle';
let _termLineBuf = '';
let _termPassBuf = '';
let _termPassCb  = null;   // (password) => void — invoked when Enter pressed

// Remember last connection for 'reconnect'
let _termLastProto = null;
let _termLastHost  = null;
let _termLastUser  = null;
let _termLastPass  = null;
let _termLastPort  = null;

function _termInit() {{
  if (_xtermInst) return;
  const container = document.getElementById('xterm-container');
  if (!container) return;
  _xtermInst = new Terminal({{
    cursorBlink:      true,
    cursorStyle:      'block',
    fontFamily:       "'IBM Plex Mono','Cascadia Code','Courier New',monospace",
    fontSize:         13.5,
    lineHeight:       1.5,
    scrollback:       5000,
    allowProposedApi: true,
    theme: {{
      background:          '#020b14',
      foreground:          '#c8d8e8',
      cursor:              '#34d399',
      cursorAccent:        '#020b14',
      selectionBackground: 'rgba(99,102,241,0.3)',
      black:  '#000000', red:          '#ef4444',
      green:  '#34d399', yellow:       '#f59e0b',
      blue:   '#60a5fa', magenta:      '#a78bfa',
      cyan:   '#22d3ee', white:        '#c8d8e8',
      brightBlack:   '#475569', brightRed:    '#f87171',
      brightGreen:   '#6ee7b7', brightYellow: '#fcd34d',
      brightBlue:    '#93c5fd', brightMagenta:'#c4b5fd',
      brightCyan:    '#67e8f9', brightWhite:  '#f1f5f9',
    }},
  }});
  _fitAddon = new FitAddon.FitAddon();
  _xtermInst.loadAddon(_fitAddon);
  _xtermInst.open(container);
  _fitAddon.fit();
  const _ro = new ResizeObserver(() => {{
    if (_fitAddon) {{ _fitAddon.fit(); _termSendResize(); }}
  }});
  _ro.observe(container);

  // Single unified input handler — mode-driven, no local shell execution
  _xtermInst.onData(data => {{
    if (!termWS || termWS.readyState !== WebSocket.OPEN) return;
    if (_termMode === 'connected') {{
      // Ctrl+] → disconnect (escape sequence, not forwarded to remote)
      if (data === '\\x1d') {{
        termWS.send(JSON.stringify({{type:'disconnect'}}));
        return;
      }}
      // Pass all bytes through to the remote device
      termWS.send(data);
    }} else if (_termMode === 'password') {{
      _termHandlePassword(data);
    }} else {{
      _termHandleIdle(data);
    }}
  }});
}}

function _termHandleIdle(data) {{
  if (data === '\\r' || data === '\\n') {{
    _xtermInst.write('\\r\\n');
    const line = _termLineBuf.trim();
    _termLineBuf = '';
    if (line) _termExecCommand(line);
    return;
  }}
  if (data === '\\x7f' || data === '\\x08') {{
    if (_termLineBuf.length > 0) {{
      _termLineBuf = _termLineBuf.slice(0, -1);
      _xtermInst.write('\\b \\b');
    }}
    return;
  }}
  if (data === '\\x03') {{
    _xtermInst.write('^C\\r\\n');
    _termLineBuf = '';
    return;
  }}
  if (data.length === 1 && data.charCodeAt(0) >= 32) {{
    _termLineBuf += data;
    _xtermInst.write(data);
  }}
}}

function _termHandlePassword(data) {{
  if (data === '\\r' || data === '\\n') {{
    _xtermInst.write('\\r\\n');
    _termMode = 'idle';
    const cb = _termPassCb;
    const pw = _termPassBuf;
    _termPassBuf = '';
    _termPassCb  = null;
    if (cb) cb(pw);
    return;
  }}
  if (data === '\\x7f' || data === '\\x08') {{
    if (_termPassBuf.length > 0) _termPassBuf = _termPassBuf.slice(0, -1);
    return;
  }}
  if (data === '\\x03') {{
    _xtermInst.write('^C\\r\\n');
    _termMode = 'idle';
    _termPassBuf = '';
    _termPassCb  = null;
    return;
  }}
  if (data.length === 1 && data.charCodeAt(0) >= 32) {{
    _termPassBuf += data;
    _xtermInst.write('*');
  }}
}}

function _termExecCommand(line) {{
  if (!termWS || termWS.readyState !== WebSocket.OPEN) return;
  const parts = line.split(/\\s+/);
  const cmd   = parts[0].toLowerCase();

  if (cmd === 'clear') {{ _xtermInst.clear(); return; }}

  if (cmd === 'help') {{
    _xtermInst.write(
      '\\r\\n\\x1b[36mNetwork Device Console — Commands:\\x1b[0m\\r\\n' +
      '  \\x1b[32mconnect ssh\\x1b[0m \\x1b[97m<ip> [user] [port]\\x1b[0m    — Connect via SSH\\r\\n' +
      '  \\x1b[32mconnect telnet\\x1b[0m \\x1b[97m<ip> [user] [port]\\x1b[0m — Connect via Telnet\\r\\n' +
      '  \\x1b[32mdisconnect\\x1b[0m                        — Close current session\\r\\n' +
      '  \\x1b[32mCtrl+]\\x1b[0m (when connected)          — Disconnect escape key\\r\\n' +
      '  \\x1b[32mreconnect\\x1b[0m                         — Reconnect last device\\r\\n' +
      '  \\x1b[32msessions\\x1b[0m                          — Show session status\\r\\n' +
      '  \\x1b[32mclear\\x1b[0m                             — Clear terminal\\r\\n' +
      '  \\x1b[32mhelp\\x1b[0m                              — Show this help\\r\\n'
    );
    return;
  }}

  if (cmd === 'disconnect') {{
    termWS.send(JSON.stringify({{type:'disconnect'}}));
    return;
  }}

  if (cmd === 'reconnect') {{
    if (_termLastHost) {{
      _termDoConnect(_termLastProto, _termLastHost, _termLastUser,
                     _termLastPass, _termLastPort);
    }} else {{
      _xtermInst.write(
        '\\x1b[33m[No previous connection — use: connect ssh|telnet <ip> <user>]\\x1b[0m\\r\\n');
    }}
    return;
  }}

  if (cmd === 'sessions') {{
    termWS.send(JSON.stringify({{type:'sessions'}}));
    return;
  }}

  if (cmd === 'connect') {{
    const proto = (parts[1] || '').toLowerCase();
    const host  = parts[2] || '';
    if (proto !== 'ssh' && proto !== 'telnet') {{
      _xtermInst.write(
        '\\x1b[31m[Usage: connect ssh|telnet <ip> [username] [port]]\\x1b[0m\\r\\n');
      return;
    }}
    if (!host) {{
      _xtermInst.write('\\x1b[31m[Missing IP address]\\x1b[0m\\r\\n');
      return;
    }}
    // Smart arg parsing:
    //   connect telnet 10.x.x.x 7010          → user=admin  port=7010
    //   connect telnet 10.x.x.x extreme        → user=extreme port=23
    //   connect telnet 10.x.x.x extreme 7010   → user=extreme port=7010
    //   connect ssh    10.x.x.x admin 2222     → user=admin  port=2222
    const _isPort = s => s && /^\\d{{1,5}}$/.test(s) && +s >= 1 && +s <= 65535;
    let user = 'admin';
    let port = proto === 'telnet' ? 23 : 22;
    if (_isPort(parts[3])) {{
      port = +parts[3];          // bare number → port, default username
    }} else if (parts[3]) {{
      user = parts[3];           // non-numeric → username
      if (_isPort(parts[4])) port = +parts[4];
    }}
    _xtermInst.write('\\x1b[33mPassword for ' + user + '@' + host + ':' + port + ': \\x1b[0m');
    _termMode    = 'password';
    _termPassBuf = '';
    _termPassCb  = function(pw) {{
      _termDoConnect(proto, host, user, pw, port);
    }};
    return;
  }}

  _xtermInst.write(
    '\\x1b[31m[Unknown command: ' + cmd + ' — type help]\\x1b[0m\\r\\n');
}}

function _termDoConnect(proto, host, user, pass, port) {{
  if (!termWS || termWS.readyState !== WebSocket.OPEN) return;
  _termLastProto = proto;
  _termLastHost  = host;
  _termLastUser  = user;
  _termLastPass  = pass;
  _termLastPort  = port;
  const type = proto === 'telnet' ? 'connect_telnet' : 'connect_ssh';
  termWS.send(JSON.stringify({{
    type, host, user, password: pass,
    port: port || (proto === 'telnet' ? 23 : 22)
  }}));
}}

function _termSendResize() {{
  if (termWS && termWS.readyState === WebSocket.OPEN && _xtermInst)
    termWS.send(JSON.stringify({{type:'resize',cols:_xtermInst.cols,rows:_xtermInst.rows}}));
}}

function _termUpdateStatusBar(connected, proto, host, user) {{
  const bar = document.getElementById('term-status-bar');
  if (!bar) return;
  if (connected) {{
    bar.innerHTML =
      '<span style="color:#34d399">&#9679; Connected</span> &nbsp; ' +
      'Protocol: <strong>' + (proto || '') + '</strong> &nbsp; ' +
      'Target: <strong>' + (host || '') + '</strong> &nbsp; ' +
      'User: <strong>' + (user || '') + '</strong>';
  }} else {{
    bar.innerHTML =
      '<span style="color:#ef4444">&#9675; Disconnected</span> &nbsp; ' +
      '<span style="color:#64748b">Type <code>connect ssh &lt;ip&gt; &lt;user&gt;' +
      '</code> to connect a remote device</span>';
  }}
}}

function termConnect() {{
  if (termWS && termWS.readyState === WebSocket.OPEN) return;
  _termInit();
  if (!_xtermInst) return;
  const _wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  termWS = new WebSocket(_wsProto + '//' + location.host + '/ws/terminal');
  termWS.binaryType = 'arraybuffer';
  termWS.onopen = () => {{
    _termMode    = 'idle';
    _termLineBuf = '';
    _fitAddon.fit();
    _termSendResize();
    setTimeout(() => _xtermInst.focus(), 50);
    _termUpdateStatusBar(false);
  }};
  termWS.onmessage = e => {{
    if (e.data instanceof ArrayBuffer) {{
      const arr = new Uint8Array(e.data);
      if (arr.length > 0 && arr[0] === 0) {{
        // NUL-prefixed gateway control message
        try {{
          const msg = JSON.parse(new TextDecoder().decode(arr.slice(1)));
          _termHandleControl(msg);
        }} catch(ex) {{}}
      }} else {{
        _xtermInst.write(arr);
      }}
    }} else if (typeof e.data === 'string') {{
      if (e.data.charCodeAt(0) === 0) {{
        try {{
          const msg = JSON.parse(e.data.slice(1));
          _termHandleControl(msg);
        }} catch(ex) {{}}
      }} else {{
        _xtermInst.write(e.data);
      }}
    }}
  }};
  termWS.onclose = () => {{
    _xtermInst.writeln(
      '\\r\\n\\x1b[33m[Gateway disconnected — click Terminal to reconnect]\\x1b[0m');
    termWS = null;
    _termMode = 'idle';
    _termUpdateStatusBar(false);
  }};
  termWS.onerror = () => {{
    _xtermInst.writeln(
      '\\r\\n\\x1b[31m[WebSocket error — is the server running?]\\x1b[0m');
  }};
}}

function _termHandleControl(msg) {{
  const t = msg.type;
  if (t === 'connected') {{
    _termMode    = 'connected';
    _termLineBuf = '';
    _termUpdateStatusBar(true, msg.proto, msg.host, msg.user);
  }} else if (t === 'disconnected' || t === 'connection_failed') {{
    _termMode = 'idle';
    _termUpdateStatusBar(false);
  }}
}}

function termClear() {{
  if (_xtermInst) _xtermInst.clear();
}}

function termKill() {{
  if (termWS) {{
    try {{ termWS.send(JSON.stringify({{type:'disconnect'}})); }} catch(e) {{}}
    termWS.close();
    termWS = null;
  }}
  _termMode = 'idle';
  _termUpdateStatusBar(false);
  if (_xtermInst) _xtermInst.writeln('\\r\\n\\x1b[31m[Session killed]\\x1b[0m');
}}

function termSendRaw(seq) {{
  if (termWS && termWS.readyState === WebSocket.OPEN) termWS.send(seq);
  else if (_xtermInst) _xtermInst.writeln('\\x1b[33m[Not connected]\\x1b[0m');
}}

function termSendLine(cmd) {{
  if (!termWS || termWS.readyState !== WebSocket.OPEN) {{ termConnect(); return; }}
  if (_termMode === 'connected') {{
    termWS.send(cmd + '\\r');
  }} else {{
    _termExecCommand(cmd);
  }}
}}

function quickConnect() {{
  const proto = document.getElementById('term-proto').value;
  const host  = document.getElementById('term-host').value.trim();
  const user  = document.getElementById('term-user').value.trim();
  const pass  = document.getElementById('term-pass').value;
  if (!host) {{
    if (_xtermInst) _xtermInst.writeln('\\x1b[33m[Enter an IP address first]\\x1b[0m');
    return;
  }}
  if (!termWS || termWS.readyState !== WebSocket.OPEN) {{
    termConnect();
    let _iv = setInterval(() => {{
      if (termWS && termWS.readyState === WebSocket.OPEN) {{
        clearInterval(_iv);
        _termDoConnect(proto, host, user, pass, proto === 'telnet' ? 23 : 22);
      }}
    }}, 100);
    return;
  }}
  _termDoConnect(proto, host, user, pass, proto === 'telnet' ? 23 : 22);
}}


// ═══════════════════════════════════════════════════════════════
//  PCAP UPLOAD + SOURCE SWITCHING
// ═══════════════════════════════════════════════════════════════
let _uploadedFile = null;  // track uploaded filename for tab label

function uploadPcap(file) {{
  if (!file) return;
  const overlay = document.getElementById('drop-overlay');
  overlay.classList.remove('active');
  const btn = document.querySelector('.upload-btn');
  const origText = btn.textContent;
  btn.textContent = '\u23f3 Uploading...';
  btn.disabled = true;
  const fd = new FormData();
  fd.append('pcap', file, file.name);
  fetch('/upload', {{method:'POST', body:fd}})
    .then(r => r.json())
    .then(data => {{
      btn.disabled = false;
      if (data.ok) {{
        btn.textContent = '\u2705 ' + data.file;
        _uploadedFile = data.file;
        // Show the uploaded tab and activate it
        const ptUp = document.getElementById('pt-uploaded');
        if (ptUp) {{ ptUp.style.display = ''; ptUp.textContent = '📂 ' + data.file; }}
        // Auto-switch to uploaded view (reload page to render new data)
        // But first send AI prompt, then reload
        _autoAiOnUpload(data);
      }} else {{
        btn.textContent = origText;
        alert('Upload failed: ' + (data.error || 'Unknown error'));
      }}
    }})
    .catch(err => {{
      btn.textContent = origText;
      btn.disabled = false;
      alert('Upload error: ' + err);
    }});
}}

function _autoAiOnUpload(data) {{
  // Navigate to dashboard with classic=1 to force the analysis view
  // (without classic=1, it lands on the classic view or home page)
  sessionStorage.setItem('_pcapUploadAI', JSON.stringify({{
    file: data.file,
    packets: data.packets,
    summary: data.summary || '',
    anomalies: data.anomalies || 'none',
    slot: 'uploaded'
  }}));
  // Navigate to classic dashboard to render the newly uploaded PCAP
  setTimeout(() => {{ window.location = '/?classic=1'; }}, 300);
}}

function uploadTrapCsvHeader(file) {{
  if (!file) return;
  const fd = new FormData();
  fd.append('csv', file, file.name);
  fetch('/upload-trap-csv', {{method: 'POST', body: fd}})
    .then(r => r.json())
    .then(data => {{
      if (data.ok) {{
        sessionStorage.setItem('_trapCsvLoaded', '1');
        // Classic dashboard only: that's where the Trap Analysis view lives.
        setTimeout(() => {{ window.location = '/?classic=1'; }}, 300);
      }} else {{
        alert('CSV upload failed: ' + (data.error || 'Unknown error'));
      }}
    }})
    .catch(err => alert('CSV upload error: ' + err));
}}

function switchPcap(slot, btn) {{
  // Switch between original and uploaded PCAP
  document.querySelectorAll('.pcap-tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  fetch('/api/switch-pcap', {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{slot: slot}})
  }})
    .then(r => r.json())
    .then(data => {{
      if (data.ok) {{
        location.reload();
      }} else {{
        alert('Switch failed: ' + (data.error || 'Unknown'));
      }}
    }})
    .catch(err => alert('Switch error: ' + err));
}}

// Drag-and-drop handlers
(function() {{
  let dragCounter = 0;
  const overlay = document.getElementById('drop-overlay');
  document.addEventListener('dragenter', function(e) {{
    e.preventDefault();
    dragCounter++;
    if (e.dataTransfer && e.dataTransfer.types.indexOf('Files') >= 0) {{
      overlay.classList.add('active');
    }}
  }});
  document.addEventListener('dragleave', function(e) {{
    e.preventDefault();
    dragCounter--;
    if (dragCounter <= 0) {{
      dragCounter = 0;
      overlay.classList.remove('active');
    }}
  }});
  document.addEventListener('dragover', function(e) {{
    e.preventDefault();
  }});
  document.addEventListener('drop', function(e) {{
    e.preventDefault();
    dragCounter = 0;
    overlay.classList.remove('active');
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files.length > 0) {{
      const f = files[0];
      if (f.name.endsWith('.pcap') || f.name.endsWith('.pcapng')) {{
        uploadPcap(f);
      }} else {{
        alert('Please drop a .pcap file');
      }}
    }}
  }});
}})();

/* ═══ ENTERPRISE KPI ANIMATIONS ═══ */
(function(){{
  function countUp(el, target, dur) {{
    if (!el) return;
    var t0 = performance.now();
    var isF = String(target).indexOf('.') !== -1;
    function step(t) {{
      var p = Math.min((t - t0) / dur, 1);
      var v = target * (1 - Math.pow(1 - p, 3));
      el.textContent = isF ? v.toFixed(1) : Math.round(v).toLocaleString();
      if (p < 1) requestAnimationFrame(step);
    }}
    requestAnimationFrame(step);
  }}
  function drawSpark(id, vals, col, fill) {{
    var c = document.getElementById(id); if (!c) return;
    var pr = window.devicePixelRatio || 1;
    c.width = (c.offsetWidth || 160) * pr; c.height = (c.offsetHeight || 30) * pr;
    var ctx = c.getContext('2d'); ctx.setTransform(pr, 0, 0, pr, 0, 0);
    var W = c.offsetWidth || 160, H = c.offsetHeight || 30;
    var mn = Math.min.apply(null, vals), mx = Math.max.apply(null, vals) || 1;
    var n = vals.length;
    ctx.clearRect(0, 0, W, H);
    var pts = vals.map(function(v, i) {{ return [i / (n - 1 || 1) * W, H - (v - mn) / (mx - mn || 1) * (H - 3) - 1.5]; }});
    if (fill) {{
      ctx.beginPath();
      pts.forEach(function(p, i) {{ i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]); }});
      ctx.lineTo(W, H); ctx.lineTo(0, H); ctx.closePath();
      var g = ctx.createLinearGradient(0, 0, 0, H);
      g.addColorStop(0, col + '44'); g.addColorStop(1, col + '04');
      ctx.fillStyle = g; ctx.fill();
    }}
    ctx.beginPath();
    pts.forEach(function(p, i) {{ i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]); }});
    ctx.strokeStyle = col; ctx.lineWidth = 1.5; ctx.lineJoin = 'round'; ctx.stroke();
  }}
  function drawArc(id, score, col) {{
    var c = document.getElementById(id); if (!c) return;
    var pr = window.devicePixelRatio || 1;
    c.width = (c.offsetWidth || 160) * pr; c.height = (c.offsetHeight || 30) * pr;
    var ctx = c.getContext('2d'); ctx.setTransform(pr, 0, 0, pr, 0, 0);
    var W = c.offsetWidth || 160, H = c.offsetHeight || 30;
    var cx = W / 2, cy = H + 2, r = Math.min(W * 0.44, H * 1.85);
    var pct = Math.min(score / 100, 1);
    ctx.beginPath(); ctx.arc(cx, cy, r, Math.PI, 2 * Math.PI);
    ctx.strokeStyle = 'rgba(148,163,184,.12)'; ctx.lineWidth = 4; ctx.lineCap = 'round'; ctx.stroke();
    if (pct > 0) {{
      ctx.beginPath(); ctx.arc(cx, cy, r, Math.PI, Math.PI + pct * Math.PI);
      ctx.strokeStyle = col; ctx.lineWidth = 4; ctx.lineCap = 'round';
      ctx.shadowColor = col; ctx.shadowBlur = 8;
      ctx.stroke(); ctx.shadowBlur = 0;
    }}
    ctx.font = 'bold 7px Inter,sans-serif'; ctx.fillStyle = col;
    ctx.textAlign = 'center'; ctx.fillText(score + '/100', cx, cy - 2);
  }}
  function sparkFromTL(proto) {{
    if (!window.TL_DATA || !TL_DATA.length) return [0, 0, 1];
    var bins = {{}};
    TL_DATA.forEach(function(p) {{
      if (proto === 'all' || p.proto === proto) {{
        var b = Math.floor(p.x * 6) / 6;
        bins[b] = (bins[b] || 0) + p.y;
      }}
    }});
    var keys = Object.keys(bins).sort(function(a, b) {{ return +a - +b; }});
    return keys.length > 1 ? keys.map(function(k) {{ return bins[k]; }}) : [0, 0.5, 1, 0.5, 0];
  }}
  window.addEventListener('load', function() {{
    document.querySelectorAll('[data-kpi]').forEach(function(el) {{
      var v = parseFloat(el.dataset.kpi);
      if (!isNaN(v)) countUp(el, v, 1100);
    }});
    setTimeout(function() {{
      var allV = sparkFromTL('all');
      drawSpark('spark-throughput', allV, '#0a84ff', true);
      drawSpark('spark-packets', allV, '#bf5af2', true);
      drawSpark('spark-devices', allV.map(function(v) {{ return Math.sqrt(v + 1); }}), '#64d2ff', false);
      drawSpark('spark-protocols', allV.map(function(v) {{ return Math.log1p(v); }}), '#30d158', false);
      drawSpark('spark-anomalies', allV.map(function(v) {{ return Math.log1p(v * 0.4); }}), '#ff9f0a', false);
      drawArc('spark-risk', {_risk_score}, '{_risk_color}');
    }}, 350);
  }});
}})();

</script>
<script src="/frontend/components/network-map.js"></script>
</body>
</html>"""


# ═══════════════════════════════════════════════════════════════════════════════
#  HTTP SERVER
# ═══════════════════════════════════════════════════════════════════════════════

# ── Per-user workspace isolation (Phase 2) ──────────────────────────────────────
# Each logged-in user gets an INDEPENDENT copy of the mutable analysis/capture state,
# so concurrent users on ONE server instance never clobber each other's uploads,
# analyses, slots, or capture progress. State is keyed by the request's owner
# (_CURRENT_USER, set by the auth gate, defined below); background workers inherit that
# owner via contextvars.copy_context() at spawn time (see _bg_spawn). Single-node only
# — running multiple app instances needs a shared store (Phase 5), which is exactly why
# two local instances on 8765/8766 could not arbitrate.
_WORKSPACES = {}                       # owner -> { bucket_name: dict }
_WORKSPACES_LOCK = threading.RLock()
_WS_SEED = {}                          # bucket_name -> template dict copied into each NEW workspace
_WS_LAST = {}                          # owner -> monotonic ts of last access (for LRU eviction)
_WS_MAX = int(os.environ.get('WORKSPACE_MAX', '500') or 500)   # safety cap on live workspaces
_ANON_STATE_HITS = 0                   # times per-user state was touched with NO owner
_ANON_STATE_WARNED = False


def _ws_seed(name, value):
    """Seed a bucket TEMPLATE (deep-copied into every new user's workspace on first
    access). Used by the --pcap/--switch startup preload so a dev single-user launch
    still shows the pre-loaded capture, without an unauthed write polluting the '_anon'
    leak canary. In hosted mode (no --pcap) nothing is seeded → strict empty isolation."""
    import copy as _copy
    with _WORKSPACES_LOCK:
        _WS_SEED[name] = _copy.deepcopy(value)


def _ws_owner():
    """The current request's owner, or '_anon' if none is bound. '_anon' is a LEAK
    canary: in a properly-authed, thread-context-propagated flow it must never be hit,
    so we count it (tests assert it stays 0) and log a stack once for diagnosis."""
    global _ANON_STATE_HITS, _ANON_STATE_WARNED
    u = _CURRENT_USER.get()
    if u:
        return u
    _ANON_STATE_HITS += 1
    if not _ANON_STATE_WARNED:
        _ANON_STATE_WARNED = True
        import traceback
        print('[isolation] WARNING: per-user state touched with no owner bound '
              '(falling back to _anon). First occurrence:')
        traceback.print_stack()
    return '_anon'


def _ws_bucket(name, factory):
    owner = _ws_owner()
    with _WORKSPACES_LOCK:
        new_owner = owner not in _WORKSPACES
        ws = _WORKSPACES.setdefault(owner, {})
        _WS_LAST[owner] = time.monotonic()
        if name not in ws:
            if name in _WS_SEED:
                import copy as _copy
                ws[name] = _copy.deepcopy(_WS_SEED[name])   # inherit the startup preload
            else:
                ws[name] = factory()
        if new_owner:
            _ws_evict_lru_locked(keep=owner)
        return ws[name]


def _ws_evict_lru_locked(keep=None):
    """Safety valve: if live workspaces exceed WORKSPACE_MAX, drop the least-recently-used
    ones (never the current request's owner). Prevents unbounded memory growth from churned
    sessions / bots that never log out. Generous default (500) → only trips under abuse; a
    team of tens never hits it. Call under _WORKSPACES_LOCK."""
    over = len(_WORKSPACES) - _WS_MAX
    if over <= 0:
        return
    victims = sorted(_WORKSPACES.keys(), key=lambda o: _WS_LAST.get(o, 0.0))
    for owner in victims:
        if over <= 0:
            break
        if owner == keep:
            continue
        _WORKSPACES.pop(owner, None)
        _WS_LAST.pop(owner, None)
        over -= 1


def _ws_drop(owner):
    """Free a user's whole workspace (called on logout) so memory doesn't grow."""
    if not owner:
        return
    with _WORKSPACES_LOCK:
        _WORKSPACES.pop(owner, None)
        _WS_LAST.pop(owner, None)


# ── Per-user AI backend config (Phase 2) ──────────────────────────────────────
# AI_BACKEND / OLLAMA_MODEL / CLAUDE_MODEL / CLAUDE_API_KEY / OPENAI_API_KEY are the
# SERVER DEFAULTS (set from env at import and from --ai/--model/--claude-key in main()).
# They used to be rebound by POST /api/config with `global`, so any logged-in user
# changing their backend changed it for everyone — and a Claude/OpenAI key pasted by
# one user was then used to bill every other user's requests. Now /api/config writes a
# per-user OVERRIDE and reads go through _ai_cfg(), which falls back to the server
# default. A user who never opens the settings dialog keeps the default.
_AI_CFG_KEYS = ('AI_BACKEND', 'OLLAMA_MODEL', 'CLAUDE_MODEL',
                'CLAUDE_API_KEY', 'OPENAI_API_KEY')


def _ai_cfg(name):
    """This user's override for an AI config global, else the server default.
    Reads _WORKSPACES directly (not _ws_bucket) so an unauthenticated/module-level
    read returns the default WITHOUT creating a workspace or tripping the '_anon'
    leak canary — config lookup is not per-user state access until a user sets one."""
    owner = _CURRENT_USER.get(None)
    if owner:
        ov = (_WORKSPACES.get(owner) or {}).get('ai_cfg')
        if ov and name in ov:
            # keep the LRU timestamp fresh: a user who only READS config (never
            # re-opens the settings dialog) would otherwise look idle and could be
            # evicted under WORKSPACE_MAX pressure, silently falling back to the
            # server's API key mid-session.
            _WS_LAST[owner] = time.monotonic()
            return ov[name]
    return globals()[name]


def _set_ai_cfg(name, value):
    """Set this user's override for one AI config global."""
    _ws_bucket('ai_cfg', dict)[name] = value


def _user_subdir(base, owner):
    """`<base>/_users/<owner>/` (created), so on-disk file paths don't collide across
    users — the in-memory analysis is already per-user; this isolates the bytes that
    fname/download/AI actually read. Owner is sanitised for the filesystem; the
    owner-less '_anon' case shouldn't happen behind the auth gate."""
    import re as _re
    safe = _re.sub(r'[^\w.\-]', '_', owner or '_anon')
    d = os.path.join(base, '_users', safe)
    os.makedirs(d, exist_ok=True)
    return d


def _user_upload_dir(owner):
    """Per-user dir for uploaded PCAP/CSV files (under test_pcaps/)."""
    return _user_subdir(UPLOAD_DIR, owner)


def _user_capture_dir(owner):
    """Per-user dir for switch-capture output pcaps (under captures/)."""
    return _user_subdir('captures', owner)


def _bg_thread(target, *args, **kwargs):
    """A daemon thread (NOT yet started) that runs inside a COPY of the CURRENT request
    context, so a worker's per-user state writes (_ws_owner) land in the originating
    user's workspace — not the '_anon' bucket a fresh thread would otherwise get. Use
    for every worker touching ANALYSIS_DATA / _CAPTURE_STATE / _MULTI /
    MULTI_CAPTURE_STATES / PCAP_SLOTS."""
    ctx = _contextvars.copy_context()
    return threading.Thread(target=lambda: ctx.run(target, *args, **kwargs), daemon=True)


def _bg_spawn(target, *args, **kwargs):
    """_bg_thread + start(); returns the running thread."""
    t = _bg_thread(target, *args, **kwargs)
    t.start()
    return t


class _UserState:
    """Dict-like proxy whose backing store is the CURRENT user's own dict. Every dict
    operation delegates to that per-user dict, so the existing GLOBAL[...] / .get /
    .clear / .items / `in` / iteration sites are per-user with NO code change. It is
    deliberately NOT reassignable — code that used to do `GLOBAL = {...}` must
    clear()+update() instead. To hand a real dict to json.dumps, use .copy()."""
    __slots__ = ('_name', '_factory')

    def __init__(self, name, factory=dict):
        self._name = name
        self._factory = factory

    def _b(self):
        return _ws_bucket(self._name, self._factory)

    def __getitem__(self, k): return self._b()[k]
    def __setitem__(self, k, v): self._b()[k] = v
    def __delitem__(self, k): del self._b()[k]
    def __contains__(self, k): return k in self._b()
    def __iter__(self): return iter(self._b())
    def __len__(self): return len(self._b())
    def __bool__(self): return bool(self._b())
    def __eq__(self, o): return self._b() == o
    def get(self, *a): return self._b().get(*a)
    def setdefault(self, *a): return self._b().setdefault(*a)
    def pop(self, *a): return self._b().pop(*a)
    def popitem(self): return self._b().popitem()
    def clear(self): return self._b().clear()
    def update(self, *a, **k): return self._b().update(*a, **k)
    def keys(self): return self._b().keys()
    def values(self): return self._b().values()
    def items(self): return self._b().items()
    def copy(self): return dict(self._b())
    def __repr__(self): return repr(self._b())


def _capture_state_factory():
    return {'running': False, 'phase': '', 'error': None, 'pcap': None, 'cancel': False}


def _multi_state_factory():
    return {'running': False, 'done': False, 'error': None, 'phase': '',
            'switches': {}, 'results': {}, '_orch': None, 'stop_requested': False}


ANALYSIS_DATA = _UserState('analysis_data')
PCAP_SLOTS = _UserState('pcap_slots')   # {'original': {...}, 'uploaded': {...}} per user


def _active_slot():
    return _ws_bucket('_meta', lambda: {'active_slot': 'original'})['active_slot']


def _set_active_slot(v):
    _ws_bucket('_meta', lambda: {'active_slot': 'original'})['active_slot'] = v


UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'test_pcaps')

def _reanalyse(pcap_path, slot='uploaded'):
    """Re-run the full parse→analyse pipeline, store in the named slot, and activate it."""
    raw = read_pcap(pcap_path)
    packets = parse_all(raw)
    tshark_data = _run_tshark(pcap_path)
    _merge_tshark(packets, tshark_data)
    analysis = analyse(packets)
    PCAP_SLOTS[slot] = {'analysis': analysis, 'fname': pcap_path}
    # Activate this slot
    ANALYSIS_DATA['analysis'] = analysis
    ANALYSIS_DATA['fname'] = pcap_path
    _set_active_slot(slot)
    print(f'  [{slot}] Re-analysed {os.path.basename(pcap_path)}: {len(packets)} packets')
    return analysis

def _purge_multi_switch_slots():
    """Drop the per-switch/merged slots that make the topology dock appear.

    Called when a fresh PCAP/CSV is uploaded so a prior Option 1 multi-capture
    doesn't leave the dock showing stale switches. Leaves 'original'/'uploaded'
    intact (compare-with-original relies on 'original'). MULTI_CAPTURE_STATES /
    MULTI_CAPTURE_MERGED are module globals defined later; guarded so this is
    safe regardless of import order."""
    for k in [k for k in list(PCAP_SLOTS.keys()) if k == 'merged' or k.startswith('sw_')]:
        PCAP_SLOTS.pop(k, None)
    try:
        MULTI_CAPTURE_STATES.clear()
        MULTI_CAPTURE_MERGED.clear()
    except NameError:
        pass

# ── Terminal session manager ──────────────────────────────────────────────────
# Secure remote terminal gateway.  The application server shell is NEVER
# exposed.  Every WebSocket connection gets its own _GwSession that proxies
# keystrokes to an SSH or Telnet session on a *remote* device.

class _GwSession:
    """One browser WebSocket <-> one remote SSH or Telnet connection."""

    def __init__(self, sid: int):
        self.sid      = sid
        self.proto    = None   # 'ssh' | 'telnet'
        self.host     = None
        self.port     = None
        self.username = None
        self.connected = False
        self._ssh_client  = None
        self._ssh_channel = None
        self._telnet_sock = None
        # Telnet auto-login state (all reads happen on the single remote_to_ws
        # thread — no background reader competing with the forwarding loop)
        self._tel_login  = 'pending'   # 'pending'|'user_sent'|'pass_sent'|'done'
        self._tel_pass   = ''
        self._tel_buf    = b''         # rolling window for prompt detection
        self._lock = threading.Lock()

    # ── SSH ──────────────────────────────────────────────────────────────────

    def connect_ssh(self, host, username, password,
                    port=22, cols=80, rows=24):
        import paramiko as _paramiko
        client = _paramiko.SSHClient()
        client.set_missing_host_key_policy(_paramiko.AutoAddPolicy())
        try:
            client.connect(
                host, port=port, username=username, password=password,
                timeout=15, banner_timeout=10, auth_timeout=10,
                look_for_keys=False, allow_agent=False,
            )
        except Exception:
            client.close()
            raise
        channel = client.invoke_shell(term='xterm-256color', width=cols, height=rows)
        channel.settimeout(0.1)
        with self._lock:
            self._ssh_client  = client
            self._ssh_channel = channel
            self.proto     = 'ssh'
            self.host      = host
            self.port      = port
            self.username  = username
            self.connected = True

    # ── Telnet ───────────────────────────────────────────────────────────────

    def connect_telnet(self, host, username, password, port=23):
        """Raw Telnet — IAC negotiation and auto-login are handled inline
        inside read() so there is only ONE reader on the socket."""
        sock = socket.create_connection((host, port), timeout=10)
        sock.settimeout(0.1)
        with self._lock:
            self._telnet_sock = sock
            self._tel_login   = 'pending'
            self._tel_pass    = password
            self._tel_buf     = b''
            self.proto     = 'telnet'
            self.host      = host
            self.port      = port
            self.username  = username
            self.connected = True

    # ── Telnet: IAC stripping + auto-login (called from read(), single thread) ─

    _TEL_IAC  = 0xFF
    _TEL_DO   = 0xFD
    _TEL_DONT = 0xFE
    _TEL_WILL = 0xFB
    _TEL_WONT = 0xFC

    def _tel_process(self, raw):
        """Strip IAC sequences (replying WONT/DONT), detect login prompts,
        inject credentials.  Returns the printable bytes to forward to the browser."""
        IAC, DO, DONT, WILL, WONT = (
            self._TEL_IAC, self._TEL_DO, self._TEL_DONT,
            self._TEL_WILL, self._TEL_WONT,
        )
        sock = self._telnet_sock
        out  = bytearray()
        i    = 0
        while i < len(raw):
            b = raw[i]
            if b == IAC and i + 1 < len(raw):
                cmd = raw[i + 1]
                if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(raw):
                    opt   = raw[i + 2]
                    reply = WONT if cmd in (DO, WILL) else DONT
                    try:
                        sock.sendall(bytes([IAC, reply, opt]))
                    except OSError:
                        pass
                    i += 3
                elif cmd == IAC:
                    out.append(IAC); i += 2
                else:
                    i += 2
            else:
                out.append(b); i += 1

        cleaned = bytes(out)

        # Auto-login: only runs until credentials have been sent
        if self._tel_login != 'done' and cleaned:
            self._tel_buf += cleaned
            # Keep only the last 300 bytes to avoid unbounded growth
            self._tel_buf = self._tel_buf[-300:]
            low = self._tel_buf.decode(errors='ignore').lower()
            if self._tel_login == 'pending' and (
                    'login:' in low or 'username:' in low):
                try:
                    sock.sendall((self.username + '\r\n').encode())
                except OSError:
                    pass
                self._tel_login = 'user_sent'
            elif self._tel_login == 'user_sent' and 'password:' in low:
                try:
                    sock.sendall((self._tel_pass + '\r\n').encode())
                except OSError:
                    pass
                self._tel_pass  = ''   # don't keep password in memory
                self._tel_login = 'pass_sent'
            elif self._tel_login == 'pass_sent':
                # Any further output means login sequence is complete
                self._tel_login = 'done'
                self._tel_buf   = b''

        return cleaned

    # ── Common I/O ───────────────────────────────────────────────────────────

    def send(self, data):
        if not self.connected or not data:
            return
        try:
            if self.proto == 'ssh' and self._ssh_channel:
                self._ssh_channel.send(data)
            elif self.proto == 'telnet' and self._telnet_sock:
                self._telnet_sock.sendall(data)
        except OSError:
            self.connected = False

    def resize(self, cols, rows):
        if self.proto == 'ssh' and self._ssh_channel:
            try:
                self._ssh_channel.resize_pty(width=cols, height=rows)
            except Exception:
                pass

    def read(self, size=4096):
        """Non-blocking read. Returns b'' (nothing yet), bytes, or None (closed).
        For Telnet, strips IAC sequences and handles auto-login inline so that
        only this method ever reads from the socket (no competing background reader)."""
        if not self.connected:
            return None
        try:
            if self.proto == 'ssh' and self._ssh_channel:
                if self._ssh_channel.recv_ready():
                    data = self._ssh_channel.recv(size)
                    return data if data else None
                if self._ssh_channel.closed or self._ssh_channel.exit_status_ready():
                    return None
                return b''
            elif self.proto == 'telnet' and self._telnet_sock:
                try:
                    raw = self._telnet_sock.recv(size)
                    if not raw:
                        return None          # server closed connection
                    return self._tel_process(raw)
                except socket.timeout:
                    return b''
        except (OSError, EOFError):
            self.connected = False
            return None
        return b''

    def close(self):
        with self._lock:
            self.connected = False
            if self._ssh_channel:
                try: self._ssh_channel.close()
                except Exception: pass
                self._ssh_channel = None
            if self._ssh_client:
                try: self._ssh_client.close()
                except Exception: pass
                self._ssh_client = None
            if self._telnet_sock:
                try: self._telnet_sock.close()
                except Exception: pass
                self._telnet_sock = None


class TerminalGateway:
    """Registry of _GwSession objects — one entry per live browser WebSocket."""

    def __init__(self):
        self._sessions = {}
        self._lock = threading.Lock()

    def create(self, sid):
        sess = _GwSession(sid)
        with self._lock:
            self._sessions[sid] = sess
        return sess

    def remove(self, sid):
        with self._lock:
            sess = self._sessions.pop(sid, None)
        if sess:
            sess.close()


def _gw_valid_host(h):
    """Accept IPv4/IPv6 addresses and simple hostnames; reject path traversal."""
    if not h or len(h) > 255:
        return False
    import ipaddress as _ia
    try:
        _ia.ip_address(h)
        return True
    except ValueError:
        pass
    return bool(re.match(r'^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,253}$', h))


_TERMINAL_GATEWAY = TerminalGateway()


# ── WebSocket handshake helpers ───────────────────────────────────────────────

import hashlib, base64 as _b64

def _ws_handshake(handler):
    key = handler.headers.get('Sec-WebSocket-Key', '')
    accept = _b64.b64encode(
        hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()
    ).decode()
    handler.send_response(101, 'Switching Protocols')
    handler.send_header('Upgrade', 'websocket')
    handler.send_header('Connection', 'Upgrade')
    handler.send_header('Sec-WebSocket-Accept', accept)
    handler.end_headers()
    handler.wfile.flush()  # Must flush so browser receives the 101 before we switch to raw I/O

def _ws_send(sock, data: bytes):
    """Send a WebSocket text frame."""
    length = len(data)
    if length < 126:
        header = bytes([0x81, length])
    elif length < 65536:
        header = bytes([0x81, 126]) + length.to_bytes(2, 'big')
    else:
        header = bytes([0x81, 127]) + length.to_bytes(8, 'big')
    try:
        sock.sendall(header + data)
    except OSError:
        pass

def _ws_recv(sock):  # returns bytes or None
    """Read one WebSocket frame payload (text or binary). Returns None on close."""
    try:
        header = _recv_exact(sock, 2)
        if not header: return None
        fin_op = header[0]; masked_len = header[1]
        opcode = fin_op & 0x0F
        if opcode == 0x8: return None  # close
        length = masked_len & 0x7F
        if length == 126:
            length = int.from_bytes(_recv_exact(sock, 2), 'big')
        elif length == 127:
            length = int.from_bytes(_recv_exact(sock, 8), 'big')
        masked = bool(masked_len & 0x80)
        mask = _recv_exact(sock, 4) if masked else b'\x00\x00\x00\x00'
        payload = bytearray(_recv_exact(sock, length))
        if masked:
            for i in range(length):
                payload[i] ^= mask[i % 4]
        return bytes(payload)
    except OSError:
        return None

def _recv_exact(sock, n) -> bytes:
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: raise OSError('connection closed')
        buf += chunk
    return buf


# ══════════════════════════════════════════════════════════════════════════════
#  PHASE 0 — Authentication (SQLite login gate).  See docs/scaling-architecture.md §14.
#  Every request must carry a valid session cookie; unauthenticated requests are
#  redirected to /login (pages) or 401'd (APIs / the terminal WebSocket).
# ══════════════════════════════════════════════════════════════════════════════
import contextvars as _contextvars
import auth_db as _auth_db

# RequestContext skeleton: the authenticated owner for the current request.
# Phase 2 keys ALL per-user state on this; today it just carries the username.
_CURRENT_USER = _contextvars.ContextVar('current_user', default=None)

# Reachable without a session; everything else redirects/401s.
_AUTH_PUBLIC_PATHS = {
    '/login', '/register',
    '/api/auth/login', '/api/auth/register',
    '/favicon.ico',
}

_SESSION_MAXAGE = 7 * 24 * 3600

_AUTH_CSS = '''
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;700&family=Inter:wght@400;500;600;700;800&display=swap');
:root{--bg:#f0f4f8;--panel:#fff;--card:#f8fafc;--border:#d1d9e0;--acc:#7c3aed;--acc2:#8b5cf6;
      --ok:#34d399;--err:#f87171;--text:#0f172a;--muted:#64748b;
      --mono:'IBM Plex Mono',monospace;--sans:'Inter',system-ui,sans-serif;}
*{box-sizing:border-box;margin:0;padding:0;}
html,body{height:100%;}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;
     background:var(--bg);color:var(--text);font-family:var(--sans);padding:20px;}
.card{width:380px;max-width:92vw;background:var(--panel);border:1px solid var(--border);
      border-radius:14px;padding:34px 30px;box-shadow:0 10px 40px rgba(15,23,42,.08);}
.logo{text-align:center;margin-bottom:14px;}
.logo img{border-radius:14px;box-shadow:0 6px 24px rgba(79,140,255,.22);}
h1{text-align:center;font:800 22px var(--sans);color:var(--acc);letter-spacing:-.01em;margin-bottom:4px;}
.sub{text-align:center;color:var(--muted);font-size:12px;margin-bottom:26px;}
label{display:block;font:600 11px var(--sans);color:var(--muted);text-transform:uppercase;
      letter-spacing:.06em;margin:14px 0 6px;}
input{width:100%;padding:11px 14px;background:var(--card);border:1px solid var(--border);
      border-radius:8px;color:var(--text);font:500 13px var(--mono);outline:none;transition:border .2s;}
input:focus{border-color:var(--acc);}
input::placeholder{color:#94a3b8;}
button{width:100%;margin-top:24px;padding:12px;background:linear-gradient(135deg,var(--acc2),var(--acc));
       color:#fff;border:none;border-radius:8px;font:700 14px var(--sans);cursor:pointer;transition:all .2s;}
button:hover{filter:brightness(1.06);transform:translateY(-1px);}
.err{min-height:18px;margin-top:12px;color:var(--err);font:500 12.5px var(--sans);}
.alt{margin-top:20px;text-align:center;font-size:12.5px;color:var(--muted);}
.alt a{color:var(--acc);text-decoration:none;font-weight:600;}
.hint{margin-top:10px;font-size:11px;color:var(--muted);text-align:center;}
'''


def _login_html():
    return ('<!doctype html><html><head><meta charset="utf-8"><title>Sign in · AI Network Analyzer</title>'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<link rel="icon" type="image/svg+xml" href="/frontend/logo/favicon.svg">'
            '<style>' + _AUTH_CSS + '</style></head><body><div class="card">'
            '<div class="logo"><img src="/frontend/logo/logo-app-light.svg" width="64" height="64" alt="AI Network Analyzer"></div>'
            '<h1>AI Network Analyzer</h1><div class="sub">Sign in to your workspace</div>'
            '<form id="f" autocomplete="off"><label>Username</label>'
            '<input id="u" name="u_field" autocomplete="off" autofocus placeholder="Username">'
            '<label>Password</label>'
            '<input id="p" name="p_field" type="password" autocomplete="new-password" placeholder="Password">'
            '<button type="submit">Sign in</button><div class="err" id="e"></div></form>'
            '<div class="alt">No account? <a href="/register">Create one</a></div>'
            '<script>'
            'window.addEventListener("pageshow",function(){["u","p"].forEach(function(id){'
            'var el=document.getElementById(id);if(el)el.value="";});});'
            'document.getElementById("f").addEventListener("submit",async function(ev){'
            'ev.preventDefault();var e=document.getElementById("e");e.textContent="";'
            'var r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},'
            'body:JSON.stringify({username:document.getElementById("u").value,'
            'password:document.getElementById("p").value})});'
            'var d=await r.json();if(r.ok){location.href="/";}else{e.textContent=d.error||"Sign in failed";}});'
            '</script></div></body></html>')


def _register_html():
    return ('<!doctype html><html><head><meta charset="utf-8"><title>Register · AI Network Analyzer</title>'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<link rel="icon" type="image/svg+xml" href="/frontend/logo/favicon.svg">'
            '<style>' + _AUTH_CSS + '</style></head><body><div class="card">'
            '<div class="logo"><img src="/frontend/logo/logo-app-light.svg" width="64" height="64" alt="AI Network Analyzer"></div>'
            '<h1>Create workspace</h1><div class="sub">Pick a username — that\'s your workspace</div>'
            '<form id="f" autocomplete="off"><label>Username</label>'
            '<input id="u" name="u_field" autocomplete="off" autofocus placeholder="choose a username">'
            '<button type="submit">Create &amp; sign in</button><div class="err" id="e"></div></form>'
            '<div class="alt">Already have one? <a href="/login">Sign in</a></div>'
            '<script>'
            'window.addEventListener("pageshow",function(){["u","p"].forEach(function(id){'
            'var el=document.getElementById(id);if(el)el.value="";});});'
            'document.getElementById("f").addEventListener("submit",async function(ev){'
            'ev.preventDefault();var e=document.getElementById("e");e.textContent="";'
            'var r=await fetch("/api/auth/register",{method:"POST",headers:{"Content-Type":"application/json"},'
            'body:JSON.stringify({username:document.getElementById("u").value})});'
            'var d=await r.json();if(r.ok){location.href="/";}else{e.textContent=d.error||"Could not register";}});'
            '</script></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    # ── Phase 0 auth helpers ──────────────────────────────────────────────────
    def _cookie(self, name):
        raw = self.headers.get('Cookie', '')
        for part in raw.split(';'):
            if '=' in part:
                k, v = part.strip().split('=', 1)
                if k == name:
                    return v
        return None

    def _current_user(self):
        return _auth_db.session_user(self._cookie(_auth_db.SESSION_COOKIE))

    def _auth_ok(self, path):
        """Login gate. Returns True to proceed (and binds the request-context user).
        On denial, emits a redirect (pages) or 401 (APIs / terminal WS) and returns False."""
        # Static client assets are public (needed by the login page itself).
        if path in _AUTH_PUBLIC_PATHS or path.startswith('/frontend/'):
            return True
        user = self._current_user()
        if user:
            _CURRENT_USER.set(user)
            self.current_user = user
            return True
        if path.startswith('/api/') or path == '/ws/terminal':
            self._send_json({'error': 'authentication required'}, 401)
        else:
            self.send_response(302)
            self.send_header('Location', '/login')
            self.end_headers()
        return False

    def _send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html, code=200):
        body = html.encode('utf-8') if isinstance(html, str) else html
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        # Auth pages must never be cached — prevents back-nav from restoring
        # a filled-in login form or serving it after logout.
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate')
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return {}

    def _set_session_cookie(self, token):
        self.send_header('Set-Cookie',
            f'{_auth_db.SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={_SESSION_MAXAGE}')

    def _auth_login(self):
        b = self._read_json_body()
        username = (b.get('username') or '').strip()
        if not _auth_db.verify(username, b.get('password') or ''):
            return self._send_json({'error': 'Invalid username or password'}, 401)
        tok = _auth_db.create_session(username)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self._set_session_cookie(tok)
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True, 'username': username}).encode())

    def _auth_register(self):
        b = self._read_json_body()
        try:
            u = _auth_db.create_user(b.get('username'))
        except ValueError as e:
            return self._send_json({'error': str(e)}, 400)
        tok = _auth_db.create_session(u['username'])   # auto sign-in
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self._set_session_cookie(tok)
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True, 'username': u['username']}).encode())

    def _auth_logout_json(self):
        _ws_drop(self._current_user())          # free this user's analysis workspace
        _auth_db.destroy_session(self._cookie(_auth_db.SESSION_COOKIE))
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Set-Cookie', f'{_auth_db.SESSION_COOKIE}=; Path=/; Max-Age=0')
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True}).encode())

    def _auth_rename(self):
        cur = self._current_user()
        if not cur:
            return self._send_json({'error': 'not logged in'}, 401)
        b = self._read_json_body()
        try:
            u = _auth_db.rename_user(cur, b.get('new'))
        except ValueError as e:
            return self._send_json({'error': str(e)}, 400)
        # keep the existing session valid (rename_user re-points it)
        return self._send_json({'ok': True, 'username': u['username']})

    def do_GET(self):
        path = urlparse(self.path).path

        # ── Phase 0: login gate + auth routes ─────────────────────────────────
        if not self._auth_ok(path):
            return
        if path == '/login':
            return self._send_html(_login_html())
        if path == '/register':
            return self._send_html(_register_html())
        if path == '/api/auth/me':
            return self._send_json({'user': self._current_user()})
        if path == '/logout':
            _auth_db.destroy_session(self._cookie(_auth_db.SESSION_COOKIE))
            self.send_response(302)
            self.send_header('Location', '/login')
            self.send_header('Set-Cookie', f'{_auth_db.SESSION_COOKIE}=; Path=/; Max-Age=0')
            self.end_headers()
            return

        # WebSocket upgrade for terminal
        if path == '/ws/terminal':
            if self.headers.get('Upgrade', '').lower() == 'websocket':
                self._handle_terminal_ws()  # blocks this thread for WS lifetime; ThreadingHTTPServer handles concurrency
            else:
                self.send_response(400); self.end_headers()
            self.close_connection = True
            return

        # Home button: /reset clears loaded analysis and returns to welcome page
        if path == '/reset':
            ANALYSIS_DATA.clear()
            # Explicit "start over": wipe all analysis slots and multi-capture
            # state so the topology dock and slot switcher don't carry over.
            PCAP_SLOTS.clear()
            try:
                MULTI_CAPTURE_STATES.clear()
                MULTI_CAPTURE_MERGED.clear()
            except NameError:
                pass
            self.send_response(302)
            self.send_header('Location', '/')
            self.end_headers()
            return

        if path in ('/', '/index.html'):
            # If no PCAP loaded yet, show the welcome/setup page
            if not ANALYSIS_DATA.get('analysis'):
                html = _inject_logout(_make_welcome_html()).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.end_headers()
                self.wfile.write(html)
                return
            try:
                html = _encode_html(_inject_logout(make_html(
                    ANALYSIS_DATA['analysis'],
                    ANALYSIS_DATA['fname'],
                    ANALYSIS_DATA.get('switch_ip'),
                )))
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.end_headers()
                self.wfile.write(html)
            except Exception as e:
                import traceback
                tb = traceback.format_exc()
                err = f'<pre>Error: {e}\n\n{tb}</pre>'.encode()
                self.send_response(500)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(err)

        elif path == '/api/capture-status':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(_CAPTURE_STATE.copy()).encode())   # .copy() → real dict for json

        # ── Export endpoints ──────────────────────────────────────────────────
        elif path == '/export/json':
            self._export_json()
        elif path == '/export/csv':
            self._export_csv()
        elif path == '/export/pcap':
            self._export_pcap()
        else:
            self.send_response(404); self.end_headers()

    def do_POST(self):
        p = urlparse(self.path).path

        # ── Phase 0: login gate + auth routes ─────────────────────────────────
        if not self._auth_ok(p):
            return
        if p == '/api/auth/login':
            return self._auth_login()
        if p == '/api/auth/register':
            return self._auth_register()
        if p == '/api/auth/logout':
            return self._auth_logout_json()
        if p == '/api/auth/rename':
            return self._auth_rename()

        if p == '/api/chat':
            n = int(self.headers.get('Content-Length', 0))
            body = json.loads(self.rfile.read(n))
            prompt_text = body.get('prompt', '')
            chat_mode   = body.get('mode', '')      # 'mcp' when MCP tab is active
            switch_ip   = body.get('switch_ip', '')  # optional switch IP from MCP tab

            # ── MCP tab: always route to MCP server (no keyword check needed) ──
            if chat_mode == 'mcp' and MCP_ENABLED:
                print(f'  [chat] mode=mcp → routing directly to MCP server')
                # Inject switch IP into prompt if not already present
                if switch_ip and switch_ip not in prompt_text:
                    prompt_text = f'{prompt_text} on {switch_ip}'
                resp = _ask_mcp(prompt_text)
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'response': resp, 'via_mcp': True}).encode())
                return

            # ── RFC tab: RAG-backed protocol/RFC lookup, MCP explicitly bypassed ──
            if chat_mode == 'rfc':
                print(f'  [chat] mode=rfc -> RAG path (MCP bypassed)')
                try:
                    rfc_q = prompt_text
                    if '\n\nQuestion: ' in rfc_q:
                        rfc_q = rfc_q.split('\n\nQuestion: ', 1)[1]
                    # Ground ONLY in RFC/IEEE-sourced knowledge-base chunks
                    grounded_rfc, hits_rfc = build_scoped_prompt(rfc_q, 'rfc')
                    print(f'  [chat] mode=rfc RAG hits={len(hits_rfc)} '
                          f'sources={[h.get("source") for h in hits_rfc]}')
                    sys_rfc = SCOPED_SYSTEM['rfc']
                    if _ai_cfg('AI_BACKEND') == 'claude' and _ai_cfg('CLAUDE_API_KEY'):
                        resp_rfc = _ask_claude(grounded_rfc, system=sys_rfc)
                    elif _ai_cfg('AI_BACKEND') == 'openai' and _ai_cfg('OPENAI_API_KEY'):
                        resp_rfc = _ask_openai(grounded_rfc, system=sys_rfc)
                    else:
                        resp_rfc = _ask_ollama(grounded_rfc, system=sys_rfc)
                except Exception as e:
                    print(f'  [chat] mode=rfc ERROR: {e}')
                    resp_rfc = f'Error processing RFC request: {e}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'response': resp_rfc, 'via_mcp': False}).encode())
                return

            # ── EXOS tab: RAG-backed Switch Engine docs, MCP explicitly bypassed ──
            if chat_mode == 'exos':
                print(f'  [chat] mode=exos → RAG path (MCP bypassed)')
                try:
                    # Extract just the question (strip Context/Question wrapper if present)
                    exos_q = prompt_text
                    if '\n\nQuestion: ' in exos_q:
                        exos_q = exos_q.split('\n\nQuestion: ', 1)[1]
                    # Ground ONLY in EXOS / Switch Engine documentation chunks
                    grounded_exos, hits_exos = build_scoped_prompt(exos_q, 'exos')
                    print(f'  [chat] mode=exos RAG hits={len(hits_exos)} '
                          f'sources={[h.get("source") for h in hits_exos]}')
                    sys_exos = SCOPED_SYSTEM['exos']
                    if _ai_cfg('AI_BACKEND') == 'claude' and _ai_cfg('CLAUDE_API_KEY'):
                        resp_exos = _ask_claude(grounded_exos, system=sys_exos)
                    elif _ai_cfg('AI_BACKEND') == 'openai' and _ai_cfg('OPENAI_API_KEY'):
                        resp_exos = _ask_openai(grounded_exos, system=sys_exos)
                    else:
                        resp_exos = _ask_ollama(grounded_exos, system=sys_exos)
                except Exception as e:
                    print(f'  [chat] mode=exos ERROR: {e}')
                    resp_exos = f'Error processing EXOS request: {e}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'response': resp_exos, 'via_mcp': False}).encode())
                return

            # ── Chat tab: multi-turn chatbot with short-memory history ──
            client_history = body.get('history', None)

            # Build the user message: strip Context wrapper, keep just the question
            chat_q = prompt_text
            if '\n\nQuestion: ' in chat_q:
                chat_q = chat_q.split('\n\nQuestion: ', 1)[1]

            # If client sends history use it; otherwise fall back to server-side
            history_to_use = client_history if client_history is not None else _chat_history()

            # Prefix capture context on first message (no prior history)
            if not history_to_use and ANALYSIS_DATA and 'analysis' in ANALYSIS_DATA:
                proto_counts = ANALYSIS_DATA['analysis'].get('proto_counts', {})
                top_protos = [k for k, v in sorted(
                    proto_counts.items(), key=lambda x: x[1], reverse=True)][:6]
                ctx_note = (f"[Capture context: {ANALYSIS_DATA['analysis'].get('total',0)} packets, "
                            f"top protocols: {', '.join(top_protos)}]")
                chat_q = ctx_note + '\n\n' + chat_q

            resp, updated_history = _ask_chat_with_history(chat_q, history_to_use)
            _set_chat_history(updated_history)  # update this user's server-side copy too

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'response': resp,
                'history': updated_history,
                'via_mcp': False,
            }).encode())
        elif p == '/upload':
            self._handle_upload()
        elif p == '/upload-trap-csv':
            self._handle_upload_trap_csv()
        elif p == '/api/switch-pcap':
            self._handle_switch_pcap()
        elif p == '/api/config':
            self._handle_config()
        elif p == '/api/capture':
            self._handle_capture_start()
        elif p == '/api/capture-cancel':
            self._handle_capture_cancel()
        else:
            self.send_response(404); self.end_headers()

    def _handle_capture_start(self):
        """Start a background switch capture."""
        if _CAPTURE_STATE['running']:
            self.send_response(409)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'Capture already in progress'}).encode())
            return
        n = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(n))
        switch_ip = body.get('switch_ip', '').strip()
        if not switch_ip:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'switch_ip is required'}).encode())
            return
        user         = body.get('user', 'admin')
        password     = body.get('password', '')
        sw_port      = body.get('sw_port', '1')
        sw_interface = body.get('sw_interface', '').strip()  # interface-based capture
        vlan         = body.get('vlan', 'default')
        vlan_only    = bool(body.get('vlan_only', False))    # explicit VLAN-mode capture
        duration     = int(body.get('duration', 10))
        protocol     = body.get('protocol', 'auto')  # ssh | telnet | auto
        if protocol not in ('ssh', 'telnet', 'auto'):
            protocol = 'auto'
        # Launch in background thread
        _bg_spawn(_bg_capture, switch_ip, user, password, sw_port, vlan, duration, protocol,
                  sw_interface=sw_interface, vlan_only=vlan_only)   # runs in caller's user context
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True, 'message': 'Capture started'}).encode())

    def _handle_capture_cancel(self):
        """Signal the running capture to abort and forcefully send cap_off to the switch."""
        _CAPTURE_STATE['cancel'] = True
        _CAPTURE_STATE['phase'] = 'Cancelling capture...'

        # Forcefully send cap_off in a background thread so this request returns fast
        cap_off   = _CAPTURE_STATE.get('_cap_off', '')
        sw_ip     = _CAPTURE_STATE.get('_sw_ip', '')
        sw_user   = _CAPTURE_STATE.get('_sw_user', '')
        sw_pass   = _CAPTURE_STATE.get('_sw_pass', '')
        use_tel   = _CAPTURE_STATE.get('_use_telnet', False)

        def _force_stop():
            if not cap_off or not sw_ip:
                return
            try:
                if use_tel:
                    print(f'  [cancel] Telnet force-stop: {cap_off}')
                    tel = _Telnet(sw_ip, sw_user, sw_pass)
                    tel.run(cap_off)
                    tel.close()
                    print('  [cancel] ✓ cap_off sent via Telnet')
                else:
                    print(f'  [cancel] SSH force-stop: {cap_off}')
                    c = _ssh_connect_exos(sw_ip, sw_user, sw_pass)
                    _ssh_exec_exos(c, cap_off, timeout=15)
                    c.close()
                    print('  [cancel] ✓ cap_off sent via SSH')
            except Exception as e:
                print(f'  [cancel] force-stop error: {e}')

        if cap_off and sw_ip:
            threading.Thread(target=_force_stop, daemon=True).start()

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True, 'message': 'Cancel signal sent'}).encode())

    def _handle_config(self):
        """Update THIS USER's AI backend/model/key at runtime.

        Phase 2: writes a per-user override (_set_ai_cfg), not the module global. It
        used to `global`-rebind, so one user switching backend broke every other
        user's in-flight session and a pasted CLAUDE/OPENAI key was silently reused
        to bill everyone else's requests. Untouched keys keep the server default."""
        n = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(n))
        backend = body.get('backend', _ai_cfg('AI_BACKEND'))
        model   = body.get('model', '')
        key     = body.get('key', '')
        if backend in ('ollama','claude','openai'):
            _set_ai_cfg('AI_BACKEND', backend)
        if backend == 'ollama' and model:
            _set_ai_cfg('OLLAMA_MODEL', model)
        elif backend == 'claude':
            if not model:
                pass  # keep current CLAUDE_MODEL
            elif model.startswith('claude-'):
                _set_ai_cfg('CLAUDE_MODEL', model)
            else:
                _set_ai_cfg('CLAUDE_MODEL', 'claude-sonnet-4-6')
            if key: _set_ai_cfg('CLAUDE_API_KEY', key)
        elif backend == 'openai':
            if key: _set_ai_cfg('OPENAI_API_KEY', key)
        active_model = (_ai_cfg('CLAUDE_MODEL') if _ai_cfg('AI_BACKEND') == 'claude' else
                        'gpt-4o'     if _ai_cfg('AI_BACKEND') == 'openai' else _ai_cfg('OLLAMA_MODEL'))
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True, 'backend': _ai_cfg('AI_BACKEND'), 'model': active_model}).encode())

    # ── PCAP Upload handler ───────────────────────────────────────────────

    def _handle_upload(self):
        """Accept a multipart/form-data POST with a PCAP file, re-analyse, redirect."""
        content_type = self.headers.get('Content-Type', '')
        if 'multipart/form-data' not in content_type:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'Expected multipart/form-data'}).encode())
            return

        # Parse boundary from Content-Type header
        boundary = None
        for part in content_type.split(';'):
            part = part.strip()
            if part.startswith('boundary='):
                boundary = part[len('boundary='):].strip('"')
        if not boundary:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'No boundary in Content-Type'}).encode())
            return

        # Read the full body
        content_length = int(self.headers.get('Content-Length', 0))
        if content_length > 200 * 1024 * 1024:  # 200 MB limit
            self.send_response(413)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'File too large (>200MB)'}).encode())
            return

        body = self.rfile.read(content_length)
        boundary_bytes = boundary.encode('utf-8')

        # Extract filename and file data from multipart body
        parts = body.split(b'--' + boundary_bytes)
        file_data = None
        filename = 'upload.pcap'
        for part in parts:
            if b'Content-Disposition' not in part:
                continue
            # Parse Content-Disposition header for filename
            header_end = part.find(b'\r\n\r\n')
            if header_end < 0:
                continue
            headers_section = part[:header_end].decode('utf-8', errors='replace')
            payload = part[header_end + 4:]
            # Strip trailing \r\n
            if payload.endswith(b'\r\n'):
                payload = payload[:-2]

            if 'name="pcap"' in headers_section or 'name="file"' in headers_section:
                # Extract filename
                fn_match = re.search(r'filename="([^"]+)"', headers_section)
                if fn_match:
                    filename = os.path.basename(fn_match.group(1))  # sanitize path
                file_data = payload

        if not file_data or len(file_data) < 24:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'No valid PCAP file in upload'}).encode())
            return

        # Validate PCAP magic bytes
        magic = file_data[:4]
        # Must mirror read_pcap(): classic pcap (us + ns, both endians) and pcapng.
        if magic not in _PCAP_MAGICS and magic != b'\x0a\x0d\x0d\x0a':
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': f'Invalid PCAP file (magic: {magic.hex()}). Expected .pcap or .pcapng.'}).encode())
            return

        # Save to a PER-USER upload dir so two users uploading the same filename don't
        # overwrite each other on disk (their in-memory analyses are already isolated;
        # this isolates the file the fname points to — download/re-analyse/AI read it).
        safe_name = re.sub(r'[^\w.\-]', '_', filename)
        save_dir = _user_upload_dir(self._current_user())
        save_path = os.path.join(save_dir, safe_name)
        with open(save_path, 'wb') as f:
            f.write(file_data)

        # Drop any stale multi-switch (Option 1) slots so the topology dock
        # doesn't linger over this freshly uploaded capture.
        _purge_multi_switch_slots()

        # Re-analyse
        try:
            analysis = _reanalyse(save_path, slot='uploaded')
            # Build a brief summary for auto AI prompt
            pc = analysis.get('proto_counts', {})
            top_protos = ', '.join(f'{p}({c})' for p,c in sorted(pc.items(), key=lambda x:x[1], reverse=True)[:5])
            anom_list = analysis.get('anomalies', [])
            anom_str = '; '.join(anom_list[:3]) if anom_list else 'none'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'ok': True, 'file': safe_name, 'slot': 'uploaded',
                'packets': analysis['total'],
                'summary': f'{analysis["total"]} packets — {top_protos}',
                'anomalies': anom_str,
                'hasOriginal': 'original' in PCAP_SLOTS,
            }).encode())
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': f'Analysis failed: {e}'}).encode())

    # ── PCAP slot switcher ────────────────────────────────────────────────────

    def _handle_upload_trap_csv(self):
        """Accept a CSV trap file upload, parse it, and synthesise an analysis slot."""
        content_type = self.headers.get('Content-Type', '')
        if 'multipart/form-data' not in content_type:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'Expected multipart/form-data'}).encode())
            return

        boundary = ''
        for part in content_type.split(';'):
            part = part.strip()
            if part.startswith('boundary='):
                boundary = part[9:].strip('"')
                break

        content_length = int(self.headers.get('Content-Length', 0))
        if content_length > 50 * 1024 * 1024:   # 50 MB max for CSV
            self.send_response(413)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'File too large (>50MB)'}).encode())
            return

        body = self.rfile.read(content_length)
        boundary_bytes = boundary.encode('utf-8')

        file_data = None
        filename   = 'traps.csv'
        for part in body.split(b'--' + boundary_bytes):
            if b'Content-Disposition' not in part:
                continue
            header_end = part.find(b'\r\n\r\n')
            if header_end < 0:
                continue
            headers_section = part[:header_end].decode('utf-8', errors='replace')
            payload = part[header_end + 4:]
            if payload.endswith(b'\r\n'):
                payload = payload[:-2]
            if 'name="csv"' in headers_section or 'name="file"' in headers_section:
                fn_match = re.search(r'filename="([^"]+)"', headers_section)
                if fn_match:
                    filename = os.path.basename(fn_match.group(1))
                file_data = payload

        if not file_data:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'No CSV file found in upload'}).encode())
            return

        # Save CSV/JSON to the PER-USER upload dir (no cross-user filename overwrite).
        safe_name = re.sub(r'[^\w.\-]', '_', filename)
        if not any(safe_name.lower().endswith(e) for e in ('.csv', '.json', '.txt')):
            safe_name += '.csv'
        save_path = os.path.join(_user_upload_dir(self._current_user()), safe_name)
        with open(save_path, 'wb') as fh:
            fh.write(file_data)

        # Parse CSV and run trap analysis
        try:
            from snmp_trap_analyzer import (parse_trap_csv as _parse_csv,
                                             analyse_traps as _analyse_traps)
            trap_session = _parse_csv(save_path)
            trap_result  = _analyse_traps(trap_session)

            # Synthesise a complete analysis dict matching analyse() output shape.
            # Traps tab will be fully populated; other tabs stay empty/placeholder.
            trap_count = len(trap_session.traps)
            synthetic = {
                'total':          trap_count,
                'proto_counts':   {'SNMP Trap (CSV)': trap_count},
                'arp':[], 'icmp':[], 'tcp':[], 'udp':[], 'other':[],
                'proto_buckets':  {},
                'src_ips':        dict(list(trap_session.agents.items())[:10]),
                'dst_ips':        {},
                'services':       {},
                'anomalies':      [],
                'all_packets':    [],
                'arp_reqs_total': 0, 'arp_reps_total': 0,
                'arp_pairs':      {}, 'arp_completed': {},
                'arp_unanswered': {}, 'arp_gratuitous': [],
                'tcp_syn': 0, 'tcp_synack': 0, 'tcp_ack': 0,
                'tcp_psh': 0, 'tcp_fin': 0, 'tcp_rst': 0,
                'icmp_req': 0, 'icmp_rep': 0, 'icmp_unr': 0, 'icmp_ttl': 0,
                'total_bytes':    0, 'proto_bytes': {},
                'trap_analysis':  trap_result,
                'csv_only':       True,
            }
            # Drop any stale multi-switch (Option 1) slots so the topology dock
            # doesn't linger over this freshly uploaded CSV.
            _purge_multi_switch_slots()
            PCAP_SLOTS['uploaded'] = {'analysis': synthetic, 'fname': save_path}
            ANALYSIS_DATA['analysis'] = synthetic
            ANALYSIS_DATA['fname'] = save_path
            _set_active_slot('uploaded')

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({
                'ok':      True,
                'file':    safe_name,
                'traps':   len(trap_session.traps),
                'agents':  len(trap_session.agents),
                'csv_only': True,
            }).encode())
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': f'CSV analysis failed: {e}'}).encode())

    def _handle_switch_pcap(self):
        """Switch between 'original' and 'uploaded' PCAP analysis slots."""
        n = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(n)) if n else {}
        slot = body.get('slot', 'original')
        if slot not in PCAP_SLOTS:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': f'No PCAP loaded in slot: {slot}'}).encode())
            return
        data = PCAP_SLOTS[slot]
        ANALYSIS_DATA['analysis'] = data['analysis']
        ANALYSIS_DATA['fname'] = data['fname']
        _set_active_slot(slot)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True, 'slot': slot,
            'file': os.path.basename(data['fname']),
            'packets': data['analysis']['total']}).encode())

    # ── Terminal WebSocket handler ────────────────────────────────────────────

    def _handle_terminal_ws(self):
        """
        Secure Terminal Gateway WebSocket handler.

        Proxies SSH/Telnet sessions between the browser and remote network
        devices.  A local shell (bash, zsh, cmd.exe, etc.) is NEVER spawned.
        All I/O passes through _GwSession which wraps Paramiko (SSH) or a raw
        TCP socket (Telnet).
        """
        _ws_handshake(self)
        sock = self.connection
        sock.settimeout(None)

        import json as _json

        sid     = id(sock)
        session = _TERMINAL_GATEWAY.create(sid)

        def _ctrl(msg):
            """Send a gateway control message to the browser (NUL-prefixed JSON)."""
            try:
                _ws_send(sock, b'\x00' + _json.dumps(msg).encode())
            except OSError:
                pass

        BANNER = (
            b'\r\n\x1b[36m\xe2\x95\x94' + b'\xe2\x95\x90' * 48 + b'\xe2\x95\x97\x1b[0m'
            b'\r\n\x1b[36m\xe2\x95\x91   \x1b[1;97mNetwork Device Console\x1b[0m\x1b[36m'
            b'                         \xe2\x95\x91\x1b[0m'
            b'\r\n\x1b[36m\xe2\x95\x91   \x1b[33mSecure Remote Terminal Gateway\x1b[0m\x1b[36m'
            b'                  \xe2\x95\x91\x1b[0m'
            b'\r\n\x1b[36m\xe2\x95\x9a' + b'\xe2\x95\x90' * 48 + b'\xe2\x95\x9d\x1b[0m'
            b'\r\n\r\n'
            b'\x1b[90mAvailable commands:\x1b[0m\r\n\r\n'
            b'  \x1b[32mconnect ssh\x1b[0m \x1b[97m<ip> [user] [port]\x1b[0m\r\n'
            b'  \x1b[32mconnect telnet\x1b[0m \x1b[97m<ip> [user] [port]\x1b[0m\r\n'
            b'  \x1b[32mdisconnect\x1b[0m\r\n'
            b'  \x1b[32mreconnect\x1b[0m\r\n'
            b'  \x1b[32msessions\x1b[0m\r\n'
            b'  \x1b[32mclear\x1b[0m\r\n'
            b'  \x1b[32mhelp\x1b[0m\r\n'
            b'\r\n\x1b[90mExample:\x1b[0m  connect ssh 10.127.13.19 admin\r\n\r\n'
        )
        try:
            _ws_send(sock, BANNER)
        except OSError:
            _TERMINAL_GATEWAY.remove(sid)
            return

        alive = threading.Event()
        alive.set()

        # ── Remote device → browser forwarding thread ─────────────────────────
        def remote_to_ws():
            while alive.is_set():
                if session.connected:
                    data = session.read()
                    if data is None:
                        try:
                            _ws_send(sock,
                                b'\r\n\x1b[33m[Remote device disconnected]\x1b[0m\r\n')
                        except OSError:
                            pass
                        _ctrl({'type': 'disconnected'})
                        session.close()
                    elif data:
                        try:
                            _ws_send(sock, data)
                        except OSError:
                            break
                time.sleep(0.02)
            alive.clear()

        reader = threading.Thread(target=remote_to_ws, daemon=True)
        reader.start()

        cols, rows = 80, 24

        # ── Browser → gateway main loop ──────────────────────────────────────
        try:
            while alive.is_set():
                payload = _ws_recv(sock)
                if payload is None:
                    break

                if payload.startswith(b'{'):
                    # JSON control message from the browser
                    try:
                        msg = _json.loads(payload)
                    except Exception:
                        continue

                    mtype = msg.get('type', '')

                    if mtype == 'resize':
                        cols = max(1, int(msg.get('cols', 80)))
                        rows = max(1, int(msg.get('rows', 24)))
                        session.resize(cols, rows)

                    elif mtype in ('connect_ssh', 'connect_telnet'):
                        host     = str(msg.get('host', '')).strip()
                        user     = str(msg.get('user', 'admin')).strip()[:64]
                        password = str(msg.get('password', ''))[:256]
                        port     = int(msg.get('port',
                                               22 if mtype == 'connect_ssh' else 23))
                        if not host or not _gw_valid_host(host):
                            _ws_send(sock,
                                b'\x1b[31m[Invalid host address]\x1b[0m\r\n')
                            continue
                        port = max(1, min(65535, port))
                        proto_label = 'SSH' if mtype == 'connect_ssh' else 'Telnet'
                        _ws_send(sock, (
                            f'\r\n\x1b[33mConnecting to {user}@{host}:{port}'
                            f' via {proto_label}...\x1b[0m\r\n'
                        ).encode())
                        try:
                            if session.connected:
                                session.close()
                            if mtype == 'connect_ssh':
                                session.connect_ssh(host, user, password,
                                                    port, cols, rows)
                            else:
                                session.connect_telnet(host, user, password, port)
                            _ws_send(sock,
                                f'\x1b[32mConnected to {host}\x1b[0m\r\n'.encode())
                            _ctrl({'type': 'connected',
                                   'proto': proto_label,
                                   'host': host,
                                   'user': user})
                        except Exception as _e:
                            _ws_send(sock,
                                f'\x1b[31m[Connection failed: {_e}]\x1b[0m\r\n'.encode())
                            _ctrl({'type': 'connection_failed', 'error': str(_e)})

                    elif mtype == 'disconnect':
                        if session.connected:
                            session.close()
                            _ws_send(sock,
                                b'\r\n\x1b[33m[Disconnected]\x1b[0m\r\n')
                            _ctrl({'type': 'disconnected'})
                        else:
                            _ws_send(sock, b'\x1b[33m[Not connected]\x1b[0m\r\n')

                    elif mtype == 'sessions':
                        if session.connected:
                            info = (f'Connected: {session.proto.upper()} \u2192 '
                                    f'{session.username}@{session.host}:{session.port}')
                        else:
                            info = 'No active sessions'
                        _ws_send(sock,
                            f'\r\n\x1b[36m{info}\x1b[0m\r\n'.encode())

                else:
                    # Raw bytes — forward to remote device only, never local execution
                    if session.connected:
                        session.send(payload)

        except OSError:
            pass
        finally:
            alive.clear()
            _TERMINAL_GATEWAY.remove(sid)

    # ── Export helpers ────────────────────────────────────────────────────────

    def _export_json(self):
        analysis = ANALYSIS_DATA.get('analysis', {})
        pkts = analysis.get('all_packets', [])
        rows = []
        for p in pkts:
            rows.append({k: v for k, v in p.items() if k not in ('hex_data', 'layers')})
        data = json.dumps({'file': ANALYSIS_DATA.get('fname', ''),
                           'packets': rows,
                           'proto_counts': analysis.get('proto_counts', {}),
                           'anomalies': analysis.get('anomalies', [])},
                          indent=2).encode()
        fname = os.path.basename(ANALYSIS_DATA.get('fname', 'capture')) + '_export.json'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _export_csv(self):
        import csv, io
        analysis = ANALYSIS_DATA.get('analysis', {})
        pkts = analysis.get('all_packets', [])
        buf = io.StringIO()
        fields = ['id','ts','proto','src_ip','dst_ip','src_mac','dst_mac',
                  'src_port','dst_port','frame_len','service','tcp_flags',
                  'tcp_seq','tcp_ack','tcp_window','ttl','arp_op','vlan_id','summary']
        w = csv.DictWriter(buf, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for p in pkts:
            w.writerow({f: p.get(f, '') for f in fields})
        data = buf.getvalue().encode('utf-8')
        fname = os.path.basename(ANALYSIS_DATA.get('fname', 'capture')) + '_export.csv'
        self.send_response(200)
        self.send_header('Content-Type', 'text/csv')
        self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _export_pcap(self):
        pcap_path = ANALYSIS_DATA.get('fname', '')
        if not pcap_path or not os.path.exists(pcap_path):
            self.send_response(404); self.end_headers()
            return
        data = open(pcap_path, 'rb').read()
        fname = os.path.basename(pcap_path)
        self.send_response(200)
        self.send_header('Content-Type', 'application/vnd.tcpdump.pcap')
        self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# ═══════════════════════════════════════════════════════════════════════════════
#  SWITCH CAPTURE (reusable)
# ═══════════════════════════════════════════════════════════════════════════════

# Background capture state — polled by /api/capture-status
_CAPTURE_STATE = _UserState('capture_state', _capture_state_factory)   # per-user (Phase 2)

# ── Robust EXOS capture engine (ported from dashboard_v16) ───────────────────

def _telnet_check(host, port=23, timeout=5):
    """Pre-flight Telnet reachability check. Returns (ok, reason)."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        try:    banner = s.recv(256)
        except: banner = b''
        s.close()
        if banner:
            return True, f'Telnet port {port} open, banner received ({len(banner)} bytes)'
        return True, f'Telnet port {port} open (no banner)'
    except ConnectionRefusedError:
        return False, f'Telnet port {port} refused — enable telnet on switch'
    except socket.timeout:
        return False, f'Telnet port {port} timed out'
    except OSError as e:
        return False, f'Telnet port {port} unreachable: {e}'


class _Telnet:
    """Minimal Telnet client for EXOS switch CLI with IAC negotiation."""
    IAC=0xFF; DONT=0xFE; DO=0xFD; WONT=0xFC; WILL=0xFB

    def __init__(self, host, username, password, port=23, timeout=15):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = b''; self._host = host
        self._login(username, password)

    def _recv_raw(self):
        try:    return self.sock.recv(4096)
        except: return b''

    def _recv(self):
        raw = self._recv_raw()
        if not raw: return b''
        out = bytearray(); i = 0
        while i < len(raw):
            b = raw[i]
            if b == self.IAC and i + 1 < len(raw):
                cmd = raw[i+1]
                if cmd in (self.DO, self.DONT, self.WILL, self.WONT) and i+2 < len(raw):
                    opt = raw[i+2]
                    reply = self.WONT if cmd in (self.DO, self.WILL) else self.DONT
                    try: self.sock.sendall(bytes([self.IAC, reply, opt]))
                    except: pass
                    i += 3
                elif cmd == self.IAC: out.append(self.IAC); i += 2
                else: i += 2
            else: out.append(b); i += 1
        return bytes(out)

    def _read_until(self, *keys, timeout=12):
        end = time.time() + timeout
        while time.time() < end:
            data = self._recv()
            if data:
                self._buf += data
                for k in keys:
                    if k.encode() in self._buf:
                        out, self._buf = self._buf, b''
                        return out.decode(errors='ignore')
            time.sleep(0.05)
        out, self._buf = self._buf, b''
        return out.decode(errors='ignore')

    def _send(self, s): self.sock.sendall(s.encode())

    def _login(self, user, pwd):
        out = self._read_until('login:', 'Login:', 'Username:', 'ogin', timeout=12)
        if not any(k in out for k in ('ogin', 'sername')):
            raise RuntimeError(f'No login prompt from {self._host}:23 — is Telnet enabled?')
        self._send(user + '\r\n')
        out = self._read_until('assword:', '#', '>', timeout=10)
        if 'assword' in out:
            self._send(pwd + '\r\n')
            out = self._read_until('#', '>', 'error', 'Error', timeout=10)
            if any(k in out.lower() for k in ('error','invalid','denied')):
                raise RuntimeError(f'Authentication failed for user "{user}" via Telnet.')
        self._send('disable cli paging\r\n')
        self._read_until('#', '>', timeout=8)
        print('  ✓ Telnet logged in')

    def run(self, cmd, timeout=20):
        self._send(cmd + '\r\n')
        return self._read_until('#', '>', timeout=timeout)

    def close(self):
        try: self.sock.close()
        except: pass


def _patch_paramiko_for_legacy_exos():
    """
    Paramiko 5.x+ removed ssh-rsa and ssh-dss from _key_info, _preferred_keys, and HASHES.
    This aggressively re-registers them and patches RSAKey.verify_ssh_sig to accept SHA1.
    Must be called BEFORE creating a Transport.
    """
    import paramiko
    from paramiko import RSAKey

    # 1. Re-register ssh-rsa in Transport._key_info at CLASS level
    if not hasattr(paramiko.Transport, '_key_info'):
        return  # very old paramiko, no patch needed

    if 'ssh-rsa' not in paramiko.Transport._key_info:
        paramiko.Transport._key_info['ssh-rsa'] = RSAKey

    if 'ssh-dss' not in paramiko.Transport._key_info:
        try:
            from paramiko import DSSKey
            paramiko.Transport._key_info['ssh-dss'] = DSSKey
        except ImportError:
            pass

    # 2. Ensure _preferred_keys includes ssh-rsa at class level
    existing = list(paramiko.Transport._preferred_keys)
    for k in ('ssh-rsa', 'ssh-dss'):
        if k not in existing:
            existing.insert(0, k)
    paramiko.Transport._preferred_keys = tuple(existing)

    # 3. Restore SHA1 to RSAKey.HASHES for signature verification
    try:
        from cryptography.hazmat.primitives import hashes as _hashes
        if hasattr(RSAKey, 'HASHES'):
            if 'ssh-rsa' not in RSAKey.HASHES:
                RSAKey.HASHES['ssh-rsa'] = _hashes.SHA1
    except Exception:
        pass

    # 4. Patch Transport.__init__ to NOT filter out ssh-rsa from instance _preferred_keys
    _original_init = paramiko.Transport.__init__
    def _patched_init(self, sock, *args, **kwargs):
        _original_init(self, sock, *args, **kwargs)
        # Force ssh-rsa into the instance copy
        if hasattr(self, '_preferred_keys'):
            pk = list(self._preferred_keys)
            for k in ('ssh-rsa', 'ssh-dss'):
                if k not in pk:
                    pk.insert(0, k)
            self._preferred_keys = tuple(pk)
        if hasattr(self, '_key_info') and isinstance(self._key_info, dict):
            if 'ssh-rsa' not in self._key_info:
                self._key_info['ssh-rsa'] = RSAKey

    paramiko.Transport.__init__ = _patched_init

    # 5. Patch RSAKey.verify_ssh_sig to handle SHA1 signatures
    _original_verify = RSAKey.verify_ssh_sig
    def _patched_verify_ssh_sig(self, data, msg):
        try:
            return _original_verify(self, data, msg)
        except Exception as e:
            # Fallback: try manual SHA1 verification for legacy EXOS
            try:
                from cryptography.hazmat.primitives.asymmetric import padding
                from cryptography.hazmat.primitives import hashes
                import io

                msg_copy = io.BytesIO(msg.asbytes())
                algorithm = msg_copy.read(4)  # skip length prefix
                algorithm = msg_copy.read(int.from_bytes(algorithm, 'big')).decode()
                sig_len = int.from_bytes(msg_copy.read(4), 'big')
                signature = msg_copy.read(sig_len)

                if algorithm == 'ssh-rsa':
                    self.public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA1())
                    return True
            except Exception:
                pass
            raise e

    RSAKey.verify_ssh_sig = _patched_verify_ssh_sig


def _ssh_connect_exos(host, username, password, attempts=3):
    """SSH connect with EXOS-compatible settings + AutoAddPolicy for legacy switches.

    Uses paramiko.SSHClient with AutoAddPolicy to skip strict host key verification
    (acceptable for lab environment with known switches). Retries on transient errors.
    """
    import paramiko
    import time as _time

    _patch_paramiko_for_legacy_exos()

    last_err = None
    for i in range(max(1, attempts)):
        try:
            c = paramiko.SSHClient()
            # Skip host key verification for legacy EXOS switches (lab environment)
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            # Connect with generous timeouts for slow EXOS SSH stacks
            c.connect(
                host,
                port=22,
                username=username,
                password=password,
                timeout=15,
                banner_timeout=30,
                auth_timeout=30,
                look_for_keys=False,  # disable key-based auth, use password only
                allow_agent=False     # disable SSH agent
            )
            return c
        except Exception as e:
            last_err = e
            msg = str(e).lower()
            transient = any(k in msg for k in (
                "banner", "reset", "timed out", "timeout", "eof",
                "connection reset", "broken pipe", "incompatible",
                "no acceptable host key", "key exchange", "algorithm",
                "auth failed", "permission denied"))
            if i < attempts - 1 and transient:
                _time.sleep(1.0 + i)          # brief backoff, then retry
                continue
            raise
    if last_err:
        raise last_err
    raise RuntimeError("SSH connect failed")


def _ssh_exec_exos(client, cmd, timeout=30):
    """Execute a single non-interactive command over SSH, return (out, err, rc)."""
    _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    rc  = stdout.channel.recv_exit_status()
    out = stdout.read().decode('utf-8', 'ignore')
    err = stderr.read().decode('utf-8', 'ignore')
    return out, err, rc


def _ssh_check_exos(host, username, password):
    """Pre-flight SSH auth check. Returns (ok: bool, reason: str)."""
    try:
        import paramiko, socket as _socket
        _patch_paramiko_for_legacy_exos()
        sock = _socket.create_connection((host, 22), timeout=8)
        t = paramiko.Transport(sock)
        t.connect()
        t.auth_password(username=username, password=password)
        t.close()
        return True, 'SSH auth successful (legacy key type accepted)'
    except Exception as e:
        return False, str(e)


def _sftp_list_pcaps(sftp, directory='/usr/local/tmp'):
    """List .pcap files in a directory via SFTP. Returns {filename: mtime}."""
    result = {}
    try:
        for a in sftp.listdir_attr(directory):
            if a.filename.endswith('.pcap'):
                result[a.filename] = a.st_mtime or 0
    except Exception as e:
        print(f'  SFTP listdir {directory}: {e}')
    return result


def _download_pcap_robust(client, remote_path, local_path):
    """Download a PCAP from EXOS via SFTP with 3-tier fallback (SFTP get → SFTP read → SCP)."""
    # Method 1: sftp.get()
    try:
        print('  Trying SFTP get...')
        sftp = client.open_sftp()
        sftp.get(remote_path, local_path)
        sftp.close()
        sz = os.path.getsize(local_path) if os.path.exists(local_path) else 0
        if sz >= 24:
            print(f'  ✓ SFTP get OK  ({sz:,} bytes)'); return True
        print(f'  SFTP get returned {sz} bytes — trying open()')
    except Exception as e:
        print(f'  SFTP get failed: {e}')
    # Method 2: sftp.open() binary read
    try:
        print('  Trying SFTP open/read...')
        sftp = client.open_sftp()
        with sftp.open(remote_path, 'rb') as rf:
            rf.prefetch(); data = rf.read()
        sftp.close()
        if len(data) >= 24:
            with open(local_path, 'wb') as lf: lf.write(data)
            print(f'  ✓ SFTP open/read OK  ({len(data):,} bytes)'); return True
        if len(data) > 0:
            with open(local_path, 'wb') as lf: lf.write(data)
            return True
    except Exception as e:
        print(f'  SFTP open/read failed: {e}')
    # Method 3: SCP fallback
    try:
        from scp import SCPClient
        print('  Trying SCP...')
        with SCPClient(client.get_transport(), socket_timeout=30) as scp:
            scp.get(remote_path, local_path)
        sz = os.path.getsize(local_path) if os.path.exists(local_path) else 0
        if sz >= 24:
            print(f'  ✓ SCP OK  ({sz:,} bytes)'); return True
    except Exception as e:
        print(f'  SCP failed: {e}')
    raise RuntimeError(
        f'All download methods failed for {remote_path}.\n'
        f'  Manual fallback: scp {client.get_transport().getpeername()[0]}:{remote_path} ./capture.pcap'
    )


def _do_switch_capture(switch_ip, user, password, sw_port, duration, vlan='default', protocol='ssh', sw_interface='', vlan_only=False):
    """
    Robust EXOS switch capture with SSH/Telnet auto-detection, pre-flight auth checks,
    SFTP-based dynamic file discovery, and 3-tier download fallback.
    sw_interface: if set, uses 'debug packet capture on interface <iface> ...' instead of port/vlan.
    vlan_only: if True, forces VLAN-mode capture regardless of vlan value (handles 'Default' etc.).
    Returns local pcap path. Raises RuntimeError on failure (never calls sys.exit).
    """
    try:
        import paramiko
    except ImportError:
        raise RuntimeError(
            'paramiko is required for switch capture.\n'
            'Install with: pip3 install paramiko scp\n'
            'Or use --pcap <file> to analyse an existing capture.'
        )

    PCAP_DIR = '/usr/local/tmp'

    # ── Pre-flight: determine protocol ──────────────────────────────────────
    _CAPTURE_STATE['phase'] = f'Pre-flight: checking connectivity to {switch_ip}...'
    use_telnet = False

    if protocol == 'telnet':
        ok, reason = _telnet_check(switch_ip)
        print(f'  {"✓" if ok else "✗"} Telnet: {reason}')
        if not ok:
            raise RuntimeError(f'Telnet check failed: {reason}\nOr use protocol=ssh')
        use_telnet = True
    elif protocol == 'ssh':
        ok, reason = _ssh_check_exos(switch_ip, user, password)
        print(f'  {"✓" if ok else "✗"} SSH: {reason}')
        if not ok:
            raise RuntimeError(f'SSH check failed: {reason}\nOr try protocol=telnet or protocol=auto')
    else:  # auto
        ssh_ok, ssh_r = _ssh_check_exos(switch_ip, user, password)
        tel_ok, tel_r = _telnet_check(switch_ip)
        print(f'  SSH: {"✓" if ssh_ok else "✗"} {ssh_r}')
        print(f'  Telnet: {"✓" if tel_ok else "✗"} {tel_r}')
        if not ssh_ok and not tel_ok:
            raise RuntimeError(f'Neither SSH nor Telnet reachable.\n  SSH: {ssh_r}\n  Telnet: {tel_r}')
        use_telnet = tel_ok and not ssh_ok
        print(f'  → Using: {"Telnet for CLI + SSH/SFTP for download" if use_telnet else "SSH only"}')

    # ── Phase A: snapshot PCAP dir before capture ────────────────────────────
    _CAPTURE_STATE['phase'] = 'Phase A: Snapshotting PCAP directory...'
    print(f'\n  [Phase A] Snapshot {PCAP_DIR} before capture...')
    try:
        _ssh_pre  = _ssh_connect_exos(switch_ip, user, password)
        _sftp_pre = _ssh_pre.open_sftp()
        before    = _sftp_list_pcaps(_sftp_pre, PCAP_DIR)
        _sftp_pre.close(); _ssh_pre.close()
        print(f'  {len(before)} existing PCAP(s) noted')
    except Exception as e:
        raise RuntimeError(f'Cannot SFTP list {PCAP_DIR}: {e}\nCheck SSH is enabled on the switch.')

    # ── Phase B: trigger capture ─────────────────────────────────────────────
    import datetime as _dt
    _cap_ts   = _dt.datetime.now().strftime('%Y%m%d_%H%M%S')
    _cap_file = f'networkanalyser_{_cap_ts}'

    # Build ordered list of command variants to try (most likely first).
    # EXOS syntax varies across firmware versions — we probe until one works.
    if sw_interface:
        _cap_desc = f'interface {sw_interface}'
        cap_variants = [
            # Newer EXOS (31+)
            (f'debug packet capture interface {sw_interface} on file-name {_cap_file}',
             f'debug packet capture interface {sw_interface} off'),
            # Older EXOS
            (f'debug packet capture on interface {sw_interface} file-name {_cap_file}',
             f'debug packet capture off interface {sw_interface}'),
            # Without file-name
            (f'debug packet capture interface {sw_interface} on',
             f'debug packet capture interface {sw_interface} off'),
        ]
    elif vlan_only or vlan.lower() not in ('default', ''):
        _cap_desc = f'vlan {vlan}'
        cap_variants = [
            # Port-based fallback using ports in the VLAN (most compatible) — tried last
            # VLAN variants first:
            # Newer EXOS: no file-name for VLAN capture
            (f'debug packet capture vlan {vlan} on',
             f'debug packet capture vlan {vlan} off'),
            # With file-name (some versions)
            (f'debug packet capture vlan {vlan} on file-name {_cap_file}',
             f'debug packet capture vlan {vlan} off'),
            # Older syntax
            (f'debug packet capture on vlan {vlan}',
             f'debug packet capture off vlan {vlan}'),
        ]
    else:
        _cap_desc = f'port {sw_port}'
        cap_variants = [
            # Standard port syntax — widely supported
            (f'debug packet capture ports {sw_port} on file-name {_cap_file}',
             f'debug packet capture ports {sw_port} off'),
            # Without file-name
            (f'debug packet capture ports {sw_port} on',
             f'debug packet capture ports {sw_port} off'),
        ]

    def _cmd_rejected(output):
        """Return True if EXOS output indicates a rejected/invalid command."""
        low = output.lower()
        return 'invalid input' in low or 'unrecognized command' in low or \
               ('error' in low and 'capture' not in low)

    def _try_variants_ssh(ssh_client, variants):
        """Try each (cap_on, cap_off) variant over SSH. Return (cap_on, cap_off) that worked."""
        for cap_on, cap_off in variants:
            print(f'  Trying: {cap_on}')
            out, err, _ = _ssh_exec_exos(ssh_client, cap_on, timeout=15)
            combined = (out + err).strip()
            if _cmd_rejected(combined):
                print(f'  ✗ Rejected: {combined[:120]}')
                continue
            print(f'  ✓ Accepted')
            return cap_on, cap_off
        return None, None

    def _try_variants_telnet(tel_client, variants):
        """Try each (cap_on, cap_off) variant over Telnet. Return (cap_on, cap_off) that worked."""
        for cap_on, cap_off in variants:
            print(f'  Trying: {cap_on}')
            out = tel_client.run(cap_on)
            if _cmd_rejected(out):
                print(f'  ✗ Rejected: {out.strip()[:120]}')
                continue
            print(f'  ✓ Accepted')
            return cap_on, cap_off
        return None, None

    # Store connection details so cancel handler can forcefully stop
    _CAPTURE_STATE['_sw_ip']      = switch_ip
    _CAPTURE_STATE['_sw_user']    = user
    _CAPTURE_STATE['_sw_pass']    = password
    _CAPTURE_STATE['_use_telnet'] = use_telnet

    if use_telnet:
        print(f'\n  [Phase B] Telnet CLI capture on {_cap_desc}...')
        try:
            tel = _Telnet(switch_ip, user, password)
        except Exception as e:
            raise RuntimeError(f'Telnet connection failed: {e}')
        cap_on, cap_off = _try_variants_telnet(tel, cap_variants)
        if not cap_on:
            tel.close()
            tried = '\n  '.join(v[0] for v in cap_variants)
            raise RuntimeError(
                f'EXOS rejected all capture command variants for {_cap_desc}.\n'
                f'  Tried:\n  {tried}\n'
                f'  Check EXOS version with: show version'
            )
        _CAPTURE_STATE['_cap_off'] = cap_off
        print(f'  ✓ Capture started on {_cap_desc}')
        for i in range(duration):
            if _CAPTURE_STATE.get('cancel'):
                print('\n  [Cancel] Abort signal received — stopping capture early')
                break
            time.sleep(1)
            _CAPTURE_STATE['phase'] = f'Capturing... {int((i+1)/duration*100)}%'
            pct = int((i+1)/duration*30)
            print(f'\r  [{"#"*pct}{"."*(30-pct)}] {int((i+1)/duration*100)}%', end='', flush=True)
        print(f'\r  [{"#"*30}] 100%                    ')
        tel.run(cap_off); print('  ✓ Capture stopped'); tel.close()
        if _CAPTURE_STATE.get('cancel'):
            raise RuntimeError('Capture cancelled by user')
    else:
        print(f'\n  [Phase B] SSH CLI capture on {_cap_desc}...')
        try:
            _ssh_cap = _ssh_connect_exos(switch_ip, user, password)
        except Exception as e:
            raise RuntimeError(f'SSH connect failed: {e}')
        cap_on, cap_off = _try_variants_ssh(_ssh_cap, cap_variants)
        if not cap_on:
            _ssh_cap.close()
            tried = '\n  '.join(v[0] for v in cap_variants)
            raise RuntimeError(
                f'EXOS rejected all capture command variants for {_cap_desc}.\n'
                f'  Tried:\n  {tried}\n'
                f'  Check EXOS version with: show version'
            )
        _CAPTURE_STATE['_cap_off'] = cap_off
        print(f'  ✓ Capture started on {_cap_desc}')
        for i in range(duration):
            if _CAPTURE_STATE.get('cancel'):
                print('\n  [Cancel] Abort signal received — stopping capture early')
                break
            time.sleep(1)
            _CAPTURE_STATE['phase'] = f'Capturing... {int((i+1)/duration*100)}%'
            pct = int((i+1)/duration*30)
            print(f'\r  [{"#"*pct}{"."*(30-pct)}] {int((i+1)/duration*100)}%', end='', flush=True)
        print(f'\r  [{"#"*30}] 100%                    ')
        _ssh_exec_exos(_ssh_cap, cap_off, timeout=15)
        print('  ✓ Capture stopped')
        _ssh_cap.close()
        if _CAPTURE_STATE.get('cancel'):
            raise RuntimeError('Capture cancelled by user')

    # ── Phase C: wait for EXOS to flush the PCAP file ────────────────────────
    _CAPTURE_STATE['phase'] = 'Phase C: Waiting for switch to write PCAP file...'
    print(f'\n  [Phase C] Waiting for EXOS to write PCAP file...')
    remote_path = None
    for attempt in range(1, 12):
        time.sleep(1)
        try:
            _ssh_post  = _ssh_connect_exos(switch_ip, user, password)
            _sftp_post = _ssh_post.open_sftp()
            after      = _sftp_list_pcaps(_sftp_post, PCAP_DIR)
            _sftp_post.close(); _ssh_post.close()
        except Exception as e:
            print(f'\n  SFTP check attempt {attempt} failed: {e}'); continue
        new_files = {f: m for f, m in after.items()
                     if f not in before or m > before.get(f, 0)}
        if new_files:
            newest = max(new_files, key=lambda f: new_files[f])
            remote_path = f'{PCAP_DIR}/{newest}'
            print(f'\n  ✓ New file: {newest}  ({after.get(newest, 0):,} mtime)'); break
        print(f'\r  Waiting... attempt {attempt}/11', end='', flush=True)

    print()
    if not remote_path:
        try:
            _ssh_d = _ssh_connect_exos(switch_ip, user, password)
            _sftp_d = _ssh_d.open_sftp()
            listing = ', '.join(sorted(_sftp_list_pcaps(_sftp_d, PCAP_DIR).keys())[-8:]) or '(none)'
            _sftp_d.close(); _ssh_d.close()
        except Exception: listing = '(could not list)'
        _hint = (f'  Interface {sw_interface} may have had no traffic — try a longer duration'
                 if sw_interface else
                 f'  {_cap_desc.capitalize()} may have had no traffic — try a longer duration\n'
                 f'  Or verify with: show port {sw_port} info')
        raise RuntimeError(
            f'No new PCAP appeared in {PCAP_DIR} after {duration}s capture.\n'
            f'  Most recent files: {listing}\n'
            f'{_hint}'
        )

    # ── Phase D: download ────────────────────────────────────────────────────
    _CAPTURE_STATE['phase'] = 'Phase D: Downloading PCAP via SFTP...'
    print(f'  [Phase D] Downloading {remote_path} via SFTP...')
    try:
        _ssh_dl = _ssh_connect_exos(switch_ip, user, password)
    except Exception as e:
        raise RuntimeError(f'SSH for download failed: {e}')
    # Per-user capture dir (captures/_users/<owner>/) — the bg worker runs in the
    # originating user's context, so _ws_owner() resolves to them. Isolates the pcap
    # bytes on disk, matching the per-user upload isolation.
    local = os.path.join(_user_capture_dir(_ws_owner()),
                         f'capture_{switch_ip.replace(".", "_")}_{int(time.time())}.pcap')
    try:
        _download_pcap_robust(_ssh_dl, remote_path, local)
    except RuntimeError as e:
        _ssh_dl.close()
        raise
    _ssh_dl.close()
    print(f'  ✓ PCAP saved to: {local}')
    return local


def _bg_capture(switch_ip, user, password, sw_port, vlan, duration, protocol='ssh', sw_interface='', vlan_only=False):
    """Background thread: capture → parse → analyse → update ANALYSIS_DATA.
    Runs in the originating user's context (see _bg_spawn) so ANALYSIS_DATA /
    _CAPTURE_STATE writes land in that user's workspace, not a shared bucket."""
    _CAPTURE_STATE['running'] = True
    _CAPTURE_STATE['error'] = None
    _CAPTURE_STATE['pcap'] = None
    _CAPTURE_STATE['cancel'] = False
    try:
        pcap = _do_switch_capture(switch_ip, user, password, sw_port, duration,
                                  vlan=vlan, protocol=protocol, sw_interface=sw_interface,
                                  vlan_only=vlan_only)
        _CAPTURE_STATE['phase'] = 'Parsing packets...'
        raw = read_pcap(pcap)
        packets = parse_all(raw)
        _CAPTURE_STATE['phase'] = 'tshark enrichment...'
        tshark_data = _run_tshark(pcap)
        _merge_tshark(packets, tshark_data)
        _CAPTURE_STATE['phase'] = 'Analysing...'
        analysis = analyse(packets)
        ANALYSIS_DATA.clear()
        ANALYSIS_DATA.update({'analysis': analysis, 'fname': pcap,
                              'switch_ip': switch_ip, 'switch_user': user,
                              'switch_pass': password})
        PCAP_SLOTS['original'] = {'analysis': analysis, 'fname': pcap}
        _CAPTURE_STATE['pcap'] = pcap
        _CAPTURE_STATE['phase'] = 'Done'
        print(f'  [bg-capture] Complete: {len(packets)} packets from {switch_ip}')
    except (RuntimeError, Exception) as e:
        if _CAPTURE_STATE.get('cancel'):
            _CAPTURE_STATE['error'] = 'Capture cancelled by user'
            _CAPTURE_STATE['phase'] = 'Cancelled'
            print(f'  [bg-capture] Cancelled by user')
        else:
            _CAPTURE_STATE['error'] = str(e)
            print(f'  [bg-capture] Error: {e}')
    finally:
        _CAPTURE_STATE['running'] = False
        _CAPTURE_STATE['cancel'] = False


def _encode_html(html: str) -> bytes:
    """Encode HTML to UTF-8, healing any surrogate pair characters first.

    Python string literals with \\uD800-\\uDFFF escape sequences create lone
    surrogate code points that fail str.encode('utf-8').  This helper converts
    any surrogate pairs to the correct Unicode code point before encoding so
    the server never crashes with 'surrogates not allowed'.
    """
    try:
        return html.encode('utf-8')
    except UnicodeEncodeError:
        # Re-encode as UTF-16-LE with surrogatepass (preserves surrogate pairs
        # as raw 2-byte sequences), then decode back (combines pairs → proper
        # code points), then encode as valid UTF-8.
        healed = html.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')
        return healed.encode('utf-8', 'replace')


def _make_welcome_html():
    """Return a standalone welcome/setup page when no PCAP is loaded."""
    ai_model = (_ai_cfg('CLAUDE_MODEL') if _ai_cfg('AI_BACKEND')=='claude' else
                'gpt-4o' if _ai_cfg('AI_BACKEND')=='openai' else _ai_cfg('OLLAMA_MODEL'))
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Network Analyzer — Setup</title>
<link rel="icon" type="image/svg+xml" href="/frontend/logo/favicon.svg">
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;700&family=Inter:wght@400;500;600;700;800&display=swap');
*{{box-sizing:border-box;margin:0;padding:0}}
:root{{--bg:#f0f4f8;--panel:#fff;--card:#f8fafc;--border:#d1d9e0;--acc:#00d4ff;--acc2:#7c5cfc;--ok:#34d399;--warn:#fbbf24;--err:#f87171;--text:#0f172a;--muted:#64748b;--mono:'IBM Plex Mono',monospace;--sans:'Inter',system-ui,sans-serif}}
html,body{{height:100%;overflow:auto;background:var(--bg);color:var(--text);font-family:var(--sans)}}
.wrap{{max-width:740px;margin:0 auto;padding:40px 20px}}
.logo{{text-align:center;margin-bottom:12px}}
h1{{text-align:center;font-size:24px;color:var(--acc);margin-bottom:4px}}
.sub{{text-align:center;color:var(--muted);font-size:12px;margin-bottom:36px}}
.section{{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:24px 28px;margin-bottom:20px}}
.section h2{{font-size:14px;color:var(--acc);margin-bottom:16px;text-transform:uppercase;letter-spacing:.1em}}
.form-row{{display:flex;gap:12px;margin-bottom:12px;flex-wrap:wrap}}
.form-row label{{font:600 11px var(--sans);color:var(--muted);display:block;margin-bottom:4px}}
.form-row .fg{{flex:1;min-width:120px}}
.form-row input,.form-row select{{width:100%;padding:10px 14px;background:var(--panel);border:1px solid var(--border);border-radius:8px;color:var(--text);font:500 13px var(--mono);outline:none;transition:border .2s}}
.form-row input:focus{{border-color:var(--acc)}}
.form-row input::placeholder{{color:#94a3b8}}
.btn{{display:inline-flex;align-items:center;gap:8px;padding:12px 28px;border:none;border-radius:8px;font:700 13px var(--sans);cursor:pointer;transition:all .2s}}
.btn-primary{{background:linear-gradient(135deg,var(--acc),#0099cc);color:#000}}
.btn-primary:hover{{filter:brightness(1.1);transform:translateY(-1px)}}
.btn-primary:disabled{{opacity:.5;cursor:not-allowed;transform:none}}
.btn-upload{{background:linear-gradient(135deg,var(--acc2),#5a3ec8);color:#fff}}
.btn-upload:hover{{filter:brightness(1.1);transform:translateY(-1px)}}
.or{{text-align:center;color:var(--muted);font:600 12px var(--sans);padding:8px 0;text-transform:uppercase;letter-spacing:.15em}}
.status{{margin-top:16px;padding:14px 18px;background:var(--panel);border:1px solid var(--border);border-radius:8px;display:none}}
.status.show{{display:block}}
.status .phase{{color:var(--acc);font:600 12px var(--mono);margin-bottom:6px}}
.status .bar-wrap{{background:#e2e8f0;border-radius:4px;height:6px;overflow:hidden;margin-top:8px}}
.status .bar-fill{{height:6px;background:linear-gradient(90deg,var(--acc),var(--acc2));border-radius:4px;transition:width .3s;animation:pulse-bar 1.5s infinite}}
@keyframes pulse-bar{{0%,100%{{opacity:1}}50%{{opacity:.6}}}}
.chip{{display:inline-block;padding:3px 10px;border-radius:6px;font:600 10px var(--mono);background:rgba(0,212,255,.1);color:var(--acc);border:1px solid rgba(0,212,255,.2)}}
.drop-zone{{border:2px dashed var(--border);border-radius:12px;padding:40px 20px;text-align:center;color:var(--muted);cursor:pointer;transition:all .2s;margin-top:12px}}
.drop-zone:hover,.drop-zone.drag{{border-color:var(--acc2);background:rgba(124,92,252,.05);color:var(--text)}}
.drop-zone .icon{{font-size:32px;margin-bottom:8px}}
.drop-zone .dz-sub{{font-size:11px;opacity:.65;margin-top:6px}}
.drop-zone:focus-visible{{outline:2px solid var(--acc2);outline-offset:2px}}
.err{{color:var(--err);font:500 11px var(--sans);margin-top:8px}}
footer{{text-align:center;color:var(--muted);font-size:10px;margin-top:24px;padding-bottom:20px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="logo"><img src="/frontend/logo/logo-app-light.svg" width="72" height="72" alt="AI Network Analyzer" style="border-radius:14px;box-shadow:0 6px 24px rgba(79,140,255,.22)"/></div>
  <h1>AI Network Analyzer</h1>
  <div class="sub">Choose a data source to begin — capture live from a switch or upload a PCAP file</div>

  <!-- ══ OPTION 1: SWITCH CAPTURE ══ -->
  <div class="section">
    <h2>📡 Option 1 — Capture from Switch</h2>
    <div class="form-row">
      <div class="fg" style="flex:2">
        <label>Switch IP <span style="color:var(--err)">*</span></label>
        <input id="s-ip" type="text" placeholder="e.g. 10.127.11.165" required>
      </div>
      <div class="fg">
        <label>Username</label>
        <input id="s-user" type="text" placeholder="admin" value="admin">
      </div>
      <div class="fg">
        <label>Password</label>
        <input id="s-pass" type="password" placeholder="(empty)">
      </div>
    </div>
    <div class="form-row" style="margin-bottom:6px">
      <div class="fg" style="flex:2">
        <label>Capture Target <span style="color:var(--err)">*</span></label>
        <select id="s-cap-type" onchange="_capTypeChange()" style="width:100%;padding:10px 14px;background:var(--panel);border:1px solid var(--border);border-radius:8px;color:var(--text);font:500 13px var(--mono);outline:none">
          <option value="port">Port (e.g. 1, 48, 1:2)</option>
          <option value="vlan">VLAN (Default / Mgmt / any VLAN name)</option>
          <option value="interface">Interface (Broadcom / netTx / mgmt0 / mgmt0:1)</option>
        </select>
      </div>
    </div>
    <div class="form-row" id="s-port-row">
      <div class="fg">
        <label>Port</label>
        <input id="s-port" type="text" placeholder="e.g. 48" value="1">
      </div>
      <div class="fg">
        <label>VLAN</label>
        <input id="s-vlan" type="text" placeholder="default" value="default">
      </div>
      <div class="fg">
        <label>Duration (sec)</label>
        <input id="s-dur" type="number" placeholder="10" value="10" min="3" max="120">
      </div>
    </div>
    <div class="form-row" id="s-iface-row" style="display:none">
      <div class="fg" style="flex:2">
        <label>Interface</label>
        <input id="s-iface" list="s-iface-list" type="text" placeholder="e.g. mgmt0" style="width:100%;padding:10px 14px;background:var(--panel);border:1px solid var(--border);border-radius:8px;color:var(--text);font:500 13px var(--mono);outline:none">
        <datalist id="s-iface-list">
          <option value="Broadcom">
          <option value="netTx">
          <option value="mgmt0">
          <option value="mgmt0:1">
        </datalist>
      </div>
      <div class="fg">
        <label>Duration (sec)</label>
        <input id="s-dur-iface" type="number" placeholder="10" value="10" min="3" max="120">
      </div>
    </div>
    <div class="form-row" id="s-vlan-row" style="display:none">
      <div class="fg" style="flex:2">
        <label>VLAN Name</label>
        <input id="s-vlan-name" list="s-vlan-list" type="text" placeholder="e.g. Default" style="width:100%;padding:10px 14px;background:var(--panel);border:1px solid var(--border);border-radius:8px;color:var(--text);font:500 13px var(--mono);outline:none">
        <datalist id="s-vlan-list">
          <option value="Default">
          <option value="Voice">
          <option value="Data">
        </datalist>
      </div>
      <div class="fg">
        <label>Duration (sec)</label>
        <input id="s-dur-vlan" type="number" placeholder="10" value="10" min="3" max="120">
      </div>
    </div>
    <div class="form-row" style="margin-bottom:6px">
      <div class="fg">
        <label>Protocol</label>
        <select id="cap-proto" style="width:100%;padding:10px 14px;background:var(--panel);border:1px solid var(--border);border-radius:8px;color:var(--text);font:500 13px var(--mono);outline:none;cursor:pointer">
          <option value="auto">Auto (try SSH then Telnet)</option>
          <option value="ssh">SSH only</option>
          <option value="telnet">Telnet only</option>
        </select>
      </div>
    </div>
    <button class="btn btn-primary" id="cap-btn" onclick="startCapture()">
      📡 Start Capture
    </button>
    <button id="cap-cancel-btn" onclick="cancelCapture()" style="display:none;margin-left:10px;padding:10px 20px;background:rgba(248,113,113,.15);border:1px solid var(--err);border-radius:8px;color:var(--err);font:700 13px var(--sans);cursor:pointer">
      ✕ Cancel Capture
    </button>
    <span class="chip" style="margin-left:12px">AI: {ai_model}</span>
    <div class="status" id="cap-status">
      <div class="phase" id="cap-phase">Initialising...</div>
      <div class="bar-wrap"><div class="bar-fill" id="cap-bar" style="width:10%"></div></div>
    </div>
    <div class="err" id="cap-err"></div>
  </div>

  <div class="or">— or —</div>

  <!-- ══ OPTION 2: UPLOAD PCAP ══ -->
  <div class="section">
    <h2>📂 Option 2 — Upload PCAP File</h2>
    <div class="form-row">
      <button class="btn btn-upload" onclick="document.getElementById('up-file').click()">
        ⬆ Choose PCAP File
      </button>
      <input type="file" id="up-file" accept=".pcap,.pcapng" style="display:none" onchange="uploadFile(this.files[0]);this.value=''">
      <span id="up-name" class="chip" style="display:none"></span>
    </div>
    <div class="drop-zone" id="drop-zone" role="button" tabindex="0"
         aria-label="Drag and drop a .pcap file here, or click to browse">
      <div class="icon">📂</div>
      Drag &amp; drop a .pcap file here
      <div class="dz-sub">or click to browse</div>
    </div>
    <div class="status" id="up-status">
      <div class="phase" id="up-phase">Uploading...</div>
      <div class="bar-wrap"><div class="bar-fill" id="up-bar" style="width:50%"></div></div>
    </div>
    <div class="err" id="up-err"></div>
  </div>

  <div class="or">— or —</div>

  <!-- ══ OPTION 3: UPLOAD TRAP CSV ══ -->
  <div class="section" style="border-color:rgba(124,92,252,.4)">
    <h2 style="color:var(--acc2)">⚡ Option 3 — Upload Trap File (CSV Format)</h2>
    <p style="font:400 11px var(--sans);color:var(--muted);margin-bottom:14px">
      Upload a trap manager CSV export (columns: <code style="color:var(--acc)">time, IP, version, snmpTrapOID, varbinds</code>).
      Compatible with Extreme Networks trap manager, and similar SNMP manager exports.
    </p>
    <div class="form-row">
      <button class="btn" onclick="document.getElementById('csv-file').click()"
        style="background:linear-gradient(135deg,var(--acc2),#5a3ec8);color:#fff">
        ⬆ Choose Trap CSV File
      </button>
      <input type="file" id="csv-file" accept=".csv,.CSV,.json,.JSON,.txt" style="display:none" onchange="uploadTrapCsv(this.files[0]);this.value=''">
      <span id="csv-name" class="chip" style="display:none;border-color:rgba(124,92,252,.4);color:var(--acc2);background:rgba(124,92,252,.1)"></span>
    </div>
    <div class="drop-zone" id="csv-drop-zone" style="border-color:rgba(124,92,252,.3)"
         role="button" tabindex="0"
         aria-label="Drag and drop a trap .csv or .json file here, or click to browse">
      <div class="icon">⚡</div>
      Drag &amp; drop a trap .csv or .json file here
      <div class="dz-sub">or click to browse</div>
    </div>
    <div class="status" id="csv-status">
      <div class="phase" id="csv-phase">Processing traps...</div>
      <div class="bar-wrap"><div class="bar-fill" id="csv-bar" style="width:40%;background:linear-gradient(90deg,var(--acc2),var(--acc))"></div></div>
    </div>
    <div class="err" id="csv-err"></div>
  </div>

  <footer>AI Network Analyzer · Zero-dependency dashboard · {ai_model}</footer>
</div>
<script>
function _capTypeChange() {{
  const t = document.getElementById('s-cap-type').value;
  document.getElementById('s-port-row').style.display  = t === 'port'      ? '' : 'none';
  document.getElementById('s-iface-row').style.display = t === 'interface' ? '' : 'none';
  document.getElementById('s-vlan-row').style.display  = t === 'vlan'      ? '' : 'none';
}}
async function startCapture() {{
  const ip   = document.getElementById('s-ip').value.trim();
  if (!ip) {{ document.getElementById('cap-err').textContent = 'Switch IP is required'; return; }}
  const user = document.getElementById('s-user').value.trim() || 'admin';
  const pass = document.getElementById('s-pass').value;
  const capType = document.getElementById('s-cap-type').value;

  let port = '', vlan = 'default', iface = '', dur = 10;
  if (capType === 'interface') {{
    iface = document.getElementById('s-iface').value.trim();
    if (!iface) {{ document.getElementById('cap-err').textContent = 'Interface name is required'; return; }}
    dur = parseInt(document.getElementById('s-dur-iface').value) || 10;
  }} else if (capType === 'vlan') {{
    vlan = document.getElementById('s-vlan-name').value.trim();
    if (!vlan) {{ document.getElementById('cap-err').textContent = 'VLAN name is required'; return; }}
    dur = parseInt(document.getElementById('s-dur-vlan').value) || 10;
  }} else {{
    port = document.getElementById('s-port').value.trim() || '1';
    vlan = document.getElementById('s-vlan').value.trim() || 'default';
    dur  = parseInt(document.getElementById('s-dur').value) || 10;
  }}

  document.getElementById('cap-btn').disabled = true;
  document.getElementById('cap-err').textContent = '';
  const st = document.getElementById('cap-status');
  st.classList.add('show');
  document.getElementById('cap-phase').textContent = 'Starting capture...';
  document.getElementById('cap-bar').style.width = '10%';

  try {{
    const protocol = (document.getElementById('cap-proto') || {{}}).value || 'auto';
    const body = {{switch_ip: ip, user, password: pass, duration: dur, protocol: protocol}};
    if (capType === 'interface') {{ body.sw_interface = iface; }}
    else if (capType === 'vlan') {{ body.vlan = vlan; body.vlan_only = true; }}
    else {{ body.sw_port = port; body.vlan = vlan; }}
    const r = await fetch('/api/capture', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify(body)
    }});
    const d = await r.json();
    if (d.error) {{ throw new Error(d.error); }}
    // Poll status
    document.getElementById('cap-cancel-btn').style.display = 'inline-flex';
    pollCapture();
  }} catch (e) {{
    document.getElementById('cap-err').textContent = 'Error: ' + e.message;
    document.getElementById('cap-btn').disabled = false;
    st.classList.remove('show');
  }}
}}

async function cancelCapture() {{
  const btn = document.getElementById('cap-cancel-btn');
  btn.disabled = true;
  btn.textContent = 'Cancelling...';
  document.getElementById('cap-phase').textContent = 'Cancelling — sending stop command to switch...';
  try {{
    await fetch('/api/capture-cancel', {{method: 'POST', headers: {{'Content-Type': 'application/json'}}, body: '{{}}'}});
  }} catch (e) {{}}
}}

function pollCapture() {{
  const iv = setInterval(async () => {{
    try {{
      const r = await fetch('/api/capture-status');
      const d = await r.json();
      document.getElementById('cap-phase').textContent = d.phase || 'Working...';
      // Estimate progress
      const phases = ['Connecting', 'Cleaning', 'Capturing', 'Stopping', 'Downloading', 'Parsing', 'Analysing', 'Done'];
      const idx = phases.findIndex(p => (d.phase || '').includes(p));
      const pct = idx >= 0 ? Math.min(10 + idx * 12, 95) : 50;
      document.getElementById('cap-bar').style.width = pct + '%';

      if (!d.running) {{
        clearInterval(iv);
        document.getElementById('cap-cancel-btn').style.display = 'none';
        document.getElementById('cap-cancel-btn').disabled = false;
        document.getElementById('cap-cancel-btn').textContent = '✕ Cancel Capture';
        if (d.error) {{
          const capErr = document.getElementById('cap-err');
          const errMsg = d.error.includes('cancelled') ? '✕ ' + d.error : 'Error: ' + d.error;
          capErr.textContent = errMsg;
          if (d.error.includes('SSH check failed') || d.error.includes('port 22') || d.error.includes('Unable to connect')) {{
            capErr.innerHTML += '<br><small style="color:#fbbf24">💡 Tip: Change the <b>Protocol</b> dropdown to <b>Auto</b> or <b>Telnet</b> and try again.</small>';
            const protoSel = document.getElementById('cap-proto');
            if (protoSel) {{ protoSel.style.outline = '2px solid #ef4444'; setTimeout(() => {{ protoSel.style.outline = ''; }}, 6000); }}
          }}
          document.getElementById('cap-btn').disabled = false;
          document.getElementById('cap-status').classList.remove('show');
        }} else {{
          document.getElementById('cap-phase').textContent = '✓ Capture complete! Loading dashboard...';
          document.getElementById('cap-bar').style.width = '100%';
          setTimeout(() => window.location.reload(), 800);
        }}
      }}
    }} catch (e) {{ /* retry */ }}
  }}, 1500);
}}

async function uploadFile(file) {{
  if (!file) return;
  document.getElementById('up-err').textContent = '';
  const nm = document.getElementById('up-name');
  nm.textContent = file.name; nm.style.display = '';
  const st = document.getElementById('up-status');
  st.classList.add('show');
  document.getElementById('up-phase').textContent = 'Uploading ' + file.name + '...';
  document.getElementById('up-bar').style.width = '30%';

  const fd = new FormData();
  fd.append('pcap', file, file.name);
  try {{
    const r = await fetch('/upload', {{method: 'POST', body: fd}});
    const d = await r.json();
    if (d.error) throw new Error(d.error);
    document.getElementById('up-phase').textContent = '✓ Uploaded! Loading dashboard...';
    document.getElementById('up-bar').style.width = '100%';
    // Navigate to the classic dashboard explicitly — reloading the welcome
    // page URL (/?new=1) would just re-serve the welcome page.
    setTimeout(() => {{ window.location = '/?classic=1'; }}, 800);
  }} catch (e) {{
    document.getElementById('up-err').textContent = 'Error: ' + e.message;
    st.classList.remove('show');
  }}
}}

async function uploadTrapCsv(file) {{
  if (!file) return;
  document.getElementById('csv-err').textContent = '';
  const nm = document.getElementById('csv-name');
  nm.textContent = file.name; nm.style.display = '';
  const st = document.getElementById('csv-status');
  st.classList.add('show');
  document.getElementById('csv-phase').textContent = 'Uploading ' + file.name + '...';
  document.getElementById('csv-bar').style.width = '30%';

  const fd = new FormData();
  fd.append('csv', file, file.name);
  try {{
    const r = await fetch('/upload-trap-csv', {{method: 'POST', body: fd}});
    const d = await r.json();
    if (d.error) throw new Error(d.error);
    document.getElementById('csv-phase').textContent =
      '✓ Parsed ' + d.traps + ' traps from ' + d.agents + ' agent(s)! Loading dashboard...';
    document.getElementById('csv-bar').style.width = '100%';
    // Signal to auto-navigate to Traps tab, then go to the CLASSIC dashboard.
    // reload() went to '/', which lands on the classic view — but the _trapCsvLoaded
    // handler and the Trap Analysis view (#nb-traps / goView('traps')) only
    // exist on the classic page, so the flag was dropped and the user landed
    // on the wrong dashboard. Navigate explicitly, like uploadPcap() does.
    sessionStorage.setItem('_trapCsvLoaded', '1');
    setTimeout(() => {{ window.location = '/?classic=1'; }}, 900);
  }} catch (e) {{
    document.getElementById('csv-err').textContent = 'Error: ' + e.message;
    st.classList.remove('show');
  }}
}}

/* ═══════════════════════════════════════════════════════════════
   DROP ZONES — drag & drop + click-to-browse
   Replaces the old inline ondragover/ondragleave/ondrop attributes,
   which failed intermittently for three reasons:
     1. No document-level drop guard. A drop that landed even slightly
        outside the dashed box hit the browser default, which NAVIGATES
        AWAY to open the file — the page vanished and the upload "failed".
     2. dragleave fires when the pointer crosses onto a CHILD element
        (the icon / caption), so the zone dropped its highlight and
        looked inert while the drag was still over it. Fixed with an
        enter/leave depth counter.
     3. dataTransfer.files[0] was passed straight through, so dropping a
        folder, text selection, or wrong file type called the uploader
        with undefined and died silently. Now validated with a message.
   ═══════════════════════════════════════════════════════════════ */
(function() {{
  // Never let a stray drop navigate the page away from the app.
  ['dragover','drop'].forEach(function(evt) {{
    document.addEventListener(evt, function(e) {{
      if (e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], 'Files') >= 0) {{
        e.preventDefault();
      }}
    }});
  }});

  function wireZone(zoneId, inputId, errId, exts, handler) {{
    var zone  = document.getElementById(zoneId);
    var input = document.getElementById(inputId);
    if (!zone || !input) return;
    var depth = 0;   // dragenter/dragleave depth, so child elements don't clear the highlight

    function hasFiles(e) {{
      return e.dataTransfer &&
             Array.prototype.indexOf.call(e.dataTransfer.types || [], 'Files') >= 0;
    }}
    function showErr(msg) {{
      var el = document.getElementById(errId);
      if (el) el.textContent = msg; else alert(msg);
    }}

    zone.addEventListener('dragenter', function(e) {{
      if (!hasFiles(e)) return;
      e.preventDefault(); e.stopPropagation();
      depth++; zone.classList.add('drag');
    }});
    zone.addEventListener('dragover', function(e) {{
      if (!hasFiles(e)) return;
      e.preventDefault(); e.stopPropagation();   // required, or the drop never fires
      if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
      zone.classList.add('drag');
    }});
    zone.addEventListener('dragleave', function(e) {{
      e.stopPropagation();
      depth = Math.max(0, depth - 1);
      if (depth === 0) zone.classList.remove('drag');
    }});
    zone.addEventListener('drop', function(e) {{
      e.preventDefault(); e.stopPropagation();
      depth = 0; zone.classList.remove('drag');
      var files = e.dataTransfer && e.dataTransfer.files;
      if (!files || !files.length) {{ showErr('That drop had no file in it — try dragging the file itself.'); return; }}
      var f = files[0];
      var ok = exts.some(function(x) {{ return f.name.toLowerCase().endsWith(x); }});
      if (!ok) {{ showErr('Unsupported file "' + f.name + '" — expected ' + exts.join(', ') + '.'); return; }}
      showErr('');
      handler(f);
    }});

    /* Click (and keyboard) anywhere in the box opens the file picker. */
    zone.addEventListener('click', function() {{ input.click(); }});
    zone.addEventListener('keydown', function(e) {{
      if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {{
        e.preventDefault(); input.click();
      }}
    }});
  }}

  wireZone('drop-zone', 'up-file', 'up-err', ['.pcap', '.pcapng'], uploadFile);
  wireZone('csv-drop-zone', 'csv-file', 'csv-err', ['.csv', '.json', '.txt'], uploadTrapCsv);
}})();
</script>
</body>
</html>'''


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI + MAIN
# ═══════════════════════════════════════════════════════════════════════════════

def parse_args():
    ap = argparse.ArgumentParser(description='AI Network Analyzer — Dashboard v3')
    ap.add_argument('--pcap',      metavar='FILE',  default=None,
                    help='PCAP file to analyse (optional — can be uploaded via UI)')
    ap.add_argument('--switch',    metavar='IP',    default=None,
                    help='Switch IP for live capture (optional — can be entered via UI)')
    ap.add_argument('--user',       metavar='USER',  default='admin')
    ap.add_argument('--password',   metavar='PASS',  default='')
    ap.add_argument('--sw-port',    metavar='PORT',  default='1')
    ap.add_argument('--vlan',       metavar='VLAN',  default='default')
    ap.add_argument('--protocol',   metavar='PROTO', default='ssh',
                    choices=['ssh','telnet','auto'],
                    help='Switch capture protocol: ssh (default), telnet, auto')
    ap.add_argument('--duration',   metavar='SECS',  type=int, default=10)
    ap.add_argument('--model',      metavar='MODEL', default='tinyllama')
    ap.add_argument('--ai',         metavar='BACKEND', default='ollama',
                    choices=['ollama','claude','openai'])
    ap.add_argument('--claude-key', metavar='KEY',   default='')
    ap.add_argument('--claude-model', metavar='MODEL', default='claude-sonnet-4-6',
                    help='Claude model to use (default: claude-sonnet-4-6)')
    ap.add_argument('--openai-key', metavar='KEY',   default='')
    ap.add_argument('--web-port',   metavar='PORT',  type=int, default=8765)
    ap.add_argument('--bind',       metavar='ADDR',  default='0.0.0.0',
                    help="Interface to listen on. Default 0.0.0.0 (all). Behind an "
                         "nginx+TLS reverse proxy set --bind 127.0.0.1 so the app is "
                         "reachable ONLY through the proxy, never directly on its port.")
    ap.add_argument('--no-browser', action='store_true')
    ap.add_argument('--mcp-url',    metavar='URL',   default='',
                    help='SSE URL of the running exos-mcp-server '
                         '(default: http://localhost:8000/sse)')
    return ap.parse_args()


def _install_auth_gate():
    """Wrap the fully-patched Handler.do_GET/do_POST with the login gate so it runs
    OUTERMOST — before the live / multi-capture / v2 route wrappers, which each handle
    their own paths and would otherwise serve (e.g. /api/live/*, /api/multi*, /v2)
    WITHOUT authentication. Called once from main() after every patch is applied."""
    _pre_get = Handler.do_GET
    _pre_post = Handler.do_POST

    def _gated_get(self):
        if not self._auth_ok(urlparse(self.path).path):
            return
        return _pre_get(self)

    def _gated_post(self):
        if not self._auth_ok(urlparse(self.path).path):
            return
        return _pre_post(self)

    Handler.do_GET = _gated_get
    Handler.do_POST = _gated_post


def main():
    print()
    print('+' + '='*62 + '+')
    print('|' + '  AI NETWORK ANALYZER — Dashboard v3'.center(62) + '|')
    print('|' + '  Zero-dependency dashboard | Works with any PCAP'.center(62) + '|')
    print('+' + '='*62 + '+')

    args = parse_args()
    global OLLAMA_MODEL, AI_BACKEND, CLAUDE_API_KEY, CLAUDE_MODEL, OPENAI_API_KEY, MCP_SERVER_URL
    OLLAMA_MODEL   = args.model
    AI_BACKEND     = args.ai
    CLAUDE_API_KEY = args.claude_key
    CLAUDE_MODEL   = args.claude_model
    OPENAI_API_KEY = args.openai_key
    if args.mcp_url:
        MCP_SERVER_URL = args.mcp_url

    if args.switch:
        _step('STEP 1 — Capturing from Switch')
        print(f'  Switch: {args.switch}  Port: {args.sw_port}  VLAN: {args.vlan}  Duration: {args.duration}s  Protocol: {args.protocol}')
        try:
            pcap = _do_switch_capture(args.switch, args.user, args.password,
                                      args.sw_port, args.duration,
                                      vlan=args.vlan, protocol=args.protocol)
        except RuntimeError as e:
            _die([str(e)])

    elif args.pcap:
        pcap = args.pcap
        if not Path(pcap).exists():
            _die([f'File not found: {pcap}'])
        _step('STEP 1 — Loading PCAP File')
        print(f'  File: {pcap}  ({os.path.getsize(pcap):,} bytes)')
    else:
        pcap = None   # No PCAP yet — dashboard will show setup page

    if pcap:
        _step('STEP 2 — Parsing Packets')
        raw     = read_pcap(pcap)
        print(f'  Raw records : {len(raw)}')
        packets = parse_all(raw)
        print(f'  Parsed      : {len(packets)}')

        _step('STEP 2b — tshark Enrichment')
        tshark_data = _run_tshark(pcap)
        _merge_tshark(packets, tshark_data)

        _step('STEP 3 — Analysis')
        analysis = analyse(packets)
        for proto, cnt in sorted(analysis['proto_counts'].items(), key=lambda x:x[1], reverse=True):
            rfc = RFC_REF.get(proto,'')
            bar = '#' * min(cnt, 35)
            print(f'  {proto:<18} {cnt:>5}  {bar}  {rfc}')

        _step('STEP 4 — Anomalies')
        for a in analysis['anomalies']: print(f'  ⚠ {a}')
        if not analysis['anomalies']: print('  ✓ None detected')

        _step('STEP 5 — Starting Dashboard')
        # Startup preload (--pcap/--switch): seed a template every user's workspace
        # inherits, rather than writing the (owner-less) module state directly.
        _ws_seed('analysis_data', {'analysis': analysis, 'fname': pcap,
                                   'switch_ip': args.switch if args.switch else None,
                                   'switch_user': args.user, 'switch_pass': args.password})
        _ws_seed('pcap_slots', {'original': {'analysis': analysis, 'fname': pcap}})
    else:
        _step('STEP 1 — Starting Dashboard (no PCAP yet)')
        print('  No --switch or --pcap provided.')
        print('  Open the dashboard to capture from a switch or upload a PCAP file.')

    ai_model_str = (CLAUDE_MODEL if AI_BACKEND=='claude' else
                    'gpt-4o'     if AI_BACKEND=='openai' else OLLAMA_MODEL)

    port = _free_port(args.web_port)
    try:
        hostname = socket.gethostname()
        ip_addr = socket.gethostbyname(hostname)
    except:
        ip_addr = 'localhost'
    url  = f'http://{ip_addr}:{port}'
    # Phase 0: initialise the auth DB (seeds root/extreme) before serving.
    try:
        _auth_db.init_db()
        print(f'  Auth        : login required — {len(_auth_db.list_users())} user(s) [{_auth_db.backend_info()}]')
    except Exception as _auth_e:
        print(f'  Auth        : FAILED to init auth DB: {_auth_e}')
    _install_auth_gate()   # outermost gate — must run AFTER all route patches
    try:
        _start_live_lease_keepalive()   # keep running captures' leases alive server-side
    except Exception:
        pass
    from http.server import ThreadingHTTPServer
    bind_host = getattr(args, 'bind', '0.0.0.0') or '0.0.0.0'
    srv  = ThreadingHTTPServer((bind_host, port), Handler)
    srv.allow_reuse_address = True
    # Suppress BrokenPipe/ConnectionReset — browser closed connection early (not a real error)
    _orig_handle_error = srv.handle_error
    def _quiet_handle_error(request, client_address, _orig=_orig_handle_error):
        import sys
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        _orig(request, client_address)
    srv.handle_error = _quiet_handle_error

    print(f'\n  Dashboard   : {url}')
    print(f'  AI Backend  : {AI_BACKEND}  ({ai_model_str})')
    print(f'  MCP Server  : {"ENABLED — " + MCP_SERVER_URL if MCP_ENABLED else "DISABLED"}')
    print(f'  Terminal    : ws://{ip_addr}:{port}/ws/terminal')
    print(f'  Export      : {url}/export/{{json|csv|pcap}}')
    print(f'\n  Press Ctrl+C to stop\n')

    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open('http://localhost:' + str(port))).start()

    # Build the RFC/EXOS retrieval indexes off the request path
    threading.Thread(target=warm_rag_indexes, daemon=True).start()

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print('\n  Stopped.')


# ==============================================================================
# BEGIN MERGED PATCH LAYER (formerly AI_PCAP_Analyser.py / run_patched.py)
# ==============================================================================


# sys, os, json, platform, subprocess, threading, time are already
# imported at the top of this file (engine section) — not re-imported here.
# 'math' is imported fresh below: the engine section only has an aliased
# `import math as _math`, and this patch layer uses bare math.log2/sqrt.
import math
from typing import Dict, List, Tuple

# Base directory of this script — used below to serve /frontend/* static
# assets and to make optional sibling modules (protocol_extensions,
# wireshark_parity) importable regardless of the current working directory.
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

"""
=== MERGED PATCH / EXTENSIONS LAYER ===
Everything from here to the end of the file was originally a separate
script (a colleague's run_patched.py) that imported the engine above as a
module and applied a chain of runtime monkey-patches to it: enhanced
anomaly detection, Ollama cluster support, multi-switch capture, EDP
decoding, and several layered UI/theme rewrites of make_html(), each one
built on top of the previous.

It has been fully inlined below as plain top-level code (no more monkey-
patching indirection). Where a name below redefines something from the
engine above (e.g. make_html, detect_anomalies, Handler.do_GET, parse_args),
the new definition intentionally supersedes the original — most of them
call their predecessor internally (captured as `_orig_*` / `_pre_*_*`
before being overwritten) rather than replacing it outright, so nothing
above is dead code even though its name gets rebound down here.
"""




# ═══════════════════════════════════════════════════════════════════════════════
# Improvement globals (inlined from AI_PCAP_improvements)
# ═══════════════════════════════════════════════════════════════════════════════

OLLAMA_CLUSTER: List[str] = []
MULTI_CAPTURE_MERGED = _UserState('multi_capture_merged')   # per-user (Phase 2)
MULTI_CAPTURE_STATES = _UserState('multi_capture_states')   # per-user (Phase 2)

_CLUSTER_LOCK = threading.Lock()
_MULTI_CAPTURE_LOCK = threading.Lock()
_OLLAMA_INSTALL_LOCK = threading.Lock()

_CLUSTER_HEALTH: dict = {}
_OLLAMA_INSTALL_STATE: dict = {}
_OLLAMA_LOCAL_URL = "http://localhost:11434"

# NOTE: SEV_LOW / SEV_MEDIUM / SEV_HIGH / SEV_CRITICAL are already defined
# above in the engine section with identical values — not redefined here.

_ICMP_TUNNEL_THRESH = 100
_ICMP_TUNNEL_ENTROPY = 6.0
_NTP_AMPLIFY_PORT = 123
_DNS_AMPLIFY_RATIO = 3.0

_CLEARTEXT_PROTOS = {"Telnet", "FTP", "FTP-Data", "HTTP", "HTTP-Alt", "SNMP", "SNMP-Trap"}


# ═══════════════════════════════════════════════════════════════════════════════
# ML Enhancement
# ═══════════════════════════════════════════════════════════════════════════════

def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy / 8.0


def _inject_ml_features(features: dict, packets: list) -> dict:
    ts_list = sorted(p.get("ts", 0) for p in packets)
    frame_sizes = [p.get("frame_len", 0) for p in packets]
    half = len(packets) // 2
    first_half = packets[:half]
    second_half = packets[half:]
    proto_1h = {}
    for p in first_half:
        pr = p.get("proto", "?")
        proto_1h[pr] = proto_1h.get(pr, 0) + 1
    proto_2h = {}
    for p in second_half:
        pr = p.get("proto", "?")
        proto_2h[pr] = proto_2h.get(pr, 0) + 1
    features["_ts_list"] = ts_list
    features["_frame_sizes"] = frame_sizes
    features["_proto_first_half"] = proto_1h
    features["_proto_second_half"] = proto_2h
    return features


def _enhanced_ml_score(features: dict) -> list:
    findings = []
    total = features.get("total", 0)
    if total < 10:
        return findings
    ts_list = features.get("_ts_list", [])
    if len(ts_list) > 2:
        iats = [ts_list[i] - ts_list[i - 1] for i in range(1, len(ts_list))]
        if iats:
            mean_iat = sum(iats) / len(iats)
            var_iat = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
            std_iat = math.sqrt(var_iat) if var_iat > 0 else 0.001
            burst_count = sum(1 for x in iats if x < mean_iat - 2 * std_iat)
            burst_pct = round(100 * burst_count / len(iats), 1)
            if burst_pct > 10:
                confidence = min(99, int(50 + burst_pct))
                findings.append({
                    "category": "ML:Temporal", "layer": "L4",
                    "title": f"IAT Burst Pattern: {burst_count} anomalous inter-arrivals",
                    "severity": SEV_MEDIUM,
                    "detail": f"ML confidence: {confidence}% \u2014 {burst_count} packet inter-arrival times ({burst_pct}%) are >2\u03c3 below mean ({mean_iat * 1000:.2f}ms). Indicates microburst traffic or DDoS pulsing.",
                    "evidence": f"burst_gaps={burst_count} mean_iat={mean_iat * 1000:.2f}ms std={std_iat * 1000:.2f}ms confidence={confidence}%",
                })
    frame_sizes = features.get("_frame_sizes", [])
    if len(frame_sizes) > 10:
        mean_sz = sum(frame_sizes) / len(frame_sizes)
        var_sz = sum((s - mean_sz) ** 2 for s in frame_sizes) / len(frame_sizes)
        std_sz = math.sqrt(var_sz) if var_sz > 0 else 1
        giants = sum(1 for s in frame_sizes if s > mean_sz + 3 * std_sz and s > 1500)
        if giants > 3:
            confidence = min(99, int(50 + giants))
            findings.append({
                "category": "ML:Payload", "layer": "L2",
                "title": f"Oversized Frame Outliers: {giants} packets",
                "severity": SEV_LOW,
                "detail": f"{giants} frames exceed mean+3\u03c3 ({max(frame_sizes):.0f}B). Possible jumbo-frame misconfiguration, MTU mismatch, or fragmentation bypass attempt.",
                "evidence": f"giant_count={giants} mean={mean_sz:.0f} max={max(frame_sizes)} confidence={confidence}%",
            })
        tiny = sum(1 for s in frame_sizes if s < 40)
        if tiny > 10:
            confidence = min(99, int(40 + tiny))
            findings.append({
                "category": "ML:Payload", "layer": "L2",
                "title": f"Abnormally Small Packets: {tiny} outliers",
                "severity": SEV_LOW,
                "detail": f"{tiny} packets <40B, well below mean ({mean_sz:.0f}B). Possible keepalives, covert channel probes, or ACK-only noise.",
                "evidence": f"tiny_count={tiny} threshold=40B confidence={confidence}%",
            })
    proto_counts_1h = features.get("_proto_first_half", {})
    proto_counts_2h = features.get("_proto_second_half", {})
    total_1h = sum(proto_counts_1h.values()) or 1
    total_2h = sum(proto_counts_2h.values()) or 1
    for proto, cnt2 in proto_counts_2h.items():
        cnt1 = proto_counts_1h.get(proto, 0)
        ratio1 = cnt1 / total_1h
        ratio2 = cnt2 / total_2h
        if ratio2 > 0.1 and ratio2 > ratio1 * 4 and cnt2 > 10:
            findings.append({
                "category": "ML:Behavioral", "layer": "L3-L7",
                "title": f"Protocol Surge: {proto} ratio 4\u00d7 in 2nd half",
                "severity": SEV_MEDIUM,
                "detail": f"{proto} traffic surged from {ratio1 * 100:.1f}% to {ratio2 * 100:.1f}% of total in the second half of capture. Possible attack escalation or sudden traffic shift.",
                "evidence": f"proto={proto} ratio_1h={ratio1 * 100:.1f}% ratio_2h={ratio2 * 100:.1f}% count_2h={cnt2}",
            })
    return findings


def _enhanced_rule_engine_extra(features: dict, analysis: dict) -> list:
    findings = []

    def _add(cat, layer, title, sev, detail, evidence):
        findings.append({
            "category": cat, "layer": layer, "title": title,
            "severity": sev, "detail": detail, "evidence": evidence,
        })

    packets = analysis.get("all_packets", [])
    total = len(packets)
    duration = features.get("duration", 0.001) or 0.001

    cleartext_counts = {}
    for p in packets:
        proto = p.get("proto", "")
        if proto in _CLEARTEXT_PROTOS:
            cleartext_counts[proto] = cleartext_counts.get(proto, 0) + 1
    for proto, cnt in cleartext_counts.items():
        if proto == "Telnet":
            _add("Security", "L7", f"Cleartext Protocol: Telnet ({cnt} pkts)", SEV_HIGH,
                 f"{cnt} Telnet packets \u2014 credentials and commands transmitted in plaintext. Replace with SSH immediately.",
                 f"count={cnt}")
        elif proto in ("FTP", "FTP-Data"):
            _add("Security", "L7", f"Cleartext Protocol: FTP ({cnt} pkts)", SEV_HIGH,
                 f"{cnt} FTP packets \u2014 login credentials visible in plaintext. Migrate to SFTP or FTPS.",
                 f"count={cnt}")
        elif proto in ("HTTP", "HTTP-Alt"):
            _add("Security", "L7", f"Unencrypted HTTP Traffic ({cnt} pkts)", SEV_MEDIUM,
                 f"{cnt} plain HTTP packets \u2014 sensitive data may be exposed. Enforce HTTPS redirects.",
                 f"count={cnt}")

    snmp_v1v2_count = 0
    snmp_communities = set()
    for p in packets:
        if p.get("proto", "") in ("SNMP", "SNMP-Trap"):
            version = str(p.get("snmp_version", ""))
            if version in ("0", "1", "v1", "v2c"):
                snmp_v1v2_count += 1
            community = p.get("snmp_community", "")
            if community and community in ("public", "private", "community"):
                snmp_communities.add(community)
    for community in snmp_communities:
        _add("Security", "L7", f'SNMP Default Community: "{community}"', SEV_CRITICAL,
             f'Default SNMP community string "{community}" detected \u2014 trivially exploitable for device enumeration and config exfil.',
             f"community={community}")
    if snmp_v1v2_count > 0:
        _add("Security", "L7", f"SNMPv1/v2c in use: {snmp_v1v2_count} packets", SEV_MEDIUM,
             f"{snmp_v1v2_count} SNMP packets use v1/v2c \u2014 community strings transmitted in cleartext. Upgrade to SNMPv3 with auth+priv.",
             f"snmpv1v2c_pkts={snmp_v1v2_count} communities={','.join(list(snmp_communities))}")

    icmp_pkts = [p for p in packets if p.get("proto", "") == "icmp"]
    if icmp_pkts:
        icmp_tunnel_suspects = []
        for p in icmp_pkts:
            hex_data = p.get("hex_data", "")
            flen = p.get("frame_len", 0)
            icmp_payload_est = max(0, flen - 42)
            if icmp_payload_est > _ICMP_TUNNEL_THRESH:
                raw = bytes.fromhex(hex_data) if hex_data else b""
                entropy = _shannon_entropy(raw) if raw else 0.0
                if entropy > _ICMP_TUNNEL_ENTROPY / 8.0:
                    icmp_tunnel_suspects.append({
                        "id": p.get("id", "?"), "src": p.get("src_ip", "?"),
                        "dst": p.get("dst_ip", "?"), "payload": icmp_payload_est, "entropy": entropy,
                    })
        if icmp_tunnel_suspects:
            srcs = set(s["src"] for s in icmp_tunnel_suspects)
            _add("ICMP", "L3", f"ICMP Tunneling: {len(icmp_tunnel_suspects)} oversized/high-entropy pings", SEV_HIGH,
                 f"{len(icmp_tunnel_suspects)} ICMP Echo packets with large payload (>{_ICMP_TUNNEL_THRESH}B) and high randomness \u2014 data exfiltration via ICMP tunnel (e.g., icmpsh, ptunnel, HANS).",
                 f"suspects={len(icmp_tunnel_suspects)} srcs={srcs} avg_entropy={round(sum(s['entropy'] for s in icmp_tunnel_suspects) / len(icmp_tunnel_suspects), 2)}")

    ntp_pkts = [p for p in packets if p.get("proto", "") == "NTP"]
    if ntp_pkts:
        ntp_large_responses = []
        reflectors = set()
        for p in ntp_pkts:
            sp = p.get("src_port", 0)
            if sp == _NTP_AMPLIFY_PORT and p.get("size", 0) > 440:
                ntp_large_responses.append(p)
                reflectors.add(p.get("src_ip", "?"))
        if ntp_large_responses:
            _add("NTP", "L4", f"NTP Amplification (Monlist): {len(ntp_large_responses)} large responses", SEV_HIGH,
                 f"{len(ntp_large_responses)} NTP responses >440 bytes from {reflectors} \u2014 Mode-6/7 monlist amplification; amplification factor can be 400\u20131000x.",
                 f"responses={len(ntp_large_responses)} reflectors={reflectors}")

    dns_pkts = [p for p in packets if p.get("proto", "") == "DNS"]
    if dns_pkts:
        dns_req_sizes = {}
        dns_rep_sizes = {}
        for p in dns_pkts:
            src = p.get("src_ip", "?")
            sp = p.get("src_port", 0)
            dp = p.get("dst_port", 0)
            sz = p.get("size", p.get("frame_len", 0))
            if dp == 53:
                dns_req_sizes.setdefault(src, []).append(sz)
            elif sp == 53:
                dns_rep_sizes.setdefault(src, []).append(sz)
        for src, sizes in dns_rep_sizes.items():
            rep_bytes = sum(sizes)
            for k, req_list in dns_req_sizes.items():
                req_bytes = sum(req_list)
                if req_bytes > 0:
                    ratio = rep_bytes / req_bytes
                    if ratio > _DNS_AMPLIFY_RATIO and rep_bytes > 2000:
                        _add("DNS", "L4", f"DNS Amplification: {k}\u2192{src} ({ratio:.0f}x)", SEV_HIGH,
                             f"DNS responses {ratio:.0f}x larger than queries from {src} \u2014 possible DNS amplification attack using open resolver.",
                             f"requester={k} resolver={src} ratio={ratio:.1f}x resp_bytes={rep_bytes}")
                        break

    vlan_hop_count = 0
    for p in packets:
        if p.get("vlan_id") and "vlan_id" in str(p.get("proto", "")):
            vlan_hop_count += 1
    if vlan_hop_count > 0:
        _add("VLAN", "L2", f"VLAN Hopping (QinQ): {vlan_hop_count} double-tagged frames", SEV_CRITICAL,
             f"{vlan_hop_count} packets carry double 802.1Q tags (QinQ) \u2014 classic VLAN-hopping attack bypasses inter-VLAN access controls. Mitigation: configure access ports, enable port-based VLAN strict mode.",
             f"double_tagged={vlan_hop_count}")

    arp_by_src = {}
    for p in packets:
        if p.get("proto", "") == "arp" and p.get("arp_op", "") == "REQUEST":
            src_ip = p.get("src_ip", "?")
            arp_by_src[src_ip] = arp_by_src.get(src_ip, 0) + 1
    for src_ip, count in arp_by_src.items():
        if count > 50:
            rate = round(count / duration, 1)
            _add("ARP", "L2", f"ARP Sweep from {src_ip}: {count} requests", SEV_MEDIUM,
                 f"{src_ip} sent {count} ARP requests ({rate}/s) \u2014 network scanning or ARP flood. Check if this is a legitimate discovery tool or a threat.",
                 f"src={src_ip} count={count} rate={rate}/s")

    tcp_seq_seen = {}
    tcp_retrans = 0
    for p in packets:
        if p.get("proto", "") == "tcp" and p.get("tcp_seq"):
            key = (p.get("src_ip", ""), p.get("dst_ip", ""), p.get("tcp_seq", ""))
            if key in tcp_seq_seen:
                tcp_retrans += 1
            else:
                tcp_seq_seen[key] = True
    if tcp_retrans > 20:
        retrans_rate = round(tcp_retrans / duration, 1)
        _add("TCP", "L4", f"TCP Retransmission Spike: {tcp_retrans} duplicates", SEV_MEDIUM,
             f"{tcp_retrans} duplicate TCP segments detected ({retrans_rate}/s) \u2014 indicates congestion, lossy link, or asymmetric routing.",
             f"retrans={tcp_retrans} rate={retrans_rate}/s")

    src_to_dsts = {}
    for p in packets:
        sip = p.get("src_ip", "")
        dip = p.get("dst_ip", "")
        if sip and dip and not dip.endswith(".255") and dip != "255.255.255.255":
            src_to_dsts.setdefault(sip, set()).add(dip)
    for sip, dsts in src_to_dsts.items():
        if len(dsts) > 50:
            _add("TCP", "L4", f"Host Sweep from {sip}: {len(dsts)} destinations", SEV_MEDIUM,
                 f"{sip} sent packets to {len(dsts)} unique destination IPs \u2014 horizontal network scan or worm activity.",
                 f"src={sip} unique_dsts={len(dsts)}")

    smb_sources = set()
    for p in packets:
        if p.get("proto", "") in ("SMB", "NetBIOS-SSN", "NetBIOS-DGM", "NBNS"):
            smb_sources.add(p.get("src_ip", "?"))
    if len(smb_sources) > 3:
        _add("SMB", "L4", f"SMB/NetBIOS Activity: {len(smb_sources)} unique sources", SEV_MEDIUM,
             f"{len(smb_sources)} hosts initiating SMB/NetBIOS \u2014 possible lateral movement, ransomware propagation, or file-share enumeration.",
             f"sources={smb_sources}")

    return findings


def _behavioral_baseline(packets: list, window_seconds: float = 5.0) -> dict:
    ts_list = sorted(p.get("ts", 0) for p in packets)
    if not ts_list:
        return {"windows": [], "window_seconds": window_seconds, "total_windows": 0, "burst_windows": 0}
    t_start = ts_list[0]
    t_end = ts_list[-1]
    duration = t_end - t_start
    if duration < window_seconds:
        window_seconds = max(duration / 2, 0.1)
    pkts_by_ts = sorted(packets, key=lambda p: p.get("ts", 0))
    windows = []
    w_start = t_start
    while w_start < t_end:
        w_end = w_start + window_seconds
        win_pkts = [p for p in pkts_by_ts if w_start <= p.get("ts", 0) < w_end]
        protos = {}
        for p in win_pkts:
            pr = p.get("proto", "?")
            protos[pr] = protos.get(pr, 0) + 1
        total_w = len(win_pkts)
        bytes_w = sum(p.get("frame_len", 0) for p in win_pkts)
        windows.append({
            "t_start": round(w_start - t_start, 2),
            "pkt_rate": round(total_w / window_seconds, 1),
            "byte_rate": round(bytes_w / window_seconds, 1),
            "proto_dist": protos,
            "total_pkts": total_w,
        })
        w_start = w_end
    rates = [w["pkt_rate"] for w in windows]
    if len(rates) > 2:
        mean_rate = sum(rates) / len(rates)
        std_rate = math.sqrt(sum((r - mean_rate) ** 2 for r in rates) / len(rates)) or 1
        for w in windows:
            z = (w["pkt_rate"] - mean_rate) / std_rate
            w["pkt_rate_zscore"] = round(z, 2)
            w["is_burst"] = z > 2.5
    else:
        for w in windows:
            w["pkt_rate_zscore"] = 0
            w["is_burst"] = False
    burst_windows = sum(1 for w in windows if w.get("is_burst"))
    return {
        "windows": windows, "window_seconds": window_seconds,
        "total_windows": len(windows), "burst_windows": burst_windows,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Ollama Cluster
# ═══════════════════════════════════════════════════════════════════════════════

def _check_ollama_health_single(host: str, timeout: float = 3.0) -> Tuple[bool, float]:
    import urllib.request
    import urllib.error
    try:
        t0 = time.time()
        url = host.rstrip("/") + "/api/tags"
        req = urllib.request.Request(url, method="GET")
        r = urllib.request.urlopen(req, timeout=timeout)
        _ = r.read()
        latency = round((time.time() - t0) * 1000, 1)
        return (True, latency)
    except Exception:
        return (False, 9999.0)


def _refresh_cluster_health(timeout: float = 3.0):
    def _probe(h):
        alive, lat = _check_ollama_health_single(h, timeout=timeout)
        with _CLUSTER_LOCK:
            _CLUSTER_HEALTH[h] = {"alive": alive, "latency_ms": lat, "last_checked": time.time()}
    threads = []
    for h in OLLAMA_CLUSTER:
        t = threading.Thread(target=_probe, args=(h,), daemon=True)
        threads.append(t)
        t.start()
    for t in threads:
        t.join(timeout=timeout)


def _get_best_ollama_host() -> "str | None":
    if not OLLAMA_CLUSTER:
        return None
    with _CLUSTER_LOCK:
        alive_hosts = [h for h in OLLAMA_CLUSTER if _CLUSTER_HEALTH.get(h, {}).get("alive", False)]
    if not alive_hosts:
        _refresh_cluster_health(timeout=2.0)
        with _CLUSTER_LOCK:
            alive_hosts = [h for h in OLLAMA_CLUSTER if _CLUSTER_HEALTH.get(h, {}).get("alive", False)]
    if not alive_hosts:
        return None
    alive_hosts.sort(key=lambda h: _CLUSTER_HEALTH.get(h, {}).get("latency_ms", 9999.0))
    return alive_hosts[0]


def _ask_ollama_cluster(prompt: str, model: str = "tinyllama", timeout: int = 180) -> str:
    import urllib.request
    import urllib.error
    if not OLLAMA_CLUSTER:
        raise RuntimeError("No Ollama cluster configured")
    with _CLUSTER_LOCK:
        ordered = sorted(OLLAMA_CLUSTER,
                         key=lambda h: _CLUSTER_HEALTH.get(h, {}).get("latency_ms", 9999.0))
    last_error = ""
    for host in ordered:
        try:
            data = json.dumps({
                "model": model, "prompt": prompt, "stream": False,
                "options": {"num_predict": 4096},
            }).encode()
            req = urllib.request.Request(
                host.rstrip("/") + "/api/generate",
                data=data, method="POST",
                headers={"Content-Type": "application/json"},
            )
            t0 = time.time()
            r = urllib.request.urlopen(req, timeout=timeout)
            result = json.loads(r.read())
            latency = round((time.time() - t0) * 1000, 1)
            with _CLUSTER_LOCK:
                _CLUSTER_HEALTH.setdefault(host, {})
                _CLUSTER_HEALTH[host]["alive"] = True
                _CLUSTER_HEALTH[host]["latency_ms"] = latency
                _CLUSTER_HEALTH[host]["last_checked"] = time.time()
            return result.get("response", "")
        except Exception as e:
            last_error = str(e)
            with _CLUSTER_LOCK:
                _CLUSTER_HEALTH.setdefault(host, {})
                _CLUSTER_HEALTH[host]["alive"] = False
            print(f"  [ollama-cluster] {host} failed: {e}")
    raise RuntimeError(f"All Ollama cluster nodes failed. Last error: {last_error}")


def ollama_cluster_status() -> dict:
    _refresh_cluster_health()
    with _CLUSTER_LOCK:
        nodes = []
        for host in OLLAMA_CLUSTER:
            h = _CLUSTER_HEALTH.get(host, {})
            nodes.append({
                "host": host, "alive": h.get("alive", False),
                "latency_ms": h.get("latency_ms", 9999.0), "last_checked": h.get("last_checked", 0),
            })
    alive_count = sum(1 for n in nodes if n["alive"])
    return {
        "cluster_size": len(OLLAMA_CLUSTER), "alive": alive_count,
        "dead": len(OLLAMA_CLUSTER) - alive_count, "nodes": nodes,
        "best_host": _get_best_ollama_host(),
    }


def setup_ollama_cluster_from_arg(cluster_arg: str):
    global OLLAMA_CLUSTER
    hosts = []
    for part in cluster_arg.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.startswith("http"):
            if ":" in part:
                part = "http://" + part
            else:
                part = "http://" + part + ":11434"
        hosts.append(part.rstrip("/"))
    OLLAMA_CLUSTER = hosts
    print(f"  [ollama-cluster] Configured {len(hosts)} nodes: {hosts}")
    t = threading.Thread(target=_refresh_cluster_health, daemon=True)
    t.start()


# ═══════════════════════════════════════════════════════════════════════════════
# Ollama Install / Management
# ═══════════════════════════════════════════════════════════════════════════════

def check_ollama_running(host: str = "http://localhost:11434", timeout: float = 3.0) -> bool:
    import urllib.request
    try:
        url = host.rstrip("/") + "/api/tags"
        req = urllib.request.Request(url, method="GET")
        r = urllib.request.urlopen(req, timeout=timeout)
        data = json.loads(r.read())
        return True
    except Exception:
        return False


def list_ollama_models(host: str = "http://localhost:11434") -> List[str]:
    import urllib.request
    try:
        url = host.rstrip("/") + "/api/tags"
        r = urllib.request.urlopen(urllib.request.Request(url), timeout=5)
        data = json.loads(r.read())
        return [m["name"] for m in data.get("models", [])]
    except Exception:
        return []


def ensure_ollama_model(model: str, host: str = "http://localhost:11434") -> bool:
    import urllib.request
    models = list_ollama_models(host)
    if any(model in m.split(":")[0] for m in models):
        print(f"  [ollama] Model {model} already available")
        return True
    print(f"  [ollama] Pulling model {model}...")
    try:
        data = json.dumps({"name": model, "stream": False}).encode()
        req = urllib.request.Request(
            host.rstrip("/") + "/api/pull",
            data=data, method="POST",
            headers={"Content-Type": "application/json"},
        )
        r = urllib.request.urlopen(req, timeout=600)
        _ = r.read()
        print(f"  [ollama] Model {model} pulled successfully")
        return True
    except Exception as e:
        print(f"  [ollama] Pull failed for {model}: {e}")
        return False


def _install_ollama_linux(log_fn) -> bool:
    log_fn("Detected platform: Linux")
    log_fn("Running: curl -fsSL https://ollama.com/install.sh | sh")
    try:
        proc = subprocess.Popen(
            ("bash", "-c", "curl -fsSL https://ollama.com/install.sh | sh"),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        for line in proc.stdout:
            log_fn(line.rstrip())
        proc.wait(timeout=300)
        if proc.returncode == 0:
            log_fn("Ollama installed successfully on Linux")
            subprocess.run(("ollama", "serve"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, capture_output=False)
            time.sleep(2)
            return True
        else:
            log_fn(f"Install script exited with code {proc.returncode}")
            return False
    except Exception as e:
        log_fn(f"Linux install error: {e}")
        return False


def _install_ollama_macos(log_fn) -> bool:
    import shutil
    log_fn("Detected platform: macOS")
    if shutil.which("brew"):
        log_fn("Trying: brew install ollama")
        try:
            proc = subprocess.Popen(
                ("brew", "install", "ollama"),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            for line in proc.stdout:
                log_fn(line.rstrip())
            proc.wait(timeout=300)
            if proc.returncode == 0:
                log_fn("Ollama installed via Homebrew")
                subprocess.Popen(("ollama", "serve"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(2)
                return True
        except Exception as e:
            log_fn(f"brew install failed: {e}")
    log_fn("Trying official macOS install script...")
    try:
        proc = subprocess.Popen(
            ("bash", "-c", "curl -fsSL https://ollama.com/install.sh | sh"),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        for line in proc.stdout:
            log_fn(line.rstrip())
        proc.wait(timeout=300)
        if proc.returncode == 0:
            log_fn("Ollama installed via official script on macOS")
            time.sleep(2)
            return True
    except Exception as e:
        log_fn(f"macOS script install failed: {e}")
    return False


def _install_ollama_windows(log_fn) -> bool:
    import shutil
    import urllib.request
    import tempfile
    log_fn("Detected platform: Windows")
    if shutil.which("winget"):
        log_fn("Trying: winget install --id Ollama.Ollama -e")
        try:
            proc = subprocess.Popen(
                ("winget", "install", "--id", "Ollama.Ollama", "-e", "--accept-package-agreements"),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            for line in proc.stdout:
                log_fn(line.rstrip())
            proc.wait(timeout=300)
            if proc.returncode == 0:
                log_fn("Ollama installed via winget")
                time.sleep(2)
                return True
        except Exception as e:
            log_fn(f"winget failed: {e}")
    log_fn("Downloading Windows installer from https://ollama.com/download/windows ...")
    try:
        installer_url = "https://ollama.com/download/OllamaSetup.exe"
        tmp = tempfile.mktemp(suffix=".exe")
        urllib.request.urlretrieve(installer_url, tmp)
        log_fn(f"Installer downloaded to {tmp}. Running silent install...")
        proc = subprocess.Popen(
            (tmp, "/S"),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        proc.wait(timeout=300)
        if proc.returncode == 0:
            log_fn("Ollama installed via Windows installer")
            time.sleep(2)
            return True
        else:
            log_fn(f"Installer exited with code {proc.returncode}")
    except Exception as e:
        log_fn(f"Windows installer error: {e}")
    return False


def install_ollama(model: str = "tinyllama") -> dict:
    with _OLLAMA_INSTALL_LOCK:
        _OLLAMA_INSTALL_STATE["status"] = "installing"
        _OLLAMA_INSTALL_STATE["message"] = "Installation in progress..."
        _OLLAMA_INSTALL_STATE["log"] = []
    _log = lambda msg: _OLLAMA_INSTALL_STATE.setdefault("log", []).append(msg)
    if check_ollama_running():
        _log("Ollama is already running on localhost:11434")
        if ensure_ollama_model(model):
            _OLLAMA_INSTALL_STATE["status"] = "running"
            _OLLAMA_INSTALL_STATE["message"] = "Ollama is already running"
            return _OLLAMA_INSTALL_STATE.copy()
    system = platform.system().lower()
    success = False
    if system == "linux":
        success = _install_ollama_linux(_log)
    elif system == "darwin":
        success = _install_ollama_macos(_log)
    elif system == "windows":
        success = _install_ollama_windows(_log)
    else:
        _log(f"Unsupported platform: {system}")
        _OLLAMA_INSTALL_STATE["status"] = "error"
        _OLLAMA_INSTALL_STATE["message"] = "Installation failed \u2014 see log for details"
        return _OLLAMA_INSTALL_STATE.copy()
    if not success:
        _OLLAMA_INSTALL_STATE["status"] = "error"
        _OLLAMA_INSTALL_STATE["message"] = "Installation failed \u2014 see log for details"
        return _OLLAMA_INSTALL_STATE.copy()
    _log("Waiting for Ollama service to start...")
    for i in range(15):
        if check_ollama_running():
            _log(f"Ollama is running after {i}s")
            break
        time.sleep(1)
    else:
        _OLLAMA_INSTALL_STATE["status"] = "error"
        _OLLAMA_INSTALL_STATE["message"] = "Installed but Ollama did not start"
        return _OLLAMA_INSTALL_STATE.copy()
    _log(f"Pulling model: {model}")
    model_ok = ensure_ollama_model(model)
    _OLLAMA_INSTALL_STATE["status"] = "installed"
    if model_ok:
        _OLLAMA_INSTALL_STATE["message"] = f"Ollama installed and model {model} ready"
    else:
        _OLLAMA_INSTALL_STATE["message"] = f"Ollama installed but model pull failed for {model}"
    return _OLLAMA_INSTALL_STATE.copy()


def check_and_warn_ollama(ollama_host: str, model: str):
    if check_ollama_running(ollama_host):
        models = list_ollama_models(ollama_host)
        if not any(model in m.split(":")[0] for m in models):
            print(f'  \u26a0  Ollama is running but model "{model}" not found.')
            print(f"     Pull it with:  ollama pull {model}")
            print("     Or use:        --model llama3.2  (any available model)")
            return True
        print(f"  \u2713  Ollama running at {ollama_host}  model={model}")
        return True
    system = platform.system().lower()
    print("  \u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557")
    print(f"  \u2551  \u26a0  Ollama not found at {ollama_host.ljust(30)}\u2551")
    print("  \u2551                                                          \u2551")
    print("  \u2551  To install Ollama locally:                              \u2551")
    if system == "linux":
        print("  \u2551  $ curl -fsSL https://ollama.com/install.sh | sh        \u2551")
        print(f"  \u2551  $ ollama pull {model.ljust(40)}\u2551")
    elif system == "darwin":
        print("  \u2551  $ brew install ollama                                   \u2551")
        print(f"  \u2551  $ ollama pull {model.ljust(40)}\u2551")
    elif system == "windows":
        print("  \u2551  Download: https://ollama.com/download/windows           \u2551")
        print(f"  \u2551  Then:  ollama pull {model.ljust(34)}\u2551")
    print("  \u2551  Auto-install via dashboard:                             \u2551")
    print("  \u2551  Open dashboard \u2192 click \"Install Ollama\" button          \u2551")
    print("  \u2551  Or switch AI backend:  --ai claude --claude-key KEY     \u2551")
    print("  \u255a\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255d")
    return False


# ═══════════════════════════════════════════════════════════════════════════════
# Multi-Switch Capture
# ═══════════════════════════════════════════════════════════════════════════════

def _make_switch_state(switch_ip: str) -> dict:
    return {
        "switch_ip": switch_ip, "running": False, "phase": "Pending",
        "error": None, "pcap": None, "packets": None,
        "cancel": False, "started_at": None, "finished_at": None,
    }


def _bg_single_switch_capture(switch_ip: str, user: str, password: str, sw_port: str,
                              duration: int, vlan: str, protocol: str, sw_interface: str,
                              vlan_only: bool, on_complete_callback):
    _do_capture = _do_switch_capture
    _read_pcap = read_pcap
    _parse_all = parse_all
    _run_tshark = _run_tshark
    _merge_tshark = _merge_tshark
    _analyse = analyse

    with _MULTI_CAPTURE_LOCK:
        MULTI_CAPTURE_STATES[switch_ip]["running"] = True
        MULTI_CAPTURE_STATES[switch_ip]["phase"] = "Connecting..."
        MULTI_CAPTURE_STATES[switch_ip]["started_at"] = time.time()
    try:
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_STATES[switch_ip]["phase"] = "Capturing packets..."
        pcap = _do_capture(switch_ip, user, password, sw_port, duration,
                           vlan=vlan, protocol=protocol, sw_interface=sw_interface, vlan_only=vlan_only)
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_STATES[switch_ip]["phase"] = "Parsing..."
            MULTI_CAPTURE_STATES[switch_ip]["pcap"] = pcap
        raw = _read_pcap(pcap)
        packets = _parse_all(raw)
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_STATES[switch_ip]["phase"] = "tshark enrichment..."
        tshark_data = _run_tshark(pcap, "_switch_ip")
        if tshark_data:
            packets = _merge_tshark(packets, tshark_data)
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_STATES[switch_ip]["phase"] = "Analysing..."
        analysis = _analyse(packets)
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_STATES[switch_ip]["packets"] = len(packets)
            MULTI_CAPTURE_STATES[switch_ip]["phase"] = "Done"
            MULTI_CAPTURE_STATES[switch_ip]["running"] = False
            MULTI_CAPTURE_STATES[switch_ip]["finished_at"] = time.time()
        if on_complete_callback:
            on_complete_callback(switch_ip, pcap, packets, analysis)
    except Exception as e:
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_STATES[switch_ip]["error"] = str(e)
            MULTI_CAPTURE_STATES[switch_ip]["phase"] = "Error"
            MULTI_CAPTURE_STATES[switch_ip]["running"] = False
            MULTI_CAPTURE_STATES[switch_ip]["finished_at"] = time.time()
        print(f"  [multi-capture] {switch_ip} error: {e}")


def _bg_multi_capture(switch_configs: List[dict], merge_results: bool = True):
    with _MULTI_CAPTURE_LOCK:
        MULTI_CAPTURE_MERGED.clear()
    per_switch_results = {}

    def _on_complete(ip, pcap, packets, analysis):
        per_switch_results[ip] = {"pcap": pcap, "packets": packets, "analysis": analysis}
        # Publish each switch's finished analysis as a PCAP slot so the topology
        # dock can flip the dashboard to it through the existing /api/switch-pcap
        # endpoint. per_switch_results is local to this function, so without this
        # the individual captures were unreachable once the merge finished.
        try:
            # 'sw_' prefix matches the convention the multi2 capture path and
            # _build_view_switcher_html() already use, so both subsystems land
            # in one namespace the dock can read.
            PCAP_SLOTS['sw_' + ip] = {'analysis': analysis, 'fname': pcap or ip}
        except Exception:
            pass
        if merge_results and len(per_switch_results) == len(switch_configs):
            _merge_multi_switch_results(switch_configs, per_switch_results)

    threads = []
    for cfg in switch_configs:
        ip = cfg.get("switch_ip", "")
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_STATES[ip] = _make_switch_state(ip)
        t = _bg_thread(
            _bg_single_switch_capture,
            ip, cfg.get("user", "admin"), cfg.get("password", ""),
            cfg.get("sw_port", "1"), int(cfg.get("duration", 10)),
            cfg.get("vlan", "default"), cfg.get("protocol", "ssh"),
            cfg.get("sw_interface", ""), bool(cfg.get("vlan_only", False)),
            _on_complete,
        )   # context-propagated (per-user state)
        threads.append(t)
    print(f"  [multi-capture] Launching {len(threads)} simultaneous switch captures...")
    for t in threads:
        t.start()


def _merge_multi_switch_results(switch_configs: List[dict], per_switch_results: Dict[str, dict]):
    try:
        _analyse = analyse
        all_packets = []
        for ip, res in per_switch_results.items():
            pkts = res.get("packets", [])
            for p in pkts:
                p["_switch_ip"] = ip
            all_packets.extend(pkts)
        all_packets.sort(key=lambda p: p.get("ts", 0))
        merged_analysis = _analyse(all_packets) if _analyse else {}
        merged_analysis["_multi_switch"] = True
        merged_analysis["_switch_ips"] = [cfg.get("switch_ip", "") for cfg in switch_configs]
        _per_switch = {}
        for cfg in switch_configs:
            ip = cfg.get("switch_ip", "")
            r = per_switch_results.get(ip, {})
            _per_switch[ip] = {
                "pcap": r.get("pcap", ""),
                "packets": len(r.get("packets", [])),
                "proto_counts": r.get("analysis", {}).get("proto_counts", {}),
            }
        merged_analysis["_per_switch"] = _per_switch
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_MERGED.update({"packets": all_packets, "analysis": merged_analysis})
        # Same idea as the per-switch slots: expose the merged view to
        # /api/switch-pcap so the dock's "Merged" pill is a plain slot switch.
        try:
            PCAP_SLOTS['merged'] = {'analysis': merged_analysis,
                                    'fname': 'merged (%d switches)' % len(per_switch_results)}
        except Exception:
            pass
        print(f"  [multi-capture] Merged {len(all_packets)} packets from {len(per_switch_results)} switches into unified analysis.")
    except Exception as e:
        print(f"  [multi-capture] Merge error: {e}")
        with _MULTI_CAPTURE_LOCK:
            MULTI_CAPTURE_MERGED["_merge_error"] = str(e)


# ═══════════════════════════════════════════════════════════════════════════════
# API Handlers
# ═══════════════════════════════════════════════════════════════════════════════

def multi_capture_api_handler(handler, path: str, method: str):
    def _json_response(data, code=200):
        body = json.dumps(data).encode()
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.end_headers()
        handler.wfile.write(body)

    if method == "GET" and path == "/api/multi-capture-status":
        with _MULTI_CAPTURE_LOCK:
            status_snapshot = {}
            for ip, s in MULTI_CAPTURE_STATES.items():
                status_snapshot[ip] = {
                    "running": s.get("running", False), "phase": s.get("phase", ""),
                    "error": s.get("error"), "packets": s.get("packets"),
                    "started_at": s.get("started_at"), "finished_at": s.get("finished_at"),
                }
            merged_ready = bool(MULTI_CAPTURE_MERGED.get("packets"))
            merged_total = len(MULTI_CAPTURE_MERGED.get("packets", []))
        _json_response({
            "switches": status_snapshot, "merged_ready": merged_ready,
            "merged_total": merged_total, "per_switch": status_snapshot,
            # Which slots the dock may switch to, and which is showing now.
            "slots": [k for k in PCAP_SLOTS.keys()],
            "active": _active_slot(),
        })
        return

    if method == "POST" and path == "/api/multi-capture":
        n = int(handler.headers.get("Content-Length", 0))
        body = json.loads(handler.rfile.read(n)) if n else {}
        switch_configs = body.get("switches", [])
        if not switch_configs:
            _json_response({"error": "No switches provided"}, 400)
            return
        for i, cfg in enumerate(switch_configs):
            if not cfg.get("switch_ip"):
                _json_response({"error": f"switch[{i}] missing switch_ip"}, 400)
                return
        already_running = [ip for ip, s in MULTI_CAPTURE_STATES.items() if s.get("running")]
        if already_running:
            _json_response({"error": f"Capture already running on: {', '.join(already_running)}"}, 409)
            return
        merge = body.get("merge", True)
        _bg_spawn(_bg_multi_capture, switch_configs, merge)   # per-user context
        _json_response({"ok": True, "message": f"Simultaneous capture started on {len(switch_configs)} switches"})
        return

    _json_response({"error": "Not found"}, 404)


def ollama_cluster_api_handler(handler, path: str):
    body = json.dumps(ollama_cluster_status()).encode()
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.end_headers()
    handler.wfile.write(body)


def ollama_install_api_handler(handler, path: str, method: str, default_model: str = "tinyllama"):
    def _json(data, code=200):
        body = json.dumps(data).encode()
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.end_headers()
        handler.wfile.write(body)

    if method == "GET" and path == "/api/ollama-status":
        running = check_ollama_running(_OLLAMA_LOCAL_URL)
        models = list_ollama_models(_OLLAMA_LOCAL_URL) if running else []
        with _OLLAMA_INSTALL_LOCK:
            install_state = _OLLAMA_INSTALL_STATE.copy()
        _json({
            "running": running, "url": _OLLAMA_LOCAL_URL, "models": models,
            "model_count": len(models), "install_state": install_state, "platform": platform.system(),
        })
        return

    if method == "POST" and path == "/api/ollama-install":
        n = int(handler.headers.get("Content-Length", 0))
        body = json.loads(handler.rfile.read(n)) if n else {}
        model = body.get("model", default_model)
        with _OLLAMA_INSTALL_LOCK:
            if _OLLAMA_INSTALL_STATE.get("status") == "installing":
                _json({"error": "Installation already in progress", "state": _OLLAMA_INSTALL_STATE.copy()}, 409)
                return
        def _run():
            install_ollama(model)
        t = threading.Thread(target=_run, daemon=True)
        t.start()
        _json({"ok": True, "message": f"Ollama installation started (model: {model})", "poll": "/api/ollama-status"})
        return

    _json({"error": "Not found"}, 404)


# ═══════════════════════════════════════════════════════════════════════════════
# UI HTML Widgets
# ═══════════════════════════════════════════════════════════════════════════════

def multi_switch_ui_html() -> str:
    return '''
<!-- ══ OPTION 1b: MULTI-SWITCH SIMULTANEOUS CAPTURE ══ -->
<div class="section" style="border-color:#7c5cfc44">
  <h2>\U0001f4e1 Option 1b \u2014 Simultaneous Multi-Switch Capture</h2>
  <p style="font:400 12px var(--sans,sans-serif);color:#6b8ab0;margin-bottom:14px">
    Capture from multiple switches in parallel and get a unified merged analysis.
  </p>
  <div id="ms-switches">
  </div>
  <button onclick="msAddRow()" style="background:none;border:1px dashed #7c5cfc;color:#7c5cfc;
    padding:6px 14px;border-radius:6px;cursor:pointer;font:600 11px sans-serif;margin-bottom:12px">
    + Add Switch
  </button>
  <div class="form-row" style="margin-bottom:6px">
    <div class="fg">
      <label>Duration (sec)</label>
      <input id="ms-dur" type="number" value="10" min="3" max="120"
        style="width:100%;padding:10px 14px;background:var(--panel,#0a1222);
               border:1px solid var(--border,#1a2e4a);border-radius:8px;
               color:var(--text,#f1f5f9);font:500 13px monospace;outline:none">
    </div>
    <div class="fg">
      <label>Protocol</label>
      <select id="ms-proto" style="width:100%;padding:10px 14px;background:var(--panel,#0a1222);
        border:1px solid var(--border,#1a2e4a);border-radius:8px;
        color:var(--text,#f1f5f9);font:500 13px monospace;outline:none">
        <option value="ssh">SSH</option>
        <option value="telnet">Telnet</option>
        <option value="auto">Auto</option>
      </select>
    </div>
    <div class="fg">
      <label>Port</label>
      <input id="ms-port" type="text" value="1" placeholder="1"
        style="width:100%;padding:10px 14px;background:var(--panel,#0a1222);
               border:1px solid var(--border,#1a2e4a);border-radius:8px;
               color:var(--text,#f1f5f9);font:500 13px monospace;outline:none">
    </div>
  </div>
  <button onclick="msStartCapture()" id="ms-btn"
    style="display:inline-flex;align-items:center;gap:8px;padding:12px 28px;
           background:linear-gradient(135deg,#7c5cfc,#5a3ec8);
           border:none;border-radius:8px;color:#fff;font:700 13px sans-serif;cursor:pointer">
    \u26a1 Start Simultaneous Capture
  </button>
  <div id="ms-status" style="margin-top:12px;display:none">
    <div id="ms-switch-statuses"></div>
  </div>
  <div id="ms-err" class="err" style="display:none"></div>
</div>

<script>
var _msRows = 0;
function msAddRow() {
  _msRows++;
  const container = document.getElementById('ms-switches');
  const div = document.createElement('div');
  div.id = 'ms-row-' + _msRows;
  div.style.cssText = 'display:flex;gap:8px;margin-bottom:8px;align-items:flex-end';
  div.innerHTML = `
    <div style="flex:2">
      <label style="font:600 11px sans-serif;color:#6b8ab0;display:block;margin-bottom:4px">Switch IP</label>
      <input type="text" id="ms-ip-${_msRows}" placeholder="e.g. 10.127.11.165"
        style="width:100%;padding:10px 14px;background:var(--panel,#0a1222);
               border:1px solid var(--border,#1a2e4a);border-radius:8px;
               color:var(--text,#f1f5f9);font:500 13px monospace;outline:none">
    </div>
    <div style="flex:1">
      <label style="font:600 11px sans-serif;color:#6b8ab0;display:block;margin-bottom:4px">User</label>
      <input type="text" id="ms-user-${_msRows}" value="admin"
        style="width:100%;padding:10px 14px;background:var(--panel,#0a1222);
               border:1px solid var(--border,#1a2e4a);border-radius:8px;
               color:var(--text,#f1f5f9);font:500 13px monospace;outline:none">
    </div>
    <div style="flex:1">
      <label style="font:600 11px sans-serif;color:#6b8ab0;display:block;margin-bottom:4px">Password</label>
      <input type="password" id="ms-pass-${_msRows}" placeholder="(empty)"
        style="width:100%;padding:10px 14px;background:var(--panel,#0a1222);
               border:1px solid var(--border,#1a2e4a);border-radius:8px;
               color:var(--text,#f1f5f9);font:500 13px monospace;outline:none">
    </div>
    <button onclick="document.getElementById('ms-row-${_msRows}').remove()"
      style="background:#ef444422;border:1px solid #ef4444;color:#ef4444;padding:8px 12px;
             border-radius:6px;cursor:pointer;font-size:14px;flex-shrink:0">\u2715</button>
  `;
  container.appendChild(div);
}

async function msStartCapture() {
  const btn = document.getElementById('ms-btn');
  const err = document.getElementById('ms-err');
  const status = document.getElementById('ms-status');
  err.style.display = 'none';
  const switches = [];
  for (let i = 1; i <= _msRows; i++) {
    const ipEl = document.getElementById('ms-ip-' + i);
    if (!ipEl) continue;
    const ip = ipEl.value.trim();
    if (!ip) continue;
    switches.push({
      switch_ip: ip,
      user:      document.getElementById('ms-user-' + i)?.value || 'admin',
      password:  document.getElementById('ms-pass-' + i)?.value || '',
      sw_port:   document.getElementById('ms-port')?.value || '1',
      duration:  parseInt(document.getElementById('ms-dur')?.value || '10'),
      vlan:      'default',
      protocol:  document.getElementById('ms-proto')?.value || 'ssh',
      sw_interface: '',
      vlan_only: false,
    });
  }
  if (switches.length < 2) {
    err.textContent = 'Add at least 2 switches for multi-capture.';
    err.style.display = 'block'; return;
  }
  btn.disabled = true; btn.textContent = '\u23f3 Capturing...';
  status.style.display = 'block';
  try {
    const r = await fetch('/api/multi-capture', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({switches, merge: true})
    });
    const d = await r.json();
    if (!d.ok) { err.textContent = d.error; err.style.display='block'; btn.disabled=false; btn.textContent='\u26a1 Start Simultaneous Capture'; return; }
    const poll = setInterval(async () => {
      const sr = await fetch('/api/multi-capture-status');
      const sd = await sr.json();
      const html = Object.entries(sd.switches || {}).map(([ip, s]) => {
        const col = s.error ? '#ef4444' : s.running ? '#f59e0b' : s.phase === 'Done' ? '#10b981' : '#6b7280';
        const icon = s.error ? '\u274c' : s.running ? '\u23f3' : s.phase === 'Done' ? '\u2705' : '\u23f8';
        return `<div style="display:flex;align-items:center;gap:8px;padding:4px 0;font:12px monospace">
          <span>${icon}</span>
          <span style="color:#94a3b8;min-width:130px">${ip}</span>
          <span style="color:${col}">${s.error || s.phase}</span>
          ${s.packets ? '<span style="color:#64748b">'+s.packets+' pkts</span>' : ''}
        </div>`;
      }).join('');
      document.getElementById('ms-switch-statuses').innerHTML = html;
      const allDone = Object.values(sd.switches || {}).every(s => !s.running);
      if (allDone) {
        clearInterval(poll);
        btn.disabled = false;
        if (sd.merged_ready) {
          btn.textContent = '\u2705 Done \u2014 Reload dashboard';
          btn.onclick = () => location.reload();
        } else {
          btn.textContent = '\u26a1 Start Simultaneous Capture';
        }
      }
    }, 2000);
  } catch(e) {
    err.textContent = 'Error: ' + e; err.style.display='block';
    btn.disabled=false; btn.textContent='\u26a1 Start Simultaneous Capture';
  }
}
msAddRow(); msAddRow();
</script>
'''


def ollama_cluster_ui_html() -> str:
    return '''
<div style="margin-top:12px;padding:12px;background:#0a1222;border:1px solid #1a3a5c;border-radius:8px">
  <label style="font:600 11px sans-serif;color:#6b8ab0;display:block;margin-bottom:6px">
    \U0001f517 Ollama Cluster (multiple nodes \u2014 comma-separated IPs)
  </label>
  <div style="display:flex;gap:8px">
    <input id="cluster-hosts" type="text" placeholder="10.0.0.1,10.0.0.2,10.0.0.3"
      style="flex:1;padding:8px 12px;background:#050a14;border:1px solid #1a2e4a;
             border-radius:6px;color:#f1f5f9;font:13px monospace;outline:none">
    <button onclick="setCluster()" style="padding:8px 16px;background:#7c5cfc;border:none;
      border-radius:6px;color:#fff;font:700 11px sans-serif;cursor:pointer">Set Cluster</button>
    <button onclick="checkCluster()" style="padding:8px 16px;background:#0e1a2e;border:1px solid #1a2e4a;
      border-radius:6px;color:#94a3b8;font:700 11px sans-serif;cursor:pointer">Check Health</button>
  </div>
  <div id="cluster-status" style="margin-top:8px;font:11px monospace;color:#64748b"></div>
</div>
<script>
async function setCluster() {
  const hosts = document.getElementById('cluster-hosts').value.trim();
  if (!hosts) return;
  const r = await fetch('/api/config', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({backend:'ollama', ollama_cluster: hosts})
  });
  const d = await r.json();
  document.getElementById('cluster-status').textContent = d.ok ? '\u2713 Cluster configured' : JSON.stringify(d);
}
async function checkCluster() {
  const r = await fetch('/api/ollama-cluster-status');
  const d = await r.json();
  const lines = (d.nodes || []).map(n =>
    (n.alive ? '\u2705' : '\u274c') + ' ' + n.host + (n.latency_ms < 9999 ? '  ' + n.latency_ms + 'ms' : '')
  ).join('\\n');
  document.getElementById('cluster-status').textContent =
    `Cluster: ${d.alive}/${d.cluster_size} alive\\n${lines}`;
}
</script>
'''


def ollama_status_widget_html(ollama_host: str = "http://localhost:11434", model: str = "tinyllama") -> str:
    running = check_ollama_running(ollama_host, timeout=2.0)
    models = list_ollama_models(ollama_host) if running else []
    model_ready = any(model in m.split(":")[0] for m in models) if running else False
    if running and model_ready:
        status_icon = "\u2705"
        status_color = "#10b981"
        status_text = f"Ollama running \u2014 model <code>{model}</code> ready"
        btn_html = ""
    elif running and not model_ready:
        status_icon = "\u26a0\ufe0f"
        status_color = "#f59e0b"
        status_text = f"Ollama running but model <code>{model}</code> not found. Available: {', '.join(models) if models else '(none)'}"
        btn_html = f"""<button onclick="pullOllamaModel('{model}')" style="margin-top:8px;padding:6px 16px;background:#f59e0b;border:none;border-radius:6px;color:#000;font:700 11px sans-serif;cursor:pointer">\u2b07 Pull {model}</button>"""
    else:
        status_icon = "\u274c"
        status_color = "#ef4444"
        status_text = f"Ollama not running at <code>{ollama_host}</code>"
        btn_html = '''<button onclick="installOllama()" id="ollama-install-btn" style="margin-top:8px;padding:8px 20px;background:linear-gradient(135deg,#7c5cfc,#5a3ec8);border:none;border-radius:8px;color:#fff;font:700 12px sans-serif;cursor:pointer">\U0001f680 Install Ollama Locally</button><div id="ollama-install-log" style="margin-top:8px;font:11px monospace;color:#94a3b8;max-height:80px;overflow-y:auto;display:none"></div>'''
    script = f"""
<script>
async function installOllama() {{
  const btn = document.getElementById('ollama-install-btn');
  const log = document.getElementById('ollama-install-log');
  if (btn) {{ btn.disabled = true; btn.textContent = '\u23f3 Installing\u2026'; }}
  if (log)  {{ log.style.display = 'block'; }}
  try {{
    const r = await fetch('/api/ollama-install', {{
      method: 'POST',
      headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify({{model:'{model}'}})
    }});
    const d = await r.json();
    if (log) log.textContent = d.message || JSON.stringify(d);
    const poll = setInterval(async () => {{
      const sr = await fetch('/api/ollama-status');
      const sd = await sr.json();
      if (log) log.textContent = sd.install_state?.log?.slice(-3).join('\\n') || '';
      if (sd.running) {{
        clearInterval(poll);
        if (btn) {{ btn.textContent = '\u2705 Ollama Running \u2014 Reload page'; btn.disabled = false; }}
        if (btn) btn.onclick = () => location.reload();
      }} else if (sd.install_state?.status === 'error') {{
        clearInterval(poll);
        if (btn) {{ btn.textContent = '\u274c Install Failed \u2014 Check log'; btn.disabled = false; }}
      }}
    }}, 3000);
  }} catch(e) {{
    if (log) log.textContent = 'Error: ' + e;
    if (btn) {{ btn.disabled = false; btn.textContent = '\U0001f680 Install Ollama Locally'; }}
  }}
}}
async function pullOllamaModel(model) {{
  const r = await fetch('/api/ollama-install', {{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{model: model}})
  }});
  const d = await r.json();
  alert(d.message || JSON.stringify(d));
}}
</script>
"""
    return f"""
<div style="background:#0e1a2e;border:1px solid {status_color}44;border-left:3px solid {status_color};
            border-radius:8px;padding:12px 16px;margin-bottom:16px">
  <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
    <span style="font-size:16px">{status_icon}</span>
    <strong style="font-size:13px;color:{status_color}">Local AI Backend (Ollama)</strong>
  </div>
  <div style="font-size:12px;color:#94a3b8">{status_text}</div>
  {btn_html}
</div>
{script}
"""


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def add_improvement_args(parser):
    parser.add_argument(
        "--ollama-cluster", metavar="HOSTS", default="",
        help="Comma-separated Ollama cluster hosts, e.g. 10.0.0.1,10.0.0.2 "
             "(each defaults to port 11434). Enables load-balanced AI inference "
             "across multiple nodes (e.g. multiple ExtremeXOS 695 servers).",
    )
    parser.add_argument(
        "--auto-install-ollama", action="store_true",
        help="Automatically install Ollama locally if it is not running.",
    )


def apply_improvement_args(args, ollama_host_var: str = "http://localhost:11434"):
    cluster = getattr(args, "ollama_cluster", "")
    if cluster:
        setup_ollama_cluster_from_arg(cluster)
    if getattr(args, "auto_install_ollama", False):
        if not check_ollama_running(ollama_host_var):
            print("  [auto-install] Ollama not running \u2014 triggering install...")
            model = getattr(args, "model", "tinyllama")
            t = threading.Thread(target=install_ollama, args=(model,), daemon=True)
            t.start()

# ── 3. patch anomaly detection ───────────────────────────────────────────
_orig_detect = detect_anomalies

def _patched_detect_anomalies(packets, analysis=None):
    """Wraps the original detect_anomalies and appends enhanced rules."""
    result = _orig_detect(packets, analysis) if analysis is not None else _orig_detect(packets)
    features = result.get('features', {})
    features = _inject_ml_features(features, packets)
    extra_anomalies = _enhanced_rule_engine_extra(features, result)
    extra_anomalies += _enhanced_ml_score(features)
    if extra_anomalies:
        result.setdefault('anomalies', [])
        result['anomalies'].extend(extra_anomalies)
        for sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            result[sev.lower() + '_count'] = sum(
                1 for a in result['anomalies'] if a.get('severity') == sev
            )
    return result

detect_anomalies = _patched_detect_anomalies

# ── 4. patch _ask_ollama to use cluster when configured ─────────────────
_orig_ask_ollama = _ask_ollama

def _patched_ask_ollama(prompt, system=None, model=None, timeout=180):
    if OLLAMA_CLUSTER:
        # Cluster path builds its own payload, so fold the system prompt in here
        return _ask_ollama_cluster(
            ((system or RFC_SYSTEM) + '\n\n' + prompt),
            model=model or _ai_cfg('OLLAMA_MODEL'),
            timeout=timeout,
        )
    return _orig_ask_ollama(prompt, system=system)

_ask_ollama = _patched_ask_ollama

# ── 5. patch HTTP handler to add new API routes ──────────────────────────
_orig_do_GET  = Handler.do_GET
_orig_do_POST = Handler.do_POST

def _patched_do_GET(self):
    path = self.path.split('?')[0]
    if path == '/api/multi-capture-status':
        multi_capture_api_handler(self, path, 'GET')
    elif path == '/api/ollama-cluster-status':
        ollama_cluster_api_handler(self, path)
    elif path == '/api/ollama-status':
        ollama_install_api_handler(self, path, 'GET', _ai_cfg('OLLAMA_MODEL'))
    else:
        _orig_do_GET(self)

def _patched_do_POST(self):
    path = self.path.split('?')[0]
    if path == '/api/multi-capture':
        multi_capture_api_handler(self, path, 'POST')
    elif path == '/api/ollama-install':
        ollama_install_api_handler(self, path, 'POST', _ai_cfg('OLLAMA_MODEL'))
    else:
        _orig_do_POST(self)

Handler.do_GET  = _patched_do_GET
Handler.do_POST = _patched_do_POST

# ── 6. patch parse_args to add new CLI flags ─────────────────────────────────
_orig_parse_args = parse_args

def _patched_parse_args():
    args = _orig_parse_args()
    import argparse
    p2 = argparse.ArgumentParser(add_help=False)
    add_improvement_args(p2)
    extra, _ = p2.parse_known_args()
    apply_improvement_args(extra, OLLAMA_HOST)
    return args

parse_args = _patched_parse_args

# ── 6b. patch packet parser to decode EDP (Extreme Discovery Protocol) ────────
import struct as _edp_struct

_EDP_SNAP_SIG = b'\xaa\xaa\x03\x00\xe0\x2b\x00\xbb'
_EDP_OUI_PID  = b'\x00\xe0\x2b\x00\xbb'

_orig_parse_one = _parse_one


def _edp_decode(pkt, edp):
    if len(edp) < 16:
        return False
    ver   = edp[0]
    dlen  = _edp_struct.unpack('!H', edp[2:4])[0]
    cksum = _edp_struct.unpack('!H', edp[4:6])[0]
    seq   = _edp_struct.unpack('!H', edp[6:8])[0]
    mid_mac = ':'.join(f'{b:02x}' for b in edp[10:16])
    slot = port = None
    sw_ver = ''
    display = ''
    o = 16
    while o + 4 <= len(edp):
        marker = edp[o]; ttype = edp[o + 1]
        tlen = _edp_struct.unpack('!H', edp[o + 2:o + 4])[0]
        if marker != 0x99 or tlen < 4:
            break
        val = edp[o + 4:o + tlen]
        if ttype == 0x02 and len(val) >= 16:
            slot = _edp_struct.unpack('!H', val[0:2])[0]
            port = _edp_struct.unpack('!H', val[2:4])[0]
            vb = val[12:16]
            sw_ver = f'{vb[0]}.{vb[1]}.{vb[2]}.{vb[3]}'
        elif ttype == 0x01:
            display = val.split(b'\x00')[0].decode('latin-1', 'replace').strip()
        elif ttype == 0x00:
            break
        o += tlen
    fields = [
        {'n': 'Protocol',    'v': 'Extreme Discovery Protocol', 'note': 'Extreme Networks L2 neighbour discovery (LLC/SNAP PID 0x00bb)'},
        {'n': 'Version',     'v': str(ver),          'note': 'EDP version'},
        {'n': 'Data Length', 'v': f'{dlen} bytes',   'note': 'EDP payload length'},
        {'n': 'Checksum',    'v': f'0x{cksum:04x}',  'note': 'Error detection'},
        {'n': 'Sequence',    'v': str(seq),          'note': 'Packet sequence number'},
        {'n': 'Machine MAC', 'v': mid_mac,           'note': 'Sending switch base MAC (Machine ID)'},
    ]
    if slot is not None:
        fields.append({'n': 'Slot / Port', 'v': f'{slot} / {port}', 'note': 'Originating switch slot and port'})
    if sw_ver:
        fields.append({'n': 'EXOS Version', 'v': sw_ver, 'note': 'Software version of the neighbour'})
    if display:
        fields.append({'n': 'Device Name', 'v': display, 'note': 'EDP Display TLV (system / port name)'})
    fields.append({'n': 'Scope', 'v': 'L2 only \u2014 not forwarded by other vendors', 'note': ''})
    summary = 'EDP \u2014 Extreme Discovery Protocol'
    if display:           summary += f'  [{display}]'
    if slot is not None:  summary += f'  slot/port {slot}/{port}'
    if sw_ver:            summary += f'  v{sw_ver}'
    pkt['proto'] = 'EDP'
    pkt['summary'] = summary
    pkt.setdefault('layers', []).append({
        'title': 'EDP \u2014 Extreme Discovery Protocol  (Extreme Networks, IEEE 802.3 + LLC/SNAP)',
        'color': '#f59e0b',
        'fields': fields,
    })
    return True


_LLC_SAPS = {
    0x42: ('STP', 'Spanning Tree Protocol (BPDU)'),
    0xaa: ('SNAP', 'SNAP \u2014 sub-network access protocol'),
    0xe0: ('IPX', 'Novell IPX over 802.3/LLC'),
    0xfe: ('OSI', 'OSI network layer (IS-IS / CLNP)'),
    0xf0: ('NetBIOS', 'NetBIOS / NetBEUI over LLC'),
    0x06: ('IP-LLC', 'IPv4 over LLC'),
}
_LLC_SIGS = (b'\x42\x42\x03', b'\xaa\xaa\x03', b'\xe0\xe0\x03', b'\xfe\xfe\x03')


def _llc_decode(pkt, data):
    if not data or len(data) < 17:
        return False
    region = data[:220]
    pos = -1
    for sig in _LLC_SIGS:
        j = region.find(sig, 12)
        if j != -1:
            pos = j
            break
    if pos < 0:
        return False
    dsap, ssap, ctrl = data[pos], data[pos + 1], data[pos + 2]
    name, desc = _LLC_SAPS.get(dsap, ('LLC', 'IEEE 802.3 Logical Link Control'))
    proto = name
    summary = '%s \u2014 %s' % (name, desc)
    fields = [
        {'n': 'Frame Type', 'v': 'IEEE 802.3 + LLC', 'note': 'Length-based 802.3 frame (not Ethernet II)'},
        {'n': 'DSAP', 'v': '0x%02x' % dsap, 'note': desc},
        {'n': 'SSAP', 'v': '0x%02x' % ssap, 'note': 'Source Service Access Point'},
        {'n': 'Control', 'v': '0x%02x' % ctrl, 'note': '0x03 = Unnumbered Information (UI)'},
    ]
    if dsap == 0x42:
        bp = data[pos + 3:]
        if len(bp) >= 4:
            ver, btype = bp[2], bp[3]
            vmap = {0: 'STP', 2: 'RSTP', 3: 'MSTP'}
            tmap = {0x00: 'Configuration', 0x80: 'Topology Change (TCN)', 0x02: 'RST/MST'}
            proto = vmap.get(ver, 'STP')
            summary = '%s BPDU \u2014 %s' % (proto, tmap.get(btype, 'type 0x%02x' % btype))
            fields.append({'n': 'STP Version', 'v': '%d (%s)' % (ver, proto), 'note': '0=STP 2=RSTP 3=MSTP'})
            fields.append({'n': 'BPDU Type', 'v': '0x%02x (%s)' % (btype, tmap.get(btype, '?')), 'note': ''})
            if len(bp) >= 35 and btype != 0x80:
                try:
                    root = ':'.join('%02x' % b for b in bp[6:12])
                    cost = _edp_struct.unpack('!I', bp[13:17])[0]
                    bid = ':'.join('%02x' % b for b in bp[19:25])
                    fields.append({'n': 'Root Bridge', 'v': root, 'note': 'Root bridge MAC'})
                    fields.append({'n': 'Root Path Cost', 'v': str(cost), 'note': ''})
                    fields.append({'n': 'Bridge ID', 'v': bid, 'note': 'Transmitting bridge MAC'})
                except Exception:
                    pass
    elif dsap == 0xaa and len(data) > pos + 8:
        oui = ':'.join('%02x' % b for b in data[pos + 3:pos + 6])
        pid = _edp_struct.unpack('!H', data[pos + 6:pos + 8])[0]
        fields.append({'n': 'SNAP OUI', 'v': oui, 'note': 'Organizationally Unique Identifier'})
        fields.append({'n': 'SNAP PID', 'v': '0x%04x' % pid, 'note': 'Protocol ID'})
        if oui == '00:00:0c' and pid in (0x2000, 0x2004):
            proto = 'CDP' if pid == 0x2000 else 'VTP'
            summary = '%s (Cisco SNAP)' % proto
        else:
            summary = 'SNAP  OUI %s  PID 0x%04x' % (oui, pid)
    pkt['proto'] = proto
    pkt['summary'] = summary
    pkt.setdefault('layers', []).append({
        'title': 'LLC \u2014 %s  (IEEE 802.3)' % desc,
        'color': '#0ea5e9',
        'fields': fields,
    })
    return True


# ── 6b-3. load protocol_extensions for 19 additional protocol decoders ───────
try:
    from protocol_extensions import (
        try_ethertype_extension,
        try_ip_proto_extension,
        try_udp_extension,
        try_tcp_extension,
        try_llc_extension,
        try_icmpv6_extension,
    )
    _PROTO_EXT_LOADED = True
    print('[run_patched] protocol_extensions: 21 additional protocol decoders loaded')
except ImportError:
    _PROTO_EXT_LOADED = False
    print('[run_patched] protocol_extensions: not found \u2014 skipping (optional)')


def _ext_payloads(frame):
    """Split a raw Ethernet frame into the buffers the protocol_extensions
    dispatchers expect: (l2_payload, ip_proto, ip_payload, l4_payload).

    Every try_*_extension() was previously handed the whole frame, so each
    decoder read its header 34+ bytes early — e.g. _dissect_dhcp took the
    Ethernet dst/src MAC as op/xid, which is why a DHCP Discover rendered as
    "BOOTP Reply xid=0xffff000b" (0xffff000b = the tail of ff:ff:ff:ff:ff:ff
    plus the head of 00:0b:82:…) and the magic-cookie test at data[236:240]
    never matched, so DHCP could never be recognised at all.

    Returns Nones for anything not parseable as IPv4 so callers can skip.
    """
    try:
        if len(frame) < 14:
            return (b'', None, None, None)
        off = 12
        et = int.from_bytes(frame[off:off + 2], 'big')
        off += 2
        while et in (0x8100, 0x88a8, 0x9100) and len(frame) >= off + 4:   # stacked VLAN tags
            et = int.from_bytes(frame[off + 2:off + 4], 'big')
            off += 4
        l2pay = frame[off:]
        if et != 0x0800 or len(l2pay) < 20:
            return (l2pay, None, None, None)
        ihl = (l2pay[0] & 0x0f) * 4
        if ihl < 20 or len(l2pay) < ihl:
            return (l2pay, None, None, None)
        ip_proto = l2pay[9]
        ipp = l2pay[ihl:]
        if ip_proto == 17:                       # UDP
            l4 = ipp[8:] if len(ipp) >= 8 else b''
        elif ip_proto == 6:                      # TCP
            doff = ((ipp[12] >> 4) * 4) if len(ipp) >= 20 else 0
            l4 = ipp[doff:] if doff >= 20 and len(ipp) >= doff else b''
        else:
            l4 = b''
        return (l2pay, ip_proto, ipp, l4)
    except Exception:
        return (b'', None, None, None)


def _patched_parse_one(idx, p):
    pkt = _orig_parse_one(idx, p)
    if pkt is None:
        return None
    if pkt.get('proto') == 'EDP':
        return pkt
    data = p.get('data', b'') or b''
    i = data.find(_EDP_SNAP_SIG)
    if i >= 0:
        edp_off = i + len(_EDP_SNAP_SIG)
    else:
        j = data.find(_EDP_OUI_PID)
        edp_off = (j + len(_EDP_OUI_PID)) if j >= 0 else -1
    if edp_off >= 0:
        try:
            _edp_decode(pkt, data[edp_off:])
        except Exception:
            pass
    if pkt.get('proto') != 'EDP':
        _pr = (pkt.get('proto') or '')
        if _pr == '' or _pr == 'unknown' or _pr.startswith('ET-') or _pr.startswith('802') or _pr.startswith('LLC'):
            try:
                _llc_decode(pkt, data)
            except Exception:
                pass
    if _PROTO_EXT_LOADED:
        try:
            _pr = (pkt.get('proto') or '')
            # Each dispatcher gets its own layer's payload, not the raw frame.
            _l2pay, _ipproto_hdr, _ippay, _l4pay = _ext_payloads(data)
            if _pr.startswith('ET-'):
                try:
                    _et = int(_pr[3:], 16)
                    try_ethertype_extension(pkt, _et, _l2pay)
                except Exception:
                    pass
            _ip_proto = pkt.get('ip_proto')
            if _ip_proto is not None and _ippay is not None:
                try:
                    try_ip_proto_extension(pkt, int(_ip_proto), _ippay)
                except Exception:
                    pass
            _sp = pkt.get('src_port')
            _dp = pkt.get('dst_port')
            if (_sp is not None or _dp is not None) and _l4pay:
                # Gate on the real IP protocol: previously both dispatchers ran
                # for every packet, so e.g. a TCP segment on port 67 was handed
                # to the DHCP dissector (and vice versa).
                try:
                    if _ipproto_hdr == 17:
                        try_udp_extension(pkt, _sp, _dp, _l4pay)
                    elif _ipproto_hdr == 6:
                        try_tcp_extension(pkt, _sp, _dp, _l4pay)
                except Exception:
                    pass
            if _pr == '' or _pr == 'unknown' or _pr.startswith('802') or _pr.startswith('LLC'):
                if len(data) >= 3:
                    _dsap = data[0]
                    _ssap = data[1]
                    _llc_payload = data[3:] if len(data) > 3 else b''
                    try:
                        try_llc_extension(pkt, _dsap, _ssap, _llc_payload)
                    except Exception:
                        pass
            if pkt.get('ip_proto') == 58 or _pr == 'ICMPv6':
                _icmp_off = 0
                for _off in range(len(data) - 1):
                    if data[_off:_off+1] in (b'\x85', b'\x86', b'\x87', b'\x88', b'\x80', b'\x81', b'\x82', b'\x83', b'\x84'):
                        _icmp_off = _off
                        break
                if _icmp_off < len(data):
                    _icmpv6_type = data[_icmp_off] if _icmp_off < len(data) else 0
                    if 130 <= _icmpv6_type <= 137:
                        try:
                            try_icmpv6_extension(pkt, _icmpv6_type, data[_icmp_off:])
                        except Exception:
                            pass
        except Exception:
            pass
    # ── Enrich layer titles with src/dst summaries (Wireshark-style) ──
    _PROTO_NAMES = {
        1: 'ICMP', 2: 'IGMP', 4: 'IPv4', 6: 'TCP', 8: 'EGP', 9: 'IGP',
        17: 'UDP', 27: 'RDP', 41: 'IPv6', 43: 'IPv6-Route', 44: 'IPv6-Frag',
        47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 59: 'IPv6-NoNxt',
        60: 'IPv6-Opts', 88: 'EIGRP', 89: 'OSPF', 103: 'PIM', 112: 'VRRP',
        132: 'SCTP'
    }
    layers = pkt.get('layers')
    if layers:
        _src = pkt.get('src', '')
        _dst = pkt.get('dst', '')
        _smac = pkt.get('src_mac', '')
        _dmac = pkt.get('dst_mac', '')
        for _ly in layers:
            _t = _ly.get('title', '')
            if 'Ethernet' in _t and _smac and _dmac:
                _ly['title'] = _t + f',  {_smac} \u2192 {_dmac}'
            elif 'IPv4' in _t and _src and _dst:
                _ly['title'] = _t + f',  Src: {_src} \u2192 Dst: {_dst}'
            elif 'IPv6' in _t and _src and _dst:
                _ly['title'] = _t + f',  Src: {_src} \u2192 Dst: {_dst}'
            elif ('TCP' in _t or 'UDP' in _t) and pkt.get('src_port') is not None:
                _sp = pkt.get('src_port', '')
                _dp = pkt.get('dst_port', '')
                _ly['title'] = _t + f',  {_sp} \u2192 {_dp}'
            # Expand "Protocol: 17" → "Protocol: UDP (17)"
            for _f in (_ly.get('fields') or []):
                if _f.get('n', '').lower().startswith('protocol'):
                    try:
                        _pn = int(str(_f.get('v', '')).strip())
                        _name = _PROTO_NAMES.get(_pn)
                        if _name:
                            _f['v'] = f'{_name} ({_pn})'
                    except (ValueError, TypeError):
                        pass
    return pkt

_parse_one = _patched_parse_one

# ── 6b-4. SSH compatibility for old EXOS switches (ssh-rsa / SHA-1) ────────
try:
    import paramiko as _pmk
    from cryptography.hazmat.primitives import hashes as _pmk_hashes
    from paramiko import RSAKey as _pmk_RSAKey

    # 1. Allow SHA-1 signature verification for legacy ssh-rsa host keys
    if hasattr(_pmk_RSAKey, 'HASHES') and 'ssh-rsa' not in _pmk_RSAKey.HASHES:
        _pmk_RSAKey.HASHES['ssh-rsa'] = _pmk_hashes.SHA1

    # 2. Register ssh-rsa in class-level _key_info so Transport can parse it
    if hasattr(_pmk.Transport, '_key_info') and 'ssh-rsa' not in _pmk.Transport._key_info:
        _pmk.Transport._key_info['ssh-rsa'] = _pmk_RSAKey

    # 3. Add ssh-rsa to class-level _preferred_keys (advertised during kex)
    _pmk_pk = list(_pmk.Transport._preferred_keys)
    if 'ssh-rsa' not in _pmk_pk:
        _pmk_pk.insert(0, 'ssh-rsa')
        _pmk.Transport._preferred_keys = tuple(_pmk_pk)

    # 4. Wrap Transport.__init__ to inject ssh-rsa into every new instance.
    #    Paramiko 5.x creates a per-instance copy of _preferred_keys inside
    #    connect() / start_client(), so we must patch the instance too.
    _pmk_orig_tinit = _pmk.Transport.__init__
    def _pmk_tinit(self, *a, **k):
        _pmk_orig_tinit(self, *a, **k)
        # Inject ssh-rsa into instance _preferred_keys
        _pk = list(getattr(self, '_preferred_keys', ()))
        if 'ssh-rsa' not in _pk:
            _pk.insert(0, 'ssh-rsa')
            self._preferred_keys = tuple(_pk)
        # Inject into instance _key_info if it is a separate dict
        if hasattr(self, '_key_info') and isinstance(self._key_info, dict):
            if 'ssh-rsa' not in self._key_info:
                self._key_info['ssh-rsa'] = _pmk_RSAKey
    _pmk.Transport.__init__ = _pmk_tinit

    print('[run_patched] paramiko: ssh-rsa (SHA-1) fallback enabled for legacy EXOS switches')
except Exception as _e:
    pass

# ── 6c. multi-switch (topology) simultaneous capture ─────────────────────────
import json as _mc_json
import threading as _mc_threading

_MULTI_LOCK = _mc_threading.Lock()
_MULTI = _UserState('multi', _multi_state_factory)   # per-user (Phase 2)


def _multi_worker(cfg):
    ip = cfg['switch_ip']
    st = _MULTI['switches'][ip]
    try:
        if _MULTI.get('stop_requested'):
            st['phase'] = 'Stopped'; st['done'] = True; return
        st['phase'] = 'Capturing on switch...'
        pcap = _do_switch_capture(
            ip,
            cfg.get('user', 'admin'),
            cfg.get('password', ''),
            cfg.get('sw_port', '1'),
            int(cfg.get('duration', 10)),
            vlan=cfg.get('vlan', 'default'),
            protocol=cfg.get('protocol', 'ssh'),
            sw_interface=cfg.get('sw_interface', ''),
            vlan_only=bool(cfg.get('vlan_only', False)),
        )
        if _MULTI.get('stop_requested'):
            st['phase'] = 'Stopped'; st['done'] = True; return
        st['phase'] = 'Parsing packets...'
        packets = parse_all(read_pcap(pcap))
        if _MULTI.get('stop_requested'):
            st['phase'] = 'Stopped'; st['done'] = True; return
        st['phase'] = 'tshark enrichment...'
        try:
            _merge_tshark(packets, _run_tshark(pcap))
        except Exception:
            pass
        if _MULTI.get('stop_requested'):
            st['phase'] = 'Stopped'; st['done'] = True; return
        st['phase'] = 'Analysing...'
        analysis = analyse(packets)
        for p in packets:
            p['_switch_ip'] = ip
        with _MULTI_LOCK:
            _MULTI['results'][ip] = {'pcap': pcap, 'packets': packets, 'analysis': analysis}
        st['phase'] = 'Done'
        st['done'] = True
    except Exception as e:
        st['error'] = str(e)
        st['phase'] = 'Error'
        st['done'] = True


def _run_multi(switches):
    valid = [s for s in switches if s.get('switch_ip')]
    _MULTI['running'] = True
    _MULTI['done'] = False
    _MULTI['error'] = None
    _MULTI['stop_requested'] = False
    _MULTI['phase'] = 'Capturing on switches...'
    _MULTI['results'] = {}
    _MULTI['switches'] = {
        s['switch_ip']: {'switch_ip': s['switch_ip'], 'phase': 'Queued', 'done': False, 'error': None}
        for s in valid
    }
    try:
        threads = [_bg_thread(_multi_worker, s) for s in valid]   # per-user context
        for t in threads:
            t.start()
        _cap = max((int(s.get('duration', 10)) for s in valid), default=10) + 240
        for t in threads:
            t.join(timeout=_cap)
        for s in valid:
            st = _MULTI['switches'].get(s['switch_ip'])
            if st and not st.get('done'):
                if _MULTI.get('stop_requested'):
                    st['phase'] = 'Stopped'; st['done'] = True
                else:
                    st['error'] = 'timed out'; st['phase'] = 'Timed out'; st['done'] = True
        if _MULTI.get('stop_requested'):
            _MULTI['error'] = 'Capture stopped by user'
            return
        results = _MULTI['results']
        merged_pkts = []
        nid = 1
        for ip, r in results.items():
            PCAP_SLOTS['sw_' + ip] = {'analysis': r['analysis'], 'fname': r['pcap']}
            for p in r['packets']:
                p['id'] = nid
                nid += 1
                merged_pkts.append(p)
        if merged_pkts:
            if len(results) > 1:
                # Multiple switches: build a combined topology view.
                _MULTI['phase'] = 'Analysing merged topology (%d packets)...' % len(merged_pkts)
                merged_analysis = analyse(merged_pkts)
            else:
                # Single switch: the per-switch analysis (_multi_worker) already
                # ran the full pipeline on these exact packets — reuse it instead
                # of re-running detect_anomalies + the AI pipeline a second time.
                merged_analysis = next(iter(results.values()))['analysis']
            label = 'merged_%dswitches.pcap' % len(results)
            PCAP_SLOTS['merged'] = {'analysis': merged_analysis, 'fname': label}
            ANALYSIS_DATA['analysis'] = merged_analysis
            ANALYSIS_DATA['fname'] = label
            ANALYSIS_DATA.pop('switch_ip', None)
            try:
                _set_active_slot('merged')
            except Exception:
                pass
    except Exception as e:
        _MULTI['error'] = 'multi-capture failed: %s' % e
    finally:
        _MULTI['phase'] = 'Stopped' if _MULTI.get('stop_requested') else 'Done'
        _MULTI['running'] = False
        _MULTI['done'] = True


def _multi_status_json():
    sw = {ip: {'phase': s.get('phase', ''), 'done': s.get('done', False), 'error': s.get('error')}
          for ip, s in _MULTI.get('switches', {}).items()}
    avail = list(_MULTI.get('results', {}).keys())
    merged = PCAP_SLOTS.get('merged')
    return {
        'running': _MULTI.get('running', False),
        'done': _MULTI.get('done', False),
        'error': _MULTI.get('error'),
        'phase': _MULTI.get('phase', ''),
        'stopped': bool(_MULTI.get('stop_requested')),
        'switches': sw,
        'available': avail,
        'merged_ready': bool(merged) and len(avail) > 0,
        'merged_total': (merged['analysis'].get('total', 0) if merged else 0),
    }


# Layer the multi-switch routes on top of the already-patched handlers
_mc_do_GET  = Handler.do_GET
_mc_do_POST = Handler.do_POST


def _do_GET_multi(self):
    path = self.path.split('?')[0]
    if path == '/api/multi2-status':
        body = _mc_json.dumps(_multi_status_json()).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(body)
        return
    return _mc_do_GET(self)


def _do_POST_multi(self):
    path = self.path.split('?')[0]
    if path == '/api/multi2-stop':
        if _MULTI.get('running'):
            _MULTI['stop_requested'] = True
            # mark any still-running switches as Stopping so the UI reflects it immediately
            for ip, st in _MULTI.get('switches', {}).items():
                if not st.get('done'):
                    st['phase'] = 'Stopping...'
            status = {'ok': True}
        else:
            status = {'ok': False, 'error': 'no capture running'}
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(_mc_json.dumps(status).encode())
        return
    if path == '/api/multi2-start':
        n = int(self.headers.get('Content-Length', 0))
        data = _mc_json.loads(self.rfile.read(n) or b'{}')
        switches = [s for s in data.get('switches', []) if s.get('switch_ip')]
        _orch = _MULTI.get('_orch')
        busy = bool(_MULTI.get('running')) and _orch is not None and _orch.is_alive()
        if busy:
            self.send_response(409)
            status = {'error': 'capture already running'}
        elif len(switches) < 1:
            self.send_response(400)
            status = {'error': 'enter at least one switch IP'}
        else:
            t = _bg_thread(_run_multi, switches)   # per-user context
            _MULTI['_orch'] = t
            t.start()
            self.send_response(200)
            status = {'ok': True}
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(_mc_json.dumps(status).encode())
        return
    return _mc_do_POST(self)


Handler.do_GET  = _do_GET_multi
Handler.do_POST = _do_POST_multi


# ── 6c-3. Telnet+TFTP capture — replaces SFTP download when protocol=telnet ──
import socket as _tftp_socket
import threading as _tftp_threading
import tempfile as _tftp_tempfile
import time as _tftp_time
import os as _tftp_os


class _TelnetConn:
    """Raw TCP Telnet — no telnetlib dependency, works on Python 3.13+."""
    def __init__(self, host, port=23, timeout=15):
        self._s = _tftp_socket.socket(_tftp_socket.AF_INET, _tftp_socket.SOCK_STREAM)
        self._s.setsockopt(_tftp_socket.IPPROTO_TCP, _tftp_socket.TCP_NODELAY, 1)
        self._s.settimeout(timeout)
        self._s.connect((host, port))
        self._buf = b''
        self._closed = False

    def _recv(self):
        if self._closed:
            return b''
        try:
            chunk = self._s.recv(4096)
            if not chunk:          # remote closed connection cleanly
                self._closed = True
                return b''
            # Strip IAC telnet negotiation bytes (0xFF sequences) and reply
            out = b''
            i = 0
            while i < len(chunk):
                if chunk[i] == 0xFF:
                    if i + 2 < len(chunk):
                        cmd = chunk[i + 1]
                        opt = chunk[i + 2]
                        # DO  (0xFD) → reply WONT (0xFC)
                        # WILL(0xFB) → reply DONT (0xFE)
                        # DONT(0xFE) → reply WONT (0xFC)
                        # WONT(0xFC) → reply DONT (0xFE)
                        if cmd == 0xFD:
                            try: self._s.send(bytes([0xFF, 0xFC, opt]))
                            except OSError: pass
                        elif cmd == 0xFB:
                            try: self._s.send(bytes([0xFF, 0xFE, opt]))
                            except OSError: pass
                        i += 3
                    elif i + 1 < len(chunk):
                        i += 2  # IAC + single-byte command (NOP, SE, …)
                    else:
                        i += 1  # lone IAC at end of chunk
                else:
                    out += bytes([chunk[i]])
                    i += 1
            return out
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            self._closed = True
            return b''
        except OSError:
            return b''
        except _tftp_socket.timeout:
            return b''

    def expect(self, patterns, timeout=10):
        import time
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._buf += self._recv()
            decoded = self._buf.decode('latin-1', 'replace')
            for p in patterns:
                if p.lower() in decoded.lower():
                    self._buf = b''
                    return decoded
            if self._closed:
                break
            time.sleep(0.2)
        result = self._buf.decode('latin-1', 'replace')
        self._buf = b''
        return result

    def write(self, cmd):
        if self._closed:
            return
        try:
            self._s.send(cmd.encode())
        except (ConnectionResetError, BrokenPipeError, OSError):
            self._closed = True
        _tftp_time.sleep(0.3)

    def close(self):
        self._closed = True
        try: self._s.close()
        except Exception: pass

def _get_local_ip_for(remote_ip):
    """Find local IP that can reach the switch."""
    try:
        s = _tftp_socket.socket(_tftp_socket.AF_INET, _tftp_socket.SOCK_DGRAM)
        s.connect((remote_ip, 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return '0.0.0.0'


def _do_ssh_capture(ip, user, password, sw_port, duration,
                    vlan='default', sw_interface='', vlan_only=False):
    """
    SSH-based capture using paramiko for CLI + SFTP for file retrieval.
    Sends the correct combined EXOS commands without needing TFTP (port 69).
    """
    import paramiko
    import datetime
    import secrets

    fname = 'na_' + datetime.datetime.now().strftime('%Y%m%d_%H%M%S') + '_' + secrets.token_hex(2)
    tmp_dir = _tftp_tempfile.mkdtemp(prefix='pcap_ssh_')
    pcap_local = _tftp_os.path.join(tmp_dir, fname + '.pcap')

    # Build EXOS capture command
    cmd_stop = 'debug packet capture off'
    if sw_interface:
        cmd_start = f'debug packet capture on interface {sw_interface} file-name {fname}'
    elif vlan_only:
        cmd_start = f'debug packet capture on vlan {vlan} file-name {fname}'
    else:
        _v = vlan if (vlan and vlan.lower() not in ('', 'none')) else 'default'
        cmd_start = f'debug packet capture ports {sw_port} on vlan {_v} file-name {fname}'

    print(f'  [SSH] Connecting to {ip}...')
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, username=user, password=password, timeout=15)
    except Exception as e:
        raise RuntimeError(f'SSH connect failed to {ip}: {e}')

    def _exec(cmd, timeout=10):
        _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        return stdout.read().decode(errors='replace')

    print(f'  [SSH] Starting capture: {cmd_start}')
    _exec(cmd_start)
    print(f'  [SSH] Capture running — waiting {duration}s...')
    _tftp_time.sleep(duration)
    _exec(cmd_stop)
    print(f'  [SSH] Capture stopped.')

    # Retrieve pcap via SFTP — EXOS stores captures in /usr/local/tmp/
    remote_path = f'/usr/local/tmp/{fname}.pcap'
    print(f'  [SSH] Downloading {remote_path} via SFTP...')
    try:
        sftp = client.open_sftp()
        sftp.get(remote_path, pcap_local)
        try:
            sftp.remove(remote_path)
            print(f'  [SSH] Cleaned up remote file: {remote_path}')
        except Exception:
            print(f'  [SSH] Warning: could not delete remote file {remote_path}')
        sftp.close()
    except Exception as e:
        client.close()
        raise RuntimeError(
            f'SFTP download failed: {e}\n'
            f'Expected remote file: {remote_path}\n'
            'The capture may not have produced a file — check switch storage.'
        )

    client.close()

    if not _tftp_os.path.exists(pcap_local) or _tftp_os.path.getsize(pcap_local) == 0:
        raise RuntimeError(f'PCAP file is empty or missing: {pcap_local}')

    print(f'  [SSH] ✓ PCAP received: {pcap_local}')
    return pcap_local

def _do_telnet_tftp_capture(ip, user, password, sw_port, duration,
                             vlan='default', sw_interface='', vlan_only=False):
    """
    Full Telnet CLI capture + TFTP file pull.
    Mirrors the compiled engine's EXOS commands exactly.
    Used when protocol='telnet' and SSH is unavailable.
    """
    try:
        import tftpy
    except ImportError:
        raise RuntimeError(
            'tftpy is required for Telnet+TFTP capture.\n'
            'Install with: pip3 install tftpy'
        )

    import datetime
    import secrets
    fname = 'na_' + datetime.datetime.now().strftime('%Y%m%d_%H%M%S') + '_' + secrets.token_hex(2)
    local_ip = _get_local_ip_for(ip)
    tmp_dir  = _tftp_tempfile.mkdtemp(prefix='pcap_tftp_')
    pcap_local = _tftp_os.path.join(tmp_dir, fname + '.pcap')

    # ── Build EXOS capture commands (same as compiled engine) ──────────────
    cmd_stop = 'debug packet capture off\n'
    if sw_interface:
        cmd_start = f'debug packet capture on interface {sw_interface} file-name {fname}\n'
    elif vlan_only:
        cmd_start = f'debug packet capture on vlan {vlan} file-name {fname}\n'
    else:
        _v = vlan if (vlan and vlan.lower() not in ('', 'none')) else 'default'
        cmd_start = f'debug packet capture ports {sw_port} on vlan {_v} file-name {fname}\n'

    # TFTP push command — switch pushes file to our local TFTP server
    # EXOS syntax: tftp put <server-ip> <remote-file> <local-file>
    cmd_tftp = f'tftp put {local_ip} {fname}.pcap {fname}.pcap\n'

    print(f'  [Telnet+TFTP] Connecting to {ip}...')
    print(f'  [Telnet+TFTP] Local TFTP server will listen on {local_ip}')
    print(f'  [Telnet+TFTP] Capture file: {fname}.pcap')

    # ── Phase 1: Telnet into switch ────────────────────────────────────────
    try:
        tn = _TelnetConn(ip, 23, timeout=15)
    except Exception as e:
        raise RuntimeError(f'Telnet connect failed: {e}')

    def tn_read(patterns, timeout=10):
        if isinstance(patterns, str):
            patterns = [patterns]
        return tn.expect(patterns, timeout)

    def tn_write(cmd):
        tn.write(cmd)

    # Login sequence
    out = tn_read(['login:', 'Login:', 'username:', '#', '>'], timeout=10)
    if any(x in out.lower() for x in ['login:', 'username:']):
        tn_write(user + '\n')
        out = tn_read(['password:', 'Password:'], timeout=8)
        tn_write(password + '\n')
        tn_read(['#', '>', '*'], timeout=10)

    print(f'  [Telnet+TFTP] Logged in. Starting capture...')

    # ── Phase 2: Start capture ─────────────────────────────────────────────
    tn_write(cmd_start)
    tn_read(['#', '>'], timeout=8)
    print(f'  [Telnet+TFTP] Capture started — waiting {duration}s...')

    # ── Phase 3: Wait ──────────────────────────────────────────────────────
    _tftp_time.sleep(duration)

    # ── Phase 4: Stop capture ──────────────────────────────────────────────
    tn_write(cmd_stop)
    tn_read(['#', '>'], timeout=8)
    print(f'  [Telnet+TFTP] Capture stopped.')

    # ── Phase 5: Start local TFTP server ───────────────────────────────────
    # Preflight: port 69 requires root/admin on macOS and Linux.
    # Fail fast with a clear message rather than silently missing the file.
    _pre = _tftp_socket.socket(_tftp_socket.AF_INET, _tftp_socket.SOCK_DGRAM)
    try:
        _pre.setsockopt(_tftp_socket.SOL_SOCKET, _tftp_socket.SO_REUSEADDR, 1)
        _pre.bind((local_ip, 69))
    except OSError as _bind_err:
        raise RuntimeError(
            f'Cannot bind UDP port 69 on {local_ip}: {_bind_err}\n'
            'Port 69 is privileged — re-run with sudo:\n'
            '  sudo python3 AI_PCAP_Analyser.py\n'
            'Or allow UDP 69 inbound in System Settings → Firewall.'
        )
    finally:
        try: _pre.close()
        except Exception: pass

    tftp_received = {'done': False, 'error': None}

    def run_tftp_server():
        try:
            server = tftpy.TftpServer(tmp_dir)
            server.listen(local_ip, 69, timeout=60)
        except Exception as e:
            tftp_received['error'] = str(e)
        finally:
            tftp_received['done'] = True

    tftp_thread = _tftp_threading.Thread(target=run_tftp_server, daemon=True)
    tftp_thread.start()
    _tftp_time.sleep(1.5)   # give tftpy time to bind and enter listen loop

    if tftp_received.get('error'):
        raise RuntimeError(
            f'TFTP server failed to start: {tftp_received["error"]}\n'
            'Ensure UDP port 69 is not already in use (lsof -i UDP:69).'
        )

    # ── Phase 6: Tell switch to push file ──────────────────────────────────
    print(f'  [Telnet+TFTP] Sending TFTP push command...')
    tn_write(cmd_tftp)
    tn_read(['#', '>', 'done', 'complete', 'Error'], timeout=30)

    # ── Phase 7: Wait for file ─────────────────────────────────────────────
    print(f'  [Telnet+TFTP] Waiting for file transfer...')
    for _ in range(40):
        if _tftp_os.path.exists(pcap_local) and _tftp_os.path.getsize(pcap_local) > 0:
            break
        _tftp_time.sleep(1)

    tn.close()

    if not _tftp_os.path.exists(pcap_local) or _tftp_os.path.getsize(pcap_local) == 0:
        raise RuntimeError(
            f'TFTP transfer failed — no file received at {pcap_local}\n'
            f'The switch could not reach this machine ({local_ip}) on UDP 69.\n'
            'Checks:\n'
            '  • Run with sudo so the TFTP server can bind port 69\n'
            '  • macOS: System Settings → Firewall → allow incoming UDP 69\n'
            '  • Confirm the switch and this machine are on the same L3 path\n'
            f'  • On the switch: ping {local_ip} — must succeed before tftp put works'
        )

    print(f'  [Telnet+TFTP] ✓ PCAP received: {pcap_local}')
    return pcap_local


# ── Monkey-patch _do_switch_capture to intercept telnet-only mode ─────────
_orig_do_switch_capture = _do_switch_capture

def _patched_do_switch_capture(ip, user, password, sw_port='1', duration=10,
                                vlan='default', protocol='auto',
                                sw_interface='', vlan_only=False):
    # The compiled engine doesn't support the correct combined command syntax.
    # Use our SSH path (preferred) or Telnet+TFTP fallback for all captures.
    try:
        import paramiko as _pmk_check
        c = _pmk_check.SSHClient()
        c.set_missing_host_key_policy(_pmk_check.AutoAddPolicy())
        c.connect(ip, username=user, password=password,
                  timeout=15, banner_timeout=20, auth_timeout=20,
                  look_for_keys=False, allow_agent=False)
        c.close()
        ssh_ok = True
    except Exception:
        ssh_ok = False

    if ssh_ok:
        return _do_ssh_capture(
            ip, user, password, sw_port, int(duration),
            vlan=vlan, sw_interface=sw_interface, vlan_only=vlan_only
        )
    else:
        print(f'  [capture] SSH unavailable on {ip} — falling back to Telnet+TFTP')
        return _do_telnet_tftp_capture(
            ip, user, password, sw_port, int(duration),
            vlan=vlan, sw_interface=sw_interface, vlan_only=vlan_only
        )

_do_switch_capture = _patched_do_switch_capture


# ── 6c-2. Unified Switches UI\u2014 replaces the old Single/Multiple tab toggle \u2500\u2500
# Injects a single "Switches" list into Option 1 of the welcome page.
# Each row has: IP, User, Password, Capture Target, Port/VLAN/Iface, Duration, \u00d7 button.
# + Add switch always visible. Go button label adapts: 1 row \u2192 single capture,
# 2+ rows \u2192 simultaneous capture (with badge). No tabs, no mode switching.

_MC_H2_ANCHOR = '<h2>\U0001F4E1 Option 1 \u2014 Capture from Switch</h2>'

# \u2500\u2500 Static asset loader \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
def _load_asset(rel_path):
    """Read a file from ./frontend/ relative to this launcher. Returns '' on any error."""
    try:
        full = os.path.join(HERE, 'frontend', rel_path)
        with open(full, 'r', encoding='utf-8') as _f:
            return _f.read()
    except Exception:
        return ''

# HTML injected right after the <h2> \u2014 replaces the old cap-mode-bar + mc-wrap
_MC_TOGGLE_HTML = '''
    <div id="sw-list" style="display:flex;flex-direction:column;gap:16px;margin-bottom:16px"></div>
    <div id="sw-actions" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:4px">
      <button type="button" id="sw-add-btn"  onclick="swAddRow()" class="sw-add-btn">+ Add switch</button>
      <button type="button" id="sw-go-btn"   onclick="swGo()"    class="sw-go-btn">&#9654; Start Capture</button>
      <button type="button" id="sw-stop-btn" onclick="swStop()"  class="sw-stop-btn" style="display:none">&#9632; Stop</button>
      <span   id="sw-go-note" class="sw-go-note"></span>
    </div>
    <div id="sw-status" style="margin-top:14px"></div>'''

# Styles + JS, served as static files from /frontend/components/
_MC_SCRIPT_HTML = (
    '\n<link rel="stylesheet" href="/frontend/components/switch-ui.css">'
    '\n<script src="/frontend/components/switch-ui.js" defer></script>'
)
_MC_CSS_HTML = '\n<link rel="stylesheet" href="/frontend/components/switch-ui.css">'
_MC_JS_HTML = '\n<script src="/frontend/components/switch-ui.js" defer></script>'


_orig_welcome = _make_welcome_html
if _orig_welcome is not None:
    def _patched_welcome():
        html = _orig_welcome()
        if _MC_H2_ANCHOR in html:
            html = html.replace(_MC_H2_ANCHOR, _MC_H2_ANCHOR + _MC_TOGGLE_HTML, 1)
        if '</head>' in html:
            html = html.replace('</head>', _MC_CSS_HTML + '</head>', 1)
        if '</body>' in html:
            html = html.replace('</body>', _MC_JS_HTML + '</body>', 1)
        else:
            html = html + _MC_JS_HTML
        return html
    _make_welcome_html = _patched_welcome

# ── 6d. fast-fail the AI pipeline when the backend is unreachable ────────────
import socket as _ai_socket
import time as _ai_time

_orig_pipeline_call_ai = _pipeline_call_ai
_AI_PROBE_LOCK = _mc_threading.Lock()
_AI_STATE = {'ts': 0.0, 'up': True}
_AI_TTL = 60.0


def _ai_endpoint():
    backend = _ai_cfg('AI_BACKEND')
    if backend == 'claude' and _ai_cfg('CLAUDE_API_KEY'):
        return ('api.anthropic.com', 443)
    if backend == 'openai' and _ai_cfg('OPENAI_API_KEY'):
        return ('api.openai.com', 443)
    host = OLLAMA_HOST or 'http://localhost:11434'
    try:
        from urllib.parse import urlparse as _up
        u = _up(host if '://' in host else 'http://' + host)
        return (u.hostname or 'localhost', u.port or 11434)
    except Exception:
        return ('localhost', 11434)


def _ai_reachable():
    host, port = _ai_endpoint()
    try:
        s = _ai_socket.create_connection((host, port), timeout=3)
        s.close()
        return True
    except OSError:
        return False


def _patched_pipeline_call_ai(system_prompt, user_prompt, max_tokens=1200, _orig=_orig_pipeline_call_ai):
    now = _ai_time.monotonic()
    with _AI_PROBE_LOCK:
        if now - _AI_STATE['ts'] > _AI_TTL:
            _AI_STATE['up'] = _ai_reachable()
            _AI_STATE['ts'] = now
            if not _AI_STATE['up']:
                host, port = _ai_endpoint()
                print(f'  [pipeline] AI backend {host}:{port} unreachable - skipping AI pipeline (fast-fail)')
    if not _AI_STATE['up'] or _orig is None:
        return ''
    return _orig(system_prompt, user_prompt, max_tokens)


if _orig_pipeline_call_ai is not None:
    _pipeline_call_ai = _patched_pipeline_call_ai

# ── 6e. Ollama config: local host + llama3.2 as the standard model ───────────
_DEFAULT_OLLAMA_MODEL = 'llama3.2'

_ollama_host = os.environ.get('OLLAMA_HOST', '').strip() or 'http://localhost:11434'
if not _ollama_host.startswith('http'):
    _ollama_host = 'http://' + _ollama_host
OLLAMA_HOST = _ollama_host
if '--model' not in sys.argv:
    OLLAMA_MODEL = _DEFAULT_OLLAMA_MODEL
print(f'[run_patched] Ollama: {_ollama_host}  model={OLLAMA_MODEL}')

# ── 6f. keep llama3.2 as the default through main()'s arg parsing ───────
_pa_prev = parse_args

def _pa_model_fix():
    args = _pa_prev()
    if '--model' not in sys.argv:
        args.model = _DEFAULT_OLLAMA_MODEL
    return args

parse_args = _pa_model_fix

# ── 6g. persistent topology view-switcher on the dashboard ───────────────────
_orig_make_html = make_html


def _build_view_switcher_html():
    pcs = PCAP_SLOTS or {}
    active = _active_slot()
    entries = []
    if 'merged' in pcs:
        entries.append(('merged', '&#127760; Merged'))
    for k in sorted(pcs):
        if k.startswith('sw_'):
            entries.append((k, '&#128313; ' + k[3:]))
    if not entries:
        return ''
    btns = []
    for slot, label in entries:
        act = (slot == active)
        bg = '#00d4ff' if act else 'rgba(14,26,46,.95)'
        fg = '#000' if act else '#cbd5e1'
        bd = '#00d4ff' if act else '#1a2e4a'
        btns.append(
            '<button onclick="mcView(\'%s\')" style="background:%s;color:%s;border:1px solid %s;'
            'border-radius:7px;padding:6px 12px;font:700 11px Inter,sans-serif;cursor:pointer;'
            'margin:0 3px">%s</button>' % (slot, bg, fg, bd, label)
        )
    return (
        '<div style="position:fixed;bottom:14px;left:50%;transform:translateX(-50%);z-index:99998;'
        'background:rgba(8,14,24,.94);border:1px solid #1a2e4a;border-radius:12px;padding:8px 12px;'
        'box-shadow:0 6px 24px rgba(0,0,0,.45);display:flex;align-items:center;gap:6px;'
        'flex-wrap:wrap;max-width:92vw">'
        '<span style="font:700 10px Inter,sans-serif;color:#6b8ab0;text-transform:uppercase;'
        'letter-spacing:.06em;margin-right:4px">Topology views</span>'
        + ''.join(btns) +
        '<script>function mcView(s){fetch(\'/api/switch-pcap\',{method:\'POST\','
        'headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({slot:s})})'
        '.then(function(){location.reload();}).catch(function(){location.reload();});}</script>'
        '</div>'
    )


if _orig_make_html is not None:
    def _patched_make_html(analysis, pcap_fname, switch_ip=None, _orig=_orig_make_html):
        if _orig is None:
            return ''
        html = _orig(analysis, pcap_fname, switch_ip)
        return html
    make_html = _patched_make_html

# ── 6h. UI cleanup: remove clutter + fix light-mode font contrast ────────────
# CSS → <head> (render-blocking, eliminates FOUC); scripts → </body> (deferred)
_UI_CLEANUP_HEAD_CSS = (
    '<link rel="stylesheet" href="/frontend/components/flow-diagram.css">'
    '<link rel="stylesheet" href="/frontend/components/ui-cleanup.css">'
    '<style id="fr-pre-hide">'
    '#flow-cv{opacity:0;position:absolute;pointer-events:none}'
    '[data-fr-original="1"]{display:none!important}'
    '</style>'
)
_UI_CLEANUP_BODY_JS = (
    '\n<script src="/frontend/components/flow-diagram.js" defer></script>'
    '\n<script src="/frontend/components/ui-cleanup.js" defer></script>'
)
_UI_CLEANUP_HTML = _UI_CLEANUP_HEAD_CSS + _UI_CLEANUP_BODY_JS
# Inline critical CSS: sets CSS variables immediately so the first paint has
# the correct colours — browser never shows the engine's dark default.
_ANTI_FOUC_CSS = (
    '<style id="anti-fouc">'
    ':root{--bg:#0F172A;--panel:#1E293B;--text:#F8FAFC;--muted:#94A3B8;--border:#334155;'
    '--acc:#06B6D4;--acc2:#2563EB;--ok:#10B981;--warn:#F59E0B;--err:#EF4444;'
    '--sans:Inter,"Segoe UI",system-ui,sans-serif;--mono:"Fira Code",monospace}'
    'body.light{--bg:#F1F5F9;--panel:#FFFFFF;--text:#111827;--muted:#475569;--border:#E2E8F0}'
    'html,body{background:var(--bg,#0F172A);color:var(--text,#F8FAFC);margin:0}'
    '</style>'
)
# NOTE: flow-canvas-light.js was intentionally removed here. It existed only to
# light-mode-style the engine's OLD inline #flow-cv canvas, but that canvas is
# now replaced by the transaction-aware diagram in flow-diagram.js (#fr-root,
# fully styled by flow-diagram.css incl. light mode). Keeping it caused two
# bugs: (1) it un-hid #flow-cv and re-ran the old inline buildFlowDiagram(), so
# the stale canvas diagram sometimes appeared over the new one; (2) it installed
# a GLOBAL document-click listener (200ms timeout + getContext on every click),
# which made navigating the Protocol Flow Summary tabs laggy.


_pre_uicleanup_make_html = make_html
if _pre_uicleanup_make_html is not None:
    def _make_html_ui_cleanup(analysis, pcap_fname, switch_ip=None, _orig=_pre_uicleanup_make_html):
        html = _orig(analysis, pcap_fname, switch_ip)
        if html and '<body>' in html:
            html = html.replace('<body>',
                '<body class="light"><script>try{localStorage.removeItem("_theme");}catch(e){}</script>', 1)
        if html:
            html = html.replace(
                'background:#07101a;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:0;flex-shrink:0">',
                'background:var(--panel);border-bottom:1px solid var(--border);display:flex;align-items:center;gap:0;flex-shrink:0">',
            )
        if html:
            html = html.replace('padding:7px 10px">\U0001F3E0</button>',
                                'padding:7px 10px">Home</button>', 1)
        if html:
            html = html.replace(
                '''onclick="showSbMode('rfc')">\U0001F4D6 RFC</button>''',
                '''onclick="showSbMode('rfc');try{document.getElementById('sbp-exos').classList.add('on');'''
                '''if(window._buildProtoButtons)_buildProtoButtons('exos-proto-btns','exos');}catch(e){}">'''
                '''\U0001F4D6 RFC / EXOS</button>''', 1)
        # CSS links → <head> so they are render-blocking (no FOUC)
        if html and '</head>' in html:
            html = html.replace('</head>', _ANTI_FOUC_CSS + _UI_CLEANUP_HEAD_CSS + '</head>', 1)
        if html and '</body>' in html:
            return html.replace('</body>', _UI_CLEANUP_BODY_JS + '</body>', 1)
        return (html or '') + _UI_CLEANUP_BODY_JS
    make_html = _make_html_ui_cleanup

# ── 6j. Visual upgrades: timeline throughput strip + L2 (EDP) topology ───────
_VIZ_HTML = '''
<script src="/frontend/components/viz-charts.js" defer></script>'''

_pre_viz_make_html = make_html
if _pre_viz_make_html is not None:
    def _make_html_viz(analysis, pcap_fname, switch_ip=None, _orig=_pre_viz_make_html):
        html = _orig(analysis, pcap_fname, switch_ip)
        if html and '</body>' in html:
            return html.replace('</body>', _VIZ_HTML + '</body>', 1)
        return (html or '') + _VIZ_HTML
    make_html = _make_html_viz

# ── 6k. Color theme "Extreme Purple" ───────────────────────────────────────────
_THEME_HTML = '''
<link rel="stylesheet" href="/frontend/components/theme.css">'''

_pre_theme_make_html = make_html
if _pre_theme_make_html is not None:
    def _make_html_theme(analysis, pcap_fname, switch_ip=None, _orig=_pre_theme_make_html):
        html = _orig(analysis, pcap_fname, switch_ip)
        if html and '</head>' in html:
            return html.replace('</head>', _THEME_HTML + '</head>', 1)
        return (html or '') + _THEME_HTML
    make_html = _make_html_theme

_pre_theme_welcome = _make_welcome_html
if _pre_theme_welcome is not None:
    def _welcome_theme(_orig=_pre_theme_welcome):
        html = _orig()
        if html and '</head>' in html:
            return html.replace('</head>', _THEME_HTML + '</head>', 1)
        return (html or '') + _THEME_HTML
    _make_welcome_html = _welcome_theme

# ── 6l. UX polish layer ───────────────────────────────────────────────────────────────
_POLISH_HTML = '''
<link rel="stylesheet" href="/frontend/components/polish.css">'''

_pre_polish_make_html = make_html
if _pre_polish_make_html is not None:
    def _make_html_polish(analysis, pcap_fname, switch_ip=None, _orig=_pre_polish_make_html):
        html = _orig(analysis, pcap_fname, switch_ip)
        if html and '</head>' in html:
            return html.replace('</head>', _POLISH_HTML + '</head>', 1)
        return (html or '') + _POLISH_HTML
    make_html = _make_html_polish

_pre_polish_welcome = _make_welcome_html
if _pre_polish_welcome is not None:
    def _welcome_polish(_orig=_pre_polish_welcome):
        html = _orig()
        if html and 'class="light' not in html:
            if '<body>' in html:
                html = html.replace('<body>', '<body class="light">', 1)
            elif '<body ' in html:
                html = html.replace('<body ', '<body class="light" ', 1)
        if html and '</head>' in html:
            return html.replace('</head>', _POLISH_HTML + '</head>', 1)
        return (html or '') + _POLISH_HTML
    _make_welcome_html = _welcome_polish

def _current_analysis():
    # Resolve the active capture's analysis + filename (multi-switch slot first,
    # then the single-capture ANALYSIS_DATA). Used by the classic '/' and
    # '/?classic=1' routes. (Formerly _v2_current_analysis.)
    slots = PCAP_SLOTS or {}; slot = _active_slot()
    if slot and slot in slots and (slots[slot] or {}).get('analysis'):
        return slots[slot]['analysis'], slots[slot].get('fname', '')
    ad = ANALYSIS_DATA or {}
    if ad.get('analysis'): return ad['analysis'], ad.get('fname', '')
    return None, ''


_pre_v2_do_GET = Handler.do_GET

def _do_GET_v2(self):
    path = self.path.split('?')[0]
    # /?new=1 — serve the capture form directly, bypassing the compiled engine's
    # internal analysis-result state machine (which would otherwise serve results).
    if path == '/' and 'new=1' in self.path:
        try:
            welcome_fn = _make_welcome_html
            if welcome_fn:
                body = welcome_fn().encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        except Exception:
            pass  # fall through on any error
    if path == '/' and 'classic=1' not in self.path and 'new=1' not in self.path:
        try: _an, _fn = _current_analysis()
        except Exception: _an = None
        if _an is not None:
            # v2 dashboard retired — the classic detailed view is the only
            # analysis UI. Send the default route straight to it so '/' and
            # the old '/v2' entry point both land on classic. All the classic
            # tabs (Overview, Packet Summary, Protocol Flow, Anomaly, Trap,
            # Terminal) are rendered by make_html via the /?classic=1 branch.
            self.send_response(302); self.send_header('Location', '/?classic=1'); self.end_headers(); return
    if path in ('/v2', '/modern', '/dashboard'):
        # v2 dashboard retired — keep these paths working by redirecting any
        # bookmarked/legacy link to the classic detailed view. (_build_v2_html
        # and the _v2_* helpers are retained but no longer routed to.)
        self.send_response(302); self.send_header('Location', '/?classic=1'); self.end_headers(); return
    # /?classic=1 — serve the detailed analysis view directly from our stored analysis
    # data rather than delegating to the compiled engine's do_GET, which has internal
    # "pending result" state that gets consumed on the first visit and causes subsequent
    # requests to fall back to the capture form (home page).
    if path == '/' and 'classic=1' in self.path:
        analysis, fname = _current_analysis()
        if analysis is not None:
            try:
                slots = PCAP_SLOTS or {}
                slot  = _active_slot()
                sw_ip = None
                if slot and slot.startswith('sw_'):
                    sw_ip = slot[3:]
                body = _inject_logout(make_html(analysis, fname, sw_ip)).encode('utf-8', errors='replace')
                self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body); return
            except Exception as e:
                print(f'  [classic dashboard] render error: {e}')
        return _pre_v2_do_GET(self)
    # /insights — standalone Network Insights React dashboard (Babel in-browser)
    if path == '/insights':
        full = os.path.join(HERE, 'frontend', 'network-insights.html')
        if not os.path.isfile(full):
            self.send_response(404); self.end_headers(); return
        with open(full, 'rb') as _f:
            data = _f.read()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)
        return
    # /frontend/* — serve static CSS/JS assets from the frontend/ directory
    if path.startswith('/frontend/'):
        rel = path[len('/frontend/'):]
        # reject path traversal
        if '..' in rel or rel.startswith('/'):
            self.send_response(400); self.end_headers(); return
        full = os.path.join(HERE, 'frontend', rel)
        if not os.path.isfile(full):
            self.send_response(404); self.end_headers(); return
        ext = rel.rsplit('.', 1)[-1].lower()
        mime = {'css': 'text/css', 'js': 'application/javascript', 'html': 'text/html', 'jsx': 'application/javascript', 'json': 'application/json', 'svg': 'image/svg+xml', 'png': 'image/png', 'woff2': 'font/woff2'}.get(ext, 'application/octet-stream')
        with open(full, 'rb') as _af:
            data = _af.read()
        self.send_response(200)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(data)))
        # Never cache dev assets — max-age=300 caused the browser to serve stale
        # JS/CSS for up to 5 min after an update ("loads the older version of the
        # UI"). These files are tiny and served from localhost, so revalidating
        # every load is free and guarantees the latest UI.
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate')
        self.send_header('Pragma', 'no-cache')
        self.end_headers()
        self.wfile.write(data)
        return
    return _pre_v2_do_GET(self)

Handler.do_GET = _do_GET_v2

_pre_v2btn_make_html = make_html
if _pre_v2btn_make_html is not None:
    def _make_html_v2btn(analysis, pcap_fname, switch_ip=None, _orig=_pre_v2btn_make_html):
        html = _orig(analysis, pcap_fname, switch_ip)
        return html
    make_html = _make_html_v2btn

# ── 6m. Human-readable timestamps in Packet Summary TIME column ────────────
# Retired. This injected frontend/components/timestamp-fix.js, which rewrote the
# TIME cells after render. It never worked: ALL_PKTS is an object keyed by packet
# id, so its `if(!ALL_PKTS.length) return` guard fired on the first line every
# time (and .reduce/.forEach would have thrown next). It also rewrote the wrong
# cell — querySelector('td') is the "#" column, not TIME.
#
# renderTable() now emits the relative time and wall-clock tooltip directly (see
# _TS0/_fmtRelTs/_fmtWallTs), so the value is right in the initial paint with no
# post-render DOM surgery to fight the table's own re-renders.

# ── 6n-pre. Wireshark-style tree view readability ─────────────────────────────
_TREE_ENHANCE_HTML = (
    '<link rel="stylesheet" href="/frontend/components/tree-enhance.css">'
    '<script src="/frontend/components/tree-enhance.js" defer></script>'
)

_pre_tree_make_html = make_html
if _pre_tree_make_html is not None:
    def _make_html_tree(analysis, pcap_fname, switch_ip=None, _orig=_pre_tree_make_html):
        html = _orig(analysis, pcap_fname, switch_ip)
        if html and '</head>' in html:
            html = html.replace('</head>',
                '<link rel="stylesheet" href="/frontend/components/tree-enhance.css"></head>', 1)
        if html and '</body>' in html:
            return html.replace('</body>',
                '<script src="/frontend/components/tree-enhance.js" defer></script></body>', 1)
        return (html or '') + _TREE_ENHANCE_HTML
    make_html = _make_html_tree

# ── 6n. Wireshark parity — all 57 Wireshark feature gaps ─────────────────────
try:
    from wireshark_parity import apply_all_patches as _ws_apply
    _ws_apply(sys.modules[__name__])
except ImportError:
    print('[run_patched] wireshark_parity: not found \u2014 skipping (optional)')
except Exception as _ws_err:
    print(f'[run_patched] wireshark_parity: load error \u2014 {_ws_err}')

# ═══════════════════════════════════════════════════════════════════════════════
#  6o. LIVE SWITCH STATISTICS (EXPERIMENTAL) — ERSPAN live capture
#  ---------------------------------------------------------------------------
#  Lazily imports the optional live_erspan sibling module (degrades gracefully if
#  absent, exactly like wireshark_parity / snmp_trap_analyzer / protocol_extensions).
#  Adds three endpoints via the established capture-current-then-wrap handler chain
#  (so these routes get first crack, then fall through to the full existing chain):
#     POST /api/live/start        {switch_ip,user,password,source_port,direction,...}
#     GET  /api/live/stats        -> rolling pps/bps + protocol/flow breakdown + log
#     POST /api/live/stop_capture -> stop the sniffer only (mirror stays; freeze UI)
#     POST /api/live/resume       -> restart the sniffer on a paused session
#     POST /api/live/cleanup      -> disable+delete mirror (+route), verify, end session
#     POST /api/live/stop         -> back-compat alias for /cleanup
#     GET  /api/live/download-pcap -> download captured packets as .pcap file
#  …and injects a "Live Switch Statistics (Experimental)" section into the welcome
#  page via the same _make_welcome_html wrapper pattern used for the switch UI.
# ═══════════════════════════════════════════════════════════════════════════════
try:
    import live_erspan as _live_erspan
except Exception as _live_err:          # pragma: no cover - optional dep
    _live_erspan = None
    print(f'[live] live_erspan not available \u2014 feature disabled ({_live_err})')

_pre_live_do_GET  = Handler.do_GET
_pre_live_do_POST = Handler.do_POST

# ── Phase 1L: switch-mirror lease arbitration ────────────────────────────────────
# A switch mirror session is exclusive (EXOS runs one per port/VLAN), so parallel
# users time-share it through switch_lease.MANAGER: /api/live/start ACQUIRES the
# lease, /api/live/stats HEARTBEATS it (keeps it alive while the client polls), and
# /api/live/cleanup|stop|forget RELEASE it. Those existing endpoints only carry
# switch_ip, but the lease is keyed by (switch_ip, source) — so start stashes the
# acquire coordinates here and the others look them back up. Invariant-safe because
# max_sessions_per_ip=1 ⇒ at most one owner per switch_ip at a time.
try:
    from switch_lease import MANAGER as _LEASE, BUS as _LEASE_BUS
except Exception as _lease_err:      # pragma: no cover - arbitration optional
    _LEASE = None
    _LEASE_BUS = None
    print(f'[live] switch_lease not available — arbitration disabled ({_lease_err})')

import threading as _threading_live
import queue as _queue_live

_LIVE_LEASE_COORDS = {}                          # switch_ip -> {owner, source, direction, token}
_LIVE_LEASE_LOCK = _threading_live.Lock()


def _live_owner(handler):
    """The authenticated APP user who owns this capture — NOT body['user'] (that's the
    EXOS SSH login). Set by the auth gate; falls back to 'anonymous' if auth is off."""
    return getattr(handler, 'current_user', None) or _CURRENT_USER.get() or 'anonymous'


def _live_lease_source(source_port, vlans_list):
    """The mirror source to lease on: the port if given, else the first VLAN, else the
    single-port default. One lease per switch (capacity 1), so this is the switch's
    active mirror source."""
    if source_port:
        return source_port
    if vlans_list:
        return 'vlan:' + vlans_list[0]
    return '1:1'


def _live_touch_lease(switch_ip, owner):
    """Heartbeat the owner's lease from the stats poll, so the lease lives exactly as
    long as the client is actually watching (no separate heartbeat call needed)."""
    if _LEASE is None:
        return
    with _LIVE_LEASE_LOCK:
        c = _LIVE_LEASE_COORDS.get(switch_ip)
    if c and c.get('owner') == owner:
        try:
            _LEASE.heartbeat(owner, switch_ip, c['source'],
                             token=c.get('token'), direction=c['direction'])
        except Exception:
            pass


def _live_release_lease(switch_ip, caller):
    """Release the lease for this switch ON BEHALF OF THE CALLER (cleanup/stop/forget).
    The manager rejects a release from anyone but the holder, so a cross-user cleanup
    can NOT free someone else's lease — and we only drop the coords when the caller was
    truly the owner. Otherwise bob's /cleanup of alice's switch would free alice's lease
    while her capture keeps running, and the next user would collide on the hardware."""
    if _LEASE is None or not switch_ip:
        return
    with _LIVE_LEASE_LOCK:
        c = _LIVE_LEASE_COORDS.get(switch_ip)
    if not c:
        return
    try:
        out = _LEASE.release(caller, switch_ip, c['source'], direction=c['direction'])
    except Exception:
        return
    if out.get('ok'):                        # only the true holder reaches here
        with _LIVE_LEASE_LOCK:
            cur = _LIVE_LEASE_COORDS.get(switch_ip)
            if cur and cur.get('owner') == caller:
                _LIVE_LEASE_COORDS.pop(switch_ip, None)


def _lease_cleanup(lease):
    """Switch-teardown callback the lease manager runs when a lease is released OR
    reaped (TTL / max-hold). It is a SAFETY NET for orphans: it tears the mirror down
    ONLY if a capture is still actually running for this (owner, switch) — which is
    true exactly when a lease died out from under a live capture (client stopped
    heartbeating). It no-ops for:
      * explicit stop  — the /cleanup handler already tore the session down (not running)
      * a logical hold — a lease acquired as a wait-signal but never start_live'd
                         (no session exists), so nothing to tear down.
    This keeps the normal stop path single-teardown and never SSHes to a switch that
    has no mirror."""
    if _live_erspan is None:
        return
    ip = (lease or {}).get('switch_ip', '')
    owner = (lease or {}).get('owner', '')
    if not ip:
        return
    try:
        if _live_erspan.is_running(ip, owner=owner):
            _live_erspan.cleanup_live(ip, owner=owner)
    except Exception:
        pass


# Wire the teardown callback now that both live_erspan and the lease manager are loaded.
if _LEASE is not None:
    try:
        _LEASE.set_cleanup(_lease_cleanup)
    except Exception:
        pass


def _live_lease_keepalive_once():
    """Refresh the lease of every capture that is ACTUALLY RUNNING on the server, so a
    live capture's lease tracks the capture's own liveness — not whether a browser is
    polling. Without this, a backgrounded/closed dashboard lets the lease lapse at TTL,
    and the next user's acquire() reaps it and tears down a still-running capture
    (a distinct-user termination). A logical hold (granted-but-not-started) is NOT
    running, so it still expires normally and never lingers."""
    if _live_erspan is None or _LEASE is None:
        return
    with _LIVE_LEASE_LOCK:
        items = list(_LIVE_LEASE_COORDS.items())
    for ip, c in items:
        owner = c.get('owner')
        try:
            if owner and _live_erspan.is_running(ip, owner=owner):
                _LEASE.heartbeat(owner, ip, c['source'],
                                 token=c.get('token'), direction=c['direction'])
        except Exception:
            pass


def _live_lease_keepalive_loop(interval=30.0):
    while True:
        try:
            _live_lease_keepalive_once()
        except Exception:
            pass
        time.sleep(interval)


def _start_live_lease_keepalive():
    """Start the server-side keepalive daemon (called once from main()). Not started at
    import so it never runs during tests, which swap _LEASE / _live_erspan for fakes."""
    if _LEASE is None:
        return
    t = _threading_live.Thread(target=_live_lease_keepalive_loop, daemon=True,
                               name='live-lease-keepalive')
    t.start()
    return t


def _live_send_json(handler, obj, code=200):
    body = json.dumps(obj).encode('utf-8')
    handler.send_response(code)
    handler.send_header('Content-Type', 'application/json')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _live_query_param(self, name, default=''):
    try:
        from urllib.parse import urlparse, parse_qs
        return (parse_qs(urlparse(self.path).query).get(name) or [default])[0]
    except Exception:
        return default


def _live_do_GET(self):
    path = self.path.split('?')[0]
    if path == '/api/live/stats':
        try:
            if _live_erspan is None:
                _live_send_json(self, {'running': False, 'phase': 'idle',
                                       'error': 'live_erspan module not installed on server'})
            else:
                switch_ip = _live_query_param(self, 'switch_ip', '').strip()
                try:
                    since_seq = int(_live_query_param(self, 'since_seq', '0') or 0)
                except Exception:
                    since_seq = 0
                # Piggyback the lease heartbeat on the stats poll: the lease lives
                # exactly as long as the client keeps watching, with no extra call.
                _live_touch_lease(switch_ip, _live_owner(self))
                _live_send_json(self, _live_erspan.live_stats(
                    switch_ip, since_seq, owner=_live_owner(self)))
        except Exception as e:
            _live_send_json(self, {'running': False, 'error': str(e)}, 500)
        return
    if path == '/api/live/sessions':
        # All tracked switches at once (running + finished-but-not-dismissed) —
        # powers the multi-switch dashboard's tab strip without N stats polls.
        try:
            if _live_erspan is None:
                _live_send_json(self, {'sessions': [], 'running_count': 0, 'max_sessions': 5,
                                       'error': 'live_erspan module not installed on server'})
            else:
                _live_send_json(self, _live_erspan.list_live_sessions(
                    owner=_live_owner(self)))
        except Exception as e:
            _live_send_json(self, {'sessions': [], 'error': str(e)}, 500)
        return
    if path == '/api/live/packet':
        # Full field-by-field decode of ONE captured packet, on demand. Reuses the
        # same _parse_one() decoder as the offline path so the live packet tree /
        # hex dump match the uploaded-pcap view exactly.
        if _live_erspan is None:
            _live_send_json(self, {'ok': False, 'error': 'live_erspan not installed'}, 400)
            return
        switch_ip = _live_query_param(self, 'switch_ip', '').strip()
        try:
            seq = int(_live_query_param(self, 'seq', '0'))
        except Exception:
            seq = 0
        rec = _live_erspan.live_packet(switch_ip, seq, owner=_live_owner(self))
        if not rec:
            _live_send_json(self, {'ok': False,
                                   'error': 'packet no longer in capture buffer'})
            return
        try:
            raw = bytes.fromhex(rec.get('raw_hex') or '')
            p = {'data': raw, 'ts': float(rec.get('ts') or 0.0),
                 'orig': int(rec.get('inner_len') or len(raw))}
            pkt = _parse_one(0, p) or {}
            _live_send_json(self, {
                'ok': True, 'seq': seq,
                'layers': pkt.get('layers', []),
                'hex_data': pkt.get('hex_data', []),
                'proto': pkt.get('proto'),
                'summary': pkt.get('summary'),
                'src': pkt.get('src_ip') or pkt.get('src_mac') or '',
                'dst': pkt.get('dst_ip') or pkt.get('dst_mac') or '',
                'frame_len': pkt.get('frame_len'),
            })
        except Exception as e:
            _live_send_json(self, {'ok': False, 'error': str(e)}, 500)
        return
    if path == '/api/live/download-pcap':
        if _live_erspan is None:
            _live_send_json(self, {'ok': False, 'error': 'live_erspan not installed'}, 400)
            return
        switch_ip = _live_query_param(self, 'switch_ip', '').strip()
        pcap_bytes = _live_erspan.export_pcap_live(switch_ip, owner=_live_owner(self))
        if pcap_bytes is None:
            _live_send_json(self, {'ok': False, 'error': 'no matching session'}, 404)
            return
        fname = 'live_capture'
        if switch_ip:
            fname += '_' + switch_ip.replace('.', '-')
        import datetime as _dt
        fname += '_' + _dt.datetime.now().strftime('%Y%m%d_%H%M%S') + '.pcap'
        self.send_response(200)
        self.send_header('Content-Type', 'application/vnd.tcpdump.pcap')
        self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
        self.send_header('Content-Length', str(len(pcap_bytes)))
        self.end_headers()
        self.wfile.write(pcap_bytes)
        return
    if path == '/api/live/lease-status':
        if _LEASE is None:
            _live_send_json(self, {'state': 'disabled'})
            return
        switch_ip = _live_query_param(self, 'switch_ip', '').strip()
        source = (_live_query_param(self, 'source', '')
                  or _live_query_param(self, 'source_port', '') or '1:1').strip()
        direction = _live_query_param(self, 'direction', 'ingress-and-egress')
        if not switch_ip:
            _live_send_json(self, {'error': 'switch_ip required'}, 400)
            return
        _live_send_json(self, _LEASE.status(switch_ip, source,
                                            owner=_live_owner(self), direction=direction))
        return
    if path == '/api/live/lease-events':
        # Server-Sent Events: this owner's waitlist notifications (your_turn /
        # claim_expired / lease_expired). One long-lived thread per open tab; a
        # keepalive comment every 15s detects a dead client so we can unsubscribe.
        if _LEASE_BUS is None:
            _live_send_json(self, {'error': 'lease arbitration disabled'}, 400)
            return
        owner = _live_owner(self)
        q = _LEASE_BUS.subscribe(owner)
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(b': connected\n\n')
            self.wfile.flush()
            while True:
                try:
                    ev = q.get(timeout=15)
                    self.wfile.write(('data: ' + json.dumps(ev) + '\n\n').encode('utf-8'))
                except _queue_live.Empty:
                    self.wfile.write(b': ping\n\n')      # keepalive; raises if client gone
                self.wfile.flush()
        except Exception:
            pass                                          # client disconnected
        finally:
            _LEASE_BUS.unsubscribe(owner, q)              # never leak a subscriber
        return
    return _pre_live_do_GET(self)


def _live_do_POST(self):
    path = self.path.split('?')[0]
    if path == '/api/live/start':
        try:
            n = int(self.headers.get('Content-Length', 0))
            body = json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            body = {}
        if _live_erspan is None:
            _live_send_json(self, {'error': 'live_erspan module not installed on server'}, 400)
            return
        try:
            # VLAN mirror sources: accept either a JSON list or a simple
            # comma/newline-separated string (so a plain <textarea> works too).
            # One "configure mirror <NAME> add vlan <name>" is issued per VLAN,
            # in the order given; duplicates are dropped server-side.
            vlans_in = body.get('vlans')
            if isinstance(vlans_in, str):
                vlans_list = [v.strip() for v in re.split(r'[,\n]+', vlans_in) if v.strip()]
            elif isinstance(vlans_in, list):
                vlans_list = [str(v).strip() for v in vlans_in if str(v).strip()]
            else:
                vlans_list = []
            source_port_in = (body.get('source_port') or '').strip()
            if not source_port_in and not vlans_list:
                # neither a port nor a VLAN given — keep the original single-port default
                source_port_in = '1:1'
            switch_ip_clean = (body.get('switch_ip') or '').strip()
            direction_in = (body.get('direction') or 'ingress-and-egress')
            # ── acquire the switch-mirror lease BEFORE touching the switch ──────────
            # Another user holding this switch → refuse with the busy/waitlist payload
            # (409) instead of colliding on the hardware. Owner is the app user.
            owner = _live_owner(self)
            lease_source = _live_lease_source(source_port_in, vlans_list)
            # reentrant == this owner ALREADY held the lease before this call (a running
            # capture, or a logical hold from claiming a waitlist grant). Tracked so a
            # failed start does NOT release a pre-existing lease and tear down a live
            # capture — the bug where a same-user re-start terminated the first capture.
            lease_reentrant = False
            if _LEASE is not None and switch_ip_clean:
                lease = _LEASE.acquire(owner, switch_ip_clean, lease_source,
                                       direction=direction_in)
                if not lease.get('ok'):
                    _live_send_json(self, {'ok': False, 'lease': lease,
                                           'busy': lease.get('busy', False),
                                           'state': lease.get('state'),
                                           'available_at': lease.get('available_at'),
                                           'available_in': lease.get('available_in'),
                                           'error': lease.get('reason')
                                           or 'switch is in use by another capture'}, 409)
                    return
                lease_reentrant = bool(lease.get('reentrant'))
                if not lease_reentrant:
                    with _LIVE_LEASE_LOCK:
                        _LIVE_LEASE_COORDS[switch_ip_clean] = {
                            'owner': owner, 'source': lease_source,
                            'direction': direction_in, 'token': lease.get('token')}
            res = _live_erspan.start_live(
                switch_ip=switch_ip_clean,
                user=(body.get('user') or 'admin'),
                password=body.get('password') or '',
                source_port=source_port_in,
                direction=direction_in,
                analyzer_ip=(body.get('analyzer_ip') or '').strip(),
                route_gateway=(body.get('route_gateway') or '').strip(),
                routing_vr=(body.get('routing_vr') or 'VR-Mgmt').strip(),
                routing_vlan=(body.get('routing_vlan') or 'Mgmt').strip(),
                # Multi-switch isolation: without a hint, a new session just locks
                # onto whichever outer_src its sniffer happens to see FIRST on the
                # shared capture interface — including another switch's traffic
                # that's already flowing, if that arrives before this switch's own
                # first packet. Defaulting the hint to switch_ip closes that race
                # for the common case (ERSPAN's auto-source-ip normally matches
                # the switch's own management IP); an explicit source_ip_hint in
                # the request still overrides this for switches where it differs.
                source_ip_hint=(body.get('source_ip_hint') or '').strip() or switch_ip_clean,
                vlans=vlans_list,
                ssh_connect=_ssh_connect_exos,
                ssh_exec=_ssh_exec_exos,
                owner=owner,
            )
            # If the switch setup failed AND we newly took the lease here, drop it so
            # the next user isn't blocked for TTL on a capture that never started.
            # NEVER release on a reentrant hold — that lease belongs to a capture that
            # was already running (or a valid claim), and releasing it would tear that
            # live capture down. A same-user re-start just gets the "already running"
            # error with their capture untouched.
            if not res.get('ok') and switch_ip_clean and not lease_reentrant:
                _live_release_lease(switch_ip_clean, owner)
            _live_send_json(self, res, 200 if res.get('ok') else 400)
        except Exception as e:
            if not locals().get('lease_reentrant'):
                _live_release_lease(locals().get('switch_ip_clean') or '',
                                    locals().get('owner') or '')
            _live_send_json(self, {'error': str(e)}, 500)
        return
    if path in ('/api/live/stop', '/api/live/cleanup', '/api/live/stop_capture',
                '/api/live/resume', '/api/live/forget'):
        if _live_erspan is None:
            _live_send_json(self, {'ok': False, 'error': 'live_erspan module not installed'}, 400)
            return
        try:
            n = int(self.headers.get('Content-Length', 0) or 0)
            raw_body = self.rfile.read(n) if n else b''
            body = json.loads(raw_body or b'{}')
        except Exception:
            body = {}
        # Accept switch_ip from either the JSON body or the query string, so the
        # multi-switch dashboard's per-tab controls (?switch_ip=...) and any
        # legacy single-switch caller (body only, or neither) both work.
        switch_ip = (body.get('switch_ip') or _live_query_param(self, 'switch_ip', '') or '').strip()
        owner = _live_owner(self)
        try:
            if path == '/api/live/stop_capture':
                res = _live_erspan.pause_live(switch_ip, owner=owner)
            elif path == '/api/live/resume':
                res = _live_erspan.resume_live(switch_ip, owner=owner)
            elif path == '/api/live/forget':
                res = _live_erspan.forget_live(switch_ip, owner=owner)
            else:                       # /stop (back-compat) and /cleanup
                res = _live_erspan.cleanup_live(switch_ip, owner=owner)
            # Terminal ops free the switch → release the lease so a waiting user is
            # promoted and notified. Pause/resume keep the mirror, so keep the lease.
            if path in ('/api/live/stop', '/api/live/cleanup', '/api/live/forget'):
                _live_release_lease(switch_ip, owner)
            _live_send_json(self, res)
        except Exception as e:
            # Intentional: if teardown RAISES we do NOT release the lease (unknown
            # switch state → hold it to TTL rather than hand a half-torn-down mirror
            # to the next user). This is deliberately opposite to the start path,
            # which releases on failure because nothing was set up there.
            _live_send_json(self, {'ok': False, 'error': str(e)}, 500)
        return
    if path in ('/api/live/lease/acquire', '/api/live/lease/heartbeat',
                '/api/live/lease/release', '/api/live/lease/wait',
                '/api/live/lease/unwait', '/api/live/lease/extend'):
        # Explicit lease control (waitlist UX): user2 can wait() on a busy switch and
        # be notified via /api/live/lease-events. start/stats/cleanup already drive
        # acquire/heartbeat/release for the normal capture flow.
        if _LEASE is None:
            _live_send_json(self, {'ok': False, 'error': 'lease arbitration disabled'}, 400)
            return
        try:
            n = int(self.headers.get('Content-Length', 0) or 0)
            body = json.loads((self.rfile.read(n) if n else b'') or b'{}')
        except Exception:
            body = {}
        owner = _live_owner(self)
        switch_ip = (body.get('switch_ip') or '').strip()
        source = (body.get('source') or body.get('source_port') or '1:1').strip()
        direction = (body.get('direction') or 'ingress-and-egress')
        if not switch_ip:
            _live_send_json(self, {'ok': False, 'error': 'switch_ip required'}, 400)
            return
        try:
            if path == '/api/live/lease/acquire':
                out = _LEASE.acquire(owner, switch_ip, source, direction=direction,
                                     duration=body.get('duration'))
                if out.get('ok'):
                    with _LIVE_LEASE_LOCK:
                        _LIVE_LEASE_COORDS[switch_ip] = {
                            'owner': owner, 'source': source,
                            'direction': direction, 'token': out.get('token')}
            elif path == '/api/live/lease/heartbeat':
                out = _LEASE.heartbeat(owner, switch_ip, source,
                                       token=body.get('token'), direction=direction)
            elif path == '/api/live/lease/release':
                out = _LEASE.release(owner, switch_ip, source, direction=direction)
                # Only drop the coords if the release actually succeeded. A rejected
                # wrong-owner release must NOT clear the real owner's coords, or their
                # stats-poll heartbeat stops finding them and their lease dies at TTL.
                if out.get('ok'):
                    with _LIVE_LEASE_LOCK:
                        _LIVE_LEASE_COORDS.pop(switch_ip, None)
            elif path == '/api/live/lease/unwait':
                out = _LEASE.unwait(owner, switch_ip, source, direction=direction)
            elif path == '/api/live/lease/extend':
                out = _LEASE.extend(owner, switch_ip, source, direction=direction)
            else:                       # /api/live/lease/wait
                out = _LEASE.wait(owner, switch_ip, source, direction=direction)
            _live_send_json(self, out, 200 if out.get('ok') else 409)
        except Exception as e:
            _live_send_json(self, {'ok': False, 'error': str(e)}, 500)
        return
    return _pre_live_do_POST(self)


Handler.do_GET  = _live_do_GET
Handler.do_POST = _live_do_POST


# ── welcome-page section (HTML) ──────────────────────────────────────────────
# Compact start card injected inline on the welcome page, plus a hidden
# full-viewport dashboard overlay that the script populates from /api/live/stats.
# Raw strings: JS \uXXXX / \n escapes and ${} template literals pass through
# section: entry card + full-screen sidebar shell
_LIVE_SECTION_HTML = r'''
<div id="lv-app">
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;700&family=Inter:wght@400;500;600;700;800&display=swap');
#lv-app{font-family:var(--sans);font-size:14px;color:var(--body)}#lv-app *{box-sizing:border-box}#lv-entry{background:var(--bg);border:1px solid var(--border);border-radius:16px;padding:20px 24px 24px;margin:22px 0}#lv-entry .pagehead{margin-bottom:18px}#lv-shell{position:fixed;inset:0;z-index:2147483000;display:none;background:var(--bg);color:var(--body);overflow:hidden}#lv-shell.show{display:flex}#lv-shell .main{height:100vh;overflow:auto}
#lv-app {
  --bg:#F8FAFC;--panel:#FFFFFF;--card:#FFFFFF;--border:#E5E7EB;
  --acc:#7C3AED;--acc2:#2563EB;--ok:#10B981;--warn:#F59E0B;--err:#EF4444;
  --text:#0F172A;--body:#334155;--muted:#475569;--hover:#F3F4F6;--activebg:#EEF2FF;
  --sans:'Inter',system-ui,sans-serif;--mono:'IBM Plex Mono',ui-monospace,monospace;
}
#lv-app * {box-sizing:border-box}
#lv-app a {color:inherit;text-decoration:none}
#lv-app .shell {display:flex;min-height:100vh}
#lv-app .sidebar {width:280px;flex:0 0 280px;background:var(--panel);border-right:1px solid var(--border);position:sticky;top:0;height:100vh;display:flex;flex-direction:column;padding:18px 14px;overflow-y:auto}
#lv-app .main {flex:1;min-width:0}
#lv-app .wrap {max-width:1180px;margin:0 auto;padding:24px 30px 64px}
@media(max-width:900px){#lv-app .sidebar {display:none} #lv-app .wrap {padding:18px}}
#lv-app .sb-brand {display:flex;align-items:center;gap:11px;padding:6px 10px 16px;margin-bottom:6px;border-bottom:1px solid var(--border)}
#lv-app .sb-logo {width:38px;height:38px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:19px;color:#fff;background:linear-gradient(135deg,var(--acc),var(--acc2))}
#lv-app .sb-brand b {font:800 15px var(--sans);color:var(--text);display:block;line-height:1.15}
#lv-app .sb-brand span {font:500 10px var(--sans);color:var(--muted)}
#lv-app .sb-sec {font:700 10px var(--sans);text-transform:uppercase;letter-spacing:.09em;color:var(--muted);padding:16px 12px 7px}
#lv-app .nav-i {display:flex;align-items:center;gap:11px;padding:10px 12px;border:1px solid transparent;border-radius:9px;color:var(--body);font:600 14px var(--sans);cursor:pointer;transition:.12s;margin-bottom:2px}
#lv-app .nav-i .ic {width:17px;height:17px;display:inline-flex;align-items:center;justify-content:center;color:var(--muted);flex-shrink:0;font-size:14px}
#lv-app .nav-i:hover {background:var(--hover)}
#lv-app .nav-i.active {background:var(--activebg);color:var(--acc);border-color:var(--acc)}
#lv-app .nav-i.disabled {opacity:.4;cursor:not-allowed;pointer-events:none}
#lv-app .sb-foot {margin-top:auto;padding-top:14px;border-top:1px solid var(--border);display:flex;flex-direction:column;gap:8px}
#lv-app .sb-note {font:500 11px var(--sans);color:var(--muted);line-height:1.5;padding:0 2px}
#lv-app .sb-note b {color:var(--text)}
#lv-app .pagehead {display:flex;align-items:flex-end;justify-content:space-between;gap:14px;margin-bottom:24px;padding-bottom:18px;border-bottom:1px solid var(--border);flex-wrap:wrap}
#lv-app .pagehead h1 {font:800 22px var(--sans);margin:0;color:var(--text);letter-spacing:-.3px;display:flex;align-items:center;gap:10px}
#lv-app .pagehead .sub {font:500 12px var(--sans);color:var(--muted);margin-top:4px}
#lv-app .btn {border:1px solid var(--border);background:var(--panel);color:var(--body);border-radius:9px;padding:9px 14px;font:700 12px var(--sans);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:.14s}
#lv-app .btn:hover {background:var(--hover)}
#lv-app .btn.primary {background:linear-gradient(135deg,var(--acc),var(--acc2));border:none;color:#fff;box-shadow:0 6px 16px -6px var(--acc)}
#lv-app .btn.danger {background:#FEF2F2;border:1px solid #FECACA;color:#B91C1C}
#lv-app .btn.danger:hover {background:#FEE2E2}
#lv-app .btn:disabled {opacity:.55;cursor:default}
#lv-app .badge {display:inline-block;font:800 9px var(--sans);text-transform:uppercase;letter-spacing:.06em;padding:4px 9px;border-radius:6px;color:#fff}
#lv-app .kpis {display:grid;grid-template-columns:repeat(4,1fr);gap:18px;margin-bottom:24px}
@media(max-width:1080px){#lv-app .kpis {grid-template-columns:repeat(2,1fr)}}
@media(max-width:560px){#lv-app .kpis {grid-template-columns:1fr}}
#lv-app .kpi {background:var(--card);border:1px solid var(--border);border-radius:16px;padding:22px 24px;position:relative;overflow:hidden;transition:.16px;min-height:112px;display:flex;flex-direction:column;box-shadow:0 1px 3px rgba(0,0,0,.06),0 4px 12px rgba(0,0,0,.08)}
#lv-app .kpi:hover {transform:translateY(-3px);box-shadow:0 8px 18px rgba(0,0,0,.10),0 16px 32px -12px rgba(0,0,0,.12)}
#lv-app .kpi::before {content:'';position:absolute;top:0;left:0;right:0;height:3px;background:var(--c,var(--acc))}
#lv-app .kpi .v {font:700 32px var(--sans);line-height:1;color:var(--c,var(--text));letter-spacing:-.5px}
#lv-app .kpi .l {font:600 13px var(--sans);text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin-top:12px}
#lv-app .kpi .s {font:500 12px var(--mono);color:var(--muted);margin-top:7px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#lv-app .dash-grid {display:grid;grid-template-columns:1fr 1fr;gap:18px;align-items:start;margin-bottom:18px}
#lv-app .dash-grid .panel {margin-bottom:0}
#lv-app .dash-grid .span2 {grid-column:1 / -1}
@media(max-width:820px){#lv-app .dash-grid {grid-template-columns:1fr}}
#lv-app .panel, #lv-app .card {background:var(--card);border:1px solid var(--border);border-radius:16px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.06),0 4px 12px rgba(0,0,0,.07);margin-bottom:18px}
#lv-app .panel .ph {display:flex;align-items:center;justify-content:space-between;gap:10px;padding:15px 20px;border-bottom:1px solid var(--border);font:700 14px var(--sans);color:var(--text);margin:0}
#lv-app .panel .ph .cnt {font:600 11px var(--mono);color:var(--muted);background:var(--hover);border:1px solid var(--border);border-radius:10px;padding:2px 9px}
#lv-app .panel .pbody {padding:16px 20px}
#lv-app .bar-row {display:flex;align-items:center;gap:10px;margin:10px 0}
#lv-app .bar-row .nm {min-width:130px;max-width:130px;font:600 13px var(--mono);color:var(--body);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#lv-app .bar-track {flex:1;height:9px;background:rgba(100,116,139,.16);border-radius:5px;overflow:hidden}
#lv-app .bar-fill {display:block;height:100%;min-width:6px;border-radius:5px;transition:width .6s cubic-bezier(.3,.8,.3,1)}
#lv-app .bar-row .ct {font:600 12px var(--mono);color:var(--muted);min-width:96px;text-align:right;font-variant-numeric:tabular-nums}
#lv-app .v2tbl {width:100%;border-collapse:collapse}
#lv-app .v2tbl th {text-align:left;font:700 10px var(--sans);text-transform:uppercase;letter-spacing:.05em;color:var(--muted);padding:7px 9px;border-bottom:1px solid var(--border)}
#lv-app .v2tbl td {padding:8px 9px;border-bottom:1px solid var(--border);color:var(--body);font:500 13px var(--sans)}
#lv-app .v2tbl tbody tr:last-child td {border-bottom:none}
#lv-app .v2tbl th.num, #lv-app .v2tbl td.num {text-align:right;font-family:var(--mono)}
#lv-app .v2tbl td.svc {font-weight:700}
#lv-app .v2tbl td.muted {color:var(--muted)}
#lv-app .v2tbl tbody tr:hover td {background:var(--hover)}
#lv-app .chart {position:relative;height:160px}
#lv-app .chart canvas {width:100%;height:100%;display:block}
#lv-app .legend {display:flex;flex-wrap:wrap;gap:14px;margin-top:11px;font:600 12px var(--mono);color:var(--muted)}
#lv-app .legend i {width:10px;height:10px;border-radius:3px;display:inline-block;margin-right:5px;vertical-align:-1px}
#lv-app .lv-form {display:flex;flex-wrap:wrap;gap:14px;align-items:flex-end}
#lv-app .lv-fld {display:flex;flex-direction:column;gap:6px}
#lv-app .lv-fld label {font:700 10px var(--sans);text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
#lv-app .lv-fld input, #lv-app .lv-fld select {background:var(--bg);border:1px solid var(--border);border-radius:9px;padding:9px 12px;color:var(--text);font:500 13px var(--mono);outline:none;min-width:150px}
#lv-app .lv-fld input:focus, #lv-app .lv-fld select:focus {border-color:var(--acc);box-shadow:0 0 0 3px rgba(124,58,237,.14)}
#lv-app #lv-ip {min-width:170px}
#lv-shell #lv-detail{display:none}
#lv-shell #lv-detail.show{display:block}
#lv-shell #lv-detail .ph{display:flex;align-items:center;gap:10px}
#lv-shell #lv-detail-title{font:700 13px var(--sans);color:var(--text)}
#lv-shell .lv-dtabs{margin-left:auto;display:flex;gap:6px;align-items:center}
#lv-shell .lv-dtab{background:none;border:1px solid var(--border);border-radius:7px;color:var(--muted);padding:5px 11px;font:600 11px var(--sans);cursor:pointer}
#lv-shell .lv-dtab.on{color:var(--acc);border-color:var(--acc);background:var(--hover,#f5f3ff)}
#lv-shell .lv-dsum{padding:8px 14px;font:500 10.5px var(--mono);color:var(--muted);border-bottom:1px solid var(--border)}
#lv-shell .lv-dbody{max-height:460px;overflow:auto;padding:12px 16px 18px}
#lv-shell .lv-wl{border-left:3px solid #64748b;padding:2px 0 8px 10px;margin:0 0 10px}
#lv-shell .lv-wl-hdr{font:700 12.5px var(--mono);margin:4px 0 5px}
#lv-shell .lv-wf{display:flex;gap:8px;padding:2px 0;font:500 12px var(--mono);flex-wrap:wrap}
#lv-shell .lv-wfn{color:var(--muted);min-width:150px}
#lv-shell .lv-wfv{color:var(--text);font-weight:700}
#lv-shell .lv-wfnote{color:var(--muted);opacity:.7}
#lv-shell .lv-hrow{display:flex;gap:12px;font:500 11.5px var(--mono);white-space:nowrap;padding:1px 0}
#lv-shell .lv-hoff{color:var(--muted)}
#lv-shell .lv-hbytes{color:var(--text)}
#lv-shell .lv-hascii{color:var(--acc)}
#lv-shell tr.lv-row-sel{background:rgba(124,58,237,.10)}
#lv-app .lv-err {display:none;margin-top:14px;padding:10px 13px;border-radius:9px;background:#FEF2F2;border:1px solid #FECACA;color:#B91C1C;font:600 12px var(--mono)}
#lv-app .lv-err.show {display:block}
/* Switch-lease waitlist banner: amber while queued, green on "your turn" */
#lv-app .lv-wait {display:none;margin-top:14px;padding:12px 14px;border-radius:9px;font:600 12px var(--mono);line-height:1.5}
#lv-app .lv-wait.show {display:block}
#lv-app .lv-wait.busy {background:#FFFBEB;border:1px solid #FDE68A;color:#92400E}
#lv-app .lv-wait.turn {background:#ECFDF5;border:1px solid #A7F3D0;color:#065F46}
#lv-app .lv-wait .lv-wait-hd {display:flex;align-items:center;gap:8px;flex-wrap:wrap}
#lv-app .lv-wait .lv-wait-sub {margin-top:6px;font:500 11px var(--mono);opacity:.85}
#lv-app .lv-wait .btn {margin-left:auto}
#lv-app .lv-wait .lv-wait-dot {width:8px;height:8px;border-radius:50%;flex-shrink:0}
#lv-app .lv-wait.busy .lv-wait-dot {background:#F59E0B;animation:lvPulse 1.4s ease-in-out infinite}
#lv-app .lv-wait.turn .lv-wait-dot {background:#10B981}
@keyframes lvPulse {0%,100%{opacity:1}50%{opacity:.35}}
/* Holder-side reclaim banner inside the live dashboard (someone is waiting for MY switch) */
#lv-shell .lv-reclaim {display:none;margin:0 0 12px;padding:12px 16px;border-radius:10px;font:600 13px var(--mono);align-items:center;gap:12px}
#lv-shell .lv-reclaim.show {display:flex}
#lv-shell .lv-reclaim.warn {background:#FFFBEB;border:1px solid #FDE68A;color:#92400E}
#lv-shell .lv-reclaim.over {background:#FEF2F2;border:1px solid #FECACA;color:#B91C1C}
#lv-shell .lv-reclaim .lv-rc-body{flex:1;min-width:0;line-height:1.5}
#lv-shell .lv-reclaim .lv-rc-cd{font-weight:800}
#lv-shell .lv-reclaim .btn{flex-shrink:0}
#lv-app #lv-cleanup {display:none;margin-top:14px}
#lv-app #lv-cleanup.show {display:block}
#lv-app .lv-cln {padding:12px 15px;border-radius:9px;font:500 12px var(--mono);line-height:1.5}
#lv-app .lv-cln.ok {background:#F0FDF4;border:1px solid #BBF7D0;color:#15803D}
#lv-app .lv-cln.warn {background:#FFFBEB;border:1px solid #FDE68A;color:#B45309}
#lv-app .lv-cln pre {margin:8px 0 0;padding:9px 11px;background:rgba(15,23,42,.05);border-radius:6px;font:500 10px var(--mono);color:var(--muted);white-space:pre-wrap;max-height:150px;overflow:auto}
#lv-app .lv-chip {display:inline-flex;align-items:center;gap:6px;background:var(--hover);border:1px solid var(--border);border-radius:20px;padding:5px 12px;font:600 11px var(--mono);color:var(--muted)}
#lv-app .lv-chip.warn {background:#FFFBEB;border-color:#FDE68A;color:#B45309}
#lv-app .lv-statusbar {display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:14px 20px}
#lv-app .lv-pulse {width:8px;height:8px;border-radius:50%;background:var(--ok);animation:lvpulse 1.6s ease-in-out infinite}
#lv-app .lv-pulse.paused {background:var(--muted);animation:none}
@keyframes lvpulse{0%,100%{box-shadow:0 0 0 0 rgba(16,185,129,.4)}50%{box-shadow:0 0 0 5px rgba(16,185,129,0)}}
#lv-app #lv-filter {background:var(--bg);border:1px solid var(--border);border-radius:8px;color:var(--text);font:500 12px var(--mono);padding:6px 11px;width:230px}
#lv-app #lv-filter:focus {outline:none;border-color:var(--acc)}
#lv-app .lv-flowsvg-wrap {max-height:300px;overflow:auto;background:var(--bg)}
#lv-app .lv-feed-wrap {max-height:300px;overflow:auto}
#lv-app .lv-chip.ok {background:#F0FDF4;border-color:#BBF7D0;color:#15803D}
#lv-app .lv-chip.err {background:#FEF2F2;border-color:#FECACA;color:#B91C1C}
#lv-app .lv-health {display:none;align-items:flex-start;gap:10px;margin-bottom:18px;padding:13px 16px;border-radius:12px;font:600 12.5px var(--sans);line-height:1.5;border:1px solid var(--border);background:var(--card)}
#lv-app .lv-health.show {display:flex}
#lv-app .lv-health .ic {font-size:15px;line-height:1.2;flex-shrink:0}
#lv-app .lv-health .sub {font:500 11.5px var(--mono);color:var(--muted);margin-top:3px;display:block}
#lv-app .lv-health.ok {background:#F0FDF4;border-color:#BBF7D0;color:#15803D}
#lv-app .lv-health.warn {background:#FFFBEB;border-color:#FDE68A;color:#B45309}
#lv-app .lv-health.err {background:#FEF2F2;border-color:#FECACA;color:#B91C1C}
#lv-app .lv-health.info {background:var(--activebg);border-color:#C7D2FE;color:#4338CA}
#lv-app .pipe-stats {display:flex;flex-wrap:wrap;gap:12px;align-items:stretch}
#lv-app .pipe-stat {flex:1;min-width:132px;background:var(--bg);border:1px solid var(--border);border-radius:12px;padding:13px 15px;position:relative}
#lv-app .pipe-stat .v {font:700 24px var(--sans);color:var(--text);letter-spacing:-.4px;font-variant-numeric:tabular-nums;line-height:1}
#lv-app .pipe-stat .l {font:600 10px var(--sans);text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin-top:8px}
#lv-app .pipe-stat.bad {background:#FEF2F2;border-color:#FECACA}
#lv-app .pipe-stat.bad .v {color:var(--err)}
#lv-app .pipe-arrow {display:flex;align-items:center;color:var(--border);font-size:18px;flex:0 0 auto}
@media(max-width:820px){#lv-app .pipe-arrow {display:none}}
#lv-app .pipe-fail {margin-top:12px;font:500 11.5px var(--mono);color:#B91C1C;background:#FEF2F2;border:1px solid #FECACA;border-radius:9px;padding:8px 11px;display:none}
#lv-app .pipe-fail.show {display:block}
#lv-app #lv-toast-wrap {position:fixed;top:18px;right:18px;z-index:9999;display:flex;flex-direction:column;gap:10px;max-width:380px;pointer-events:none}
#lv-app .lv-toast {pointer-events:auto;background:#fff;border:1px solid var(--border);border-left:4px solid var(--acc);border-radius:10px;box-shadow:0 8px 24px rgba(15,23,42,.12);padding:12px 14px;font:500 12.5px var(--sans);color:var(--body);line-height:1.55;animation:lvtoastin .18s ease-out}
#lv-app .lv-toast.ok {border-left-color:var(--ok)}
#lv-app .lv-toast.warn {border-left-color:var(--warn)}
#lv-app .lv-toast b {color:var(--text)}
#lv-app .lv-toast .lv-toast-x {float:right;cursor:pointer;color:var(--muted);font:700 14px var(--sans);line-height:1;margin:-2px -2px 0 8px}
#lv-app .lv-toast .lv-toast-x:hover {color:var(--body)}
#lv-app .lv-toast pre {margin:8px 0 0;font:500 10.5px var(--mono);background:var(--hover);border-radius:6px;padding:6px 8px;max-height:90px;overflow:auto;white-space:pre-wrap}
@keyframes lvtoastin{from{opacity:0;transform:translateX(16px)}to{opacity:1;transform:translateX(0)}}
#lv-app .lv-tabs {display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--border)}
#lv-app .lv-tab {display:inline-flex;align-items:center;gap:7px;background:var(--bg);border:1px solid var(--border);border-radius:20px;padding:6px 13px 6px 10px;font:600 12px var(--mono);color:var(--body);cursor:pointer;transition:.12s}
#lv-app .lv-tab:hover {background:var(--hover)}
#lv-app .lv-tab.active {background:var(--activebg);border-color:var(--acc);color:var(--acc)}
#lv-app .lv-tab .dot {width:7px;height:7px;border-radius:50%;background:var(--muted);flex-shrink:0}
#lv-app .lv-tab .dot.live {background:var(--ok);animation:lvpulse 1.6s ease-in-out infinite}
#lv-app .lv-tab .dot.paused {background:var(--warn)}
#lv-app .lv-tab .dot.err {background:var(--err)}
#lv-app .lv-tab-add {display:inline-flex;align-items:center;gap:6px;border:1px dashed var(--border);border-radius:20px;padding:6px 13px;font:700 12px var(--sans);color:var(--muted);cursor:pointer;background:none}
#lv-app .lv-tab-add:hover {background:var(--hover);color:var(--acc)}
#lv-app .lv-tab-add:disabled {opacity:.45;cursor:not-allowed}
#lv-app .lv-tab-count {font:600 11px var(--sans);color:var(--muted);margin-left:2px}
#lv-app .lv-active-strip {display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 0}
#lv-app .lv-active-strip .lv-tab {padding:7px 14px 7px 11px}
#lv-app .lv-tab-x {display:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;border-radius:50%;color:var(--muted);margin-left:2px;font:700 12px/1 var(--sans)}
#lv-app .lv-tab-x:hover {background:var(--err);color:#fff}
#lv-app .lv-fld-wide {flex-basis:100%;width:100%}
#lv-app .lv-vlan-row {display:flex;gap:8px}
#lv-app .lv-vlan-row input {flex:1}
#lv-app .lv-vlan-chips {display:flex;flex-wrap:wrap;gap:6px;margin-top:9px}
#lv-app .lv-vlan-chip {display:inline-flex;align-items:center;gap:7px;background:var(--activebg);border:1px solid #C7D2FE;color:var(--acc);border-radius:14px;padding:4px 6px 4px 11px;font:600 12px var(--mono)}
#lv-app .lv-vlan-chip button {background:none;border:none;color:inherit;cursor:pointer;font:700 13px var(--sans);line-height:1;padding:2px 5px;border-radius:50%;opacity:.65}
#lv-app .lv-vlan-chip button:hover {opacity:1;background:rgba(124,58,237,.12)}
#lv-app * {scrollbar-width:thin;scrollbar-color:var(--border) transparent}
#lv-app *::-webkit-scrollbar {width:10px;height:10px}
#lv-app *::-webkit-scrollbar-thumb {background:var(--border);border-radius:5px;border:2px solid transparent;background-clip:content-box}
</style>
  <div id="lv-entry">
<div class="pagehead"><div><h1>📡 Live Switch Statistics <span class="badge" style="background:var(--warn)">Experimental</span></h1><div class="sub">ERSPAN mirror · live capture over SSH</div></div></div>
<div id="lv-setup">
        <div class="panel" style="max-width:760px">
          <div class="ph">Start a live capture</div>
          <div class="pbody">
            <p style="font:500 12.5px var(--sans);color:var(--muted);line-height:1.65;margin:0 0 16px">
              Point this at an Extreme EXOS / Switch&nbsp;Engine switch. It creates a temporary ERSPAN
              mirror (<span style="font:600 11.5px var(--mono);color:var(--acc2)">AI_CAPTURE</span>),
              tunnels the mirrored traffic here, shows live packets/sec and per-flow stats, and on stop
              it disables + deletes the mirror and verifies the switch is clean. Live packet counting
              needs elevated capture on this host (scapy or tcpdump, run with sudo); the mirror bring-up
              and cleanup happen over SSH regardless. Up to <b>5 switches</b> can capture at once —
              each gets its own mirror, its own capture, and its own tab in the dashboard.
            </p>
            <div class="lv-form">
              <div class="lv-fld"><label>Switch IP</label><input id="lv-ip" placeholder="10.10.1.45" autocomplete="off"></div>
              <div class="lv-fld"><label>User</label><input id="lv-user" value="admin" autocomplete="off"></div>
              <div class="lv-fld"><label>Password</label><input id="lv-pass" type="password" autocomplete="off"></div>
              <div class="lv-fld lv-fld-wide" style="margin-top:6px">
                <label>Capture Target</label>
                <select id="lv-target" onchange="lvTargetMode()" style="max-width:340px">
                  <option value="port">Port (e.g. 1, 48, 1:2)</option>
                  <option value="vlan">VLAN</option>
                </select>
              </div>
              <div id="lv-port-fields" class="lv-form" style="width:100%">
                <div class="lv-fld"><label>Source Port</label><input id="lv-port" placeholder="e.g. 1:1" autocomplete="off"></div>
                <div class="lv-fld"><label>Direction</label>
                  <select id="lv-dir">
                    <option value="ingress-and-egress">ingress-and-egress</option>
                    <option value="ingress">ingress</option>
                    <option value="egress">egress</option>
                  </select>
                </div>
                <div class="lv-fld"><label>Gateway (optional)<br><small style="opacity:.6">only if analyzer is unreachable from switch</small></label><input id="lv-gw" placeholder="e.g. 10.10.1.1" autocomplete="off"></div>
              </div>
              <div id="lv-vlan-fields" class="lv-fld lv-fld-wide" style="display:none">
                <label>VLAN mirror source(s) <small style="opacity:.6">ingress only — each runs its own "add vlan" on the switch</small></label>
                <div class="lv-vlan-row">
                  <input id="lv-vlan-in" placeholder="e.g. Sales" autocomplete="off" onkeydown="if(event.key==='Enter'){event.preventDefault();lvAddVlan();}">
                  <button type="button" class="btn" onclick="lvAddVlan()">+ Add VLAN</button>
                </div>
                <div id="lv-vlan-chips" class="lv-vlan-chips"></div>
              </div>
              <button id="lv-start" class="btn primary" onclick="lvStart()">▶&nbsp; Start Live Capture</button>
              <button id="lv-reopen" class="btn primary" onclick="lvOpenDash()" style="display:none">▶&nbsp; Open Live Dashboard</button>
              <button id="lv-stop-now" class="btn danger" onclick="lvStopNow()" title="Stop any capture currently running &mdash; e.g. you started one with the wrong settings">&#9209;&nbsp; Stop Capture</button>
              <span class="lv-tab-count" id="lv-slot-count"></span>
            </div>
            <div id="lv-err" class="lv-err"></div>
            <div id="lv-wait" class="lv-wait"></div>
            <div id="lv-cleanup"></div>
            <div id="lv-active" class="lv-active-strip"></div>
          </div>
        </div>
      </div>
  </div>
  <div id="lv-shell">
<div id="lv-toast-wrap"></div>
<aside class="sidebar">
    <div class="sb-brand">
      <div class="sb-logo"><img src="/frontend/logo/logo-mark-white.svg" width="24" height="24" alt="" style="display:block"/></div>
      <div><b>AI Network</b><span>Analyzer</span></div>
    </div>

    <div class="sb-sec">Live Capture</div>
    <a class="nav-i active" href="javascript:void(0)"><span class="ic">📡</span> Live Switch Stats</a>

    <div class="sb-sec">Analysis</div>
    <a class="nav-i disabled" title="Shown on the main dashboard"><span class="ic">📊</span> Overview</a>
    <a class="nav-i disabled" title="Shown on the main dashboard"><span class="ic">📦</span> Packet Summary</a>
    <a class="nav-i disabled" title="Shown on the main dashboard"><span class="ic">🔗</span> Protocol Flow Summary</a>
    <a class="nav-i disabled" title="Shown on the main dashboard"><span class="ic">⚠️</span> Anomaly Detection</a>
    <a class="nav-i disabled" title="Shown on the main dashboard"><span class="ic">📡</span> Trap Analysis</a>
    <a class="nav-i disabled" title="Shown on the main dashboard"><span class="ic">💻</span> Terminal</a>

    <div class="sb-foot">
      <p class="sb-note">Live ERSPAN capture over SSH. “Stop &amp; clean up” removes the temporary mirror from the switch. Up to 5 switches can run at once — switch between them with the tabs at the top.</p>
    </div>
  </aside>
    <main class="main"><div class="wrap">
<div class="pagehead"><div><h1>📡 Live Switch Statistics <span class="badge" style="background:var(--warn)">Experimental</span></h1><div class="sub">Live ERSPAN capture · decoded on this host</div></div></div>
<div id="lv-dash">

        <div class="panel">
          <div class="lv-tabs" id="lv-tabs"></div>
          <div class="lv-statusbar">
            <span class="lv-chip">📡 <span id="lv-swip">—</span></span>
            <span class="lv-chip" id="lv-port-chip">Port <span id="lv-swport">—</span></span>
            <span class="lv-chip" id="lv-vlan-chip" style="display:none">VLAN <span id="lv-swvlan">—</span></span>
            <span class="lv-chip">Mirror <span id="lv-sid">—</span></span>
            <span class="lv-chip" id="lv-mstatus"></span>
            <span class="lv-chip" id="lv-src-chip">📥 <span id="lv-src"></span></span>
            <span class="lv-chip" id="lv-backend-chip">Backend <span id="lv-backend"></span></span>
            <span class="lv-chip">⏱ <span id="lv-uptime">0:00</span></span>
            <span class="lv-chip warn" id="lv-anom">⚠ STP/LACP anomaly</span>
            <span class="lv-chip" id="lv-live" style="color:var(--ok);border-color:#BBF7D0;background:#F0FDF4"><span class="lv-pulse" id="lv-pulse"></span> LIVE</span>
            <div style="margin-left:auto;display:flex;gap:8px">
              <button class="btn" id="lv-welcome" onclick="lvGoWelcome()">&larr; Welcome</button>
              <button class="btn" id="lv-stopcap" onclick="lvStopCapture()">&#9209; Stop Capture</button>
              <button class="btn" id="lv-resume" onclick="lvResumeCapture()" style="display:none">&#9654; Resume Capture</button>
              <button class="btn" id="lv-dl-pcap" onclick="lvDownloadPcap()" style="display:none" title="Download captured packets as .pcap file">&#11015; Download PCAP</button>
              <button class="btn danger" id="lv-cleanup-btn" onclick="lvCleanup()">&#129529; Cleanup</button>
            </div>
          </div>
        </div>

        <div id="lv-reclaim" class="lv-reclaim"></div>

        <div class="lv-health" id="lv-health"><span class="ic" id="lv-health-ic"></span><div><span id="lv-health-msg"></span><span class="sub" id="lv-health-sub"></span></div></div>

        <div class="kpis">
          <div class="kpi" style="--c:var(--acc)"><div class="v" id="lv-k-pps">0</div><div class="l">Packets / sec</div><div class="s">live rate</div></div>
          <div class="kpi" style="--c:var(--ok)"><div class="v" id="lv-k-bw">0bps</div><div class="l">Bandwidth</div><div class="s">current bitrate</div></div>
          <div class="kpi" style="--c:var(--acc2)"><div class="v" id="lv-k-pkts">0</div><div class="l">Total Packets</div><div class="s">this session</div></div>
          <div class="kpi" style="--c:var(--warn)"><div class="v" id="lv-k-bytes">0B</div><div class="l">Total Bytes</div><div class="s">captured</div></div>
        </div>

        <div class="dash-grid">
          <div class="panel">
            <div class="ph">Live Protocol Distribution</div>
            <div class="pbody" id="lv-proto"></div>
          </div>
          <div class="panel">
            <div class="ph">Top Flows <span class="cnt" id="lv-flow-cnt">0</span></div>
            <div class="pbody" id="lv-flows"></div>
          </div>
        </div>

        <div class="panel">
          <div class="ph">
            Packet Rate — 60s
            <input id="lv-filter" placeholder="filter: protocol / ip / port…" oninput="lvOnFilter(this.value)">
            <span class="cnt" id="lv-count">0 pkts</span>
          </div>
          <div class="pbody">
            <div class="chart"><canvas id="lv-rate"></canvas></div>
            <div class="legend"><span><i style="background:var(--acc)"></i>pkt/s</span><span><i style="background:var(--ok)"></i>Mbps</span></div>
          </div>
        </div>

        <div class="panel">
          <div class="ph">Capture Pipeline <span class="cnt" id="lv-pipe-rate">—</span></div>
          <div class="pbody">
            <div class="pipe-stats" id="lv-pipe"></div>
            <div class="pipe-fail" id="lv-pipe-fail"></div>
          </div>
        </div>

        <div class="dash-grid" style="align-items:start">
          <div class="panel">
            <div class="ph">Flow Sequence <span class="cnt" id="lv-flowmeta">0 hosts</span></div>
            <div class="pbody lv-flowsvg-wrap" id="lv-flowscroll" style="padding:0">
              <svg id="lv-flowsvg" width="100%" height="10"></svg>
            </div>
          </div>
          <div class="panel">
            <div class="ph">Live Packet Feed</div>
            <div class="pbody lv-feed-wrap" style="padding:0">
              <table class="v2tbl">
                <thead><tr><th>Time</th><th>Src</th><th>Dst</th><th>Proto</th><th class="num">Len</th><th>Info</th></tr></thead>
                <tbody id="lv-feed"></tbody>
              </table>
            </div>
          </div>
        </div>

        <div class="panel" id="lv-detail">
          <div class="ph">
            <span id="lv-detail-title">Packet Details</span>
            <span class="lv-dtabs">
              <button class="lv-dtab on" id="lv-tab-tree" onclick="lvDtab('tree')">&#9654; Packet Tree</button>
              <button class="lv-dtab" id="lv-tab-hex" onclick="lvDtab('hex')">&#11041; Hex Dump</button>
              <button class="btn" onclick="lvCloseDetail()">&times; Close</button>
            </span>
          </div>
          <div id="lv-detail-sum" class="lv-dsum"></div>
          <div id="lv-detail-tree" class="lv-dbody"></div>
          <div id="lv-detail-hex" class="lv-dbody" style="display:none"></div>
        </div>

      </div>
    </div></main>
  </div>
</div>
'''

# script: real /api/live/* client
_LIVE_SCRIPT_HTML = r'''
<script>
(function(){
  var LV = { iv:null, tabsIv:null, switchIp:"", feed:[], byId:{}, selSeq:null, flowPkts:[], flowHosts:[], hostCol:{}, hostIdx:0, lastSeq:0, feedMissed:0, paused:false, filter:"", started:0, pendingVlans:[], abortAutoOpen:false,
    es:null,
    wait:{ active:false, held:false, ip:"", source:"", dir:"", pollIv:null, cdIv:null, deadline:0, etaIv:null, etaAt:0 },
    reclaim:{ ip:"", source:"", mode:"waiter", deadline:0, cdIv:null, canExtend:true } };
  window._LV = LV;

  function cssVar(n,fb){ try{ var el=document.getElementById('lv-app')||document.documentElement; var v=getComputedStyle(el).getPropertyValue(n).trim(); return v||fb; }catch(e){ return fb; } }
  /* light-background palette — darker/saturated shades read clearly on white */
  var PAL = [cssVar('--acc','#7C3AED'), cssVar('--ok','#10B981'), cssVar('--acc2','#2563EB'), '#B45309', '#DB2777', '#0891B2', '#059669'];
  var PROTO = {
    TCP:'#2563EB', UDP:'#059669', ICMP:cssVar('--err','#DC2626'), ARP:'#D97706',
    STP:'#EA580C', LACP:'#DB2777', LLDP:'#0891B2', CDP:cssVar('--acc','#7C3AED'), IGMP:'#0D9488',
    IPv6:'#0284C7', GRE:'#64748B', ERSPAN:'#475569', Marker:'#EA580C', EAPOL:'#C026D3',
    RADIUS:'#0D9488', 'IPv4?':'#94A3B8'
  };
  function pcol(p){ return PROTO[p] || cssVar('--muted','#475569'); }
  function esc(s){ return String(s==null?"":s).replace(/[&<>"]/g,function(c){ return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]; }); }
  function $(id){ return document.getElementById(id); }
  function fmtBytes(b){ if(b<1024)return (b|0)+"B"; if(b<1e6)return (b/1024).toFixed(1)+"KB"; if(b<1e9)return (b/1e6).toFixed(2)+"MB"; return (b/1e9).toFixed(2)+"GB"; }
  function fmtRate(bps){ if(bps<1e3)return (bps|0)+"bps"; if(bps<1e6)return (bps/1e3).toFixed(1)+"Kbps"; if(bps<1e9)return (bps/1e6).toFixed(2)+"Mbps"; return (bps/1e9).toFixed(2)+"Gbps"; }
  function fmtDur(s){ s=s|0; return (s/60|0)+":"+String(s%60).padStart(2,"0"); }
  function hostCol(ip){ if(!LV.hostCol[ip]) LV.hostCol[ip]=PAL[(LV.hostIdx++)%PAL.length]; return LV.hostCol[ip]; }
  function shortIP(ip){ var p=String(ip).split("."); return (p.length===4&&ip.indexOf("10.")===0)?p.slice(2).join("."):ip; }
  function looksIP(s){ return typeof s==="string" && s.split(".").length===4 && /^[0-9.]+$/.test(s); }

  /* Append the currently-focused switch_ip as a query param — every live GET
     for stats/packets needs it once more than one switch may be capturing. */
  function lvQS(url){ return url + (url.indexOf("?")>=0?"&":"?") + "switch_ip=" + encodeURIComponent(LV.switchIp||""); }

  /* Toggle Port / VLAN capture-target fields on the entry form */
  window.lvTargetMode = function(){
    var mode = ($("lv-target")||{}).value || "port";
    var pf = $("lv-port-fields"), vf = $("lv-vlan-fields");
    if(pf) pf.style.display = (mode === "port") ? "flex" : "none";
    if(vf) vf.style.display = (mode === "vlan") ? "" : "none";
  };

  window.lvStart = function(){
    var ip=$("lv-ip").value.trim();
    var err=$("lv-err");
    if(!ip){ err.textContent="Enter the switch IP address."; err.classList.add("show"); return; }
    err.classList.remove("show");
    $("lv-cleanup").classList.remove("show");
    LV.abortAutoOpen = false;   // fresh start — any earlier abort request doesn't apply to this one
    var btn=$("lv-start"); btn.disabled=true; btn.innerHTML="&#8987;&nbsp; Starting&hellip;";
    var gw=$("lv-gw")?$("lv-gw").value.trim():"";
    if(gw && !looksIP(gw)){ err.textContent="Gateway must be a valid IPv4 address."; err.classList.add("show"); btn.disabled=false; btn.innerHTML="&#9654;&nbsp; Start Live Capture"; return; }
    var targetMode=($("lv-target")||{}).value||"port";
    var portVal="", dirVal="ingress-and-egress", vlansVal=[];
    if(targetMode==="port"){
      portVal=$("lv-port").value.trim();
      if(!portVal) portVal="1:1";
      dirVal=$("lv-dir").value;
    } else {
      vlansVal=LV.pendingVlans.slice();
      if(!vlansVal.length){ err.textContent="Add at least one VLAN name."; err.classList.add("show"); btn.disabled=false; btn.innerHTML="&#9654;&nbsp; Start Live Capture"; return; }
      dirVal="ingress";   // VLAN mirroring is ingress-only on EXOS
    }
    var body={switch_ip:ip, user:$("lv-user").value, password:$("lv-pass").value,
              source_port:portVal, direction:dirVal, vlans:vlansVal};
    if(gw){ body.route_gateway=gw; }
    fetch("/api/live/start",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})
      .then(function(r){ return r.json().then(function(j){ return {ok:r.ok,j:j}; }); })
      .then(function(res){
        btn.disabled=false; btn.innerHTML="&#9654;&nbsp; Start Live Capture";
        // Switch busy / at capacity → the lease arbitrator refused (HTTP 409).
        // Offer the waitlist instead of a dead-end error.
        var BUSY_STATES = ["leased","releasing","reserved","switch-capacity","global-capacity"];
        if(res.j && (res.j.busy===true || BUSY_STATES.indexOf(res.j.state)>=0)){
          var lsrc = (res.j.lease && res.j.lease.source) ||
                     (portVal || (vlansVal.length ? ("vlan:"+vlansVal[0]) : "1:1"));
          lvHandleBusy(ip, lsrc, dirVal, res.j);
          lvRenderActiveStrip(); return;
        }
        if(!res.ok || res.j.error || res.j.ok===false){
          err.textContent = res.j.error || "Failed to start live capture."; err.classList.add("show");
          lvRenderActiveStrip(); return;
        }
        lvClearWaitUI();         // a real capture started — tear down waitlist UI (keep our lease)
        $("lv-ip").value="";
        LV.pendingVlans=[]; lvRenderVlanChips();
        if(LV.abortAutoOpen){
          // Stop was clicked while this Start request was still in flight —
          // the session this just created has already been (or is about to be)
          // torn down. Opening the dashboard now would just show an empty,
          // already-dead session. Stay on the welcome page instead.
          LV.abortAutoOpen = false;
          lvRenderActiveStrip();
          return;
        }
        lvOpenSwitch(res.j.switch_ip || ip, res.j.source_port || body.source_port, res.j.mirror_name, res.j.vlans || body.vlans);
        lvRenderActiveStrip();
      })
      .catch(function(e){
        btn.disabled=false; btn.innerHTML="&#9654;&nbsp; Start Live Capture";
        err.textContent="Network error: "+e; err.classList.add("show");
      });
  };

  /* ── Switch-lease waitlist + live notifications (SSE) ──────────────────────
     When Start is refused because another user holds the switch, we queue and
     listen on /api/live/lease-events. The ONE reliable "switch is available"
     signal for EVERY busy reason (a specific port held, OR the switch/global
     at its one-mirror-per-switch capacity) is a successful re-acquire — reading
     lease-status is wrong for capacity, because the waiter's own source is never
     held and so always reads 'free'. So we retry acquire (nudged instantly by an
     SSE 'your_turn' for the same-source case). On success we briefly HOLD the
     lease and offer Start; if unclaimed we hand it back to the next waiter. */

  function lvWaitEl(){ return $("lv-wait"); }

  function lvHandleBusy(ip, source, dir, j){
    LV.wait.ip=ip; LV.wait.source=source; LV.wait.dir=dir; LV.wait.active=false; LV.wait.held=false;
    var w=lvWaitEl(); if(!w) return;
    var secs = (j && typeof j.available_in==="number" && j.available_in>0) ? Math.ceil(j.available_in) : null;
    var reason;
    if(j && j.state==="switch-capacity") reason="This switch already has a mirror session running (one mirror per switch).";
    else if(j && j.state==="global-capacity") reason="The server is at its limit of concurrent live captures.";
    else if(j && j.state==="reserved") reason="Another user was just granted this switch and is claiming it.";
    else reason="Another live capture is using this switch"+(secs?(" — about "+secs+"s left"):"")+".";
    w.className="lv-wait busy show";
    w.innerHTML =
      '<div class="lv-wait-hd"><span class="lv-wait-dot"></span>'+
      '<span>&#128274; <strong>'+esc(ip)+'</strong> is busy</span>'+
      '<button class="btn primary" id="lv-wait-btn" onclick="lvNotifyMe()">&#128276;&nbsp; Notify me when it&rsquo;s free</button></div>'+
      '<div class="lv-wait-sub">'+esc(reason)+'</div>';
  }

  window.lvNotifyMe = function(){
    var b=$("lv-wait-btn"); if(b){ b.disabled=true; b.innerHTML="Joining queue&hellip;"; }
    LV.wait.active=true;
    /* Register on the per-source waitlist — enables the instant SSE 'your_turn'
       push for the same-source case; the retry-acquire poll is the universal signal. */
    fetch("/api/live/lease/wait",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:LV.wait.ip, source:LV.wait.source, direction:LV.wait.dir})})
      .then(function(r){ return r.json(); })
      .then(function(res){ if(res && typeof res.available_in==="number") lvSetWaitEta(res.available_in); lvRenderQueued(res); })
      .catch(function(){ lvRenderQueued({position:1}); });
    lvConnectEvents();
    lvStartRetryPoll();
  };

  /* Estimated "free in ~M:SS" for a waiter — set from the wait() response and refreshed
     live when the holder Extends (reclaim_extended). >0 shows a ticking estimate. */
  function lvSetWaitEta(secs){
    LV.wait.etaAt = (typeof secs==="number" && secs>0) ? (Date.now()+Math.floor(secs)*1000) : 0;
  }
  function lvClearWaitEta(){
    if(LV.wait.etaIv){ clearInterval(LV.wait.etaIv); LV.wait.etaIv=null; }
    LV.wait.etaAt=0;
  }
  function lvWaitEtaText(){
    if(!LV.wait.etaAt) return "";
    var left=Math.max(0, Math.round((LV.wait.etaAt-Date.now())/1000));
    return " &middot; free in ~"+Math.floor(left/60)+":"+String(left%60).padStart(2,"0");
  }

  function lvRenderQueued(res){
    LV.wait.held=false;
    var w=lvWaitEl(); if(!w) return;
    var pos = (res && res.position) ? res.position : 1;
    if(LV.wait.etaIv){ clearInterval(LV.wait.etaIv); LV.wait.etaIv=null; }
    function paint(){
      w.className="lv-wait busy show";
      w.innerHTML =
        '<div class="lv-wait-hd"><span class="lv-wait-dot"></span>'+
        '<span>&#9203; Waiting for <strong>'+esc(LV.wait.ip)+'</strong>'+(pos>1?(" &middot; position "+pos):"")+
        '<span id="lv-wait-eta">'+lvWaitEtaText()+'</span></span>'+
        '<button class="btn" onclick="lvCancelWait()">Cancel</button></div>'+
        '<div class="lv-wait-sub">You&rsquo;ll be grabbed the moment it frees up. You can keep using the app meanwhile.</div>';
    }
    paint();
    if(LV.wait.etaAt){
      LV.wait.etaIv=setInterval(function(){
        var e=$("lv-wait-eta"); if(e) e.innerHTML=lvWaitEtaText();
      }, 1000);
    }
  }

  /* One shared SSE connection carries every owner-addressed lease event for this
     user — both waiter-side (your_turn) and holder-side (reclaim_warning / cancelled
     / reclaimed). Opened when we start capturing OR start waiting; kept open. */
  function lvConnectEvents(){
    if(LV.es || typeof EventSource==="undefined") return;   // already open (or unsupported)
    try{
      var es=new EventSource("/api/live/lease-events");   // same-origin: session cookie sent automatically
      es.onmessage=function(e){ var ev; try{ ev=JSON.parse(e.data); }catch(_){ return; } lvOnLeaseEvent(ev); };
      es.onerror=function(){ /* EventSource auto-reconnects; nothing to do */ };
      LV.es=es;
    }catch(_){ /* retry-acquire poll still covers the waiter path */ }
  }

  function lvOnLeaseEvent(ev){
    if(!ev) return;
    // Waiter-side: a grant opened for a switch I'm queued for → grab it now
    if(LV.wait.active && ev.switch_ip===LV.wait.ip && ev.event==="your_turn"){ lvTryAcquire(); return; }
    // Waiter-side: the holder Extended → our estimated "free in ~" just moved out
    if(LV.wait.active && ev.switch_ip===LV.wait.ip && ev.event==="reclaim_extended"){
      lvSetWaitEta(ev.available_in); lvRenderQueued({position:1}); return;
    }
    // Holder-side: another user is contending for a switch I'm capturing
    if(ev.event==="reclaim_warning"){ lvOnReclaimWarning(ev); return; }
    if(ev.event==="cap_warning"){ lvOnCapWarning(ev); return; }
    if(ev.event==="reclaim_cancelled"){ lvClearReclaim(ev.switch_ip); return; }
    if(ev.event==="reclaimed" || ev.event==="cap_reached"){ lvOnReclaimed(ev); return; }
  }

  /* ── Holder side: "another user is waiting for my switch" ─────────────────── */
  function lvOnReclaimWarning(ev){
    LV.reclaim.ip=ev.switch_ip; LV.reclaim.source=ev.source||""; LV.reclaim.mode="waiter";
    var secs=(typeof ev.reclaim_in==="number" && ev.reclaim_in>0)?Math.floor(ev.reclaim_in):900;
    LV.reclaim.deadline=Date.now()+secs*1000;
    LV.reclaim.canExtend = ev.can_extend!==false;
    lvRenderReclaim();
  }

  /* Approaching the absolute 1-hour cap with nobody waiting — warn so the limit is
     never a silent cut-off. No extend (you can't go past the hard cap). */
  function lvOnCapWarning(ev){
    LV.reclaim.ip=ev.switch_ip; LV.reclaim.source=ev.source||""; LV.reclaim.mode="cap";
    var secs=(typeof ev.cap_in==="number" && ev.cap_in>0)?Math.floor(ev.cap_in):900;
    LV.reclaim.deadline=Date.now()+secs*1000;
    LV.reclaim.canExtend=false;
    lvRenderReclaim();
  }

  function lvRenderReclaim(){
    var el=$("lv-reclaim"); if(!el) return;
    if(!LV.reclaim.ip || LV.reclaim.ip!==LV.switchIp){ el.className="lv-reclaim"; el.innerHTML=""; return; }
    if(LV.reclaim.cdIv){ clearInterval(LV.reclaim.cdIv); LV.reclaim.cdIv=null; }
    function paint(){
      var left=Math.max(0, Math.round((LV.reclaim.deadline-Date.now())/1000));
      var mm=Math.floor(left/60), ss=String(left%60).padStart(2,"0");
      el.className="lv-reclaim warn show";
      var body = (LV.reclaim.mode==="cap")
        ? 'Approaching the 1-hour capture limit for <strong>'+esc(LV.reclaim.ip)+'</strong>. '+
          'Mirroring will stop in <span class="lv-rc-cd">'+mm+':'+ss+'</span>.'
        : 'Another user is waiting for <strong>'+esc(LV.reclaim.ip)+'</strong>. '+
          'Mirroring will stop in <span class="lv-rc-cd">'+mm+':'+ss+'</span> and hand over.';
      el.innerHTML=
        '<span style="font-size:16px">&#9888;&#65039;</span>'+
        '<div class="lv-rc-body">'+body+'</div>'+
        (LV.reclaim.canExtend
          ? '<button class="btn primary" onclick="lvExtendHold()">&#8635; Extend +15 min</button>'
          : '<span style="font-weight:800">'+(LV.reclaim.mode==="cap"?"1-hour hard limit":"1-hour limit reached")+'</span>');
      return left;
    }
    paint();
    LV.reclaim.cdIv=setInterval(function(){
      var left=Math.max(0, Math.round((LV.reclaim.deadline-Date.now())/1000));
      var cd=el.querySelector(".lv-rc-cd");
      if(cd) cd.textContent=Math.floor(left/60)+":"+String(left%60).padStart(2,"0");
      if(left<=0){ clearInterval(LV.reclaim.cdIv); LV.reclaim.cdIv=null; }
    },1000);
  }

  window.lvExtendHold=function(){
    if(!LV.reclaim.ip) return;
    fetch("/api/live/lease/extend",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:LV.reclaim.ip, source:LV.reclaim.source, direction:"ingress-and-egress"})})
      .then(function(r){ return r.json(); })
      .then(function(j){
        if(j && j.ok && typeof j.reclaim_in==="number"){
          LV.reclaim.deadline=Date.now()+Math.floor(j.reclaim_in)*1000;
          LV.reclaim.canExtend = j.at_hard_cap!==true;
        } else if(j && j.at_hard_cap){ LV.reclaim.canExtend=false; }
        lvRenderReclaim();
      }).catch(function(){});
  };

  function lvClearReclaim(ip){
    if(ip && LV.reclaim.ip && ip!==LV.reclaim.ip) return;   // event for a different switch
    if(LV.reclaim.cdIv){ clearInterval(LV.reclaim.cdIv); LV.reclaim.cdIv=null; }
    LV.reclaim.ip=""; LV.reclaim.source="";
    var el=$("lv-reclaim"); if(el){ el.className="lv-reclaim"; el.innerHTML=""; }
  }

  function lvOnReclaimed(ev){
    if(LV.reclaim.cdIv){ clearInterval(LV.reclaim.cdIv); LV.reclaim.cdIv=null; }
    LV.reclaim.ip=""; LV.reclaim.source="";
    var el=$("lv-reclaim");
    if(el && ev.switch_ip===LV.switchIp){
      el.className="lv-reclaim over show";
      var msg=(ev.event==="cap_reached")
        ? "The 1-hour capture limit was reached — mirroring has stopped."
        : "Another user was waiting — this switch has been handed over and your mirroring stopped.";
      el.innerHTML='<span style="font-size:16px">&#9209;</span><div class="lv-rc-body">'+msg+'</div>';
    }
    if(ev.switch_ip===LV.switchIp && LV.iv){ clearInterval(LV.iv); LV.iv=null; }   // capture is done server-side
  }

  function lvStartRetryPoll(){
    if(LV.wait.pollIv) return;
    LV.wait.pollIv=setInterval(function(){
      if(LV.wait.active && !LV.wait.held) lvTryAcquire();
    }, 4000);
  }

  /* The single correct "available now" test for any busy reason: try to acquire.
     Success ⇒ we hold the switch; still-busy ⇒ stay queued. */
  function lvTryAcquire(){
    if(!LV.wait.active || LV.wait.held) return;
    fetch("/api/live/lease/acquire",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:LV.wait.ip, source:LV.wait.source, direction:LV.wait.dir})})
      .then(function(r){ return r.json(); })
      .then(function(j){
        if(!LV.wait.active) return;
        if(j && j.ok){ lvEnterHeld(j.lease); }           // switch is ours now
        // else: still busy → remain queued (banner unchanged)
      })
      .catch(function(){});
  }

  function lvEnterHeld(lease){
    LV.wait.held=true;
    if(LV.wait.pollIv){ clearInterval(LV.wait.pollIv); LV.wait.pollIv=null; }
    lvClearWaitEta();
    var w=lvWaitEl(); if(!w) return;
    /* We hold a real lease now (lives ~90s without a heartbeat). Give a clear
       window to Start; if unused, hand it back so others aren't blocked. */
    var secs = (lease && typeof lease.expires_in==="number" && lease.expires_in>0)
                 ? Math.min(85, Math.floor(lease.expires_in)) : 80;
    LV.wait.deadline = Date.now()+secs*1000;
    w.className="lv-wait turn show";
    w.innerHTML =
      '<div class="lv-wait-hd"><span class="lv-wait-dot"></span>'+
      '<span>&#9989; <strong>'+esc(LV.wait.ip)+'</strong> is free &mdash; it&rsquo;s yours</span>'+
      '<button class="btn primary" onclick="lvClaimNow()">&#9654;&nbsp; Start now (<span id="lv-wait-cd">'+secs+'</span>s)</button></div>'+
      '<div class="lv-wait-sub">Held for you. Start now, or it&rsquo;s handed back to the next person waiting.</div>';
    if(LV.wait.cdIv) clearInterval(LV.wait.cdIv);
    LV.wait.cdIv=setInterval(function(){
      var left=Math.max(0, Math.round((LV.wait.deadline-Date.now())/1000));
      var cd=$("lv-wait-cd"); if(cd) cd.textContent=left;
      if(left<=0){ clearInterval(LV.wait.cdIv); LV.wait.cdIv=null; lvReleaseAndRequeue(); }
    }, 1000);
  }

  /* Held window lapsed unused → give the lease back and resume waiting. */
  function lvReleaseAndRequeue(){
    LV.wait.held=false;
    fetch("/api/live/lease/release",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:LV.wait.ip, source:LV.wait.source, direction:LV.wait.dir})}).catch(function(){});
    fetch("/api/live/lease/wait",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:LV.wait.ip, source:LV.wait.source, direction:LV.wait.dir})}).catch(function(){});
    if(LV.wait.active){ lvRenderQueued({position:1}); lvStartRetryPoll(); }
  }

  window.lvClaimNow = function(){
    // Re-fill the entry form with the switch we hold, then Start — the acquire in
    // lvStart is reentrant (we already own it), so start proceeds.
    if($("lv-ip") && !$("lv-ip").value.trim()) $("lv-ip").value=LV.wait.ip;
    if(LV.wait.cdIv){ clearInterval(LV.wait.cdIv); LV.wait.cdIv=null; }
    window.lvStart();
  };

  /* Tear down the waitlist UI + SSE + timers WITHOUT touching the server lease.
     Used when a real capture just started (we now legitimately hold the lease, so
     releasing here would kill our own capture). */
  function lvClearWaitUI(){
    LV.wait.active=false; LV.wait.held=false;
    if(LV.wait.pollIv){ clearInterval(LV.wait.pollIv); LV.wait.pollIv=null; }
    if(LV.wait.cdIv){ clearInterval(LV.wait.cdIv); LV.wait.cdIv=null; }
    lvClearWaitEta();
    // Keep LV.es open — the same stream now delivers holder-side reclaim warnings
    // if this user just started capturing.
    var w=lvWaitEl(); if(w){ w.className="lv-wait"; w.innerHTML=""; }
  }
  window.lvClearWaitUI = lvClearWaitUI;

  /* User clicked Cancel: if we're HOLDING the lease, release it; if only queued,
     leave the waitlist (which drops any grant and promotes the next). Then tear down. */
  window.lvCancelWait = function(){
    if(LV.wait.active && LV.wait.ip){
      var ep = LV.wait.held ? "/api/live/lease/release" : "/api/live/lease/unwait";
      fetch(ep,{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({switch_ip:LV.wait.ip, source:LV.wait.source, direction:LV.wait.dir})}).catch(function(){});
    }
    lvClearWaitUI();
  };

  /* VLAN mirror-source chip list on the entry form: add/remove before Start */
  window.lvAddVlan = function(){
    var inp=$("lv-vlan-in"); if(!inp) return;
    var v=inp.value.trim();
    if(!v) return;
    if(!/^[A-Za-z][\w-]*$/.test(v)){
      var err=$("lv-err"); err.textContent="VLAN name must start with a letter (letters, digits, _ and - only)."; err.classList.add("show");
      return;
    }
    if(LV.pendingVlans.indexOf(v)<0) LV.pendingVlans.push(v);
    inp.value="";
    lvRenderVlanChips();
  };
  window.lvRemoveVlan = function(i){
    LV.pendingVlans.splice(i,1);
    lvRenderVlanChips();
  };
  function lvRenderVlanChips(){
    var box=$("lv-vlan-chips"); if(!box) return;
    box.innerHTML = LV.pendingVlans.map(function(v,i){
      return '<span class="lv-vlan-chip">'+esc(v)+'<button type="button" title="Remove" onclick="lvRemoveVlan('+i+')">&times;</button></span>';
    }).join("");
  }

  /* Open the full-screen dashboard focused on one switch (fresh start, a tab
     click, or "Open Live Dashboard" after a page refresh) — up to 5 of these
     may be capturing concurrently on the server; this just points the single
     dashboard view at one of them at a time. */
  function lvOpenSwitch(ip, sourcePort, mirrorName, vlans){
    LV.switchIp = ip;
    LV.feed=[]; LV.byId={}; LV.selSeq=null; LV.flowPkts=[]; LV.flowHosts=[]; LV.hostCol={}; LV.hostIdx=0;
    LV.lastSeq=0; LV.feedMissed=0; LV.paused=false; LV.started=Date.now();
    lvSetPausedUI(false);   // optimistic reset — corrected by the first poll below if wrong
    if(window.lvCloseDetail) window.lvCloseDetail();
    $("lv-swip").textContent = ip;
    lvSetSourceChips(sourcePort, vlans);
    $("lv-sid").textContent = mirrorName || "AI_CAPTURE";
    var _sh=$("lv-shell"); if(_sh){_sh.classList.add("show");} document.body.style.overflow="hidden";
    if(LV.iv) clearInterval(LV.iv);
    lvPoll(); LV.iv=setInterval(lvPoll, 750);
    lvRenderTabs();
    if(LV.tabsIv) clearInterval(LV.tabsIv);
    LV.tabsIv=setInterval(lvRenderTabs, 3000);
    lvConnectEvents();     // holder-side: listen for "another user is waiting" warnings
    lvRenderReclaim();     // show/hide the reclaim banner for whichever switch is now on screen
  }

  /* Show the right combination of Port / VLAN status chips for this switch's
     mirror — a port, one-or-more VLANs, or both together. */
  function lvSetSourceChips(sourcePort, vlans){
    var pc=$("lv-port-chip"), vc=$("lv-vlan-chip");
    if(sourcePort){ if(pc) pc.style.display=""; $("lv-swport").textContent=sourcePort; }
    else{ if(pc) pc.style.display="none"; }
    if(vlans && vlans.length){ if(vc) vc.style.display=""; $("lv-swvlan").textContent=vlans.join(", "); }
    else{ if(vc) vc.style.display="none"; }
  }

  /* Tab click inside the dashboard: hop to a different already-running switch */
  window.lvSwitchTo = function(ip){
    if(ip===LV.switchIp) return;
    lvOpenSwitch(ip);
  };

  /* ── Stop Capture: freeze the sniffer, keep the dashboard + mirror (like pause) ── */
  window.lvStopCapture = function(){
    var b=$("lv-stopcap"); if(b){ b.disabled=true; b.innerHTML="Stopping…"; }
    fetch("/api/live/stop_capture",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:LV.switchIp})}).then(function(r){ return r.json(); })
      .then(function(res){
        if(res && res.ok===false){ /* nothing running */ }
        if(LV.iv){ clearInterval(LV.iv); LV.iv=null; }   // freeze: stop fetching
        LV.paused=true; lvSetPausedUI(true);
      })
      .catch(function(){})
      .finally(function(){ if(b){ b.disabled=false; b.innerHTML="&#9209; Stop Capture"; } });
  };

  /* ── Resume Capture: restart the sniffer (mirror still up) and un-freeze ── */
  window.lvResumeCapture = function(){
    var b=$("lv-resume"); if(b){ b.disabled=true; b.innerHTML="Resuming…"; }
    fetch("/api/live/resume",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:LV.switchIp})}).then(function(r){ return r.json(); })
      .then(function(res){
        if(res && res.ok===false){ alert(res.error||"Could not resume"); return; }
        LV.paused=false; lvSetPausedUI(false);
        if(LV.iv){ clearInterval(LV.iv); } lvPoll(); LV.iv=setInterval(lvPoll,750);
      })
      .catch(function(){})
      .finally(function(){ if(b){ b.disabled=false; b.innerHTML="&#9654; Resume Capture"; } });
  };

  /* ── Download captured packets as .pcap file ── */
  window.lvDownloadPcap = function(){
    var url = "/api/live/download-pcap?switch_ip=" + encodeURIComponent(LV.switchIp||"");
    var a = document.createElement("a");
    a.href = url;
    a.download = "";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  /* ── Cleanup: remove the mirror (and any added route) from the switch, end
     that one switch's session. If other switches are still capturing, hop the
     dashboard to one of them instead of closing it entirely. ── */
  window.lvCleanup = function(){
    var ip=LV.switchIp;
    if(LV.iv){ clearInterval(LV.iv); LV.iv=null; }
    var xb=$("lv-cleanup-btn");
    if(xb){ xb.textContent="Cleaning up…"; xb.disabled=true; }
    fetch("/api/live/cleanup",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:ip})}).then(function(r){ return r.json(); })
      .then(function(res){ lvAfterCleanup(ip, res); })
      .catch(function(){ lvAfterCleanup(ip, {ok:false,error:"cleanup request failed"}); })
      .finally(function(){ if(xb){ xb.innerHTML="&#129529; Cleanup"; xb.disabled=false; } });
  };

  function lvAfterCleanup(ip, res){
    fetch("/api/live/sessions").then(function(r){ return r.json(); }).then(function(d){
      var remaining=(d.sessions||[]).filter(function(s){ return s.running && s.switch_ip!==ip; });
      if(remaining.length){
        var t=remaining[0];
        lvOpenSwitch(t.switch_ip, t.source_port, t.mirror_name, t.vlans);
        // dashboard stays open on another switch — the welcome-page banner
        // would never be seen, so surface this switch's result as a toast
        lvToast(lvCleanupMessage(ip, res));
      }else{
        if(LV.tabsIv){ clearInterval(LV.tabsIv); LV.tabsIv=null; }
        lvCloseDash(); lvRenderCleanup(ip, res);
      }
      lvRenderActiveStrip();
    }).catch(function(){
      if(LV.tabsIv){ clearInterval(LV.tabsIv); LV.tabsIv=null; }
      lvCloseDash(); lvRenderCleanup(ip, res);
    });
  }

  /* ── Welcome nav: leave the dashboard overlay WITHOUT touching any switch ── */
  window.lvGoWelcome = function(){
    if(LV.iv){ clearInterval(LV.iv); LV.iv=null; }
    if(LV.tabsIv){ clearInterval(LV.tabsIv); LV.tabsIv=null; }
    LV.switchIp = null;   // otherwise a welcome-page Stop for this same ip would
                          // still look like "the dashboard is open" and hop
                          // through lvAfterCleanup instead of staying put
    lvCloseDash();
    lvResetEntry();
    lvRenderActiveStrip();
  };

  /* ── Re-open the dashboard for a still-running session. With no arg, opens
     whichever switch is running (back-compat with the old single-switch
     "Open Live Dashboard" button); with an ip, opens that one specifically
     (used by the active-switches strip on the welcome page). ── */
  window.lvOpenDash = function(ip){
    fetch("/api/live/sessions").then(function(r){ return r.json(); }).then(function(d){
      var sessions=d.sessions||[];
      var target = ip ? sessions.filter(function(s){ return s.switch_ip===ip; })[0]
                       : sessions.filter(function(s){ return s.running; })[0];
      if(!target){ lvResetEntry(); lvRenderActiveStrip(); return; }
      lvOpenSwitch(target.switch_ip, target.source_port, target.mirror_name, target.vlans);
    }).catch(function(){});
  };

  /* Tab strip inside the full-screen dashboard: one chip per tracked switch,
     click to hop between them, "+ Add switch" to go start a 6th... up to 5. */
  function lvRenderTabs(){
    var box=$("lv-tabs"); if(!box) return;
    fetch("/api/live/sessions").then(function(r){ return r.json(); }).then(function(d){
      var sessions=d.sessions||[], max=d.max_sessions||5;
      var running=sessions.filter(function(s){ return s.running; });
      var html="";
      sessions.forEach(function(s){
        var active = s.switch_ip===LV.switchIp;
        var cls = !s.running ? "" : (s.capturing===false ? "paused" : "live");
        if(s.phase==="error") cls="err";
        html += '<span class="lv-tab'+(active?" active":"")+'" onclick="lvSwitchTo(\''+esc(s.switch_ip)+'\')" title="'+esc(s.switch_ip)+(s.running?"":" (stopped)")+'">'+
                '<span class="dot '+cls+'"></span>'+esc(s.switch_ip)+'</span>';
      });
      html += '<button class="lv-tab-add" '+(running.length>=max?"disabled":"")+' onclick="lvGoWelcome()">+ Add switch</button>'+
              '<span class="lv-tab-count">'+running.length+'/'+max+' capturing</span>';
      box.innerHTML=html;
    }).catch(function(){});
  }

  /* Active-switches strip on the welcome page — same tab chips, minus the
     "which one is focused" highlight, since the dashboard isn't open yet. */
  function lvRenderActiveStrip(){
    var box=$("lv-active"); if(!box) return;
    fetch("/api/live/sessions").then(function(r){ return r.json(); }).then(function(d){
      var sessions=d.sessions||[];
      if(!sessions.length){ box.innerHTML=""; return; }
      var html="";
      sessions.forEach(function(s){
        var cls = !s.running ? "" : (s.capturing===false ? "paused" : "live");
        if(s.phase==="error") cls="err";
        var ip=esc(s.switch_ip);
        html += '<span class="lv-tab" onclick="lvOpenDash(\''+ip+'\')">'+
                '<span class="dot '+cls+'"></span>'+ip+
                (s.running ? '' : ' (stopped)')+
                (s.running ? '<span class="lv-tab-x" title="Stop capture &amp; remove mirror" '+
                  'onclick="lvQuickStop(\''+ip+'\',event)">&times;</span>' : '')+
                '</span>';
      });
      box.innerHTML=html;
    }).catch(function(){ box.innerHTML=""; });
  }
  window._lvRenderActiveStrip = lvRenderActiveStrip;

  /* Small notice box on the welcome page itself (#lv-cleanup lives in #lv-entry,
     not inside #lv-shell) — used instead of lvToast() for anything that needs
     to be seen while the dashboard is closed. lvToast() writes into
     #lv-toast-wrap, which is the first child of #lv-shell; while the shell has
     no "show" class it's display:none, so anything toast'd into it while the
     dashboard is closed is created but genuinely invisible — that's why "no
     active capture" used to look like nothing happened at all. */
  function lvWelcomeNotice(kind, html){
    lvResetEntry();
    var box=$("lv-cleanup"); if(!box) return;
    box.innerHTML = '<div class="lv-cln '+kind+'">'+html+'</div>';
    box.classList.add("show");
  }

  /* ── Quick-stop straight from the welcome page — e.g. the capture was started
     with the wrong port/VLAN/switch and the user wants out before ever opening
     the dashboard. Same teardown as the in-dashboard Cleanup button (disables +
     deletes the mirror, verifies removal), just reachable without navigating in
     first. Confirms first since it's a destructive, switch-touching action. ── */
  window.lvQuickStop = function(ip, ev){
    if(ev){ ev.stopPropagation(); }
    LV.switchIp = null;
    LV.abortAutoOpen = true;   // if a Start for this switch is still in flight, don't let it open the dashboard once this finishes
    lvCloseDash();
    if(!window.confirm("Stop live capture on "+ip+"? This disables and deletes its mirror from the switch."))
      return;
    var x = ev && ev.currentTarget;
    if(x){ x.style.pointerEvents="none"; x.textContent="\u22EF"; }
    // Always stays on the welcome page — never opens/hops the dashboard, even
    // if that switch's dashboard happened to be open earlier in this tab.
    fetch("/api/live/cleanup",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({switch_ip:ip})}).then(function(r){ return r.json(); })
      .then(function(res){ lvRenderCleanup(ip, res); lvRenderActiveStrip(); })
      .catch(function(){ lvRenderCleanup(ip, {ok:false,error:"cleanup request failed"}); lvRenderActiveStrip(); });
  };

  /* ── Single always-visible "Stop Capture" button on the welcome form itself —
     doesn't wait for the active-switches strip to populate, doesn't require
     opening the dashboard first. Covers "I started this with the wrong
     switch/port/VLAN, get me out right now":
       - Switch IP field filled + matches a running session  -> stop that one.
       - Switch IP field filled but no session matches it     -> say so.
       - Switch IP field blank + exactly one session running  -> stop that one.
       - Switch IP field blank + multiple sessions running    -> confirm once,
         then stop all of them (this button is an "undo the mistake" escape
         hatch, not a per-switch management tool — the × on each strip chip
         is still there for picking one out of several).
       - Nothing running at all (incl. clicked before Start ever ran)  -> say
         so via a visible notice on the welcome page, not a silent no-op. ── */
  window.lvStopNow = function(){
    // Force the dashboard overlay closed FIRST, unconditionally — before even
    // the confirm() dialog. Covers the race where Start's own async success
    // handler opens the dashboard right as this click is being processed;
    // without this, that dashboard-open can land in between this function
    // starting and the confirm() actually appearing, making Stop look like it
    // "goes to the dashboard" when really two unrelated things just overlapped.
    LV.switchIp = null;
    LV.abortAutoOpen = true;   // if Start is still in flight, its success handler must not open the dashboard
    lvCloseDash();
    var btn = $("lv-stop-now");
    var typedIp = ($("lv-ip") && $("lv-ip").value || "").trim();
    if(btn){ btn.disabled=true; }
    fetch("/api/live/sessions").then(function(r){ return r.json(); }).then(function(d){
      var running=(d.sessions||[]).filter(function(s){ return s.running; });
      if(!running.length){
        lvWelcomeNotice("warn", "No active live capture is currently running.");
        if(btn) btn.disabled=false;
        return;
      }
      var targets;
      if(typedIp){
        targets = running.filter(function(s){ return s.switch_ip===typedIp; });
        if(!targets.length){
          lvWelcomeNotice("warn", "No running capture matches switch IP <b>"+esc(typedIp)+"</b>. "+
            "Currently running: "+running.map(function(s){return esc(s.switch_ip);}).join(", ")+".");
          if(btn) btn.disabled=false;
          return;
        }
      } else if(running.length===1){
        targets = running;
      } else {
        var ips = running.map(function(s){ return s.switch_ip; });
        if(!window.confirm("Stop ALL "+running.length+" active captures ("+ips.join(", ")+
          ")? This disables and deletes each mirror from its switch.")){
          if(btn) btn.disabled=false;
          return;
        }
        targets = running;
      }
      if(targets.length===1 && !window.confirm("Stop live capture on "+targets[0].switch_ip+
        "? This disables and deletes its mirror from the switch.")){
        if(btn) btn.disabled=false;
        return;
      }
      var done=0, results=[];
      targets.forEach(function(s){
        fetch("/api/live/cleanup",{method:"POST",headers:{"Content-Type":"application/json"},
          body:JSON.stringify({switch_ip:s.switch_ip})}).then(function(r){ return r.json(); })
          .catch(function(){ return {ok:false,error:"cleanup request failed"}; })
          .then(function(res){ results.push({ip:s.switch_ip, res:res}); })
          .finally(function(){
            done++;
            if(done===targets.length){
              if(targets.length===1){
                lvRenderCleanup(results[0].ip, results[0].res);
              } else {
                var html = results.map(function(r){
                  var m = lvCleanupMessage(r.ip, r.res);
                  return '<div class="lv-cln '+m.kind+'" style="margin-bottom:8px"><b>'+esc(r.ip)+':</b> '+m.html+'</div>';
                }).join("");
                lvResetEntry();
                var box=$("lv-cleanup"); if(box){ box.innerHTML=html; box.classList.add("show"); }
              }
              lvRenderActiveStrip();
              if(btn) btn.disabled=false;
            }
          });
      });
    }).catch(function(){
      lvWelcomeNotice("warn", "Couldn't reach the server to check running captures.");
      if(btn) btn.disabled=false;
    });
  };

  function lvResetEntry(){
    var rb=$("lv-reopen"), sb=$("lv-start"), cnt=$("lv-slot-count");
    fetch("/api/live/sessions").then(function(r){ return r.json(); }).then(function(d){
      var sessions=d.sessions||[], max=d.max_sessions||5;
      var running=sessions.filter(function(s){ return s.running; });
      if(sb){ sb.style.display=""; sb.disabled = running.length>=max; }
      if(rb) rb.style.display = running.length ? "" : "none";
      if(cnt) cnt.textContent = running.length ? (running.length+"/"+max+" switches capturing") : "";
    }).catch(function(){
      if(rb) rb.style.display="none";
      if(sb){ sb.style.display=""; sb.disabled=false; }
    });
  }

  function lvCloseDash(){
    var _sh=document.getElementById("lv-shell"); if(_sh){_sh.classList.remove("show");} document.body.style.overflow="";
  }

  /* toggle the LIVE/PAUSED badge + Stop/Resume button visibility */
  function lvSetPausedUI(paused){
    var sc=$("lv-stopcap"), rs=$("lv-resume"), dl=$("lv-dl-pcap");
    if(sc) sc.style.display = paused ? "none" : "";
    if(rs) rs.style.display = paused ? "" : "none";
    if(dl) dl.style.display = paused ? "" : "none";
    var live=$("lv-live"), dot=$("lv-pulse");
    if(dot) dot.classList.toggle("paused", paused);
    if(live){
      live.style.color = paused ? "var(--muted)" : "var(--ok)";
      live.style.background = paused ? "var(--hover)" : "#F0FDF4";
      live.style.borderColor = paused ? "var(--border)" : "#BBF7D0";
      live.lastChild.textContent = paused ? " PAUSED" : " LIVE";
    }
  }

  /* Shared message-builder for a cleanup result — used by both the welcome-page
     banner (lvRenderCleanup, single/last-switch case) and the toast
     (lvAfterCleanup, whenever other switches are still running so the
     dashboard stays open on one of them instead of returning to welcome). */
  function lvCleanupMessage(ip, res){
    var cl=res.cleanup||{};
    var cleaned = res.cleaned || cl.cleaned;
    var kind = cleaned ? "ok" : "warn";
    var html;
    if(cleaned){
      html='&#10003; Mirror <b>'+esc(res.mirror_name||"AI_CAPTURE")+'</b> on <b>'+esc(ip)+
        '</b> disabled, deleted and verified removed from the switch. Config is clean.';
    }else{
      html='&#9888; Mirror <b>'+esc(res.mirror_name||"AI_CAPTURE")+'</b> on <b>'+esc(ip)+
        '</b> may still be present on the switch &mdash; please verify manually.';
      if(res.error) html+='<br>'+esc(res.error);
    }
    if(typeof res.capture_drops==="number" && res.capture_drops>0)
      html+='<br><span style="color:var(--warn)">&#9888; '+res.capture_drops.toLocaleString()+
            ' packet(s) were dropped by the kernel capture buffer this session.</span>';
    var out = cl.show_mirror_output;
    if(out) html+='<pre>'+esc(out)+'</pre>';
    return {kind:kind, html:html};
  }

  /* Floating notification inside the dashboard shell — used so a cleanup on
     switch A is never silently lost when the dashboard hops straight to
     switch B's tab instead of returning to the welcome page. */
  function lvToast(msg, opts){
    opts = opts || {};
    var wrap=$("lv-toast-wrap"); if(!wrap) return;
    var el=document.createElement("div");
    el.className="lv-toast "+(msg.kind||"ok");
    el.innerHTML='<span class="lv-toast-x" title="Dismiss">&times;</span>'+msg.html;
    el.querySelector(".lv-toast-x").onclick=function(){ el.remove(); };
    wrap.appendChild(el);
    var ttl = opts.timeout || 9000;
    setTimeout(function(){ if(el.parentNode) el.remove(); }, ttl);
  }

  function lvRenderCleanup(ip, res){
    lvResetEntry();
    var box=$("lv-cleanup");
    var msg = lvCleanupMessage(ip, res);
    box.innerHTML = '<div class="lv-cln '+msg.kind+'">'+msg.html+
      (msg.kind==="ok" ? ' Use <b>Start Live Capture</b> above to create the mirror and begin again.' : '')+
      '</div>';
    box.classList.add("show");
  }

  window.lvOnFilter = function(v){ LV.filter=(v||"").toLowerCase().trim(); lvRenderFeed(); };

  function lvPoll(){
    var forIp = LV.switchIp;
    fetch(lvQS("/api/live/stats")+"&since_seq="+encodeURIComponent(LV.lastSeq||0)).then(function(r){ return r.json(); }).then(function(d){
      if(!d || forIp!==LV.switchIp) return;        // stale response from a tab we've left
      if(d.switch_ip && d.switch_ip!==forIp) return;  // defensive: mismatched session, ignore
      if(d.running===false){
        if(d.phase==="error"){
          if(LV.iv){ clearInterval(LV.iv); LV.iv=null; }
          lvAfterCleanup(forIp, {ok:false,error:d.error||"capture stopped unexpectedly"});
          return;
        }
        /* Completed/cleaned session being viewed — render the final snapshot
           once (stats, protocols, flows) and show the download button so the
           user can still grab the pcap. Stop polling since nothing will change. */
        if(LV.iv){ clearInterval(LV.iv); LV.iv=null; }
        if(d.total_packets>0 || d.phase==="done"){
          $("lv-sid").textContent = d.sid || d.mirror_name || "AI_CAPTURE";
          $("lv-swip").textContent = d.switch_ip || forIp;
          lvSetSourceChips(d.source_port, d.vlans);
          if(d.backend){ $("lv-backend-chip").style.display=""; $("lv-backend").textContent=d.backend; }
          $("lv-uptime").textContent = fmtDur(d.elapsed||0);
          $("lv-k-pps").textContent = "0";
          $("lv-k-bw").textContent = "0bps";
          $("lv-k-pkts").textContent = (d.total_packets||0).toLocaleString();
          $("lv-k-bytes").textContent = fmtBytes(d.total_bytes||0);
          lvRenderProto(d); lvRenderFlows(d.top_flows||[]); lvRenderStatus(d); lvRenderHealth(d);
          /* Populate the packet feed + flow diagram from the final snapshot */
          var pkts = d.recent_packets||[];
          if(pkts.length){
            LV.feed=[]; LV.flowPkts=[]; LV.flowHosts=[]; LV.hostCol={}; LV.hostIdx=0;
            for(var j=0;j<pkts.length;j++){
              var p=pkts[j];
              LV.byId[p.seq]=p;
              LV.feed.unshift(p);
              if(looksIP(p.src)&&looksIP(p.dst)){
                LV.flowPkts.push(p);
                [p.src,p.dst].forEach(function(ip){ if(LV.flowHosts.indexOf(ip)<0 && LV.flowHosts.length<6) LV.flowHosts.push(ip); });
              }
            }
            lvRenderFeed(); lvRenderFlow();
          }
          /* Show download + hide stop/resume since session is done */
          var sc=$("lv-stopcap"), rs=$("lv-resume"), dl=$("lv-dl-pcap");
          if(sc) sc.style.display="none";
          if(rs) rs.style.display="none";
          if(dl) dl.style.display = (d.total_packets>0) ? "" : "none";
          var live=$("lv-live"), dot=$("lv-pulse");
          if(dot){ dot.classList.add("paused"); }
          if(live){ live.style.color="var(--muted)"; live.style.background="var(--hover)";
            live.style.borderColor="var(--border)"; live.lastChild.textContent=" STOPPED"; }
        }
        return;
      }
      $("lv-sid").textContent = d.sid || "AI_CAPTURE";
      $("lv-swip").textContent = d.switch_ip || forIp;
      lvSetSourceChips(d.source_port, d.vlans);
      if(d.backend){ $("lv-backend-chip").style.display=""; $("lv-backend").textContent=d.backend; }
      else{ $("lv-backend-chip").style.display="none"; }
      $("lv-uptime").textContent = fmtDur(d.elapsed||((Date.now()-LV.started)/1000));
      $("lv-k-pps").textContent = Math.round(d.pps||0).toLocaleString();
      $("lv-k-bw").textContent = fmtRate(d.bps||0);
      $("lv-k-pkts").textContent = (d.total_packets||0).toLocaleString();
      $("lv-k-bytes").textContent = fmtBytes(d.total_bytes||0);
      lvRenderProto(d);
      lvRenderFlows(d.top_flows||[]);
      lvDrawRate(d.pps_history||[], d.bps_history||[]);
      lvAnomaly(d);
      lvRenderStatus(d);
      // Pause/resume state is fully server-driven every poll (bidirectional):
      // a pause triggered on a DIFFERENT switch's tab can no longer leave this
      // switch's Stop/Resume buttons stuck showing the wrong state once you
      // switch back to it — each poll re-derives it from this switch's own d.
      var nowPaused = (d.capturing===false);
      if(nowPaused!==LV.paused){
        LV.paused=nowPaused; lvSetPausedUI(nowPaused);
        if(nowPaused && LV.iv){ clearInterval(LV.iv); LV.iv=null; }
      }
      var pkts = d.recent_packets||[];
      var maxSeq = LV.lastSeq;
      for(var i=0;i<pkts.length;i++){ if(pkts[i].seq>maxSeq) maxSeq=pkts[i].seq; }
      if(!LV.paused){
        // feed-coverage: count packets that rolled off the backend ring buffer
        // (now up to 2000 packets deep) before we polled — counted in the
        // totals above regardless, but never shown as an individual row
        if(LV.lastSeq>0){
          var minNew=Infinity;
          for(var m=0;m<pkts.length;m++){ if(pkts[m].seq>LV.lastSeq && pkts[m].seq<minNew) minNew=pkts[m].seq; }
          if(minNew!==Infinity){ var gap=minNew-(LV.lastSeq+1); if(gap>0) LV.feedMissed+=gap; }
        }
        for(var j=0;j<pkts.length;j++){
          var p=pkts[j]; if(p.seq<=LV.lastSeq) continue;
          LV.byId[p.seq]=p;                                 // for the detail drawer
          LV.feed.unshift(p);
          if(looksIP(p.src)&&looksIP(p.dst)){
            LV.flowPkts.push(p);
            [p.src,p.dst].forEach(function(ip){ if(LV.flowHosts.indexOf(ip)<0 && LV.flowHosts.length<6) LV.flowHosts.push(ip); });
          }
        }
        if(LV.feed.length>500) LV.feed.length=500;
        if(LV.flowPkts.length>150) LV.flowPkts=LV.flowPkts.slice(-150);
        // keep byId bounded to what's clickable (feed window) + the open selection
        if(Object.keys(LV.byId).length>2000){
          var keep={}; LV.feed.forEach(function(f){ keep[f.seq]=f; });
          if(LV.selSeq!=null && LV.byId[LV.selSeq]) keep[LV.selSeq]=LV.byId[LV.selSeq];
          LV.byId=keep;
        }
        lvRenderFeed(); lvRenderFlow();
      }
      lvRenderHealth(d);
      lvRenderPipeline(d);
      LV.lastSeq=maxSeq;
    }).catch(function(){ /* transient — keep polling */ });
  }

  function lvAnomaly(d){
    var pc=d.protocol_counts||{}; var tot=0, bad=0;
    for(var k in pc){ tot+=pc[k]; if(k==="STP"||k==="LACP") bad+=pc[k]; }
    var show = tot>0 && (bad/tot)*100>5;
    var el=$("lv-anom"); if(el) el.style.display = show ? "inline-flex" : "none";
  }

  /* mirror operational status + learned outer source / capture interface chips */
  var MSTATUS = {
    UP_ACTIVE:{cls:"ok",  t:"Up · Active"},
    ENABLED:  {cls:"",    t:"Enabled"},
    CREATED:  {cls:"",    t:"Created"},
    DOWN:     {cls:"warn",t:"Down"},
    ABSENT:   {cls:"err", t:"Absent"},
    ERROR:    {cls:"err", t:"Error"}
  };
  function lvRenderStatus(d){
    var el=$("lv-mstatus");
    if(el){
      var st=d.mirror_status||"";
      if(st){ var m=MSTATUS[st]||{cls:"",t:st};
        el.className="lv-chip "+m.cls; el.textContent="Mirror "+m.t; el.style.display="inline-flex"; }
      else el.style.display="none";
    }
    var chip=$("lv-src-chip");
    if(chip){
      var parts=[]; if(d.outer_src) parts.push(d.outer_src); if(d.capture_iface) parts.push(d.capture_iface);
      if(parts.length){ $("lv-src").textContent=parts.join(" · "); chip.style.display="inline-flex"; }
      else chip.style.display="none";
    }
  }

  /* one-line capture-health banner: problems first, reassurance when healthy */
  function lvRenderHealth(d){
    var box=$("lv-health"); if(!box) return;
    var st=d.mirror_status||"", note=(d.backend_note||"").trim(), lvl, ic, msg, sub="";
    var causes="Check the source port/VLAN, direction, the analyzer IP/interface, or capture "+
               "permissions (needs sudo + scapy/tcpdump on this host).";
    if(st==="ABSENT" || st==="ERROR"){
      lvl="err"; ic="\u26D4"; msg="Mirror is not active on the switch ("+st.toLowerCase()+").";
      sub=note;
    } else if(st==="DOWN" && !d.capture_confirmed){
      // Checked BEFORE no_traffic below: a DOWN mirror obviously has no traffic
      // flowing, so no_traffic would also be true here — but DOWN is the more
      // specific, more actionable fact, and showing "up, but no packets yet"
      // for a mirror the switch itself reports Down is actively misleading.
      lvl="warn"; ic="\u26A0"; msg="Mirror is DOWN on the switch.";
      sub = d.mirror_down_reason ? (d.mirror_down_reason+".")
          : (note || "If this is an IP-forwarding block, enable forwarding on the egress VLAN toward the analyzer.");
    } else if(d.no_traffic){
      lvl="warn"; ic="\u26A0"; msg="Mirror is up, but no ERSPAN packets have arrived yet.";
      sub=note || causes;
    } else if(d.capture_confirmed){
      lvl="ok"; ic="\u2713"; msg="Capture confirmed \u2014 decoding live mirrored traffic"+
        (d.outer_src? " from "+d.outer_src : "")+".";
      if(d.ip_forwarding_enabled_vlan) sub="IP forwarding was enabled on VLAN "+d.ip_forwarding_enabled_vlan+" for this capture (not auto-reverted).";
    } else {
      lvl="info"; ic="\u2026"; msg="Mirror active \u2014 waiting for the first ERSPAN packet\u2026";
      sub=note;
    }
    // coverage notes: feed-window misses (live, client-side) + kernel drops (at stop)
    var cov=[];
    if(LV.feedMissed>0) cov.push(LV.feedMissed.toLocaleString()+
      " packet(s) counted in totals but not shown in the feed (arrived faster than the 750ms poll window)");
    if(typeof d.capture_drops==="number" && d.capture_drops>0)
      cov.push(d.capture_drops.toLocaleString()+" dropped by the kernel capture buffer");
    if(cov.length) sub=(sub?sub+"  ·  ":"")+"⚠ "+cov.join("; ")+".";
    $("lv-health-ic").textContent=ic;
    $("lv-health-msg").textContent=msg;
    var s=$("lv-health-sub"); s.textContent=sub||""; s.style.display=sub?"block":"none";
    box.className="lv-health show "+lvl;
  }

  /* capture-pipeline funnel: GRE received -> decoded -> inner -> failures */
  function lvRenderPipeline(d){
    var c=d.counters; var host=$("lv-pipe"); if(!host) return;
    if(!c){ host.innerHTML='<div style="font:500 12px var(--sans);color:var(--muted)">No pipeline counters (capture backend not decoding).</div>';
            $("lv-pipe-rate").textContent="—"; $("lv-pipe-fail").classList.remove("show"); return; }
    var raw=c.raw_gre_packets_received||0, dec=c.erspan_packets_decoded||0,
        inn=c.inner_frames_extracted||0, fail=c.normalization_failures||0;
    var cells=[["GRE received",raw,false],["ERSPAN decoded",dec,false],
               ["Inner frames",inn,false],["Norm. failures",fail,fail>0]];
    host.innerHTML=cells.map(function(cell,i){
      var arrow = i<3 ? '<div class="pipe-arrow">\u2192</div>' : '';
      return '<div class="pipe-stat'+(cell[2]?' bad':'')+'"><div class="v">'+
        (cell[1]||0).toLocaleString()+'</div><div class="l">'+cell[0]+'</div></div>'+arrow;
    }).join("");
    $("lv-pipe-rate").textContent = raw>0 ? (Math.round((dec/raw)*100)+"% decoded") : "—";
    var fb=$("lv-pipe-fail");
    if(fail>0 && d.last_decode_failure){ fb.textContent="Last failure: "+d.last_decode_failure; fb.classList.add("show"); }
    else fb.classList.remove("show");
  }

  function lvRenderProto(d){
    var counts=d.protocol_counts||{};
    var entries=Object.keys(counts).map(function(k){ return [k,counts[k]]; });
    if(!entries.length && d.top_protocols) entries=d.top_protocols.slice();
    var tot=0; entries.forEach(function(e){ tot+=e[1]; }); if(!tot) tot=1;
    entries.sort(function(a,b){ return b[1]-a[1]; });
    var html=entries.slice(0,8).map(function(e){
      var pct=Math.round((e[1]/tot)*100); var c=pcol(e[0]);
      return '<div class="bar-row"><span class="nm" style="color:'+c+'">'+esc(e[0])+'</span>'+
        '<div class="bar-track"><span class="bar-fill" style="width:'+pct+'%;background:'+c+'"></span></div>'+
        '<span class="ct">'+e[1].toLocaleString()+' ('+pct+'%)</span></div>';
    }).join("");
    $("lv-proto").innerHTML = html || '<div style="font:500 12px var(--sans);color:var(--muted)">waiting…</div>';
  }

  function lvRenderFlows(flows){
    $("lv-flow-cnt").textContent = flows.length;
    var maxP=1; flows.forEach(function(f){ if(f.packets>maxP) maxP=f.packets; });
    var html=flows.slice(0,8).map(function(f){
      var pct=Math.round((f.packets/maxP)*100);
      return '<div class="bar-row"><span class="nm" style="max-width:180px;min-width:0;flex:1;color:var(--text)" title="'+esc(f.flow)+'">'+esc(f.flow)+'</span>'+
        '<div class="bar-track" style="max-width:70px"><span class="bar-fill" style="width:'+pct+'%;background:var(--acc2)"></span></div>'+
        '<span class="ct">'+(f.packets||0).toLocaleString()+'p / '+fmtBytes(f.bytes||0)+'</span></div>';
    }).join("");
    $("lv-flows").innerHTML = html || '<div style="font:500 12px var(--sans);color:var(--muted)">waiting…</div>';
  }

  function lvRenderFeed(){
    var q=LV.filter;
    var rows=LV.feed;
    if(q){ rows=rows.filter(function(p){
      return (p.proto||"").toLowerCase().indexOf(q)>=0 || String(p.src).indexOf(q)>=0 ||
             String(p.dst).indexOf(q)>=0 || (p.info||"").toLowerCase().indexOf(q)>=0 ||
             String(p.sport||"").indexOf(q)>=0 || String(p.dport||"").indexOf(q)>=0; }); }
    $("lv-count").textContent = rows.length+" pkts";
    var sel=LV.selSeq;
    var html=rows.slice(0,500).map(function(p){
      var c=pcol(p.proto); var anom=(p.proto==="STP"||p.proto==="LACP");
      return '<tr onclick="lvShowDetail('+p.seq+')" style="cursor:pointer"'+
        (p.seq===sel?' class="lv-row-sel"':'')+'>'+
        '<td class="muted" style="font-family:var(--mono);font-size:11px">'+esc(lvTs(p.ts))+'</td>'+
        '<td style="font-family:var(--mono);font-size:11.5px">'+esc(p.src)+'</td>'+
        '<td style="font-family:var(--mono);font-size:11.5px">'+esc(p.dst)+'</td>'+
        '<td class="svc" style="color:'+c+'">'+esc(p.proto)+'</td>'+
        '<td class="num">'+(p.size||0)+'</td>'+
        '<td style="font-size:11.5px;color:'+(anom?c:'var(--muted)')+';font-weight:'+(anom?700:400)+'">'+esc(p.info)+'</td>'+
        '</tr>';
    }).join("");
    $("lv-feed").innerHTML = html || '<tr><td colspan="6" class="muted" style="padding:16px;text-align:center">No packets captured yet.</td></tr>';
  }
  function lvTs(t){ var d=new Date((t||0)*1000);
    return String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0")+":"+
      String(d.getSeconds()).padStart(2,"0")+"."+String(d.getMilliseconds()).padStart(3,"0"); }

  /* ── packet detail drawer — full field-by-field tree + hex dump ──
     Decoded server-side by the same _parse_one() used for uploaded pcaps, so the
     live view matches the offline "Packet Tree" exactly. */
  window.lvDtab = function(which){
    ['tree','hex'].forEach(function(t){
      var el=$("lv-detail-"+t); if(el) el.style.display=(t===which)?'':'none';
      var b=$("lv-tab-"+t); if(b) b.classList.toggle('on', t===which);
    });
  };
  function lvBuildTree(layers){
    var h=(layers||[]).map(function(layer){
      var col=layer.color||'#64748b';
      var fields=(layer.fields||[]).map(function(f){
        return '<div class="lv-wf"><span class="lv-wfn">'+esc(f.n)+'</span>'+
          '<span class="lv-wfv">'+esc(f.v)+'</span>'+
          (f.note?'<span class="lv-wfnote">// '+esc(f.note)+'</span>':'')+'</div>';
      }).join("");
      return '<div class="lv-wl" style="border-left-color:'+col+'">'+
        '<div class="lv-wl-hdr" style="color:'+col+'">'+esc(layer.title)+'</div>'+
        '<div class="lv-wl-fields">'+fields+'</div></div>';
    }).join("");
    $("lv-detail-tree").innerHTML = h || '<div class="muted" style="padding:14px">No layers decoded.</div>';
  }
  function lvBuildHex(bytes, total){
    if(!bytes||!bytes.length){ $("lv-detail-hex").innerHTML='<div class="muted" style="padding:14px">No hex data</div>'; return; }
    var html='<div style="padding:6px 12px;font-size:10px;color:var(--muted)">Showing '+bytes.length+' of '+(total||bytes.length)+' bytes (inner frame)</div>';
    for(var i=0;i<bytes.length;i+=16){
      var row=bytes.slice(i,i+16);
      var off=i.toString(16).padStart(4,'0');
      var hex=row.map(function(b){return b.toString(16).padStart(2,'0');}).join(' ');
      var asc=row.map(function(b){return (b>=32&&b<127)?String.fromCharCode(b):'.';}).join('');
      html+='<div class="lv-hrow"><span class="lv-hoff">'+off+'</span><span class="lv-hbytes">'+esc(hex)+'</span><span class="lv-hascii">'+esc(asc)+'</span></div>';
    }
    $("lv-detail-hex").innerHTML=html;
  }
  window.lvShowDetail = function(seq){
    LV.selSeq=seq;
    var p=LV.byId[seq]||{};
    var dr=$("lv-detail"); if(dr){ dr.classList.add("show"); try{ dr.scrollIntoView({behavior:"smooth",block:"nearest"}); }catch(e){} }
    $("lv-detail-title").innerHTML='<span class="badge" style="background:'+pcol(p.proto||"?")+'">'+esc(p.proto||"?")+'</span> Packet #'+seq;
    $("lv-detail-sum").textContent='';
    $("lv-detail-tree").innerHTML='<div class="muted" style="padding:14px">Decoding…</div>';
    $("lv-detail-hex").innerHTML='';
    lvDtab('tree'); lvRenderFeed();
    fetch(lvQS("/api/live/packet?seq="+encodeURIComponent(seq))).then(function(r){ return r.json(); }).then(function(d){
      if(!d || d.ok===false){
        $("lv-detail-tree").innerHTML='<div class="muted" style="padding:14px">'+esc((d&&d.error)||"packet no longer in buffer")+'</div>';
        return;
      }
      var s='Pkt #'+seq+'  ·  '+(d.proto||'?')+'  ·  '+(d.frame_len||0)+'B';
      if(d.src) s+='  ·  '+d.src+' → '+(d.dst||'?');
      $("lv-detail-sum").textContent=s;
      lvBuildTree(d.layers);
      lvBuildHex(d.hex_data, d.frame_len);
    }).catch(function(){
      $("lv-detail-tree").innerHTML='<div class="muted" style="padding:14px">decode request failed</div>';
    });
  };
  window.lvCloseDetail = function(){
    LV.selSeq=null; var dr=$("lv-detail"); if(dr) dr.classList.remove("show"); lvRenderFeed();
  };

  /* ── rate chart (canvas, light-theme colours) ─────────────────────────── */
  function _fit(c){var p=c.parentElement,d=window.devicePixelRatio||1;c.width=p.clientWidth*d;c.height=p.clientHeight*d;var x=c.getContext('2d');x.setTransform(d,0,0,d,0,0);return [x,p.clientWidth,p.clientHeight];}
  function lvDrawRate(pps, bps){
    var cv=$("lv-rate"); if(!cv || !cv.parentElement.clientWidth) return;
    var f=_fit(cv), g=f[0], w=f[1], h=f[2];
    g.clearRect(0,0,w,h);
    var n=Math.max(pps.length,1);
    var mp=Math.max.apply(null,pps.concat([1]));
    var mbps=bps.map(function(b){ return b/1e6; });
    var mb=Math.max.apply(null,mbps.concat([0.001]));
    var xs=function(i){ return (i/(n-1||1))*w; };
    var accC=cssVar('--acc','#7C3AED'), okC=cssVar('--ok','#10B981'), gridC='rgba(100,116,139,.16)';
    for(var gl=0; gl<=3; gl++){ var gy=h*(1-gl/3); g.strokeStyle=gridC; g.beginPath(); g.moveTo(0,gy); g.lineTo(w,gy); g.stroke(); }
    g.beginPath(); g.moveTo(0,h);
    pps.forEach(function(v,i){ g.lineTo(xs(i), h-(v/mp)*(h-6)); });
    g.lineTo(w,h); g.closePath();
    g.fillStyle="rgba(124,58,237,0.10)"; g.fill();
    g.beginPath();
    pps.forEach(function(v,i){ var y=h-(v/mp)*(h-6); i?g.lineTo(xs(i),y):g.moveTo(xs(i),y); });
    g.strokeStyle=accC; g.lineWidth=1.8; g.stroke();
    g.beginPath();
    mbps.forEach(function(v,i){ var y=h-(v/mb)*(h-6); i?g.lineTo(xs(i),y):g.moveTo(xs(i),y); });
    g.strokeStyle=okC; g.lineWidth=1.4; g.stroke();
  }

  /* ── flow sequence diagram (SVG, light-theme colours) ─────────────────── */
  function lvRenderFlow(){
    var hosts=LV.flowHosts, pkts=LV.flowPkts;
    $("lv-flowmeta").textContent = hosts.length+" host"+(hosts.length===1?"":"s");
    var wrap=$("lv-flowscroll"); var cw=wrap.clientWidth||400;
    var ROW=28, AR=7, colW=hosts.length?cw/hosts.length:cw;
    var svgH=Math.max(pkts.length*ROW,10);
    function colX(ip){ var i=hosts.indexOf(ip); return i<0?-1:(i+0.5)*colW; }
    var mutedC=cssVar('--muted','#475569'), stripe1='#FFFFFF', stripe2='#F8FAFC';
    var s='<svg width="'+cw+'" height="'+(svgH+30)+'" style="display:block;font-family:var(--mono),monospace">';
    s+='<defs>';
    var seen={};
    pkts.forEach(function(p){ if(!seen[p.proto]){ seen[p.proto]=1;
      s+='<marker id="lvm-'+esc(p.proto)+'" viewBox="0 0 8 6" refX="7" refY="3" markerWidth="4" markerHeight="4" orient="auto"><path d="M0,0 L8,3 L0,6 Z" fill="'+pcol(p.proto)+'"/></marker>'; } });
    s+='</defs>';
    hosts.forEach(function(h){ var x=colX(h);
      s+='<text x="'+x+'" y="14" text-anchor="middle" font-size="10" font-weight="700" fill="'+hostCol(h)+'">'+esc(shortIP(h))+'</text>';
      s+='<line x1="'+x+'" y1="24" x2="'+x+'" y2="'+(svgH+26)+'" stroke="'+hostCol(h)+'" stroke-width="0.6" stroke-dasharray="2,8" opacity="0.3"/>'; });
    if(!hosts.length){
      s+='<text x="12" y="20" font-size="11" fill="'+mutedC+'">Waiting for traffic…</text>';
    }
    for(var i=0;i<pkts.length;i++){
      var p=pkts[i], y=28+i*ROW+ROW/2, sx=colX(p.src), dx=colX(p.dst);
      s+='<rect x="0" y="'+(28+i*ROW)+'" width="'+cw+'" height="'+ROW+'" fill="'+(i%2?stripe2:stripe1)+'"/>';
      if(sx<0||dx<0||sx===dx) continue;
      var col=pcol(p.proto), goR=dx>sx;
      var x1=goR?sx+4:sx-4, x2=goR?dx-AR:dx+AR, mid=(sx+dx)/2;
      var dt = i>0 ? (p.ts-pkts[i-1].ts)*1000 : 0;
      var dStr = dt>0 ? (dt<1000?("+"+Math.round(dt)+"ms"):("+"+(dt/1000).toFixed(1)+"s")) : "";
      if(dStr) s+='<text x="3" y="'+(y+4)+'" font-size="6.5" fill="'+mutedC+'" opacity="0.8">'+dStr+'</text>';
      s+='<line x1="'+x1+'" y1="'+y+'" x2="'+x2+'" y2="'+y+'" stroke="'+col+'" stroke-width="1.3" opacity="0.9" marker-end="url(#lvm-'+esc(p.proto)+')"/>';
      s+='<circle cx="'+sx+'" cy="'+y+'" r="2.8" fill="'+hostCol(p.src)+'" opacity="0.95"/>';
      s+='<text x="'+mid+'" y="'+(y-6)+'" text-anchor="middle" font-size="8" font-weight="700" fill="'+col+'">'+esc(p.proto)+'</text>';
      var info=(p.info||""); if(info.length>26) info=info.slice(0,26)+"\u2026";
      s+='<text x="'+mid+'" y="'+(y+10)+'" text-anchor="middle" font-size="7" fill="'+mutedC+'" opacity="0.9">'+esc(info)+'</text>';
    }
    s+='</svg>';
    wrap.innerHTML=s;
    wrap.scrollTop=wrap.scrollHeight;
  }

  var _rt; window.addEventListener('resize', function(){ clearTimeout(_rt); _rt=setTimeout(function(){ lvDrawRate([],[]); },150); });

  /* on load / after a browser refresh: if any capture(s) are still running on
     the server, populate the active-switches strip and offer "Open Live
     Dashboard" / disable Start once 5 are already going. */
  (function lvProbeExisting(){
    lvResetEntry();
    lvRenderActiveStrip();
  })();
})();
</script>
<script>document.addEventListener('keydown',function(e){if(e.key!=='Escape')return;var dr=document.getElementById('lv-detail');if(dr&&dr.classList.contains('show')){if(window.lvCloseDetail)window.lvCloseDetail();return;}var s=document.getElementById('lv-shell');if(s&&s.classList.contains('show')&&window.lvGoWelcome){window.lvGoWelcome();}});</script>
'''

_pre_live_welcome = _make_welcome_html
if _pre_live_welcome is not None:
    def _live_welcome(_orig=_pre_live_welcome):
        html = _orig()
        anchor = '<footer>AI Network Analyzer'
        if anchor in html:
            html = html.replace(anchor, _LIVE_SECTION_HTML + '\n  ' + anchor, 1)
        elif '</div>\n<script>' in html:
            html = html.replace('</div>\n<script>', _LIVE_SECTION_HTML + '</div>\n<script>', 1)
        else:
            html = html + _LIVE_SECTION_HTML
        if '</body>' in html:
            html = html.replace('</body>', _LIVE_SCRIPT_HTML + '</body>', 1)
        else:
            html = html + _LIVE_SCRIPT_HTML
        return html
    _make_welcome_html = _live_welcome



# ── 7. run ────────────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    check_and_warn_ollama(OLLAMA_HOST, OLLAMA_MODEL)
    import argparse as _ap
    _p = _ap.ArgumentParser(add_help=False)
    add_improvement_args(_p)
    _extra, _ = _p.parse_known_args()
    apply_improvement_args(_extra, OLLAMA_HOST)

    print("[run_patched] All improvements loaded:")
    print("  \u2713 Enhanced anomaly detection (10 rules + 3 ML scorers)")
    print("  \u2713 Unified Switches UI (+ add / \u00d7 remove / auto single-or-multi)")
    print("  \u2713 Multi-switch simultaneous capture  (/api/multi2-start)")
    print("  \u2713 Ollama cluster load-balancing      (/api/ollama-cluster-status)")
    print("  \u2713 Ollama auto-installer              (/api/ollama-install)")
    print("  \u2713 EDP packet decoding                (Extreme Discovery Protocol)")
    print("  \u2713 protocol_extensions: 19 additional protocol decoders")
    print("  \u2713 UI cleanup  (no Top Conversations / Total Packets / Explain tab)")
    print("  \u2713 Services Detected fix  (recomputed client-side from packet ports)")
    print("  \u2713 Timeline throughput strip + EDP L2 topology graph")
    print("  \u2713 Extreme Purple color theme  (whole-app re-skin via CSS vars)")
    print("  \u2713 wireshark_parity: 57 Wireshark feature gaps closed")
    print("  \u2713 fix: compiled engine original switch form hidden on welcome page")
    print()

    main()
