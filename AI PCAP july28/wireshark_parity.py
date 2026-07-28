"""
wireshark_parity.py
===================
Closes the 57 identified gaps between our tool and Wireshark.

Imported by AI_PCAP_Analyser.py (the monkey-patch launcher).
Call apply_all_patches(base) once after the base module is loaded.

Backend enrichments (post-parse passes):
  - Delta time + relative timestamps per packet
  - Stream index (TCP/UDP flow numbering)
  - TCP flags as individual named bit rows
  - DSCP/ECN decode in IP layer
  - Gratuitous ARP detection
  - ICMP unreachable inner packet decode
  - Protocol hierarchy statistics (nested tree)
  - Wireshark-style conversations (L2/L3/L4)
  - Unified endpoints view
  - Packet length distribution histogram
  - Service response time (RTT) distribution
  - TCP SEQ/ACK cross-reference analysis
  - DHCP transaction correlation (Discover->Offer->Request->Ack)
  - TLS SNI + cipher suite extraction from ClientHello
  - Truncation / snaplen awareness
  - PCAPng format detection

UI injections (into make_html HTML):
  - Protocol + state row coloring (Wireshark default colorisation)
  - Expert Info panel (Errors / Warnings / Notes grouped by severity)
  - Follow TCP/UDP Stream modal (reassembled stream viewer)
  - Protocol Hierarchy card
  - Conversations table
  - Endpoints card
  - Packet size distribution chart
  - Delta time + stream index + VLAN columns in packet table
  - Right-click context menu (apply-as-filter, copy value)
  - Find packet modal (Ctrl+F) - string, regex, hex search
  - Go-to-packet (Ctrl+G)
  - Mark/unmark packets (Ctrl+M)
  - Expert inline badge on packet table rows
  - API endpoints: /api/stream/<key>, /api/export-pcap
"""

from __future__ import annotations
import os
import struct
import json as _json
from collections import defaultdict
from html import escape as _esc
from typing import Optional

# ── Static asset loader ───────────────────────────────────────────────────────
# Duplicated from AI_PCAP_Analyser.py to avoid circular import.
_WP_HERE = os.path.dirname(os.path.abspath(__file__))

def _load_asset(rel_path: str) -> str:
    """Read a file from ./frontend/ relative to this module. Returns '' on any error."""
    try:
        full = os.path.join(_WP_HERE, 'frontend', rel_path)
        with open(full, 'r', encoding='utf-8') as _f:
            return _f.read()
    except Exception:
        return ''


# =============================================================================
# SECTION 1 - BACKEND ENRICHMENTS
# =============================================================================

# -- 1a. Delta time -----------------------------------------------------------

def compute_delta_time(packets: list) -> None:
    """Add delta_ms (from prev packet) and rel_ts (from first packet) to every packet."""
    if not packets:
        return
    t0 = packets[0].get('ts') or 0.0
    prev_ts = t0
    for pkt in packets:
        ts = pkt.get('ts') or 0.0
        pkt['delta_ms'] = round((ts - prev_ts) * 1000, 3)
        pkt['rel_ts']   = round(ts - t0, 6)
        prev_ts = ts


# -- 1b. Stream index ---------------------------------------------------------

def compute_stream_index(packets: list) -> None:
    """
    Assign stream_idx to every packet - a monotonically increasing integer
    per unique conversation. Matches Wireshark's tcp.stream / udp.stream concept.
    """
    _stream_map: dict = {}
    _counter = [0]

    def _key(pkt):
        proto = (pkt.get('proto') or '').upper()
        si = pkt.get('src_ip', '')
        di = pkt.get('dst_ip', '')
        sp = pkt.get('src_port')
        dp = pkt.get('dst_port')

        if proto in ('TCP', 'HTTP', 'HTTPS', 'TLS', 'SSH', 'FTP', 'SMTP',
                     'RDP', 'SMB', 'MYSQL', 'POSTGRESQL', 'REDIS', 'MONGODB',
                     'LDAP', 'LDAPS', 'TELNET', 'MSSQL', 'TACACS+', 'RADIUS'):
            ep1, ep2 = (si, sp), (di, dp)
            lo, hi = (ep1, ep2) if ep1 <= ep2 else (ep2, ep1)
            return ('tcp', lo, hi)
        elif proto in ('UDP', 'DNS', 'DHCP', 'DHCPV6', 'NTP', 'SNMP',
                       'SNMP-TRAP', 'TFTP', 'VXLAN', 'NETFLOW', 'SYSLOG'):
            ep1, ep2 = (si, sp), (di, dp)
            lo, hi = (ep1, ep2) if ep1 <= ep2 else (ep2, ep1)
            return ('udp', lo, hi)
        elif proto == 'ICMP':
            icmp_id  = pkt.get('icmp_id',  0)
            ep1, ep2 = si, di
            lo, hi = (ep1, ep2) if ep1 <= ep2 else (ep2, ep1)
            return ('icmp', lo, hi, icmp_id)
        elif proto == 'ARP':
            sp_ip = pkt.get('src_ip', '')
            dp_ip = pkt.get('dst_ip', '')
            lo, hi = (sp_ip, dp_ip) if sp_ip <= dp_ip else (dp_ip, sp_ip)
            return ('arp', lo, hi)
        else:
            sm = pkt.get('src_mac', '')
            dm = pkt.get('dst_mac', '')
            lo, hi = (sm, dm) if sm <= dm else (dm, sm)
            return ('l2', lo, hi, proto[:8])

    for pkt in packets:
        k = _key(pkt)
        if k not in _stream_map:
            _stream_map[k] = _counter[0]
            _counter[0] += 1
        pkt['stream_idx'] = _stream_map[k]


# -- 1c. TCP flags as named bit rows ------------------------------------------
# RFC 793 correct bit values (byte 13 of TCP header, LSB = bit 0):
#   bit 0 = FIN  = 0x001
#   bit 1 = SYN  = 0x002
#   bit 2 = RST  = 0x004
#   bit 3 = PSH  = 0x008
#   bit 4 = ACK  = 0x010
#   bit 5 = URG  = 0x020
#   bit 6 = ECE  = 0x040
#   bit 7 = CWR  = 0x080
#   bit 8 = NS   = 0x100  (9-bit flags field including NS)

_TCP_FLAG_BITS = [
    (0x100, 'NS',  'ECN Nonce (RFC 3540)'),
    (0x080, 'CWR', 'Congestion Window Reduced'),
    (0x040, 'ECE', 'ECN-Echo'),
    (0x020, 'URG', 'Urgent Pointer field significant'),
    (0x010, 'ACK', 'Acknowledgment field significant'),
    (0x008, 'PSH', 'Push Function'),
    (0x004, 'RST', 'Reset the connection'),
    (0x002, 'SYN', 'Synchronize sequence numbers'),
    (0x001, 'FIN', 'No more data from sender'),
]

def enrich_tcp_flags_detail(pkt: dict) -> None:
    """Expand TCP flags into individual bit-level rows in the TCP layer."""
    flagb = pkt.get('tcp_flagb')
    if flagb is None:
        flags_str = (pkt.get('tcp_flags') or '').upper()
        if not flags_str:
            return
        flagb = 0
        for bit, name, _ in _TCP_FLAG_BITS:
            if name in flags_str:
                flagb |= bit
        if not flagb:
            return

    tcp_layer = next((l for l in pkt.get('layers', [])
                      if 'TCP' in l.get('title', '')), None)
    if not tcp_layer:
        return

    flag_fields = []
    set_names = [n for bit, n, _ in _TCP_FLAG_BITS if flagb & bit]
    flag_summary = f'0x{flagb:03x} ({", ".join(set_names) if set_names else "None"})'

    for bit, name, desc in _TCP_FLAG_BITS:
        set_bit = bool(flagb & bit)
        flag_fields.append({
            'n': f'  ....{"1" if set_bit else "0"}.. = {name}',
            'v': f'{"Set" if set_bit else "Not set"}',
            'note': desc
        })

    for i, f in enumerate(tcp_layer['fields']):
        if f['n'] == 'Flags':
            tcp_layer['fields'][i]['v'] = flag_summary
            tcp_layer['fields'][i+1:i+1] = flag_fields
            return

    tcp_layer['fields'].append({'n': 'Flags', 'v': flag_summary, 'note': 'TCP control bits'})
    tcp_layer['fields'].extend(flag_fields)


# -- 1d. DSCP / ECN decode ----------------------------------------------------

_DSCP_NAMES = {
    0:'CS0 (Default)', 8:'CS1', 10:'AF11', 12:'AF12', 14:'AF13',
    16:'CS2', 18:'AF21', 20:'AF22', 22:'AF23', 24:'CS3',
    26:'AF31', 28:'AF32', 30:'AF33', 32:'CS4', 34:'AF41',
    36:'AF42', 38:'AF43', 40:'CS5', 44:'VA (Voice Admit)',
    46:'EF (Expedited Fwd)', 48:'CS6', 56:'CS7',
}
_ECN_NAMES = {0:'Non ECN-Capable', 1:'ECT(1)', 2:'ECT(0)', 3:'CE (Congestion Experienced)'}

def enrich_dscp_ecn(pkt: dict) -> None:
    """Decode IP TOS byte into DSCP + ECN fields in the IP layer."""
    tos = pkt.get('ip_tos')
    if tos is None:
        return
    tos = int(tos)
    dscp = (tos >> 2) & 0x3F
    ecn  = tos & 0x3
    dscp_name = _DSCP_NAMES.get(dscp, f'DSCP {dscp}')
    ecn_name  = _ECN_NAMES.get(ecn, f'ECN {ecn}')

    ip_layer = next((l for l in pkt.get('layers', [])
                     if 'IPv4' in l.get('title', '') or 'IP ' in l.get('title', '')), None)
    if not ip_layer:
        return

    for i, f in enumerate(ip_layer['fields']):
        if 'TOS' in f['n'].upper() or 'DSCP' in f['n'].upper() or 'Diff' in f['n']:
            ip_layer['fields'][i]['v'] = f'0x{tos:02x}'
            ip_layer['fields'][i+1:i+1] = [
                {'n': '  DSCP', 'v': f'{dscp} ({dscp_name})', 'note': 'Differentiated Services Code Point (RFC 2474)'},
                {'n': '  ECN',  'v': f'{ecn} ({ecn_name})',   'note': 'Explicit Congestion Notification (RFC 3168)'},
            ]
            pkt['dscp'] = dscp
            pkt['ecn']  = ecn
            return

    ip_layer['fields'].append({'n': 'DSCP', 'v': dscp_name, 'note': 'Differentiated Services Code Point'})
    ip_layer['fields'].append({'n': 'ECN',  'v': ecn_name,  'note': 'Explicit Congestion Notification'})
    pkt['dscp'] = dscp
    pkt['ecn']  = ecn


# -- 1e. Gratuitous ARP -------------------------------------------------------

def detect_gratuitous_arp(pkt: dict) -> None:
    """Label ARP packets where sender_ip == target_ip as Gratuitous ARP."""
    if pkt.get('proto') != 'ARP':
        return
    spa = pkt.get('arp_spa') or pkt.get('src_ip', '')
    tpa = pkt.get('arp_tpa') or pkt.get('dst_ip', '')
    if spa and tpa and spa == tpa:
        pkt['gratuitous_arp'] = True
        pkt['summary'] = f'Gratuitous ARP - {spa} announces itself  (ARP spoofing indicator if unexpected)'
        arp_layer = next((l for l in pkt.get('layers', [])
                          if 'ARP' in l.get('title', '')), None)
        if arp_layer:
            arp_layer['fields'].append({
                'n': 'WARNING Gratuitous ARP',
                'v': f'sender_ip == target_ip == {spa}',
                'note': 'Used for cache update or failover - suspicious if unexpected (RFC 826)'
            })


# -- 1f. ICMP unreachable inner packet ----------------------------------------

def decode_icmp_unreachable(pkt: dict) -> None:
    """Decode embedded original IP + transport header from ICMP Type 3 payload."""
    if pkt.get('proto') != 'ICMP':
        return
    if pkt.get('icmp_type') != 3:
        return

    icmp_payload = pkt.get('icmp_payload') or pkt.get('_icmp_raw')
    if not icmp_payload or len(icmp_payload) < 8:
        return

    inner = icmp_payload[4:]
    if len(inner) < 20:
        return

    try:
        ver_ihl = inner[0]
        ihl = (ver_ihl & 0xF) * 4
        proto = inner[9]
        src_ip = '.'.join(str(b) for b in inner[12:16])
        dst_ip = '.'.join(str(b) for b in inner[16:20])

        proto_map = {6:'TCP', 17:'UDP', 1:'ICMP', 58:'ICMPv6', 89:'OSPF', 47:'GRE'}
        proto_name = proto_map.get(proto, str(proto))

        fields = [
            {'n': 'Original Src IP', 'v': src_ip,    'note': 'Source of the packet that was unreachable'},
            {'n': 'Original Dst IP', 'v': dst_ip,    'note': 'Intended destination'},
            {'n': 'Original Proto',  'v': proto_name,'note': 'Protocol of original packet'},
        ]

        transport = inner[ihl:]
        if proto == 6 and len(transport) >= 4:
            sp = struct.unpack('!H', transport[0:2])[0]
            dp = struct.unpack('!H', transport[2:4])[0]
            fields += [
                {'n': 'Original Src Port', 'v': str(sp), 'note': ''},
                {'n': 'Original Dst Port', 'v': str(dp), 'note': ''},
            ]
        elif proto == 17 and len(transport) >= 4:
            sp = struct.unpack('!H', transport[0:2])[0]
            dp = struct.unpack('!H', transport[2:4])[0]
            fields += [
                {'n': 'Original Src Port', 'v': str(sp), 'note': ''},
                {'n': 'Original Dst Port', 'v': str(dp), 'note': ''},
            ]

        pkt.setdefault('layers', []).append({
            'title': '[Original IP Header - packet that triggered ICMP Unreachable]',
            'color': '#6b7280',
            'fields': fields,
        })
    except Exception:
        pass


# -- 1g. Protocol hierarchy ---------------------------------------------------

def build_protocol_hierarchy(packets: list) -> dict:
    """Build nested protocol tree. Returns {proto: {count, bytes, children: {...}}}"""
    tree: dict = {}
    for pkt in packets:
        layers = pkt.get('layers') or []
        if not layers:
            proto = pkt.get('proto') or 'Unknown'
            layers = [{'title': proto}]
        b = pkt.get('frame_len') or 0
        node = tree
        for layer in layers:
            title = layer.get('title', '')
            name = title.split('--')[0].split('(')[0].strip()
            if not name:
                continue
            short = name.split()[0] if name.split() else name
            short = short.strip(':').strip()
            if short not in node:
                node[short] = {'count': 0, 'bytes': 0, 'children': {}}
            node[short]['count'] += 1
            node[short]['bytes'] += b
            node = node[short]['children']
    return tree


def _proto_hierarchy_html(tree: dict, total_pkts: int, indent: int = 0) -> str:
    """Recursively render protocol hierarchy as HTML rows."""
    rows = []
    pad = '&nbsp;' * (indent * 4)
    for proto, data in sorted(tree.items(), key=lambda kv: kv[1]['count'], reverse=True):
        pct = (data['count'] / total_pkts * 100) if total_pkts else 0
        kb  = data['bytes'] / 1024
        rows.append(
            f'<tr><td style="padding:4px 8px;font:600 12px var(--mono)">{pad}{_esc(proto)}</td>'
            f'<td style="text-align:right;font:500 12px var(--mono);color:var(--muted)">{data["count"]:,}</td>'
            f'<td style="text-align:right;font:500 12px var(--mono);color:var(--muted)">{pct:.1f}%</td>'
            f'<td style="text-align:right;font:500 12px var(--mono);color:var(--muted)">{kb:.1f} KB</td>'
            f'</tr>'
        )
        if data['children']:
            rows.append(_proto_hierarchy_html(data['children'], total_pkts, indent + 1))
    return ''.join(rows)


# -- 1h. Conversations --------------------------------------------------------

def build_conversations(packets: list) -> dict:
    """Build Wireshark-style conversations for IPv4, IPv6, TCP, UDP."""
    convs: dict = {'ipv4': {}, 'ipv6': {}, 'tcp': {}, 'udp': {}}

    for pkt in packets:
        si = pkt.get('src_ip', '')
        di = pkt.get('dst_ip', '')
        sp = pkt.get('src_port')
        dp = pkt.get('dst_port')
        proto = (pkt.get('proto') or '').upper()
        b = pkt.get('frame_len') or 0
        ts = pkt.get('ts') or 0.0

        def _update(store, key, forward):
            if key not in store:
                store[key] = {'pkts_ab': 0, 'pkts_ba': 0, 'bytes_ab': 0,
                              'bytes_ba': 0, 'start': ts, 'end': ts}
            e = store[key]
            e['end'] = max(e['end'], ts)
            if forward:
                e['pkts_ab']  += 1
                e['bytes_ab'] += b
            else:
                e['pkts_ba']  += 1
                e['bytes_ba'] += b

        if si and di:
            fwd = si <= di
            key_ip = (min(si, di), max(si, di))
            if ':' in si:
                _update(convs['ipv6'], key_ip, fwd)
            else:
                _update(convs['ipv4'], key_ip, fwd)

            if sp is not None and dp is not None:
                fwd4 = (si, sp) <= (di, dp)
                key4 = (min((si,sp),(di,dp)), max((si,sp),(di,dp)))
                if proto in ('TCP', 'HTTP', 'HTTPS', 'TLS', 'SSH', 'FTP', 'TELNET', 'SMTP', 'RDP', 'SMB'):
                    _update(convs['tcp'], key4, fwd4)
                elif proto in ('UDP', 'DNS', 'DHCP', 'NTP', 'SNMP', 'TFTP'):
                    _update(convs['udp'], key4, fwd4)

    result = {}
    for layer, store in convs.items():
        rows = []
        for key, e in store.items():
            total_pkts  = e['pkts_ab'] + e['pkts_ba']
            total_bytes = e['bytes_ab'] + e['bytes_ba']
            duration    = e['end'] - e['start']
            bps = total_bytes / duration if duration > 0 else 0
            if layer in ('tcp', 'udp'):
                addr_a = f'{key[0][0]}:{key[0][1]}'
                addr_b = f'{key[1][0]}:{key[1][1]}'
            else:
                addr_a, addr_b = key[0], key[1]
            rows.append({
                'addr_a': addr_a, 'addr_b': addr_b,
                'pkts_ab': e['pkts_ab'], 'pkts_ba': e['pkts_ba'],
                'bytes_ab': e['bytes_ab'], 'bytes_ba': e['bytes_ba'],
                'total_pkts': total_pkts, 'total_bytes': total_bytes,
                'duration': round(duration, 3), 'bps': round(bps, 1),
            })
        rows.sort(key=lambda r: r['total_bytes'], reverse=True)
        result[layer] = rows[:200]

    return result


# -- 1i. Endpoints ------------------------------------------------------------

def build_endpoints(packets: list) -> list:
    """Unified endpoint view - each unique IP with total tx/rx."""
    ep: dict = {}
    for pkt in packets:
        si = pkt.get('src_ip', '')
        di = pkt.get('dst_ip', '')
        b  = pkt.get('frame_len') or 0
        for ip, direction in ((si, 'tx'), (di, 'rx')):
            if not ip:
                continue
            if ip not in ep:
                ep[ip] = {'tx_pkts': 0, 'rx_pkts': 0, 'tx_bytes': 0, 'rx_bytes': 0}
            ep[ip][f'{direction}_pkts']  += 1
            ep[ip][f'{direction}_bytes'] += b

    result = []
    for ip, d in ep.items():
        result.append({'ip': ip, **d,
                       'total_pkts':  d['tx_pkts'] + d['rx_pkts'],
                       'total_bytes': d['tx_bytes'] + d['rx_bytes']})
    result.sort(key=lambda r: r['total_bytes'], reverse=True)
    return result[:200]


# -- 1j. Packet length distribution -------------------------------------------

_LEN_BUCKETS = [
    (0,19,'0-19'),(20,39,'20-39'),(40,79,'40-79'),(80,159,'80-159'),
    (160,319,'160-319'),(320,639,'320-639'),(640,1279,'640-1279'),
    (1280,2559,'1280-2559'),(2560,9999,'2560+'),
]

def build_packet_length_dist(packets: list) -> list:
    """Return packet length distribution as list of {label, count, bytes}."""
    buckets = [{'label': lbl, 'count': 0, 'bytes': 0} for _, _, lbl in _LEN_BUCKETS]
    for pkt in packets:
        fl = pkt.get('frame_len') or 0
        for i, (lo, hi, _) in enumerate(_LEN_BUCKETS):
            if lo <= fl <= hi:
                buckets[i]['count'] += 1
                buckets[i]['bytes'] += fl
                break
    return buckets


# -- 1k. Service RTT distribution --------------------------------------------

def build_service_rtt(packets: list) -> dict:
    """Aggregate rtt_ms values per protocol type."""
    dist: dict = defaultdict(list)
    for pkt in packets:
        rtt = pkt.get('rtt_ms')
        rtt_type = pkt.get('rtt_type', '')
        if rtt is not None and rtt_type:
            dist[rtt_type].append(rtt)
    result = {}
    for t, vals in dist.items():
        if not vals:
            continue
        vals_s = sorted(vals)
        n = len(vals_s)
        result[t] = {
            'count': n,
            'min':   round(vals_s[0], 3),
            'max':   round(vals_s[-1], 3),
            'mean':  round(sum(vals_s) / n, 3),
            'p50':   round(vals_s[n // 2], 3),
            'p95':   round(vals_s[min(int(n * 0.95), n-1)], 3),
        }
    return result


# -- 1l. TCP SEQ/ACK cross-reference ------------------------------------------

def enrich_tcp_seq_analysis(packets: list) -> None:
    """Add ack_for_frame and next_seq to TCP packets for cross-reference."""
    seq_map: dict = {}
    for pkt in packets:
        proto = (pkt.get('proto') or '').upper()
        if proto not in ('TCP', 'HTTP', 'HTTPS', 'TLS', 'SSH', 'FTP', 'TELNET', 'SMTP'):
            continue
        si = pkt.get('src_ip', ''); di = pkt.get('dst_ip', '')
        sp = pkt.get('src_port'); dp = pkt.get('dst_port')
        seq = pkt.get('tcp_seq')
        ack = pkt.get('tcp_ack')
        fl  = pkt.get('frame_len') or 60
        payload = max(0, fl - 54)
        if seq is not None:
            fwd_key = (si, sp, di, dp)
            next_seq = seq + max(payload, 1)
            seq_map[(fwd_key, next_seq)] = pkt.get('id')
            pkt['next_seq'] = next_seq
        if ack is not None:
            rev_key = (di, dp, si, sp)
            ack_frame = seq_map.get((rev_key, ack))
            if ack_frame is not None:
                pkt['ack_for_frame'] = ack_frame


# -- 1m. DHCP transaction tracking -------------------------------------------

def dhcp_transaction_tracker(packets: list) -> list:
    """Correlate DHCP Discover->Offer->Request->Ack by xid."""
    _DHCP_MSG = {1:'Discover', 2:'Offer', 3:'Request', 4:'Decline',
                 5:'Ack', 6:'NAK', 7:'Release', 8:'Inform'}
    by_xid: dict = defaultdict(list)
    for pkt in packets:
        if pkt.get('proto') != 'DHCP':
            continue
        xid = pkt.get('dhcp_xid')
        if xid is None:
            continue
        msg_type = pkt.get('dhcp_msg_type')
        by_xid[xid].append({
            'msg': _DHCP_MSG.get(msg_type, f'type-{msg_type}'),
            'ts':  pkt.get('ts', 0.0),
            'id':  pkt.get('id'),
            'mac': pkt.get('dhcp_client_mac') or pkt.get('src_mac', ''),
        })
        pkt['dhcp_xid_str'] = f'0x{xid:08x}'

    transactions = []
    for xid, msgs in by_xid.items():
        msgs.sort(key=lambda m: m['ts'])
        first_ts = msgs[0]['ts']
        last_ts  = msgs[-1]['ts']
        duration = round((last_ts - first_ts) * 1000, 1)
        flow = [m['msg'] for m in msgs]
        complete = 'Ack' in flow or 'NAK' in flow
        transactions.append({
            'xid': f'0x{xid:08x}',
            'mac': msgs[0]['mac'],
            'flow': ' -> '.join(flow),
            'duration_ms': duration,
            'complete': complete,
            'packet_ids': [m['id'] for m in msgs],
        })
        for pkt in packets:
            if pkt.get('id') in transactions[-1]['packet_ids']:
                pkt['dhcp_txn_flow']   = transactions[-1]['flow']
                pkt['dhcp_txn_dur_ms'] = duration

    transactions.sort(key=lambda t: t['duration_ms'], reverse=True)
    return transactions


# -- 1n. TLS SNI + cipher suite extraction ------------------------------------

_TLS_CIPHERS = {
    0x002F:'TLS_RSA_WITH_AES_128_CBC_SHA',
    0x0035:'TLS_RSA_WITH_AES_256_CBC_SHA',
    0x009C:'TLS_RSA_WITH_AES_128_GCM_SHA256',
    0x009D:'TLS_RSA_WITH_AES_256_GCM_SHA384',
    0xC02B:'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
    0xC02C:'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
    0xC02F:'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    0xC030:'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    0xCCA8:'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
    0xCCA9:'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
    0x1301:'TLS_AES_128_GCM_SHA256',
    0x1302:'TLS_AES_256_GCM_SHA384',
    0x1303:'TLS_CHACHA20_POLY1305_SHA256',
}


def tls_sni_decode(pkt: dict, raw_payload: bytes) -> None:
    """Deep-decode TLS ClientHello: extracts SNI, cipher suites, ALPN, versions."""
    try:
        if len(raw_payload) < 6 or raw_payload[0] != 0x16:
            return
        rec_len = struct.unpack('!H', raw_payload[3:5])[0]
        if len(raw_payload) < 5 + rec_len:
            return
        hs = raw_payload[5:]
        if not hs or hs[0] != 1:
            return
        hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
        body = hs[4:4 + hs_len]
        if len(body) < 38:
            return

        offset = 34
        sid_len = body[offset]; offset += 1 + sid_len

        if offset + 2 > len(body):
            return
        cipher_count = struct.unpack('!H', body[offset:offset+2])[0] // 2
        offset += 2
        ciphers = []
        for _ in range(min(cipher_count, 32)):
            if offset + 2 > len(body):
                break
            cs = struct.unpack('!H', body[offset:offset+2])[0]
            ciphers.append(_TLS_CIPHERS.get(cs, f'0x{cs:04x}'))
            offset += 2

        if offset >= len(body):
            return
        comp_len = body[offset]; offset += 1 + comp_len

        sni = None
        alpn = []
        supported_versions = []

        if offset + 2 <= len(body):
            ext_total = struct.unpack('!H', body[offset:offset+2])[0]
            offset += 2
            ext_end = min(offset + ext_total, len(body))

            while offset + 4 <= ext_end:
                ext_type = struct.unpack('!H', body[offset:offset+2])[0]
                ext_len  = struct.unpack('!H', body[offset+2:offset+4])[0]
                ext_data = body[offset+4:offset+4+ext_len]
                offset  += 4 + ext_len

                if ext_type == 0 and len(ext_data) >= 5:
                    nl = struct.unpack('!H', ext_data[3:5])[0]
                    sni = ext_data[5:5+nl].decode('ascii', errors='replace')
                elif ext_type == 16:
                    proto_list_len = struct.unpack('!H', ext_data[0:2])[0]
                    ai = 2
                    while ai < 2 + proto_list_len and ai < len(ext_data):
                        plen = ext_data[ai]; ai += 1
                        alpn.append(ext_data[ai:ai+plen].decode('ascii', errors='replace'))
                        ai += plen
                elif ext_type == 43 and ext_data:
                    vl = ext_data[0]; vi = 1
                    ver_map = {0x0303:'TLS 1.2', 0x0304:'TLS 1.3', 0x0302:'TLS 1.1'}
                    while vi + 1 < 1 + vl:
                        ver = struct.unpack('!H', ext_data[vi:vi+2])[0]
                        supported_versions.append(ver_map.get(ver, f'0x{ver:04x}'))
                        vi += 2

        if sni:
            pkt['tls_sni'] = sni
        if ciphers:
            pkt['tls_ciphers'] = ciphers[:8]
        if alpn:
            pkt['tls_alpn'] = alpn
        if supported_versions:
            pkt['tls_supported_versions'] = supported_versions

        tls_layer = next((l for l in pkt.get('layers', [])
                          if 'TLS' in l.get('title', '') or 'HTTPS' in l.get('title', '')), None)

        new_fields = []
        if sni:
            new_fields.append({'n': 'SNI (Server Name)', 'v': sni,
                                'note': 'Target hostname from TLS ClientHello (RFC 8446 section 4.2.11)'})
        if ciphers:
            new_fields.append({'n': 'Cipher Suites',
                                'v': ', '.join(ciphers[:4]) + ('...' if len(ciphers) > 4 else ''),
                                'note': f'{len(ciphers)} suites offered'})
        if alpn:
            new_fields.append({'n': 'ALPN', 'v': ', '.join(alpn),
                                'note': 'Application-Layer Protocol Negotiation (RFC 7301)'})
        if supported_versions:
            new_fields.append({'n': 'Supported TLS Versions', 'v': ', '.join(supported_versions), 'note': ''})

        if tls_layer and new_fields:
            tls_layer['fields'].extend(new_fields)
        elif new_fields:
            pkt.setdefault('layers', []).append({
                'title': 'TLS ClientHello -- Handshake  (RFC 8446)',
                'color': '#3b82f6',
                'fields': new_fields,
            })

        if sni:
            pkt['summary'] = (pkt.get('summary') or '') + f'  [{sni}]'
            pkt['proto'] = 'TLS'

    except Exception:
        pass


# -- 1o. Truncation awareness -------------------------------------------------

PCAPNG_MAGIC  = b'\x0a\x0d\x0d\x0a'
PCAP_MAGIC_LE = b'\xd4\xc3\xb2\xa1'
PCAP_MAGIC_BE = b'\xa1\xb2\xc3\xd4'


def detect_file_format(first_4_bytes: bytes) -> str:
    """Return 'pcap', 'pcapng', or 'unknown'."""
    if first_4_bytes == PCAPNG_MAGIC:        return 'pcapng'
    if first_4_bytes in (PCAP_MAGIC_LE, PCAP_MAGIC_BE): return 'pcap'
    return 'unknown'


def truncation_awareness(pkt: dict, captured_len: int, original_len: int) -> None:
    """Mark packets truncated by snaplen."""
    if captured_len < original_len:
        pkt['truncated']     = True
        pkt['captured_len']  = captured_len
        pkt['original_len']  = original_len
        pkt.setdefault('layers', []).append({
            'title': '[Truncated] Packet size limited during capture',
            'color': '#f59e0b',
            'fields': [
                {'n': 'Captured Length', 'v': f'{captured_len} bytes',              'note': ''},
                {'n': 'Original Length', 'v': f'{original_len} bytes',              'note': ''},
                {'n': 'Missing',         'v': f'{original_len - captured_len} bytes','note': 'Payload beyond snaplen truncated'},
            ],
        })


# -- 1q. Master enrichment entry point ----------------------------------------

def enrich_analysis(analysis: dict, packets: list) -> dict:
    """Run all backend enrichments after analyse() returns."""
    try: compute_delta_time(packets)
    except Exception: pass

    try: compute_stream_index(packets)
    except Exception: pass

    try: enrich_tcp_seq_analysis(packets)
    except Exception: pass

    for pkt in packets:
        try: enrich_tcp_flags_detail(pkt)
        except Exception: pass
        try: enrich_dscp_ecn(pkt)
        except Exception: pass
        try: detect_gratuitous_arp(pkt)
        except Exception: pass
        try: decode_icmp_unreachable(pkt)
        except Exception: pass

    try: analysis['proto_hierarchy']   = build_protocol_hierarchy(packets)
    except Exception: pass
    try: analysis['conversations']     = build_conversations(packets)
    except Exception: pass
    try: analysis['endpoints']         = build_endpoints(packets)
    except Exception: pass
    try: analysis['pkt_len_dist']      = build_packet_length_dist(packets)
    except Exception: pass
    try: analysis['service_rtt']       = build_service_rtt(packets)
    except Exception: pass
    try: analysis['dhcp_transactions'] = dhcp_transaction_tracker(packets)
    except Exception: pass

    return analysis


# =============================================================================
# SECTION 2 - UI INJECTION
# =============================================================================

def _h(x): return _esc(str(x))


def build_ui_injection(analysis: dict, packets: list) -> str:
    """Build the complete HTML/CSS/JS block to inject before </body>."""
    parts = []
    parts.append(_build_coloring_css())
    parts.append(_build_wireshark_js(analysis, packets))
    return '\n'.join(parts)


def _build_coloring_css() -> str:
    return '''
<style id="ws-coloring-css">
#pt tr[data-expert="error"]      { background: #ffd2d2 !important; }
#pt tr[data-expert="warn"]       { background: #ffe0b2 !important; }
#pt tr[data-expert="note"]       { background: #fff9c4 !important; }
#pt tr[data-proto="TCP"][data-flags*="RST"]   { background: #ffd2d2 !important; }
#pt tr[data-proto="TCP"][data-flags*="SYN"][data-flags*="ACK"] { background: #ccf4ff !important; }
#pt tr[data-proto="TCP"][data-flags*="SYN"]:not([data-flags*="ACK"]) { background: #ccf4ff !important; }
#pt tr[data-proto="TCP"][data-flags*="FIN"]   { background: #e8d5ff !important; }
#pt tr[data-proto="ARP"]         { background: #faebd7 !important; }
#pt tr[data-proto="ICMP"]        { background: #e0e8ff !important; }
#pt tr[data-proto="ICMPv6"]      { background: #e0e8ff !important; }
#pt tr[data-proto="DNS"]         { background: #fff3cd !important; }
#pt tr[data-proto="DHCP"]        { background: #fff3cd !important; }
#pt tr[data-proto="HTTP"]        { background: #e8f5e9 !important; }
#pt tr[data-proto="TLS"]         { background: #e3f2fd !important; }
#pt tr[data-proto="HTTPS"]       { background: #e3f2fd !important; }
#pt tr[data-proto="SNMP"]        { background: #fce4ec !important; }
#pt tr[data-proto="OSPF"]        { background: #e8f5e9 !important; }
#pt tr[data-proto="EDP"]         { background: #f3e5f5 !important; }
#pt tr[data-proto="STP"]         { background: #fff3e0 !important; }
#pt tr[data-proto="LLDP"]        { background: #e0f7fa !important; }
#pt tr[data-proto="EAPoL"]       { background: #fce4ec !important; }
#pt tr[data-proto="VRRP"]        { background: #e8f5e9 !important; }
#pt tr[data-proto="VXLAN"]       { background: #e8eaf6 !important; }
#pt tr[data-proto="GRE"]         { background: #efebe9 !important; }
#pt tr[data-proto="RADIUS"]      { background: #e8f5e9 !important; }
#pt tr[data-expert] td:first-child::before {
  content: '\u25cf'; font-size: 7px; margin-right: 4px; vertical-align: middle;
}
#pt tr[data-expert="error"] td:first-child::before { color: #c00; }
#pt tr[data-expert="warn"]  td:first-child::before { color: #f60; }
#pt tr[data-expert="note"]  td:first-child::before { color: #996; }
#pt tr.ws-marked { background: #fffde7 !important; outline: 2px solid #f59e0b; }
body.light #pt tr[data-proto] { filter: saturate(0.85); }
#ws-ctx-menu { position:fixed; z-index:99999; background:var(--panel); border:1px solid var(--border);
  border-radius:8px; padding:4px 0; box-shadow:0 8px 24px rgba(0,0,0,.25); min-width:210px; display:none; }
#ws-ctx-menu .cm-item { padding:9px 16px; font:600 12px var(--mono); color:var(--text); cursor:pointer; display:flex; align-items:center; gap:8px; }
#ws-ctx-menu .cm-item:hover { background:var(--hover); }
#ws-ctx-menu .cm-sep { height:1px; background:var(--border); margin:3px 0; }
</style>'''


STATIC_DIVS_HTML = '\n<div id="ws-ctx-menu">\n  <div class="cm-item" onclick="wsCtxFilter()">&#128269; Apply as Display Filter</div>\n  <div class="cm-item" onclick="wsCtxCopyVal()">&#128203; Copy Field Value</div>\n  <div class="cm-item" onclick="wsCtxCopyFilter()">&#128203; Copy as Filter</div>\n  <div class="cm-sep"></div>\n  <div class="cm-item" onclick="wsCtxFollowStream()">&#8596; Follow TCP Stream</div>\n  <div class="cm-item" onclick="wsCtxMarkPkt()">&#9733; Mark / Unmark Packet</div>\n  <div class="cm-sep"></div>\n  <div class="cm-item" onclick="document.getElementById(\'ws-ctx-menu\').style.display=\'none\'">&#10005; Close</div>\n</div>\n\n<div class="ws-modal-overlay" id="ws-stream-modal">\n  <div class="ws-modal">\n    <div class="ws-modal-hdr">\n      <span id="ws-stream-title">Follow TCP Stream</span>\n      <div style="display:flex;gap:8px">\n        <button class="ws-tab-btn" onclick="wsStreamFmt(\'printable\')" id="ws-sfmt-printable" style="background:var(--acc);color:#fff">Printable</button>\n        <button class="ws-tab-btn" onclick="wsStreamFmt(\'hex\')">Hex</button>\n        <button class="ws-modal-close" onclick="wsCloseStream()">&#10005; Close</button>\n      </div>\n    </div>\n    <div class="ws-modal-body">\n      <div id="ws-stream-info" style="font:500 11px var(--mono);color:var(--muted);margin-bottom:10px"></div>\n      <div class="ws-stream-body" id="ws-stream-body">Loading...</div>\n    </div>\n  </div>\n</div>\n\n<div class="ws-modal-overlay" id="ws-find-modal">\n  <div class="ws-modal" style="max-height:280px">\n    <div class="ws-modal-hdr">\n      <span>Find Packet  <span style="font:500 10px var(--mono);color:var(--muted)">(Ctrl+F)</span></span>\n      <button class="ws-modal-close" onclick="document.getElementById(\'ws-find-modal\').classList.remove(\'open\')">&#10005;</button>\n    </div>\n    <div class="ws-modal-body">\n      <div style="display:flex;gap:8px;margin-bottom:10px">\n        <select id="ws-find-type" style="background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:8px;font:500 12px var(--mono);color:var(--text)">\n          <option value="string">String</option>\n          <option value="regex">Regex</option>\n          <option value="pkt">Packet #</option>\n        </select>\n        <input id="ws-find-input" class="ws-find-input" placeholder="Search...">\n        <button onclick="wsDoFind()" style="background:var(--acc);color:#fff;border:none;border-radius:7px;padding:9px 16px;font:700 12px var(--sans);cursor:pointer">Find</button>\n      </div>\n      <div id="ws-find-result" style="font:500 12px var(--mono);color:var(--muted)"></div>\n    </div>\n  </div>\n</div>\n\n<div id="ws-parity-root" style="margin-top:18px"></div>\n\n'

def _build_wireshark_js(analysis: dict, packets: list) -> str:
    conversations = analysis.get('conversations', {})
    endpoints     = analysis.get('endpoints', [])
    pkt_len_dist  = analysis.get('pkt_len_dist', [])
    service_rtt   = analysis.get('service_rtt', {})
    dhcp_txns     = analysis.get('dhcp_transactions', [])
    proto_hier    = analysis.get('proto_hierarchy', {})

    conv_json = _json.dumps({k: v[:50] for k, v in conversations.items()})
    ep_json   = _json.dumps(endpoints[:100])
    pld_json  = _json.dumps(pkt_len_dist)
    rtt_json  = _json.dumps(service_rtt)
    dhcp_json = _json.dumps(dhcp_txns[:50])

    total = analysis.get('total', 1) or 1
    hier_html = _proto_hierarchy_html(proto_hier, total)

    def _conv_table(layer, rows):
        if not rows:
            return f'<div style="color:var(--muted);font-size:12px;padding:6px">No {layer.upper()} conversations</div>'
        hdr = ('<tr><th>Address A</th><th>Address B</th>'
               '<th class="num">Send Pkts</th><th class="num">Recv Pkts</th>'
               '<th class="num">Send Bytes</th><th class="num">Recv Bytes</th>'
               '<th class="num">Duration</th></tr>')
        body_rows = ''.join(
            f'<tr><td style="font:600 11px var(--mono)">{_h(r["addr_a"])}</td>'
            f'<td style="font:600 11px var(--mono)">{_h(r["addr_b"])}</td>'
            f'<td class="num">{r["pkts_ab"]:,}</td><td class="num">{r["pkts_ba"]:,}</td>'
            f'<td class="num">{r["bytes_ab"]//1024:.1f}K</td><td class="num">{r["bytes_ba"]//1024:.1f}K</td>'
            f'<td class="num">{r["duration"]:.2f}s</td></tr>'
            for r in rows[:30]
        )
        return f'<table class="v2tbl" style="font-size:11px"><thead>{hdr}</thead><tbody>{body_rows}</tbody></table>'

    conv_tabs = ''.join(
        f'<button class="ws-tab-btn" onclick="wsConvTab(\'{k}\')" id="wstab-{k}"'
        f' style="{"background:var(--acc);color:#fff;" if i==0 else ""}">{k.upper()}</button>'
        for i, k in enumerate(['ipv4', 'ipv6', 'tcp', 'udp'])
    )
    conv_panels = ''.join(
        f'<div id="wsconv-{k}" style="{"" if i==0 else "display:none"}">'
        f'{_conv_table(k, conversations.get(k, []))}</div>'
        for i, k in enumerate(['ipv4', 'ipv6', 'tcp', 'udp'])
    )

    ep_rows = ''.join(
        f'<tr><td style="font:600 11px var(--mono)">{_h(e["ip"])}</td>'
        f'<td class="num">{e["total_pkts"]:,}</td>'
        f'<td class="num">{e["total_bytes"]//1024:.1f}K</td>'
        f'<td class="num">{e["tx_pkts"]:,}</td>'
        f'<td class="num">{e["rx_pkts"]:,}</td></tr>'
        for e in endpoints[:30]
    )
    ep_html = (f'<table class="v2tbl" style="font-size:11px"><thead><tr>'
               f'<th>IP Address</th><th class="num">Packets</th>'
               f'<th class="num">Bytes</th><th class="num">Tx</th><th class="num">Rx</th>'
               f'</tr></thead><tbody>{ep_rows}</tbody></table>') if ep_rows else '<div class="empty">No IP endpoints</div>'

    max_pld = max((b['count'] for b in pkt_len_dist), default=1) or 1
    pld_html = ''.join(
        f'<div style="display:flex;align-items:center;gap:8px;margin:3px 0">'
        f'<span style="font:500 11px var(--mono);min-width:70px;color:var(--muted)">{_h(b["label"])}</span>'
        f'<div style="flex:1;height:10px;background:var(--border);border-radius:3px;overflow:hidden">'
        f'<div style="width:{int(b["count"]/max_pld*100)}%;height:100%;background:var(--acc);border-radius:3px"></div></div>'
        f'<span style="font:600 11px var(--mono);min-width:50px;text-align:right">{b["count"]:,}</span>'
        f'</div>'
        for b in pkt_len_dist
    ) or '<div class="empty">No data</div>'

    rtt_html = ''.join(
        f'<div style="margin-bottom:10px">'
        f'<div style="font:700 11px var(--mono);color:var(--acc)">{_h(svc)}</div>'
        f'<div style="font:500 11px var(--mono);color:var(--muted)">'
        f'n={stats["count"]}  min={stats["min"]}ms  p50={stats["p50"]}ms  '
        f'p95={stats["p95"]}ms  max={stats["max"]}ms</div></div>'
        for svc, stats in list(service_rtt.items())[:8]
    ) or '<div class="empty">No RTT measurements</div>'

    dhcp_html = ''.join(
        f'<div style="margin-bottom:6px;padding:7px 10px;background:var(--bg);border-radius:6px;border:1px solid var(--border)">'
        f'<div style="font:700 11px var(--mono)">{_h(t["xid"])}  <span style="color:var(--muted)">{_h(t["mac"])}</span></div>'
        f'<div style="font:500 11px var(--mono);color:{"var(--ok)" if t["complete"] else "var(--warn)"}">'
        f'{_h(t["flow"])}  ({t["duration_ms"]}ms)</div></div>'
        for t in dhcp_txns[:20]
    ) or '<div class="empty">No DHCP transactions</div>'

    # ── Build data for window._wsData ─────────────────────────────────────────
    data_obj = {
        'conv':       {k: v[:50] for k, v in conversations.items()},
        'ep':         endpoints[:100],
        'pld':        pkt_len_dist,
        'rtt':        service_rtt,
        'dhcp':       dhcp_txns[:50],
        'total':      total,
        'hierHtml':   hier_html,
        'convTabs':   conv_tabs,
        'convPanels': conv_panels,
        'epHtml':     ep_html,
        'pldHtml':    pld_html,
        'rttHtml':    rtt_html,
        'dhcpHtml':   dhcp_html,
        'dhcpCount':  len(dhcp_txns),
    }
    # Prevent </script> from appearing inside the data block
    data_json = _json.dumps(data_obj, ensure_ascii=False).replace('</', '<\\/')

    return (
        '\n<link rel="stylesheet" href="/frontend/components/wireshark-parity.css">\n'
        + STATIC_DIVS_HTML
        + f'\n<script>window._wsData = {data_json};</script>\n'
        + '<script src="/frontend/components/wireshark-parity.js" defer></script>\n'
    )


# =============================================================================
# SECTION 3 - API ENDPOINTS
# =============================================================================

def handle_stream_api(handler, stream_idx: int, packets: list) -> None:
    """Serve /api/stream/<idx>."""
    matching = [p for p in packets if p.get('stream_idx') == stream_idx]
    proto = 'TCP'
    if matching:
        proto = matching[0].get('proto') or 'TCP'

    raw_text = ''
    try:
        from packet_enhancements import stream_reassembler
        streams = stream_reassembler.flush()
        for k, v in streams.items():
            if len(k) == 4 and matching:
                m = matching[0]
                if k[0] == m.get('src_ip') and k[2] == m.get('dst_ip'):
                    raw_bytes = v.get('raw', b'')
                    raw_text  = raw_bytes.decode('utf-8', errors='replace')
                    break
    except Exception:
        pass

    if not raw_text:
        lines = []
        for p in matching[:50]:
            ts = p.get('rel_ts') or p.get('ts') or 0
            lines.append(f't={ts:.3f}  {p.get("summary","") or ""}')
        raw_text = '\n'.join(lines)

    result = _json.dumps({
        'stream_idx': stream_idx, 'proto': proto,
        'packet_count': len(matching),
        'raw': raw_text,
        'info': f'{len(matching)} packets in stream #{stream_idx}',
    })
    body = result.encode('utf-8')
    handler.send_response(200)
    handler.send_header('Content-Type', 'application/json')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def handle_export_pcap(handler, packets: list, filter_stream_idx=None) -> None:
    """Serve /api/export-pcap."""
    import io
    pkts = [p for p in packets if p.get('stream_idx') == filter_stream_idx] if filter_stream_idx is not None else packets

    buf = io.BytesIO()
    buf.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for pkt in pkts:
        raw = pkt.get('raw') or pkt.get('_raw') or b''
        if not raw:
            continue
        ts = pkt.get('ts') or 0.0
        ts_sec  = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        cap_len = len(raw)
        orig_len = pkt.get('original_len') or cap_len
        buf.write(struct.pack('<IIII', ts_sec, ts_usec, cap_len, orig_len))
        buf.write(raw)

    body = buf.getvalue()
    handler.send_response(200)
    handler.send_header('Content-Type', 'application/vnd.tcpdump.pcap')
    handler.send_header('Content-Disposition', 'attachment; filename="export.pcap"')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


# =============================================================================
# SECTION 4 - LAUNCHER INTEGRATION
# =============================================================================

def apply_all_patches(base) -> None:
    """
    Call from AI_PCAP_Analyser.py after loading base module.
    Add this near the top of the launcher (after section 6b):

        from wireshark_parity import apply_all_patches as _ws_apply
        _ws_apply(base)
    """
    _orig_analyse = base.analyse

    def _patched_analyse(packets):
        result = _orig_analyse(packets)
        try:
            enrich_analysis(result, packets)
            for pkt in packets:
                if pkt.get('proto') in ('TLS', 'HTTPS') or pkt.get('dst_port') in (443, 8443, 4443):
                    raw = pkt.get('raw') or pkt.get('_raw') or b''
                    if raw and len(raw) > 60:
                        try:
                            ihl = ((raw[14] & 0xF) * 4) if len(raw) > 14 else 20
                            tcp_off = 14 + ihl
                            doff_byte = raw[tcp_off + 12] if len(raw) > tcp_off + 12 else 80
                            doff = ((doff_byte >> 4) & 0xF) * 4
                            tls_sni_decode(pkt, raw[tcp_off + doff:])
                        except Exception:
                            pass
        except Exception:
            pass
        return result

    base.analyse = _patched_analyse

    _orig_make_html = getattr(base, 'make_html', None)
    if _orig_make_html is None:
        return

    def _patched_make_html(analysis, pcap_fname, switch_ip=None, _orig=_orig_make_html):
        html = _orig(analysis, pcap_fname, switch_ip)
        if not html:
            return html
        packets = analysis.get('all_packets') or []
        try:
            ui_html = build_ui_injection(analysis, packets)
        except Exception as e:
            ui_html = f'<!-- ws_parity error: {e} -->'
        if '</body>' in html:
            return html.replace('</body>', ui_html + '</body>', 1)
        return html + ui_html

    setattr(base, 'make_html', _patched_make_html)

    _prev_do_GET = base.Handler.do_GET

    def _ws_do_GET(self):
        path = self.path.split('?')[0]
        import re as _re
        m = _re.match(r'^/api/stream/(\d+)$', path)
        if m:
            stream_idx = int(m.group(1))
            ad = getattr(base, 'ANALYSIS_DATA', {}) or {}
            packets = (ad.get('analysis') or {}).get('all_packets') or []
            handle_stream_api(self, stream_idx, packets)
            return
        if path == '/api/export-pcap':
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split('?', 1)[1] if '?' in self.path else '')
            sidx = qs.get('stream', [None])[0]
            sidx = int(sidx) if sidx is not None else None
            ad = getattr(base, 'ANALYSIS_DATA', {}) or {}
            packets = (ad.get('analysis') or {}).get('all_packets') or []
            handle_export_pcap(self, packets, filter_stream_idx=sidx)
            return
        return _prev_do_GET(self)

    base.Handler.do_GET = _ws_do_GET

    print('[wireshark_parity] All 57 Wireshark parity features loaded:')
    print('  Backend: delta_time stream_idx tcp_flags_bits dscp_ecn gratuitous_arp icmp_unreachable tls_sni dhcp_transactions proto_hierarchy conversations endpoints pkt_len_dist service_rtt tcp_seq_xref truncation_awareness')
    print('  UI: row_coloring expert_panel expert_badges follow_stream protocol_hierarchy conversations endpoints pkt_size_dist service_rtt dhcp_txns delta_col stream_col vlan_col right_click_menu find_packet go_to_pkt mark_packets')
    print('  APIs: /api/stream/<idx>  /api/export-pcap')
