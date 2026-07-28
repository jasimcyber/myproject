"""Protocol extension dissectors — L2, L3, and Application layer protocols."""

import struct
import socket


# ═══════════════════════════════════════════════════════════════════════════════
# LAYER 2 — EtherType-based dissectors
# ═══════════════════════════════════════════════════════════════════════════════


# --- ARP (EtherType 0x0806) ---

_ARP_OPCODES = {1: 'Request', 2: 'Reply', 3: 'RARP-Request', 4: 'RARP-Reply'}


def _dissect_arp(pkt, data):
    if len(data) < 28:
        return False
    hw_type, proto_type, hw_len, proto_len, opcode = struct.unpack('!HHBBH', data[:8])
    sender_mac = ':'.join(f'{b:02x}' for b in data[8:14])
    sender_ip = socket.inet_ntoa(data[14:18])
    target_mac = ':'.join(f'{b:02x}' for b in data[18:24])
    target_ip = socket.inet_ntoa(data[24:28])

    op_name = _ARP_OPCODES.get(opcode, f'Op-{opcode}')
    pkt['proto'] = 'ARP'

    if opcode == 1:
        pkt['summary'] = f'ARP Who has {target_ip}? Tell {sender_ip}'
    elif opcode == 2:
        pkt['summary'] = f'ARP {sender_ip} is at {sender_mac}'
    else:
        pkt['summary'] = f'ARP {op_name} {sender_ip} → {target_ip}'

    pkt.setdefault('layers', []).append({
        'title': 'ARP',
        'color': '#fff3e0',
        'fields': [
            {'n': 'Opcode', 'v': op_name, 'note': f'({opcode})'},
            {'n': 'Sender MAC', 'v': sender_mac},
            {'n': 'Sender IP', 'v': sender_ip},
            {'n': 'Target MAC', 'v': target_mac},
            {'n': 'Target IP', 'v': target_ip},
            {'n': 'HW Type', 'v': 'Ethernet' if hw_type == 1 else str(hw_type)},
            {'n': 'Proto Type', 'v': 'IPv4' if proto_type == 0x0800 else hex(proto_type)},
        ],
    })
    return True


# --- LLDP (EtherType 0x88CC) ---

_LLDP_TLV_TYPES = {
    0: 'End', 1: 'Chassis ID', 2: 'Port ID', 3: 'TTL',
    4: 'Port Description', 5: 'System Name', 6: 'System Description',
    7: 'System Capabilities', 8: 'Management Address',
}

_LLDP_CHASSIS_SUBTYPES = {
    1: 'Chassis Component', 2: 'Interface Alias', 3: 'Port Component',
    4: 'MAC Address', 5: 'Network Address', 6: 'Interface Name', 7: 'Locally Assigned',
}

_LLDP_PORT_SUBTYPES = {
    1: 'Interface Alias', 2: 'Port Component', 3: 'MAC Address',
    4: 'Network Address', 5: 'Interface Name', 6: 'Agent Circuit ID', 7: 'Locally Assigned',
}


def _dissect_lldp(pkt, data):
    if len(data) < 2:
        return False

    pkt['proto'] = 'LLDP'
    fields = []
    offset = 0
    sys_name = ''
    chassis_id = ''; port_id = ''; ttl = None; sys_desc = ''

    while offset + 2 <= len(data):
        tlv_header = struct.unpack('!H', data[offset:offset + 2])[0]
        tlv_type = (tlv_header >> 9) & 0x7F
        tlv_len = tlv_header & 0x01FF
        offset += 2

        if tlv_type == 0:
            break
        if offset + tlv_len > len(data):
            break

        tlv_data = data[offset:offset + tlv_len]
        type_name = _LLDP_TLV_TYPES.get(tlv_type, f'TLV-{tlv_type}')

        if tlv_type == 1 and tlv_len >= 2:
            subtype = tlv_data[0]
            sub_name = _LLDP_CHASSIS_SUBTYPES.get(subtype, f'Subtype-{subtype}')
            if subtype == 4 and tlv_len >= 7:
                val = ':'.join(f'{b:02x}' for b in tlv_data[1:7])
            else:
                val = tlv_data[1:].decode('ascii', errors='replace')
            chassis_id = val
            fields.append({'n': 'Chassis ID', 'v': val, 'note': sub_name})
        elif tlv_type == 2 and tlv_len >= 2:
            subtype = tlv_data[0]
            sub_name = _LLDP_PORT_SUBTYPES.get(subtype, f'Subtype-{subtype}')
            if subtype == 3 and tlv_len >= 7:
                val = ':'.join(f'{b:02x}' for b in tlv_data[1:7])
            else:
                val = tlv_data[1:].decode('ascii', errors='replace')
            port_id = val
            fields.append({'n': 'Port ID', 'v': val, 'note': sub_name})
        elif tlv_type == 3 and tlv_len >= 2:
            ttl = struct.unpack('!H', tlv_data[:2])[0]
            fields.append({'n': 'TTL', 'v': f'{ttl}s'})
        elif tlv_type == 4:
            fields.append({'n': 'Port Desc', 'v': tlv_data.decode('ascii', errors='replace')})
        elif tlv_type == 5:
            sys_name = tlv_data.decode('ascii', errors='replace')
            fields.append({'n': 'System Name', 'v': sys_name})
        elif tlv_type == 6:
            sys_desc = tlv_data.decode('ascii', errors='replace')
            fields.append({'n': 'System Desc', 'v': sys_desc[:80]})
        elif tlv_type == 7 and tlv_len >= 4:
            caps = struct.unpack('!HH', tlv_data[:4])
            cap_list = []
            cap_names = ['Other', 'Repeater', 'Bridge', 'WLAN-AP', 'Router', 'Telephone', 'DOCSIS', 'Station']
            for i, cn in enumerate(cap_names):
                if caps[1] & (1 << i):
                    cap_list.append(cn)
            fields.append({'n': 'Capabilities', 'v': ', '.join(cap_list) if cap_list else 'None'})
        elif tlv_type == 8 and tlv_len >= 2:
            addr_len = tlv_data[0]
            if addr_len >= 2 and tlv_len >= 1 + addr_len:
                addr_subtype = tlv_data[1]
                if addr_subtype == 1 and addr_len == 5:
                    addr = socket.inet_ntoa(tlv_data[2:6])
                else:
                    addr = tlv_data[2:1 + addr_len].hex()
                fields.append({'n': 'Mgmt Address', 'v': addr})
        else:
            fields.append({'n': type_name, 'v': f'({tlv_len} bytes)'})

        offset += tlv_len

    # Wireshark-style Info: surface the key TLVs (chassis / port / TTL / names)
    # instead of just the system name.
    _parts = []
    if chassis_id: _parts.append(f'Chassis={chassis_id}')
    if port_id:    _parts.append(f'Port={port_id}')
    if ttl is not None: _parts.append(f'TTL={ttl}s')
    if sys_name:   _parts.append(f'SysName={sys_name}')
    if sys_desc:   _parts.append(f'SysDesc={sys_desc[:48].strip()}')
    pkt['summary'] = ('LLDP ' + '  '.join(_parts)) if _parts else 'LLDP Advertisement'
    pkt.setdefault('layers', []).append({
        'title': 'LLDP',
        'color': '#e0f2f1',
        'fields': fields,
    })
    return True


# --- EAPoL (EtherType 0x888E) ---

_EAPOL_PACKET_TYPES = {
    0: 'EAP-Packet', 1: 'EAPOL-Start', 2: 'EAPOL-Logoff',
    3: 'EAPOL-Key', 4: 'EAPOL-Encapsulated-ASF-Alert',
}
_EAP_CODES = {1: 'Request', 2: 'Response', 3: 'Success', 4: 'Failure'}
_EAP_TYPES = {
    1: 'Identity', 2: 'Notification', 3: 'Nak', 4: 'MD5-Challenge',
    6: 'GTC', 13: 'EAP-TLS', 21: 'EAP-TTLS', 25: 'PEAP', 43: 'EAP-FAST',
}


def _dissect_eapol(pkt, data):
    if len(data) < 4:
        return False
    version, pkt_type, body_len = struct.unpack('!BBH', data[:4])
    type_name = _EAPOL_PACKET_TYPES.get(pkt_type, f'Unknown({pkt_type})')

    pkt['proto'] = 'EAPoL'
    fields = [
        {'n': 'Version', 'v': str(version)},
        {'n': 'Type', 'v': type_name, 'note': f'code {pkt_type}'},
        {'n': 'Body Length', 'v': str(body_len)},
    ]
    summary = f'EAPoL {type_name}'

    if pkt_type == 0 and len(data) >= 8:
        eap_code, eap_id, eap_len = struct.unpack('!BBH', data[4:8])
        code_name = _EAP_CODES.get(eap_code, f'Unknown({eap_code})')
        fields.append({'n': 'EAP Code', 'v': code_name, 'note': f'id={eap_id}'})
        fields.append({'n': 'EAP Length', 'v': str(eap_len)})
        if eap_code in (1, 2) and len(data) >= 9:
            eap_type = data[8]
            eap_type_name = _EAP_TYPES.get(eap_type, f'Type-{eap_type}')
            fields.append({'n': 'EAP Type', 'v': eap_type_name, 'note': f'code {eap_type}'})
            summary = f'EAPoL EAP-{code_name} ({eap_type_name})'
            if eap_type == 1 and len(data) > 9:
                identity = data[9:9 + eap_len - 5]
                try:
                    identity_str = identity.decode('ascii', errors='replace')
                    fields.append({'n': 'Identity', 'v': identity_str})
                    summary += f' "{identity_str}"'
                except Exception:
                    pass
        elif eap_code == 3:
            summary = 'EAPoL EAP-Success'
        elif eap_code == 4:
            summary = 'EAPoL EAP-Failure'

    pkt['summary'] = summary
    pkt.setdefault('layers', []).append({
        'title': 'EAPoL / 802.1X',
        'color': '#fce4ec',
        'fields': fields,
    })
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# LAYER 3 — IP Protocol-based dissectors
# ═══════════════════════════════════════════════════════════════════════════════


# --- IGMP (IP proto 2) ---

_IGMP_TYPES = {
    0x11: 'Membership Query',
    0x12: 'IGMPv1 Report',
    0x16: 'IGMPv2 Report',
    0x17: 'Leave Group',
    0x22: 'IGMPv3 Report',
}


def _dissect_igmp(pkt, data):
    if len(data) < 8:
        return False
    msg_type = data[0]
    max_resp = data[1]
    checksum = struct.unpack('!H', data[2:4])[0]
    group_addr = socket.inet_ntoa(data[4:8])

    type_name = _IGMP_TYPES.get(msg_type, f'Type-0x{msg_type:02x}')
    pkt['proto'] = 'IGMP'

    if msg_type == 0x11:
        if group_addr == '0.0.0.0':
            pkt['summary'] = 'IGMP General Query'
        else:
            pkt['summary'] = f'IGMP Group Query {group_addr}'
    elif msg_type in (0x12, 0x16):
        pkt['summary'] = f'IGMP Report {group_addr}'
    elif msg_type == 0x17:
        pkt['summary'] = f'IGMP Leave {group_addr}'
    elif msg_type == 0x22:
        pkt['summary'] = 'IGMPv3 Membership Report'
    else:
        pkt['summary'] = f'IGMP {type_name}'

    fields = [
        {'n': 'Type', 'v': type_name, 'note': f'0x{msg_type:02x}'},
        {'n': 'Max Resp Time', 'v': f'{max_resp * 100}ms' if max_resp else '0'},
        {'n': 'Checksum', 'v': f'0x{checksum:04x}'},
        {'n': 'Group Address', 'v': group_addr},
    ]

    if msg_type == 0x22 and len(data) >= 12:
        num_records = struct.unpack('!H', data[6:8])[0]
        fields.append({'n': 'Num Records', 'v': str(num_records)})
        offset = 8
        for i in range(min(num_records, 10)):
            if offset + 8 > len(data):
                break
            rec_type = data[offset]
            aux_len = data[offset + 1]
            num_src = struct.unpack('!H', data[offset + 2:offset + 4])[0]
            mcast = socket.inet_ntoa(data[offset + 4:offset + 8])
            rec_names = {1: 'IS_IN', 2: 'IS_EX', 3: 'TO_IN', 4: 'TO_EX', 5: 'ALLOW', 6: 'BLOCK'}
            rn = rec_names.get(rec_type, f'Type-{rec_type}')
            fields.append({'n': f'Record {i+1}', 'v': f'{rn} {mcast}', 'note': f'{num_src} sources'})
            offset += 8 + num_src * 4 + aux_len * 4

    pkt.setdefault('layers', []).append({
        'title': 'IGMP',
        'color': '#fce4ec',
        'fields': fields,
    })
    return True


# --- OSPF (IP proto 89) ---

_OSPF_TYPES = {
    1: 'Hello', 2: 'DB Description', 3: 'LS Request',
    4: 'LS Update', 5: 'LS Acknowledge',
}


def _dissect_ospf(pkt, data):
    if len(data) < 24:
        return False
    version = data[0]
    msg_type = data[1]
    pkt_len = struct.unpack('!H', data[2:4])[0]
    router_id = socket.inet_ntoa(data[4:8])
    area_id = socket.inet_ntoa(data[8:12])

    type_name = _OSPF_TYPES.get(msg_type, f'Type-{msg_type}')
    pkt['proto'] = 'OSPF'
    pkt['summary'] = f'OSPFv{version} {type_name} Router={router_id} Area={area_id}'
    pkt['ospf_type'] = type_name
    pkt['ospf_router_id'] = router_id
    pkt['ospf_area_id'] = area_id

    fields = [
        {'n': 'Version', 'v': str(version)},
        {'n': 'Type', 'v': type_name, 'note': f'({msg_type})'},
        {'n': 'Length', 'v': str(pkt_len)},
        {'n': 'Router ID', 'v': router_id},
        {'n': 'Area ID', 'v': area_id},
    ]

    if msg_type == 1 and len(data) >= 44:
        net_mask = socket.inet_ntoa(data[24:28])
        hello_int = struct.unpack('!H', data[28:30])[0]
        priority = data[32]
        dead_int = struct.unpack('!I', data[36:40])[0]
        dr = socket.inet_ntoa(data[40:44]) if len(data) >= 44 else '?'
        bdr = socket.inet_ntoa(data[44:48]) if len(data) >= 48 else '?'
        neighbors = []
        n_off = 48
        while n_off + 4 <= len(data) and len(neighbors) < 64:
            neighbors.append(socket.inet_ntoa(data[n_off:n_off + 4]))
            n_off += 4
        pkt['ospf_dr'] = dr
        pkt['ospf_bdr'] = bdr
        pkt['ospf_neighbors'] = neighbors
        fields.extend([
            {'n': 'Network Mask', 'v': net_mask},
            {'n': 'Hello Interval', 'v': f'{hello_int}s'},
            {'n': 'Router Priority', 'v': str(priority)},
            {'n': 'Dead Interval', 'v': f'{dead_int}s'},
            {'n': 'DR', 'v': dr},
            {'n': 'BDR', 'v': bdr},
        ])
        if neighbors:
            fields.append({'n': 'Neighbors Seen', 'v': ', '.join(neighbors), 'note': 'Routers this Hello lists as already heard from'})
    elif msg_type == 4 and len(data) >= 28:
        num_lsas = struct.unpack('!I', data[24:28])[0]
        fields.append({'n': 'Num LSAs', 'v': str(num_lsas)})

    pkt.setdefault('layers', []).append({
        'title': f'OSPFv{version}',
        'color': '#e3f2fd',
        'fields': fields,
    })
    return True


# --- GRE (IP proto 47) ---

_GRE_PROTOS = {0x0800: 'IPv4', 0x86DD: 'IPv6', 0x0806: 'ARP', 0x880B: 'PPP', 0x6558: 'Ethernet'}


def _dissect_gre(pkt, data):
    if len(data) < 4:
        return False
    flags_ver = struct.unpack('!H', data[:2])[0]
    protocol = struct.unpack('!H', data[2:4])[0]

    c_flag = bool(flags_ver & 0x8000)
    k_flag = bool(flags_ver & 0x2000)
    s_flag = bool(flags_ver & 0x1000)
    version = flags_ver & 0x0007

    proto_name = _GRE_PROTOS.get(protocol, f'0x{protocol:04x}')
    pkt['proto'] = 'GRE'
    pkt['summary'] = f'GRE → {proto_name}'

    fields = [
        {'n': 'Protocol', 'v': proto_name, 'note': f'0x{protocol:04x}'},
        {'n': 'Version', 'v': str(version)},
        {'n': 'Checksum', 'v': 'Present' if c_flag else 'None'},
        {'n': 'Key', 'v': 'Present' if k_flag else 'None'},
        {'n': 'Sequence', 'v': 'Present' if s_flag else 'None'},
    ]

    offset = 4
    if c_flag and len(data) >= offset + 4:
        chk = struct.unpack('!H', data[offset:offset + 2])[0]
        fields.append({'n': 'Checksum Value', 'v': f'0x{chk:04x}'})
        offset += 4
    if k_flag and len(data) >= offset + 4:
        key = struct.unpack('!I', data[offset:offset + 4])[0]
        fields.append({'n': 'Key Value', 'v': str(key)})
        pkt['summary'] += f' Key={key}'
        offset += 4
    if s_flag and len(data) >= offset + 4:
        seq = struct.unpack('!I', data[offset:offset + 4])[0]
        fields.append({'n': 'Sequence Num', 'v': str(seq)})
        offset += 4

    pkt.setdefault('layers', []).append({
        'title': 'GRE',
        'color': '#f3e5f5',
        'fields': fields,
    })
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# APPLICATION LAYER — UDP-based dissectors
# ═══════════════════════════════════════════════════════════════════════════════


# --- DNS (UDP 53) ---

_DNS_TYPES = {
    1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX',
    16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 41: 'OPT',
    43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 65: 'HTTPS', 255: 'ANY',
}
_DNS_RCODES = {
    0: 'No Error', 1: 'Format Error', 2: 'Server Failure',
    3: 'Name Error (NXDOMAIN)', 4: 'Not Implemented', 5: 'Refused',
}


def _dns_read_name(data, offset, max_depth=10):
    parts = []
    jumped = False
    orig_offset = offset
    bytes_consumed = 0

    for _ in range(max_depth * 20):
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            if not jumped:
                bytes_consumed = offset - orig_offset + 1
            offset += 1
            break
        elif (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = struct.unpack('!H', data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                bytes_consumed = offset - orig_offset + 2
            offset = ptr
            jumped = True
        else:
            offset += 1
            if offset + length > len(data):
                break
            parts.append(data[offset:offset + length].decode('ascii', errors='replace'))
            offset += length

    if not jumped:
        bytes_consumed = offset - orig_offset

    return '.'.join(parts), orig_offset + bytes_consumed


def _dissect_dns(pkt, data):
    if len(data) < 12:
        return False
    txn_id, flags, qd_count, an_count, ns_count, ar_count = struct.unpack('!HHHHHH', data[:12])

    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0xF
    aa = (flags >> 10) & 1
    tc = (flags >> 9) & 1
    rd = (flags >> 8) & 1
    ra = (flags >> 7) & 1
    rcode = flags & 0xF

    is_response = qr == 1
    rcode_name = _DNS_RCODES.get(rcode, f'Rcode-{rcode}')

    pkt['proto'] = 'DNS'
    fields = [
        {'n': 'Transaction ID', 'v': f'0x{txn_id:04x}'},
        {'n': 'Type', 'v': 'Response' if is_response else 'Query'},
        {'n': 'Flags', 'v': f'AA={aa} TC={tc} RD={rd} RA={ra}'},
        {'n': 'Response Code', 'v': rcode_name} if is_response else {'n': 'Opcode', 'v': str(opcode)},
        {'n': 'Questions', 'v': str(qd_count)},
        {'n': 'Answers', 'v': str(an_count)},
    ]

    offset = 12
    qname = ''
    qtype_name = ''
    for _ in range(min(qd_count, 4)):
        if offset >= len(data):
            break
        name, offset = _dns_read_name(data, offset)
        if not qname:
            qname = name
        if offset + 4 > len(data):
            break
        qtype, qclass = struct.unpack('!HH', data[offset:offset + 4])
        qtype_name = _DNS_TYPES.get(qtype, f'Type-{qtype}')
        fields.append({'n': 'Query', 'v': name, 'note': qtype_name})
        offset += 4

    if is_response:
        for _ in range(min(an_count, 8)):
            if offset >= len(data):
                break
            name, offset = _dns_read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, rclass, ttl, rdlength = struct.unpack('!HHIH', data[offset:offset + 10])
            offset += 10
            rtype_name = _DNS_TYPES.get(rtype, f'Type-{rtype}')

            if rtype == 1 and rdlength == 4 and offset + 4 <= len(data):
                rdata = socket.inet_ntoa(data[offset:offset + 4])
            elif rtype == 28 and rdlength == 16 and offset + 16 <= len(data):
                rdata = socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16])
            elif rtype == 5 and offset + rdlength <= len(data):
                rdata, _ = _dns_read_name(data, offset)
            elif rtype == 12 and offset + rdlength <= len(data):
                rdata, _ = _dns_read_name(data, offset)
            else:
                rdata = f'({rdlength}B)'

            fields.append({'n': f'Answer ({rtype_name})', 'v': str(rdata), 'note': f'TTL={ttl}'})
            offset += rdlength

        pkt['summary'] = f'DNS Response {rcode_name}: {qname} ({qtype_name})' if qname else f'DNS Response {rcode_name}'
    else:
        pkt['summary'] = f'DNS Query: {qname} ({qtype_name})' if qname else 'DNS Query'

    pkt.setdefault('layers', []).append({
        'title': 'DNS',
        'color': '#e0f7fa',
        'fields': fields,
    })
    return True


# --- NTP (UDP 123) ---

_NTP_MODES = {
    0: 'Reserved', 1: 'Symmetric Active', 2: 'Symmetric Passive',
    3: 'Client', 4: 'Server', 5: 'Broadcast', 6: 'Control', 7: 'Private',
}
_NTP_STRATA = {0: 'Unspecified', 1: 'Primary (GPS/Atomic)', 16: 'Unsynchronized'}


def _dissect_ntp(pkt, data):
    if len(data) < 48:
        return False
    li_vn_mode = data[0]
    li = (li_vn_mode >> 6) & 0x3
    vn = (li_vn_mode >> 3) & 0x7
    mode = li_vn_mode & 0x7
    stratum = data[1]
    poll = data[2]
    precision = struct.unpack('!b', data[3:4])[0]

    mode_name = _NTP_MODES.get(mode, f'Mode-{mode}')
    stratum_name = _NTP_STRATA.get(stratum, f'Stratum-{stratum}' if stratum > 1 else str(stratum))
    if 2 <= stratum <= 15:
        stratum_name = f'Secondary (Stratum {stratum})'

    pkt['proto'] = 'NTP'
    pkt['summary'] = f'NTPv{vn} {mode_name} Stratum={stratum}'

    fields = [
        {'n': 'Version', 'v': str(vn)},
        {'n': 'Mode', 'v': mode_name, 'note': f'({mode})'},
        {'n': 'Leap Indicator', 'v': str(li)},
        {'n': 'Stratum', 'v': stratum_name},
        {'n': 'Poll Interval', 'v': f'{2**poll}s', 'note': f'(2^{poll})'},
        {'n': 'Precision', 'v': f'{2**precision:.6f}s', 'note': f'(2^{precision})'},
    ]

    if len(data) >= 16:
        root_delay = struct.unpack('!I', data[4:8])[0] / 65536.0
        root_disp = struct.unpack('!I', data[8:12])[0] / 65536.0
        ref_id = data[12:16]
        fields.append({'n': 'Root Delay', 'v': f'{root_delay:.4f}s'})
        fields.append({'n': 'Root Dispersion', 'v': f'{root_disp:.4f}s'})
        if stratum <= 1:
            fields.append({'n': 'Reference ID', 'v': ref_id.decode('ascii', errors='replace').rstrip('\x00')})
        else:
            fields.append({'n': 'Reference ID', 'v': socket.inet_ntoa(ref_id)})

    pkt.setdefault('layers', []).append({
        'title': 'NTP',
        'color': '#ede7f6',
        'fields': fields,
    })
    return True


# --- SNMP (UDP 161/162) ---

def _ber_decode_length(data, offset):
    if offset >= len(data):
        return 0, offset
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    num_bytes = first & 0x7F
    if num_bytes == 0 or offset + 1 + num_bytes > len(data):
        return 0, offset + 1
    length = int.from_bytes(data[offset + 1:offset + 1 + num_bytes], 'big')
    return length, offset + 1 + num_bytes


def _ber_read_int(data, offset):
    if offset >= len(data) or data[offset] != 0x02:
        return 0, offset
    offset += 1
    length, offset = _ber_decode_length(data, offset)
    if offset + length > len(data):
        return 0, offset
    val = int.from_bytes(data[offset:offset + length], 'big', signed=True)
    return val, offset + length


def _ber_read_string(data, offset):
    if offset >= len(data) or data[offset] != 0x04:
        return b'', offset
    offset += 1
    length, offset = _ber_decode_length(data, offset)
    if offset + length > len(data):
        return b'', offset
    return data[offset:offset + length], offset + length


def _ber_read_oid(data, offset):
    if offset >= len(data) or data[offset] != 0x06:
        return '', offset
    offset += 1
    length, offset = _ber_decode_length(data, offset)
    if length == 0 or offset + length > len(data):
        return '', offset + length
    oid_bytes = data[offset:offset + length]
    parts = [str(oid_bytes[0] // 40), str(oid_bytes[0] % 40)]
    val = 0
    for b in oid_bytes[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(val))
            val = 0
    return '.'.join(parts), offset + length


_SNMP_PDUS = {
    0xA0: 'GetRequest', 0xA1: 'GetNextRequest', 0xA2: 'GetResponse',
    0xA3: 'SetRequest', 0xA4: 'Trap', 0xA5: 'GetBulkRequest',
    0xA6: 'InformRequest', 0xA7: 'SNMPv2-Trap', 0xA8: 'Report',
}
_SNMP_ERRORS = {
    0: 'noError', 1: 'tooBig', 2: 'noSuchName', 3: 'badValue',
    4: 'readOnly', 5: 'genErr',
}


def _dissect_snmp(pkt, data):
    if len(data) < 10 or data[0] != 0x30:
        return False

    offset = 1
    _, offset = _ber_decode_length(data, offset)

    version, offset = _ber_read_int(data, offset)
    community, offset = _ber_read_string(data, offset)

    ver_name = f'v{version + 1}' if version <= 2 else f'v?({version})'
    comm_str = community.decode('ascii', errors='replace') if community else ''

    pkt['proto'] = 'SNMP'
    fields = [
        {'n': 'Version', 'v': ver_name},
        {'n': 'Community', 'v': comm_str if len(comm_str) <= 32 else comm_str[:32] + '...'},
    ]

    pdu_type_name = 'Unknown'
    if offset < len(data) and data[offset] in _SNMP_PDUS:
        pdu_tag = data[offset]
        pdu_type_name = _SNMP_PDUS[pdu_tag]
        fields.append({'n': 'PDU Type', 'v': pdu_type_name})
        offset += 1
        _, offset = _ber_decode_length(data, offset)

        if pdu_tag != 0xA4:
            req_id, offset = _ber_read_int(data, offset)
            error_status, offset = _ber_read_int(data, offset)
            error_index, offset = _ber_read_int(data, offset)
            fields.append({'n': 'Request ID', 'v': str(req_id)})
            if error_status != 0:
                err_name = _SNMP_ERRORS.get(error_status, f'Error-{error_status}')
                fields.append({'n': 'Error', 'v': err_name, 'note': f'index={error_index}'})

            if offset < len(data) and data[offset] == 0x30:
                offset += 1
                _, offset = _ber_decode_length(data, offset)
                varbind_count = 0
                for _ in range(10):
                    if offset >= len(data) or data[offset] != 0x30:
                        break
                    offset += 1
                    vb_len, offset = _ber_decode_length(data, offset)
                    vb_end = offset + vb_len
                    oid, offset = _ber_read_oid(data, offset)
                    if oid:
                        fields.append({'n': 'OID', 'v': oid[:60]})
                    varbind_count += 1
                    offset = vb_end
                fields.append({'n': 'Varbinds', 'v': str(varbind_count)})

    pkt['summary'] = f'SNMP {ver_name} {pdu_type_name} community="{comm_str}"'
    pkt.setdefault('layers', []).append({
        'title': 'SNMP',
        'color': '#ede7f6',
        'fields': fields,
    })
    return True


# --- RADIUS (UDP 1812/1813) ---

_RADIUS_CODES = {
    1: 'Access-Request', 2: 'Access-Accept', 3: 'Access-Reject',
    4: 'Accounting-Request', 5: 'Accounting-Response',
    11: 'Access-Challenge', 12: 'Status-Server', 13: 'Status-Client',
}
_RADIUS_ATTRS = {
    1: 'User-Name', 2: 'User-Password', 4: 'NAS-IP-Address', 5: 'NAS-Port',
    6: 'Service-Type', 8: 'Framed-IP-Address', 18: 'Reply-Message',
    24: 'State', 25: 'Class', 26: 'Vendor-Specific',
    30: 'Called-Station-Id', 31: 'Calling-Station-Id', 32: 'NAS-Identifier',
    40: 'Acct-Status-Type', 44: 'Acct-Session-Id', 49: 'Acct-Terminate-Cause',
    61: 'NAS-Port-Type', 79: 'EAP-Message', 80: 'Message-Authenticator',
}
_ACCT_STATUS = {1: 'Start', 2: 'Stop', 3: 'Interim-Update', 7: 'Accounting-On', 8: 'Accounting-Off'}


def _format_radius_attr(attr_type, value):
    if attr_type in (1, 18, 30, 31, 32, 44):
        try:
            return value.decode('ascii', errors='replace')
        except Exception:
            pass
    if attr_type in (4, 8) and len(value) == 4:
        return socket.inet_ntoa(value)
    if attr_type == 40 and len(value) == 4:
        code = struct.unpack('!I', value)[0]
        return _ACCT_STATUS.get(code, str(code))
    if attr_type == 5 and len(value) == 4:
        return str(struct.unpack('!I', value)[0])
    return value.hex()


def _dissect_radius(pkt, data):
    if len(data) < 20:
        return False
    code, identifier, length = struct.unpack('!BBH', data[:4])
    authenticator = data[4:20].hex()

    code_name = _RADIUS_CODES.get(code, f'Code-{code}')
    pkt['proto'] = 'RADIUS'
    pkt['summary'] = f'RADIUS {code_name} id={identifier}'

    fields = [
        {'n': 'Code', 'v': code_name, 'note': f'({code})'},
        {'n': 'Identifier', 'v': str(identifier)},
        {'n': 'Length', 'v': str(length)},
        {'n': 'Authenticator', 'v': authenticator[:16] + '...'},
    ]

    offset = 20
    attr_count = 0
    while offset + 2 <= len(data) and offset < length:
        attr_type = data[offset]
        attr_len = data[offset + 1]
        if attr_len < 2 or offset + attr_len > len(data):
            break
        attr_value = data[offset + 2:offset + attr_len]
        attr_name = _RADIUS_ATTRS.get(attr_type, f'Attr-{attr_type}')

        if attr_type == 79:
            fields.append({'n': attr_name, 'v': f'({len(attr_value)} bytes)', 'note': 'EAP payload'})
        elif attr_type == 80:
            fields.append({'n': attr_name, 'v': attr_value.hex()[:16] + '...'})
        elif attr_type == 2:
            fields.append({'n': attr_name, 'v': '***', 'note': 'encrypted'})
        else:
            formatted = _format_radius_attr(attr_type, attr_value)
            fields.append({'n': attr_name, 'v': str(formatted)})

        attr_count += 1
        offset += attr_len
        if attr_count > 30:
            fields.append({'n': '...', 'v': f'({length - offset} bytes remaining)'})
            break

    pkt.setdefault('layers', []).append({
        'title': 'RADIUS',
        'color': '#e8f5e9',
        'fields': fields,
    })
    return True


# --- Syslog (UDP 514) ---

_SYSLOG_FACILITIES = {
    0: 'kern', 1: 'user', 2: 'mail', 3: 'daemon', 4: 'auth', 5: 'syslog',
    6: 'lpr', 7: 'news', 8: 'uucp', 9: 'cron', 10: 'authpriv',
    11: 'ftp', 16: 'local0', 17: 'local1', 18: 'local2', 19: 'local3',
    20: 'local4', 21: 'local5', 22: 'local6', 23: 'local7',
}
_SYSLOG_SEVERITIES = {
    0: 'Emergency', 1: 'Alert', 2: 'Critical', 3: 'Error',
    4: 'Warning', 5: 'Notice', 6: 'Informational', 7: 'Debug',
}


def _dissect_syslog(pkt, data):
    if len(data) < 4:
        return False
    try:
        text = data.decode('ascii', errors='replace')
    except Exception:
        return False

    if not text.startswith('<'):
        return False

    end_pri = text.find('>')
    if end_pri < 2 or end_pri > 5:
        return False

    try:
        pri = int(text[1:end_pri])
    except ValueError:
        return False

    facility = pri >> 3
    severity = pri & 0x07
    fac_name = _SYSLOG_FACILITIES.get(facility, f'Facility-{facility}')
    sev_name = _SYSLOG_SEVERITIES.get(severity, f'Severity-{severity}')
    message = text[end_pri + 1:].strip()

    pkt['proto'] = 'Syslog'
    pkt['summary'] = f'Syslog {fac_name}.{sev_name}: {message[:60]}'

    pkt.setdefault('layers', []).append({
        'title': 'Syslog',
        'color': '#fff9c4',
        'fields': [
            {'n': 'Facility', 'v': fac_name, 'note': f'({facility})'},
            {'n': 'Severity', 'v': sev_name, 'note': f'({severity})'},
            {'n': 'Priority', 'v': str(pri)},
            {'n': 'Message', 'v': message[:200]},
        ],
    })
    return True


# --- DHCP/BOOTP (UDP 67/68) ---

_DHCP_MSG_TYPES = {
    1: 'Discover', 2: 'Offer', 3: 'Request', 4: 'Decline',
    5: 'ACK', 6: 'NAK', 7: 'Release', 8: 'Inform',
}
_DHCP_OPTIONS = {
    1: 'Subnet Mask', 3: 'Router', 6: 'DNS Server', 12: 'Hostname',
    15: 'Domain Name', 28: 'Broadcast Address', 33: 'Static Route',
    42: 'NTP Server', 43: 'Vendor Specific', 50: 'Requested IP',
    51: 'Lease Time', 53: 'Message Type', 54: 'Server ID',
    55: 'Parameter Request', 57: 'Max Message Size', 58: 'Renewal Time',
    59: 'Rebinding Time', 60: 'Vendor Class', 61: 'Client ID',
    81: 'FQDN', 82: 'Relay Agent', 119: 'Domain Search', 121: 'Classless Route',
}


def _dissect_dhcp(pkt, data):
    if len(data) < 240:
        return False
    op = data[0]
    htype = data[1]
    hlen = data[2]
    xid = struct.unpack('!I', data[4:8])[0]
    ciaddr = socket.inet_ntoa(data[12:16])
    yiaddr = socket.inet_ntoa(data[16:20])
    siaddr = socket.inet_ntoa(data[20:24])
    giaddr = socket.inet_ntoa(data[24:28])
    chaddr = ':'.join(f'{b:02x}' for b in data[28:28 + hlen]) if hlen <= 16 else data[28:44].hex()

    magic = data[236:240]
    if magic != b'\x63\x82\x53\x63':
        pkt['proto'] = 'BOOTP'
        pkt['summary'] = f'BOOTP {"Request" if op == 1 else "Reply"} xid=0x{xid:08x}'
        pkt.setdefault('layers', []).append({
            'title': 'BOOTP',
            'color': '#f3e5f5',
            'fields': [
                {'n': 'Op', 'v': 'Request' if op == 1 else 'Reply'},
                {'n': 'Transaction ID', 'v': f'0x{xid:08x}'},
                {'n': 'Client MAC', 'v': chaddr},
                {'n': 'Client IP', 'v': ciaddr},
                {'n': 'Your IP', 'v': yiaddr},
                {'n': 'Server IP', 'v': siaddr},
            ],
        })
        return True

    pkt['proto'] = 'DHCP'
    fields = [
        {'n': 'Transaction ID', 'v': f'0x{xid:08x}'},
        {'n': 'Client MAC', 'v': chaddr},
    ]
    if ciaddr != '0.0.0.0':
        fields.append({'n': 'Client IP', 'v': ciaddr})
    if yiaddr != '0.0.0.0':
        fields.append({'n': 'Your IP', 'v': yiaddr})
    if siaddr != '0.0.0.0':
        fields.append({'n': 'Server IP', 'v': siaddr})
    if giaddr != '0.0.0.0':
        fields.append({'n': 'Relay Agent', 'v': giaddr})

    msg_type_name = 'Unknown'
    offset = 240
    opt_count = 0
    while offset < len(data) and opt_count < 40:
        opt = data[offset]
        if opt == 255:
            break
        if opt == 0:
            offset += 1
            continue
        if offset + 1 >= len(data):
            break
        opt_len = data[offset + 1]
        if offset + 2 + opt_len > len(data):
            break
        opt_data = data[offset + 2:offset + 2 + opt_len]
        opt_name = _DHCP_OPTIONS.get(opt, f'Option-{opt}')

        if opt == 53 and opt_len >= 1:
            msg_type_name = _DHCP_MSG_TYPES.get(opt_data[0], f'Type-{opt_data[0]}')
            fields.insert(0, {'n': 'Message Type', 'v': msg_type_name})
        elif opt == 50 and opt_len == 4:
            fields.append({'n': opt_name, 'v': socket.inet_ntoa(opt_data)})
        elif opt == 54 and opt_len == 4:
            fields.append({'n': opt_name, 'v': socket.inet_ntoa(opt_data)})
        elif opt == 51 and opt_len == 4:
            lease = struct.unpack('!I', opt_data)[0]
            fields.append({'n': opt_name, 'v': f'{lease}s'})
        elif opt == 1 and opt_len == 4:
            fields.append({'n': opt_name, 'v': socket.inet_ntoa(opt_data)})
        elif opt in (3, 6, 42) and opt_len >= 4:
            addrs = [socket.inet_ntoa(opt_data[i:i+4]) for i in range(0, opt_len, 4)]
            fields.append({'n': opt_name, 'v': ', '.join(addrs)})
        elif opt in (12, 15, 60):
            fields.append({'n': opt_name, 'v': opt_data.decode('ascii', errors='replace')})
        elif opt == 61 and opt_len >= 2:
            if opt_data[0] == 1 and opt_len >= 7:
                fields.append({'n': opt_name, 'v': ':'.join(f'{b:02x}' for b in opt_data[1:7])})
            else:
                fields.append({'n': opt_name, 'v': opt_data.hex()})
        else:
            if opt_len <= 16:
                fields.append({'n': opt_name, 'v': opt_data.hex()})

        offset += 2 + opt_len
        opt_count += 1

    pkt['summary'] = f'DHCP {msg_type_name} xid=0x{xid:08x}'
    if msg_type_name == 'Offer' and yiaddr != '0.0.0.0':
        pkt['summary'] += f' → {yiaddr}'
    elif msg_type_name == 'Request':
        for f in fields:
            if f['n'] == 'Requested IP':
                pkt['summary'] += f' for {f["v"]}'
                break

    pkt.setdefault('layers', []).append({
        'title': 'DHCP',
        'color': '#f3e5f5',
        'fields': fields,
    })
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# APPLICATION LAYER — TCP-based dissectors
# ═══════════════════════════════════════════════════════════════════════════════


# --- HTTP (TCP 80/8080/8000) ---

_HTTP_METHODS = {b'GET', b'POST', b'PUT', b'DELETE', b'HEAD', b'OPTIONS', b'PATCH', b'CONNECT', b'TRACE'}


def _dissect_http(pkt, data):
    if len(data) < 10:
        return False
    try:
        end = data.find(b'\r\n')
        if end < 0:
            end = data.find(b'\n')
        if end < 0:
            end = min(len(data), 200)
        first_line = data[:end].decode('ascii', errors='replace')
    except Exception:
        return False

    parts = first_line.split(' ', 2)
    if len(parts) < 2:
        return False

    fields = []
    is_request = parts[0].encode() in _HTTP_METHODS
    is_response = parts[0].startswith('HTTP/')

    if not is_request and not is_response:
        return False

    pkt['proto'] = 'HTTP'

    if is_request:
        method = parts[0]
        uri = parts[1] if len(parts) > 1 else '/'
        version = parts[2] if len(parts) > 2 else ''
        pkt['summary'] = f'HTTP {method} {uri}'
        fields.append({'n': 'Method', 'v': method})
        fields.append({'n': 'URI', 'v': uri[:100]})
        if version:
            fields.append({'n': 'Version', 'v': version})
    else:
        version = parts[0]
        status_code = parts[1]
        reason = parts[2] if len(parts) > 2 else ''
        pkt['summary'] = f'HTTP {status_code} {reason}'
        fields.append({'n': 'Version', 'v': version})
        fields.append({'n': 'Status', 'v': status_code, 'note': reason})

    header_end = data.find(b'\r\n\r\n')
    if header_end < 0:
        header_end = data.find(b'\n\n')
    if header_end > 0:
        header_block = data[end + 2:header_end] if b'\r\n' in data[:end + 2] else data[end + 1:header_end]
        important_headers = {'host', 'content-type', 'content-length', 'server', 'user-agent', 'authorization', 'location'}
        for hdr_line in header_block.split(b'\r\n' if b'\r\n' in header_block else b'\n'):
            try:
                h = hdr_line.decode('ascii', errors='replace')
            except Exception:
                continue
            colon = h.find(':')
            if colon < 1:
                continue
            hname = h[:colon].strip()
            hval = h[colon + 1:].strip()
            if hname.lower() in important_headers:
                fields.append({'n': hname, 'v': hval[:100]})

        body_size = len(data) - header_end - 4
        if body_size > 0:
            fields.append({'n': 'Body Size', 'v': f'{body_size} bytes'})

    pkt.setdefault('layers', []).append({
        'title': 'HTTP',
        'color': '#e3f2fd',
        'fields': fields,
    })
    return True


# --- SIP (UDP/TCP 5060) ---

_SIP_METHODS = {b'INVITE', b'ACK', b'BYE', b'CANCEL', b'REGISTER', b'OPTIONS', b'PRACK', b'SUBSCRIBE', b'NOTIFY', b'PUBLISH', b'INFO', b'REFER', b'MESSAGE', b'UPDATE'}


def _dissect_sip(pkt, data):
    if len(data) < 10:
        return False
    try:
        end = data.find(b'\r\n')
        if end < 0:
            end = data.find(b'\n')
        if end < 0:
            return False
        first_line = data[:end].decode('ascii', errors='replace')
    except Exception:
        return False

    parts = first_line.split(' ', 2)
    if len(parts) < 2:
        return False

    is_request = parts[0].encode() in _SIP_METHODS
    is_response = parts[0].startswith('SIP/')

    if not is_request and not is_response:
        return False

    pkt['proto'] = 'SIP'
    fields = []

    if is_request:
        method = parts[0]
        uri = parts[1]
        pkt['summary'] = f'SIP {method} {uri}'
        fields.append({'n': 'Method', 'v': method})
        fields.append({'n': 'Request-URI', 'v': uri[:80]})
    else:
        status = parts[1]
        reason = parts[2] if len(parts) > 2 else ''
        pkt['summary'] = f'SIP {status} {reason}'
        fields.append({'n': 'Status', 'v': status, 'note': reason})

    important = {'from', 'to', 'call-id', 'cseq', 'contact', 'via'}
    header_data = data[end + 2:]
    for line in header_data.split(b'\r\n' if b'\r\n' in header_data else b'\n')[:20]:
        try:
            h = line.decode('ascii', errors='replace')
        except Exception:
            continue
        if not h or h[0] in (' ', '\t'):
            continue
        colon = h.find(':')
        if colon < 1:
            break
        hname = h[:colon].strip()
        hval = h[colon + 1:].strip()
        if hname.lower() in important:
            fields.append({'n': hname, 'v': hval[:80]})

    pkt.setdefault('layers', []).append({
        'title': 'SIP',
        'color': '#e8eaf6',
        'fields': fields,
    })
    return True


# --- BGP (TCP 179) ---

_BGP_TYPES = {1: 'OPEN', 2: 'UPDATE', 3: 'NOTIFICATION', 4: 'KEEPALIVE', 5: 'ROUTE-REFRESH'}
_BGP_ERRORS = {
    1: 'Message Header Error', 2: 'OPEN Message Error', 3: 'UPDATE Message Error',
    4: 'Hold Timer Expired', 5: 'Finite State Machine Error', 6: 'Cease',
}


def _dissect_bgp(pkt, data):
    if len(data) < 19:
        return False
    marker = data[:16]
    if marker != b'\xff' * 16:
        return False
    length = struct.unpack('!H', data[16:18])[0]
    msg_type = data[18]

    type_name = _BGP_TYPES.get(msg_type, f'Type-{msg_type}')
    pkt['proto'] = 'BGP'
    pkt['summary'] = f'BGP {type_name}'
    pkt['bgp_type'] = type_name

    fields = [
        {'n': 'Type', 'v': type_name, 'note': f'({msg_type})'},
        {'n': 'Length', 'v': str(length)},
    ]

    if msg_type == 1 and len(data) >= 29:
        version = data[19]
        my_as = struct.unpack('!H', data[20:22])[0]
        hold_time = struct.unpack('!H', data[22:24])[0]
        bgp_id = socket.inet_ntoa(data[24:28])
        pkt['bgp_as'] = my_as
        pkt['bgp_id'] = bgp_id
        fields.extend([
            {'n': 'Version', 'v': str(version)},
            {'n': 'My AS', 'v': str(my_as)},
            {'n': 'Hold Time', 'v': f'{hold_time}s'},
            {'n': 'BGP Identifier', 'v': bgp_id},
        ])
        pkt['summary'] = f'BGP OPEN AS{my_as} ID={bgp_id}'
    elif msg_type == 3 and len(data) >= 21:
        err_code = data[19]
        err_sub = data[20]
        err_name = _BGP_ERRORS.get(err_code, f'Error-{err_code}')
        fields.extend([
            {'n': 'Error Code', 'v': err_name, 'note': f'sub={err_sub}'},
        ])
        pkt['summary'] = f'BGP NOTIFICATION {err_name}'
    elif msg_type == 4:
        pkt['summary'] = 'BGP KEEPALIVE'
    elif msg_type == 2:
        if len(data) >= 21:
            withdrawn_len = struct.unpack('!H', data[19:21])[0]
            fields.append({'n': 'Withdrawn Routes Len', 'v': str(withdrawn_len)})
            if len(data) >= 23 + withdrawn_len:
                path_attr_len = struct.unpack('!H', data[21 + withdrawn_len:23 + withdrawn_len])[0]
                fields.append({'n': 'Path Attr Len', 'v': str(path_attr_len)})

    pkt.setdefault('layers', []).append({
        'title': 'BGP',
        'color': '#e8f5e9',
        'fields': fields,
    })
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# ADDITIONAL L2 PROTOCOLS
# ═══════════════════════════════════════════════════════════════════════════════


# --- STP / MSTP (LLC BPDU, dst MAC 01:80:c2:00:00:00) ---

_STP_BPDU_TYPES = {0x00: 'Configuration BPDU', 0x02: 'RST/MST BPDU', 0x80: 'TCN BPDU'}
_STP_PORT_ROLES = {0: 'Unknown', 1: 'Alternate/Backup', 2: 'Root', 3: 'Designated'}
_STP_FLAGS = {0x01: 'TC', 0x02: 'Proposal', 0x04: 'Port Role bit0', 0x08: 'Port Role bit1',
              0x10: 'Learning', 0x20: 'Forwarding', 0x40: 'Agreement', 0x80: 'TCA'}


def _dissect_stp(pkt, data):
    if len(data) < 4:
        return False
    proto_id, version, bpdu_type = struct.unpack('!HBB', data[:4])
    if proto_id != 0x0000:
        return False
    bpdu_name = _STP_BPDU_TYPES.get(bpdu_type, f'Unknown(0x{bpdu_type:02x})')
    fields = [
        {'n': 'Protocol ID', 'v': f'0x{proto_id:04x}', 'note': 'Spanning Tree'},
        {'n': 'Version', 'v': str(version), 'note': {0: 'STP', 2: 'RSTP', 3: 'MSTP'}.get(version, 'Unknown')},
        {'n': 'BPDU Type', 'v': bpdu_name},
    ]
    if bpdu_type == 0x80:
        pkt['proto'] = 'STP'
        pkt['summary'] = 'STP Topology Change Notification'
    elif len(data) >= 35:
        flags = data[4]
        root_pri, root_mac = struct.unpack('!H', data[5:7])[0], data[7:13]
        root_cost = struct.unpack('!I', data[13:17])[0]
        bridge_pri, bridge_mac = struct.unpack('!H', data[17:19])[0], data[19:25]
        port_id = struct.unpack('!H', data[25:27])[0]
        msg_age = struct.unpack('!H', data[27:29])[0] // 256
        max_age = struct.unpack('!H', data[29:31])[0] // 256
        hello = struct.unpack('!H', data[31:33])[0] // 256
        fwd_delay = struct.unpack('!H', data[33:35])[0] // 256
        root_mac_str = ':'.join(f'{b:02x}' for b in root_mac)
        bridge_mac_str = ':'.join(f'{b:02x}' for b in bridge_mac)
        flag_list = [name for bit, name in _STP_FLAGS.items() if flags & bit]
        port_role = _STP_PORT_ROLES.get((flags >> 2) & 0x03, 'Unknown')
        proto_label = 'MSTP' if version == 3 else ('RSTP' if version == 2 else 'STP')
        pkt['proto'] = proto_label
        pkt['summary'] = f'{proto_label} {bpdu_name} Root={root_pri}:{root_mac_str}'
        fields.extend([
            {'n': 'Flags', 'v': f'0x{flags:02x}', 'note': ', '.join(flag_list) if flag_list else 'None'},
            {'n': 'Port Role', 'v': port_role},
            {'n': 'Root Bridge', 'v': f'{root_pri}:{root_mac_str}'},
            {'n': 'Root Path Cost', 'v': str(root_cost)},
            {'n': 'Bridge ID', 'v': f'{bridge_pri}:{bridge_mac_str}'},
            {'n': 'Port ID', 'v': f'0x{port_id:04x}'},
            {'n': 'Message Age', 'v': f'{msg_age}s'},
            {'n': 'Max Age', 'v': f'{max_age}s'},
            {'n': 'Hello Time', 'v': f'{hello}s'},
            {'n': 'Forward Delay', 'v': f'{fwd_delay}s'},
        ])
        if version == 3 and len(data) >= 102:
            mst_config_id = data[39:71]
            mst_revision = struct.unpack('!H', data[71:73])[0]
            fields.append({'n': 'MST Config Name', 'v': mst_config_id[:32].rstrip(b'\x00').decode('ascii', errors='replace')})
            fields.append({'n': 'MST Revision', 'v': str(mst_revision)})
    else:
        pkt['proto'] = 'STP'
        pkt['summary'] = f'STP {bpdu_name}'
    pkt['layers'].append({'title': pkt['proto'], 'color': '#8B4513', 'fields': fields})
    return True


# --- LACP (EtherType 0x8809 Slow Protocols, subtype 1) ---

def _dissect_lacp(pkt, data):
    if len(data) < 2:
        return False
    subtype = data[0]
    if subtype != 0x01:
        return False
    version = data[1]
    fields = [
        {'n': 'Subtype', 'v': '1 (LACP)'},
        {'n': 'Version', 'v': str(version)},
    ]
    if len(data) >= 57:
        actor_type, actor_len = data[2], data[3]
        actor_sys_pri = struct.unpack('!H', data[4:6])[0]
        actor_sys = ':'.join(f'{b:02x}' for b in data[6:12])
        actor_key = struct.unpack('!H', data[12:14])[0]
        actor_port_pri = struct.unpack('!H', data[14:16])[0]
        actor_port = struct.unpack('!H', data[16:18])[0]
        actor_state = data[18]
        partner_type, partner_len = data[21], data[22]
        partner_sys_pri = struct.unpack('!H', data[23:25])[0]
        partner_sys = ':'.join(f'{b:02x}' for b in data[25:31])
        partner_key = struct.unpack('!H', data[31:33])[0]
        partner_port_pri = struct.unpack('!H', data[33:35])[0]
        partner_port = struct.unpack('!H', data[35:37])[0]
        partner_state = data[37]
        state_bits = ['Activity', 'Timeout', 'Aggregation', 'Synchronization',
                      'Collecting', 'Distributing', 'Defaulted', 'Expired']
        actor_flags = [state_bits[i] for i in range(8) if actor_state & (1 << i)]
        partner_flags = [state_bits[i] for i in range(8) if partner_state & (1 << i)]
        fields.extend([
            {'n': 'Actor System', 'v': actor_sys, 'note': f'Priority {actor_sys_pri}'},
            {'n': 'Actor Key', 'v': str(actor_key)},
            {'n': 'Actor Port', 'v': str(actor_port), 'note': f'Priority {actor_port_pri}'},
            {'n': 'Actor State', 'v': f'0x{actor_state:02x}', 'note': ', '.join(actor_flags) if actor_flags else 'None'},
            {'n': 'Partner System', 'v': partner_sys, 'note': f'Priority {partner_sys_pri}'},
            {'n': 'Partner Key', 'v': str(partner_key)},
            {'n': 'Partner Port', 'v': str(partner_port), 'note': f'Priority {partner_port_pri}'},
            {'n': 'Partner State', 'v': f'0x{partner_state:02x}', 'note': ', '.join(partner_flags) if partner_flags else 'None'},
        ])
    pkt['proto'] = 'LACP'
    pkt['summary'] = f'LACP v{version}'
    pkt['layers'].append({'title': 'LACP', 'color': '#4682B4', 'fields': fields})
    return True


# --- MACsec (EtherType 0x88E5, IEEE 802.1AE) ---

def _dissect_macsec(pkt, data):
    if len(data) < 8:
        return False
    tci_an = data[0]
    sl = data[1]
    pn = struct.unpack('!I', data[2:6])[0]
    tci_v = (tci_an >> 7) & 1
    tci_es = (tci_an >> 6) & 1
    tci_sc = (tci_an >> 5) & 1
    tci_scb = (tci_an >> 4) & 1
    tci_e = (tci_an >> 3) & 1
    tci_c = (tci_an >> 2) & 1
    an = tci_an & 0x03
    fields = [
        {'n': 'TCI', 'v': f'0x{tci_an:02x}', 'note': f'V={tci_v} ES={tci_es} SC={tci_sc} SCB={tci_scb} E={tci_e} C={tci_c}'},
        {'n': 'Association Number', 'v': str(an)},
        {'n': 'Short Length', 'v': str(sl)},
        {'n': 'Packet Number', 'v': str(pn)},
    ]
    offset = 6
    if tci_sc:
        if len(data) >= 14:
            sci = data[6:14]
            sci_mac = ':'.join(f'{b:02x}' for b in sci[:6])
            sci_port = struct.unpack('!H', sci[6:8])[0]
            fields.append({'n': 'SCI', 'v': f'{sci_mac} port {sci_port}'})
            offset = 14
    encrypted = 'Yes' if tci_e else 'No'
    fields.append({'n': 'Encrypted', 'v': encrypted})
    pkt['proto'] = 'MACsec'
    pkt['summary'] = f'MACsec PN={pn} AN={an}' + (' Encrypted' if tci_e else '')
    pkt['layers'].append({'title': 'MACsec (802.1AE)', 'color': '#800080', 'fields': fields})
    return True


# --- MPLS (EtherType 0x8847 unicast, 0x8848 multicast) ---

def _dissect_mpls(pkt, data):
    if len(data) < 4:
        return False
    labels = []
    offset = 0
    while offset + 4 <= len(data):
        entry = struct.unpack('!I', data[offset:offset + 4])[0]
        label = (entry >> 12) & 0xFFFFF
        tc = (entry >> 9) & 0x07
        s = (entry >> 8) & 0x01
        ttl = entry & 0xFF
        labels.append({'label': label, 'tc': tc, 's': s, 'ttl': ttl})
        offset += 4
        if s:
            break
    fields = []
    for i, lbl in enumerate(labels):
        label_name = {0: 'IPv4 Explicit NULL', 1: 'Router Alert', 2: 'IPv6 Explicit NULL',
                      3: 'Implicit NULL'}.get(lbl['label'], str(lbl['label']))
        fields.append({'n': f'Label {i}', 'v': label_name,
                       'note': f'TC={lbl["tc"]} S={lbl["s"]} TTL={lbl["ttl"]}'})
    pkt['proto'] = 'MPLS'
    top_label = labels[0]['label'] if labels else '?'
    pkt['summary'] = f'MPLS Label={top_label} Stack={len(labels)}'
    pkt['layers'].append({'title': 'MPLS', 'color': '#FF8C00', 'fields': fields})
    return True


# --- MVRP (EtherType 0x88F5, Multiple VLAN Registration Protocol) ---

def _dissect_mvrp(pkt, data):
    if len(data) < 2:
        return False
    proto_version = data[0]
    fields = [{'n': 'Protocol Version', 'v': str(proto_version)}]
    offset = 1
    msg_count = 0
    while offset < len(data) - 1:
        attr_type = data[offset]
        if attr_type == 0:
            break
        offset += 1
        if offset >= len(data):
            break
        attr_len = data[offset]
        offset += 1
        msg_count += 1
        fields.append({'n': f'Message {msg_count} Attr Type', 'v': str(attr_type),
                       'note': 'VID' if attr_type == 1 else f'Type {attr_type}'})
        if offset + attr_len <= len(data):
            offset += attr_len
        else:
            break
        if msg_count >= 10:
            break
    pkt['proto'] = 'MVRP'
    pkt['summary'] = f'MVRP v{proto_version} ({msg_count} messages)'
    pkt['layers'].append({'title': 'MVRP', 'color': '#20B2AA', 'fields': fields})
    return True


# --- EAPS (Extreme Ethernet Automatic Protection Switching, EtherType 0x886F) ---

_EAPS_TYPES = {0: 'Health', 1: 'Ring-Up-Flush-FDB', 2: 'Ring-Down-Flush-FDB',
               3: 'Link-Down', 4: 'Link-Up', 5: 'Flush-FDB', 6: 'Query'}
_EAPS_STATES = {0: 'Idle', 1: 'Complete', 2: 'Failed', 3: 'Links-Up', 4: 'Links-Down',
                5: 'Pre-Forwarding', 6: 'Init'}


def _dissect_eaps(pkt, data):
    if len(data) < 12:
        return False
    version = data[0]
    pdu_type = data[1]
    ctrl_vlan = struct.unpack('!H', data[2:4])[0]
    seq_num = struct.unpack('!I', data[4:8])[0]
    state = data[8] if len(data) > 8 else 0
    type_name = _EAPS_TYPES.get(pdu_type, f'Unknown({pdu_type})')
    state_name = _EAPS_STATES.get(state, f'Unknown({state})')
    fields = [
        {'n': 'Version', 'v': str(version)},
        {'n': 'PDU Type', 'v': type_name},
        {'n': 'Control VLAN', 'v': str(ctrl_vlan)},
        {'n': 'Sequence', 'v': str(seq_num)},
        {'n': 'State', 'v': state_name},
    ]
    pkt['proto'] = 'EAPS'
    pkt['summary'] = f'EAPS {type_name} VLAN={ctrl_vlan} State={state_name}'
    pkt['layers'].append({'title': 'EAPS', 'color': '#7B68EE', 'fields': fields})
    return True


# --- ESRP (Extreme Standby Router Protocol, EtherType 0x886F subtype or proprietary) ---

_ESRP_STATES = {0: 'Neutral', 1: 'Master', 2: 'Slave', 3: 'Pre-Master'}


def _dissect_esrp(pkt, data):
    if len(data) < 10:
        return False
    version = data[0]
    esrp_type = data[1]
    group = data[2]
    priority = data[3]
    state = data[4]
    active_ports = struct.unpack('!H', data[5:7])[0]
    hello_timer = struct.unpack('!H', data[7:9])[0]
    state_name = _ESRP_STATES.get(state, f'Unknown({state})')
    fields = [
        {'n': 'Version', 'v': str(version)},
        {'n': 'Type', 'v': str(esrp_type)},
        {'n': 'Group', 'v': str(group)},
        {'n': 'Priority', 'v': str(priority)},
        {'n': 'State', 'v': state_name},
        {'n': 'Active Ports', 'v': str(active_ports)},
        {'n': 'Hello Timer', 'v': f'{hello_timer}ms'},
    ]
    pkt['proto'] = 'ESRP'
    pkt['summary'] = f'ESRP Group={group} State={state_name} Pri={priority}'
    pkt['layers'].append({'title': 'ESRP', 'color': '#6A5ACD', 'fields': fields})
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# ADDITIONAL L3 / IP PROTOCOLS
# ═══════════════════════════════════════════════════════════════════════════════


# --- VRRP (IP Protocol 112) ---

_VRRP_TYPES = {1: 'Advertisement', 2: 'Advertisement (VRRPv3)'}
_VRRP_AUTH_TYPES = {0: 'None', 1: 'Simple Text', 2: 'IP Auth Header'}


def _dissect_vrrp(pkt, data):
    if len(data) < 8:
        return False
    ver_type = data[0]
    version = (ver_type >> 4) & 0x0F
    pkt_type = ver_type & 0x0F
    vrid = data[1]
    priority = data[2]
    count_ip = data[3]
    if version == 2:
        auth_type = data[4]
        adv_interval = data[5]
    else:
        max_adv_int = struct.unpack('!H', data[4:6])[0] & 0x0FFF
        adv_interval = max_adv_int
        auth_type = 0
    checksum = struct.unpack('!H', data[6:8])[0]
    type_name = _VRRP_TYPES.get(pkt_type, f'Type {pkt_type}')
    fields = [
        {'n': 'Version', 'v': str(version)},
        {'n': 'Type', 'v': type_name},
        {'n': 'Virtual Router ID', 'v': str(vrid)},
        {'n': 'Priority', 'v': str(priority), 'note': 'Master' if priority == 255 else ('Backup' if priority > 0 else 'Stop')},
        {'n': 'IP Count', 'v': str(count_ip)},
        {'n': 'Adv Interval', 'v': f'{adv_interval}' + ('cs' if version == 2 else 'cs (centiseconds)')},
    ]
    if version == 2:
        fields.append({'n': 'Auth Type', 'v': _VRRP_AUTH_TYPES.get(auth_type, str(auth_type))})
    ip_addrs = []
    offset = 8
    for i in range(count_ip):
        if version == 2 and offset + 4 <= len(data):
            addr = socket.inet_ntoa(data[offset:offset + 4])
            ip_addrs.append(addr)
            offset += 4
        elif version == 3 and offset + 4 <= len(data):
            addr = socket.inet_ntoa(data[offset:offset + 4])
            ip_addrs.append(addr)
            offset += 4
    for addr in ip_addrs[:5]:
        fields.append({'n': 'Virtual IP', 'v': addr})
    pkt['proto'] = 'VRRP'
    pkt['vrrp_vrid'] = vrid
    pkt['vrrp_priority'] = priority
    pkt['summary'] = f'VRRPv{version} VRID={vrid} Pri={priority}' + (f' VIP={ip_addrs[0]}' if ip_addrs else '')
    pkt['layers'].append({'title': f'VRRPv{version}', 'color': '#DC143C', 'fields': fields})
    return True


# --- PIM (Protocol Independent Multicast, IP Protocol 103) ---

_PIM_TYPES = {0: 'Hello', 1: 'Register', 2: 'Register-Stop', 3: 'Join/Prune',
              4: 'Bootstrap', 5: 'Assert', 6: 'Graft', 7: 'Graft-Ack',
              8: 'Candidate-RP-Adv'}


def _dissect_pim(pkt, data):
    if len(data) < 4:
        return False
    ver_type = data[0]
    version = (ver_type >> 4) & 0x0F
    msg_type = ver_type & 0x0F
    reserved = data[1]
    checksum = struct.unpack('!H', data[2:4])[0]
    type_name = _PIM_TYPES.get(msg_type, f'Type {msg_type}')
    fields = [
        {'n': 'Version', 'v': str(version)},
        {'n': 'Type', 'v': type_name},
        {'n': 'Checksum', 'v': f'0x{checksum:04x}'},
    ]
    if msg_type == 0 and len(data) > 4:
        offset = 4
        while offset + 4 <= len(data):
            opt_type = struct.unpack('!H', data[offset:offset + 2])[0]
            opt_len = struct.unpack('!H', data[offset + 2:offset + 4])[0]
            opt_names = {1: 'Holdtime', 2: 'LAN Prune Delay', 19: 'DR Priority',
                         20: 'Generation ID', 24: 'Address List'}
            fields.append({'n': 'Option', 'v': opt_names.get(opt_type, f'Type {opt_type}'),
                           'note': f'Length={opt_len}'})
            offset += 4 + opt_len
            if len(fields) > 12:
                break
    pkt['proto'] = 'PIM'
    pkt['summary'] = f'PIMv{version} {type_name}'
    pkt['layers'].append({'title': 'PIM', 'color': '#228B22', 'fields': fields})
    return True


# --- NDP (ICMPv6 types 133-137) ---

_NDP_TYPES = {133: 'Router Solicitation', 134: 'Router Advertisement',
              135: 'Neighbor Solicitation', 136: 'Neighbor Advertisement', 137: 'Redirect'}


def _dissect_ndp(pkt, icmp_type, data):
    if len(data) < 4:
        return False
    type_name = _NDP_TYPES.get(icmp_type, f'ICMPv6 Type {icmp_type}')
    fields = [{'n': 'Type', 'v': type_name}]
    if icmp_type == 133:
        pass
    elif icmp_type == 134 and len(data) >= 12:
        hop_limit = data[4]
        flags = data[5]
        router_lifetime = struct.unpack('!H', data[6:8])[0]
        reachable = struct.unpack('!I', data[8:12])[0]
        fields.extend([
            {'n': 'Cur Hop Limit', 'v': str(hop_limit)},
            {'n': 'Flags', 'v': f'0x{flags:02x}', 'note': f'M={"1" if flags & 0x80 else "0"} O={"1" if flags & 0x40 else "0"}'},
            {'n': 'Router Lifetime', 'v': f'{router_lifetime}s'},
            {'n': 'Reachable Time', 'v': f'{reachable}ms'},
        ])
    elif icmp_type == 135 and len(data) >= 20:
        target = data[4:20]
        target_str = ':'.join(f'{target[i]:02x}{target[i+1]:02x}' for i in range(0, 16, 2))
        fields.append({'n': 'Target', 'v': target_str})
    elif icmp_type == 136 and len(data) >= 20:
        flags = struct.unpack('!I', data[0:4])[0]
        r_flag = (flags >> 31) & 1
        s_flag = (flags >> 30) & 1
        o_flag = (flags >> 29) & 1
        target = data[4:20]
        target_str = ':'.join(f'{target[i]:02x}{target[i+1]:02x}' for i in range(0, 16, 2))
        fields.extend([
            {'n': 'Flags', 'v': f'R={r_flag} S={s_flag} O={o_flag}'},
            {'n': 'Target', 'v': target_str},
        ])
    elif icmp_type == 137 and len(data) >= 36:
        target = data[4:20]
        dest = data[20:36]
        target_str = ':'.join(f'{target[i]:02x}{target[i+1]:02x}' for i in range(0, 16, 2))
        dest_str = ':'.join(f'{dest[i]:02x}{dest[i+1]:02x}' for i in range(0, 16, 2))
        fields.extend([
            {'n': 'Target', 'v': target_str},
            {'n': 'Destination', 'v': dest_str},
        ])
    pkt['proto'] = 'NDP'
    pkt['summary'] = f'NDP {type_name}'
    pkt['layers'].append({'title': 'NDP', 'color': '#4169E1', 'fields': fields})
    return True


# --- MLD (ICMPv6 types 130-132) ---

_MLD_TYPES = {130: 'Query', 131: 'Report (v1)', 132: 'Done'}


def _dissect_mld(pkt, icmp_type, data):
    if len(data) < 4:
        return False
    type_name = _MLD_TYPES.get(icmp_type, f'ICMPv6 Type {icmp_type}')
    fields = [{'n': 'Type', 'v': type_name}]
    if len(data) >= 20:
        max_resp = struct.unpack('!H', data[0:2])[0]
        mcast_addr = data[4:20]
        addr_str = ':'.join(f'{mcast_addr[i]:02x}{mcast_addr[i+1]:02x}' for i in range(0, 16, 2))
        fields.extend([
            {'n': 'Max Response Delay', 'v': f'{max_resp}ms'},
            {'n': 'Multicast Address', 'v': addr_str},
        ])
    pkt['proto'] = 'MLD'
    pkt['summary'] = f'MLD {type_name}'
    pkt['layers'].append({'title': 'MLD', 'color': '#9932CC', 'fields': fields})
    return True


# --- IS-IS (LLC DSAP=0xFE, ISO 10589) ---

_ISIS_PDU_TYPES = {15: 'L1 LAN Hello', 16: 'L2 LAN Hello', 17: 'P2P Hello',
                   18: 'L1 LSP', 20: 'L2 LSP', 24: 'L1 CSNP', 25: 'L2 CSNP',
                   26: 'L1 PSNP', 27: 'L2 PSNP'}


def _dissect_isis(pkt, data):
    if len(data) < 8:
        return False
    irpd = data[0]
    hdr_len = data[1]
    version = data[2]
    id_len = data[3]
    pdu_type_raw = data[4]
    pdu_type = pdu_type_raw & 0x1F
    pdu_version = data[5]
    max_area = data[7] if len(data) > 7 else 0
    pdu_name = _ISIS_PDU_TYPES.get(pdu_type, f'PDU Type {pdu_type}')
    fields = [
        {'n': 'IRPD', 'v': f'0x{irpd:02x}', 'note': 'IS-IS' if irpd == 0x83 else ''},
        {'n': 'Header Length', 'v': str(hdr_len)},
        {'n': 'Version', 'v': str(version)},
        {'n': 'ID Length', 'v': str(id_len) if id_len else '6 (default)'},
        {'n': 'PDU Type', 'v': pdu_name},
        {'n': 'Max Area Addresses', 'v': str(max_area) if max_area else '3 (default)'},
    ]
    if pdu_type in (15, 16, 17) and len(data) >= 20:
        circuit_type = data[8] if len(data) > 8 else 0
        fields.append({'n': 'Circuit Type', 'v': {1: 'L1', 2: 'L2', 3: 'L1L2'}.get(circuit_type, str(circuit_type))})
        sys_id = data[9:15] if len(data) >= 15 else b''
        if sys_id:
            sys_id_str = '.'.join(f'{sys_id[i]:02x}{sys_id[i+1]:02x}' for i in range(0, min(len(sys_id), 6), 2))
            fields.append({'n': 'Source System ID', 'v': sys_id_str})
    pkt['proto'] = 'IS-IS'
    pkt['summary'] = f'IS-IS {pdu_name}'
    pkt['layers'].append({'title': 'IS-IS', 'color': '#B22222', 'fields': fields})
    return True


# --- L2VPN (Pseudowire / VPLS signaling markers) ---

def _dissect_l2vpn(pkt, data):
    if len(data) < 4:
        return False
    pw_cw = struct.unpack('!I', data[:4])[0]
    flags = (pw_cw >> 28) & 0x0F
    frag = (pw_cw >> 26) & 0x03
    length = (pw_cw >> 16) & 0x3F
    seq_num = pw_cw & 0xFFFF
    fields = [
        {'n': 'Control Word', 'v': f'0x{pw_cw:08x}'},
        {'n': 'Flags', 'v': str(flags)},
        {'n': 'Fragment', 'v': {0: 'Unfragmented', 1: 'First', 2: 'Last', 3: 'Middle'}.get(frag, str(frag))},
        {'n': 'Length', 'v': str(length)},
        {'n': 'Sequence Number', 'v': str(seq_num)},
    ]
    pkt['proto'] = 'L2VPN'
    pkt['summary'] = f'L2VPN PW Seq={seq_num}'
    pkt['layers'].append({'title': 'L2VPN (Pseudowire)', 'color': '#556B2F', 'fields': fields})
    return True


# ═══════════════════════════════════════════════════════════════════════════════
# ADDITIONAL APPLICATION LAYER PROTOCOLS
# ═══════════════════════════════════════════════════════════════════════════════


# --- RIP (UDP port 520) ---

_RIP_COMMANDS = {1: 'Request', 2: 'Response'}
_RIP_AF = {0: 'Unspecified', 2: 'IP'}


def _dissect_rip(pkt, data):
    if len(data) < 4:
        return False
    command = data[0]
    version = data[1]
    cmd_name = _RIP_COMMANDS.get(command, f'Command {command}')
    fields = [
        {'n': 'Command', 'v': cmd_name},
        {'n': 'Version', 'v': str(version)},
    ]
    offset = 4
    route_count = 0
    while offset + 20 <= len(data) and route_count < 10:
        afi = struct.unpack('!H', data[offset:offset + 2])[0]
        route_tag = struct.unpack('!H', data[offset + 2:offset + 4])[0]
        ip_addr = socket.inet_ntoa(data[offset + 4:offset + 8])
        subnet = socket.inet_ntoa(data[offset + 8:offset + 12])
        nexthop = socket.inet_ntoa(data[offset + 12:offset + 16])
        metric = struct.unpack('!I', data[offset + 16:offset + 20])[0]
        route_count += 1
        note = f'Mask={subnet}' + (f' NH={nexthop}' if nexthop != '0.0.0.0' else '') + f' Metric={metric}'
        fields.append({'n': f'Route {route_count}', 'v': ip_addr, 'note': note})
        offset += 20
    total_routes = (len(data) - 4) // 20
    pkt['proto'] = 'RIP'
    pkt['summary'] = f'RIPv{version} {cmd_name} ({total_routes} routes)'
    pkt['layers'].append({'title': f'RIPv{version}', 'color': '#FF6347', 'fields': fields})
    return True


# --- TACACS+ (TCP port 49) ---

_TACACS_TYPES = {1: 'Authentication', 2: 'Authorization', 3: 'Accounting'}
_TACACS_FLAGS = {0x01: 'Unencrypted', 0x04: 'Single-Connect'}


def _dissect_tacacs(pkt, data):
    if len(data) < 12:
        return False
    major = (data[0] >> 4) & 0x0F
    minor = data[0] & 0x0F
    pkt_type = data[1]
    seq_no = data[2]
    flags = data[3]
    session_id = struct.unpack('!I', data[4:8])[0]
    body_len = struct.unpack('!I', data[8:12])[0]
    type_name = _TACACS_TYPES.get(pkt_type, f'Type {pkt_type}')
    flag_list = [name for bit, name in _TACACS_FLAGS.items() if flags & bit]
    encrypted = not (flags & 0x01)
    fields = [
        {'n': 'Version', 'v': f'{major}.{minor}'},
        {'n': 'Type', 'v': type_name},
        {'n': 'Sequence', 'v': str(seq_no)},
        {'n': 'Flags', 'v': f'0x{flags:02x}', 'note': ', '.join(flag_list) if flag_list else 'Encrypted'},
        {'n': 'Session ID', 'v': f'0x{session_id:08x}'},
        {'n': 'Body Length', 'v': str(body_len)},
        {'n': 'Encrypted', 'v': 'Yes' if encrypted else 'No'},
    ]
    pkt['proto'] = 'TACACS+'
    pkt['summary'] = f'TACACS+ {type_name} Seq={seq_no}' + (' [encrypted]' if encrypted else '')
    pkt['layers'].append({'title': 'TACACS+', 'color': '#8B0000', 'fields': fields})
    return True


# --- SSH (TCP port 22) ---

def _dissect_ssh(pkt, data):
    if len(data) < 4:
        return False
    if data[:4] == b'SSH-':
        try:
            line_end = data.index(b'\n') if b'\n' in data else min(len(data), 256)
            banner = data[:line_end].decode('ascii', errors='replace').strip()
        except (ValueError, UnicodeDecodeError):
            banner = data[:64].decode('ascii', errors='replace').strip()
        parts = banner.split('-', 2)
        proto_ver = parts[1] if len(parts) > 1 else '?'
        sw_ver = parts[2] if len(parts) > 2 else '?'
        fields = [
            {'n': 'Banner', 'v': banner},
            {'n': 'Protocol Version', 'v': proto_ver},
            {'n': 'Software', 'v': sw_ver},
        ]
        pkt['proto'] = 'SSH'
        pkt['summary'] = f'SSH {banner}'
        pkt['layers'].append({'title': 'SSH', 'color': '#2F4F4F', 'fields': fields})
        return True
    if len(data) >= 6:
        pkt_len = struct.unpack('!I', data[0:4])[0]
        padding_len = data[4]
        msg_code = data[5] if len(data) > 5 else 0
        ssh_msgs = {1: 'Disconnect', 2: 'Ignore', 3: 'Unimplemented', 4: 'Debug',
                    5: 'Service Request', 6: 'Service Accept', 20: 'Key Exchange Init',
                    21: 'New Keys', 30: 'KEX DH Init', 31: 'KEX DH Reply',
                    50: 'Userauth Request', 51: 'Userauth Failure', 52: 'Userauth Success',
                    80: 'Global Request', 90: 'Channel Open', 91: 'Channel Open Confirm',
                    94: 'Channel Data', 96: 'Channel EOF', 97: 'Channel Close'}
        msg_name = ssh_msgs.get(msg_code, f'Message {msg_code}')
        fields = [
            {'n': 'Packet Length', 'v': str(pkt_len)},
            {'n': 'Padding Length', 'v': str(padding_len)},
            {'n': 'Message Type', 'v': msg_name, 'note': f'Code {msg_code}'},
        ]
        pkt['proto'] = 'SSH'
        pkt['summary'] = f'SSH {msg_name}'
        pkt['layers'].append({'title': 'SSH', 'color': '#2F4F4F', 'fields': fields})
        return True
    return False


# ═══════════════════════════════════════════════════════════════════════════════
# PUBLIC API — called from _patched_parse_one in AI_PCAP_Analyser.py
# ═══════════════════════════════════════════════════════════════════════════════


def try_ethertype_extension(pkt, ethertype, data):
    if ethertype == 0x888E:
        return _dissect_eapol(pkt, data)
    if ethertype == 0x0806:
        return _dissect_arp(pkt, data)
    if ethertype == 0x88CC:
        return _dissect_lldp(pkt, data)
    if ethertype == 0x8809:
        return _dissect_lacp(pkt, data)
    if ethertype == 0x88E5:
        return _dissect_macsec(pkt, data)
    if ethertype in (0x8847, 0x8848):
        return _dissect_mpls(pkt, data)
    if ethertype == 0x88F5:
        return _dissect_mvrp(pkt, data)
    if ethertype == 0x886F:
        return _dissect_eaps(pkt, data)
    return False


def try_ip_proto_extension(pkt, ip_proto, data):
    if ip_proto == 2:
        return _dissect_igmp(pkt, data)
    if ip_proto == 89:
        return _dissect_ospf(pkt, data)
    if ip_proto == 47:
        return _dissect_gre(pkt, data)
    if ip_proto == 112:
        return _dissect_vrrp(pkt, data)
    if ip_proto == 103:
        return _dissect_pim(pkt, data)
    return False


def try_udp_extension(pkt, src_port, dst_port, data):
    if src_port == 53 or dst_port == 53:
        return _dissect_dns(pkt, data)
    if src_port == 5353 or dst_port == 5353:
        return _dissect_dns(pkt, data)
    if src_port in (1812, 1813) or dst_port in (1812, 1813):
        return _dissect_radius(pkt, data)
    if src_port in (67, 68) or dst_port in (67, 68):
        return _dissect_dhcp(pkt, data)
    if src_port == 123 or dst_port == 123:
        return _dissect_ntp(pkt, data)
    if src_port in (161, 162) or dst_port in (161, 162):
        return _dissect_snmp(pkt, data)
    if src_port == 514 or dst_port == 514:
        return _dissect_syslog(pkt, data)
    if src_port == 5060 or dst_port == 5060:
        return _dissect_sip(pkt, data)
    if src_port == 520 or dst_port == 520:
        return _dissect_rip(pkt, data)
    return False


def try_tcp_extension(pkt, src_port, dst_port, data):
    if src_port == 179 or dst_port == 179:
        return _dissect_bgp(pkt, data)
    if src_port in (80, 8080, 8000) or dst_port in (80, 8080, 8000):
        return _dissect_http(pkt, data)
    if src_port == 5060 or dst_port == 5060:
        return _dissect_sip(pkt, data)
    if src_port == 49 or dst_port == 49:
        return _dissect_tacacs(pkt, data)
    if src_port == 22 or dst_port == 22:
        return _dissect_ssh(pkt, data)
    return False


def try_llc_extension(pkt, dsap, ssap, data):
    """Dispatch for LLC-encapsulated protocols (STP, IS-IS)."""
    if dsap == 0x42 and ssap == 0x42:
        return _dissect_stp(pkt, data)
    if dsap == 0xFE and ssap == 0xFE:
        return _dissect_isis(pkt, data)
    return False


def try_icmpv6_extension(pkt, icmp_type, data):
    """Dispatch for ICMPv6-based protocols (NDP, MLD)."""
    if 133 <= icmp_type <= 137:
        return _dissect_ndp(pkt, icmp_type, data)
    if 130 <= icmp_type <= 132:
        return _dissect_mld(pkt, icmp_type, data)
    return False
