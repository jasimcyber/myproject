"""
packet_enhancements.py
======================
Wireshark-parity enhancements for AI_PCAP_final_ma12.py

Implements all 7 gaps identified vs Wireshark:
  1. TCP option parsing  (MSS, window-scale, SACK, timestamps, NOP/EOL)
  2. RTT tracking        (TCP SYN→SYN-ACK, DNS req→resp, ICMP echo→reply)
  3. ICMPv6 / NDP decode (RS/RA/NS/NA, MLD, PMTUD)
  4. DNS wire-format     (questions, answers, RCODE — no tshark dependency)
  5. TCP stream reassembly (seq-ordered payload buffer per 5-tuple)
  6. IP fragment reassembly (buffer by ip_id, reassemble on final fragment)
  7. Checksum validation (IPv4 header, TCP pseudo-header, UDP pseudo-header)

Integration
-----------
Call from _parse_one() in AI_PCAP_final_ma12.py after the base
per-packet dict is assembled.  Two entry points:

  # After TCP fields are extracted (proto==6):
  from packet_enhancements import enrich_tcp_packet
  enrich_tcp_packet(pkt, ipp, ihl, src_ip, dst_ip, flagb, doff)

  # After UDP fields are extracted (proto==17):
  from packet_enhancements import enrich_udp_packet
  enrich_udp_packet(pkt, ipp, src_ip, dst_ip)

  # After ICMP fields (proto==1):
  from packet_enhancements import enrich_icmp_packet
  enrich_icmp_packet(pkt, src_ip, dst_ip)

  # For IPv6 next-header==58 (ICMPv6):
  from packet_enhancements import parse_icmpv6
  parse_icmpv6(pkt, inner_payload, src_ip6, dst_ip6)

  # For IPv4 fragmented packets (MF==1 or foff>0):
  from packet_enhancements import fragment_reassembler
  result = fragment_reassembler.add(src_ip, dst_ip, ip_id, proto,
                                    foff, mf_flag, payload)
  # result is None (not yet complete) or bytes (reassembled payload)

  # After parse_all() completes:
  from packet_enhancements import compute_rtt, stream_reassembler
  compute_rtt(packets)          # adds rtt_ms, is_dup_ack, is_zero_window, etc.
  stream_reassembler.flush()    # returns {flow_key: bytes} assembled streams
"""

from __future__ import annotations
import struct
from collections import defaultdict
from typing import Optional


# ═══════════════════════════════════════════════════════════════════════════════
# 1. TCP OPTION PARSING
# ═══════════════════════════════════════════════════════════════════════════════

_TCP_OPT_NAMES = {
    0:  'End of Options',
    1:  'NOP',
    2:  'Maximum Segment Size (MSS)',
    3:  'Window Scale',
    4:  'SACK Permitted',
    5:  'Selective ACK (SACK)',
    8:  'Timestamps',
    14: 'Alternate Checksum Request',
    15: 'Alternate Checksum Data',
    18: 'Trailer Checksum Option',
    19: 'MD5 Signature (RFC 2385)',
    28: 'User Timeout',
    29: 'TCP Authentication Option (RFC 5925)',
    34: 'Fast Open Cookie',
    254:'Experimental',
}

def parse_tcp_options(opt_bytes: bytes) -> tuple[dict, list[dict]]:
    """
    Parse TCP options from the bytes between the base 20-byte header
    and the data offset.

    Returns:
        (opts_dict, fields_list)

        opts_dict keys (all optional):
          mss             int    — Maximum Segment Size
          window_scale    int    — Window Scale shift count (0-14)
          sack_permitted  bool
          sack_blocks     list of (left_edge, right_edge) ints
          ts_val          int    — Timestamp value
          ts_ecr          int    — Timestamp echo reply
          raw_window_scale int   — same as window_scale (convenience)

        fields_list: list of {'n':..., 'v':..., 'note':...} dicts
          suitable for appending into a layer's 'fields' list.
    """
    opts: dict = {}
    fields: list = []
    i = 0
    n = len(opt_bytes)

    while i < n:
        kind = opt_bytes[i]

        if kind == 0:   # End of Options List
            fields.append({'n': 'Option', 'v': 'End of Options (0)', 'note': 'Padding'})
            break
        if kind == 1:   # NOP
            fields.append({'n': 'Option', 'v': 'NOP (1)', 'note': 'Alignment padding'})
            i += 1
            continue

        # All remaining options have a length byte
        if i + 1 >= n:
            break
        length = opt_bytes[i + 1]
        if length < 2 or i + length > n:
            break  # malformed

        data = opt_bytes[i + 2: i + length]

        if kind == 2 and length == 4:  # MSS
            mss = struct.unpack('!H', data)[0]
            opts['mss'] = mss
            fields.append({
                'n': 'Option: MSS',
                'v': f'{mss} bytes',
                'note': 'Max payload per segment agreed at SYN'
            })

        elif kind == 3 and length == 3:  # Window Scale
            shift = data[0]
            opts['window_scale'] = shift
            opts['raw_window_scale'] = shift
            multiplier = 2 ** shift
            fields.append({
                'n': 'Option: Window Scale',
                'v': f'shift={shift}  (×{multiplier})',
                'note': f'Actual window = advertised_window × {multiplier}  (RFC 7323)'
            })

        elif kind == 4 and length == 2:  # SACK Permitted
            opts['sack_permitted'] = True
            fields.append({
                'n': 'Option: SACK Permitted',
                'v': 'Yes',
                'note': 'Selective ACK enabled — out-of-order recovery (RFC 2018)'
            })

        elif kind == 5:  # SACK blocks
            blocks = []
            j = 0
            while j + 8 <= len(data):
                left  = struct.unpack('!I', data[j:j+4])[0]
                right = struct.unpack('!I', data[j+4:j+8])[0]
                blocks.append((left, right))
                j += 8
            opts['sack_blocks'] = blocks
            block_str = ', '.join(f'{l}–{r}' for l, r in blocks)
            fields.append({
                'n': 'Option: SACK',
                'v': f'{len(blocks)} block(s): {block_str}',
                'note': 'Receiver reports received-but-out-of-order ranges'
            })

        elif kind == 8 and length == 10:  # Timestamps
            ts_val = struct.unpack('!I', data[0:4])[0]
            ts_ecr = struct.unpack('!I', data[4:8])[0]
            opts['ts_val'] = ts_val
            opts['ts_ecr'] = ts_ecr
            fields.append({
                'n': 'Option: Timestamps',
                'v': f'TSval={ts_val}  TSecr={ts_ecr}',
                'note': 'RTT measurement + PAWS (Protection Against Wrapped Seq, RFC 7323)'
            })

        else:
            name = _TCP_OPT_NAMES.get(kind, f'Unknown-{kind}')
            fields.append({
                'n': f'Option: {name}',
                'v': f'kind={kind} len={length} data={data.hex()}',
                'note': ''
            })

        i += length

    return opts, fields


def enrich_tcp_packet(pkt: dict, ipp: bytes, src_ip: str, dst_ip: str,
                      flagb: int, doff: int) -> None:
    """
    Enrich an already-parsed TCP packet dict with:
      - TCP options (MSS, window scale, SACK, timestamps)
      - Effective window size (raw window × 2^scale if scale known)
      - Checksum validation
      - Expert flags: URG, PSH, zero-window, keep-alive heuristic

    Modifies pkt in-place; appends fields to the TCP layer.
    """
    sp   = pkt.get('src_port', 0)
    dp   = pkt.get('dst_port', 0)
    seq  = pkt.get('tcp_seq',  0)
    ack  = pkt.get('tcp_ack',  0)
    win  = pkt.get('tcp_window', 0)

    # ── Options ──────────────────────────────────────────────────────────────
    opt_start = 20
    opt_end   = min(doff, len(ipp))
    opt_bytes = ipp[opt_start:opt_end] if doff > 20 and opt_end > opt_start else b''

    opts, opt_fields = parse_tcp_options(opt_bytes)
    pkt['tcp_opts'] = opts

    # Effective window (apply scale if we have it from the SYN handshake;
    # scale is not in this packet unless it's a SYN — store raw for now)
    scale = opts.get('window_scale')
    if scale is not None:
        eff_win = win * (2 ** scale)
        pkt['tcp_window_effective'] = eff_win
        pkt['tcp_window_scale']     = scale
    else:
        pkt['tcp_window_effective'] = win

    # ── Checksum validation ───────────────────────────────────────────────────
    tcp_segment = ipp[0:doff + len(ipp[doff:])]  # full TCP segment bytes
    tcp_ck_valid, tcp_ck_note = _validate_tcp_checksum(
        src_ip, dst_ip, ipp, len(ipp)
    )
    pkt['tcp_checksum_valid'] = tcp_ck_valid
    pkt['tcp_checksum_note']  = tcp_ck_note

    # ── Expert flags ─────────────────────────────────────────────────────────
    expert = []
    if win == 0 and flagb & 0x10:  # ACK set, window=0
        expert.append('Zero Window — receiver buffer full, sender must pause')
        pkt['is_zero_window'] = True
    if flagb & 0x20:               # URG
        expert.append('URG: urgent pointer active')
    if flagb & 0x08:               # PSH
        expert.append('PSH: data pushed to application immediately')
    # Keep-alive heuristic: ACK, 1 byte payload, seq == last_ack - 1
    payload_len = len(ipp) - doff
    if flagb == 0x10 and payload_len <= 1:
        expert.append('Possible TCP Keep-Alive / probe')

    pkt['tcp_expert'] = expert

    # ── Append to TCP layer fields ────────────────────────────────────────────
    tcp_layer = next((l for l in pkt.get('layers', [])
                      if 'TCP' in l.get('title', '')), None)
    if tcp_layer:
        # Update Window Size field to show effective value
        for f in tcp_layer['fields']:
            if f['n'] == 'Window Size':
                if scale is not None:
                    f['v'] = f'{win} bytes  (effective: {win*(2**scale):,} bytes with scale={scale})'
                    f['note'] = f'Flow control — scaled by 2^{scale} = ×{2**scale}  (RFC 7323)'
                break

        # Checksum status
        ck_color = '' if tcp_ck_valid else ' ⚠ INVALID'
        for f in tcp_layer['fields']:
            if f['n'] == 'Checksum':
                f['v'] += f'  [{("✓ correct" if tcp_ck_valid else "✗ INVALID — possible NIC offload or corruption")}]'
                break

        # Options fields
        if opt_fields:
            tcp_layer['fields'].append({
                'n': '── TCP Options ──',
                'v': f'{len(opt_fields)} option(s) parsed  (doff={doff}, opt_bytes={len(opt_bytes)})',
                'note': 'Options negotiate connection parameters at SYN'
            })
            tcp_layer['fields'].extend(opt_fields)

        # Expert info
        for msg in expert:
            tcp_layer['fields'].append({'n': '⚠ Expert', 'v': msg, 'note': ''})

    # Store MSS on pkt for flow engine use
    if 'mss' in opts:
        pkt['tcp_mss'] = opts['mss']
    if 'ts_val' in opts:
        pkt['tcp_ts_val'] = opts['ts_val']
        pkt['tcp_ts_ecr'] = opts.get('ts_ecr', 0)


# ═══════════════════════════════════════════════════════════════════════════════
# 2. RTT TRACKING  (post-parse pass)
# ═══════════════════════════════════════════════════════════════════════════════

def compute_rtt(packets: list[dict]) -> None:
    """
    Single post-parse pass over all packets.  Adds to matching packets:
      rtt_ms          float  — round-trip time in milliseconds
      rtt_type        str    — 'tcp_handshake' | 'dns' | 'icmp_echo' | 'arp'
      is_dup_ack      bool   — True if duplicate ACK detected (same ack#, no data)
      is_fast_retrans bool   — True if dup-ACK triggered retransmit
      is_zero_window  bool   — already set by enrich_tcp_packet
      is_out_of_order bool   — seq < expected next seq for this flow

    Also decorates matching ICMP/DNS response packets.
    Modifies packets in-place.
    """
    # ── TCP SYN → SYN-ACK timing ─────────────────────────────────────────────
    # key: (src_ip, src_port, dst_ip, dst_port) of the SYN sender
    _syn_pending: dict[tuple, dict] = {}

    # ── ICMP echo request → reply ─────────────────────────────────────────────
    # key: (src_ip, icmp_id, icmp_seq)
    _icmp_pending: dict[tuple, dict] = {}

    # ── DNS query → response ──────────────────────────────────────────────────
    # key: (src_ip, dst_ip, txid)
    _dns_pending: dict[tuple, dict] = {}

    # ── ARP request → reply ───────────────────────────────────────────────────
    # key: (src_ip, dst_ip)
    _arp_pending: dict[tuple, dict] = {}

    # ── Duplicate ACK detection ───────────────────────────────────────────────
    # key: 5-tuple → {last_ack, dup_count, last_seq}
    _ack_state: dict[tuple, dict] = {}

    # ── Out-of-order detection ────────────────────────────────────────────────
    # key: 5-tuple (normalised) → expected_next_seq
    _seq_state: dict[tuple, int] = {}

    for pkt in packets:
        proto = pkt.get('proto', '')
        ts    = pkt.get('ts',    0.0)
        flags = pkt.get('tcp_flags', '') or ''

        # ── TCP handshake RTT ─────────────────────────────────────────────────
        if proto in ('TCP', 'HTTP', 'HTTPS', 'SSH', 'FTP', 'SMTP',
                     'RDP', 'SMB', 'MySQL', 'PostgreSQL', 'Redis',
                     'MongoDB', 'LDAP', 'LDAPS', 'Telnet', 'MSSQL'):
            si = pkt.get('src_ip', ''); di = pkt.get('dst_ip', '')
            sp = pkt.get('src_port', 0); dp = pkt.get('dst_port', 0)
            seq = pkt.get('tcp_seq', 0); ack = pkt.get('tcp_ack', 0)
            win = pkt.get('tcp_window', 0)

            if 'SYN' in flags and 'ACK' not in flags:
                # Record SYN
                _syn_pending[(si, sp, di, dp)] = {
                    'ts': ts, 'pkt_id': pkt.get('id')
                }

            elif 'SYN' in flags and 'ACK' in flags:
                # Match SYN-ACK back to originating SYN
                key = (di, dp, si, sp)  # reversed
                if key in _syn_pending:
                    syn_info = _syn_pending.pop(key)
                    rtt = round((ts - syn_info['ts']) * 1000, 3)
                    pkt['rtt_ms']   = rtt
                    pkt['rtt_type'] = 'tcp_handshake'
                    pkt['rtt_note'] = f'SYN→SYN-ACK handshake RTT: {rtt}ms (pkt#{syn_info["pkt_id"]}→#{pkt.get("id")})'

            # Duplicate ACK detection
            # A dup ACK: same ack# as previous, no data, no SYN/FIN/RST
            if 'ACK' in flags and 'SYN' not in flags and 'FIN' not in flags and 'RST' not in flags:
                payload_len = pkt.get('frame_len', 0) - 54  # rough: eth+ip+tcp
                if payload_len <= 0:
                    flow_key = _norm_5tuple(si, sp, di, dp, 'TCP')
                    st = _ack_state.get(flow_key)
                    if st and st['last_ack'] == ack and st['last_seq'] == seq:
                        st['dup_count'] = st.get('dup_count', 0) + 1
                        pkt['is_dup_ack']   = True
                        pkt['dup_ack_count'] = st['dup_count']
                        if st['dup_count'] >= 3:
                            pkt['is_fast_retrans'] = True
                    else:
                        _ack_state[flow_key] = {
                            'last_ack': ack, 'last_seq': seq, 'dup_count': 0
                        }

            # Out-of-order detection: seq < expected for this direction
            if seq and 'SYN' not in flags:
                dir_key = (si, sp, di, dp, 'TCP')
                expected = _seq_state.get(dir_key)
                payload_len2 = max(0, pkt.get('frame_len', 60) - 54)
                if expected is not None and seq < expected:
                    pkt['is_out_of_order'] = True
                    pkt['ooo_note'] = f'OOO: seq={seq} expected≥{expected}'
                _seq_state[dir_key] = seq + max(payload_len2, 1)

        # ── ICMP echo RTT ─────────────────────────────────────────────────────
        elif proto == 'ICMP':
            si = pkt.get('src_ip', ''); di = pkt.get('dst_ip', '')
            icmp_type = pkt.get('icmp_type')
            icmp_id   = pkt.get('icmp_id')
            icmp_seq  = pkt.get('icmp_seq')
            if icmp_type == 8:   # echo request
                key = (si, icmp_id, icmp_seq)
                _icmp_pending[key] = {'ts': ts, 'pkt_id': pkt.get('id')}
            elif icmp_type == 0:  # echo reply
                key = (di, icmp_id, icmp_seq)   # reply from di back to si
                if key in _icmp_pending:
                    req = _icmp_pending.pop(key)
                    rtt = round((ts - req['ts']) * 1000, 3)
                    pkt['rtt_ms']   = rtt
                    pkt['rtt_type'] = 'icmp_echo'
                    pkt['rtt_note'] = f'ICMP echo RTT: {rtt}ms'

        # ── DNS RTT ───────────────────────────────────────────────────────────
        elif proto == 'DNS':
            si = pkt.get('src_ip', ''); di = pkt.get('dst_ip', '')
            sp = pkt.get('src_port', 0); dp = pkt.get('dst_port', 0)
            txid = pkt.get('dns_txid')
            if txid is None:
                continue
            if dp == 53:   # query
                _dns_pending[(si, di, txid)] = {'ts': ts, 'pkt_id': pkt.get('id')}
            elif sp == 53:  # response
                key = (di, si, txid)
                if key in _dns_pending:
                    req = _dns_pending.pop(key)
                    rtt = round((ts - req['ts']) * 1000, 3)
                    pkt['rtt_ms']   = rtt
                    pkt['rtt_type'] = 'dns'
                    pkt['rtt_note'] = f'DNS response RTT: {rtt}ms'

        # ── ARP RTT ───────────────────────────────────────────────────────────
        elif proto == 'ARP':
            si = pkt.get('src_ip', ''); di = pkt.get('dst_ip', '')
            op = pkt.get('arp_op', '')
            if op == 'REQUEST':
                _arp_pending[(si, di)] = {'ts': ts, 'pkt_id': pkt.get('id')}
            elif op == 'REPLY':
                key = (di, si)
                if key in _arp_pending:
                    req = _arp_pending.pop(key)
                    rtt = round((ts - req['ts']) * 1000, 3)
                    pkt['rtt_ms']   = rtt
                    pkt['rtt_type'] = 'arp'
                    pkt['rtt_note'] = f'ARP resolution RTT: {rtt}ms'


def _norm_5tuple(si, sp, di, dp, proto):
    ep1 = (si, sp); ep2 = (di, dp)
    lo, hi = (ep1, ep2) if ep1 <= ep2 else (ep2, ep1)
    return (lo[0], lo[1], hi[0], hi[1], proto)


# ═══════════════════════════════════════════════════════════════════════════════
# 3. ICMPv6 / NDP DECODE
# ═══════════════════════════════════════════════════════════════════════════════

_ICMPV6_TYPES = {
    1:   ('Destination Unreachable', 'RFC 4443'),
    2:   ('Packet Too Big',          'RFC 4443 — PMTUD signal'),
    3:   ('Time Exceeded',           'RFC 4443'),
    4:   ('Parameter Problem',       'RFC 4443'),
    128: ('Echo Request',            'RFC 4443 — ping'),
    129: ('Echo Reply',              'RFC 4443 — ping reply'),
    130: ('MLD Query',               'RFC 2710 — Multicast Listener Discovery'),
    131: ('MLD Report',              'RFC 2710'),
    132: ('MLD Done',                'RFC 2710'),
    133: ('Router Solicitation',     'RFC 4861 — NDP: host seeking router'),
    134: ('Router Advertisement',    'RFC 4861 — NDP: router announcing'),
    135: ('Neighbor Solicitation',   'RFC 4861 — NDP: who has this address?'),
    136: ('Neighbor Advertisement',  'RFC 4861 — NDP: I have this address'),
    137: ('Redirect',                'RFC 4861 — NDP: better route exists'),
    143: ('MLDv2 Report',            'RFC 3810'),
}

_ICMPV6_UNREACHABLE_CODES = {
    0: 'No route to destination',
    1: 'Administratively prohibited',
    2: 'Beyond source address scope',
    3: 'Address unreachable',
    4: 'Port unreachable',
    5: 'Source address failed / ingress/egress policy',
    6: 'Reject route',
    7: 'Error in source routing header',
}

_NDP_OPTION_NAMES = {
    1: 'Source Link-Layer Address',
    2: 'Target Link-Layer Address',
    3: 'Prefix Information',
    4: 'Redirected Header',
    5: 'MTU',
    25: 'Recursive DNS Server',
    31: 'DNS Search List',
}


def parse_icmpv6(pkt: dict, payload: bytes, src_ip6: str, dst_ip6: str) -> None:
    """
    Parse an ICMPv6 message (IPv6 next-header == 58).
    Decodes NDP (types 133-137), MLD (130-132, 143), Echo, and errors.
    Modifies pkt in-place; appends an ICMPv6 layer to pkt['layers'].
    """
    if len(payload) < 4:
        return

    icmp6_type = payload[0]
    icmp6_code = payload[1]
    icmp6_ck   = struct.unpack('!H', payload[2:4])[0]

    type_name, type_rfc = _ICMPV6_TYPES.get(
        icmp6_type, (f'Type {icmp6_type}', 'RFC 4443')
    )

    pkt['proto']      = 'ICMPv6'
    pkt['icmpv6_type'] = icmp6_type
    pkt['icmpv6_code'] = icmp6_code

    fields = [
        {'n': 'Type',     'v': f'{icmp6_type} ({type_name})', 'note': type_rfc},
        {'n': 'Code',     'v': str(icmp6_code),                'note': ''},
        {'n': 'Checksum', 'v': f'0x{icmp6_ck:04x}',           'note': 'Covers pseudo-header + ICMPv6 message'},
    ]

    body = payload[4:]

    # ── Echo Request / Reply ──────────────────────────────────────────────────
    if icmp6_type in (128, 129) and len(body) >= 4:
        echo_id  = struct.unpack('!H', body[0:2])[0]
        echo_seq = struct.unpack('!H', body[2:4])[0]
        fields += [
            {'n': 'Identifier', 'v': str(echo_id),  'note': 'Match request/reply pair'},
            {'n': 'Sequence',   'v': str(echo_seq), 'note': 'Detect loss'},
        ]
        pkt['icmp_id']  = echo_id
        pkt['icmp_seq'] = echo_seq
        pkt['summary']  = f'ICMPv6 {type_name}  {src_ip6} → {dst_ip6}  id={echo_id} seq={echo_seq}'

    # ── Destination Unreachable ───────────────────────────────────────────────
    elif icmp6_type == 1:
        code_desc = _ICMPV6_UNREACHABLE_CODES.get(icmp6_code, f'code {icmp6_code}')
        fields[1]['note'] = code_desc
        fields.append({'n': 'Reason', 'v': code_desc, 'note': ''})
        pkt['summary'] = f'ICMPv6 Unreachable ({code_desc})  {src_ip6} → {dst_ip6}'

    # ── Packet Too Big (PMTUD) ────────────────────────────────────────────────
    elif icmp6_type == 2 and len(body) >= 4:
        mtu = struct.unpack('!I', body[0:4])[0]
        fields.append({'n': 'MTU', 'v': f'{mtu} bytes', 'note': 'Sender must reduce packet size (PMTUD RFC 8201)'})
        pkt['summary'] = f'ICMPv6 Packet Too Big  MTU={mtu}  {src_ip6} → {dst_ip6}'

    # ── Time Exceeded ─────────────────────────────────────────────────────────
    elif icmp6_type == 3:
        reason = 'Hop limit exceeded' if icmp6_code == 0 else 'Fragment reassembly time exceeded'
        fields.append({'n': 'Reason', 'v': reason, 'note': ''})
        pkt['summary'] = f'ICMPv6 Time Exceeded ({reason})  {src_ip6} → {dst_ip6}'

    # ── Router Solicitation (133) ─────────────────────────────────────────────
    elif icmp6_type == 133:
        opts = _parse_ndp_options(body[4:] if len(body) >= 4 else b'')
        fields.extend(opts)
        pkt['summary'] = f'ICMPv6 NDP Router Solicitation  {src_ip6} → {dst_ip6}'

    # ── Router Advertisement (134) ────────────────────────────────────────────
    elif icmp6_type == 134 and len(body) >= 12:
        hop_lim  = body[0]
        ra_flags = body[1]
        router_lifetime = struct.unpack('!H', body[2:4])[0]
        reachable_time  = struct.unpack('!I', body[4:8])[0]
        retrans_timer   = struct.unpack('!I', body[8:12])[0]
        managed   = bool(ra_flags & 0x80)
        other_cfg = bool(ra_flags & 0x40)
        fields += [
            {'n': 'Hop Limit',        'v': str(hop_lim),              'note': 'Default hop limit for outgoing packets'},
            {'n': 'Managed (M)',       'v': str(managed),              'note': 'Use DHCPv6 for addresses if True'},
            {'n': 'Other Config (O)', 'v': str(other_cfg),            'note': 'Use DHCPv6 for other config if True'},
            {'n': 'Router Lifetime',  'v': f'{router_lifetime}s',     'note': '0 = not default router'},
            {'n': 'Reachable Time',   'v': f'{reachable_time}ms',     'note': 'NUD reachable state timer'},
            {'n': 'Retrans Timer',    'v': f'{retrans_timer}ms',      'note': 'NS retransmit interval'},
        ]
        opts = _parse_ndp_options(body[12:])
        fields.extend(opts)
        pkt['summary'] = f'ICMPv6 NDP Router Advertisement  {src_ip6} → {dst_ip6}  lifetime={router_lifetime}s'

    # ── Neighbor Solicitation (135) ───────────────────────────────────────────
    elif icmp6_type == 135 and len(body) >= 20:
        target = ':'.join(f'{struct.unpack("!H", body[4+i*2:6+i*2])[0]:04x}' for i in range(8))
        fields.append({'n': 'Target Address', 'v': target, 'note': 'IPv6 address being resolved'})
        opts = _parse_ndp_options(body[20:] if len(body) > 20 else b'')
        fields.extend(opts)
        pkt['ndp_target'] = target
        pkt['summary']    = f'ICMPv6 NDP Neighbor Solicitation  who has {target}? ({src_ip6})'

    # ── Neighbor Advertisement (136) ──────────────────────────────────────────
    elif icmp6_type == 136 and len(body) >= 20:
        na_flags = struct.unpack('!I', body[0:4])[0]
        router    = bool(na_flags & 0x80000000)
        solicited = bool(na_flags & 0x40000000)
        override  = bool(na_flags & 0x20000000)
        target    = ':'.join(f'{struct.unpack("!H", body[4+i*2:6+i*2])[0]:04x}' for i in range(8))
        fields += [
            {'n': 'Router flag',    'v': str(router),    'note': 'Sender is a router'},
            {'n': 'Solicited flag', 'v': str(solicited), 'note': 'Response to NS'},
            {'n': 'Override flag',  'v': str(override),  'note': 'Override existing cache entry'},
            {'n': 'Target Address', 'v': target,         'note': 'Whose address is being advertised'},
        ]
        opts = _parse_ndp_options(body[20:] if len(body) > 20 else b'')
        fields.extend(opts)
        pkt['ndp_target'] = target
        pkt['summary']    = f'ICMPv6 NDP Neighbor Advertisement  {target} is at (see options)  ({src_ip6})'

    # ── MLD Query/Report/Done (130-132) ──────────────────────────────────────
    elif icmp6_type in (130, 131, 132) and len(body) >= 16:
        mcast_addr = ':'.join(f'{struct.unpack("!H", body[i*2:i*2+2])[0]:04x}' for i in range(8))
        max_resp   = struct.unpack('!H', body[-16:-14])[0] if icmp6_type == 130 else 0
        fields.append({'n': 'Multicast Address', 'v': mcast_addr, 'note': 'Group being queried/reported'})
        if icmp6_type == 130:
            fields.append({'n': 'Max Response Delay', 'v': f'{max_resp}ms', 'note': ''})
        pkt['summary'] = f'ICMPv6 {type_name}  group={mcast_addr}  {src_ip6} → {dst_ip6}'

    # ── Redirect (137) ────────────────────────────────────────────────────────
    elif icmp6_type == 137 and len(body) >= 36:
        tgt = ':'.join(f'{struct.unpack("!H", body[4+i*2:6+i*2])[0]:04x}' for i in range(8))
        dst = ':'.join(f'{struct.unpack("!H", body[20+i*2:22+i*2])[0]:04x}' for i in range(8))
        fields += [
            {'n': 'Target (better router)', 'v': tgt, 'note': 'Use this router for the destination'},
            {'n': 'Destination', 'v': dst, 'note': 'Destination that should use the new route'},
        ]
        pkt['summary'] = f'ICMPv6 NDP Redirect  use {tgt} for {dst}'

    else:
        pkt['summary'] = f'ICMPv6 {type_name}  {src_ip6} → {dst_ip6}'

    pkt['layers'].append({
        'title':  f'ICMPv6 — Internet Control Message Protocol v6  ({type_rfc})',
        'color':  '#f43f5e',
        'fields': fields,
    })


def _parse_ndp_options(data: bytes) -> list[dict]:
    """Parse NDP options (TLV, length in 8-byte units)."""
    result = []
    i = 0
    while i + 2 <= len(data):
        opt_type = data[i]
        opt_len  = data[i + 1] * 8    # units of 8 bytes
        if opt_len == 0:
            break
        name = _NDP_OPTION_NAMES.get(opt_type, f'Option {opt_type}')
        body = data[i + 2: i + opt_len]

        if opt_type in (1, 2) and len(body) >= 6:  # Link-Layer Address
            mac = ':'.join(f'{b:02x}' for b in body[:6])
            result.append({'n': f'NDP {name}', 'v': mac, 'note': 'Ethernet MAC address'})

        elif opt_type == 3 and len(body) >= 30:    # Prefix Information
            plen  = body[0]
            flags = body[1]
            valid = struct.unpack('!I', body[2:6])[0]
            pref  = struct.unpack('!I', body[6:10])[0]
            prefix_addr = ':'.join(f'{struct.unpack("!H", body[14+j*2:16+j*2])[0]:04x}'
                                   for j in range(8))
            onlink = bool(flags & 0x80)
            auto   = bool(flags & 0x40)
            result.append({
                'n': 'NDP Prefix Info',
                'v': f'{prefix_addr}/{plen}  valid={valid}s pref={pref}s  on-link={onlink} auto={auto}',
                'note': 'SLAAC prefix — host can auto-configure address from this'
            })

        elif opt_type == 5 and len(body) >= 6:     # MTU
            mtu = struct.unpack('!I', body[2:6])[0]
            result.append({'n': 'NDP MTU', 'v': f'{mtu} bytes', 'note': 'Link MTU from router'})

        else:
            result.append({
                'n': f'NDP {name}',
                'v': body.hex()[:32] + ('…' if len(body) > 16 else ''),
                'note': ''
            })

        i += opt_len
    return result


# ═══════════════════════════════════════════════════════════════════════════════
# 4. DNS WIRE-FORMAT PARSER  (no tshark dependency)
# ═══════════════════════════════════════════════════════════════════════════════

_DNS_QTYPES = {
    1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX',
    16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 36: 'KX',
    41: 'OPT', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY',
    65: 'HTTPS', 255: 'ANY', 257: 'CAA',
}
_DNS_RCODES = {
    0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN',
    4: 'NOTIMP',  5: 'REFUSED', 6: 'YXDOMAIN', 7: 'YXRRSET',
    8: 'NXRRSET', 9: 'NOTAUTH', 10: 'NOTZONE',
}


def parse_dns_payload(pkt: dict, udp_payload: bytes) -> bool:
    """
    Parse a DNS message from raw UDP payload bytes.
    Returns True if successfully parsed as DNS, False otherwise.
    Enriches pkt with dns_* fields and appends a DNS layer.
    """
    if len(udp_payload) < 12:
        return False

    try:
        txid  = struct.unpack('!H', udp_payload[0:2])[0]
        flags = struct.unpack('!H', udp_payload[2:4])[0]
        qdcnt = struct.unpack('!H', udp_payload[4:6])[0]
        ancnt = struct.unpack('!H', udp_payload[6:8])[0]
        nscnt = struct.unpack('!H', udp_payload[8:10])[0]
        arcnt = struct.unpack('!H', udp_payload[10:12])[0]

        is_response  = bool(flags & 0x8000)
        opcode       = (flags >> 11) & 0xF
        is_aa        = bool(flags & 0x0400)
        is_tc        = bool(flags & 0x0200)
        is_rd        = bool(flags & 0x0100)
        is_ra        = bool(flags & 0x0080)
        rcode        = flags & 0x000F
        rcode_str    = _DNS_RCODES.get(rcode, f'RCODE-{rcode}')
        opcode_names = {0:'QUERY',1:'IQUERY',2:'STATUS',4:'NOTIFY',5:'UPDATE'}
        opcode_str   = opcode_names.get(opcode, f'OP{opcode}')

        offset = 12

        # ── Questions ─────────────────────────────────────────────────────────
        questions = []
        for _ in range(min(qdcnt, 8)):
            name, offset = _dns_decode_name(udp_payload, offset)
            if offset + 4 > len(udp_payload):
                break
            qtype  = struct.unpack('!H', udp_payload[offset:offset+2])[0]
            qclass = struct.unpack('!H', udp_payload[offset+2:offset+4])[0]
            offset += 4
            questions.append({
                'name':  name,
                'type':  _DNS_QTYPES.get(qtype, f'TYPE{qtype}'),
                'class': 'IN' if qclass == 1 else f'CLASS{qclass}',
            })

        # ── Answers ───────────────────────────────────────────────────────────
        answers = []
        for _ in range(min(ancnt, 16)):
            rr, offset = _dns_parse_rr(udp_payload, offset)
            if rr:
                answers.append(rr)

        # ── Authority / Additional (count only) ──────────────────────────────
        # (skipping deep parse; count is informational)

    except Exception:
        return False

    # ── Store on pkt ──────────────────────────────────────────────────────────
    pkt['dns_txid']     = txid
    pkt['dns_qr']       = 'response' if is_response else 'query'
    pkt['dns_opcode']   = opcode_str
    pkt['dns_rcode']    = rcode_str
    pkt['dns_rcode_int'] = rcode
    pkt['dns_questions'] = questions
    pkt['dns_answers']  = answers
    pkt['dns_flags_aa'] = is_aa
    pkt['dns_flags_tc'] = is_tc   # truncated → needs TCP retry
    pkt['dns_flags_rd'] = is_rd
    pkt['dns_flags_ra'] = is_ra

    if questions:
        q0 = questions[0]
        pkt['dns_qry_name'] = q0['name']
        pkt['dns_qry_type'] = q0['type']

    # Override proto
    pkt['proto'] = 'DNS'

    # ── Build layer fields ────────────────────────────────────────────────────
    f_list = [
        {'n': 'Transaction ID', 'v': f'0x{txid:04x}',        'note': 'Match query to response'},
        {'n': 'Message Type',   'v': 'Response' if is_response else 'Query', 'note': opcode_str},
        {'n': 'Flags',
         'v': ' | '.join(filter(None, [
             'AA' if is_aa else '', 'TC' if is_tc else '',
             'RD' if is_rd else '', 'RA' if is_ra else ''
         ])) or 'none',
         'note': 'AA=Authoritative  TC=Truncated  RD=Recursion Desired  RA=Recursion Available'},
        {'n': 'RCODE',          'v': rcode_str,               'note': '0=OK 1=FormatErr 2=ServFail 3=NXDomain'},
        {'n': 'Questions',      'v': str(qdcnt),              'note': ''},
        {'n': 'Answers',        'v': str(ancnt),              'note': ''},
        {'n': 'Authority RRs',  'v': str(nscnt),              'note': ''},
        {'n': 'Additional RRs', 'v': str(arcnt),              'note': 'May include EDNS0 OPT'},
    ]

    for i, q in enumerate(questions):
        f_list.append({
            'n': f'Question {i+1}',
            'v': f'{q["name"]}  {q["type"]}  {q["class"]}',
            'note': 'Name type class'
        })

    for i, rr in enumerate(answers[:8]):
        f_list.append({
            'n': f'Answer {i+1}',
            'v': f'{rr["name"]}  {rr["type"]}  TTL={rr["ttl"]}  {rr["rdata"]}',
            'note': ''
        })

    if is_response:
        q_name = questions[0]['name'] if questions else '?'
        q_type = questions[0]['type'] if questions else '?'
        if rcode == 0 and answers:
            ans_str = ', '.join(a['rdata'] for a in answers[:3])
            pkt['summary'] = f'DNS Response  {q_name} {q_type} → {ans_str}  (txid=0x{txid:04x})'
        elif rcode == 3:
            pkt['summary'] = f'DNS NXDOMAIN  {q_name}  (txid=0x{txid:04x})'
        else:
            pkt['summary'] = f'DNS Response  {q_name}  {rcode_str}  (txid=0x{txid:04x})'
    else:
        q_str = ', '.join(f'{q["name"]} {q["type"]}' for q in questions[:2])
        pkt['summary'] = f'DNS Query  {q_str}  (txid=0x{txid:04x})'

    pkt['layers'].append({
        'title':  'DNS — Domain Name System  (RFC 1035)',
        'color':  '#f97316',
        'fields': f_list,
    })
    return True


def _dns_decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name at offset, following pointer compression."""
    labels = []
    visited = set()
    orig_offset = offset
    jumped = False
    jump_return = -1

    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:   # pointer
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if ptr in visited:
                break   # loop guard
            visited.add(ptr)
            if not jumped:
                jump_return = offset + 2
            jumped  = True
            offset  = ptr
        else:
            offset += 1
            end = offset + length
            if end > len(data):
                break
            labels.append(data[offset:end].decode('ascii', errors='replace'))
            offset = end

    name = '.'.join(labels) or '.'
    if jumped and jump_return >= 0:
        offset = jump_return
    return name, offset


def _dns_parse_rr(data: bytes, offset: int) -> tuple[Optional[dict], int]:
    """Parse one DNS resource record starting at offset."""
    try:
        name, offset = _dns_decode_name(data, offset)
        if offset + 10 > len(data):
            return None, offset
        rtype  = struct.unpack('!H', data[offset:offset+2])[0]; offset += 2
        rclass = struct.unpack('!H', data[offset:offset+2])[0]; offset += 2
        ttl    = struct.unpack('!I', data[offset:offset+4])[0]; offset += 4
        rdlen  = struct.unpack('!H', data[offset:offset+2])[0]; offset += 2
        rdata_raw = data[offset:offset+rdlen]; offset += rdlen

        rtype_str = _DNS_QTYPES.get(rtype, f'TYPE{rtype}')
        rdata = _dns_decode_rdata(rtype, rdata_raw, data)

        return {'name': name, 'type': rtype_str, 'ttl': ttl, 'rdata': rdata}, offset
    except Exception:
        return None, offset


def _dns_decode_rdata(rtype: int, rdata: bytes, full_msg: bytes) -> str:
    """Human-readable rdata for common record types."""
    try:
        if rtype == 1 and len(rdata) == 4:      # A
            return '.'.join(str(b) for b in rdata)
        if rtype == 28 and len(rdata) == 16:     # AAAA
            return ':'.join(f'{struct.unpack("!H", rdata[i*2:i*2+2])[0]:04x}' for i in range(8))
        if rtype in (2, 5, 12):                  # NS, CNAME, PTR
            name, _ = _dns_decode_name(full_msg, len(full_msg) - len(rdata))
            # fallback: decode directly
            try:
                name2, _ = _dns_decode_name(rdata + full_msg, 0)
                return name2
            except Exception:
                return rdata.decode('ascii', errors='replace')
        if rtype == 15 and len(rdata) >= 3:      # MX
            pref = struct.unpack('!H', rdata[0:2])[0]
            exch, _ = _dns_decode_name(rdata + full_msg, 2)
            return f'pref={pref} {exch}'
        if rtype == 33 and len(rdata) >= 7:      # SRV
            pri, wt, port = struct.unpack('!HHH', rdata[0:6])
            tgt, _ = _dns_decode_name(rdata + full_msg, 6)
            return f'pri={pri} wt={wt} port={port} {tgt}'
        if rtype == 16:                           # TXT
            parts = []; i = 0
            while i < len(rdata):
                slen = rdata[i]; i += 1
                parts.append(rdata[i:i+slen].decode('utf-8', errors='replace'))
                i += slen
            return ' '.join(parts)
        return rdata.hex()[:32] + ('…' if len(rdata) > 16 else '')
    except Exception:
        return rdata.hex()[:16]


def enrich_udp_packet(pkt: dict, udp_payload: bytes) -> None:
    """
    Try DNS wire-format parse on UDP payload.
    Called after the UDP layer is built if proto is 'DNS'.
    """
    if pkt.get('src_port') == 53 or pkt.get('dst_port') == 53:
        parse_dns_payload(pkt, udp_payload)


# ═══════════════════════════════════════════════════════════════════════════════
# 5. TCP STREAM REASSEMBLY
# ═══════════════════════════════════════════════════════════════════════════════

class TCPStreamReassembler:
    """
    Per-flow seq-ordered payload buffer.

    Usage:
        from packet_enhancements import stream_reassembler

        # During _parse_one, after TCP fields are extracted:
        stream_reassembler.add(
            src_ip, src_port, dst_ip, dst_port,
            tcp_seq, tcp_payload_bytes
        )

        # After parse_all():
        streams = stream_reassembler.flush()
        # streams: {flow_key: assembled_bytes}

    The assembled bytes are also HTTP-parsed if the stream
    looks like HTTP (starts with an HTTP verb or 'HTTP/').
    """

    # Max total bytes buffered per flow (prevents OOM on large captures)
    MAX_FLOW_BYTES = 512 * 1024   # 512 KB

    def __init__(self):
        self._reset()

    def _reset(self):
        # flow_key → {seq: bytes}  (sorted on flush)
        self._buffers: dict = defaultdict(dict)
        self._first_seq: dict = {}     # flow_key → ISN (initial seq)
        self._total: dict    = defaultdict(int)

    def _flow_key(self, si, sp, di, dp) -> tuple:
        """Directional key — NOT normalised; each direction is separate."""
        return (si, sp, di, dp)

    def add(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int,
            seq: int, payload: bytes) -> None:
        if not payload:
            return
        key = self._flow_key(src_ip, src_port, dst_ip, dst_port)
        if self._total[key] >= self.MAX_FLOW_BYTES:
            return   # budget exhausted
        if key not in self._first_seq:
            self._first_seq[key] = seq
        self._buffers[key][seq] = payload
        self._total[key] += len(payload)

    def flush(self) -> dict:
        """
        Assemble all flows.  Returns dict:
          {flow_key: {'raw': bytes, 'http': http_info_dict_or_None}}
        Resets internal state afterwards.
        """
        results = {}
        for key, seq_map in self._buffers.items():
            if not seq_map:
                continue
            # Sort by seq number and concatenate
            sorted_segs = sorted(seq_map.items(), key=lambda x: x[0])
            raw = b''.join(v for _, v in sorted_segs)
            http_info = _try_parse_http(raw)
            tls_info  = _try_parse_tls_hello(raw)
            results[key] = {
                'raw':  raw,
                'http': http_info,
                'tls':  tls_info,
                'size': len(raw),
            }
        self._reset()
        return results


# Module-level singleton
stream_reassembler = TCPStreamReassembler()


def _try_parse_http(data: bytes) -> Optional[dict]:
    """
    Attempt to extract HTTP request/response from reassembled stream bytes.
    Returns dict or None.
    """
    _HTTP_METHODS = (b'GET ', b'POST ', b'PUT ', b'DELETE ', b'HEAD ',
                     b'OPTIONS ', b'PATCH ', b'CONNECT ', b'TRACE ')
    try:
        # Request
        for method in _HTTP_METHODS:
            if data.startswith(method):
                line_end = data.find(b'\r\n')
                if line_end < 0:
                    line_end = min(256, len(data))
                req_line = data[:line_end].decode('ascii', errors='replace')
                parts = req_line.split(' ', 2)
                http = {
                    'type':    'request',
                    'method':  parts[0] if len(parts) > 0 else '',
                    'uri':     parts[1] if len(parts) > 1 else '',
                    'version': parts[2] if len(parts) > 2 else '',
                }
                # Headers
                headers = _parse_http_headers(data)
                http['host']           = headers.get('host', '')
                http['content_type']   = headers.get('content-type', '')
                http['content_length'] = headers.get('content-length', '')
                http['user_agent']     = headers.get('user-agent', '')
                return http

        # Response
        if data.startswith(b'HTTP/'):
            line_end = data.find(b'\r\n')
            if line_end < 0:
                line_end = min(64, len(data))
            status_line = data[:line_end].decode('ascii', errors='replace')
            parts = status_line.split(' ', 2)
            http = {
                'type':    'response',
                'version': parts[0] if len(parts) > 0 else '',
                'status':  parts[1] if len(parts) > 1 else '',
                'reason':  parts[2] if len(parts) > 2 else '',
            }
            headers = _parse_http_headers(data)
            http['content_type']   = headers.get('content-type', '')
            http['content_length'] = headers.get('content-length', '')
            http['server']         = headers.get('server', '')
            return http

    except Exception:
        pass
    return None


def _parse_http_headers(data: bytes) -> dict:
    """Extract HTTP headers as a lowercase-key dict."""
    headers = {}
    try:
        header_end = data.find(b'\r\n\r\n')
        if header_end < 0:
            header_end = len(data)
        hblock = data[:header_end].decode('ascii', errors='replace')
        lines  = hblock.split('\r\n')[1:]   # skip request/status line
        for line in lines:
            if ':' in line:
                k, _, v = line.partition(':')
                headers[k.strip().lower()] = v.strip()
    except Exception:
        pass
    return headers


def _try_parse_tls_hello(data: bytes) -> Optional[dict]:
    """
    Extract TLS/SSL version and handshake type from stream start.
    Returns dict or None.
    """
    try:
        if len(data) < 6:
            return None
        record_type = data[0]
        if record_type not in (0x14, 0x15, 0x16, 0x17):
            return None
        major = data[1]; minor = data[2]
        rec_len = struct.unpack('!H', data[3:5])[0]
        version_map = {
            (3, 0): 'SSLv3',
            (3, 1): 'TLSv1.0',
            (3, 2): 'TLSv1.1',
            (3, 3): 'TLSv1.2',
            (3, 4): 'TLSv1.3',
        }
        version_str = version_map.get((major, minor), f'TLS {major}.{minor}')
        record_names = {0x14: 'ChangeCipherSpec', 0x15: 'Alert',
                        0x16: 'Handshake',        0x17: 'ApplicationData'}
        rec_name = record_names.get(record_type, f'Type-{record_type}')
        tls = {'version': version_str, 'record_type': rec_name}

        # For Handshake records, get handshake type
        if record_type == 0x16 and len(data) >= 6:
            hs_type = data[5]
            hs_names = {
                1: 'ClientHello', 2: 'ServerHello', 4: 'NewSessionTicket',
                8: 'EncryptedExtensions', 11: 'Certificate',
                12: 'ServerKeyExchange', 13: 'CertificateRequest',
                14: 'ServerHelloDone', 15: 'CertificateVerify',
                16: 'ClientKeyExchange', 20: 'Finished',
            }
            tls['handshake_type'] = hs_names.get(hs_type, f'HS-{hs_type}')

            # TLS 1.3 cipher from ClientHello / ServerHello
            if hs_type in (1, 2) and len(data) >= 12:
                # Skip: hdr(5) + hs_type(1) + hs_len(3) + legacy_version(2)
                # Then random(32) → session_id_len → cipher_suites
                # This is approximate; full parse needs proper pointer tracking
                pass  # cipher detection kept shallow to avoid fragility

        return tls
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# 6. IP FRAGMENT REASSEMBLY
# ═══════════════════════════════════════════════════════════════════════════════

class IPFragmentReassembler:
    """
    RFC 791 fragment reassembly.

    Usage:
        from packet_enhancements import fragment_reassembler

        # In _parse_one, when IPv4 MF==1 or foff>0:
        result = fragment_reassembler.add(
            src_ip, dst_ip, ip_id, proto, foff, mf, payload
        )
        if result is not None:
            # Reassembled; parse result as upper-layer payload
            ipp_reassembled = result

    Fragments expire after EXPIRY_S seconds (default 30s, RFC 791 suggests ≥60s
    but we use a shorter window for capture analysis).
    """

    EXPIRY_S = 30.0

    def __init__(self):
        # key: (src_ip, dst_ip, ip_id, proto) → {'frags': {offset: bytes}, 'last_ts': float, 'complete': bool}
        self._pending: dict = {}

    def add(self, src_ip: str, dst_ip: str, ip_id: int, proto: int,
            foff: int, mf: bool, payload: bytes, ts: float = 0.0) -> Optional[bytes]:
        """
        Add a fragment.  Returns reassembled bytes when all fragments received,
        or None if still waiting.
        """
        key = (src_ip, dst_ip, ip_id, proto)
        now = ts or 0.0

        # Expire old entries
        expired = [k for k, v in self._pending.items()
                   if now - v['last_ts'] > self.EXPIRY_S]
        for k in expired:
            del self._pending[k]

        if key not in self._pending:
            self._pending[key] = {
                'frags':    {},
                'last_ts':  now,
                'final_offset': None,
            }

        entry = self._pending[key]
        entry['last_ts'] = now
        entry['frags'][foff] = payload

        if not mf:   # this is the last fragment
            entry['final_offset'] = foff

        # Check if complete: we have all offsets from 0 to final
        final = entry.get('final_offset')
        if final is None:
            return None   # haven't seen the last fragment yet

        # Verify contiguous coverage
        frags = entry['frags']
        sorted_offsets = sorted(frags.keys())
        if sorted_offsets[0] != 0:
            return None   # missing first fragment

        # Check no gap
        expected = 0
        for off in sorted_offsets:
            if off > expected:
                return None   # gap
            expected = max(expected, off + len(frags[off]))

        # Reassemble
        assembled = b''.join(frags[off] for off in sorted_offsets)
        del self._pending[key]
        return assembled

    def pending_count(self) -> int:
        return len(self._pending)


# Module-level singleton
fragment_reassembler = IPFragmentReassembler()


# ═══════════════════════════════════════════════════════════════════════════════
# 7. CHECKSUM VALIDATION
# ═══════════════════════════════════════════════════════════════════════════════

def _inet_checksum(data: bytes) -> int:
    """Standard Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def validate_ipv4_checksum(ip_header: bytes) -> tuple[bool, str]:
    """
    Validate IPv4 header checksum.
    ip_header should be exactly ihl bytes (e.g. pay[:ihl]).
    Returns (is_valid, note).
    """
    if len(ip_header) < 20:
        return True, 'header too short to validate'
    result = _inet_checksum(ip_header)
    if result == 0:
        stored = struct.unpack('!H', ip_header[10:12])[0]
        return True, f'0x{stored:04x} [✓ correct]'
    else:
        stored = struct.unpack('!H', ip_header[10:12])[0]
        return False, (
            f'0x{stored:04x} [✗ INVALID — possible NIC checksum offload or '
            f'packet corruption; computed residual=0x{result:04x}]'
        )


def _validate_tcp_checksum(src_ip: str, dst_ip: str,
                            tcp_segment: bytes, tcp_len: int) -> tuple[bool, str]:
    """
    Validate TCP checksum using IPv4 pseudo-header.
    Returns (is_valid, note).
    """
    try:
        src_bytes = bytes(int(x) for x in src_ip.split('.'))
        dst_bytes = bytes(int(x) for x in dst_ip.split('.'))
        # Pseudo-header: src(4) dst(4) zero(1) proto(1=6) tcp_len(2)
        pseudo = src_bytes + dst_bytes + bytes([0, 6]) + struct.pack('!H', tcp_len)
        data   = pseudo + tcp_segment
        result = _inet_checksum(data)
        stored = struct.unpack('!H', tcp_segment[16:18])[0]
        if result == 0:
            return True, f'0x{stored:04x}'
        return False, f'0x{stored:04x} [✗ INVALID or NIC offloaded]'
    except Exception:
        return True, '(validation skipped)'


def validate_udp_checksum(src_ip: str, dst_ip: str,
                          udp_segment: bytes) -> tuple[bool, str]:
    """
    Validate UDP checksum.  UDP checksum of 0x0000 means disabled (valid).
    Returns (is_valid, note).
    """
    try:
        stored = struct.unpack('!H', udp_segment[6:8])[0]
        if stored == 0:
            return True, '0x0000 (disabled)'
        udp_len = len(udp_segment)
        src_bytes = bytes(int(x) for x in src_ip.split('.'))
        dst_bytes = bytes(int(x) for x in dst_ip.split('.'))
        pseudo = src_bytes + dst_bytes + bytes([0, 17]) + struct.pack('!H', udp_len)
        data   = pseudo + udp_segment
        result = _inet_checksum(data)
        if result == 0:
            return True, f'0x{stored:04x} [✓ correct]'
        return False, f'0x{stored:04x} [✗ INVALID or NIC offloaded]'
    except Exception:
        return True, '(validation skipped)'


# ═══════════════════════════════════════════════════════════════════════════════
# CONVENIENCE: enrich ICMP packet with id/seq for RTT tracking
# ═══════════════════════════════════════════════════════════════════════════════

def enrich_icmp_packet(pkt: dict, ipp: bytes) -> None:
    """
    Store icmp_id and icmp_seq on ICMP echo packets so compute_rtt() can find them.
    Should be called after the ICMP layer is built.
    ipp = the IP payload bytes (starting at ICMP header).
    """
    t = pkt.get('icmp_type')
    if t in (0, 8) and len(ipp) >= 8:
        pkt['icmp_id']  = struct.unpack('!H', ipp[4:6])[0]
        pkt['icmp_seq'] = struct.unpack('!H', ipp[6:8])[0]
