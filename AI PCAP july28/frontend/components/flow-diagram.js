// ============================================================================
// flow-diagram.js  —  transaction-aware Flow Sequence Diagram
// Loaded as a static asset:  /frontend/components/flow-diagram.js  (defer)
//
// Renders entirely from window.ALL_PKTS (the per-packet dicts the engine
// already exposes), so it is independent of the compiled engine's own
// flow-diagram DOM and survives engine re-renders.
//
// Packet fields consumed (all optional / defensively read):
//   id, ts, rel_ts, delta_ms, proto, frame_len,
//   src_ip, dst_ip, src_mac, dst_mac,
//   dhcp_xid / dhcp_xid_str, dhcp_msg_type, dhcp_client_mac,
//   arp_spa, arp_tpa, gratuitous_arp, summary
// ============================================================================
(function () {
  'use strict';

  // ---- config -------------------------------------------------------------
  // Where to mount. AUTO tries to find the engine's Flow Diagram panel and
  // replace it; otherwise it appends its own panel after #ws-parity-root or
  // at the end of <body>. Set FR_MOUNT_SELECTOR to a concrete id once known,
  // e.g. '#flow-tab-panel', to drop straight into the existing tab.
  var FR_MOUNT_SELECTOR = null;
  var COLLAPSE_MIN = 3;          // collapse runs of >= N identical adverts
  var ARP_PAIR_WINDOW_S = 2.0;   // pair ARP request->reply within this window
  var IDLE_MIN_PKTS = 3;         // a column below this many endpoint-touches is "idle"
  var MAX_ACTIVE_COLS = 12;      // cap full-width columns; extras collapse to strips
  var ACTIVE_WEIGHT = 8;         // grid fr weight of a full column
  var IDLE_WEIGHT = 1;           // grid fr weight of a collapsed strip
  var COL_UNIT_PX = 16;          // px per weight unit → min-width so ratios hold
  var ZOOM_MIN = 0.15;           // zoom floor (fits very wide captures on screen)
  var ZOOM_MAX = 3;              // zoom ceiling
  var ZOOM_STEP = 1.25;          // multiplicative step per button click / wheel notch

  // "advertisement / keepalive" class: repeated, low-signal, safe to bucket
  // across the whole capture regardless of adjacency. Unicast conversations
  // (TCP, DNS, HTTP, …) are deliberately excluded so real flows aren't hidden.
  var ADVERT_PROTOS = {
    LLDP:1, EDP:1, CDP:1, STP:1, RSTP:1, MSTP:1, PVST:1, IGMP:1, MLD:1,
    VRRP:1, LACP:1, MACSEC:1, MKA:1, EAPS:1, ESRP:1, OSPF:1, PIM:1,
    'IS-IS':1, ISIS:1, RIP:1, NDP:1, ICMPV6:1
  };
  function isAdvertItem(p) {
    if (ADVERT_PROTOS[p.proto]) return true;
    // broadcast ARP requests are advertisement-class (previously never collapsed)
    if (p.proto === 'ARP' && p.dstBroadcast) return true;
    return false;
  }

  // ---- small helpers ------------------------------------------------------
  function pkts() {
    try {
      var p = (typeof ALL_PKTS !== 'undefined') ? ALL_PKTS : window.ALL_PKTS;
      if (!p) return [];
      return Array.isArray(p) ? p.slice() : Object.values(p);
    } catch (e) { return []; }
  }
  function num(x, d) { return (x == null || isNaN(x)) ? d : +x; }
  function esc(s) {
    // also escapes " because esc() feeds attribute values (title=, data-…);
    // summaries can contain quotes (EAPoL identity, SNMP community="…").
    // &quot; renders as " in text content, so labels are visually unchanged.
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function isBroadcastAddr(ip, mac) {
    return ip === '255.255.255.255' ||
           (typeof mac === 'string' && mac.toLowerCase() === 'ff:ff:ff:ff:ff:ff');
  }
  function isMulticastAddr(ip, mac) {
    if (typeof ip === 'string' && /^\d+\./.test(ip)) {
      var o = parseInt(ip.split('.')[0], 10);
      if (o >= 224 && o <= 239) return true;            // IPv4 multicast
    }
    if (typeof ip === 'string' && ip.toLowerCase().indexOf('ff0') === 0) return true; // IPv6
    if (typeof mac === 'string') {
      var m = mac.toLowerCase();
      if (m.indexOf('01:00:5e') === 0 || m.indexOf('33:33') === 0 ||
          m.indexOf('01:80:c2') === 0) return true;     // L2 multicast / LLDP/STP
    }
    return false;
  }

  var DHCP_MSG = {1:'Discover',2:'Offer',3:'Request',4:'Decline',5:'ACK',6:'NAK',7:'Release',8:'Inform'};
  var DORA_BADGE = {Discover:'D', Offer:'O', Request:'R', ACK:'A'};

  function protoColor(proto) {
    proto = (proto || '').toUpperCase();
    if (proto === 'DHCP' || proto === 'DHCPV6') return 'var(--fr-dhcp)';
    if (proto === 'ARP') return 'var(--fr-arp)';
    if (proto === 'EDP' || proto === 'LLDP' || proto === 'CDP' || proto === 'STP') return 'var(--fr-disc)';
    if (proto === 'IGMP') return 'var(--fr-igmp)';
    if (proto === 'TCP') return 'var(--fr-tcp)';
    if (proto === 'DNS') return 'var(--fr-dns)';
    if (proto === 'EAPOL' || proto === 'EAP') return 'var(--fr-eapol)';
    return 'var(--fr-other)';
  }

  // ---- node-type system ----------------------------------------------------
  // Single source of truth for a host's visual type. Every visual channel —
  // header icon, header/lane/minimap `data-type`, and the legend — is keyed off
  // this so the color + shape stay consistent everywhere. Eight distinct types;
  // roleBadgeClass (used only for column *ordering*) still folds finer roles.
  //   switch · router · server · host · multicast · broadcast · eapol-auth · eapol-supp
  function nodeType(h) {
    if (h.bcast) return 'broadcast';
    if (h.mcast) return 'multicast';
    if (h.role === 'authenticator') return 'eapol-auth';
    if (h.role === 'supplicant') return 'eapol-supp';
    var c = roleBadgeClass(h);
    if (c === 'switch') return 'switch';
    if (c === 'router') return 'router';
    if (c === 'server') return 'server';
    return 'host';               // client folds into host
  }

  // Glyph set — one distinctive shape per node type. Shape (not just hue) is the
  // primary differentiator so identity survives at idle-strip width, where the
  // icon is the only mark rendered. Colour reinforces via CSS [data-type].
  var NODE_GLYPH = {
    // rack of ports
    switch:      '<rect x="1.5" y="4" width="13" height="8" rx="1.5"/><path d="M4 7.5h2M7 7.5h2M10 7.5h2M4 9.5h2M7 9.5h2M10 9.5h2"/>',
    // hub with four directional arrows
    router:      '<circle cx="8" cy="8" r="3"/><path d="M8 5V1.8M8 1.8l-1.1 1.1M8 1.8l1.1 1.1M8 11v3.2M8 14.2l-1.1-1.1M8 14.2l1.1-1.1M5 8H1.8M1.8 8l1.1-1.1M1.8 8l1.1 1.1M11 8h3.2M14.2 8l-1.1-1.1M14.2 8l1.1 1.1"/>',
    // stacked drives
    server:      '<rect x="2.5" y="2.8" width="11" height="4" rx="1"/><rect x="2.5" y="9.2" width="11" height="4" rx="1"/><circle cx="5" cy="4.8" r=".7" fill="currentColor" stroke="none"/><circle cx="5" cy="11.2" r=".7" fill="currentColor" stroke="none"/>',
    // desktop monitor
    host:        '<rect x="2" y="3" width="12" height="8" rx="1"/><path d="M6 13.5h4M8 11v2.5"/>',
    // central node feeding a small group (one-to-group)
    multicast:   '<circle cx="8" cy="4" r="1.7"/><circle cx="4" cy="12" r="1.7"/><circle cx="12" cy="12" r="1.7"/><path d="M8 5.7l-3.2 4.9M8 5.7l3.2 4.9"/>',
    // dot radiating to all (one-to-all)
    broadcast:   '<circle cx="8" cy="8" r="1.6" fill="currentColor" stroke="none"/><path d="M4.8 4.8a4.5 4.5 0 000 6.4M11.2 4.8a4.5 4.5 0 010 6.4M2.6 2.8a7.4 7.4 0 000 10.4M13.4 2.8a7.4 7.4 0 010 10.4"/>',
    // shield + check — the gatekeeper
    'eapol-auth':'<path d="M8 1.8l5 1.9v3.6c0 3-2.1 5-5 6.3-2.9-1.3-5-3.3-5-6.3V3.7z"/><path d="M5.9 7.7l1.5 1.5L10.3 6"/>',
    // key — the one seeking access
    'eapol-supp':'<circle cx="5.4" cy="6.2" r="2.7"/><path d="M7.3 8.1l5.3 5.3M10.3 11.1l1.4-1.4M11.8 12.6l1.4-1.4"/>'
  };
  function iconSvg(type, size) {
    size = size || 13;
    var a = 'stroke="currentColor" stroke-width="1.4" fill="none" stroke-linecap="round" stroke-linejoin="round"';
    var s = NODE_GLYPH[type] || NODE_GLYPH.host;
    return '<svg class="fr-ico" viewBox="0 0 16 16" width="' + size + '" height="' + size + '" ' + a + '>' + s + '</svg>';
  }

  // legend rows (icons/colours are driven by CSS [data-type] / the --fr-* vars,
  // so the legend can never drift from the diagram itself)
  var NODE_LEGEND = [
    ['switch', 'Switch'], ['router', 'Router'], ['server', 'Server'], ['host', 'Host'],
    ['multicast', 'Multicast'], ['broadcast', 'Broadcast'],
    ['eapol-auth', 'EAPoL Auth'], ['eapol-supp', 'EAPoL Supp']
  ];
  var PROTO_LEGEND = [
    ['DHCP', 'var(--fr-dhcp)'], ['ARP', 'var(--fr-arp)'], ['LLDP / EDP', 'var(--fr-disc)'],
    ['IGMP', 'var(--fr-igmp)'], ['TCP', 'var(--fr-tcp)'], ['DNS', 'var(--fr-dns)'],
    ['EAPoL', 'var(--fr-eapol)']
  ];

  // human-readable name for a collapsed advertisement/keepalive bucket
  function advertName(p) {
    if (p.proto === 'ARP') return 'ARP requests';
    if (p.proto === 'IGMP' || p.proto === 'MLD') return p.proto + ' reports';
    if (p.proto === 'STP' || p.proto === 'RSTP' || p.proto === 'MSTP') return p.proto + ' BPDUs';
    if (p.proto === 'OSPF' || p.proto === 'PIM' || p.proto === 'VRRP') return p.proto + ' hellos';
    return p.proto + ' advertisement';
  }

  // wall-clock HH:MM:SS.mmm for a Unix epoch ts — shown on hover, since the
  // visible times are seconds-since-capture-start (like the packet table).
  function fmtWall(ts) {
    var d = new Date(ts * 1000);
    function z(n) { return String(n).padStart(2, '0'); }
    return z(d.getHours()) + ':' + z(d.getMinutes()) + ':' + z(d.getSeconds()) + '.' +
           String(d.getMilliseconds()).padStart(3, '0');
  }

  // ---- 1. normalise packets ----------------------------------------------
  function normalise(raw) {
    var arr = raw.map(function (p, i) {
      var srcIp = p.src_ip || '', dstIp = p.dst_ip || '';
      var srcMac = (p.src_mac || '').toLowerCase(), dstMac = (p.dst_mac || '').toLowerCase();
      return {
        id: p.id != null ? p.id : i,
        ts: num(p.ts, num(p.rel_ts, i)),
        rel: num(p.rel_ts, null),        // absolute rel if exported; else filled below
        delta: num(p.delta_ms, null),
        proto: (p.proto || 'DATA').toUpperCase(),
        len: num(p.frame_len, num(p.captured_len, 0)),
        srcIp: srcIp, dstIp: dstIp, srcMac: srcMac, dstMac: dstMac,
        dhcpXid: p.dhcp_xid_str || (p.dhcp_xid != null ? '0x' + Number(p.dhcp_xid).toString(16) : null),
        dhcpMsg: DHCP_MSG[p.dhcp_msg_type] || null,
        // ARP: arp_spa/arp_tpa aren't in the exported set; src_ip/dst_ip carry
        // sender/target for ARP packets, so they're the reliable fallback.
        arpSpa: p.arp_spa || srcIp, arpTpa: p.arp_tpa || dstIp, arpOp: p.arp_op || '',
        gratuitous: !!p.gratuitous_arp,
        summary: p.summary || '',
        // structured message-type fields the dissectors already computed — used
        // to build precise labels where `summary` is lossy (chiefly TCP flags),
        // and to enrich the full-detail tooltip. All optional / defensively read.
        flags: p.tcp_flags || '', tcpSeq: p.tcp_seq, tcpAck: p.tcp_ack,
        tcpSeqRel: p.tcp_seq_rel, tcpAckRel: p.tcp_ack_rel,
        tcpWin: p.tcp_window, tcpState: p.tcp_state || '',
        dnsQuery: p.dns_query || '', dnsQr: p.dns_qr || '',
        igmpType: p.igmp_type_name || '', icmpStr: p.icmp_type_str || '',
        snmpPdu: p.snmp_pdu_type || '', service: p.service || '',
        sport: p.src_port, dport: p.dst_port, tsharkInfo: p.tshark_info || '',
        dstBroadcast: isBroadcastAddr(dstIp, dstMac),
        dstMulticast: isMulticastAddr(dstIp, dstMac)
      };
    });
    // Capture-start reference: seconds since the earliest packet (Wireshark
    // style). Compute the baseline over the dominant timestamp cluster — a few
    // packets can carry a different clock base (e.g. device uptime vs wall-clock
    // epoch, ~1.78e9s apart); using the raw min would drag every real packet's
    // relative time up to an unreadable epoch value. Anchor on the median and
    // ignore timestamps more than ~366 days away from it.
    var _tsSorted = arr.map(function (p) { return p.ts; }).sort(function (a, b) { return a - b; });
    var _med = _tsSorted.length ? _tsSorted[_tsSorted.length >> 1] : 0;
    var _WINDOW = 366 * 24 * 3600;
    var t0 = Infinity;
    arr.forEach(function (p) { if (Math.abs(p.ts - _med) <= _WINDOW && p.ts < t0) t0 = p.ts; });
    if (!isFinite(t0)) t0 = _med;
    var offClock = 0;
    arr.forEach(function (p) {
      if (Math.abs(p.ts - _med) > _WINDOW) offClock++;
      if (p.rel == null) p.rel = Math.max(0, p.ts - t0);   // clamp off-clock packets to 0
    });
    var out = arr.sort(function (a, b) { return a.ts - b.ts || a.id - b.id; });
    out.offClock = offClock;   // surfaced in the diagram header
    return out;
  }

  // ---- 2. host registry (keyed by MAC when present, else IP) --------------
  // Each host carries its IP set + MAC so the identity toggle can switch
  // between IP / MAC / Smart without re-deriving lifelines.
  var ROLE_PRIORITY = { switch: 6, router: 5, server: 4, authenticator: 3, client: 2, supplicant: 1, host: 0 };

  function buildHosts(P) {
    var hosts = {}, order = [];
    function key(ip, mac, bcast, mcast) {
      if (bcast) return 'BCAST';
      if (mcast) return 'MCAST:' + (ip || mac);
      if (mac) return 'MAC:' + mac;
      if (ip) return 'IP:' + ip;
      return 'UNK';
    }
    function touch(ip, mac, bcast, mcast) {
      var k = key(ip, mac, bcast, mcast);
      if (!hosts[k]) {
        hosts[k] = { k: k, ips: {}, mac: mac || '', bcast: bcast, mcast: mcast,
                   role: bcast ? 'bcast' : mcast ? 'mcast' : 'host',
                   roles: {}, sysName: '', count: 0 };
        order.push(k);
      }
      hosts[k].count++;   // endpoint-touch count → used for column ranking
      if (ip) {
        if (bcast) { /* broadcast identity is fixed; don't record target IPs */ }
        else if (mcast) hosts[k].ips[ip] = 1;       // multicast group addr is its identity
        else if (ip !== '0.0.0.0') hosts[k].ips[ip] = 1;
      }
      if (mac && !hosts[k].mac) hosts[k].mac = mac;
      return k;
    }
    function setRole(k, proto, role) {
      if (!hosts[k] || hosts[k].bcast || hosts[k].mcast) return;
      hosts[k].roles[proto] = role;
    }
    P.forEach(function (p) {
      p.srcK = touch(p.srcIp, p.srcMac, false, false);
      p.dstK = touch(p.dstIp, p.dstMac, p.dstBroadcast, p.dstMulticast);
      var proto = p.proto, sum = p.summary || '';

      // DHCP
      if (p.dhcpMsg === 'Offer' || p.dhcpMsg === 'ACK' || p.dhcpMsg === 'NAK') setRole(p.srcK, 'DHCP', 'server');
      if (p.dhcpMsg === 'Discover' || p.dhcpMsg === 'Request') setRole(p.srcK, 'DHCP', 'client');

      // DNS
      if (proto === 'DNS') {
        if (/\bResponse\b/i.test(sum)) setRole(p.srcK, 'DNS', 'server');
        else if (/\bQuery\b/i.test(sum)) setRole(p.srcK, 'DNS', 'client');
      }
      // SNMP
      if (proto === 'SNMP') {
        if (/\bGet|Walk|Set\b/i.test(sum)) { setRole(p.srcK, 'SNMP', 'manager'); setRole(p.dstK, 'SNMP', 'agent'); }
        if (/\bResponse\b/i.test(sum)) { setRole(p.srcK, 'SNMP', 'agent'); setRole(p.dstK, 'SNMP', 'manager'); }
        if (/\bTrap|Inform\b/i.test(sum)) setRole(p.srcK, 'SNMP', 'agent');
      }
      // RADIUS
      if (proto === 'RADIUS') {
        if (/Access.Request|Accounting.Request/i.test(sum)) setRole(p.srcK, 'RADIUS', 'client');
        if (/Access.Accept|Access.Reject|Access.Challenge/i.test(sum)) setRole(p.srcK, 'RADIUS', 'server');
      }
      // TACACS+
      if (proto === 'TACACS+') {
        if (/\bRequest\b/i.test(sum)) setRole(p.srcK, 'TACACS+', 'client');
        if (/\bReply|Response\b/i.test(sum)) setRole(p.srcK, 'TACACS+', 'server');
      }
      // NTP
      if (proto === 'NTP') {
        if (/\bServer\b/i.test(sum) || /\bMode\s*4\b/.test(sum)) setRole(p.srcK, 'NTP', 'server');
        else if (/\bClient\b/i.test(sum) || /\bMode\s*3\b/.test(sum)) setRole(p.srcK, 'NTP', 'client');
      }
      // HTTP
      if (proto === 'HTTP') {
        if (/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/i.test(sum)) { setRole(p.srcK, 'HTTP', 'client'); setRole(p.dstK, 'HTTP', 'server'); }
        if (/^HTTP\/\d|^\d{3}\b/.test(sum)) { setRole(p.srcK, 'HTTP', 'server'); setRole(p.dstK, 'HTTP', 'client'); }
      }
      // SIP
      if (proto === 'SIP') {
        if (/\b(INVITE|REGISTER|BYE|CANCEL|ACK|OPTIONS)\b/i.test(sum)) setRole(p.srcK, 'SIP', 'client');
        if (/\b(100|180|200|302|404|500)\b/.test(sum) && /\bSIP\b/i.test(sum)) setRole(p.srcK, 'SIP', 'server');
      }
      // Syslog
      if (proto === 'SYSLOG') {
        setRole(p.srcK, 'Syslog', 'client'); setRole(p.dstK, 'Syslog', 'server');
      }
      // SSH
      if (proto === 'SSH') {
        if (/\bClient\b/i.test(sum)) setRole(p.srcK, 'SSH', 'client');
        if (/\bServer\b/i.test(sum)) setRole(p.srcK, 'SSH', 'server');
      }
      // IGMP
      if (proto === 'IGMP') {
        if (/\bQuery\b/i.test(sum)) setRole(p.srcK, 'IGMP', 'querier');
        else if (/\bReport|Join|Leave\b/i.test(sum)) setRole(p.srcK, 'IGMP', 'host');
      }
      // MLD
      if (proto === 'MLD') {
        if (/\bQuery\b/i.test(sum)) setRole(p.srcK, 'MLD', 'querier');
        else if (/\bReport\b/i.test(sum)) setRole(p.srcK, 'MLD', 'host');
      }
      // EAPoL
      if (proto === 'EAPOL' || proto === 'EAP') {
        if (/\bRequest\b/i.test(sum)) setRole(p.srcK, 'EAPoL', 'authenticator');
        if (/\bResponse|Start\b/i.test(sum)) setRole(p.srcK, 'EAPoL', 'supplicant');
      }
      // LLDP — extract system name (skip protocol-like names)
      if (proto === 'LLDP') {
        setRole(p.srcK, 'LLDP', 'switch');
        var lm = sum.match(/^LLDP\s+(.+)$/i);
        if (lm && lm[1] !== 'Advertisement' && !/link layer|discovery/i.test(lm[1])) hosts[p.srcK].sysName = lm[1];
      }
      // EDP
      if (proto === 'EDP') { setRole(p.srcK, 'EDP', 'switch'); }
      // STP / RSTP / MSTP / PVST
      if (proto === 'STP' || /^(R|M)STP$|^PVST/.test(proto)) { setRole(p.srcK, proto, 'switch'); }
      // LACP
      if (proto === 'LACP') { setRole(p.srcK, 'LACP', 'switch'); }
      // MACsec / MKA
      if (proto === 'MACSEC' || proto === 'MKA') { setRole(p.srcK, proto, 'switch'); }
      // EAPS / ESRP
      if (proto === 'EAPS' || proto === 'ESRP') { setRole(p.srcK, proto, 'switch'); }
      // OSPF
      if (proto === 'OSPF') { setRole(p.srcK, 'OSPF', 'router'); }
      // BGP
      if (proto === 'BGP') { setRole(p.srcK, 'BGP', 'router'); setRole(p.dstK, 'BGP', 'router'); }
      // PIM
      if (proto === 'PIM') { setRole(p.srcK, 'PIM', 'router'); }
      // VRRP
      if (proto === 'VRRP') { setRole(p.srcK, 'VRRP', 'router'); }
      // IS-IS
      if (proto === 'IS-IS') { setRole(p.srcK, 'IS-IS', 'router'); }
      // RIP
      if (proto === 'RIP') { setRole(p.srcK, 'RIP', 'router'); }
      // MPLS
      if (proto === 'MPLS') { setRole(p.srcK, 'MPLS', 'router'); }
      // GRE
      if (proto === 'GRE') { setRole(p.srcK, 'GRE', 'router'); }
      // NDP — router advertisement vs solicitation
      if (proto === 'NDP' || proto === 'ICMPV6') {
        if (/Router\s*Adv/i.test(sum)) setRole(p.srcK, 'NDP', 'router');
        else if (/Router\s*Sol/i.test(sum)) setRole(p.srcK, 'NDP', 'client');
      }
      // ARP — source is always a host, no special role
    });

    // compute primary role for each host from collected per-protocol roles
    order.forEach(function (k) {
      var h = hosts[k];
      if (h.bcast || h.mcast) return;
      var best = 'host', bestPri = -1;
      var normalise = { manager: 'server', agent: 'server', querier: 'server', authenticator: 'server', supplicant: 'client' };
      for (var pr in h.roles) {
        var r = h.roles[pr];
        var mapped = normalise[r] || r;
        var pri = ROLE_PRIORITY[r] != null ? ROLE_PRIORITY[r] : (ROLE_PRIORITY[mapped] != null ? ROLE_PRIORITY[mapped] : 0);
        if (pri > bestPri) { bestPri = pri; best = r; }
      }
      h.role = best;
    });

    // ---- column ordering: cluster by node type, then by traffic volume ------
    // Infrastructure (switches/routers) sits left, then servers, hosts, and
    // finally multicast/broadcast pseudo-columns at the right edge. Within each
    // group the busiest talkers come first so heavy flows stay short.
    var TYPE_RANK = { switch: 0, router: 1, server: 2, client: 3, host: 4, mcast: 5, bcast: 6 };
    function typeRank(h) {
      if (h.bcast) return TYPE_RANK.bcast;
      if (h.mcast) return TYPE_RANK.mcast;
      var cls = roleBadgeClass(h);
      return TYPE_RANK[cls] != null ? TYPE_RANK[cls] : TYPE_RANK.host;
    }
    order.sort(function (ka, kb) {
      var ha = hosts[ka], hb = hosts[kb];
      var ra = typeRank(ha), rb = typeRank(hb);
      if (ra !== rb) return ra - rb;
      if (hb.count !== ha.count) return hb.count - ha.count;
      return 0;
    });
    return { map: hosts, order: order };
  }

  function roleLabel(h) {
    if (h.bcast || h.mcast || !h.roles) return '';
    var rKeys = Object.keys(h.roles);
    if (!rKeys.length) return '';
    // build protocol-qualified label for primary role
    var LABELS = { switch: 'Switch', router: 'Router', server: 'Server', client: 'Client',
                   manager: 'Manager', agent: 'Agent', querier: 'Querier',
                   authenticator: 'Authenticator', supplicant: 'Supplicant', host: '' };
    // find which protocol provided the primary role
    var primaryProto = '';
    for (var i = 0; i < rKeys.length; i++) {
      if (h.roles[rKeys[i]] === h.role) { primaryProto = rKeys[i]; break; }
    }
    var rLbl = LABELS[h.role] || h.role;
    if (!rLbl) return '';
    // for switch/router the protocol context is less important — just show the role
    if (h.role === 'switch' || h.role === 'router') return rLbl;
    return primaryProto ? primaryProto + ' ' + rLbl : rLbl;
  }

  function roleBadgeClass(h) {
    if (h.bcast) return 'bcast';
    if (h.mcast) return 'mcast';
    var r = h.role || 'host';
    if (r === 'server' || r === 'manager' || r === 'agent' || r === 'querier') return 'server';
    if (r === 'client' || r === 'supplicant') return 'client';
    if (r === 'switch') return 'switch';
    if (r === 'router') return 'router';
    if (r === 'authenticator') return 'server';
    return r;
  }

  // ---- MAC vendor / well-known resolution (mirrors the packet-summary tab) --
  // Raw MACs in host headers read poorly; resolve to a Wireshark-style vendor
  // or well-known name (e.g. 00:e0:2b:00:00:00 → Extreme-EDP, …:01 → Extreme_…).
  var FR_MAC_WK = {
    'ff:ff:ff:ff:ff:ff':'Broadcast', '01:80:c2:00:00:00':'STP',
    '01:80:c2:00:00:0e':'LLDP_Multicast', '01:80:c2:00:00:03':'EAPOL_Multicast',
    '00:e0:2b:00:00:00':'Extreme-EDP'
  };
  var FR_OUI = {
    '00:e0:2b':'Extreme', 'f4:ce:48':'ExtremeN', '00:04:96':'Extreme',
    '28:f1:0e':'Dell', '00:14:22':'Dell', '00:1a:a0':'Dell', 'b8:2a:72':'Dell',
    '00:50:56':'VMware', '00:0c:29':'VMware', '00:1b:21':'Intel', '3c:fd:fe':'Intel',
    '00:00:0c':'Cisco', '00:24:14':'Cisco', 'b4:99:ba':'HP', '00:1b:78':'HP',
    '3c:07:54':'Apple', 'f0:18:98':'Apple', '00:15:5d':'Microsoft', '52:54:00':'QEMU'
  };
  function macName(mac) {
    if (!mac) return '';
    var m = mac.toLowerCase();
    if (FR_MAC_WK[m]) return FR_MAC_WK[m];
    var o = m.slice(0, 8);
    if (FR_OUI[o]) return FR_OUI[o] + '_' + m.slice(9);   // Vendor_xx:xx:xx
    if (o === '01:00:5e') return 'IPv4mcast_' + m.slice(9);
    if (m.slice(0, 5) === '33:33') return 'IPv6mcast_' + m.slice(6);
    return mac;                                            // unknown → raw
  }

  function hostLabel(h, mode) {
    var ips = Object.keys(h.ips);
    var ip = ips.length ? ips[0] : '';
    var mac = macName(h.mac);            // vendor/well-known name (or raw)
    if (h.bcast) {
      if (mode === 'mac') return { top: mac || 'Broadcast', sub: 'Broadcast' };
      return { top: 'Broadcast', sub: '255.255.255.255' };
    }
    if (h.mcast) {
      if (mode === 'mac') return { top: mac || 'multicast', sub: ip || 'Multicast' };
      return { top: ip || mac || 'Multicast', sub: mac || '' };
    }
    var rl = roleLabel(h);
    var name = h.sysName || '';
    // For unnamed switches (LLDP-discovered), use "Switch N"
    if (!name && h.switchNum) name = 'Switch ' + h.switchNum;
    if (mode === 'mac')  return { top: name || mac || ip || '?', sub: ip || rl };
    if (mode === 'ip')   return { top: name || ip || mac || '?', sub: mac || rl };
    // smart: prefer sysName > switchNum label > roleName > IP > MAC
    var top = name || rl || ip || mac || '?';
    var sub = name ? (ip || mac) : (rl ? (ip || mac) : (ip ? mac : ''));
    return { top: top, sub: sub };
  }

  // ---- 3. group packets into items (txn / group / row) --------------------
  function buildItems(P) {
    // tag DHCP by xid
    var dhcpGroups = {};
    P.forEach(function (p) {
      if (p.proto === 'DHCP' && p.dhcpXid) {
        (dhcpGroups[p.dhcpXid] = dhcpGroups[p.dhcpXid] || []).push(p);
      }
    });
    // tag ARP request->reply pairs. Record each pair's members in arpGroups so
    // the emit loop can look them up in O(1) instead of an O(N) P.filter().
    var arpPairId = 0;
    var arpGroups = {};   // 'arp:K' -> [request, reply]
    for (var i = 0; i < P.length; i++) {
      var a = P[i];
      if (a.proto !== 'ARP' || a._g || a.gratuitous) continue;
      // a is treated as request; find a reply with swapped spa/tpa nearby
      for (var j = i + 1; j < P.length; j++) {
        var b = P[j];
        if (b.ts - a.ts > ARP_PAIR_WINDOW_S) break;
        if (b.proto === 'ARP' && !b._g && b.arpSpa === a.arpTpa && b.arpTpa === a.arpSpa) {
          var _gid = 'arp:' + arpPairId++;
          a._g = _gid; b._g = _gid; arpGroups[_gid] = [a, b];
          break;
        }
      }
    }

    // Pre-bucket advertisement/keepalive packets by (proto, srcK, dstK, subtype)
    // in a single O(N) pass. The old code rescanned the whole tail per packet
    // (O(#sigs × N) — quadratic on unicast/ARP-heavy captures), which is what
    // hung the diagram past ~10k packets. P is time-sorted, so each bucket is
    // already chronological; the emit loop below keeps the exact same output by
    // emitting each bucket at its first member's position.
    var advBuckets = {};
    function advKey(q) { return q.proto + '' + q.srcK + '' + q.dstK + '' + subtypeSig(q); }
    for (var bi = 0; bi < P.length; bi++) {
      var bp = P[bi];
      if (bp._g || (bp.proto === 'DHCP' && bp.dhcpXid) || !isAdvertItem(bp)) continue;
      (advBuckets[advKey(bp)] = advBuckets[advKey(bp)] || []).push(bp);
    }

    var items = [], emitted = {}, n = P.length;
    for (var x = 0; x < n; x++) {
      var p = P[x];
      if (p._emit) continue;   // already pulled into an advert bucket
      // DHCP transaction
      if (p.proto === 'DHCP' && p.dhcpXid) {
        if (emitted['dhcp:' + p.dhcpXid]) continue;
        emitted['dhcp:' + p.dhcpXid] = 1;
        var rows = dhcpGroups[p.dhcpXid].slice().sort(function (m, q) { return m.ts - q.ts; });
        var flow = rows.map(function (r) { return r.dhcpMsg || '?'; });
        items.push({ type: 'txn', proto: 'DHCP', color: 'var(--fr-dhcp)',
          label: 'DHCP lease', chip: p.dhcpXid,
          complete: flow.indexOf('ACK') >= 0 || flow.indexOf('NAK') >= 0,
          rows: rows.map(function (r) {
            return { p: r, stage: DORA_BADGE[r.dhcpMsg] || (r.dhcpMsg ? r.dhcpMsg[0] : '\u2022'),
              proto: (r.dhcpMsg || 'DHCP').toUpperCase(), color: 'var(--fr-dhcp)' };
          }) });
        continue;
      }
      // ARP pair
      if (p._g && p._g.indexOf('arp:') === 0) {
        if (emitted[p._g]) continue;
        emitted[p._g] = 1;
        var pair = (arpGroups[p._g] || []).slice().sort(function (m, q) { return m.ts - q.ts; });
        items.push({ type: 'txn', proto: 'ARP', color: 'var(--fr-arp)',
          label: 'ARP resolve', chip: 'who-has ' + (pair[0].arpTpa || '?'),
          complete: pair.length >= 2,
          rows: pair.map(function (r, idx) {
            return { p: r, stage: idx === 0 ? 'Q' : 'R',
              proto: idx === 0 ? 'REQUEST' : 'REPLY', color: 'var(--fr-arp)' };
          }) });
        continue;
      }
      // advertisement / keepalive bucket: gather ALL later packets with the
      // same (proto, src, dst) across the whole capture \u2014 not just adjacent
      // ones \u2014 so interleaved adverts from many switches still collapse.
      if (isAdvertItem(p) && !p._g && !(p.proto === 'DHCP' && p.dhcpXid)) {
        // Bucket by message subtype too, so "OSPF Hello" and "OSPF DBD" from the
        // same peer collapse into separate, correctly-labelled groups rather
        // than one generic "OSPF" pile.
        var sig = subtypeSig(p);
        // p is the first non-emitted member of its signature reached in this
        // time-ordered walk, so its pre-built bucket == the old tail-rescan.
        var run = advBuckets[advKey(p)] || [p];
        if (run.length >= COLLAPSE_MIN) {
          run.forEach(function (r) { r._emit = 1; });
          items.push({ type: 'group', proto: p.proto, color: protoColor(p.proto),
            name: sig || advertName(p), count: run.length, srcK: p.srcK, dstK: p.dstK,
            span: run[0].rel.toFixed(3) + ' \u2013 ' + run[run.length - 1].rel.toFixed(3) + 's',
            rows: run.map(function (r) { return { p: r, proto: r.proto, color: protoColor(r.proto) }; }) });
          continue;
        }
        // fewer than COLLAPSE_MIN \u2014 fall through and emit p as a plain row
      }
      // plain single row
      var lbl = shortLabel(p);
      items.push({ type: 'row', p: p, proto: p.proto, label: lbl, color: protoColor(p.proto),
        sub: p.gratuitous ? 'gratuitous' : '' , self: p.gratuitous || p.srcK === p.dstK });
    }
    return items;
  }

  // ---- 3b. enriched arrow label from p.summary ------------------------------
  function shortLabel(p) {
    var s = p.summary;
    if (!s) {
      // TCP flags fallback
      if (p.proto === 'TCP' && p.flags) {
        var f = p.flags;
        if (f.indexOf('S') >= 0 && f.indexOf('A') >= 0) return 'TCP SYN-ACK';
        if (f.indexOf('S') >= 0) return 'TCP SYN';
        if (f.indexOf('F') >= 0 && f.indexOf('A') >= 0) return 'TCP FIN-ACK';
        if (f.indexOf('F') >= 0) return 'TCP FIN';
        if (f.indexOf('R') >= 0) return 'TCP RST';
        if (f.indexOf('P') >= 0) return 'TCP PSH';
        if (f === 'A' || f === '.') return 'TCP ACK';
        return 'TCP [' + f + ']';
      }
      return p.proto;
    }
    // ARP
    if (s.indexOf('ARP Who has') === 0) return 'ARP Request';
    if (s.indexOf('ARP') === 0 && s.indexOf('is at') > 0) return 'ARP Reply';
    // DHCP: "DHCP Discover xid=…" → "DHCP Discover"
    var m;
    if ((m = s.match(/^DHCP\s+(\w+)/))) return 'DHCP ' + m[1];
    // DNS: "DNS Query: …" or "DNS Response …"
    if (s.indexOf('DNS Query') === 0) return 'DNS Query';
    if (s.indexOf('DNS Response') === 0) return 'DNS Response';
    // IGMP
    if (s.indexOf('IGMP General Query') === 0) return 'IGMP Query';
    if (s.indexOf('IGMP Report') === 0) return 'IGMP Report';
    if (s.indexOf('IGMP Leave') === 0) return 'IGMP Leave';
    if (s.indexOf('IGMPv3') === 0) return 'IGMPv3 Report';
    // OSPF: "OSPFv2 Hello …" → "OSPF Hello"
    if ((m = s.match(/^OSPFv\d\s+(\S+)/))) return 'OSPF ' + m[1];
    // LLDP
    if (s.indexOf('LLDP') === 0) return 'LLDP';
    // EAPoL: "EAPoL Start" / "EAPoL EAP-Request (Identity)"
    if ((m = s.match(/^EAPoL\s+(\S+)/))) return 'EAPoL ' + m[1];
    // NTP: "NTPv4 Client …" → "NTP Client"
    if ((m = s.match(/^NTPv\d\s+(\w+)/))) return 'NTP ' + m[1];
    // SNMP: "SNMP v2c GetRequest …" → "SNMP GetRequest"
    if ((m = s.match(/^SNMP\s+\S+\s+(\S+)/))) return 'SNMP ' + m[1];
    // RADIUS: "RADIUS Access-Request …" → "RADIUS Access-Request"
    if ((m = s.match(/^RADIUS\s+(\S+)/))) return 'RADIUS ' + m[1];
    // Syslog
    if (s.indexOf('Syslog') === 0) return 'Syslog';
    // HTTP: "HTTP GET /path" or "HTTP 200 OK"
    if ((m = s.match(/^HTTP\s+(\S+)/))) return 'HTTP ' + m[1];
    // SIP: "SIP INVITE …" or "SIP 200 …"
    if ((m = s.match(/^SIP\s+(\S+)/))) return 'SIP ' + m[1];
    // BGP: "BGP OPEN" / "BGP UPDATE"
    if ((m = s.match(/^BGP\s+(\S+)/))) return 'BGP ' + m[1];
    // STP: "STP Config BPDU …" or "STP Topology Change"
    if (s.indexOf('STP Topology') === 0) return 'STP TCN';
    if ((m = s.match(/^STP\s+(\S+\s?\S*)\s/))) return 'STP ' + m[1].trim();
    // LACP
    if (s.indexOf('LACP') === 0) return 'LACP';
    // MACsec
    if (s.indexOf('MACsec') === 0) return 'MACsec';
    // MPLS: "MPLS Label=100 …" → "MPLS"
    if (s.indexOf('MPLS') === 0) return 'MPLS';
    // EAPS: "EAPS Health VLAN=…" → "EAPS Health"
    if ((m = s.match(/^EAPS\s+(\S+)/))) return 'EAPS ' + m[1];
    // ESRP: "ESRP Group=1 …" → "ESRP"
    if (s.indexOf('ESRP') === 0) return 'ESRP';
    // VRRP: "VRRPv2 VRID=1 Pri=100 …" → "VRRP Advert (vrid=1, pri=100)"
    if (s.indexOf('VRRP') === 0) {
      var vm = s.match(/VRID=(\d+)/), vp = s.match(/Pri=(\d+)/);
      return vm ? 'VRRP Advert (vrid=' + vm[1] + (vp ? ', pri=' + vp[1] : '') + ')' : 'VRRP Advert';
    }
    // PIM: "PIMv2 Hello" → "PIM Hello"
    if ((m = s.match(/^PIMv\d\s+(\S+)/))) return 'PIM ' + m[1];
    // NDP: "NDP Router Solicitation" → "NDP RS" etc.
    if (s.indexOf('NDP Router Solicitation') >= 0) return 'NDP RS';
    if (s.indexOf('NDP Router Advertisement') >= 0) return 'NDP RA';
    if (s.indexOf('NDP Neighbor Solicitation') >= 0) return 'NDP NS';
    if (s.indexOf('NDP Neighbor Advertisement') >= 0) return 'NDP NA';
    if ((m = s.match(/^NDP\s+(\S+)/))) return 'NDP ' + m[1];
    // MLD: "MLD Query" / "MLD Report" / "MLD Done"
    if ((m = s.match(/^MLD\s+(\S+)/))) return 'MLD ' + m[1];
    // IS-IS
    if ((m = s.match(/^IS-IS\s+(\S+)/))) return 'IS-IS ' + m[1];
    // RIP: "RIPv2 Response (5 routes)" → "RIP Response"
    if ((m = s.match(/^RIPv\d\s+(\w+)/))) return 'RIP ' + m[1];
    // TACACS+: "TACACS+ Authentication …" → "TACACS+ Auth"
    if (s.indexOf('TACACS+ Authentication') >= 0) return 'TACACS+ Auth';
    if (s.indexOf('TACACS+ Authorization') >= 0) return 'TACACS+ Authz';
    if (s.indexOf('TACACS+ Accounting') >= 0) return 'TACACS+ Acct';
    if ((m = s.match(/^TACACS\+\s+(\S+)/))) return 'TACACS+ ' + m[1];
    // SSH: "SSH banner" or "SSH Key Exchange Init"
    if ((m = s.match(/^SSH\s+(.{1,20})/))) return 'SSH ' + m[1].split(' ')[0];
    // GRE
    if ((m = s.match(/^GRE\s+.\s+(\S+)/))) return 'GRE→' + m[1];
    // EDP
    if (s.indexOf('EDP') === 0) return 'EDP';
    // generic: first two words capped at 22 chars
    var words = s.split(/\s+/);
    var lbl = words.slice(0, 2).join(' ');
    return lbl.length > 22 ? lbl.slice(0, 20) + '\u2026' : lbl;
  }

  // ---- 3c. arrow-label formatter ------------------------------------------
  // Turns a normalised packet into { compact, full, role }:
  //   compact \u2014 short message-type label for the arrow (clipped at render).
  //   full    \u2014 the dissector's full `summary` (+ extra structured detail)
  //             surfaced in the arrow's hover tooltip.
  //   role    \u2014 request | response | info, for the line-style channel.
  // Data source: `summary` (dissector-authored) is primary; structured fields
  // fill the gaps where summary is lossy \u2014 chiefly TCP (flags), ARP (target),
  // DNS (qtype/name), ICMP (type), IGMP (group). We never re-parse raw bytes.
  function clip(s, max) {
    s = String(s == null ? '' : s);
    return s.length > max ? s.slice(0, max - 1) + '\u2026' : s;
  }
  function shortMac(mac) {
    if (!mac) return '';
    var h = mac.split(':'); return h.length >= 6 ? h.slice(-3).join(':') : mac;
  }
  function portPair(p) {
    if (p.sport == null || p.sport === '' || p.dport == null || p.dport === '') return '';
    return '  :' + p.sport + '\u2192:' + p.dport;
  }
  function tcpFlagCombo(flags) {
    // dissector emits pipe-joined names, e.g. "SYN", "SYN|ACK", "PSH|ACK", "NONE"
    if (!flags || flags === 'NONE') return '';
    return flags.replace(/\|/g, '-');
  }

  function packetLabel(p) {
    var proto = p.proto, s = p.summary || '', compact, full = s;
    if (proto === 'TCP') {
      var combo = tcpFlagCombo(p.flags);
      var l7 = p.service && !/^tcp$/i.test(p.service) ? p.service.toUpperCase() : '';
      // segment with no notable flags but a detected L7 \u2192 "TCP [HTTP]"
      compact = 'TCP' + (combo ? ' ' + combo : '') + (l7 && (!combo || combo === 'ACK' || combo === 'PSH-ACK') ? ' [' + l7 + ']' : '');
      // prefer stream-relative Seq/Ack (Wireshark-style) when available
      var extra = [];
      var seqV = (p.tcpSeqRel != null && p.tcpSeqRel !== '') ? p.tcpSeqRel : p.tcpSeq;
      var ackV = (p.tcpAckRel != null && p.tcpAckRel !== '') ? p.tcpAckRel : p.tcpAck;
      if (seqV != null && seqV !== '') extra.push('Seq=' + seqV);
      if (ackV != null && ackV !== '') extra.push('Ack=' + ackV);
      if (p.tcpWin != null && p.tcpWin !== '') extra.push('Win=' + p.tcpWin);
      full = 'TCP ' + (combo || 'data') + portPair(p) +
        (extra.length ? '  ' + extra.join(' ') : '') +
        (p.tcpState ? '  \u00b7 ' + p.tcpState : '') + (l7 ? '  [' + l7 + ']' : '');
    } else if (proto === 'ARP') {
      if (p.gratuitous) compact = 'Gratuitous ARP (' + (p.arpSpa || p.srcIp) + ')';
      else if (/REPLY/i.test(p.arpOp) || (/is at|is-at/i.test(s))) {
        compact = 'ARP Reply (' + (p.arpSpa || p.srcIp) + ' is-at ' + (shortMac(p.srcMac) || '\u2026') + ')';
      } else compact = 'ARP Request (who-has ' + (p.arpTpa || p.dstIp) + ')';
      full = s || compact;
    } else if (proto === 'DNS') {
      var isResp = /^resp/i.test(p.dnsQr) || /Response|NXDOMAIN/i.test(s);
      var qn = p.dnsQuery || '';
      // pull qtype (A/AAAA/PTR/\u2026) and answer/rcode from the summary when present
      var qtype = (s.match(/\b(A|AAAA|PTR|CNAME|MX|NS|SOA|TXT|SRV)\b/) || [])[1] || '';
      if (isResp) {
        var rcode = (s.match(/\b(NXDOMAIN|SERVFAIL|REFUSED)\b/) || [])[1] || '';
        var ans = (s.match(/\u2192\s*([^\s(]+)/) || [])[1] || '';
        compact = 'DNS Response' + (rcode ? ' ' + rcode : (qtype ? ' ' + qtype : '')) +
          (qn ? ' ' + qn : '') + (ans && !rcode ? ' ' + ans : '');
      } else {
        compact = 'DNS Query' + (qtype ? ' ' + qtype : '') + (qn ? ' ' + qn : '');
      }
      full = s || compact;
    } else if (proto === 'IGMP' || proto === 'MLD') {
      compact = p.igmpType ? (proto + ' ' + p.igmpType) : shortLabel(p);
      var grp = s.match(/Group=([\da-fA-F:.]+)/);
      if (grp && compact.indexOf(grp[1]) < 0) compact += ' (' + grp[1] + ')';
      full = s || compact;
    } else if (proto === 'ICMP' || proto === 'ICMPV6') {
      var pfx = proto === 'ICMPV6' ? 'ICMPv6 ' : 'ICMP ';
      compact = p.icmpStr ? (pfx + p.icmpStr) : shortLabel(p);
      full = s || compact;
    } else {
      compact = shortLabel(p);
    }
    if (!full) full = compact;
    // tooltip enrichment: append tshark info column when it adds detail
    if (p.tsharkInfo && full.indexOf(p.tsharkInfo) < 0 && p.tsharkInfo.length > compact.length)
      full = full + '  \u2014 ' + p.tsharkInfo;
    // role: TCP is classified straight from its flags (SYN=req, SYN-ACK=resp,
    // everything mid-stream = info); all other protocols go through the table.
    var role;
    if (proto === 'TCP')
      role = (/syn/i.test(p.flags) && /ack/i.test(p.flags)) ? 'resp' : /syn/i.test(p.flags) ? 'req' : 'info';
    else
      role = classifyRole(compact + ' ' + s);
    return { compact: compact, full: full, role: role };
  }

  // stable grouping token: message type WITHOUT variable values (IPs, ports,
  // macs, seq numbers) so "ARP Request (who-has 10.0.0.5)" and a request to a
  // different target still collapse into one "ARP Request \u00d7N" bucket.
  function subtypeSig(p) {
    return packetLabel(p).compact
      .replace(/\([^)]*\)/g, '')                 // drop parenthetical detail
      .replace(/\b[\da-fA-F.:]{4,}\b/g, '')      // drop IP/MAC/hex tokens
      .replace(/[=:]\S+/g, '')                   // drop key=value tails
      .replace(/\s+/g, ' ').trim() || p.proto;
  }

  // ---- 3d. request / response / info classification (line-style channel) ---
  // Single ordered lookup table \u2014 first match wins. Extend by adding a row.
  // Order matters: response patterns are checked before request ones so that
  // "SYN-ACK" and "Access-Reject" don't get caught by "SYN"/"Request".
  var FLOW_ROLE = [
    [/syn[-\s|]?ack/i,                                                                      'resp'],
    [/repl(y|ies)|response|\boffer\b|\back\b|\bnak\b|is[-\s]?at|success|failure|accept\b|reject|challenge|server\s?hello|\bLSU\b|\bLSAck\b|GetResponse|Echo\s?Reply|Neighbor\s?Advert|Router\s?Advert|^HTTP\s+[2345]\d\d\b|Not\s?Found|Bad\s?Request|Unauthorized|Forbidden|Internal\s?Server/i, 'resp'],
    [/request\b|quer(y|ies)|discover|solicit|who-has|\bsyn\b|client\s?hello|^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b|^HTTP\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b|invite|register|GetRequest|GetNext|SetRequest|Echo\s?Request|\bLSR\b/i, 'req'],
    [/.*/,                                                                                  'info']
  ];
  // Classify the message role for the line-style channel. IPv4/MAC literals are
  // stripped first so octets like ".254" or a group "239.x" can't masquerade as
  // an HTTP status code or other value inside the pattern match.
  function classifyRole(text) {
    text = (text || '')
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, ' ')            // IPv4
      .replace(/\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b/gi, ' ')    // MAC
      .replace(/=\S+/g, ' ');                                 // key=value tails
    for (var i = 0; i < FLOW_ROLE.length; i++) if (FLOW_ROLE[i][0].test(text)) return FLOW_ROLE[i][1];
    return 'info';
  }

  // ---- 4. rendering --------------------------------------------------------
  var state = { idMode: 'smart', group: true, collapse: true, proto: 'ALL', host: 'ALL',
                compact: true, expandAll: false, expanded: {}, scrollTo: null, zoom: 1,
                timeWin: '' };   // '' = all time; else "startSec:endSec"
  var _rendering = false; // guard: prevent MutationObserver from re-mounting during render

  // arrowhead: filled triangle for unicast, open chevron for broadcast/multicast
  // (the destination-scope channel, freed up now that dash-style carries role).
  function headHtml(rtl, left, right, col, hollow) {
    if (hollow) {
      return rtl
        ? '<div class="fr-head-chev" style="left:' + left + '%;transform:translateY(-50%) rotate(-135deg);border-top:2px solid ' + col + ';border-right:2px solid ' + col + '"></div>'
        : '<div class="fr-head-chev" style="left:' + right + '%;transform:translate(-7px,-50%) rotate(45deg);border-top:2px solid ' + col + ';border-right:2px solid ' + col + '"></div>';
    }
    return rtl
      ? '<div class="fr-head-tri" style="left:' + left + '%;border-right:7px solid ' + col + '"></div>'
      : '<div class="fr-head-tri" style="left:' + right + '%;transform:translate(-7px,-50%);border-left:7px solid ' + col + '"></div>';
  }

  function arrowCell(rowObj, host) {
    var p = rowObj.p, n = host.order.length;
    var a = host.order.indexOf(p.srcK), b = host.order.indexOf(p.dstK);
    if (a < 0) a = 0; if (b < 0) b = a;
    var col = rowObj.color;
    // label + full tooltip + request/response/info role, all from the formatter
    var lbl = packetLabel(p);
    var labelHtml = esc(clip(lbl.compact, 30)) + (rowObj.sub ? ' \u00b7 ' + esc(rowObj.sub) : '');
    var tip = esc(lbl.full);
    var roleCls = ' role-' + lbl.role;
    // column centres come from the weighted-fraction map so arrows stay aligned
    // even when idle columns are collapsed to thin strips (variable width).
    var frac = host.frac;
    function cx(idx, key) { return (frac && frac[key] != null) ? frac[key] : (idx + 0.5) / n * 100; }
    if (p.gratuitous || a === b) {
      var x = cx(a, p.srcK);
      return '<div class="fr-arrowcell' + roleCls + '" title="' + tip + '" data-pkt-id="' + esc(p.id) + '" style="color:' + col + '">' +
        '<div class="fr-selfloop" style="left:calc(' + x + '% - 2px)"></div>' +
        '<div class="fr-self-lab" style="left:calc(' + x + '% + 26px);color:' + col + '">' + labelHtml + '</div>' +
        '<div class="fr-self-sz" style="left:calc(' + x + '% + 26px)">' + p.len + ' B \u21ba</div></div>';
    }
    var x1 = cx(a, p.srcK), x2 = cx(b, p.dstK);
    var left = Math.min(x1, x2), right = Math.max(x1, x2), rtl = x2 < x1;
    var hollow = p.dstBroadcast || p.dstMulticast;
    var mid = (left + right) / 2;
    return '<div class="fr-arrowcell' + roleCls + '" title="' + tip + '" data-pkt-id="' + esc(p.id) + '" style="color:' + col + '">' +
      '<div class="fr-stem" style="left:' + left + '%;width:' + (right - left) + '%;background:' + col + ';color:' + col + '"></div>' +
      headHtml(rtl, left, right, col, hollow) +
      '<div class="fr-lab" style="left:' + mid + '%;color:' + col + '">' + labelHtml + '</div>' +
      '<div class="fr-sz" style="left:' + mid + '%">' + p.len + ' B ' + (rtl ? '\u2190' : '\u2192') + '</div></div>';
  }

  function rowHtml(rowObj, host, stageColor) {
    var p = rowObj.p;
    var delta = (p.delta != null) ? '<span class="fr-delta">+' + p.delta.toFixed(1) + 'ms</span>' : '';
    var stage = rowObj.stage != null
      ? '<span class="fr-stage" style="background:' + (stageColor || rowObj.color) + '">' + esc(rowObj.stage) + '</span>' : '';
    var tsTip = 'Wall clock ' + fmtWall(p.ts) + ' · epoch ' + p.ts.toFixed(3) + 's';
    return '<div class="fr-row" data-proto="' + esc(p.proto) + '" data-pkt-id="' + esc(p.id) + '">' +
      '<div class="fr-gutter"><span class="fr-ts" title="' + esc(tsTip) + '">' + p.rel.toFixed(3) + 's</span>' + delta + stage + '</div>' +
      arrowCell(rowObj, host) + '</div>';
  }


  function render(root, P, host, items) {
    _rendering = true;

    // ---- lifeline set: host filter narrows to relevant columns --------------
    var visibleOrder = host.order;
    if (state.host !== 'ALL') {
      var hostSet = {};
      hostSet[state.host] = 1;
      items.forEach(function (item) {
        var rows = item.type === 'row' ? [item] : item.rows;
        rows.forEach(function (r) {
          if (r.p.srcK === state.host || r.p.dstK === state.host) {
            hostSet[r.p.srcK] = 1;
            hostSet[r.p.dstK] = 1;
          }
        });
      });
      visibleOrder = host.order.filter(function (k) { return hostSet[k]; });
    }

    // filter by protocol
    var protos = {};
    P.forEach(function (p) { protos[p.proto] = 1; });
    var protoOpts = ['ALL'].concat(Object.keys(protos).sort());

    // ---- time buckets for the Time window filter -----------------------------
    // Large captures are easier to read a slice at a time than all at once, so
    // the capture span is divided into "nice" buckets the user can jump between.
    // Counts come from every packet, so the dropdown also doubles as a coarse
    // activity histogram. Times are capture-relative (see normalise()).
    var _relMax = 0;
    P.forEach(function (p) { if (p.rel > _relMax) _relMax = p.rel; });
    var _NICE = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200];
    var _step = _NICE[_NICE.length - 1];
    for (var _si = 0; _si < _NICE.length; _si++) {
      if (_NICE[_si] >= (_relMax || 1) / 8) { _step = _NICE[_si]; break; }
    }
    var _nBuckets = Math.max(1, Math.ceil(((_relMax || 0) + 1e-6) / _step));
    var _bkCount = [];
    for (var _bi = 0; _bi < _nBuckets; _bi++) _bkCount.push(0);
    P.forEach(function (p) {
      var b = Math.floor(p.rel / _step);
      if (b < 0) b = 0; if (b >= _nBuckets) b = _nBuckets - 1;
      _bkCount[b]++;
    });

    function visible(item) {
      function matchProto(item) {
        if (state.proto === 'ALL') return true;
        if (item.type === 'row') return item.p.proto === state.proto;
        if (item.type === 'group') return item.proto === state.proto;
        if (item.type === 'txn') return item.proto === state.proto || item.rows.some(function (r) { return r.p.proto === state.proto; });
        return true;
      }
      function matchHost(item) {
        if (state.host === 'ALL') return true;
        var rows = item.type === 'row' ? [item] : item.rows;
        return rows.some(function (r) { return r.p.srcK === state.host || r.p.dstK === state.host; });
      }
      // state.timeWin is "start:end" in capture-relative seconds ('' = all time).
      function matchTime(item) {
        if (!state.timeWin) return true;
        var pr = String(state.timeWin).split(':');
        var s = parseFloat(pr[0]), e = parseFloat(pr[1]);
        if (isNaN(s) || isNaN(e)) return true;
        var rows = item.type === 'row' ? [item] : item.rows;
        return rows.some(function (r) { return r.p.rel >= s && r.p.rel < e; });
      }
      return matchProto(item) && matchHost(item) && matchTime(item);
    }
    // A sequence diagram is a summary view (host/proto filters, Collapse
    // repeats, Group transactions, idle-collapse all narrow it). Drawing tens of
    // thousands of rows is both unreadable and what made large captures hang, so
    // the default render is bounded. Nothing is lost: every packet is still in
    // Packet Summary, every flow is reachable by filtering or "Render all".
    var _shownAll = items.filter(visible);
    var FLOW_CAP = 500;
    var _capped = !state.renderAll && _shownAll.length > FLOW_CAP;
    var shownItems = _capped ? _shownAll.slice(0, FLOW_CAP) : _shownAll;

    // ---- idle detection ------------------------------------------------------
    // A column is "idle" when it carries no flow in the current (filtered) view,
    // or its total endpoint-touches fall below IDLE_MIN_PKTS. Idle columns are
    // NOT hidden — they collapse to a thin, clickable strip. Manually-expanded
    // columns, the selected host, and the expand-all toggle always stay full.
    var visCount = {};
    shownItems.forEach(function (item) {
      var rows = item.type === 'row' ? [item] : item.rows;
      rows.forEach(function (r) {
        visCount[r.p.srcK] = (visCount[r.p.srcK] || 0) + 1;
        visCount[r.p.dstK] = (visCount[r.p.dstK] || 0) + 1;
      });
    });
    var idleSet = {};
    if (!state.expandAll) {
      visibleOrder.forEach(function (k) {
        if (state.expanded[k] || k === state.host) return;
        if ((visCount[k] || 0) === 0 || (host.map[k].count || 0) < IDLE_MIN_PKTS) idleSet[k] = 1;
      });
      // cap full-width columns: demote the least-busy actives beyond the cap
      var activeKeys = visibleOrder.filter(function (k) { return !idleSet[k]; });
      if (activeKeys.length > MAX_ACTIVE_COLS) {
        activeKeys.slice().sort(function (a, b) { return (visCount[a] || 0) - (visCount[b] || 0); })
          .slice(0, activeKeys.length - MAX_ACTIVE_COLS)
          .forEach(function (k) { if (!state.expanded[k] && k !== state.host) idleSet[k] = 1; });
      }
    }
    var idleCount = 0; visibleOrder.forEach(function (k) { if (idleSet[k]) idleCount++; });

    // ---- weighted widths + centre fractions (keep arrows aligned) -----------
    var weights = visibleOrder.map(function (k) { return idleSet[k] ? IDLE_WEIGHT : ACTIVE_WEIGHT; });
    var totalW = weights.reduce(function (a, b) { return a + b; }, 0) || 1;
    var frac = {}, cum = 0;
    visibleOrder.forEach(function (k, i) { frac[k] = (cum + weights[i] / 2) / totalW * 100; cum += weights[i]; });
    var gridTemplate = '150px ' + weights.map(function (w) { return 'minmax(0,' + w + 'fr)'; }).join(' ');
    // Horizontal zoom: state.zoom scales the per-weight px, i.e. the min-width
    // floor that forces the scroll. Zoom out → floor shrinks → columns pack in
    // and more (or all) hosts fit; zoom in → wider, more readable columns. The
    // fr template + arrow %s are width-independent, so alignment is preserved.
    var gridMinW = Math.round(150 + COL_UNIT_PX * state.zoom * totalW);
    state._fitTotalW = totalW;   // stash for the "Fit" action
    // min-width alone only bites once the content is wider than the scroll box,
    // so on small captures (few hosts) the floor stayed under the panel width
    // and zoom did nothing on screen. Drive the width directly from the zoom:
    // 100% == exactly the scroll box, >100% scrolls, <100% genuinely shrinks
    // the columns (leaving space to the right) so zooming out keeps responding
    // all the way to ZOOM_MIN instead of stalling once the floor stops binding.
    var gridW = Math.round(state.zoom * 100);

    var n = visibleOrder.length;
    var viewHost = { map: host.map, order: visibleOrder, frac: frac };

    // Header: type icon + name, with the MAC/IP always shown beneath for busy
    // (full) columns — click the header to expand it to the untruncated address.
    var lifehead = '<div class="fr-lh-g"></div>' + visibleOrder.map(function (k) {
      var h = host.map[k], lab = hostLabel(h, state.idMode);
      var nt = nodeType(h);
      var roleTxt = h.bcast ? 'broadcast' : h.mcast ? 'multicast' : roleLabel(h) || h.role;
      var addr = lab.sub || '';
      var tip = (lab.top || '') + (roleTxt ? ' — ' + roleTxt : '') + (addr ? ' (' + addr + ')' : '');
      if (idleSet[k]) {
        // idle strip: render the type glyph (not a bare dot) so shape carries
        // identity at the most compressed column width.
        return '<div class="fr-lh idle" data-key="' + esc(k) + '" data-type="' + esc(nt) +
          '" title="' + esc(tip + ' · click to expand') + '">' + iconSvg(nt, 11) + '</div>';
      }
      var detail = addr ? (esc(addr) + (roleTxt ? ' · ' + esc(roleTxt) : ''))
                        : (roleTxt ? esc(roleTxt) : '—');
      return '<div class="fr-lh" data-key="' + esc(k) + '" data-type="' + esc(nt) + '" title="' + esc(tip) + '">' +
        '<div class="fr-name">' + iconSvg(nt) + '<span class="fr-nm">' + esc(lab.top) + '</span></div>' +
        '<div class="fr-lh-detail">' + detail + '</div></div>';
    }).join('');

    var lanes = visibleOrder.map(function (k) {
      var cls = nodeType(host.map[k]);
      return '<div class="fr-lane' + (idleSet[k] ? ' idle' : '') + '" data-type="' + esc(cls) +
        '" style="left:calc(150px + (100% - 150px) * ' + (frac[k] / 100) + ')"></div>';
    }).join('');

    // ---- overview minimap: activity density per host (ALL hosts) ------------
    var maxCnt = 0; host.order.forEach(function (k) { maxCnt = Math.max(maxCnt, host.map[k].count || 0); });
    var lg = Math.log(1 + (maxCnt || 1));
    var mini = host.order.map(function (k) {
      var h = host.map[k], c = h.count || 0;
      var hpct = c ? Math.max(10, Math.round(Math.log(1 + c) / lg * 100)) : 6;
      var nm = hostLabel(h, state.idMode).top;
      return '<div class="fr-mini-cell' + (idleSet[k] ? ' idle' : '') + (k === state.host ? ' sel' : '') +
        '" data-key="' + esc(k) + '" data-type="' + esc(nodeType(h)) +
        '" title="' + esc(nm + ' · ' + c + ' pkts' + (idleSet[k] ? ' (collapsed)' : '')) +
        '"><span class="fr-mini-bar" style="height:' + hpct + '%"></span></div>';
    }).join('');

    var body = shownItems.map(function (item, ti) {
      if (item.type === 'txn' && state.group) {
        return '<div class="fr-txn" data-txn="' + ti + '">' +
          '<div class="fr-txn-band" style="background:' + item.color + '"></div>' +
          '<div class="fr-txn-head" style="grid-template-columns:150px 1fr"><div></div>' +
          '<div class="fr-lbl" style="color:' + item.color + '"><b>' + esc(item.label) + '</b>' +
          '<span class="fr-chip">' + esc(item.chip) + '</span>' +
          '<span class="fr-count">' + item.rows.length + ' stages</span>' +
          '<span class="fr-status" style="color:' + (item.complete ? 'var(--ok,#22b8a6)' : 'var(--warn,#e0a020)') + '">' +
          (item.complete ? '\u2713 complete' : 'incomplete') + '</span></div></div>' +
          '<div>' +
          item.rows.map(function (r) { return rowHtml(r, viewHost, item.color); }).join('') + '</div></div>';
      }
      if (item.type === 'group' && state.collapse) {
        // Keep the left TIME column aligned with normal rows: show the group's
        // start time in the gutter (the start\u2013end range stays on the right).
        var gp = item.rows[0].p;
        var gGutter = '<div class="fr-gutter"><span class="fr-ts" title="' +
          esc('Group start \u00b7 Wall clock ' + fmtWall(gp.ts) + ' \u00b7 epoch ' + gp.ts.toFixed(3) + 's') +
          '">' + gp.rel.toFixed(3) + 's</span></div>';
        return '<div class="fr-group" data-group="' + ti + '" style="grid-template-columns:150px 1fr">' + gGutter +
          '<div class="fr-gbody" style="color:' + item.color + '"><span class="fr-twirl">\u25b8</span>' +
          '<span class="fr-gname">' + esc(item.name) + '</span><span class="fr-gn">\u00d7' + item.count + '</span>' +
          '<span class="fr-gspan">' + esc(item.span) + '</span></div></div>' +
          // Children are built lazily on first expand (see the .fr-group click
          // handler). Rendering every collapsed group's rows up front put ~one
          // DOM node per packet on the page, which is what made large captures
          // fail to scroll. The header still shows the ×count so nothing is lost.
          '<div class="fr-children" data-children="' + ti + '"></div>';
      }
      // expanded txn/group or plain row
      var rows = item.type === 'row' ? [item] : item.rows;
      return '<div>' +
        rows.map(function (r) { return rowHtml(r, viewHost, item.color); }).join('') + '</div>';
    }).join('') || '<div class="fr-empty">No flows match this filter.</div>';

    var idleNote = idleCount
      ? ' \u00b7 <span class="fr-parked">' + idleCount + ' idle column' + (idleCount > 1 ? 's' : '') + ' collapsed</span>'
      : '';
    root.innerHTML =
      '<div class="fr-panel' + (state.compact ? ' fr-compact' : '') + '">' +
        '<div class="fr-head">' +
          '<span class="fr-title">\u21c4 Flow Sequence Diagram</span>' +
          '<span class="fr-meta">' + items.length + ' flows \u00b7 ' + P.length + ' packets \u00b7 ' + n + ' hosts' + idleNote +
            (P.offClock ? ' \u00b7 <span style="color:var(--warn,#e0a020)" title="These packets carry a different clock base (e.g. device uptime vs wall-clock epoch) and are shown at capture start.">\u26a0 ' + P.offClock + ' off-clock ts</span>' : '') +
            (_capped ? ' \u00b7 <span style="color:var(--warn,#e0a020)">showing first ' + FLOW_CAP + ' of ' + _shownAll.length +
              ' flows \u2014 narrow with the host/protocol filter, or </span>' +
              '<button id="fr-render-all" style="background:none;border:1px solid var(--border,#333);color:var(--acc,#7c5cfc);border-radius:4px;padding:0 7px;font:inherit;font-size:11px;cursor:pointer">Render all (slow)</button>' : '') +
          '</span>' +
          '<span class="fr-spacer"></span>' +
          '<span class="fr-ctl-label">IDENTIFY BY</span>' +
          '<div class="fr-seg" id="fr-idseg">' +
            '<button data-mode="smart"' + (state.idMode === 'smart' ? ' class="on"' : '') + '>Name</button>' +
            '<button data-mode="ip"' + (state.idMode === 'ip' ? ' class="on"' : '') + '>IP</button>' +
            '<button data-mode="mac"' + (state.idMode === 'mac' ? ' class="on"' : '') + '>MAC</button>' +
          '</div>' +
          '<select class="fr-select" id="fr-proto">' + protoOpts.map(function (o) {
            return '<option' + (o === state.proto ? ' selected' : '') + '>' + esc(o) + '</option>';
          }).join('') + '</select>' +
          '<select class="fr-select" id="fr-host">' + ['ALL'].concat(host.order).map(function (k) {
            var label = k === 'ALL' ? 'All hosts' : (function () { var h = host.map[k]; var hl = hostLabel(h, state.idMode); return hl.top; })();
            return '<option value="' + esc(k) + '"' + (k === state.host ? ' selected' : '') + '>' + esc(label) + '</option>';
          }).join('') + '</select>' +
          // Time window: jump through a big capture a slice at a time. Composes
          // with the host/protocol filters and the render cap.
          '<select class="fr-select" id="fr-time" title="Show only flows in a time window (seconds since capture start)">' +
            '<option value=""' + (!state.timeWin ? ' selected' : '') + '>All time (' + P.length + ')</option>' +
            (function () {
              var o = '';
              for (var b = 0; b < _nBuckets; b++) {
                if (!_bkCount[b]) continue;                 // skip empty windows
                var s = b * _step, e = (b + 1) * _step;
                var v = s + ':' + e;
                var dp = _step < 1 ? 2 : 0;
                o += '<option value="' + v + '"' + (state.timeWin === v ? ' selected' : '') + '>' +
                     s.toFixed(dp) + '–' + e.toFixed(dp) + 's (' + _bkCount[b] + ')</option>';
              }
              return o;
            })() +
          '</select>' +
        '</div>' +
        '<div id="fr-row2" style="display:flex;justify-content:flex-end;align-items:center;gap:8px;padding:2px 16px 10px;border-bottom:1px solid var(--border,#262633)">' +
          '<button class="fr-toggle' + (state.collapse ? ' on' : '') + '" id="fr-col">Collapse repeats</button>' +
          '<button class="fr-toggle' + (state.group ? ' on' : '') + '" id="fr-grp">Group transactions</button>' +
          '<button class="fr-toggle' + (state.compact ? ' on' : '') + '" id="fr-compact">Compact</button>' +
          ((idleCount || state.expandAll)
            ? '<button class="fr-toggle' + (state.expandAll ? ' on' : '') + '" id="fr-idle" title="Expand every collapsed idle column">' +
                (state.expandAll ? 'Collapse idle' : 'Expand idle (' + idleCount + ')') + '</button>'
            : '') +
          '<span class="fr-spacer"></span>' +
          '<div class="fr-zoom" role="group" aria-label="Zoom flow diagram">' +
            '<button id="fr-zoom-out" title="Zoom out — fit more hosts" aria-label="Zoom out">−</button>' +
            '<button id="fr-zoom-pct" title="Reset to 100%" aria-label="Current zoom, click to reset">' + Math.round(state.zoom * 100) + '%</button>' +
            '<button id="fr-zoom-in" title="Zoom in" aria-label="Zoom in">+</button>' +
            '<button id="fr-zoom-fit" title="Zoom to fit all hosts across the width">Fit</button>' +
          '</div>' +
          '<span class="fr-zoom-hint" title="Hold Ctrl (or ⌘) and scroll to zoom">⌘/Ctrl + scroll to zoom</span>' +
        '</div>' +
        '<div class="fr-mini-wrap" title="Activity per host — click a cell to jump to that column">' +
          '<span class="fr-mini-lbl">ALL HOSTS</span>' +
          '<div class="fr-mini">' + mini + '</div>' +
        '</div>' +
        '<div class="fr-scroll"><div class="fr-grid" style="min-width:' + gridMinW + 'px;width:' + gridW + '%">' +
          '<div class="fr-lifehead" style="grid-template-columns:' + gridTemplate + '">' + lifehead + '</div>' +
          '<div class="fr-rows" style="position:relative">' +
            '<div class="fr-lanes">' + lanes + '</div>' +
            '<div style="position:relative;z-index:2">' + body + '</div>' +
          '</div>' +
        '</div></div>' +
        '<div class="fr-legend">' +
          '<div class="fr-legend-row">' +
            '<span class="fr-legend-cap">Nodes</span>' +
            NODE_LEGEND.map(function (d) {
              return '<span class="fr-lg-node" data-type="' + d[0] + '">' +
                iconSvg(d[0], 13) + esc(d[1]) + '</span>';
            }).join('') +
          '</div>' +
          '<div class="fr-legend-row">' +
            '<span class="fr-legend-cap">Protocols</span>' +
            PROTO_LEGEND.map(function (d) {
              return '<span class="fr-lg-proto"><i class="fr-dot" style="background:' + d[1] + '"></i>' + esc(d[0]) + '</span>';
            }).join('') +
            '<span class="fr-lg-proto"><i class="fr-dash"></i>dashed = broadcast / multicast</span>' +
          '</div>' +
        '</div>' +
      '</div>';

    wire(root, P, host, items);
    _rendering = false;
    hideEngineFlowElements();
  }

  function wire(root, P, host, items) {
    var idseg = root.querySelector('#fr-idseg');
    if (idseg) idseg.addEventListener('click', function (e) {
      if (e.target.tagName !== 'BUTTON') return;
      state.idMode = e.target.getAttribute('data-mode');
      render(root, P, host, items);
    });
    var sel = root.querySelector('#fr-proto');
    if (sel) sel.addEventListener('change', function () { state.proto = sel.value; render(root, P, host, items); });
    var hsel = root.querySelector('#fr-host');
    if (hsel) hsel.addEventListener('change', function () { state.host = hsel.value; render(root, P, host, items); });
    var tsel = root.querySelector('#fr-time');
    if (tsel) tsel.addEventListener('change', function () { state.timeWin = tsel.value; render(root, P, host, items); });
    // "Render all (slow)" escape hatch — draw every flow despite the cost.
    var _renderAll = root.querySelector('#fr-render-all');
    if (_renderAll) _renderAll.addEventListener('click', function (e) {
      e.stopPropagation();
      state.renderAll = true;
      render(root, P, host, items);
    });
    var g = root.querySelector('#fr-grp');
    if (g) g.addEventListener('click', function () { state.group = !state.group; render(root, P, host, items); });
    var c = root.querySelector('#fr-col');
    if (c) c.addEventListener('click', function () { state.collapse = !state.collapse; render(root, P, host, items); });
    var cmp = root.querySelector('#fr-compact');
    if (cmp) cmp.addEventListener('click', function () { state.compact = !state.compact; render(root, P, host, items); });
    var idl = root.querySelector('#fr-idle');
    if (idl) idl.addEventListener('click', function () {
      state.expandAll = !state.expandAll;
      if (!state.expandAll) state.expanded = {};   // reset manual expands when re-collapsing
      render(root, P, host, items);
    });

    // arrow / row click → open the engine's packet-detail panel (selPkt). The
    // subtype label is display-only; this preserves the row→detail binding.
    // Delegated on root (bound once) so it also covers rows built lazily when a
    // group is expanded, and avoids one listener per row on large captures.
    if (!root._frRowClickBound) {
      root._frRowClickBound = true;
      root.addEventListener('click', function (ev) {
        var t = ev.target;
        var row = (t && t.closest) ? t.closest('.fr-row[data-pkt-id]') : null;
        if (!row || !root.contains(row)) return;
        var id = row.getAttribute('data-pkt-id');
        if (id != null && id !== '' && typeof window.selPkt === 'function') {
          try { window.selPkt(isNaN(id) ? id : +id); } catch (e) {}
        }
      });
    }

    // ---- zoom: buttons + Fit + Ctrl/⌘-wheel ---------------------------------
    // Re-render at the new zoom, keeping the content point under `anchorClientX`
    // (cursor, or viewport centre for buttons) fixed so zooming feels anchored.
    function clampZoom(z) { return Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, z)); }
    // minFloor lets "Fit" go below the interactive ZOOM_MIN so every host can
    // fit however many there are (tiny columns are fine — the type icons were
    // built to stay legible under compression).
    function applyZoom(nextZoom, anchorClientX, minFloor) {
      nextZoom = Math.max(minFloor == null ? ZOOM_MIN : minFloor, Math.min(ZOOM_MAX, nextZoom));
      if (nextZoom === state.zoom) return;
      var sc = root.querySelector('.fr-scroll');
      var frac = 0.5, anchorX = 0;
      if (sc) {
        var rect = sc.getBoundingClientRect();
        anchorX = (anchorClientX == null ? rect.width / 2 : anchorClientX - rect.left);
        anchorX = Math.max(0, Math.min(rect.width, anchorX));
        var sw = sc.scrollWidth || 1;
        frac = (sc.scrollLeft + anchorX) / sw;         // content fraction under anchor
      }
      state.zoom = nextZoom;
      render(root, P, host, items);
      var sc2 = root.querySelector('.fr-scroll');
      if (sc2) sc2.scrollLeft = Math.max(0, frac * sc2.scrollWidth - anchorX);
    }
    function fitZoom() {
      var sc = root.querySelector('.fr-scroll');
      if (!sc) return;
      var avail = sc.clientWidth - 150 - 6;            // minus fixed gutter + slack
      var totalW = state._fitTotalW || 1;
      // "Fit" means fill the scroll box exactly — never overflow it. Width is
      // zoom-driven now, so zoom 1 already spans the full width; only the
      // min-width floor can still force overflow, and that needs zoom < 1 to
      // clear. Capping at 1 is what stops Fit from zooming *in*: the old
      // formula solved gridMinW == clientWidth, which on small captures asked
      // for 4.7x, clamped to ZOOM_MAX, and pushed the diagram off-screen.
      // bypass ZOOM_MIN so Fit always fits, no matter the host count
      applyZoom(Math.min(1, avail / (COL_UNIT_PX * totalW)), null, 0.02);
    }
    var zi = root.querySelector('#fr-zoom-in');
    if (zi) zi.addEventListener('click', function () { applyZoom(state.zoom * ZOOM_STEP, null); });
    var zo = root.querySelector('#fr-zoom-out');
    if (zo) zo.addEventListener('click', function () { applyZoom(state.zoom / ZOOM_STEP, null); });
    var zp = root.querySelector('#fr-zoom-pct');
    if (zp) zp.addEventListener('click', function () { applyZoom(1, null); });
    var zf = root.querySelector('#fr-zoom-fit');
    if (zf) zf.addEventListener('click', fitZoom);
    // Ctrl/⌘ + wheel (and trackpad pinch) → zoom. Events fire fast, so coalesce
    // to one render per frame; smooth exponential factor from the wheel delta.
    var scroller = root.querySelector('.fr-scroll');
    var wPending = null, wRAF = 0, wAnchor = 0;
    if (scroller) scroller.addEventListener('wheel', function (e) {
      if (!(e.ctrlKey || e.metaKey)) return;           // plain wheel = normal scroll
      e.preventDefault();
      // normalise delta across deltaMode (Firefox reports lines, not pixels)
      var dy = e.deltaY * (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? (scroller.clientHeight || 400) : 1);
      var base = wPending == null ? state.zoom : wPending;
      wPending = clampZoom(base * Math.exp(-dy * 0.002));
      wAnchor = e.clientX;
      if (!wRAF) wRAF = requestAnimationFrame(function () {
        wRAF = 0; var z = wPending; wPending = null;
        applyZoom(z, wAnchor);
      });
    }, { passive: false });

    // headers: idle strip → expand its column; full header → reveal MAC/IP line
    root.querySelectorAll('.fr-lh[data-key]').forEach(function (lh) {
      lh.addEventListener('click', function () {
        var k = lh.getAttribute('data-key');
        if (lh.classList.contains('idle')) {
          state.expanded[k] = 1;
          render(root, P, host, items);
        } else {
          lh.classList.toggle('open');   // in-place reveal, no re-render
        }
      });
    });

    // minimap: click a host cell → expand that column and scroll it into view
    root.querySelectorAll('.fr-mini-cell').forEach(function (cell) {
      cell.addEventListener('click', function () {
        var k = cell.getAttribute('data-key');
        state.expanded[k] = 1;
        state.scrollTo = k;
        render(root, P, host, items);
      });
    });

    // honour a pending scroll-to request from the minimap
    if (state.scrollTo) {
      var tgt = root.querySelector('.fr-lh[data-key="' + (window.CSS && CSS.escape ? CSS.escape(state.scrollTo) : state.scrollTo) + '"]');
      state.scrollTo = null;
      if (tgt) {
        try { tgt.scrollIntoView({ inline: 'center', block: 'nearest' }); } catch (e) { tgt.scrollIntoView(); }
        tgt.classList.add('fr-flash');
        setTimeout(function () { tgt.classList.remove('fr-flash'); }, 1200);
      }
    }

    root.querySelectorAll('.fr-group').forEach(function (gr) {
      gr.addEventListener('click', function () {
        var t = gr.getAttribute('data-group');
        var ch = root.querySelector('[data-children="' + t + '"]');
        // Build this group's rows the first time it is opened (lazy render).
        if (ch && !ch.getAttribute('data-built')) {
          var it = shownItems[+t];
          if (it && it.rows) {
            ch.innerHTML = it.rows.map(function (r) { return rowHtml(r, viewHost); }).join('');
          }
          ch.setAttribute('data-built', '1');
        }
        gr.classList.toggle('open');
        if (ch) ch.classList.toggle('open');
      });
    });
    root.querySelectorAll('.fr-txn').forEach(function (t) {
      t.addEventListener('mouseenter', function () {
        root.querySelectorAll('.fr-row').forEach(function (r) { if (!t.contains(r)) r.classList.add('fr-dim'); });
      });
      t.addEventListener('mouseleave', function () {
        root.querySelectorAll('.fr-dim').forEach(function (r) { r.classList.remove('fr-dim'); });
      });
    });
  }

  // ---- 5. mount + observe --------------------------------------------------
  function isVisible(el) {
    while (el && el !== document.body) {
      if (window.getComputedStyle(el).display === 'none') return false;
      el = el.parentElement;
    }
    return true;
  }

  function isFlowPanelActive() {
    var flowView = document.getElementById('view-flowproto');
    if (!flowView || !flowView.classList.contains('on')) return false;
    var flowPanel = document.getElementById('fp-panel-flows');
    if (!flowPanel || !flowPanel.classList.contains('active')) return false;
    return true;
  }

  function findEngineFlowElements() {
    var results = [];
    var nodes = document.querySelectorAll('div,section');
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      if (el.id === 'fr-root' || el.closest('#fr-root')) continue;
      var txt = (el.textContent || '');
      if (/FLOW\s+SEQUENCE\s+DIAGRAM/i.test(txt) && txt.length < 4000) {
        var candidate = el.closest('#fp-panel-flows') || el.closest('[id*="flow"],[class*="flow"]') || el.parentElement || el;
        if (candidate.id === 'view-flowproto' || candidate.id === 'ptab-bar') continue;
        if (candidate.id !== 'fr-root' && !candidate.closest('#fr-root')) {
          results.push(candidate);
        }
      }
    }
    return results;
  }

  function hideEngineFlowElements() {
    var els = findEngineFlowElements();
    for (var i = 0; i < els.length; i++) {
      els[i].style.display = 'none';
      els[i].setAttribute('data-fr-original', '1');
    }
    document.querySelectorAll('[data-fr-original="1"]').forEach(function (el) {
      if (el.style.display !== 'none') el.style.display = 'none';
    });
    return els;
  }

  function findMount() {
    if (!isFlowPanelActive()) return null;
    if (FR_MOUNT_SELECTOR) {
      var explicit = document.querySelector(FR_MOUNT_SELECTOR);
      if (explicit) return explicit;
    }
    // check previously-hidden engine elements first (they get display:none on first mount)
    var prev = document.querySelectorAll('[data-fr-original="1"]');
    for (var i = 0; i < prev.length; i++) {
      if (prev[i].id !== 'fr-root' && !prev[i].closest('#fr-root')) return prev[i];
    }
    var els = findEngineFlowElements();
    for (var i = 0; i < els.length; i++) {
      return els[i]; // return first match regardless of visibility
    }
    // fallback: mount inside the flow panel itself
    var panel = document.getElementById('fp-panel-flows');
    if (panel) return panel;
    return null;
  }

  function mount() {
    if (!isFlowPanelActive()) {
      var existing = document.getElementById('fr-root');
      if (existing) existing.parentNode.removeChild(existing);
      return;
    }
    // --- TEMP instrumentation (remove after diagnosing 20k slowness) ---------
    window._frMountCount = (window._frMountCount || 0) + 1;
    var _frNow = (window.performance && performance.now) ? function () { return performance.now(); } : function () { return Date.now(); };
    var _t0 = _frNow();
    var P = normalise(pkts());
    var _tNorm = _frNow();
    var root = document.getElementById('fr-root');
    if (root && !isVisible(root)) {
      root.parentNode.removeChild(root);
      root = null;
    }
    if (!root) {
      root = document.createElement('div');
      root.id = 'fr-root';
      var target = findMount();
      if (!target || target.id === 'view-flowproto') {
        return;
      }
      target.parentNode.insertBefore(root, target);
      target.style.display = 'none';
      target.setAttribute('data-fr-original', '1');
    }
    hideEngineFlowElements();
    var _tHide = _frNow();
    if (!P.length) { root.innerHTML = '<div class="fr-panel"><div class="fr-empty">No packets available for the flow diagram.</div></div>'; return; }
    var host = buildHosts(P);
    // Number LLDP-discovered switches that have no real sysName
    var swNum = 0;
    host.order.forEach(function (k) {
      var h = host.map[k];
      if (h.role === 'switch' && !h.sysName && !h.bcast && !h.mcast) {
        swNum++;
        h.switchNum = swNum;
      }
    });
    var _tHosts = _frNow();
    var items = buildItems(P);
    var _tItems = _frNow();
    render(root, P, host, items);
    // --- TEMP instrumentation (remove after diagnosing 20k slowness) ---------
    try {
      console.log('[flow-diagram] mount #' + window._frMountCount + ' pkts=' + P.length +
        ' | normalise=' + (_tNorm - _t0).toFixed(1) +
        ' hideEngineEls=' + (_tHide - _tNorm).toFixed(1) +
        ' buildHosts=' + (_tHosts - _tHide).toFixed(1) +
        ' buildItems=' + (_tItems - _tHosts).toFixed(1) +
        ' render=' + (_frNow() - _tItems).toFixed(1) +
        ' ms | items=' + items.length + ' domRows=' + root.querySelectorAll('.fr-row').length);
    } catch (e) {}
  }

  function init() { try { mount(); } catch (e) { /* fail quiet */ } }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();

  // re-mount when tab changes reveal/hide the flow diagram pane
  try {
    new MutationObserver(function () {
      clearTimeout(window._frTimer);
      window._frTimer = setTimeout(function () {
        if (_rendering) return;
        var root = document.getElementById('fr-root');
        if (!isFlowPanelActive()) {
          if (root) root.parentNode.removeChild(root);
          return;
        }
        if (root) {
          hideEngineFlowElements();
        }
        if (root && !isVisible(root)) {
          root.parentNode.removeChild(root);
        }
        if (!document.getElementById('fr-root') && findMount()) {
          init();
        }
      }, 250);
    }).observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['class','style'] });
  } catch (e) {}

  window.frRefresh = init; // manual hook
})();
