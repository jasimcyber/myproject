// wireshark-parity.js — Wireshark-parity UI logic
// Requires window._wsData to be set by an inline <script> before this file loads.
// Expected shape: {conv, ep, pld, rtt, dhcp, total, hierHtml, convTabs,
//                  convPanels, epHtml, pldHtml, rttHtml, dhcpHtml, dhcpCount}
(function(){
  var WS_CONV  = (window._wsData||{}).conv;
  var WS_EP    = (window._wsData||{}).ep;
  var WS_PLD   = (window._wsData||{}).pld;
  var WS_RTT   = (window._wsData||{}).rtt;
  var WS_DHCP  = (window._wsData||{}).dhcp;

  var _markedPkts = {};
  var _ctxField   = null;
  var _ctxPktId   = null;
  var _ctxStreamIdx = null;
  var _findIdx    = -1;
  var _findResults = [];
  var _streamFmtRaw = '';
  var _streamFmtMode = 'printable';

  // ── Wireshark-style address resolution (display only) ─────────────────────
  // Resolves the shown MAC/IP to a friendly name. The raw address stays in the
  // cell's title (set by renderTable) and in the underlying packet fields, so
  // filtering and sorting are unaffected. Lookup order: whole-address name →
  // OUI-prefix vendor → raw. ARP rows keep their IPs (more useful than L2 MACs).
  var _MAC_WK = {   // whole-address well-known L2 addresses
    'ff:ff:ff:ff:ff:ff':'Broadcast',
    '01:80:c2:00:00:00':'STP', '01:80:c2:00:00:0e':'LLDP_Multicast',
    '01:80:c2:00:00:03':'EAPOL_Multicast', '01:80:c2:00:00:02':'Slow-Protocols_Multicast',
    '01:00:0c:cc:cc:cc':'CDP/VTP', '01:00:0c:cc:cc:cd':'PVST+',
    '00:e0:2b:00:00:00':'Extreme-EDP',
    '01:00:5e:00:00:01':'IPv4mcast_All-Hosts', '01:00:5e:00:00:02':'IPv4mcast_All-Routers',
    '01:00:5e:00:00:05':'IPv4mcast_OSPF-All', '01:00:5e:00:00:06':'IPv4mcast_OSPF-DR',
    '01:00:5e:00:00:12':'IPv4mcast_VRRP', '01:00:5e:00:00:16':'IPv4mcast_IGMPv3',
    '33:33:00:00:00:01':'IPv6mcast_All-Nodes', '33:33:00:00:00:02':'IPv6mcast_All-Routers'
  };
  var _OUI = {      // first-3-octet vendor prefixes (curated common set)
    '00:e0:2b':'Extreme', 'f4:ce:48':'ExtremeN', '00:04:96':'Extreme', 'b4:c7:99':'ExtremeN',
    '28:f1:0e':'Dell', '00:14:22':'Dell', '00:1a:a0':'Dell', 'b8:2a:72':'Dell',
    '00:26:b9':'Dell', 'd4:be:d9':'Dell', '00:1e:c9':'Dell', 'f8:b1:56':'Dell',
    '00:50:56':'VMware', '00:0c:29':'VMware', '00:05:69':'VMware', '00:1c:14':'VMware',
    '00:1b:21':'Intel', '00:1c:c0':'Intel', '3c:fd:fe':'Intel', 'a0:36:9f':'Intel',
    '00:00:0c':'Cisco', '00:1a:a1':'Cisco', '00:24:14':'Cisco', '00:05:9a':'Cisco',
    'b4:99:ba':'HP', '00:1b:78':'HP', '3c:d9:2b':'HP', '00:26:55':'HP',
    '3c:07:54':'Apple', 'a4:5e:60':'Apple', 'f0:18:98':'Apple', '00:1e:c2':'Apple',
    '00:15:5d':'Microsoft', '00:0d:3a':'Microsoft', '52:54:00':'QEMU', 'bc:24:11':'Proxmox',
    '00:90:a9':'WesternDigital', '00:1d:60':'ASUS', '00:0a:f7':'Broadcom', '00:07:e9':'Intel'
  };
  var _IP_WK = {    // well-known IPv4 addresses / multicast groups
    '255.255.255.255':'Broadcast',
    '224.0.0.1':'IPv4mcast_All-Hosts', '224.0.0.2':'IPv4mcast_All-Routers',
    '224.0.0.5':'OSPF-AllSPFRouters', '224.0.0.6':'OSPF-AllDRouters',
    '224.0.0.9':'RIPv2', '224.0.0.13':'PIMv2', '224.0.0.18':'VRRP',
    '224.0.0.22':'IGMPv3', '224.0.0.102':'HSRP/GLBP',
    '224.0.0.251':'mDNS', '224.0.0.252':'LLMNR', '239.255.255.250':'SSDP'
  };
  function _macName(mac) {
    if (!mac) return '';
    var m = mac.toLowerCase();
    if (_MAC_WK[m]) return _MAC_WK[m];
    var oui = m.slice(0, 8);              // "xx:xx:xx"
    if (_OUI[oui]) return _OUI[oui] + '_' + m.slice(9);   // Vendor_xx:xx:xx
    if (oui === '01:00:5e') return 'IPv4mcast_' + m.slice(9);
    if (m.slice(0, 5) === '33:33') return 'IPv6mcast_' + m.slice(6);
    return mac;                            // unknown → raw
  }
  function fmtEndpoint(ip, mac, port) {
    if (ip) return _IP_WK[ip] || (ip + (port ? ':' + port : ''));   // IP present → IP-level name
    if (mac) return _macName(mac);                                   // else L2 name
    return '';
  }
  function _resolveCell(cell, ip, mac, port) {
    if (!cell) return;
    var disp = fmtEndpoint(ip, mac, port);
    if (disp && disp !== cell.textContent) cell.textContent = disp;
  }

  function applyRowColors() {
    try {
      var pkts = (typeof ALL_PKTS !== 'undefined') ? ALL_PKTS : null;
      if (!pkts) return;
      var pktArr = Array.isArray(pkts) ? pkts : Object.values(pkts);
      var pktMap = {};
      pktArr.forEach(function(p) { if (p && p.id != null) pktMap[p.id] = p; });
      document.querySelectorAll('#pt tbody tr').forEach(function(tr) {
        var id = _rowPktId(tr);
        if (isNaN(id)) return;
        var p = pktMap[id];
        if (!p) return;
        var proto = (p.proto || '').toUpperCase();
        var flags = (p.tcp_flags || '');
        if (proto) tr.setAttribute('data-proto', proto);
        if (flags) tr.setAttribute('data-flags', flags);
        // resolve MAC vendor / well-known names in the Source & Destination cells
        _resolveCell(tr.querySelector('.pkt-src'), p.src_ip, p.src_mac, p.src_port);
        _resolveCell(tr.querySelector('.pkt-dst'), p.dst_ip, p.dst_mac, p.dst_port);
        var expert = '';
        if (p.is_dup_ack || p.is_fast_retrans || p.is_out_of_order) expert = 'warn';
        if (p.is_zero_window) expert = 'note';
        if (flags && flags.indexOf('RST') >= 0) expert = 'error';
        if (p.truncated) expert = expert || 'note';
        if (expert) tr.setAttribute('data-expert', expert);
        if (_markedPkts[id]) { tr.classList.add('ws-marked'); tr.classList.add('bookmarked'); }
        else if (typeof _bookmarks !== 'undefined' && _bookmarks instanceof Set && _bookmarks.has(id)) { tr.classList.add('bookmarked'); _markedPkts[id] = true; tr.classList.add('ws-marked'); }
        if (p.delta_ms != null && !tr.querySelector('.ws-delta')) {
          var tdD = document.createElement('td'); tdD.className = 'ws-delta';
          tdD.style.cssText = 'font:500 11px var(--mono);color:var(--muted);padding:0 6px';
          tdD.textContent = p.delta_ms.toFixed(1) + 'ms';
          var timeCell = tr.querySelectorAll('td')[1];
          if (timeCell) tr.insertBefore(tdD, timeCell.nextSibling);
        }
        if (p.stream_idx != null && !tr.querySelector('.ws-stream-col')) {
          var tdS = document.createElement('td'); tdS.className = 'ws-stream-col';
          tdS.style.cssText = 'font:500 11px var(--mono);color:var(--muted);padding:0 4px';
          tdS.textContent = '#' + p.stream_idx;
          tr.appendChild(tdS);
        }
        if (p.vlan_id != null && !tr.querySelector('.ws-vlan-col')) {
          var tdV = document.createElement('td'); tdV.className = 'ws-vlan-col';
          tdV.style.cssText = 'font:500 11px var(--mono);color:var(--acc);padding:0 4px';
          tdV.textContent = 'v' + p.vlan_id;
          tr.appendChild(tdV);
        }
      });
      syncHeaders();
    } catch(e) {}
  }

  // Give the columns that applyRowColors() appends a matching <th>, so they are
  // titled and stay aligned. Each header is added only when its body cell
  // actually exists (and in the same position the cell is inserted), so this
  // never introduces a header for an absent column — existing rendering is
  // preserved. Idempotent: a marker class prevents duplicate headers on re-run.
  function syncHeaders() {
    var headRow = document.querySelector('#pt thead tr');
    if (!headRow) return;
    // Δt is inserted right after the Time cell (2nd column)
    if (document.querySelector('#pt tbody .ws-delta') && !headRow.querySelector('.ws-delta-th')) {
      var thD = document.createElement('th');
      thD.className = 'ws-delta-th'; thD.textContent = 'Δt';
      thD.title = 'Time since the previous displayed packet';
      var timeTh = headRow.querySelectorAll('th')[1];
      if (timeTh) headRow.insertBefore(thD, timeTh.nextSibling); else headRow.appendChild(thD);
    }
    // Stream and VLAN are appended after the Info cell, in that order
    if (document.querySelector('#pt tbody .ws-stream-col') && !headRow.querySelector('.ws-stream-th')) {
      var thS = document.createElement('th');
      thS.className = 'ws-stream-th'; thS.textContent = 'Stream';
      thS.title = 'TCP/UDP stream index'; headRow.appendChild(thS);
    }
    if (document.querySelector('#pt tbody .ws-vlan-col') && !headRow.querySelector('.ws-vlan-th')) {
      var thV = document.createElement('th');
      thV.className = 'ws-vlan-th'; thV.textContent = 'VLAN';
      thV.title = '802.1Q VLAN the packet was captured on'; headRow.appendChild(thV);
    }
  }

  function buildExpertPanel() {
    try {
      var pkts = (typeof ALL_PKTS !== 'undefined') ? ALL_PKTS : null;
      if (!pkts) return '';
      var pktArr = Array.isArray(pkts) ? pkts : Object.values(pkts);
      var experts = {error:[], warn:[], note:[], chat:[]};
      pktArr.forEach(function(p) {
        if (!p) return;
        var flags = (p.tcp_flags || '');
        if (p.is_fast_retrans) experts.warn.push('TCP Fast Retransmission (3x Dup ACK) pkt #' + p.id);
        if (p.is_dup_ack)    experts.warn.push('TCP Duplicate ACK (x' + (p.dup_ack_count||1) + ') pkt #' + p.id);
        if (p.is_out_of_order) experts.warn.push('TCP Out-of-Order pkt #' + p.id + ' ' + (p.ooo_note||''));
        if (p.is_zero_window) experts.note.push('TCP Zero Window pkt #' + p.id);
        if (p.truncated) experts.note.push('Truncated: ' + p.captured_len + '/' + p.original_len + 'B  pkt #' + p.id);
        if (p.gratuitous_arp) experts.warn.push('Gratuitous ARP: ' + (p.src_ip||'') + '  pkt #' + p.id);
        if (flags.indexOf('RST') >= 0) experts.error.push('TCP RST connection reset pkt #' + p.id);
        if (p.tcp_checksum_valid === false) experts.error.push('TCP Checksum INVALID pkt #' + p.id);
        if (flags.indexOf('SYN') >= 0 && flags.indexOf('ACK') < 0) experts.chat.push('TCP SYN new connection pkt #' + p.id);
        if (flags.indexOf('FIN') >= 0) experts.chat.push('TCP FIN connection close pkt #' + p.id);
        if (p.rtt_ms != null) experts.chat.push((p.rtt_type||'RTT') + ': ' + p.rtt_ms + 'ms pkt #' + p.id);
      });
      var total = experts.error.length + experts.warn.length + experts.note.length + experts.chat.length;
      if (!total) return '<div class="ws-pb" style="color:var(--muted);font:500 12px var(--sans)">&#10003; No expert items</div>';
      function renderGroup(label, cls, items) {
        if (!items.length) return '';
        return '<div style="margin-bottom:12px"><div class="' + cls + '" style="margin-bottom:5px">' + label + ' (' + items.length + ')</div>'
          + items.slice(0, 20).map(function(m) {
              return '<div style="padding:3px 0;font:400 11px var(--mono);color:var(--body)">' + m + '</div>';
            }).join('')
          + (items.length > 20 ? '<div style="color:var(--muted);font:400 11px var(--mono)">' + (items.length-20) + ' more...</div>' : '')
          + '</div>';
      }
      return renderGroup('&#9940; Errors', 'ws-expert-error', experts.error)
        + renderGroup('&#9888; Warnings', 'ws-expert-warn', experts.warn)
        + renderGroup('&#8505; Notes', 'ws-expert-note', experts.note)
        + renderGroup('&#128172; Chat', 'ws-expert-chat', experts.chat);
    } catch(e) { return '<div class="ws-pb">Error: ' + e + '</div>'; }
  }

  window.wsFollowStream = function(streamIdx) {
    var modal = document.getElementById('ws-stream-modal');
    var body  = document.getElementById('ws-stream-body');
    var info  = document.getElementById('ws-stream-info');
    modal.classList.add('open');
    body.textContent = 'Loading stream...';
    info.textContent = '';
    fetch('/api/stream/' + (streamIdx != null ? streamIdx : (_ctxStreamIdx || 0)))
      .then(function(r) { return r.json(); })
      .then(function(d) {
        _streamFmtRaw = d.raw || '';
        info.textContent = d.info || '';
        wsStreamRender();
        document.getElementById('ws-stream-title').textContent =
          'Follow ' + (d.proto || 'TCP') + ' Stream  #' + d.stream_idx;
      })
      .catch(function(e) {
        body.innerHTML = '<span style="color:var(--err)">Stream not available: ' + e + '</span>';
      });
  };
  window.wsStreamFmt = function(fmt) {
    _streamFmtMode = fmt;
    ['printable','hex'].forEach(function(f) {
      var b = document.getElementById('ws-sfmt-' + f);
      if (b) { b.style.background = f === fmt ? 'var(--acc)' : ''; b.style.color = f === fmt ? '#fff' : ''; }
    });
    wsStreamRender();
  };
  function wsStreamRender() {
    var body = document.getElementById('ws-stream-body');
    if (!_streamFmtRaw) { body.textContent = '(empty stream)'; return; }
    if (_streamFmtMode === 'hex') {
      var hex = '';
      for (var i = 0; i < Math.min(_streamFmtRaw.length, 4096); i++) {
        if (i % 16 === 0) hex += (i === 0 ? '' : '\\n') + ('0000' + i.toString(16)).slice(-4) + '  ';
        hex += ('00' + _streamFmtRaw.charCodeAt(i).toString(16)).slice(-2) + ' ';
      }
      body.textContent = hex;
    } else { body.textContent = _streamFmtRaw.slice(0, 8192); }
  }
  window.wsCloseStream = function() {
    document.getElementById('ws-stream-modal').classList.remove('open');
    _streamFmtRaw = '';
  };

  window.wsDoFind = function() {
    var type  = document.getElementById('ws-find-type').value;
    var query = document.getElementById('ws-find-input').value.trim();
    var result = document.getElementById('ws-find-result');
    if (!query) { result.textContent = 'Enter a search term.'; return; }
    var pkts = (typeof ALL_PKTS !== 'undefined') ? ALL_PKTS : null;
    if (!pkts) { result.textContent = 'No packets loaded.'; return; }
    var pktArr = Array.isArray(pkts) ? pkts : Object.values(pkts);
    _findResults = [];
    if (type === 'pkt') {
      var n = parseInt(query, 10);
      document.querySelectorAll('#pt tbody tr').forEach(function(row) {
        var id = _rowPktId(row);
        if (id === n) _findResults.push(row);
      });
    } else {
      var re = null;
      if (type === 'regex') { try { re = new RegExp(query, 'i'); } catch(e) { result.textContent = 'Invalid regex: ' + e; return; } }
      pktArr.forEach(function(p) {
        if (!p) return;
        var text = JSON.stringify(p).toLowerCase();
        var match = type === 'string' ? text.indexOf(query.toLowerCase()) >= 0 : (re ? re.test(text) : false);
        if (match) {
          document.querySelectorAll('#pt tbody tr').forEach(function(row) {
            var id = _rowPktId(row);
            if (id === p.id) _findResults.push(row);
          });
        }
      });
    }
    _findIdx = 0;
    result.textContent = _findResults.length === 0 ? 'No matches found.' : 'Found ' + _findResults.length + ' match(es).';
    if (_findResults.length > 0) wsJumpToFind();
  };
  function wsJumpToFind() {
    if (!_findResults.length) return;
    _findIdx = (_findIdx % _findResults.length);
    var row = _findResults[_findIdx];
    if (row) {
      row.scrollIntoView({block:'center'});
      row.style.outline = '2px solid var(--acc)';
      setTimeout(function() { row.style.outline = ''; }, 1200);
      _findIdx++;
    }
  }

  window.wsGoToPacket = function(n) {
    n = n || parseInt(prompt('Go to packet number:'), 10);
    if (!n || isNaN(n)) return;
    document.querySelectorAll('#pt tbody tr').forEach(function(row) {
      var id = _rowPktId(row);
      if (id === n) {
        row.scrollIntoView({block:'center'});
        row.style.outline = '2px solid var(--acc)';
        setTimeout(function() { row.style.outline = ''; }, 1200);
      }
    });
  };

  // Packet id for a table row. <tr data-id> is authoritative; reading the "#"
  // cell's text breaks the moment anything decorates that column (the mark ★,
  // an inserted micro-column) and would then mark the wrong packet.
  function _rowPktId(row) {
    if (!row) return NaN;
    if (row.dataset && row.dataset.id) return parseInt(row.dataset.id, 10);
    return parseInt(((row.querySelector('td') || {}).textContent || ''), 10);
  }

  window.wsMarkPacket = function(id) {
    if (_markedPkts[id]) { delete _markedPkts[id]; } else { _markedPkts[id] = true; }
    // Sync with _bookmarks (used by renderTable bookmark filter)
    if (typeof _bookmarks !== 'undefined' && _bookmarks instanceof Set) {
      if (_markedPkts[id]) { _bookmarks.add(id); } else { _bookmarks.delete(id); }
    }
    // Also call toggleBookmark if available (keeps bookmarked class in sync)
    if (typeof toggleBookmark === 'function') {
      // toggleBookmark toggles, so only call if state is out of sync
      var bHas = (typeof _bookmarks !== 'undefined') && _bookmarks.has(id);
      var mHas = !!_markedPkts[id];
      if (bHas !== mHas) { toggleBookmark(id); }
    }
    // Update visual on current rows
    document.querySelectorAll('#pt tbody tr').forEach(function(row) {
      var rid = _rowPktId(row);
      if (rid === id) {
        row.classList.toggle('ws-marked', !!_markedPkts[id]);
        row.classList.toggle('bookmarked', !!_markedPkts[id]);
      }
    });
    // Force re-render to update _lastTableSig (bookmark count changed)
    if (typeof renderTable === 'function') { renderTable(true); }
  };

  document.addEventListener('keydown', function(e) {
    if (e.ctrlKey && e.key === 'f') { e.preventDefault(); document.getElementById('ws-find-modal').classList.add('open'); setTimeout(function() { document.getElementById('ws-find-input').focus(); }, 100); }
    if (e.ctrlKey && e.key === 'g') { e.preventDefault(); wsGoToPacket(); }
    if (e.ctrlKey && e.key === 'm') { e.preventDefault(); if (_ctxPktId != null) wsMarkPacket(_ctxPktId); }
    if (e.key === 'Escape') { document.getElementById('ws-ctx-menu').style.display='none'; document.getElementById('ws-find-modal').classList.remove('open'); document.getElementById('ws-stream-modal').classList.remove('open'); }
    if (e.key === 'g' && !e.ctrlKey && !e.metaKey) { wsJumpToFind(); }
  });

  document.addEventListener('contextmenu', function(e) {
    var row = e.target.closest('#pt tbody tr');
    var fieldRow = e.target.closest('#dtree .wl-row, #dtree tr, .wf');
    if (!row && !fieldRow) return;
    e.preventDefault();
    var menu = document.getElementById('ws-ctx-menu');
    if (row) {
      _ctxPktId = _rowPktId(row);
      var pkts = (typeof ALL_PKTS !== 'undefined') ? ALL_PKTS : null;
      var pktArr = pkts ? (Array.isArray(pkts) ? pkts : Object.values(pkts)) : [];
      var p = pktArr.find(function(p) { return p && p.id === _ctxPktId; });
      if (p) { _ctxStreamIdx = p.stream_idx; _ctxField = {n:'proto', v: p.proto || ''}; }
    }
    if (fieldRow) {
      var nameEl = fieldRow.querySelector('.wfn, td:first-child');
      var valEl  = fieldRow.querySelector('.wfv, td:nth-child(2)');
      if (nameEl && valEl) { _ctxField = {n: nameEl.textContent.trim(), v: valEl.textContent.trim()}; }
    }
    menu.style.left = Math.min(e.clientX, window.innerWidth-220) + 'px';
    menu.style.top  = Math.min(e.clientY, window.innerHeight-200) + 'px';
    menu.style.display = 'block';
  });
  document.addEventListener('click', function() { document.getElementById('ws-ctx-menu').style.display='none'; });

  // Clipboard helper: works on both HTTP and HTTPS
  function _wsCopy(text) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).catch(function(){});
    } else {
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.cssText = 'position:fixed;left:-9999px;top:-9999px;opacity:0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } catch(e) {}
      document.body.removeChild(ta);
    }
  }

  window.wsCtxFilter     = function() { if (_ctxField) { var fi = document.querySelector('.ws-filter, input[placeholder*="filter"], input[placeholder*="Filter"]'); if (fi) { fi.value=_ctxField.v; fi.dispatchEvent(new Event('input',{bubbles:true})); } } document.getElementById('ws-ctx-menu').style.display='none'; };
  window.wsCtxCopyVal    = function() { if (_ctxField) _wsCopy(_ctxField.v); document.getElementById('ws-ctx-menu').style.display='none'; };
  window.wsCtxCopyFilter = function() { if (_ctxField) _wsCopy(_ctxField.n+'=='+_ctxField.v); document.getElementById('ws-ctx-menu').style.display='none'; };
  window.wsCtxFollowStream = function() { wsFollowStream(_ctxStreamIdx); document.getElementById('ws-ctx-menu').style.display='none'; };
  window.wsCtxMarkPkt    = function() { if (_ctxPktId != null) wsMarkPacket(_ctxPktId); document.getElementById('ws-ctx-menu').style.display='none'; };

  window.wsConvTab = function(layer) {
    ['ipv4','ipv6','tcp','udp'].forEach(function(k) {
      var panel = document.getElementById('wsconv-' + k);
      var btn   = document.getElementById('wstab-' + k);
      if (panel) panel.style.display = k === layer ? '' : 'none';
      if (btn) { btn.style.background = k === layer ? 'var(--acc)' : ''; btn.style.color = k === layer ? '#fff' : ''; }
    });
  };

  function buildParityCards() {
    var root = document.getElementById('ws-parity-root');
    if (!root) return;
    var expertContent = buildExpertPanel();
    root.innerHTML =
      '<div class="ws-panel"><div class="ws-ph"><span>&#128302; Expert Info</span><span style="font:500 11px var(--mono);color:var(--muted)">Diagnostic messages</span></div><div class="ws-pb" id="ws-expert-body">' + expertContent + '</div></div>'
      + '<div class="ws-panel"><div class="ws-ph"><span>&#128202; Protocol Hierarchy</span><span style="font:500 11px var(--mono);color:var(--muted)">' + ((window._wsData||{}).total||0).toLocaleString() + ' packets</span></div><div class="ws-pb" style="overflow-x:auto"><table class="v2tbl" style="font-size:11px"><thead><tr><th>Protocol</th><th class="num">Packets</th><th class="num">%</th><th class="num">Bytes</th></tr></thead><tbody>' + ((window._wsData||{}).hierHtml||'') + '</tbody></table></div></div>'
      + '<div class="ws-panel"><div class="ws-ph"><span>&#8596; Conversations</span><div>' + ((window._wsData||{}).convTabs||'') + '</div></div><div class="ws-pb" style="overflow-x:auto">' + ((window._wsData||{}).convPanels||'') + '</div></div>'
      + '<div class="ws-panel"><div class="ws-ph"><span>&#127760; Endpoints</span></div><div class="ws-pb" style="overflow-x:auto">' + ((window._wsData||{}).epHtml||'') + '</div></div>'
      + '<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px">'
      + '<div class="ws-panel" style="margin-bottom:0"><div class="ws-ph"><span>&#128230; Packet Sizes</span></div><div class="ws-pb">' + ((window._wsData||{}).pldHtml||'') + '</div></div>'
      + '<div class="ws-panel" style="margin-bottom:0"><div class="ws-ph"><span>&#8987; Service RTT</span></div><div class="ws-pb">' + ((window._wsData||{}).rttHtml||'') + '</div></div>'
      + '</div>'
      + '<div class="ws-panel"><div class="ws-ph"><span>&#128225; DHCP Transactions</span><span style="font:500 11px var(--mono);color:var(--muted)">' + ((window._wsData||{}).dhcpCount||0) + ' transaction(s)</span></div><div class="ws-pb">' + ((window._wsData||{}).dhcpHtml||'') + '</div></div>'
      + '<div class="ws-panel"><div class="ws-ph"><span>&#8596; Follow Stream</span></div><div class="ws-pb"><div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap"><span style="font:500 12px var(--mono);color:var(--muted)">Stream #</span><input id="ws-stream-num" type="number" min="0" value="0" style="width:80px;background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font:500 12px var(--mono);color:var(--text)"><button onclick="wsFollowStream(parseInt(document.getElementById(\'ws-stream-num\').value))" style="background:var(--acc);color:#fff;border:none;border-radius:7px;padding:8px 16px;font:700 12px var(--sans);cursor:pointer">Follow</button><span style="font:400 11px var(--mono);color:var(--muted)">Or right-click any TCP row</span></div></div></div>'
      + '<div class="ws-panel"><div class="ws-ph"><span>&#9000; Keyboard Shortcuts</span></div><div class="ws-pb" style="display:grid;grid-template-columns:1fr 1fr;gap:4px">'
      + [['Ctrl+F','Find Packet'],['Ctrl+G','Go to Packet #'],['Ctrl+M','Mark/Unmark'],['Right-click row','Context menu'],['Right-click field','Apply as Filter / Copy'],['Esc','Close dialogs']].map(function(s) {
          return '<div style="display:flex;gap:8px;padding:3px 0"><kbd style="font:700 11px var(--mono);background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:2px 6px;white-space:nowrap">' + s[0] + '</kbd><span style="font:400 11px var(--sans);color:var(--muted)">' + s[1] + '</span></div>';
        }).join('') + '</div></div>';
  }

  function wsInit() {
    try { applyRowColors(); } catch(e) {}
    try { buildParityCards(); } catch(e) {}
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wsInit);
  } else {
    wsInit();
  }

  try {
    new MutationObserver(function(muts) {
      muts.forEach(function(m) {
        if (m.type === 'childList') {
          clearTimeout(window._wsColorTimer);
          window._wsColorTimer = setTimeout(applyRowColors, 200);
        }
      });
    }).observe(document.getElementById('pt') || document.body, {childList:true, subtree:true});
  } catch(e) {}

})();
