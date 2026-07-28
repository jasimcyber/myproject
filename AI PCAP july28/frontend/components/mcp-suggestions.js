// ═══════════════════════════════════════════════════════════════
//  MCP SUGGESTIONS — Enhanced dynamic button generation
// ═══════════════════════════════════════════════════════════════
//
//  Drop-in replacement for _buildMcpButtons().
//  Source this file AFTER the inline <script> in the dashboard HTML
//  so it can reference CTX, MCP_PROTO_MAP, MCP_IPPROTO_NUM_MAP,
//  ANOM_FINDINGS, askMcp, and pc() (proto color helper).
//
//  Improvements over the original:
//    1. Rebuilds when capture changes (fingerprint, not one-shot flag)
//    2. Sorts buttons by packet count within each section
//    3. Shows packet count + byte size in tooltips
//    4. Anomaly-driven priority suggestions at the top
//    5. Capture-specific query enrichment (IPs, VLANs, areas)
// ═══════════════════════════════════════════════════════════════

(function () {
  'use strict';

  // ── Severity color + icon maps (mirrors anomalies tab) ──────────────────
  var SEV_COLOR = {
    critical: '#ef4444', high: '#f97316', medium: '#f59e0b',
    low: '#3b82f6', info: '#6b7280'
  };
  var SEV_ICON = {
    critical: '\u{1F534}', high: '\u{1F7E0}', medium: '\u{1F7E1}',
    low: '\u{1F535}', info: '\u{2139}\uFE0F'
  };
  var SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  // ── Anomaly → MCP query mapping ─────────────────────────────────────────
  // Maps anomaly category/title keywords to a function that builds a
  // context-aware MCP query from the finding's evidence string.
  var ANOMALY_QUERY_MAP = [
    { match: /MAC Flapping/i,
      build: function (f) {
        var mac = _extractField(f.evidence, 'mac') || _extractFromTitle(f.title, /: (.+)/);
        return { label: 'Check FDB for ' + (mac || 'flapping MAC'),
                 query: 'Show FDB entries' + (mac ? ' for ' + mac : ''),
                 section: 'Switching & VLANs' };
      }},
    { match: /STP|Topology Change|BPDU/i,
      build: function (f) {
        return { label: 'STP Status',
                 query: 'Show spanning tree status and topology change counters',
                 section: 'Switching & VLANs' };
      }},
    { match: /ARP.*Mismatch|Gratuitous ARP|ARP Flood|ARP Spoof/i,
      build: function (f) {
        var ip = _extractField(f.evidence, 'ips') || _extractField(f.evidence, 'ip');
        return { label: 'ARP Table' + (ip ? ' (' + ip.split(',')[0] + ')' : ''),
                 query: 'Show the ARP table' + (ip ? ' and check entries for ' + ip.split(',')[0] : ''),
                 section: 'Switching & VLANs' };
      }},
    { match: /DHCP.*Rogue|DHCP Takeover|DHCP Starvation/i,
      build: function (f) {
        return { label: 'DHCP Snooping',
                 query: 'Show DHCP snooping status and bindings',
                 section: 'Services' };
      }},
    { match: /Port Scan|Reconnaissance/i,
      build: function (f) {
        var ip = _extractField(f.evidence, 'source') || _extractField(f.evidence, 'scanner');
        return { label: 'ACL Check' + (ip ? ' ' + ip : ''),
                 query: 'Show access list counters' + (ip ? ' and check policy for ' + ip : ''),
                 section: 'AAA & Security' };
      }},
    { match: /SSH Brute/i,
      build: function (f) {
        var ip = _extractField(f.evidence, 'source');
        return { label: 'SSH Sessions',
                 query: 'Show SSH2 sessions' + (ip ? ' and check for ' + ip : ''),
                 section: 'AAA & Security' };
      }},
    { match: /OSPF/i,
      build: function (f) {
        return { label: 'OSPF Neighbors',
                 query: 'Show OSPF neighbor state',
                 section: 'Routing & Protocols' };
      }},
    { match: /BGP/i,
      build: function (f) {
        return { label: 'BGP Summary',
                 query: 'Show BGP summary and check for down peers',
                 section: 'Routing & Protocols' };
      }},
    { match: /VRRP/i,
      build: function (f) {
        return { label: 'VRRP Status',
                 query: 'Show VRRP status and check for failovers',
                 section: 'Routing & Protocols' };
      }},
    { match: /SYN Flood|DoS|RST Storm/i,
      build: function (f) {
        return { label: 'Port Error Counters',
                 query: 'Show port error stats and utilization for all active ports',
                 section: 'Switching & VLANs' };
      }},
    { match: /VLAN/i,
      build: function (f) {
        var vid = _extractField(f.evidence, 'vlan');
        return { label: 'VLAN ' + (vid || 'Config'),
                 query: 'Show VLAN' + (vid ? ' ' + vid + ' detail' : 's'),
                 section: 'Switching & VLANs' };
      }},
    { match: /DNS.*Tunnel|DNS.*Exfil|DNS.*Anomaly/i,
      build: function (f) {
        return { label: 'DNS Config',
                 query: 'Show DNS client configuration and check for suspicious resolvers',
                 section: 'Services' };
      }},
    { match: /RADIUS|802\.1X|EAPoL|Auth/i,
      build: function (f) {
        return { label: 'RADIUS Stats',
                 query: 'Show RADIUS statistics and netlogin session status',
                 section: 'AAA & Security' };
      }},
    { match: /LLDP/i,
      build: function (f) {
        return { label: 'LLDP Neighbors',
                 query: 'Show LLDP neighbors detail',
                 section: 'Switching & VLANs' };
      }},
    { match: /IGMP/i,
      build: function (f) {
        return { label: 'IGMP Snooping',
                 query: 'Show IGMP snooping status and group membership',
                 section: 'Switching & VLANs' };
      }},
    { match: /Broadcast Storm|MAC Flood/i,
      build: function (f) {
        return { label: 'Storm Control',
                 query: 'Show rate limiting and storm control configuration',
                 section: 'Switching & VLANs' };
      }},
  ];

  // ── Helpers ─────────────────────────────────────────────────────────────
  function _extractField(evidence, key) {
    if (!evidence) return '';
    var re = new RegExp(key + '\\s*=\\s*([^\\s,]+)', 'i');
    var m = re.exec(evidence);
    return m ? m[1] : '';
  }

  function _extractFromTitle(title, re) {
    var m = re.exec(title || '');
    return m ? m[1].trim() : '';
  }

  function _fmtBytes(b) {
    if (b > 1048576) return (b / 1048576).toFixed(1) + ' MB';
    if (b > 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }

  function _fingerprint() {
    // Build a lightweight content hash so we know when to rebuild
    var protos = (window.CTX || {}).protocols || [];
    var anomLen = (window.ANOM_FINDINGS || []).length;
    var names = protos.map(function (p) { return p.name + ':' + p.count; }).join(',');
    return names + '|' + anomLen + '|' + ((window.CTX || {}).file || '');
  }

  // ── Capture-specific query enrichment ───────────────────────────────────
  // Looks at CTX packet data to specialize generic MCP_PROTO_MAP queries.
  var QUERY_ENRICHMENT = {
    OSPF: function () {
      // If we have OSPF packets, try to find area or neighbor IPs
      var pkts = window.ALL_PKTS || {};
      var areas = {}, neighbors = {};
      Object.keys(pkts).forEach(function (id) {
        var p = pkts[id];
        if (p.proto !== 'OSPF') return;
        // Check layers for area info
        (p.layers || []).forEach(function (l) {
          (l.fields || []).forEach(function (f) {
            if (/area/i.test(f.n) && f.v && f.v !== '0.0.0.0') areas[f.v] = 1;
            if (/router.id/i.test(f.n) && f.v) neighbors[f.v] = 1;
          });
        });
      });
      var areaList = Object.keys(areas);
      if (areaList.length > 0) {
        return 'Show OSPF configuration for area ' + areaList[0];
      }
      return null; // fall back to default
    },
    STP: function () {
      // If we see STP on a specific VLAN, ask about that VLAN
      var pkts = window.ALL_PKTS || {};
      var vlans = {};
      Object.keys(pkts).forEach(function (id) {
        var p = pkts[id];
        if (p.proto !== 'STP' && p.proto !== 'RSTP' && p.proto !== 'MSTP') return;
        if (p.vlan_id) vlans[p.vlan_id] = (vlans[p.vlan_id] || 0) + 1;
      });
      var top = Object.keys(vlans).sort(function (a, b) { return vlans[b] - vlans[a]; });
      if (top.length > 0) {
        return 'Show STP status for VLAN ' + top[0];
      }
      return null;
    },
    ARP: function () {
      // Find the most frequent unanswered ARP target
      var ctx = window.CTX || {};
      if (ctx.arp_unanswered > 0) {
        return 'Show the ARP table and check for unanswered entries';
      }
      return null;
    },
    LLDP: function () {
      return 'Show LLDP neighbors detail with port descriptions';
    },
  };


  // ═══════════════════════════════════════════════════════════════
  //  MAIN: _buildMcpButtons replacement
  // ═══════════════════════════════════════════════════════════════

  window._buildMcpButtons = function () {
    var el = document.getElementById('mcp-dynamic-btns');
    if (!el) return;

    // ── Fingerprint check: only rebuild when data actually changed ───────
    var fp = _fingerprint();
    if (el.dataset.mcpFp === fp) return;   // same capture, skip rebuild
    el.dataset.mcpFp = fp;

    var protos    = (window.CTX || {}).protocols || [];
    var findings  = window.ANOM_FINDINGS || [];
    var protoMap  = window.MCP_PROTO_MAP || {};
    var numMap    = window.MCP_IPPROTO_NUM_MAP || {};

    // ── 1. Build anomaly-driven suggestions ─────────────────────────────
    var anomSuggestions = [];
    var seenAnomKeys = {};

    // Sort findings by severity so critical/high appear first
    var sortedFindings = findings.slice().sort(function (a, b) {
      return (SEV_RANK[a.severity] || 5) - (SEV_RANK[b.severity] || 5);
    });

    sortedFindings.forEach(function (f) {
      for (var i = 0; i < ANOMALY_QUERY_MAP.length; i++) {
        var rule = ANOMALY_QUERY_MAP[i];
        if (rule.match.test(f.title) || rule.match.test(f.category)) {
          var suggestion = rule.build(f);
          var dedup = suggestion.label + '|' + suggestion.query;
          if (!seenAnomKeys[dedup]) {
            seenAnomKeys[dedup] = true;
            anomSuggestions.push({
              label:    suggestion.label,
              query:    suggestion.query,
              section:  suggestion.section,
              severity: f.severity,
              title:    f.title,
              fromAnomaly: true
            });
          }
          break; // one match per finding
        }
      }
    });

    // Cap anomaly suggestions to top 6
    anomSuggestions = anomSuggestions.slice(0, 6);

    // ── 2. Build protocol-driven suggestions (existing logic, enhanced) ──
    var matched = {};
    protos.forEach(function (p) {
      var m = protoMap[p.name];
      if (!m) {
        var numMatch = /^IPv4-p(\d+)$/.exec(p.name);
        if (numMatch && numMap[numMatch[1]]) {
          m = protoMap[numMap[numMatch[1]]];
        }
      }
      if (!m) return;
      var key = m.section + '|' + m.label;
      if (!matched[key]) {
        // Try to enrich the query with capture-specific data
        var enriched = null;
        var enrichFn = QUERY_ENRICHMENT[p.name];
        if (enrichFn) {
          try { enriched = enrichFn(); } catch (e) { /* ignore */ }
        }

        matched[key] = {
          section: m.section,
          label:   m.label,
          query:   enriched || m.query,
          count:   p.count,
          bytes:   p.bytes || 0,
          proto:   p.name
        };
      } else {
        // Accumulate count if multiple proto names map to same button
        matched[key].count += p.count;
        matched[key].bytes += (p.bytes || 0);
      }
    });

    // Group by section and sort by count within each section
    var bySection = {};
    Object.keys(matched).forEach(function (k) {
      var m = matched[k];
      (bySection[m.section] = bySection[m.section] || []).push(m);
    });
    // Sort each section by packet count descending
    Object.keys(bySection).forEach(function (sec) {
      bySection[sec].sort(function (a, b) { return b.count - a.count; });
    });

    // ── 3. Render HTML ──────────────────────────────────────────────────

    var html = '';

    // ── Anomaly-driven suggestions (top priority) ───────────────────────
    if (anomSuggestions.length > 0) {
      html += '<span style="width:100%;font:700 8px var(--sans);text-transform:uppercase;'
            + 'letter-spacing:.1em;color:var(--err);padding:4px 0 2px;display:flex;'
            + 'align-items:center;gap:4px">'
            + '<span style="font-size:10px">\u26A0</span> Investigate on Switch</span>';

      anomSuggestions.forEach(function (s) {
        var sColor = SEV_COLOR[s.severity] || '#6b7280';
        var icon   = SEV_ICON[s.severity]  || '\u26A0';
        // Escape single quotes in query for onclick
        var safeQuery = s.query.replace(/'/g, "\\'");
        html += '<button class="qb qb-mcp" '
              + 'onclick="askMcp(\'' + safeQuery + '\')" '
              + 'title="' + _escAttr(s.title) + '" '
              + 'style="border-color:' + sColor + '55;color:' + sColor + ';'
              + 'background:' + sColor + '11;position:relative;padding-left:18px">'
              + '<span style="position:absolute;left:4px;top:50%;transform:translateY(-50%);'
              + 'font-size:8px">' + icon + '</span>'
              + s.label
              + '</button>';
      });
    }

    // ── Protocol-driven suggestions (sorted by count) ───────────────────
    var order = ['Switching & VLANs', 'Routing & Protocols', 'AAA & Security', 'Services'];

    order.forEach(function (sec) {
      var items = bySection[sec];
      if (!items || !items.length) return;

      // Skip duplicate section header for "Switching & VLANs" since
      // a static header already exists above this container
      if (sec !== 'Switching & VLANs') {
        html += '<span style="width:100%;font:700 8px var(--sans);text-transform:uppercase;'
              + 'letter-spacing:.1em;color:#7c3aed;padding:4px 0 2px">'
              + sec + '</span>';
      }

      items.forEach(function (m) {
        var safeQuery = m.query.replace(/'/g, "\\'");
        var tooltip = m.count.toLocaleString() + ' pkts';
        if (m.bytes > 0) tooltip += ' · ' + _fmtBytes(m.bytes);

        html += '<button class="qb qb-mcp" '
              + 'onclick="askMcp(\'' + safeQuery + '\')" '
              + 'title="' + tooltip + '">'
              + m.label
              + '<span style="font:600 7px var(--mono);color:var(--muted);margin-left:3px;'
              + 'opacity:.7">' + _fmtCount(m.count) + '</span>'
              + '</button>';
      });
    });

    el.innerHTML = html;

    // ── Status note ─────────────────────────────────────────────────────
    var note = document.getElementById('mcp-dynamic-note');
    if (note) {
      var totalMatched = Object.keys(matched).length;
      var anomCount    = anomSuggestions.length;
      var names = protos.slice(0, 8).map(function (p) { return p.name; }).join(', ');

      if (anomCount > 0 && totalMatched > 0) {
        note.textContent = anomCount + ' anomaly-driven suggestion'
          + (anomCount > 1 ? 's' : '') + ' + ' + totalMatched
          + ' protocol buttons from ' + ((window.CTX || {}).file || 'this capture') + '.';
      } else if (totalMatched > 0) {
        note.textContent = 'Buttons reflect protocols seen in '
          + ((window.CTX || {}).file || 'this capture') + '.';
      } else if (protos.length) {
        note.textContent = 'No routing/AAA/service protocols matched (saw: '
          + names + '). Use VLANs, Routes, or Tools above, or ask directly below.';
      } else {
        note.textContent = '';
      }
    }
  };

  // ── Compact count formatter ─────────────────────────────────────────────
  function _fmtCount(n) {
    if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
    if (n >= 1000)    return (n / 1000).toFixed(1) + 'k';
    return String(n);
  }

  function _escAttr(s) {
    return String(s || '').replace(/&/g, '&amp;').replace(/"/g, '&quot;')
      .replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

})();
