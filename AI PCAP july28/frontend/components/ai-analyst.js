/* =========================================================================
   AI Protocol Analyst — behavior (Stage 1D redesign, real backend)
   Plain browser JS, ES6+, no libraries.
   - One DOMContentLoaded handler; one delegated click listener on
     #ai-analyst plus targeted input/keydown/pointer listeners.
   - All fetches live in sendChat/sendMcpQuery/lookupRfc/applyConfig, which
     funnel through postJSON(). Flip USE_STUBS to demo with no backend.
   - Only globals: analystState (state) and the DOMContentLoaded handler.
   ========================================================================= */
(function () {
  "use strict";

  /* ---- Demo switch: true = canned responses, no backend --------------- */
  const USE_STUBS = false;

  /* ---- Endpoints / timeout ------------------------------------------- */
  const API = { chat: "/api/chat", config: "/api/config" };
  /* Local LLMs (Ollama) routinely need well over 30s for a grounded answer,
     and a cold RAG index build adds more on the very first lookup. */
  const REQUEST_TIMEOUT = 180000; // 3min AbortController budget per request

  /* ---- Single source of truth ---------------------------------------- */
  const analystState = {
    activeTab: "chat",
    turnCount: 0,
    switchIp: "{{switch_ip}}", // overridden from the rendered input at init
    quickActionsOpen: true,
    rfcProto: null,
    rfcMode: "rfc", // 'rfc' | 'exos' — from the CONTEXT dropdown
    mcpSplit: null,
    messages: [],
    model: null, // { backend, name, key } — set by the Apply button
    sending: false, // reentrancy guard for the async round-trip
  };

  /* ---- Constants ----------------------------------------------------- */
  const PLACEHOLDERS = {
    chat: "Ask about protocols, RFCs, analysis...",
    rfc: "Ask about RFC standards, protocol specs, packet formats...",
    mcp: "Ask about your switch (e.g. show vlans on 10.127.0.1)...",
  };
  const MODE_DEFAULTS = {
    rfc: {
      label: "RFC Analysis — Pick a Protocol",
      card: "Select a protocol above or enter an RFC number to look up the standard, packet structure, and relevant details.",
      footnote: "Grounded by RAG in the RFC / IEEE corpus only \u2014 EXOS documentation is excluded.",
    },
    exos: {
      label: "Switch Engine Commands — Pick a Protocol",
      card: "Pick a protocol above for Switch Engine CLI commands, debug steps, and EMS log references.",
      footnote: "Grounded by RAG in Switch Engine documentation only — RFC sources are excluded.",
    },
  };
  const TURN_LIMIT = 20;
  const MIN_SPLIT = 120; // px min-height enforced on both sides of the divider

  /* ---- Escape helper (used for any HTML insertion) ------------------- */
  /* Host pages declare `const CTX = {...}` at script top level, which does NOT
     create window.CTX (top-level const/let land in the global lexical scope, not
     on the global object). Read the bare identifier first and fall back to the
     window property, so the panel works whether or not the host re-exports it. */
  function hostCtx() {
    try { if (typeof CTX !== "undefined" && CTX) return CTX; } catch (e) {}
    return window.CTX || {};
  }

  function esc(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /* ---- Minimal markdown renderer -------------------------------------
     LLM replies come back as markdown. Inserting them as a single escaped
     <p> collapses every list and line break into one wall of text, so we
     render the small subset the models actually emit: headings, bullet and
     numbered lists, fenced/inline code, bold, italic, and the _Source:_
     citation line. Input is escaped FIRST — only tags generated here can
     ever reach the DOM. */
  function mdInline(s) {
    return s
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:!?]|$)/g, "$1<em>$2</em>")
      .replace(/(^|[\s(])_([^_\n]+)_(?=[\s).,;:!?]|$)/g, "$1<em>$2</em>");
  }

  function mdToHtml(src) {
    const lines = String(src == null ? "" : src)
      .replace(/\r\n?/g, "\n")
      .split("\n");
    const out = [];
    let list = null; // 'ul' | 'ol'
    let para = [];
    let code = null; // array of raw code lines while inside a fence

    function closeList() {
      if (list) { out.push("</" + list + ">"); list = null; }
    }
    /* Join with <br>, not a space: models often emit one command per line
       without bullet markers, and collapsing those into a single flowing
       paragraph is exactly what made the card unreadable. */
    function closePara() {
      if (para.length) {
        out.push("<p>" + para.map(mdInline).join("<br>") + "</p>");
        para = [];
      }
    }
    function openList(kind) {
      if (list !== kind) { closeList(); out.push("<" + kind + ">"); list = kind; }
    }

    for (const raw of lines) {
      const line = esc(raw);

      /* fenced code */
      if (/^\s*```/.test(raw)) {
        if (code) {
          out.push('<pre><code>' + code.join("\n") + "</code></pre>");
          code = null;
        } else {
          closePara(); closeList();
          code = [];
        }
        continue;
      }
      if (code) { code.push(line); continue; }

      /* blank line ends the current block */
      if (!raw.trim()) { closePara(); closeList(); continue; }

      /* heading */
      let m = raw.match(/^\s*(#{1,6})\s+(.*)$/);
      if (m) {
        closePara(); closeList();
        out.push("<h4>" + mdInline(esc(m[2])) + "</h4>");
        continue;
      }

      /* a bold-only line reads as a section heading in practice */
      m = raw.match(/^\s*\*\*([^*]+)\*\*:?\s*$/);
      if (m) {
        closePara(); closeList();
        out.push("<h4>" + mdInline(esc(m[1])) + "</h4>");
        continue;
      }

      /* bullet */
      m = raw.match(/^\s*[-*•+]\s+(.*)$/);
      if (m) {
        closePara(); openList("ul");
        out.push("<li>" + mdInline(esc(m[1])) + "</li>");
        continue;
      }

      /* numbered */
      m = raw.match(/^\s*\d+[.)]\s+(.*)$/);
      if (m) {
        closePara(); openList("ol");
        out.push("<li>" + mdInline(esc(m[1])) + "</li>");
        continue;
      }

      /* source citation gets its own muted line */
      if (/^\s*_?Source:/i.test(raw)) {
        closePara(); closeList();
        out.push('<p class="md-source">' + mdInline(line) + "</p>");
        continue;
      }

      closeList();
      para.push(line);
    }
    if (code) out.push("<pre><code>" + code.join("\n") + "</code></pre>");
    closePara(); closeList();
    return out.join("") || "<p></p>";
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  /* =====================================================================
     NETWORK LAYER — the only code that touches fetch.
     ===================================================================== */
  async function postJSON(url, payload) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error("HTTP " + res.status);
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  }

  /* `scope` is "" for general chat, or "rfc"/"exos" when the question was
     asked from the RFC / EXOS tab — the server then grounds the answer in
     that corpus only. Scoped lookups are stateless (no history). */
  async function sendChat(message, scope) {
    if (USE_STUBS) {
      await sleep(600);
      return "STUB" + (scope ? "(" + scope + ")" : "") + ": " + message;
    }
    if (scope === "rfc" || scope === "exos") {
      const scoped = await postJSON(API.chat, { prompt: message, mode: scope });
      return (scoped && scoped.response) || "";
    }
    const history = analystState.messages
      .slice(-2 * TURN_LIMIT)
      .map((m) => ({ role: m.role, content: m.text }));
    const data = await postJSON(API.chat, {
      prompt: message,
      mode: "",
      history: history,
    });
    return (data && data.response) || "";
  }

  async function sendMcpQuery(query) {
    if (USE_STUBS) {
      await sleep(600);
      return "STUB(mcp): " + query;
    }
    /* Use explicitly-set IP, fall back to whatever is in the input field */
    var ip = analystState.switchIp;
    if (!ip) {
      var ipEl = document.getElementById("mcp-ip");
      ip = ipEl ? ipEl.value.trim() : "";
    }
    /* Inject switch IP into the prompt if set and not already present */
    var prompt = query;
    if (ip && query.indexOf(ip) === -1) prompt = query + " on " + ip;
    const data = await postJSON(API.chat, {
      prompt: prompt,
      mode: "mcp",
      switch_ip: ip,
    });
    return (data && data.response) || "";
  }

  async function lookupRfc(opts) {
    const protocol = opts.protocol || null;
    const rfcNumber = opts.rfc_number || null;
    const mode = opts.mode === "exos" ? "exos" : "rfc";

    if (USE_STUBS) {
      await sleep(600);
      if (rfcNumber) return "STUB(rfc): RFC " + rfcNumber;
      return mode === "exos"
        ? "STUB(exos): Switch Engine commands for " + protocol
        : "STUB(rfc): " + protocol + " standard";
    }

    let prompt;
    if (rfcNumber) {
      prompt =
        "Look up RFC " +
        rfcNumber +
        ": summarise the standard, the packet structure, and the key header fields.";
    } else if (mode === "exos") {
      prompt =
        "For the " +
        protocol +
        " protocol on Extreme EXOS / Switch Engine: list the relevant show/debug CLI commands, common troubleshooting steps, and EMS log references.";
    } else {
      prompt =
        "Explain the " +
        protocol +
        " protocol per its RFC: a short summary, the packet structure, and the key header fields.";
    }
    const data = await postJSON(API.chat, { prompt: prompt, mode: mode });
    return (data && data.response) || "";
  }

  async function applyConfig(cfg) {
    if (USE_STUBS) {
      await sleep(200);
      return { ok: true, backend: cfg.backend, model: cfg.name };
    }
    return await postJSON(API.config, {
      backend: cfg.backend,
      model: cfg.name,
      key: cfg.key,
    });
  }

  function describeError(err, isMcp) {
    const where = isMcp
      ? "the MCP server"
      : "the AI backend at the configured endpoint";
    if (err && err.name === "AbortError") {
      return ("⚠ Request to " + where + " timed out after " +
        Math.round(REQUEST_TIMEOUT / 1000) + "s. Try again.");
    }
    return "⚠ Couldn't reach " + where + ". Check it's running and retry.";
  }

  /* =====================================================================
     UI
     ===================================================================== */
  /* Robust bootstrap: wire the panel once, then self-heal whenever the
     panel becomes visible again — handles close/reopen, sidebar resize,
     DOM replacement, and any combination of host toggle mechanisms. */
  let _boundRoot = null;

  function boot() {
    const root = document.getElementById("ai-analyst");
    if (!root) return;
    /* Same DOM element already initialised — just ensure visibility */
    if (root === _boundRoot) {
      ensureVisible(root);
      return;
    }
    /* New element (first load or DOM replacement) — full init */
    _boundRoot = root;
    root.dataset.analystReady = "1";
    init(root);
    watchVisibility(root);
  }

  /* Remove stale "collapsed" class whenever the panel is shown */
  function ensureVisible(root) {
    if (root.classList.contains("collapsed")) {
      root.classList.remove("collapsed");
    }
  }

  /* IntersectionObserver: fires whenever #ai-analyst enters or leaves
     the viewport (covers _toggleAnalystPanel, _sbCollapse, _sbExpand,
     sidebar resize to zero and back, etc.) */
  function watchVisibility(root) {
    if (window.IntersectionObserver) {
      new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting) ensureVisible(root);
        });
      }, { threshold: 0.01 }).observe(root);
    }

    /* MutationObserver on #sb (parent): catch class changes like
       sb-hidden, sb-collapsed that the host toggles externally */
    if (window.MutationObserver) {
      var sb = root.closest("#sb") || root.parentElement;
      if (sb) {
        new MutationObserver(function () {
          /* When sidebar becomes visible, heal the panel */
          var hidden = sb.classList.contains("sb-hidden") ||
                       sb.classList.contains("sb-collapsed");
          if (!hidden) ensureVisible(root);
        }).observe(sb, { attributes: true, attributeFilter: ["class"] });
      }
    }
  }

  /* DOM-level observers: catch first paint + DOM replacement */
  document.addEventListener("DOMContentLoaded", boot);
  if (document.readyState !== "loading") boot();
  if (window.MutationObserver) {
    new MutationObserver(boot).observe(
      document.body || document.documentElement,
      { childList: true, subtree: true }
    );
  }

  function init(root) {

    const tabs = Array.from(root.querySelectorAll(".analyst-tab"));
    const tablist = root.querySelector('[role="tablist"]');
    const panes = Array.from(root.querySelectorAll(".analyst-pane"));
    const panesScroll = root.querySelector(".analyst-panes");
    const ta = root.querySelector("#composer-input");
    const sendBtn = root.querySelector(".composer-send");
    const composerBar = root.querySelector(".analyst-composer");
    const chatScroll = root.querySelector("#pane-chat .chat-scroll");
    const mcpPane = root.querySelector("#pane-mcp");
    const tmpl = root.querySelector("#chat-msg-template");
    const turnsSpan = root.querySelector("#analyst-turns");
    const ipSpan = root.querySelector("#analyst-ip");
    const ipInput = root.querySelector("#mcp-ip");
    const setBtn = root.querySelector(".mcp-set");
    const rfcInfo = root.querySelector("#rfc-info");
    const rfcSectionLabel = root.querySelector("#rfc-section-label");
    const rfcFootnote = root.querySelector("#rfc-footnote");
    const rfcModeSel = root.querySelector("#rfc-mode");
    /* Live query, not a snapshot: buildRfcChips() re-renders this row from
       the capture, so a cached array would go stale after the first build. */
    const rfcChips = { forEach: function (fn) { Array.from(root.querySelectorAll(".rfc-chip")).forEach(fn); } };
    const mcpQuick = root.querySelector("#mcp-quick");
    const divider = root.querySelector("#mcp-divider");

    const backendSel = root.querySelector(".analyst-config .analyst-select");
    const modelInput = root.querySelector(".analyst-input--model");
    const keyInput = root.querySelector(".analyst-input--key");
    const applyBtn = root.querySelector(".analyst-config .analyst-apply");
    const subModel = root.querySelector(".analyst-sub-model");
    const subVia = root.querySelector(".analyst-sub-via");

    let rfcToken = 0; // guards against stale lookup results

    /* Seed runtime state from the server-rendered DOM.
       switchIp stays empty until the user explicitly clicks Set,
       so the Set button is enabled when the input has a pre-filled value. */
    analystState.switchIp = "";
    if (turnsSpan) {
      const n = parseInt((turnsSpan.textContent || "").trim(), 10);
      analystState.turnCount = Number.isFinite(n) ? n : 0;
    }
    if (rfcModeSel) analystState.rfcMode = rfcModeSel.value === "exos" ? "exos" : "rfc";
    analystState.model = {
      backend: (backendSel && backendSel.value ? backendSel.value : "ollama").toLowerCase(),
      name: modelInput ? modelInput.value.trim() : "",
      key: keyInput ? keyInput.value : "",
    };
    updateTurns();

    tabs.forEach((tab) => {
      tab.tabIndex = tabKeyOf(tab) === analystState.activeTab ? 0 : -1;
    });
    updateSetBtn();

    /* =================================================================
       Delegated click listener (single)
       ================================================================= */
    root.addEventListener("click", (e) => {
      const t = e.target;

      const tab = t.closest(".analyst-tab");
      if (tab) { activateTab(tabKeyOf(tab)); return; }

      const chip = t.closest(".proto-chip");
      if (chip) { toggleChip(chip); return; }

      const suggest = t.closest(".suggest-card");
      if (suggest) {
        fillComposer(suggest.dataset.prompt || suggest.textContent.trim().replace(/^\S+\s*/, ""));
        return;
      }

      /* MCP quick-action buttons auto-send directly */
      const mcpQuickBtn = t.closest(".mcp-btn");
      if (mcpQuickBtn) {
        const prompt = mcpQuickBtn.dataset.prompt || mcpQuickBtn.textContent.trim();
        activateTab("mcp");
        if (ta) { ta.value = prompt; autoGrow(ta); }
        handleSend();
        return;
      }

      const quick = t.closest(".test-btn, .pcap-btn");
      if (quick) { fillComposer(quick.dataset.prompt || quick.textContent.trim()); return; }

      const banner = t.closest(".anomaly-banner");
      if (banner) {
        document.dispatchEvent(new CustomEvent("analyst:open-anomalies"));
        return;
      }

      const set = t.closest(".mcp-set");
      if (set) { if (!set.disabled) applyIp(); return; }

      const hide = t.closest(".mcp-hide");
      if (hide) { toggleQuickActions(); return; }

      if (t.closest(".composer-send")) { handleSend(); return; }
      if (t.closest(".composer-clear")) { clearContext(); return; }

      const apply = t.closest(".analyst-apply");
      if (apply) {
        if (apply.closest(".analyst-config")) applyConfigFromUI();
        else if (apply.closest(".rfc-lookup")) lookupRfcNumber();
        return;
      }

      const act = t.closest("[data-action]");
      if (act) {
        if (act.dataset.action === "widen") {
          root.classList.toggle("wide");
          document.dispatchEvent(new CustomEvent("analyst:widen"));
        } else if (act.dataset.action === "collapse") {
          /* Don't toggle "collapsed" on the panel — let the host handle
             hiding the sidebar.  This prevents a stale collapsed class
             from hiding content when the host re-shows the sidebar. */
          document.dispatchEvent(
            new CustomEvent("analyst:toggle", {
              detail: { collapsed: true },
            })
          );
        }
        return;
      }
    });

    /* =================================================================
       Targeted listeners
       ================================================================= */
    if (ta) {
      ta.addEventListener("input", () => autoGrow(ta));
      ta.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey) {
          e.preventDefault();
          handleSend();
        }
      });
    }
    if (ipInput) ipInput.addEventListener("input", updateSetBtn);
    if (tablist) tablist.addEventListener("keydown", onTabKeydown);
    if (rfcModeSel) rfcModeSel.addEventListener("change", onModeChange);
    if (divider) {
      divider.addEventListener("pointerdown", onDragStart);
      divider.addEventListener("keydown", onDividerKeydown);
    }

    /* =================================================================
       Dynamic protocol buttons from capture analysis
       ================================================================= */
    /* Built-in protocol → MCP query map (mirrors MCP_PROTO_MAP from host;
       self-contained so the panel works standalone) */
    var PROTO_QUERIES = {
      ARP:    { section: "Switching & VLANs", label: "ARP Table",       query: "Show the ARP table and check for unanswered entries" },
      STP:    { section: "Switching & VLANs", label: "STP Status",      query: "Show spanning tree status and topology change counters" },
      RSTP:   { section: "Switching & VLANs", label: "STP Status",      query: "Show spanning tree status and topology change counters" },
      MSTP:   { section: "Switching & VLANs", label: "MSTP Status",     query: "Show spanning tree status for MSTP" },
      LACP:   { section: "Switching & VLANs", label: "LAG/LACP",        query: "Show sharing (LAG) configuration and LACP counters" },
      LLDP:   { section: "Switching & VLANs", label: "LLDP Neighbors",  query: "Show LLDP neighbors detail with port descriptions" },
      CDP:    { section: "Switching & VLANs", label: "CDP Neighbors",   query: "Show CDP neighbors" },
      EDP:    { section: "Switching & VLANs", label: "EDP Neighbors",   query: "Show EDP neighbors" },
      IGMP:   { section: "Switching & VLANs", label: "IGMP Snooping",   query: "Show IGMP snooping configuration and group membership" },
      OSPF:   { section: "Routing & Protocols", label: "OSPF",          query: "Show OSPF neighbors and interface status" },
      BGP:    { section: "Routing & Protocols", label: "BGP",           query: "Show BGP neighbors and route summary" },
      RIP:    { section: "Routing & Protocols", label: "RIP",           query: "Show RIP configuration" },
      VRRP:   { section: "Routing & Protocols", label: "VRRP",          query: "Show VRRP status" },
      IPv6:   { section: "Routing & Protocols", label: "IPv6 Routes",   query: "Show the IPv6 routing table" },
      RADIUS: { section: "AAA & Security", label: "RADIUS",             query: "Show RADIUS statistics" },
      EAPoL:  { section: "AAA & Security", label: "802.1X",             query: "Show netlogin session status" },
      EAPOL:  { section: "AAA & Security", label: "802.1X",             query: "Show netlogin session status" },
      SNMP:   { section: "AAA & Security", label: "SNMP",               query: "Show SNMP configuration" },
      SSH:    { section: "AAA & Security", label: "SSH Sessions",       query: "Show SSH2 sessions" },
      TLS:    { section: "AAA & Security", label: "SSL/TLS",            query: "Show SSL/TLS configuration" },
      DHCP:   { section: "Services", label: "DHCP",                     query: "Show DHCP server configuration and binding table" },
      BOOTP:  { section: "Services", label: "DHCP",                     query: "Show DHCP server configuration and binding table" },
      DNS:    { section: "Services", label: "DNS",                      query: "Show DNS client configuration" },
      NTP:    { section: "Services", label: "NTP",                      query: "Show NTP status" },
      mDNS:   { section: "Services", label: "mDNS",                     query: "Show mDNS proxy status" },
    };
    /* IP protocol numbers (for IPv4-pNN style names) */
    var IPPROTO_NAMES = {
      "1": "ICMP", "2": "IGMP", "6": "TCP", "17": "UDP", "47": "GRE",
      "50": "ESP", "51": "AH", "58": "ICMPv6", "89": "OSPF", "132": "SCTP"
    };

    var _detectedFp = "";

    function getOrCreateDetected() {
      /* Try existing container first */
      var el = root.querySelector("#mcp-detected");
      if (el) return el;
      /* Create it dynamically — append to .mcp-quick-groups or #mcp-quick or mcpPane */
      var parent = root.querySelector(".mcp-quick-groups")
                || root.querySelector("#mcp-quick")
                || mcpPane;
      if (!parent) return null;
      el = document.createElement("div");
      el.id = "mcp-detected";
      el.className = "mcp-detected";
      parent.appendChild(el);
      return el;
    }

    /* =================================================================
       RFC tab: protocol chips built from the capture
       The MCP tab already derives its buttons from CTX.protocols; the RFC
       row was static markup (ARP/DHCP/TCP/SSH/LLDP/DNS/OSPF) and never
       consulted the capture, so a DHCP-only pcap still offered SSH/OSPF
       and hid anything actually present but not on the hard-coded list.
       ================================================================= */
    var _rfcChipFp = "";
    /* Capture-level protocol labels → the name to look an RFC up under. */
    var RFC_PROTO_ALIAS = {
      "DHCP-SERVER": "DHCP", "DHCP-CLIENT": "DHCP", "BOOTP": "DHCP",
      "SNMP-TRAP": "SNMP", "SNMPV1-TRAP": "SNMP", "SNMPV2-TRAP": "SNMP",
      "FTP-DATA": "FTP", "NBNS": "NetBIOS", "NETBIOS-DGM": "NetBIOS",
      "NETBIOS-SSN": "NetBIOS", "BROWSER": "SMB", "MDNS": "mDNS",
      "IPV6": "IPv6", "HTTPS": "TLS", "IMAPS": "IMAP", "POP3S": "POP3",
      "SMTPS": "SMTP", "RSTP": "STP", "MSTP": "STP"
    };
    /* Pseudo-labels the parser emits that have no RFC to look up. */
    function isLookupable(name) {
      if (!name) return false;
      if (/^ET-0x/i.test(name)) return false;      // unclassified ethertype
      if (/^IPv4[-?]/i.test(name)) return false;   // IPv4-pNN / IPv4?
      if (/^(unknown|other|data|\?)$/i.test(name)) return false;
      /* Leading digit allowed so names like "802.1X" / "6LoWPAN" survive. */
      return /^[A-Za-z0-9][\w.\/-]*$/.test(name);
    }
    function rfcCanonical(name) {
      var up = String(name).toUpperCase();
      if (RFC_PROTO_ALIAS[up]) return RFC_PROTO_ALIAS[up];
      return name;
    }

    function buildRfcChips() {
      var row = root.querySelector("#rfc-chip-row");
      if (!row) return;
      var protos = hostCtx().protocols || [];
      if (!protos.length) return;   // no capture context yet — keep the defaults

      /* Fold aliases together, keeping the capture's descending count order. */
      var seen = {}, ordered = [];
      protos.forEach(function (p) {
        if (!isLookupable(p.name)) return;
        var canon = rfcCanonical(p.name);
        if (seen[canon]) { seen[canon].count += (p.count || 0); return; }
        seen[canon] = { name: canon, count: p.count || 0 };
        ordered.push(seen[canon]);
      });
      if (!ordered.length) return;  // nothing lookupable — keep the defaults
      ordered = ordered.slice(0, 10);

      var fp = ordered.map(function (o) { return o.name + ":" + o.count; }).join(",");
      if (fp === _rfcChipFp) return;      // unchanged — don't clobber selection
      _rfcChipFp = fp;

      var sel = analystState.rfcProto;
      row.innerHTML = ordered.map(function (o) {
        return '<button type="button" class="proto-chip rfc-chip' +
               (o.name === sel ? " selected" : "") + '" data-proto="' + esc(o.name) +
               '" title="' + esc(o.name + " — " + o.count + " packet(s) in this capture") +
               '">' + esc(o.name) + ' <span class="rfc-chip-ct">' + o.count + "</span></button>";
      }).join("");

      var lbl = root.querySelector("#rfc-section-label");
      if (lbl && !lbl.querySelector(".mcp-detected-badge")) {
        lbl.innerHTML = "RFC Analysis &mdash; Pick a Protocol " +
                        '<span class="mcp-detected-badge">from capture</span>';
      }
    }

    function buildDetectedButtons() {
      var container = getOrCreateDetected();
      if (!container) return;
      /* Read from host globals or from window.MCP_PROTO_MAP if the host
         has a richer map than our built-in one */
      var hostMap = window.MCP_PROTO_MAP || {};
      var map = Object.keys(hostMap).length > 0 ? hostMap : PROTO_QUERIES;
      var ctx = hostCtx();
      var protos = ctx.protocols || [];
      if (!protos.length) { container.innerHTML = ""; return; }

      /* Fingerprint to avoid rebuilding on every tab switch */
      var fp = protos.map(function (p) { return p.name + ":" + p.count; }).join(",");
      if (fp === _detectedFp) return;
      _detectedFp = fp;

      /* Match detected protocols to queries */
      var matched = {};
      protos.forEach(function (p) {
        var m = map[p.name];
        /* Handle IPv4-pNN numeric protocol names */
        if (!m) {
          var numMatch = /^IPv4-p(\d+)$/.exec(p.name);
          if (numMatch && IPPROTO_NAMES[numMatch[1]]) {
            m = map[IPPROTO_NAMES[numMatch[1]]];
          }
        }
        if (!m) return;
        var key = m.section + "|" + m.label;
        if (!matched[key]) {
          matched[key] = { section: m.section, label: m.label, query: m.query, count: p.count, bytes: p.bytes || 0 };
        } else {
          matched[key].count += p.count;
          matched[key].bytes += (p.bytes || 0);
        }
      });

      if (!Object.keys(matched).length) { container.innerHTML = ""; return; }

      /* Group by section, sorted by packet count */
      var bySection = {};
      Object.keys(matched).forEach(function (k) {
        var m = matched[k];
        (bySection[m.section] = bySection[m.section] || []).push(m);
      });
      Object.keys(bySection).forEach(function (sec) {
        bySection[sec].sort(function (a, b) { return b.count - a.count; });
      });

      /* Render */
      var html = "";
      var order = ["Switching & VLANs", "Routing & Protocols", "AAA & Security", "Services"];
      order.forEach(function (sec) {
        var items = bySection[sec];
        if (!items || !items.length) return;
        html += '<p class="mcp-group-label mcp-group-label--detected">' + esc(sec) + ' <span class="mcp-detected-badge">from capture</span></p>';
        html += '<div class="mcp-btn-row">';
        items.forEach(function (m) {
          var badge = m.count >= 1000 ? (m.count / 1000).toFixed(1) + "k" : String(m.count);
          html += '<button type="button" class="mcp-btn mcp-btn--detected" data-prompt="' + esc(m.query) + '">'
                + esc(m.label)
                + '<span class="mcp-pkt-badge">' + badge + '</span>'
                + '</button>';
        });
        html += '</div>';
      });

      container.innerHTML = html;
    }

    /* Build on first MCP tab open and whenever tab switches to MCP */

    /* =================================================================
       Tabs
       ================================================================= */
    function tabKeyOf(tab) { return tab.id.replace("tab-", ""); }

    function activateTab(key) {
      if (!key) return;
      analystState.activeTab = key;
      tabs.forEach((tab) => {
        const selected = tabKeyOf(tab) === key;
        tab.setAttribute("aria-selected", selected ? "true" : "false");
        tab.tabIndex = selected ? 0 : -1;
      });
      panes.forEach((pane) => {
        pane.hidden = pane.id !== "pane-" + key;
      });
      if (ta) ta.placeholder = PLACEHOLDERS[key] || PLACEHOLDERS.chat;
      /* Build dynamic protocol buttons when MCP tab is shown */
      if (key === "mcp") buildDetectedButtons();
    }

    function onTabKeydown(e) {
      const current =
        tabs.indexOf(document.activeElement) !== -1
          ? tabs.indexOf(document.activeElement)
          : tabs.findIndex((t) => t.getAttribute("aria-selected") === "true");
      let next = current;
      switch (e.key) {
        case "ArrowRight":
        case "ArrowDown": next = (current + 1) % tabs.length; break;
        case "ArrowLeft":
        case "ArrowUp": next = (current - 1 + tabs.length) % tabs.length; break;
        case "Home": next = 0; break;
        case "End": next = tabs.length - 1; break;
        case "Enter":
        case " ":
        case "Spacebar":
          e.preventDefault();
          if (current > -1) activateTab(tabKeyOf(tabs[current]));
          return;
        default: return;
      }
      e.preventDefault();
      setRoving(tabs[next]);
    }

    function setRoving(tab) {
      tabs.forEach((t) => (t.tabIndex = t === tab ? 0 : -1));
      tab.focus();
    }

    /* =================================================================
       RFC / EXOS context mode + chips  ->  lookupRfc()
       ================================================================= */
    function onModeChange() {
      analystState.rfcMode = rfcModeSel.value === "exos" ? "exos" : "rfc";
      applyModeDefaults();
      if (analystState.rfcProto) {
        runLookup({ protocol: analystState.rfcProto, mode: analystState.rfcMode });
      }
    }

    function applyModeDefaults() {
      const d = MODE_DEFAULTS[analystState.rfcMode];
      if (rfcSectionLabel) rfcSectionLabel.textContent = d.label;
      if (rfcFootnote) rfcFootnote.textContent = d.footnote;
      if (!analystState.rfcProto) restoreCard();
    }

    function toggleChip(chip) {
      const proto = chip.dataset.proto;
      if (analystState.rfcProto === proto) {
        chip.classList.remove("selected");
        analystState.rfcProto = null;
        bumpToken();
        restoreCard();
      } else {
        rfcChips.forEach((c) => c.classList.remove("selected"));
        chip.classList.add("selected");
        analystState.rfcProto = proto;
        if (USE_STUBS) updateCardLocal(proto);
        else runLookup({ protocol: proto, mode: analystState.rfcMode });
      }
    }

    function lookupRfcNumber() {
      const input = root.querySelector(".rfc-lookup .analyst-input");
      const num = input ? input.value.trim() : "";
      if (!num) return;
      if (USE_STUBS) return;
      runLookup({ rfc_number: num, mode: analystState.rfcMode });
    }

    function bumpToken() { return ++rfcToken; }

    async function runLookup(params) {
      if (!rfcInfo) return;
      const mine = bumpToken();
      const label = params.rfc_number ? "RFC " + params.rfc_number : params.protocol;
      rfcInfo.innerHTML = "<p>" + esc(label + " — looking up…") + "</p>";
      try {
        const text = await lookupRfc(params);
        if (mine !== rfcToken) return;
        rfcInfo.innerHTML = mdToHtml(text);
      } catch (err) {
        if (mine !== rfcToken) return;
        rfcInfo.innerHTML = "<p>" + esc(describeError(err, false)) + "</p>";
      }
    }

    function updateCardLocal(proto) {
      // Stage-1B-style instant text (USE_STUBS only)
      if (!rfcInfo) return;
      const d = MODE_DEFAULTS[analystState.rfcMode];
      rfcInfo.innerHTML = "<p>" + esc(proto + " — " + d.card) + "</p>";
    }

    function restoreCard() {
      if (rfcInfo) rfcInfo.innerHTML = "<p>" + esc(MODE_DEFAULTS[analystState.rfcMode].card) + "</p>";
    }

    /* =================================================================
       Apply (config)
       ================================================================= */
    function applyConfigFromUI() {
      const backendLabel = backendSel && backendSel.value ? backendSel.value : "Ollama";
      const cfg = {
        backend: backendLabel.toLowerCase(),
        name: modelInput ? modelInput.value.trim() : "",
        key: keyInput ? keyInput.value : "",
      };
      analystState.model = cfg;
      if (subModel && cfg.name) subModel.textContent = cfg.name;
      if (subVia) subVia.textContent = "via " + backendLabel;
      applyConfig(cfg)
        .then(() => flashApply("Applied ✓"))
        .catch(() => flashApply("Failed"));
    }

    function flashApply(label) {
      if (!applyBtn) return;
      if (!applyBtn.dataset.label) applyBtn.dataset.label = applyBtn.textContent;
      applyBtn.textContent = label;
      applyBtn.disabled = true;
      setTimeout(() => {
        applyBtn.textContent = applyBtn.dataset.label || "Apply";
        applyBtn.disabled = false;
      }, 1500);
    }

    /* =================================================================
       Composer
       ================================================================= */
    function fillComposer(label) {
      if (!ta) return;
      ta.value = label;
      autoGrow(ta);
      ta.focus();
    }

    function autoGrow(el) {
      el.style.height = "auto";
      const cs = getComputedStyle(el);
      const line = parseFloat(cs.lineHeight) || 18;
      const pad = parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom);
      const border = parseFloat(cs.borderTopWidth) + parseFloat(cs.borderBottomWidth);
      const max = line * 5 + pad + border; // ~5 lines then scroll
      const h = Math.min(el.scrollHeight, max);
      el.style.height = h + "px";
      el.style.overflowY = el.scrollHeight > max ? "auto" : "hidden";
    }

    /* =================================================================
       Send — routes to sendChat() or sendMcpQuery() by active tab
       ================================================================= */
    async function handleSend() {
      if (!ta || analystState.sending) return;
      const isMcp = analystState.activeTab === "mcp";
      /* Asked from the RFC / EXOS tab -> ground in that corpus only */
      const scope =
        analystState.activeTab === "rfc" ? analystState.rfcMode : "";
      if (!isMcp && analystState.turnCount >= TURN_LIMIT) return;
      const msg = ta.value.trim();
      if (!msg) return;
      const container = isMcp ? getMcpResults() : chatScroll;

      analystState.sending = true;
      try {
        if (!isMcp && analystState.activeTab !== "chat") activateTab("chat");

        ta.value = "";
        autoGrow(ta);

        addUserBubble(msg, container, isMcp);
        const thinking = addThinkingBubble(container);
        scrollChat();

        let reply;
        try {
          reply = isMcp ? await sendMcpQuery(msg) : await sendChat(msg, scope);
        } catch (err) {
          setErrorText(thinking, describeError(err, isMcp));
          ta.value = msg;
          autoGrow(ta);
          scrollChat();
          return;
        }

        if (isMcp) {
          setMonoText(thinking, reply);
        } else {
          setAssistantText(thinking, reply);
          analystState.turnCount += 1;
          updateTurns();
          analystState.messages.push(
            { role: "user", text: msg },
            { role: "assistant", text: reply }
          );
          if (analystState.turnCount >= TURN_LIMIT) lockComposer();
        }
        scrollChat();
      } finally {
        analystState.sending = false;
      }
    }

    function getMcpResults() {
      let box = mcpPane.querySelector(".mcp-results");
      if (!box) {
        box = document.createElement("div");
        box.className = "mcp-results";
        mcpPane.appendChild(box);
      }
      return box;
    }

    function cloneMsg(role) {
      const el = tmpl.content.firstElementChild.cloneNode(true);
      el.setAttribute("data-role", role);
      return el;
    }

    function addUserBubble(text, container, mono) {
      const el = cloneMsg("user");
      if (mono) el.classList.add("mcp-input");
      el.textContent = text;
      container.appendChild(el);
      return el;
    }

    function addThinkingBubble(container) {
      const el = cloneMsg("assistant");
      el.classList.add("msg-thinking");
      el.innerHTML =
        '<span class="thinking" aria-label="Thinking">' +
        '<span class="dot"></span><span class="dot"></span><span class="dot"></span>' +
        "</span>";
      container.appendChild(el);
      return el;
    }

    function setAssistantText(el, text) {
      el.classList.remove("msg-thinking");
      el.innerHTML = mdToHtml(text);
    }
    function setMonoText(el, text) {
      el.classList.remove("msg-thinking");
      el.classList.add("mcp-output");

      /* ---- Render MCP response with markdown + table detection ---- */
      var lines = text.split("\n");
      var html = [];
      var tableLines = [];

      function escHtml(s) {
        return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
      }

      /* A row is a markdown/ASCII separator (|---|---|, ===, etc.) — skip it. */
      function isSepRow(ln) {
        var t = ln.trim();
        return t !== "" && /[-–—=_]/.test(t) && /^[\s|:+.\-–—=_]+$/.test(t);
      }

      /* Split one line into cells. Prefer pipe delimiters; otherwise fall back
         to runs of 2+ spaces / tabs (fixed-width CLI columns). */
      function splitCells(ln) {
        var t = ln.replace(/\s+$/, "");
        if (t.indexOf("|") !== -1) {
          return t.replace(/^\s*\|/, "").replace(/\|\s*$/, "")
                  .split("|").map(function (c) { return c.trim(); });
        }
        return t.trim().split(/\s{2,}|\t+/).map(function (c) { return c.trim(); });
      }

      /* Parse tabular text into a real HTML <table>, keeping EVERY row (the
         input is the complete, verbatim tool output — nothing is summarised).
         Returns null when the text isn't table-shaped, so callers fall back to
         a monospace <pre>. */
      function tableFromLines(rawLines) {
        var rows = [];
        for (var i = 0; i < rawLines.length; i++) {
          var ln = rawLines[i];
          if (!ln.trim() || isSepRow(ln)) continue;
          rows.push(splitCells(ln));
        }
        if (rows.length < 2) return null;              // need header + a data row
        var headerCols = rows[0].length;
        if (headerCols < 2) return null;               // single column ⇒ not a table
        /* Confidence guard: only render a grid when columns line up. If rows
           split into ragged counts (unreliable fixed-width parse), fall back to
           a monospace <pre> — still the complete, verbatim output, just not a
           grid — rather than show a misaligned table. */
        var consistent = rows.filter(function (r) { return r.length === headerCols; }).length;
        if (consistent < Math.ceil(rows.length * 0.75)) return null;
        var ncol = headerCols;
        rows.forEach(function (r) { if (r.length > ncol) ncol = r.length; });

        var out = ['<div class="mcp-table-wrap"><table class="mcp-data-table"><thead><tr>'];
        var header = rows[0];
        for (var c = 0; c < ncol; c++) out.push("<th>" + escHtml(header[c] != null ? header[c] : "") + "</th>");
        out.push("</tr></thead><tbody>");
        for (var r = 1; r < rows.length; r++) {
          out.push("<tr>");
          for (var d = 0; d < ncol; d++) out.push("<td>" + escHtml(rows[r][d] != null ? rows[r][d] : "") + "</td>");
          out.push("</tr>");
        }
        out.push("</tbody></table></div>");
        return out.join("");
      }

      function flushTable() {
        if (!tableLines.length) return;
        var tbl = tableFromLines(tableLines);
        html.push(tbl || ('<pre class="mcp-table-pre">'
                  + tableLines.map(escHtml).join("\n") + "</pre>"));
        tableLines = [];
      }

      /* ---- JSON output → collapsible, syntax-highlighted tree ------------ */
      function jsonIsScalar(v) { return v === null || typeof v !== "object"; }

      function jsonScalar(v) {
        if (v === null) return '<span class="j-null">null</span>';
        var t = typeof v;
        if (t === "string")  return '<span class="j-str">"' + escHtml(v) + '"</span>';
        if (t === "number")  return '<span class="j-num">' + escHtml(String(v)) + '</span>';
        if (t === "boolean") return '<span class="j-bool">' + v + '</span>';
        return '<span class="j-str">"' + escHtml(String(v)) + '"</span>';
      }

      /* One-line preview for a collapsed object: a few identifying scalars so
         a long list (VLANs, interfaces) is scannable without expanding. */
      function jsonPreview(obj) {
        var prefer = ["id", "name", "vlanId", "tag", "interfaceName",
                      "ipAddress", "port", "key", "type"];
        var picked = [], keys = Object.keys(obj);
        prefer.forEach(function (k) {
          if (picked.length < 3 && obj[k] !== undefined && jsonIsScalar(obj[k])) picked.push(k);
        });
        for (var i = 0; i < keys.length && picked.length < 3; i++) {
          if (picked.indexOf(keys[i]) === -1 && jsonIsScalar(obj[keys[i]])) picked.push(keys[i]);
        }
        return picked.map(function (k) {
          return '<span class="j-key">' + escHtml(k) + '</span>: ' + jsonScalar(obj[k]);
        }).join('<span class="j-sep"> · </span>');
      }

      /* label is pre-built HTML (a key or an index badge), or "". Only the
         root (depth 0) is expanded; deeper nodes start collapsed so multi-item
         output reads as a scannable list you drill into. */
      function jsonNode(value, label, depth) {
        var lbl = label ? label + " " : "";
        if (jsonIsScalar(value)) {
          return '<div class="j-row">' + lbl + jsonScalar(value) + "</div>";
        }
        var openAttr = depth === 0 ? " open" : "";
        if (Array.isArray(value)) {
          if (!value.length) return '<div class="j-row">' + lbl + '<span class="j-punc">[ ]</span></div>';
          var aHead = "<summary>" + lbl + '<span class="j-punc">[</span>'
                    + '<span class="j-count">' + value.length + "</span>"
                    + '<span class="j-punc">]</span></summary>';
          var aBody = "";
          for (var i = 0; i < value.length; i++) {
            aBody += jsonNode(value[i], '<span class="j-idx">' + i + "</span>", depth + 1);
          }
          return '<details class="j-node"' + openAttr + ">" + aHead
               + '<div class="j-body">' + aBody + "</div></details>";
        }
        var keys = Object.keys(value);
        if (!keys.length) return '<div class="j-row">' + lbl + '<span class="j-punc">{ }</span></div>';
        var oHead = "<summary>" + lbl + '<span class="j-preview">' + jsonPreview(value) + "</span></summary>";
        var oBody = "";
        keys.forEach(function (k) {
          oBody += jsonNode(value[k], '<span class="j-key">' + escHtml(k) + "</span>:", depth + 1);
        });
        return '<details class="j-node"' + openAttr + ">" + oHead
             + '<div class="j-body">' + oBody + "</div></details>";
      }

      /* Returns tree HTML for real JSON objects/arrays, else null so callers
         fall back to table / <pre>. The {/[ gate avoids treating a bare number
         or quoted string (valid JSON, but not tree-worthy) as JSON. */
      function jsonTree(raw) {
        var t = raw.trim();
        if (!t || (t[0] !== "{" && t[0] !== "[")) return null;
        var v;
        try { v = JSON.parse(t); } catch (e) { return null; }
        if (!v || typeof v !== "object") return null;
        return '<div class="j-tree">' + jsonNode(v, "", 0) + "</div>";
      }

      function fmtLine(line) {
        var s = escHtml(line);
        /* Headings ### text */
        var hm = s.match(/^(#{1,4})\s+(.+)$/);
        if (hm) {
          return '<span class="mcp-heading">' + hm[2] + '</span>';
        }
        /* Bold **text** */
        s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
        /* Inline code `text` */
        s = s.replace(/`([^`]+)`/g, '<code class="mcp-inline-code">$1</code>');
        /* Leading dash/bullet → styled bullet */
        s = s.replace(/^(\s*)[-–•]\s+/, '$1<span class="mcp-bullet">•</span> ');
        /* Leading * bullet (single asterisk) */
        s = s.replace(/^(\s*)\*\s+/, '$1<span class="mcp-bullet">•</span> ');
        return s;
      }

      /* Fenced blocks (```) carry the verbatim switch output. Reproduce it as a
         real table (every row preserved); fall back to a monospace <pre> only
         when the content isn't table-shaped. */
      var inFence = false;
      var fenceLines = [];
      function flushFence() {
        if (!inFence) return;
        var raw = fenceLines.join("\n");
        var tree = jsonTree(raw);                    // JSON → collapsible tree
        if (tree) {
          html.push(tree);
        } else {
          var tbl = tableFromLines(fenceLines);      // tabular → aligned table
          html.push(tbl || ('<pre class="mcp-table-pre">'  // else verbatim <pre>
                    + fenceLines.map(escHtml).join("\n") + "</pre>"));
        }
        fenceLines = [];
        inFence = false;
      }

      for (var i = 0; i < lines.length; i++) {
        var ln = lines[i];

        if (/^\s*```/.test(ln)) {
          if (inFence) { flushFence(); }
          else { flushTable(); inFence = true; fenceLines = []; }
          continue;
        }
        if (inFence) { fenceLines.push(ln); continue; }

        var isPipe = /^\s*\|/.test(ln);
        var isSep = /^\s*\|[\s\-–—:]+\|/.test(ln);

        if (isPipe || isSep) {
          tableLines.push(ln);
        } else {
          flushTable();
          if (ln.trim() === "") {
            html.push("");
          } else {
            html.push(fmtLine(ln));
          }
        }
      }
      flushTable();
      flushFence();   /* close an unterminated fence */

      el.innerHTML = html.join("<br>");
    }
    function setErrorText(el, text) {
      el.classList.remove("msg-thinking");
      el.classList.add("msg-error");
      el.textContent = text;
    }

    function scrollChat() {
      if (panesScroll) panesScroll.scrollTop = panesScroll.scrollHeight;
    }
    function updateTurns() {
      if (turnsSpan) turnsSpan.textContent = String(analystState.turnCount);
    }

    function lockComposer() {
      if (sendBtn) sendBtn.disabled = true;
      if (ta) ta.disabled = true;
      if (!root.querySelector("#analyst-turn-notice")) {
        const n = document.createElement("div");
        n.id = "analyst-turn-notice";
        n.className = "composer-notice";
        n.textContent = "Turn limit reached — clear context (✕) to continue.";
        composerBar.parentNode.insertBefore(n, composerBar);
      }
    }

    /* =================================================================
       Clear (reset to first-load state)
       ================================================================= */
    function clearContext() {
      chatScroll.querySelectorAll(".msg").forEach((m) => m.remove());
      const mcpResults = mcpPane.querySelector(".mcp-results");
      if (mcpResults) mcpResults.remove();

      rfcChips.forEach((c) => c.classList.remove("selected"));
      analystState.rfcProto = null;
      bumpToken();
      restoreCard();

      analystState.turnCount = 0;
      analystState.messages = [];
      updateTurns();

      if (sendBtn) sendBtn.disabled = false;
      if (ta) {
        ta.disabled = false;
        ta.value = "";
        autoGrow(ta);
        ta.placeholder = PLACEHOLDERS[analystState.activeTab] || PLACEHOLDERS.chat;
      }
      const notice = root.querySelector("#analyst-turn-notice");
      if (notice) notice.remove();

      document.dispatchEvent(new CustomEvent("analyst:context-cleared"));
    }

    /* =================================================================
       MCP: Set IP + quick-actions collapse
       ================================================================= */
    function updateSetBtn() {
      if (!setBtn || !ipInput) return;
      const v = ipInput.value.trim();
      setBtn.disabled = v === "" || v === analystState.switchIp;
    }
    function applyIp() {
      const v = ipInput.value.trim();
      if (!v) return;
      analystState.switchIp = v;
      if (ipSpan) ipSpan.textContent = v;
      updateSetBtn();
      /* Show confirmation in the MCP results area */
      const container = getMcpResults();
      const el = cloneMsg("assistant");
      el.classList.add("mcp-output");
      el.textContent = "\u2705 Switch IP set to " + v + ". All queries will target this switch.";
      container.appendChild(el);
      scrollChat();
      /* Flash the Set button text as confirmation */
      if (setBtn) {
        setBtn.textContent = "Set \u2713";
        setTimeout(function () { setBtn.textContent = "Set"; }, 1200);
      }
    }
    function toggleQuickActions() {
      analystState.quickActionsOpen = !analystState.quickActionsOpen;
      const collapsed = !analystState.quickActionsOpen;
      if (mcpQuick) mcpQuick.classList.toggle("quick-collapsed", collapsed);
      const btn = root.querySelector(".mcp-hide");
      if (btn) btn.textContent = collapsed ? "▼ Show" : "▲ Hide";
    }

    /* =================================================================
       MCP divider — drag + keyboard resize
       ================================================================= */
    function quickBounds() {
      const viewport = panesScroll ? panesScroll.clientHeight : 480;
      return { min: MIN_SPLIT, max: Math.max(MIN_SPLIT, viewport - MIN_SPLIT) };
    }
    function setQuickHeight(h) {
      if (!mcpQuick) return;
      const b = quickBounds();
      const clamped = Math.max(b.min, Math.min(h, b.max));
      analystState.mcpSplit = clamped;
      mcpQuick.style.height = clamped + "px";
      mcpQuick.style.overflowY = "auto";
      if (divider) divider.setAttribute("aria-valuenow", String(Math.round(clamped)));
    }

    function onDividerKeydown(e) {
      if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
      e.preventDefault();
      const cur = mcpQuick.getBoundingClientRect().height;
      setQuickHeight(cur + (e.key === "ArrowDown" ? 20 : -20));
    }

    function onDragStart(e) {
      if (!mcpQuick) return;
      e.preventDefault();
      const startY = e.clientY;
      const startH = mcpQuick.getBoundingClientRect().height;

      root.classList.add("mcp-dragging");
      try { divider.setPointerCapture(e.pointerId); } catch (_) {}

      function onMove(ev) { setQuickHeight(startH + (ev.clientY - startY)); }
      function onUp(ev) {
        root.classList.remove("mcp-dragging");
        try { divider.releasePointerCapture(ev.pointerId); } catch (_) {}
        divider.removeEventListener("pointermove", onMove);
        divider.removeEventListener("pointerup", onUp);
        divider.removeEventListener("pointercancel", onUp);
      }
      divider.addEventListener("pointermove", onMove);
      divider.addEventListener("pointerup", onUp);
      divider.addEventListener("pointercancel", onUp);
    }

    /* =================================================================
       Initial protocol button build + deferred retry
       ================================================================= */
    /* Build immediately if CTX is already populated */
    buildDetectedButtons();
    buildRfcChips();
    /* CTX may load after init (async), so retry a few times */
    var _retries = 0;
    var _retryTimer = setInterval(function () {
      buildDetectedButtons();
      buildRfcChips();
      _retries++;
      if (_retries >= 15 || (_detectedFp !== "" && _rfcChipFp !== "")) {
        clearInterval(_retryTimer);
      }
    }, 800);
  }
})();
