/**
 * Enterprise Network Topology Map — Force-Directed Graph Engine
 * Pure Canvas2D, no external dependencies.
 * Reads: window.TL_DATA, window.NM_RISK, window.NM_PKTS, window.CMAP
 */
(function () {
  "use strict";

  /* ─── State ─────────────────────────────────────────────────────────── */
  var S = {
    nodes: [], edges: [], particles: [],
    tx: 0, ty: 0, tk: 1,
    tick: 0, settled: false,
    drag: null, pan: null, hover: null,
    animId: null, wired: false,
    canvas: null, ctx: null, wrap: null
  };

  /* ─── Graph builder from TL_DATA ───────────────────────────────────── */
  function buildGraph() {
    var nm = {}, em = {};
    /* Access globals defined in the inline <script> by bare name first (top-level
       const/var bindings are reachable from subsequent scripts without window.), 
       then fall back to window property (set by our window.TL_DATA=TL_DATA line). */
    var _td  = (typeof TL_DATA  !== 'undefined' ? TL_DATA  : null) || window.TL_DATA  || [];
    var RISK = (typeof NM_RISK  !== 'undefined' ? NM_RISK  : null) || window.NM_RISK  || {};
    var PKTS = (typeof NM_PKTS  !== 'undefined' ? NM_PKTS  : null) || window.NM_PKTS  || {};
    _td.forEach(function (p) {
      if (!p.src || !p.dst || p.src === p.dst) return;
      [p.src, p.dst].forEach(function (ip) {
        if (!nm[ip]) nm[ip] = { id: ip, pkts: PKTS[ip] || 0, risk: RISK[ip] || 0, protos: {}, degree: 0 };
      });
      nm[p.src].protos[p.proto] = (nm[p.src].protos[p.proto] || 0) + 1;
      var ek = p.src < p.dst ? p.src + "|" + p.dst : p.dst + "|" + p.src;
      if (!em[ek]) em[ek] = { src: p.src, dst: p.dst, pkts: 0, protos: {} };
      em[ek].pkts++;
      em[ek].protos[p.proto] = (em[ek].protos[p.proto] || 0) + 1;
    });

    var nArr = Object.values(nm)
      .sort(function (a, b) { return b.pkts - a.pkts; })
      .slice(0, 40);
    var nIdx = {};
    nArr.forEach(function (n, i) { nIdx[n.id] = i; n.idx = i; });

    var eArr = Object.values(em)
      .filter(function (e) { return nIdx[e.src] !== undefined && nIdx[e.dst] !== undefined; })
      .map(function (e) {
        var dp = Object.keys(e.protos).sort(function (a, b) { return e.protos[b] - e.protos[a]; })[0] || "TCP";
        return { src: e.src, dst: e.dst, pkts: e.pkts, dp: dp, si: nIdx[e.src], ti: nIdx[e.dst] };
      })
      .sort(function (a, b) { return b.pkts - a.pkts; })
      .slice(0, 90);

    eArr.forEach(function (e) { nArr[e.si].degree++; nArr[e.ti].degree++; });
    return { nodes: nArr, edges: eArr };
  }

  /* ─── Force-directed layout ─────────────────────────────────────────── */
  function layoutInit(W, H) {
    var cx = W / 2, cy = H / 2;
    S.nodes.forEach(function (n, i) {
      var a = (2 * Math.PI * i / S.nodes.length) - Math.PI / 2;
      var r = Math.min(W, H) * 0.32;
      n.x = cx + r * Math.cos(a) + (Math.random() - 0.5) * 28;
      n.y = cy + r * Math.sin(a) + (Math.random() - 0.5) * 28;
      n.vx = 0; n.vy = 0;
    });
  }

  function layoutStep(W, H) {
    var K = 65, L = 115, DAMP = 0.78, CC = 0.009;
    var cx = W / 2, cy = H / 2;
    S.nodes.forEach(function (n) { n.fx = (cx - n.x) * CC; n.fy = (cy - n.y) * CC; });
    for (var i = 0; i < S.nodes.length; i++) {
      for (var j = i + 1; j < S.nodes.length; j++) {
        var dx = S.nodes[j].x - S.nodes[i].x || 0.01;
        var dy = S.nodes[j].y - S.nodes[i].y || 0.01;
        var d = Math.sqrt(dx * dx + dy * dy) || 1;
        var f = K * K / (d * d);
        var fx = f * dx / d, fy = f * dy / d;
        S.nodes[i].fx -= fx; S.nodes[i].fy -= fy;
        S.nodes[j].fx += fx; S.nodes[j].fy += fy;
      }
    }
    S.edges.forEach(function (e) {
      var a = S.nodes[e.si], b = S.nodes[e.ti];
      var dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      var f = (d - L) * 0.04;
      var fx = f * dx / d, fy = f * dy / d;
      a.fx += fx; a.fy += fy; b.fx -= fx; b.fy -= fy;
    });
    var mv = 0;
    S.nodes.forEach(function (n) {
      if (n.pinned) return;
      n.vx = (n.vx + n.fx) * DAMP; n.vy = (n.vy + n.fy) * DAMP;
      n.x += n.vx; n.y += n.vy;
      mv = Math.max(mv, Math.abs(n.vx) + Math.abs(n.vy));
    });
    return mv;
  }

  /* ─── Visual helpers ────────────────────────────────────────────────── */
  function nRad(n) { return Math.max(11, Math.min(20, 9 + Math.log1p(n.degree) * 4)); }
  function nCol(n) {
    if (n.risk >= 70) return "#ff453a";
    if (n.risk >= 35) return "#ff9f0a";
    if (n.degree >= 6) return "#0a84ff";
    if (n.degree >= 3) return "#bf5af2";
    return "#64d2ff";
  }

  /* ─── Render ─────────────────────────────────────────────────────────── */
  function draw() {
    var c = S.canvas, ctx = S.ctx;
    if (!c || !ctx) return;
    var pr = window.devicePixelRatio || 1;
    ctx.save();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = "#060c18";
    ctx.fillRect(0, 0, c.width, c.height);

    /* Subtle grid */
    var gs = 40 * S.tk * pr;
    var gox = ((S.tx * pr) % gs + gs) % gs, goy = ((S.ty * pr) % gs + gs) % gs;
    ctx.strokeStyle = "rgba(20,35,60,.48)"; ctx.lineWidth = 0.5;
    for (var gx = gox; gx < c.width; gx += gs) { ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, c.height); ctx.stroke(); }
    for (var gy = goy; gy < c.height; gy += gs) { ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(c.width, gy); ctx.stroke(); }

    ctx.restore(); ctx.save();
    ctx.setTransform(S.tk * pr, 0, 0, S.tk * pr, S.tx * pr, S.ty * pr);

    /* Edges */
    S.edges.forEach(function (e) {
      var a = S.nodes[e.si], b = S.nodes[e.ti];
      var col = ((typeof CMAP !== 'undefined' ? CMAP : null) || window.CMAP || {})[e.dp] || "#334155";
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y);
      ctx.strokeStyle = col + "44";
      ctx.lineWidth = Math.max(0.8, Math.min(3, Math.log1p(e.pkts) * 0.5));
      ctx.stroke();
    });

    /* Animated packet dots */
    S.particles.forEach(function (p) {
      var x = p.sx + (p.tx - p.sx) * p.t, y = p.sy + (p.ty - p.sy) * p.t;
      ctx.beginPath(); ctx.arc(x, y, 2.5 / S.tk, 0, Math.PI * 2);
      ctx.fillStyle = p.col + "cc";
      ctx.shadowColor = p.col; ctx.shadowBlur = 6 / S.tk;
      ctx.fill(); ctx.shadowBlur = 0;
    });

    /* Nodes */
    var phase = (S.tick / 70) % 1;
    S.nodes.forEach(function (n) {
      var r = nRad(n), col = nCol(n), hov = S.hover === n;

      /* Outer glow */
      if (hov || n.degree > 0) {
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 8, 0, Math.PI * 2);
        ctx.fillStyle = col + (hov ? "25" : "0d"); ctx.fill();
      }

      /* Pulsing status ring */
      var ra = n.risk >= 35 ? (0.28 + 0.36 * Math.sin(phase * Math.PI * 2)) : 0.18;
      var rh = Math.round(ra * 255).toString(16).padStart(2, "0");
      ctx.beginPath(); ctx.arc(n.x, n.y, r + 3, 0, Math.PI * 2);
      ctx.strokeStyle = col + rh; ctx.lineWidth = 1.5; ctx.stroke();

      /* Node fill */
      var g = ctx.createRadialGradient(n.x - r * 0.3, n.y - r * 0.3, r * 0.1, n.x, n.y, r);
      g.addColorStop(0, col + "cc"); g.addColorStop(1, col + "55");
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
      ctx.fillStyle = g; ctx.fill();
      ctx.strokeStyle = col; ctx.lineWidth = 1.5; ctx.stroke();

      /* Label */
      var lbl = n.id.length > 14 ? n.id.slice(0, 12) + "\u2026" : n.id;
      ctx.fillStyle = hov ? "#fff" : "#94a3b8";
      ctx.font = (hov ? "bold " : "") + Math.max(7, Math.min(9, 7 + S.tk)) + "px IBM Plex Mono,monospace";
      ctx.textAlign = "center"; ctx.textBaseline = "top";
      ctx.fillText(lbl, n.x, n.y + r + 3);
    });

    ctx.restore();

    /* Stats overlay */
    ctx.save(); ctx.setTransform(1, 0, 0, 1, 0, 0);
    var pr2 = pr;
    var ow = 140 * pr2, oh = 54 * pr2, ox = 8 * pr2, oy = (c.height - oh - 6 * pr2);
    ctx.fillStyle = "rgba(6,12,24,.82)"; ctx.fillRect(ox, oy, ow, oh);
    ctx.strokeStyle = "rgba(100,210,255,.14)"; ctx.lineWidth = pr2;
    ctx.strokeRect(ox, oy, ow, oh);
    ctx.fillStyle = "#64d2ff"; ctx.font = "bold " + (9 * pr2) + "px IBM Plex Mono,monospace"; ctx.textAlign = "left";
    ctx.fillText(S.nodes.length + " Devices  \u00b7  " + S.edges.length + " Links", ox + 7 * pr2, oy + 9 * pr2);
    ctx.fillStyle = "#475569"; ctx.font = (7.5 * pr2) + "px IBM Plex Mono,monospace";
    ctx.fillText("Scroll=Zoom  Drag=Pan/Node", ox + 7 * pr2, oy + 24 * pr2);
    ctx.fillText((S.tk * 100).toFixed(0) + "% zoom  \u00b7  " + (S.settled ? "Stable" : "Sim\u2026"), ox + 7 * pr2, oy + 39 * pr2);
    ctx.restore();
  }

  /* ─── Particle spawner ──────────────────────────────────────────────── */
  function spawnParticle() {
    if (Math.random() > 0.35 || !S.edges.length) return;
    var e = S.edges[Math.floor(Math.random() * Math.min(S.edges.length, 25))];
    var a = S.nodes[e.si], b = S.nodes[e.ti];
    S.particles.push({
      sx: a.x, sy: a.y, tx: b.x, ty: b.y, t: 0,
      speed: 0.007 + Math.random() * 0.013,
      col: ((typeof CMAP !== 'undefined' ? CMAP : null) || window.CMAP || {})[e.dp] || "#0a84ff"
    });
    if (S.particles.length > 55) S.particles.shift();
  }

  /* ─── Animation loop ────────────────────────────────────────────────── */
  function loop() {
    S.animId = requestAnimationFrame(loop); S.tick++;
    var w = S.wrap.clientWidth || 400, h = S.wrap.clientHeight || 320;
    if (!S.settled) {
      var mv = layoutStep(w, h);
      if (S.tick > 220 || mv < 0.08) { S.settled = true; zoomFit(); }
    }
    spawnParticle();
    S.particles.forEach(function (p) { p.t += p.speed; });
    S.particles = S.particles.filter(function (p) { return p.t <= 1; });
    draw();
  }

  /* ─── Zoom to fit ───────────────────────────────────────────────────── */
  function zoomFit() {
    if (!S.nodes.length) return;
    var w = S.wrap.clientWidth || 400, h = S.wrap.clientHeight || 320;
    var xs = S.nodes.map(function (n) { return n.x; });
    var ys = S.nodes.map(function (n) { return n.y; });
    var x0 = Math.min.apply(null, xs), x1 = Math.max.apply(null, xs);
    var y0 = Math.min.apply(null, ys), y1 = Math.max.apply(null, ys);
    var pad = 55, k = Math.min((w - pad * 2) / ((x1 - x0) || 1), (h - pad * 2) / ((y1 - y0) || 1), 2.4);
    k = Math.max(0.25, k);
    S.tk = k; S.tx = w / 2 - k * (x0 + x1) / 2; S.ty = h / 2 - k * (y0 + y1) / 2;
  }

  /* ─── Hit testing & tooltip ─────────────────────────────────────────── */
  function cpos(e) { var r = S.canvas.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; }
  function wpos(cx, cy) { return { x: (cx - S.tx) / S.tk, y: (cy - S.ty) / S.tk }; }
  function hitNode(wx, wy) {
    var best = null, bd = Infinity;
    S.nodes.forEach(function (n) {
      var d = Math.hypot(n.x - wx, n.y - wy);
      if (d < nRad(n) + 6 && d < bd) { bd = d; best = n; }
    });
    return best;
  }

  function showTip(n, cx, cy) {
    var tt = document.getElementById("nm-tooltip"); if (!tt) return;
    var protos = Object.keys(n.protos).sort(function (a, b) { return n.protos[b] - n.protos[a]; });
    var dp = protos.slice(0, 3).join(", ") || "\u2014";
    var rc = n.risk >= 70 ? "#ff453a" : n.risk >= 35 ? "#ff9f0a" : "#30d158";
    var rl = n.risk >= 70 ? "Critical" : n.risk >= 35 ? "Elevated" : "Healthy";
    var roleIcon = n.degree >= 8 ? "\u{1F5A7}" : n.degree >= 4 ? "\u{1F4BB}" : "\u{1F5A5}";
    tt.innerHTML = "<div style=\"font:700 9px IBM Plex Mono,monospace;color:#64d2ff;margin-bottom:6px;letter-spacing:.07em\">" + roleIcon + " DEVICE</div>"
      + "<div style=\"display:grid;grid-template-columns:auto 1fr;row-gap:3px;column-gap:9px;font-size:10px\">"
      + "<span style=\"color:#475569\">IP</span><b style=\"color:#e2e8f0;font:600 10px IBM Plex Mono,monospace\">" + n.id + "</b>"
      + "<span style=\"color:#475569\">Packets</span><span style=\"color:#e2e8f0\">" + n.pkts.toLocaleString() + "</span>"
      + "<span style=\"color:#475569\">Connections</span><span style=\"color:#e2e8f0\">" + n.degree + "</span>"
      + "<span style=\"color:#475569\">Protocols</span><span style=\"color:#e2e8f0\">" + dp + "</span>"
      + "<span style=\"color:#475569\">AI Risk</span><span style=\"color:" + rc + "\">" + rl + (n.risk ? " (" + n.risk + ")" : "") + "</span>"
      + "</div>";
    var left = cx + 14, top = cy - 8;
    if (left + 190 > S.canvas.offsetWidth) left = cx - 200;
    tt.style.left = Math.max(4, left) + "px";
    tt.style.top = Math.max(4, top) + "px";
    tt.style.display = "block";
  }
  function hideTip() { var tt = document.getElementById("nm-tooltip"); if (tt) tt.style.display = "none"; }

  /* ─── Resize canvas ─────────────────────────────────────────────────── */
  function resize() {
    var pr = window.devicePixelRatio || 1;
    var w = S.wrap.clientWidth || 400, h = S.wrap.clientHeight || 320;
    S.canvas.width = w * pr; S.canvas.height = h * pr;
    S.canvas.style.width = w + "px"; S.canvas.style.height = h + "px";
  }

  /* ─── Wire events (once) ────────────────────────────────────────────── */
  function wireEvents() {
    if (S.wired) return; S.wired = true;
    var c = S.canvas;
    c.style.cursor = "grab";

    c.addEventListener("wheel", function (e) {
      e.preventDefault();
      var pos = cpos(e), f = e.deltaY < 0 ? 1.12 : 0.89;
      var nk = Math.max(0.2, Math.min(4, S.tk * f));
      S.tx = pos.x - (pos.x - S.tx) * (nk / S.tk);
      S.ty = pos.y - (pos.y - S.ty) * (nk / S.tk);
      S.tk = nk;
    }, { passive: false });

    c.addEventListener("mousedown", function (e) {
      var pos = cpos(e), wp = wpos(pos.x, pos.y), hit = hitNode(wp.x, wp.y);
      if (hit) { S.drag = hit; hit.pinned = true; c.style.cursor = "grabbing"; }
      else { S.pan = { ox: pos.x - S.tx, oy: pos.y - S.ty }; c.style.cursor = "grabbing"; }
    });

    c.addEventListener("mousemove", function (e) {
      var pos = cpos(e);
      if (S.drag) {
        var wp = wpos(pos.x, pos.y); S.drag.x = wp.x; S.drag.y = wp.y; S.drag.vx = 0; S.drag.vy = 0;
      } else if (S.pan) {
        S.tx = pos.x - S.pan.ox; S.ty = pos.y - S.pan.oy;
      } else {
        var wp2 = wpos(pos.x, pos.y), hit = hitNode(wp2.x, wp2.y);
        if (hit !== S.hover) { S.hover = hit; c.style.cursor = hit ? "pointer" : "grab"; }
        if (hit) showTip(hit, pos.x, pos.y); else hideTip();
      }
    });

    c.addEventListener("mouseup", function () {
      if (S.drag) { S.drag.pinned = false; S.drag = null; }
      S.pan = null; c.style.cursor = "grab";
    });

    c.addEventListener("mouseleave", function () {
      hideTip(); S.hover = null;
      if (S.drag) { S.drag.pinned = false; S.drag = null; }
      S.pan = null; c.style.cursor = "grab";
    });

    var bfit = document.getElementById("nm-btn-fit");
    var bzi = document.getElementById("nm-btn-zi");
    var bzo = document.getElementById("nm-btn-zo");
    if (bfit) bfit.addEventListener("click", zoomFit);
    if (bzi) bzi.addEventListener("click", function () { S.tk = Math.min(4, S.tk * 1.3); });
    if (bzo) bzo.addEventListener("click", function () { S.tk = Math.max(0.2, S.tk * 0.77); });

    if (window.ResizeObserver) {
      new ResizeObserver(function () { resize(); zoomFit(); }).observe(S.wrap);
    }
  }

  /* ─── Public init ───────────────────────────────────────────────────── */
  function init() {
    var c = document.getElementById("net-diagram");
    var wrap = document.getElementById("nm-wrap");
    if (!c || !wrap) return;

    S.canvas = c; S.ctx = c.getContext("2d"); S.wrap = wrap;
    resize();

    var g = buildGraph();
    S.nodes = g.nodes; S.edges = g.edges;
    S.particles = []; S.tick = 0; S.settled = false;

    if (S.animId) { cancelAnimationFrame(S.animId); S.animId = null; }

    if (!S.nodes.length) {
      S.ctx.fillStyle = "#060c18"; S.ctx.fillRect(0, 0, c.width, c.height);
      S.ctx.fillStyle = "#334155"; S.ctx.font = "12px IBM Plex Mono,monospace";
      S.ctx.textAlign = "center"; S.ctx.fillText("No IP data in this capture", c.width / 2, c.height / 2);
      return;
    }

    var w = wrap.clientWidth || 400, h = wrap.clientHeight || 320;
    layoutInit(w, h);
    for (var i = 0; i < 170; i++) layoutStep(w, h);
    zoomFit();
    wireEvents();

    var st = document.getElementById("nm-status");
    if (st) st.textContent = S.nodes.length + " hosts \u00b7 " + S.edges.length + " flows \u00b7 drag nodes \u00b7 scroll to zoom";

    loop();
  }

  /* ─── Expose engine ─────────────────────────────────────────────────── */
  window._NM_ENGINE = { init: init, zoomFit: zoomFit, state: S };

  /* If init was requested before this script loaded */
  if (window._nmPending) {
    window._nmPending = false;
    init();
  }
})();
