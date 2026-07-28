/* =========================================================================
   topology-dock.js — floating multi-switch capture switcher.

   When Option 1 captures from several switches at once, each switch's
   analysis and the merged analysis are published as PCAP slots server-side
   (see _bg_multi_capture / _merge_multi_switch_results). This dock renders
   the pills that flip the dashboard between them.

   The styling already existed in wireshark-parity.css (.topology-dock /
   .pill / .pill.active) but nothing ever built the markup, so the dock
   never appeared. This supplies the markup + wiring only.

   Switching reuses the existing POST /api/switch-pcap slot endpoint, so
   there is no new activation path to keep in sync.
   ========================================================================= */
(function () {
  "use strict";

  var POLL_MS = 4000;      // multi-capture finishes asynchronously
  var MAX_IDLE_POLLS = 75; // ~5 min of polling when nothing multi-switch exists
  var idlePolls = 0;
  var lastFp = "";
  var timer = null;

  /* Stable colour per switch so a given device keeps its dot across renders. */
  var DOT_COLORS = ["#10B981", "#3B82F6", "#F59E0B", "#EC4899", "#8B5CF6", "#06B6D4"];

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  function getDock() {
    var el = document.getElementById("topology-dock");
    if (el) return el;
    el = document.createElement("div");
    el.id = "topology-dock";
    el.className = "topology-dock";
    /* Fixed, bottom-centre. Inline so the dock works even if a host page
       ships an older wireshark-parity.css without the positioning rules. */
    el.style.cssText =
      "position:fixed;bottom:18px;z-index:8000;display:none;" +
      "max-width:calc(100vw - 40px);overflow-x:auto";
    document.body.appendChild(el);
    return el;
  }

  /* Centre over the content column, not the viewport. The shell is a 3-column
     grid (nav | #main | analyst panel), so a plain left:50% sits noticeably
     off-centre under the charts whenever either side panel is showing. */
  function position(el) {
    var main = document.getElementById("main") || document.querySelector("main");
    var rect = main && main.getBoundingClientRect();
    if (rect && rect.width > 240) {
      el.style.left = Math.round(rect.left + rect.width / 2) + "px";
    } else {
      el.style.left = "50%";
    }
    el.style.transform = "translateX(-50%)";
  }

  function render(data) {
    var dock = getDock();
    var slots = data.slots || [];

    /* Drive off PCAP_SLOTS, not MULTI_CAPTURE_STATES. There are two
       multi-switch code paths: the multi2 one that is actually wired to the UI
       (it writes PCAP_SLOTS['sw_<ip>'] + 'merged' and leaves MULTI_CAPTURE_STATES
       empty), and the older MULTI_CAPTURE_* one. Reading the slot list covers
       both and matches what _build_view_switcher_html() keyed off. */
    var haveMerged = slots.indexOf("merged") >= 0;
    var usable = slots.filter(function (k) { return k.indexOf("sw_") === 0; })
                      .map(function (k) { return k.slice(3); });
    if (usable.length < 2 && !haveMerged) { dock.style.display = "none"; return false; }

    var active = data.active || "";
    var fp = (haveMerged ? "M," : "") + usable.join(",") + "|" + active;
    if (fp === lastFp) return true;      // unchanged — don't stomp on focus
    lastFp = fp;

    var html = '<span class="dock-label">Topology</span>';
    if (haveMerged) {
      html += '<button type="button" class="pill' + (active === "merged" ? " active" : "") +
              '" data-slot="merged" title="Unified view of every switch\'s packets, time-ordered">' +
              '<span class="dot" style="background:' + DOT_COLORS[0] + '"></span>Merged</button>';
    }
    usable.forEach(function (ip, i) {
      var st = (data.switches || {})[ip] || {};
      var n = st.packets;
      var slot = "sw_" + ip;
      html += '<button type="button" class="pill' + (active === slot ? " active" : "") +
              '" data-slot="' + esc(slot) + '" title="' + esc(ip) +
              (n != null ? " — " + n + " packets" : "") + '">' +
              '<span class="dot" style="background:' +
              DOT_COLORS[(i + 1) % DOT_COLORS.length] + '"></span>' + esc(ip) + "</button>";
    });
    dock.innerHTML = html;
    dock.style.display = "inline-flex";
    position(dock);
    return true;
  }

  /* Delegated so pills rebuilt by a later poll stay clickable. */
  document.addEventListener("click", function (e) {
    var pill = e.target.closest && e.target.closest("#topology-dock .pill");
    if (!pill) return;
    var slot = pill.dataset.slot;
    if (!slot || pill.classList.contains("active")) return;
    var dock = document.getElementById("topology-dock");
    if (dock) dock.style.opacity = ".55";
    fetch("/api/switch-pcap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ slot: slot }),
    })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d && d.ok) {
          /* Re-render against the newly active slot. Classic dashboard only —
             that is where the full analysis views live. */
          window.location = "/?classic=1";
        } else {
          if (dock) dock.style.opacity = "";
          alert("Could not switch capture: " + ((d && d.error) || "unknown error"));
        }
      })
      .catch(function (err) {
        if (dock) dock.style.opacity = "";
        alert("Could not switch capture: " + err);
      });
  });

  function poll() {
    fetch("/api/multi-capture-status")
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (!d) return;
        var shown = render(d);
        /* Stop polling once nothing multi-switch has appeared for a while, so
           single-capture sessions don't poll forever. Any running capture
           keeps the loop alive. */
        var running = Object.keys(d.switches || {}).some(function (ip) {
          return d.switches[ip] && d.switches[ip].running;
        });
        if (shown || running) idlePolls = 0; else idlePolls++;
        if (idlePolls >= MAX_IDLE_POLLS && timer) { clearInterval(timer); timer = null; }
      })
      .catch(function () { /* endpoint absent on this build — stay quiet */ });
  }

  function start() {
    poll();
    timer = setInterval(poll, POLL_MS);
    var rt;
    window.addEventListener("resize", function () {
      clearTimeout(rt);
      rt = setTimeout(function () {
        var el = document.getElementById("topology-dock");
        if (el && el.style.display !== "none") position(el);
      }, 120);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
