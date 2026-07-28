/* =========================================================================
   analyst-bridge.js — connects the AI Protocol Analyst panel's custom
   events to the host dashboard's existing global functions. Loaded with
   `defer` so goView / _sbCollapse / _sbCycleSize are already defined.
   Keeps the panel component itself host-agnostic.
   ========================================================================= */
(function () {
  "use strict";
  function bridge(name, fn) {
    document.addEventListener(name, function () {
      try { fn(); } catch (e) { /* host fn absent — ignore */ }
    });
  }
  // "Click to investigate" on the anomaly banner → open the Anomalies view
  bridge("analyst:open-anomalies", function () {
    if (typeof goView === "function") {
      goView("anomalies", document.getElementById("nb-anomalies"));
    }
  });
  // Header close (✕) → hide the panel entirely (toolbar button reopens it)
  bridge("analyst:toggle", function () {
    if (typeof _toggleAnalystPanel === "function") _toggleAnalystPanel(false);
    else if (typeof _sbCollapse === "function") _sbCollapse();
  });
  // Header expand (⛶) → cycle the app sidebar width
  bridge("analyst:widen", function () {
    if (typeof _sbCycleSize === "function") _sbCycleSize();
  });

  /* --- Self-healing: whenever the sidebar becomes visible, clear any
         stale "collapsed" class so the panel content always renders. --- */
  function healPanel() {
    var panel = document.getElementById("ai-analyst");
    if (panel) panel.classList.remove("collapsed");
  }

  // Wrap _toggleAnalystPanel so reopen always heals
  if (typeof window._toggleAnalystPanel === "function") {
    var _origToggle = window._toggleAnalystPanel;
    window._toggleAnalystPanel = function (force) {
      _origToggle(force);
      var sb = document.getElementById("sb");
      var isOpen = sb && !sb.classList.contains("sb-hidden");
      if (isOpen) healPanel();
    };
  }

  // Wrap _sbExpand so sidebar expand always heals
  if (typeof window._sbExpand === "function") {
    var _origExpand = window._sbExpand;
    window._sbExpand = function () {
      _origExpand();
      healPanel();
    };
  }

  /* --- Default: panel hidden on page load (user opens via toolbar) --- */
  var sb = document.getElementById("sb");
  if (sb && !sb.classList.contains("sb-hidden")) {
    sb.classList.add("sb-hidden");
    var btn = document.getElementById("ai-analyst-toggle");
    if (btn) btn.classList.remove("on");
  }
})();
