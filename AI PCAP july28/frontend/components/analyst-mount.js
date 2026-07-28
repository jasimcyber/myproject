/* =========================================================================
   analyst-mount.js — gives the AI Protocol Analyst panel its own scaffold.

   The panel's CSS wants a sized flex parent ("fill a flex parent (e.g. the
   app's #sb sidebar)" — ai-analyst.css). The classic dashboard supplies that
   parent inline: a #sb sidebar sitting in the #app grid, plus a toolbar
   button wired to _toggleAnalystPanel(). No other page has any of that, so
   dropping the panel markup into one produced a collapsed, un-openable
   panel.

   This module supplies the missing scaffold when — and only when — the host
   page didn't. Classic still has #sb, so nothing here fires there and its
   layout is untouched. Any other dashboard (v2 today, whatever comes next)
   gets a fixed-position host with the same id and classes, so the existing
   wiring in ai-analyst.js and analyst-bridge.js keeps working unchanged.

   Must load BEFORE analyst-bridge.js: the bridge resolves #sb at parse time.
   ========================================================================= */
(function () {
  "use strict";

  var panel = document.getElementById("ai-analyst");
  if (!panel) return;                 // page doesn't include the panel
  if (panel.closest("#sb")) return;   // classic — host already present

  /* ---- Host container -------------------------------------------------
     Reuses id="sb" deliberately. ai-analyst.js resolves its parent with
     root.closest("#sb") and analyst-bridge.js with getElementById("sb"),
     so matching that contract keeps both host-agnostic. We only get here
     when no #sb exists, so this can never duplicate the id. */
  var host = document.createElement("div");
  host.id = "sb";
  host.className = "analyst-standalone sb-hidden";
  panel.parentNode.insertBefore(host, panel);
  host.appendChild(panel);

  /* ---- Toggle ---------------------------------------------------------
     Classic defines _toggleAnalystPanel inline; pages without the sidebar
     have no such global. Define it only if absent so we never shadow the
     host's own implementation. */
  if (typeof window._toggleAnalystPanel !== "function") {
    window._toggleAnalystPanel = function (force) {
      var open = (typeof force === "boolean")
        ? force
        : host.classList.contains("sb-hidden");
      host.classList.toggle("sb-hidden", !open);
      if (btn) btn.classList.toggle("on", open);
    };
  }

  /* ---- Launcher -------------------------------------------------------
     Classic renders #ai-analyst-toggle in its toolbar. Standalone pages
     have no toolbar to render into, so the panel brings its own button. */
  var btn = document.getElementById("ai-analyst-toggle");
  if (!btn) {
    btn = document.createElement("button");
    btn.type = "button";
    btn.id = "ai-analyst-toggle";
    btn.className = "analyst-fab";
    btn.title = "Show / hide the AI Analyst panel";
    btn.setAttribute("aria-label", "Show / hide the AI Analyst panel");
    btn.innerHTML = "✦ AI Analyst";
    btn.addEventListener("click", function () {
      window._toggleAnalystPanel();
    });
    document.body.appendChild(btn);
  }
})();
