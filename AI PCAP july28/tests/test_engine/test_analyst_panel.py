"""Regression guard: every dashboard must ship the AI Analyst panel.

Background — the panel markup used to live inline in make_html() only, so the
classic dashboard was the only page that had it. When `/` started redirecting
to `/v2`, the default view silently rendered with no panel at all and nothing
failed; the bug was only visible by eye. These tests make that failure loud.

The important one is test_every_html_generator_ships_the_panel: it discovers
HTML generators from the source rather than testing a fixed list, so a *new*
dashboard added later cannot quietly repeat the same mistake.
"""

import ast
import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENTRY = os.path.join(ROOT, "AI_PCAP_merged.py")
PCAP = os.path.join(ROOT, "sample_pcaps", "icmp", "correct_icmp_request_reply.pcap")

# Markup + assets that together make the panel actually work. Asserting on the
# <aside> alone would pass for a panel with no CSS or JS behind it.
REQUIRED = [
    '<aside id="ai-analyst"',
    "/frontend/components/ai-analyst.css",
    "/frontend/components/ai-analyst.js",
    "/frontend/components/analyst-mount.js",
    "/frontend/components/analyst-bridge.js",
]

# Full-document generators that legitimately have no panel: the pre-capture
# welcome screen, the "no capture loaded" / render-error stubs, and the Phase 0
# auth pages (login/register are shown pre-authentication — no dashboard chrome).
# Anything else emitting a <!DOCTYPE html> is a dashboard and must carry the panel.
NO_PANEL_EXPECTED = {"_make_welcome_html", "_do_GET_v2", "_login_html", "_register_html"}


@pytest.fixture(scope="module")
def engine():
    """Import the analyzer with its AI pipeline stubbed out.

    _run_ai_pipeline makes live LLM calls: slow, and it makes analyse() output
    differ run to run. The panel doesn't depend on it, so it's stubbed to keep
    these tests fast and deterministic.
    """
    spec = importlib.util.spec_from_file_location("_analyzer_under_test", ENTRY)
    mod = importlib.util.module_from_spec(spec)
    argv = sys.argv
    sys.argv = ["AI_PCAP_merged.py", "--no-browser"]
    try:
        try:
            spec.loader.exec_module(mod)
        except SystemExit:
            pass  # arg parsing may exit; the module is loaded either way
    finally:
        sys.argv = argv
    mod._run_ai_pipeline = lambda *a, **k: {}
    return mod


@pytest.fixture(scope="module")
def analysis(engine):
    if not os.path.isfile(PCAP):
        pytest.skip("sample pcap missing: %s" % PCAP)
    return engine.analyse(engine.parse_all(engine.read_pcap(PCAP)))


def test_classic_dashboard_ships_the_panel(engine, analysis):
    html = engine.make_html(analysis, PCAP, None)
    for marker in REQUIRED:
        assert marker in html, "classic dashboard is missing %s" % marker


def test_panel_is_injected_once_not_twice(engine, analysis):
    """_inject_analyst must no-op on a page that already has the panel."""
    once = engine.make_html(analysis, PCAP, None)
    twice = engine._inject_analyst(once, "m", "ollama", "f.pcap", None)
    assert twice == once
    assert once.count('<aside id="ai-analyst"') == 1


def test_inject_leaves_non_documents_alone(engine):
    """A fragment with no </head>/</body> must pass through untouched rather
    than get broken markup appended."""
    frag = "<div>not a document</div>"
    assert engine._inject_analyst(frag, "m", "ollama", "f.pcap", None) == frag


def test_panel_visibility_has_a_single_mechanism(engine, analysis):
    """Panel visibility is owned by the .sb-hidden class, which the stylesheet
    enforces with display:none!important.

    The toolbar's 🤖 button used to toggle sb.style.display instead. An inline
    display:flex loses to that !important rule, so the button could never open
    the panel — it was dead on every click. Any code that drives #sb's inline
    display is that bug coming back.
    """
    html = engine.make_html(analysis, PCAP, None)
    assert "#sb.sb-hidden" in html, "the .sb-hidden rule vanished"
    assert "sb.style.display =" not in html, (
        "something toggles #sb via inline style.display; visibility must go "
        "through _toggleAnalystPanel()/.sb-hidden or it will silently lose to "
        "the !important rule"
    )


def test_exactly_one_analyst_toggle(engine, analysis):
    """One button, one handler.

    The toolbar used to carry two: #ai-analyst-toggle (class-based, worked) and
    #ai-toggle calling toggleAiPanel() (inline-display, permanently dead). Two
    controls for one panel is how they drifted apart unnoticed.
    """
    html = engine.make_html(analysis, PCAP, None)
    assert html.count('id="ai-analyst-toggle"') == 1, "expected exactly one toggle button"
    assert 'id="ai-toggle"' not in html, "the duplicate toggle button is back"
    assert "toggleAiPanel" not in html, "the dead second toggle handler is back"
    assert html.count("_toggleAnalystPanel()") >= 1


def test_export_actions_are_not_duplicated(engine, analysis):
    """Exports go through dlExport() (fetch+blob, keeps the SPA in place).

    The Import group also carried a stale <a href="/export/..."> set, so every
    export appeared twice in the toolbar and the two copies behaved differently.
    """
    html = engine.make_html(analysis, PCAP, None)
    for kind in ("json", "csv", "pcap"):
        assert '<a href="/export/%s"' % kind not in html, (
            "duplicate %s export link is back in the toolbar" % kind
        )


def test_every_html_generator_ships_the_panel():
    """Discover full-document generators statically and require each to either
    contain the panel or call _inject_analyst.

    This is the future-proofing check: add a new dashboard and forget the
    panel, and this fails without anyone having to remember to extend a list.
    """
    src = open(ENTRY, encoding="utf-8", errors="surrogateescape").read()
    lines = src.split("\n")
    offenders = []
    for node in ast.walk(ast.parse(src)):
        if not isinstance(node, ast.FunctionDef):
            continue
        body = "\n".join(lines[node.lineno - 1:node.end_lineno])
        if "<!DOCTYPE html" not in body and "<!doctype html" not in body:
            continue
        if node.name in NO_PANEL_EXPECTED:
            continue
        # Either build the panel into the page (classic embeds it in its #sb
        # sidebar) or inject it into finished HTML (every other dashboard).
        if any(t in body for t in
               ("_inject_analyst", "_analyst_panel_html", 'id="ai-analyst"')):
            continue
        offenders.append("%s (line %d)" % (node.name, node.lineno))

    assert not offenders, (
        "These functions emit a full HTML document but do not include the AI "
        "Analyst panel: %s. Call _inject_analyst(html, ...) before returning, "
        "or add the name to NO_PANEL_EXPECTED if it is not a dashboard."
        % ", ".join(offenders)
    )
