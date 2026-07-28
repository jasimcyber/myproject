"""Regression guards for classic-dashboard controls that were silently dead.

Both bugs here shared a shape: the control rendered fine and looked clickable,
but its handler either didn't exist or didn't reach the code that acts on it.
Nothing errored visibly, so only clicking in a browser revealed them.
"""

import os

import pytest

from .test_analyst_panel import PCAP, analysis, engine  # noqa: F401  (fixtures)


@pytest.fixture(scope="module")
def classic_html(engine, analysis):  # noqa: F811
    return engine.make_html(analysis, PCAP, None)


# ── New Capture button ────────────────────────────────────────────────────────

def test_new_capture_navigates_to_welcome(classic_html):
    """The sidebar button shipped as a console.log placeholder and did nothing.

    /?new=1 is the route that serves the welcome/capture page; plain / bounces
    back to the dashboard whenever a capture is already loaded.
    """
    assert "function newCapture()" in classic_html
    assert "/?new=1" in classic_html, "newCapture() no longer targets the welcome route"
    assert "Placeholder: implement actual new capture" not in classic_html, (
        "newCapture() is a stub again"
    )


def test_welcome_route_exists(engine):  # noqa: F811
    """Guards the other half: the button's target must actually be served."""
    import inspect

    src = inspect.getsource(engine._do_GET_v2)
    assert "new=1" in src, "the /?new=1 route handler is gone"


# ── Protocol quick-filter chips ───────────────────────────────────────────────

def test_proto_selection_set_is_declared(classic_html):
    """_protoSel was referenced by qProto/_syncProtoBtn/clearFilter and declared
    nowhere, so the first chip click threw ReferenceError and did nothing."""
    assert "const _protoSel=new Set()" in classic_html, (
        "_protoSel declaration is missing — chip clicks will throw ReferenceError"
    )


def test_render_table_honours_proto_selection(classic_html):
    """Declaring the set isn't enough: renderTable() filtered on the text box
    only, so selected chips had no effect on the rows."""
    body = classic_html.split("function renderTable(")[1].split("function ")[0]
    assert "_protoSel" in body, (
        "renderTable() ignores _protoSel — chips would highlight but not filter"
    )
    assert "_protoSel.size" in body, "expected a guard for 'no chips selected'"


def test_proto_selection_is_in_the_render_signature(classic_html):
    """renderTable() early-returns when its signature is unchanged. If the chip
    selection isn't in that signature, a chip click can be skipped as a no-op."""
    sig = classic_html.split("const _sig=")[1].split(";")[0]
    assert "_protoSel" in sig, (
        "chip selection missing from the render signature — clicks may be "
        "skipped by the 'nothing changed' short-circuit"
    )


def test_chips_are_wired_to_the_toggle_handler(classic_html):
    assert 'class="ws-proto-chip"' in classic_html
    assert "onclick=\"qProto(" in classic_html
    assert "function qProto(" in classic_html


# ── Packet Summary TIME column ────────────────────────────────────────────────

def test_time_column_shows_relative_seconds(classic_html):
    """The column header promises "Seconds since the first captured packet",
    but renderTable() emitted the raw epoch (1783376665.1117) — unreadable, and
    identical in its first 6 digits on every row.
    """
    assert "_fmtRelTs(p.ts)" in classic_html, "TIME cell no longer renders relative seconds"
    assert "p.ts.toFixed(4)}</td>" not in classic_html, "raw epoch is back in the TIME cell"
    assert "const _TS0=" in classic_html, "capture start time not computed"


def test_time_column_has_wall_clock_tooltip(classic_html):
    assert "_fmtWallTs(p.ts)" in classic_html
    assert "Wall clock:" in classic_html


def test_broken_timestamp_patch_is_not_reinjected(classic_html):
    """timestamp-fix.js assumed ALL_PKTS was an array. It is an object keyed by
    packet id, so `if(!ALL_PKTS.length) return` fired on its first line and the
    patch never ran. It also rewrote the "#" cell instead of TIME. Re-injecting
    it would put post-render DOM surgery back in conflict with renderTable.
    """
    assert 'src="/frontend/components/timestamp-fix.js"' not in classic_html


# ── Mark / bookmark indicator ─────────────────────────────────────────────────

def test_mark_star_does_not_hijack_the_protocol_stripe(classic_html):
    """wireshark-parity.css owns td:first-child::before as a 3px absolutely
    positioned protocol stripe. Putting content:'★ ' on that same pseudo-element
    rendered the star inside a 3px box (clipped by overflow:hidden) and wiped
    out the stripe. The star needs its own layer.
    """
    css = classic_html.replace(" ", "").replace("\n", "")
    assert "tr.bookmarkedtd:first-child::after{content:'★'" in css, (
        "the ★ is not on its own ::after layer"
    )
    assert "tr.bookmarkedtd:first-child::before{content:'★" not in css, (
        "the ★ is hijacking the protocol stripe's ::before again"
    )


def test_marked_stripe_has_no_clipped_glow():
    """The amber glow was a box-shadow on a 3px element inside an
    overflow:hidden cell — it could only ever render as a smear."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    css = open(os.path.join(here, "frontend", "components", "wireshark-parity.css"),
               encoding="utf-8").read().replace(" ", "").replace("\n", "")
    assert "ws-markedtd:first-child::before{background:#F59E0B!important;}" in css


def test_row_id_lookup_uses_data_id():
    """Marking resolved the packet id by parsing the "#" cell's text. Anything
    that decorates that column (the ★, an inserted micro-column) would make it
    mark the wrong packet. <tr data-id> is authoritative."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    js = open(os.path.join(here, "frontend", "components", "wireshark-parity.js"),
              encoding="utf-8").read()
    assert "function _rowPktId(row)" in js
    assert "row.dataset.id" in js
    # every row->id lookup must go through the helper; the only remaining
    # querySelector('td') is that helper's own fallback
    assert js.count("querySelector('td')") == 1, (
        "a row-id lookup still parses the # cell text directly"
    )
    assert js.count("_rowPktId(row)") >= 4
