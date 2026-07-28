"""parsers — Modular protocol parser package.

This package extends (but does not replace) the existing _parse_one() logic
in the core analyser. Each layer module registers its parsers via ParserRegistry.

Public API
----------
    from parsers import registry_dispatch, ParserRegistry, ParseContext

Integration pattern (in _parse_one):
    try:
        from parsers import registry_dispatch
        extra_layers = registry_dispatch(raw_bytes, pkt_dict)
        if extra_layers:
            pkt_dict["layers"].extend(extra_layers)
    except ImportError:
        pass

See docs/skills/protocol-parsing.md for the full parser architecture spec.
"""

# Populated in Phase 2 — stub only
__all__: list = []
