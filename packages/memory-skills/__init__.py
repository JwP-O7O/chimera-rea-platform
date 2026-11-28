"""Memory-skills package exposing seeded architectural & harness patterns."""

from __future__ import annotations

try:
    from .seed import (
        DEFAULT_CATALOG_PATH,
        get_pattern_by_source,
        get_pattern_catalog_metadata,
        load_seed_patterns,
        search_patterns,
    )
except ImportError:
    import sys
    from pathlib import Path

    _SEED_DIR = str(Path(__file__).resolve().parent / "seed")
    if _SEED_DIR not in sys.path:
        sys.path.insert(0, _SEED_DIR)
    from loader import (
        DEFAULT_CATALOG_PATH,
        get_pattern_by_source,
        get_pattern_catalog_metadata,
        load_seed_patterns,
        search_patterns,
    )

__all__ = [
    "DEFAULT_CATALOG_PATH",
    "load_seed_patterns",
    "search_patterns",
    "get_pattern_by_source",
    "get_pattern_catalog_metadata",
]
