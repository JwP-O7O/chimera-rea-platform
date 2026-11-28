"""Read-only loader and search API for seeded REA Studio memory-skill patterns."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent / "harvested_patterns_catalog.json"


def _resolve_catalog_path(catalog_path: str | Path | None = None) -> Path:
    if catalog_path is None:
        return DEFAULT_CATALOG_PATH
    return Path(catalog_path)


def load_seed_patterns(catalog_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load and return deep copies of all seeded pattern catalog entries (read-only)."""
    path = _resolve_catalog_path(catalog_path)
    if not path.is_file():
        raise FileNotFoundError(f"Seed catalog file not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"Seed catalog must be a JSON array, got {type(raw).__name__}")
    return [copy.deepcopy(entry) for entry in raw if isinstance(entry, dict)]


def _entry_searchable_text(entry: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("source_name", "core_architecture_summary"):
        val = entry.get(key)
        if isinstance(val, str):
            parts.append(val)
    prompts = entry.get("extracted_prompts_or_rules")
    if isinstance(prompts, list):
        parts.extend(str(p) for p in prompts)
    dag = entry.get("recommended_dag_task")
    if isinstance(dag, dict):
        parts.extend(str(v) for v in dag.values())
    top_patterns = entry.get("top_patterns")
    if isinstance(top_patterns, list):
        for pat in top_patterns:
            if isinstance(pat, dict):
                parts.extend(str(v) for v in pat.values())
    return "\n".join(parts).lower()


def search_patterns(query: str, catalog_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Case-insensitive literal substring search across seeded pattern entries."""
    if not isinstance(query, str):
        return []
    needle = query.strip().lower()
    if not needle or "\x00" in needle:
        return []
    entries = load_seed_patterns(catalog_path=catalog_path)
    return [copy.deepcopy(entry) for entry in entries if needle in _entry_searchable_text(entry)]


def get_pattern_by_source(source_name: str, catalog_path: str | Path | None = None) -> dict[str, Any] | None:
    """Return a deep copy of the catalog entry matching source_name (case-insensitive)."""
    if not isinstance(source_name, str) or not source_name.strip():
        return None
    target = source_name.strip().lower()
    for entry in load_seed_patterns(catalog_path=catalog_path):
        if str(entry.get("source_name", "")).strip().lower() == target:
            return entry
    return None


def get_pattern_catalog_metadata(catalog_path: str | Path | None = None) -> dict[str, Any]:
    """Summarize seeded catalog entry and pattern counts."""
    entries = load_seed_patterns(catalog_path=catalog_path)
    total_top_patterns = sum(
        len(entry.get("top_patterns", []))
        for entry in entries
        if isinstance(entry.get("top_patterns"), list)
    )
    return {
        "catalog_path": str(_resolve_catalog_path(catalog_path)),
        "entry_count": len(entries),
        "top_pattern_count": total_top_patterns,
        "sources": [str(entry.get("source_name", "")) for entry in entries],
    }


__all__ = [
    "DEFAULT_CATALOG_PATH",
    "load_seed_patterns",
    "search_patterns",
    "get_pattern_by_source",
    "get_pattern_catalog_metadata",
]
