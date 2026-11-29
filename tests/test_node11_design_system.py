"""Automated NODE-11 verification tests for Chimera DESIGN.md (OrionX AI) & Swiss Industrial UI."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DESIGN_MD = REPO_ROOT / "DESIGN.md"
AGENTS_MD = REPO_ROOT / "agents.md"
UI_PY = REPO_ROOT / "apps" / "rea-studio" / "ui.py"


def _load_ui() -> Any:
    spec = importlib.util.spec_from_file_location("node11_ui_mod", UI_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["node11_ui_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_design_md_codifies_orionx_ai_chimera_system() -> None:
    assert DESIGN_MD.is_file(), "Missing DESIGN.md at Chimera monorepo root"
    text = DESIGN_MD.read_text(encoding="utf-8")
    for marker in (
        "OrionX AI",
        "Chimera",
        "Swiss Industrial Telemetry",
        "Pre-KvK Hard Rule",
        "Anti-AI-Slop Blacklist",
        "tabular-nums",
        "cubic-bezier(0.22, 1, 0.36, 1)",
    ):
        assert marker in text, f"Missing expected DESIGN.md marker: {marker}"
    assert "DESIGN.md" in AGENTS_MD.read_text(encoding="utf-8")


def test_studio_ui_conforms_to_design_md_and_pre_kvk_rules() -> None:
    mod = _load_ui()
    html = mod.render_studio_html("app")
    assert "OrionX AI" in html
    assert "OrionX AI Technologies" not in html
    assert not re.search(r"\bkvk\b", html, re.IGNORECASE), "UI must not render KvK claims while OrionX AI is pre-KvK"
    assert "<svg" in html
    assert "tabular-nums" in html
    assert "cubic-bezier(0.22, 1, 0.36, 1)" in html
    assert "prefers-reduced-motion" in html
    # Zero indigo/purple AI-slop hex codes
    for slop_hex in ("#6366f1", "#8b5cf6", "#a855f7"):
        assert slop_hex not in html.lower()
