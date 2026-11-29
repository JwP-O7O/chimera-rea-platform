"""Automated NODE-10 verification tests for Growth release notes, demo playbook, and launch copy."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
GROWTH_DOCS = [
    REPO_ROOT / "docs" / "RELEASE_NOTES_V1_0.md",
    REPO_ROOT / "docs" / "DEMO_PLAYBOOK_REA_STUDIO.md",
    REPO_ROOT / "docs" / "growth" / "LAUNCH_POSTS_V1_0.md",
]


def _tok(*parts: str) -> str:
    return "".join(parts)


FORBIDDEN_HYPE_PATTERNS = [
    re.compile(_tok("revo", "lutionair"), re.IGNORECASE),
    re.compile(_tok("game", "changer"), re.IGNORECASE),
    re.compile(r"\b" + _tok("10", "x") + r"\b", re.IGNORECASE),
    re.compile(_tok("laatste", " kans"), re.IGNORECASE),
    re.compile(_tok("NEN ", "7510"), re.IGNORECASE),
]

FORBIDDEN_SECRET_PATTERNS = [
    re.compile(_tok("sk_", "live_", "[A-Za-z0-9]{10,}")),
    re.compile(_tok("whsec_", "live_", "[A-Za-z0-9]{10,}")),
    re.compile(_tok("AI", "za[0-9A-Za-z_-]{20,}")),
    re.compile(_tok("gh", "p_[A-Za-z0-9]{20,}")),
    re.compile(_tok("BEG", "IN ", "[A-Z ]*", "PRI", "VATE KEY")),
]


def test_growth_launch_docs_exist_and_cover_core_capabilities() -> None:
    for path in GROWTH_DOCS:
        assert path.is_file(), f"Missing growth deliverable: {path}"
        text = path.read_text(encoding="utf-8")
        assert len(text) >= 500, f"Growth doc too short: {path}"
        assert "https://studio.orionx.nl" in text
        assert "AGENTS.md" in text
        assert ".cursorrules" in text
        assert "OpenAPI 3.1" in text


def test_growth_docs_comply_with_anti_hype_and_zero_secret_rules() -> None:
    for path in GROWTH_DOCS:
        text = path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_HYPE_PATTERNS:
            assert not pat.search(text), f"Forbidden hype/unverified claim {pat.pattern} found in {path}"
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(text), f"Secret-like pattern {pat.pattern} found in {path}"


def test_demo_playbook_references_real_endpoints() -> None:
    playbook = (REPO_ROOT / "docs" / "DEMO_PLAYBOOK_REA_STUDIO.md").read_text(encoding="utf-8")
    for endpoint in (
        "/health",
        "/docs",
        "/api/auth/register",
        "/api/auth/me",
        "/api/exports",
        "/billing/success",
        "/billing/cancel",
        "/ws/telemetry",
    ):
        assert endpoint in playbook, f"Expected live endpoint {endpoint} in demo playbook"
