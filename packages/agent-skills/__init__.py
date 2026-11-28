"""Decoupled agent-skills package for REA Studio."""

from __future__ import annotations

try:
    from .env_utils import build_safe_env, sanitize_target_domain
    from .skill_manager import SkillManager
except ImportError:
    import sys
    from pathlib import Path

    _PKG_DIR = str(Path(__file__).resolve().parent)
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from env_utils import build_safe_env, sanitize_target_domain
    from skill_manager import SkillManager

__all__ = ["SkillManager", "build_safe_env", "sanitize_target_domain"]
