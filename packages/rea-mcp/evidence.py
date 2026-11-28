"""Chimera-harness compatible Layer-4 SHA-256 evidence & export gate helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any

VALID_AUTHORITIES = frozenset(
    {
        "shipped-artifact",
        "controlled-replay",
        "historical-reference",
        "external-service",
        "analyst-inference",
    }
)
VALID_CONFIDENCE = frozenset({"observed", "derived", "inferred"})

REA_MCP_PROVIDER = {
    "id": "rea-mcp",
    "name": "rea-agents-bridge",
    "version": "6.10.1",
}


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize object to RFC 8259 sorted-key compact UTF-8 JSON bytes."""
    encoded = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=str,
    )
    return encoded.encode("utf-8")


def mint_evidence_id(payload: Any) -> tuple[str, str]:
    """Compute deterministic (ev_<64hex>, <64hex>) evidence identifier."""
    if isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
    elif isinstance(payload, str):
        raw = payload.encode("utf-8", errors="replace")
    else:
        raw = canonical_json_bytes(payload)
    digest = hashlib.sha256(raw).hexdigest()
    return f"ev_{digest}", digest


def build_evidence_record(
    payload: Any,
    *,
    operation: str,
    authority: str = "shipped-artifact",
    confidence: str = "observed",
    subject_path: str | None = None,
    predicate_type: str | None = None,
) -> dict[str, Any]:
    """Build a REA_EVIDENCE_ENVELOPE_SCHEMA-compatible SHA-256 evidence record."""
    if authority not in VALID_AUTHORITIES:
        raise ValueError(f"Unsupported authority level: {authority!r}")
    if confidence not in VALID_CONFIDENCE:
        raise ValueError(f"Unsupported confidence level: {confidence!r}")
    if not isinstance(operation, str) or not operation.strip():
        raise ValueError("operation must be a non-empty string")

    normalized_result = payload if isinstance(payload, dict) else {"value": payload}
    evidence_id, digest = mint_evidence_id(normalized_result)
    record: dict[str, Any] = {
        "evidence_id": evidence_id,
        "authority": authority,
        "confidence": confidence,
        "operation": operation.strip(),
        "normalized_result": normalized_result,
        "provider": dict(REA_MCP_PROVIDER),
    }
    if predicate_type:
        record["predicate_type"] = str(predicate_type)
    if subject_path is not None:
        record["subject"] = {
            "name": str(subject_path),
            "digest": {"sha256": digest},
            "local_path": str(subject_path),
        }
    return record


def evaluate_export_gates(artifacts: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Chimera G3/G4 completeness & contract gates across all 5 export artifacts."""
    canvas = artifacts.get("canvas")
    if isinstance(canvas, str):
        try:
            canvas = json.loads(canvas)
        except json.JSONDecodeError:
            canvas = None
    canvas_ok = (
        isinstance(canvas, dict)
        and isinstance(canvas.get("nodes"), list)
        and len(canvas["nodes"]) >= 1
        and isinstance(canvas.get("edges"), list)
    )

    openapi = artifacts.get("openapi")
    if isinstance(openapi, str):
        try:
            openapi = json.loads(openapi)
        except json.JSONDecodeError:
            openapi = None
    openapi_ok = (
        isinstance(openapi, dict)
        and str(openapi.get("openapi", "")).startswith("3.")
        and isinstance(openapi.get("info"), dict)
        and bool(openapi["info"].get("title"))
        and isinstance(openapi.get("paths"), dict)
        and len(openapi["paths"]) >= 1
    )

    agents_md = artifacts.get("agents_md")
    agents_ok = isinstance(agents_md, str) and len(agents_md.strip()) >= 20 and "#" in agents_md

    cursorrules = artifacts.get("cursorrules")
    cursorrules_ok = isinstance(cursorrules, str) and len(cursorrules.strip()) >= 20

    mcp_cfg = artifacts.get("mcp_config")
    if isinstance(mcp_cfg, str):
        try:
            mcp_cfg = json.loads(mcp_cfg)
        except json.JSONDecodeError:
            mcp_cfg = None
    rea_cfg = (
        mcp_cfg.get("mcp_servers", {}).get("rea", {})
        if isinstance(mcp_cfg, dict) and isinstance(mcp_cfg.get("mcp_servers"), dict)
        else {}
    )
    mcp_ok = (
        isinstance(rea_cfg, dict)
        and rea_cfg.get("command") == "/usr/local/bin/rea"
        and rea_cfg.get("args") == ["mcp"]
        and type(rea_cfg.get("lazy")) is bool
        and rea_cfg.get("lazy") is True
        and type(rea_cfg.get("timeout")) is int
        and rea_cfg.get("timeout", 0) > 0
        and type(rea_cfg.get("connect_timeout")) is int
        and rea_cfg.get("connect_timeout", 0) > 0
    )

    checks = {
        "canvas": canvas_ok,
        "openapi": openapi_ok,
        "agents_md": agents_ok,
        "cursorrules": cursorrules_ok,
        "mcp_config": mcp_ok,
    }
    passed = all(checks.values())
    return {
        "gate": "G3/G4",
        "verdict": "PASS" if passed else "FAIL",
        "passed": passed,
        "checks": checks,
    }


__all__ = [
    "VALID_AUTHORITIES",
    "VALID_CONFIDENCE",
    "REA_MCP_PROVIDER",
    "canonical_json_bytes",
    "mint_evidence_id",
    "build_evidence_record",
    "evaluate_export_gates",
]
