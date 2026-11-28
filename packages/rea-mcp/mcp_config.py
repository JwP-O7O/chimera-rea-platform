"""Lazy-MCP configuration generator matching /usr/local/bin/hermes-mcp-toggle PRESETS['rea']."""

from __future__ import annotations

import json
from typing import Any

import yaml

REA_MCP_BINARY = "/usr/local/bin/rea"
DEFAULT_SERVER_NAME = "rea"
DEFAULT_TIMEOUT = 120
DEFAULT_CONNECT_TIMEOUT = 60


def generate_lazy_mcp_config(server_name: str = DEFAULT_SERVER_NAME) -> dict[str, Any]:
    """Return deterministic lazy-MCP config compatible with hermes-mcp-toggle."""
    name = str(server_name or DEFAULT_SERVER_NAME).strip() or DEFAULT_SERVER_NAME
    return {
        "mcp_servers": {
            name: {
                "command": REA_MCP_BINARY,
                "args": ["mcp"],
                "lazy": True,
                "timeout": int(DEFAULT_TIMEOUT),
                "connect_timeout": int(DEFAULT_CONNECT_TIMEOUT),
            }
        }
    }


def build_lazy_mcp_config(server_name: str = DEFAULT_SERVER_NAME) -> dict[str, Any]:
    """Alias for generate_lazy_mcp_config."""
    return generate_lazy_mcp_config(server_name=server_name)


def get_lazy_mcp_config(server_name: str = DEFAULT_SERVER_NAME) -> dict[str, Any]:
    """Alias for generate_lazy_mcp_config."""
    return generate_lazy_mcp_config(server_name=server_name)


def serialize_lazy_mcp_config(fmt: str = "json", server_name: str = DEFAULT_SERVER_NAME) -> str:
    """Serialize lazy-MCP config as deterministic JSON or YAML (using PyYAML safe_dump)."""
    cfg = generate_lazy_mcp_config(server_name=server_name)
    normalized = str(fmt or "json").strip().lower()
    if normalized == "json":
        return json.dumps(cfg, indent=2, sort_keys=True, ensure_ascii=False)
    if normalized in ("yaml", "yml"):
        return yaml.safe_dump(cfg, sort_keys=False, default_flow_style=False)
    raise ValueError(f"Unsupported serialization format: {fmt!r}")


__all__ = [
    "REA_MCP_BINARY",
    "DEFAULT_SERVER_NAME",
    "DEFAULT_TIMEOUT",
    "DEFAULT_CONNECT_TIMEOUT",
    "generate_lazy_mcp_config",
    "build_lazy_mcp_config",
    "get_lazy_mcp_config",
    "serialize_lazy_mcp_config",
]
