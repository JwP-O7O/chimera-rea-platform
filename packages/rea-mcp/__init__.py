"""REA MCP bridge, lazy-MCP config generator, evidence envelope, and v1 export pipeline."""

from __future__ import annotations

try:
    from .evidence import (
        build_evidence_record,
        canonical_json_bytes,
        evaluate_export_gates,
        mint_evidence_id,
    )
    from .exporter import (
        export_project,
        export_target,
        generate_exports,
        run_export_pipeline,
        validate_export_target,
    )
    from .mcp_config import (
        REA_MCP_BINARY,
        build_lazy_mcp_config,
        generate_lazy_mcp_config,
        get_lazy_mcp_config,
        serialize_lazy_mcp_config,
    )
    from .rea_bridge import (
        analyze_js_with_rea,
        build_safe_env,
        import_reference_source_with_rea,
        inspect_api_contract_with_rea,
        probe_rea_cli,
    )
except ImportError:
    import sys
    from pathlib import Path

    _PKG_DIR = str(Path(__file__).resolve().parent)
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from evidence import (
        build_evidence_record,
        canonical_json_bytes,
        evaluate_export_gates,
        mint_evidence_id,
    )
    from exporter import (
        export_project,
        export_target,
        generate_exports,
        run_export_pipeline,
        validate_export_target,
    )
    from mcp_config import (
        REA_MCP_BINARY,
        build_lazy_mcp_config,
        generate_lazy_mcp_config,
        get_lazy_mcp_config,
        serialize_lazy_mcp_config,
    )
    from rea_bridge import (
        analyze_js_with_rea,
        build_safe_env,
        import_reference_source_with_rea,
        inspect_api_contract_with_rea,
        probe_rea_cli,
    )

__all__ = [
    "REA_MCP_BINARY",
    "generate_lazy_mcp_config",
    "build_lazy_mcp_config",
    "get_lazy_mcp_config",
    "serialize_lazy_mcp_config",
    "canonical_json_bytes",
    "mint_evidence_id",
    "build_evidence_record",
    "evaluate_export_gates",
    "build_safe_env",
    "probe_rea_cli",
    "inspect_api_contract_with_rea",
    "import_reference_source_with_rea",
    "analyze_js_with_rea",
    "validate_export_target",
    "run_export_pipeline",
    "export_project",
    "generate_exports",
    "export_target",
]
