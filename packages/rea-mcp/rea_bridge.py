"""Safe subprocess bridge to local rea-agents v6.10.1 (/usr/local/bin/rea)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Mapping, Optional

try:
    from .evidence import build_evidence_record
except ImportError:
    import sys

    _PKG_DIR = str(Path(__file__).resolve().parent)
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from evidence import build_evidence_record

REA_BINARY = "/usr/local/bin/rea"
SAFE_PATH_PREFIX = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DEFAULT_MAX_VAR_BYTES = 2048
DEFAULT_MAX_TOTAL_BYTES = 65536

ESSENTIAL_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "NODE_PATH",
)


def _entry_byte_len(key: str, val: str) -> int:
    return len(key.encode("utf-8", errors="replace")) + len(val.encode("utf-8", errors="replace")) + 2


def build_safe_env(
    base_env: Optional[Mapping[str, str]] = None,
    max_var_bytes: int = DEFAULT_MAX_VAR_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    extra_env: Optional[Mapping[str, str]] = None,
) -> dict[str, str]:
    """Build a bounded subprocess environment safe against E2BIG and oversized env leaks."""
    source = dict(os.environ if base_env is None else base_env)
    if extra_env:
        source.update(extra_env)

    raw_path = source.get("PATH", "")
    path_limit = max(max_var_bytes, 4096)
    if not isinstance(raw_path, str) or "\0" in raw_path:
        normalized_path = SAFE_PATH_PREFIX
    elif raw_path.startswith(SAFE_PATH_PREFIX):
        normalized_path = raw_path
    elif raw_path:
        normalized_path = f"{SAFE_PATH_PREFIX}:{raw_path}"
    else:
        normalized_path = SAFE_PATH_PREFIX

    if len(normalized_path.encode("utf-8", errors="replace")) >= path_limit:
        normalized_path = SAFE_PATH_PREFIX

    safe_env = {"PATH": normalized_path}
    total_bytes = _entry_byte_len("PATH", normalized_path)

    def _try_add(k: str, v: str) -> bool:
        nonlocal total_bytes
        if not isinstance(k, str) or not isinstance(v, str):
            return False
        if not k or "=" in k or "\0" in k or "\0" in v:
            return False
        if len(v.encode("utf-8", errors="replace")) >= max_var_bytes:
            return False
        entry_bytes = _entry_byte_len(k, v)
        if total_bytes + entry_bytes > max_total_bytes:
            return False
        safe_env[k] = v
        total_bytes += entry_bytes
        return True

    for key in ESSENTIAL_ENV_KEYS:
        if key != "PATH" and key in source:
            _try_add(key, source[key])

    for key, val in source.items():
        if key not in safe_env and key != "PATH":
            _try_add(key, val)

    return safe_env


def _run_rea(args: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [REA_BINARY, *args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=build_safe_env(),
    )


def _parse_json_stdout(stdout: str) -> dict[str, Any] | None:
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except json.JSONDecodeError:
        return None


def probe_rea_cli(timeout: float = 10.0) -> dict[str, Any]:
    """Check local /usr/local/bin/rea binary availability and version safely."""
    if not os.path.isfile(REA_BINARY):
        return {"ok": False, "binary": REA_BINARY, "error": "rea binary not found"}
    try:
        proc = _run_rea(["--version"], timeout=timeout)
        version = (proc.stdout or proc.stderr or "").strip()
        ok = proc.returncode == 0 and bool(version)
        result = {
            "ok": ok,
            "binary": REA_BINARY,
            "version": version,
            "returncode": proc.returncode,
        }
        result["evidence"] = build_evidence_record(
            {"binary": REA_BINARY, "version": version, "returncode": proc.returncode},
            operation="rea:version-probe",
            authority="shipped-artifact",
            confidence="observed",
            subject_path=REA_BINARY,
        )
        return result
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"ok": False, "binary": REA_BINARY, "error": str(exc)}


def _validate_real_path(path_value: str | Path, *, expect_dir: bool = False) -> tuple[bool, str, str | None]:
    if not isinstance(path_value, (str, Path)):
        return False, "", "Path must be a string or Path"
    raw = str(path_value).strip()
    if not raw or "\0" in raw:
        return False, "", "Empty or NUL-containing path rejected"
    if ".." in Path(raw).parts:
        return False, "", f"Path traversal rejected: {raw}"
    p = Path(os.path.abspath(raw))
    if any(ancestor.is_symlink() for ancestor in (p, *p.parents)):
        return False, "", f"Symlink path rejected: {raw}"
    real_path = os.path.realpath(p)
    if expect_dir:
        if not os.path.isdir(real_path):
            return False, real_path, f"Directory not found: {raw}"
    else:
        if not os.path.isfile(real_path):
            return False, real_path, f"Regular file not found: {raw}"
    return True, real_path, None


def inspect_api_contract_with_rea(
    spec_path: str | Path,
    contract_format: str = "openapi-json",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run `rea inspect-api-contract` on a local OpenAPI/GraphQL file with symlink rejection."""
    valid, real_path, err = _validate_real_path(spec_path, expect_dir=False)
    if not valid:
        return {"ok": False, "error": err, "spec_path": str(spec_path)}

    try:
        proc = _run_rea(
            ["inspect-api-contract", real_path, "--contract-format", contract_format, "--json"],
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"ok": False, "error": str(exc), "spec_path": real_path}

    parsed = _parse_json_stdout(proc.stdout)
    ok = proc.returncode == 0 and parsed is not None
    payload = parsed if parsed is not None else {"raw_stdout": proc.stdout[:1000], "stderr": proc.stderr[:500]}
    return {
        "ok": ok,
        "returncode": proc.returncode,
        "spec_path": real_path,
        "result": parsed,
        "error": None if ok else (proc.stderr.strip() or f"rea exited with {proc.returncode}"),
        "evidence": build_evidence_record(
            payload,
            operation="rea:inspect-api-contract",
            authority="shipped-artifact",
            confidence="observed",
            subject_path=real_path,
            predicate_type="rea.api-contract-inventory",
        ),
    }


def import_reference_source_with_rea(
    repo_path: str | Path,
    detail: str = "summary",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run `rea import-reference-source` against a validated local directory."""
    valid, real_path, err = _validate_real_path(repo_path, expect_dir=True)
    if not valid:
        return {"ok": False, "error": err, "repo_path": str(repo_path)}

    try:
        proc = _run_rea(
            ["import-reference-source", real_path, "--detail", detail, "--json"],
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"ok": False, "error": str(exc), "repo_path": real_path}

    parsed = _parse_json_stdout(proc.stdout)
    ok = proc.returncode == 0 and parsed is not None
    return {
        "ok": ok,
        "returncode": proc.returncode,
        "repo_path": real_path,
        "result": parsed,
        "error": None if ok else (proc.stderr.strip() or f"rea exited with {proc.returncode}"),
    }


def analyze_js_with_rea(repo_path: str | Path, timeout: float = 20.0) -> dict[str, Any]:
    """Run `rea analyze-javascript-application` against a validated local directory."""
    valid, real_path, err = _validate_real_path(repo_path, expect_dir=True)
    if not valid:
        return {"ok": False, "error": err, "repo_path": str(repo_path)}

    try:
        proc = _run_rea(["analyze-javascript-application", real_path, "--json"], timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"ok": False, "error": str(exc), "repo_path": real_path}

    parsed = _parse_json_stdout(proc.stdout)
    ok = proc.returncode == 0 and parsed is not None
    return {
        "ok": ok,
        "returncode": proc.returncode,
        "repo_path": real_path,
        "result": parsed,
        "error": None if ok else (proc.stderr.strip() or f"rea exited with {proc.returncode}"),
    }


__all__ = [
    "REA_BINARY",
    "build_safe_env",
    "probe_rea_cli",
    "inspect_api_contract_with_rea",
    "import_reference_source_with_rea",
    "analyze_js_with_rea",
]
