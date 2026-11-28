#!/usr/bin/env python3
"""
Shared Subprocess Environment & Input Sanitization Helpers for CyberAgency.
Prevents Linux E2BIG ([Errno 7] Argument list too long) caused by multi-MB
secrets/blobs in os.environ and enforces strict target domain validation.
"""

import os
import re
from typing import Mapping, Optional

SAFE_PATH_PREFIX = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DEFAULT_MAX_VAR_BYTES = 2048
DEFAULT_MAX_TOTAL_BYTES = 65536

# Prioritize core system, TLS, proxy, and skill keys within the cumulative budget.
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
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "RCLONE_CONFIG",
    "RCLONE_CONFIG_PASS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SHODAN_API_KEY",
    "GEMINI_INTERACTION_API_STRICT",
)

_DOMAIN_PATTERN = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?(?::[0-9]{1,5})?$")


def _entry_byte_len(key: str, val: str) -> int:
    return len(key.encode("utf-8", errors="replace")) + len(val.encode("utf-8", errors="replace")) + 2


def build_safe_env(
    base_env: Optional[Mapping[str, str]] = None,
    max_var_bytes: int = DEFAULT_MAX_VAR_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    extra_env: Optional[Mapping[str, str]] = None,
) -> dict:
    """
    Builds a bounded subprocess environment dictionary safe against E2BIG (Errno 7).

    - Drops invalid entries (non-str, empty keys, '=' in keys, NUL bytes).
    - Drops any variable whose encoded value length >= max_var_bytes.
    - Prepends SAFE_PATH_PREFIX to PATH (falling back to SAFE_PATH_PREFIX if oversized).
    - Caps cumulative encoded environment size at max_total_bytes.
    """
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
        if key == "PATH":
            continue
        if key in source:
            _try_add(key, source[key])

    for key, val in source.items():
        if key in safe_env or key == "PATH":
            continue
        _try_add(key, val)

    return safe_env


def sanitize_target_domain(target_domain: Optional[str]) -> Optional[str]:
    """
    Normalizes and validates a target domain (with optional :port).
    Strips http(s):// scheme and path; rejects shell metacharacters,
    leading/trailing hyphens or dots, '..', and invalid ports.
    """
    if not target_domain or not isinstance(target_domain, str):
        return None
    cleaned = target_domain.strip()
    if cleaned.startswith("https://"):
        cleaned = cleaned[8:]
    elif cleaned.startswith("http://"):
        cleaned = cleaned[7:]
    cleaned = cleaned.split("/", 1)[0].strip()
    if not cleaned or ".." in cleaned:
        return None
    if not _DOMAIN_PATTERN.match(cleaned):
        return None
    host = cleaned.split(":", 1)[0]
    if not host or host.startswith("-") or host.endswith("-") or host.startswith(".") or host.endswith("."):
        return None
    if ":" in cleaned:
        try:
            port = int(cleaned.split(":", 1)[1])
            if port < 1 or port > 65535:
                return None
        except ValueError:
            return None
    return cleaned
