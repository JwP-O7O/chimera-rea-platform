"""Shared E2E fixtures, progressive-testability loaders, and isolation helpers for REA-STUDIO-MVP."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import importlib
import importlib.util
import io
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import threading
import time
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterator

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFLICTING_VPS_PORTS = frozenset({8000, 8008, 8642, 8765, 8899, 18642, 18765})
EXCLUDED_SOURCE_MARKERS = (
    "sec_vault",
    "_PRULLENBAK_2026-11-27",
    "/root/orionx/ops/mailer.py",
    "/root/content-agency",
    "dutch_healthcare_leads.json",
    "verified_leads_delft.json",
)


def pytest_configure(config: pytest.Config) -> None:
    """Register all E2E markers programmatically so --strict-markers passes without root pytest.ini."""
    markers = [
        "tier1: Tier 1 core feature behavior tests",
        "tier2: Tier 2 boundary, negative, and security tests",
        "tier3: Tier 3 cross-feature pairwise integration tests",
        "tier4: Tier 4 real-world multi-step scenario tests",
        "node2: NODE-2 deployment, Docker Compose, Nginx, and ops template tests",
        "node3: NODE-3 packages/rea-mcp, packages/memory-skills, and export pipeline tests",
        "node4: NODE-4 multi-tenant auth and Stripe billing/webhook tests",
        "hygiene: Repository hygiene, secret scan, health, and exclusion tests",
        "e2e: Full opaque-box E2E test suite marker",
    ]
    for marker in markers:
        config.addinivalue_line("markers", marker)


def make_dummy_token(*parts: str) -> str:
    """Assemble synthetic negative-test tokens dynamically to avoid static secret-scanner false positives."""
    return "".join(parts)


def require_repo_file(rel_path: str) -> Path:
    """Return absolute path to a required repo artifact or fail diagnostically."""
    target = REPO_ROOT / rel_path
    if not target.exists():
        pytest.fail(f"[MISSING ARTIFACT] Required repository file does not exist: {rel_path}")
    return target


def resolve_first_existing(candidates: list[str] | tuple[str, ...], label: str) -> Path:
    """Return the first existing candidate file in REPO_ROOT or fail diagnostically."""
    for rel_path in candidates:
        candidate = REPO_ROOT / rel_path
        if candidate.is_file():
            return candidate
    pytest.fail(f"[MISSING ARTIFACT] Missing {label}; checked candidates: {', '.join(candidates)}")


def resolve_first_existing_dir(candidates: list[str] | tuple[str, ...], label: str) -> Path:
    """Return the first existing candidate directory in REPO_ROOT or fail diagnostically."""
    for rel_path in candidates:
        candidate = REPO_ROOT / rel_path
        if candidate.is_dir():
            return candidate
    pytest.fail(f"[MISSING ARTIFACT] Missing {label} directory; checked candidates: {', '.join(candidates)}")


def load_python_module(rel_path: str, module_name: str | None = None) -> Any:
    """Load a Python module from a hyphenated monorepo path using importlib.util."""
    target = require_repo_file(rel_path)
    if not target.is_file():
        pytest.fail(f"[MISSING ARTIFACT] Expected Python file, got non-file: {rel_path}")

    mod_name = module_name or ("_e2e_dyn_" + re.sub(r"[^a-zA-Z0-9_]", "_", rel_path))
    parent_str = str(target.parent)
    added_sys_path = False
    if parent_str not in sys.path:
        sys.path.insert(0, parent_str)
        added_sys_path = True

    try:
        submodule_locations = [parent_str] if target.name == "__init__.py" else None
        spec = importlib.util.spec_from_file_location(
            mod_name,
            target,
            submodule_search_locations=submodule_locations,
        )
        if spec is None or spec.loader is None:
            pytest.fail(f"[CONTRACT MISMATCH] Unable to build import spec for {rel_path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)
        return module
    except pytest.fail.Exception:
        raise
    except Exception as exc:
        pytest.fail(f"[CONTRACT MISMATCH] Failed to load module {rel_path}: {type(exc).__name__}: {exc}")
    finally:
        if added_sys_path and parent_str in sys.path:
            sys.path.remove(parent_str)


def load_first_module(candidates: list[str] | tuple[str, ...], label: str, module_name: str | None = None) -> Any:
    """Load the first existing Python module among candidate paths."""
    target = resolve_first_existing(candidates, label)
    rel_path = str(target.relative_to(REPO_ROOT))
    return load_python_module(rel_path, module_name=module_name)


def resolve_symbol_from_candidates(
    candidate_paths: list[str] | tuple[str, ...],
    symbol_names: list[str] | tuple[str, ...],
    label: str,
) -> tuple[Any, Any, str]:
    """Find and return (module, symbol, rel_path) across candidate module paths and symbol names."""
    existing_paths = [p for p in candidate_paths if (REPO_ROOT / p).is_file()]
    if not existing_paths:
        pytest.fail(f"[MISSING ARTIFACT] Missing {label}; checked module paths: {', '.join(candidate_paths)}")

    for rel_path in existing_paths:
        mod = load_python_module(rel_path)
        for sym in symbol_names:
            if hasattr(mod, sym):
                return mod, getattr(mod, sym), rel_path

    pytest.fail(
        f"[CONTRACT MISMATCH] None of expected symbols {list(symbol_names)} found in {existing_paths} for {label}"
    )


def _compose_subprocess_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    path_parts = env.get("PATH", "").split(":") if env.get("PATH") else []
    for prefix in ("/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        if prefix not in path_parts:
            path_parts.insert(0, prefix)
    env["PATH"] = ":".join(p for p in path_parts if p)
    if extra_env:
        env.update(extra_env)
    return env


def run_docker_compose_config(
    compose_path: Path,
    tmp_path: Path,
    env_vars: dict[str, str] | None = None,
    json_format: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run isolated `docker compose config` against a temp project directory and env file."""
    docker_bin = shutil.which("docker", path=_compose_subprocess_env()["PATH"])
    if not docker_bin:
        pytest.fail("[MISSING INFRA] `docker` binary not found in PATH")

    proj_dir = tmp_path / "compose_proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    env_file = proj_dir / ".env"
    merged_env = {
        "REA_STUDIO_PORT": "8910",
        "REA_AUTH_SECRET": "e2e_compose_placeholder_secret",
        "STRIPE_WEBHOOK_SECRET": "whsec_e2e_compose_placeholder",
        "STRIPE_API_KEY": make_dummy_token("sk_", "test_", "e2e_compose_placeholder"),
    }
    if env_vars:
        merged_env.update(env_vars)
    env_file.write_text(
        "\n".join(f"{k}={v}" for k, v in sorted(merged_env.items())) + "\n",
        encoding="utf-8",
    )

    cmd = [
        docker_bin,
        "compose",
        "--project-directory",
        str(proj_dir),
        "--env-file",
        str(env_file),
        "-f",
        str(compose_path),
        "config",
    ]
    if json_format:
        cmd.extend(["--format", "json"])

    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=30,
        env=_compose_subprocess_env(),
    )


def parse_yaml_or_compose(path: Path, tmp_path: Path) -> dict[str, Any]:
    """Parse docker-compose via `docker compose config --format json` when docker exists, falling back to PyYAML."""
    docker_bin = shutil.which("docker", path=_compose_subprocess_env()["PATH"])
    if docker_bin:
        proc = run_docker_compose_config(path, tmp_path, json_format=True)
        if proc.returncode != 0:
            pytest.fail(
                f"[CONTRACT MISMATCH] `docker compose config --format json` failed for {path}: "
                f"rc={proc.returncode} stderr={proc.stderr.strip()}"
            )
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            pytest.fail(f"[CONTRACT MISMATCH] Invalid JSON from docker compose config: {exc}")
        if not isinstance(data, dict):
            pytest.fail(f"[CONTRACT MISMATCH] Expected dict from compose config, got {type(data).__name__}")
        return data

    try:
        import yaml  # type: ignore[import-untyped]

        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            pytest.fail(f"[CONTRACT MISMATCH] Expected mapping YAML in {path}, got {type(data).__name__}")
        return data
    except ImportError:
        pytest.fail("[MISSING INFRA] Neither `docker` nor `PyYAML` available to parse docker-compose.yml")


def normalize_compose_ports(svc: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize docker-compose port entries (dict or str) into {host_ip, published, target, raw}."""
    env_defaults = {"REA_STUDIO_PORT": "8910"}
    normalized: list[dict[str, Any]] = []

    def _to_int(val: Any) -> int | None:
        if val is None or isinstance(val, bool):
            return None
        s = str(val).strip()
        if not s:
            return None
        return int(s) if s.isdigit() else None

    for entry in svc.get("ports") or []:
        if isinstance(entry, dict):
            raw_pub = entry.get("published")
            if isinstance(raw_pub, str) and "${" in raw_pub:
                raw_pub = re.sub(
                    r"\$\{([A-Za-z0-9_]+):-([^}]*)\}",
                    lambda m: env_defaults.get(m.group(1), m.group(2)),
                    raw_pub,
                )
            normalized.append(
                {
                    "host_ip": str(entry.get("host_ip") or "").strip(),
                    "published": _to_int(raw_pub),
                    "target": _to_int(entry.get("target")),
                    "raw": entry,
                }
            )
        else:
            raw_str = str(entry).strip()
            expanded = re.sub(
                r"\$\{([A-Za-z0-9_]+):-([^}]*)\}",
                lambda m: env_defaults.get(m.group(1), m.group(2)),
                raw_str,
            )
            core = expanded.split("/", 1)[0].strip()
            parts = core.split(":")
            if len(parts) == 3:
                host_ip, pub_s, tgt_s = parts
                normalized.append(
                    {
                        "host_ip": host_ip.strip(),
                        "published": _to_int(pub_s),
                        "target": _to_int(tgt_s),
                        "raw": entry,
                    }
                )
            elif len(parts) == 2:
                pub_s, tgt_s = parts
                normalized.append(
                    {
                        "host_ip": "",
                        "published": _to_int(pub_s),
                        "target": _to_int(tgt_s),
                        "raw": entry,
                    }
                )
            else:
                normalized.append(
                    {
                        "host_ip": "",
                        "published": None,
                        "target": _to_int(parts[0]),
                        "raw": entry,
                    }
                )
    return normalized


def _strip_nginx_comments(vhost_text: str) -> str:
    """Remove Nginx `#` comments line-by-line while preserving directives."""
    cleaned: list[str] = []
    for line in vhost_text.splitlines():
        in_single = False
        in_double = False
        cut_idx: int | None = None
        for idx, ch in enumerate(line):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                cut_idx = idx
                break
        cleaned.append(line if cut_idx is None else line[:cut_idx])
    return "\n".join(cleaned)


def assert_nginx_upstream_8910(vhost_text: str) -> None:
    """Assert comment-stripped Nginx vhost routes traffic to 127.0.0.1:8910 via proxy_pass or upstream block."""
    cleaned = _strip_nginx_comments(vhost_text)
    if re.search(r"\bproxy_pass\s+https?://127\.0\.0\.1:8910(?:/|;|\$|\s|$)", cleaned):
        return
    upstream_names: list[str] = []
    for match in re.finditer(r"(?:^|\s)upstream\s+([A-Za-z0-9_.-]+)\s*\{([^}]*)\}", cleaned):
        up_name, up_body = match.group(1), match.group(2)
        if re.search(r"\bserver\s+127\.0\.0\.1:8910(?:\s|;|$)", up_body):
            upstream_names.append(up_name)
    for up_name in upstream_names:
        if re.search(rf"\bproxy_pass\s+https?://{re.escape(up_name)}(?:/|;|\$|\s|$)", cleaned):
            return
    pytest.fail(
        "Nginx template must proxy to http://127.0.0.1:8910 directly or via an "
        "`upstream <name> { server 127.0.0.1:8910; }` block paired with `proxy_pass http://<name>;` (excluding comments)"
    )


def _extract_nginx_location_blocks(cleaned_text: str) -> list[tuple[str, str]]:
    """Extract (location_header, block_body) pairs from comment-stripped Nginx config."""
    blocks: list[tuple[str, str]] = []
    for match in re.finditer(r"(?:^|\s)location\s+([^\{;\n]+)\{", cleaned_text):
        loc_expr = match.group(1).strip()
        depth = 1
        pos = match.end()
        start = pos
        while pos < len(cleaned_text) and depth > 0:
            ch = cleaned_text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    blocks.append((loc_expr, cleaned_text[start:pos]))
                    break
            pos += 1
    return blocks


def assert_nginx_docs_blocked_404(vhost_text: str) -> None:
    """Assert comment-stripped Nginx vhost blocks /docs, /openapi.json, /redoc with `return 404;`."""
    cleaned = _strip_nginx_comments(vhost_text)
    blocks = _extract_nginx_location_blocks(cleaned)
    blocked_exprs: list[str] = []
    for loc_expr, loc_body in blocks:
        if re.search(r"\breturn\s+404\s*;", loc_body):
            blocked_exprs.append(loc_expr.replace(r"\.", "."))

    assert blocked_exprs, "Nginx template must define location block(s) with `return 404;` for docs endpoints"
    for endpoint in ("docs", "openapi.json", "redoc"):
        matched = any(
            re.search(rf"(?<![A-Za-z0-9_]){re.escape(endpoint)}(?![A-Za-z0-9_])", expr)
            for expr in blocked_exprs
        )
        assert matched, (
            f"Nginx template must block /{endpoint} via a location block returning 404 "
            f"(individual or regex location); found 404 locations: {blocked_exprs}"
        )


def _generate_ephemeral_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    """Create a temporary self-signed PEM cert/key in tmp_path without touching /etc/letsencrypt."""
    try:
        import datetime as dt
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import hashes, serialization  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives.asymmetric import rsa  # type: ignore[import-not-found]
        from cryptography.x509.oid import NameOID  # type: ignore[import-not-found]

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "studio.orionx.nl")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .sign(private_key, hashes.SHA256())
        )
        key_path.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return
    except ImportError:
        pass

    openssl_bin = shutil.which("openssl", path=_compose_subprocess_env()["PATH"])
    if not openssl_bin:
        pytest.fail("[MISSING INFRA] Neither `cryptography` nor `openssl` available to generate temp TLS cert")
    proc = subprocess.run(
        [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-subj",
            "/CN=studio.orionx.nl",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        env=_compose_subprocess_env(),
    )
    if proc.returncode != 0:
        pytest.fail(f"[MISSING INFRA] openssl self-signed cert generation failed: {proc.stderr}")


def validate_nginx_vhost_isolated(
    vhost_path: Path,
    tmp_path: Path,
    include_limit_zones: bool = True,
    vhost_override_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Validate Nginx vhost template in a completely isolated tmp_path without touching /etc/nginx."""
    nginx_bin = "/usr/sbin/nginx" if Path("/usr/sbin/nginx").is_file() else shutil.which(
        "nginx", path=_compose_subprocess_env()["PATH"]
    )
    if not nginx_bin:
        pytest.fail("[MISSING INFRA] `/usr/sbin/nginx` not found")

    nginx_dir = tmp_path / "nginx_isolated"
    for sub in ("logs", "client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (nginx_dir / sub).mkdir(parents=True, exist_ok=True)

    cert_path = nginx_dir / "fullchain.pem"
    key_path = nginx_dir / "privkey.pem"
    _generate_ephemeral_self_signed_cert(cert_path, key_path)

    empty_stub = nginx_dir / "empty_stub.conf"
    empty_stub.write_text("# isolated stub include\n", encoding="utf-8")

    raw_vhost = vhost_override_text if vhost_override_text is not None else vhost_path.read_text(encoding="utf-8")
    rewritten_lines: list[str] = []
    for line in raw_vhost.splitlines():
        stripped = line.strip()
        if stripped.startswith("include ") and (
            "/etc/nginx/" in stripped or "/etc/letsencrypt/" in stripped
        ):
            rewritten_lines.append(f"    include {empty_stub};")
        elif "ssl_certificate_key" in stripped and "/etc/letsencrypt/" in stripped:
            rewritten_lines.append(f"    ssl_certificate_key {key_path};")
        elif "ssl_certificate" in stripped and "/etc/letsencrypt/" in stripped:
            rewritten_lines.append(f"    ssl_certificate {cert_path};")
        elif "ssl_trusted_certificate" in stripped and "/etc/letsencrypt/" in stripped:
            rewritten_lines.append(f"    ssl_trusted_certificate {cert_path};")
        elif "ssl_dhparam" in stripped and "/etc/letsencrypt/" in stripped:
            rewritten_lines.append(f"    # ssl_dhparam stubbed in isolated test")
        else:
            rewritten_lines.append(line)

    vhost_copy = nginx_dir / "vhost.conf"
    vhost_copy.write_text("\n".join(rewritten_lines) + "\n", encoding="utf-8")

    zones_block = ""
    if include_limit_zones:
        zones_block = (
            "    limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;\n"
            "    limit_req_zone $binary_remote_addr zone=checkout_limit:10m rate=5r/m;\n"
        )

    nginx_conf = nginx_dir / "nginx_test.conf"
    nginx_conf.write_text(
        f"worker_processes 1;\n"
        f"pid {nginx_dir / 'nginx.pid'};\n"
        f"error_log {nginx_dir / 'logs' / 'error.log'} warn;\n"
        f"events {{ worker_connections 128; }}\n"
        f"http {{\n"
        f"    access_log {nginx_dir / 'logs' / 'access.log'};\n"
        f"    client_body_temp_path {nginx_dir / 'client_body'};\n"
        f"    proxy_temp_path {nginx_dir / 'proxy'};\n"
        f"    fastcgi_temp_path {nginx_dir / 'fastcgi'};\n"
        f"    uwsgi_temp_path {nginx_dir / 'uwsgi'};\n"
        f"    scgi_temp_path {nginx_dir / 'scgi'};\n"
        f"{zones_block}"
        f"    include {vhost_copy};\n"
        f"}}\n",
        encoding="utf-8",
    )

    return subprocess.run(
        [nginx_bin, "-t", "-p", str(nginx_dir), "-c", str(nginx_conf)],
        capture_output=True,
        text=True,
        timeout=20,
        env=_compose_subprocess_env(),
    )


def sign_stripe_payload(
    payload_bytes: bytes,
    webhook_secret: str,
    timestamp: int | None = None,
    extra_v1: list[str] | None = None,
) -> str:
    """Compute Stripe-Signature header value `t=<ts>,v1=<hmac_sha256>`."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed_payload = f"{ts}.".encode("utf-8") + payload_bytes
    sig = hmac.new(
        webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
    parts = [f"t={ts}"]
    if extra_v1:
        for extra in extra_v1:
            parts.append(f"v1={extra}")
    parts.append(f"v1={sig}")
    return ",".join(parts)


def resolve_nginx_vhost_path() -> Path:
    return resolve_first_existing(
        [
            "deploy/nginx/studio.orionx.nl.conf",
            "deploy/studio.orionx.nl.nginx.conf",
            "deploy/studio.orionx.nl.conf",
            "deploy/nginx.conf",
        ],
        "studio.orionx.nl Nginx vhost template",
    )


def resolve_lazy_mcp_generator() -> tuple[Any, Any, str]:
    return resolve_symbol_from_candidates(
        [
            "packages/rea-mcp/__init__.py",
            "packages/rea-mcp/mcp_config.py",
            "packages/rea-mcp/server.py",
            "packages/rea-mcp/exporter.py",
            "packages/rea-mcp/client.py",
        ],
        ["generate_lazy_mcp_config", "build_lazy_mcp_config", "get_lazy_mcp_config"],
        "lazy-MCP config generator",
    )


def resolve_export_pipeline() -> tuple[Any, Any, str]:
    return resolve_symbol_from_candidates(
        [
            "packages/rea-mcp/__init__.py",
            "packages/rea-mcp/exporter.py",
            "packages/rea-mcp/pipeline.py",
            "packages/rea-mcp/export_pipeline.py",
            "packages/rea-mcp/server.py",
        ],
        ["run_export_pipeline", "export_project", "generate_exports", "export_target"],
        "v1 export pipeline entrypoint",
    )


def invoke_export_pipeline(fn: Any, target: str, output_dir: Path | None = None) -> dict[str, Any]:
    """Call export pipeline flexibly across positional/keyword conventions and normalize dict keys."""
    kwargs: dict[str, Any] = {}
    if output_dir is not None:
        import inspect

        sig = inspect.signature(fn)
        for param_name in ("output_dir", "out_dir", "dest_dir"):
            if param_name in sig.parameters:
                kwargs[param_name] = str(output_dir)
                break
    result = fn(target, **kwargs)
    if not isinstance(result, dict):
        pytest.fail(f"[CONTRACT MISMATCH] Export pipeline must return dict, got {type(result).__name__}")
    return result


def resolve_memory_skills_module() -> Any:
    return load_first_module(
        [
            "packages/memory-skills/seed/__init__.py",
            "packages/memory-skills/seed/loader.py",
            "packages/memory-skills/loader.py",
            "packages/memory-skills/__init__.py",
        ],
        "packages/memory-skills/seed loader",
    )


def resolve_billing_auth_module() -> Any:
    for key in list(sys.modules):
        if key == "rea_studio_billing_auth" or key.startswith("_e2e_dyn_apps_rea_studio_"):
            sys.modules.pop(key, None)
    return load_python_module("apps/rea-studio/billing_auth.py", module_name="rea_studio_billing_auth")


def resolve_fastapi_app(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, enable_public_docs: str = "0") -> Any:
    """Load the FastAPI app from apps/rea-studio with isolated env vars and return TestClient."""
    try:
        from fastapi.testclient import TestClient  # type: ignore[import-not-found]
    except ImportError as exc:
        pytest.fail(f"[MISSING INFRA] fastapi/httpx TestClient unavailable: {exc}")

    db_path = tmp_path / "studio_test.db"
    monkeypatch.setenv("REA_STUDIO_DB_PATH", str(db_path))
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("DB_PATH", str(db_path))
    monkeypatch.setenv("REA_AUTH_SECRET", "e2e_test_auth_signing_secret_001")
    monkeypatch.setenv("JWT_SECRET", "e2e_test_auth_signing_secret_001")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_e2e_test_secret_001")
    monkeypatch.setenv("STRIPE_API_KEY", make_dummy_token("sk_", "test_", "e2e_dummy_001"))
    monkeypatch.setenv("ENABLE_PUBLIC_DOCS", enable_public_docs)

    for key in list(sys.modules):
        if key in ("rea_studio_app", "rea_studio_billing_auth", "billing_auth") or key.startswith(
            "_e2e_dyn_apps_rea_studio_"
        ):
            sys.modules.pop(key, None)

    app_mod = load_first_module(
        [
            "apps/rea-studio/main.py",
            "apps/rea-studio/app.py",
            "apps/rea-studio/server.py",
            "apps/rea-studio/billing_auth.py",
        ],
        "apps/rea-studio FastAPI app",
        module_name="rea_studio_app",
    )
    app = getattr(app_mod, "app", None)
    if app is None:
        factory = getattr(app_mod, "create_app", None)
        if callable(factory):
            app = factory()
    if app is None:
        pytest.fail("[CONTRACT MISMATCH] apps/rea-studio app module does not expose `app` or `create_app()`")
    return TestClient(app)


def find_app_route(
    client: Any,
    method: str,
    keywords: tuple[str, ...],
    prefer_path_param: bool = False,
) -> str | None:
    """Discover a FastAPI route path at runtime matching HTTP method and any path keyword."""
    app = getattr(client, "app", None)
    if app is None:
        return None
    target_method = method.upper()
    routes = getattr(app, "routes", [])
    candidates: list[str] = []
    excluded = {"/docs", "/openapi.json", "/redoc"}
    if not any("health" in kw.lower() for kw in keywords):
        excluded.add("/health")
    for route in routes:
        methods = {m.upper() for m in (getattr(route, "methods", None) or ())}
        path = str(getattr(route, "path", ""))
        if target_method in methods and path and path not in excluded:
            low = path.lower()
            if any(kw.lower() in low for kw in keywords):
                candidates.append(path)
    if prefer_path_param:
        candidates.sort(key=lambda p: (0 if "{" in p else 1, len(p)))
    else:
        candidates.sort(key=lambda p: (1 if "{" in p else 0, len(p)))
    return candidates[0] if candidates else None


def get_tenant_billing_snapshot(
    client: Any,
    tenant: dict[str, Any],
    tmp_path: Path,
) -> dict[str, Any]:
    """Retrieve tenant plan/entitlement state via GET status route or isolated SQLite DB; fail if unverifiable."""
    import sqlite3

    plan_keys = {"plan", "tier", "subscription_plan", "billing_plan", "current_plan"}
    status_keys = {"subscription_status", "billing_status", "payment_status", "entitlement_status", "entitlement"}
    plan_values: list[str] = []
    status_values: list[str] = []
    collected_data: list[Any] = []

    def _collect_fields(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                lk = str(k).lower()
                if lk in plan_keys and isinstance(v, str):
                    plan_values.append(v.strip().lower())
                elif lk in status_keys and isinstance(v, str):
                    status_values.append(v.strip().lower())
                elif isinstance(v, (dict, list)):
                    _collect_fields(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect_fields(item)

    def _discover_billing_routes() -> list[str]:
        app = getattr(client, "app", None)
        if app is None:
            return []
        excluded_exact = {"/docs", "/openapi.json", "/redoc", "/health", "/metrics"}
        catalog_suffixes = ("/plans", "/pricing", "/prices", "/products")
        priority_keywords = ("/me", "subscription", "entitlement", "account", "tenant", "billing")
        scored: list[tuple[int, int, int, str]] = []
        seen_paths: set[str] = set()
        for route in getattr(app, "routes", []):
            methods = {m.upper() for m in (getattr(route, "methods", None) or ())}
            path = str(getattr(route, "path", ""))
            if "GET" not in methods or not path or path in excluded_exact or path in seen_paths:
                continue
            low = path.lower().rstrip("/") or "/"
            if low in excluded_exact or low.endswith(catalog_suffixes) or "/catalog" in low:
                continue
            matched_idx: int | None = None
            for idx, kw in enumerate(priority_keywords):
                if kw == "/me":
                    if re.search(r"(?:^|/)me(?:/|$)", low):
                        matched_idx = idx
                        break
                elif kw in low:
                    matched_idx = idx
                    break
            if matched_idx is not None:
                seen_paths.add(path)
                scored.append((matched_idx, 1 if "{" in path else 0, len(path), path))
        scored.sort(key=lambda item: (item[0], item[1], item[2]))
        return [item[3] for item in scored]

    for status_route in _discover_billing_routes():
        resolved = re.sub(r"\{[^}]+\}", str(tenant["tenant_id"]), status_route)
        resp = client.get(resolved, headers=tenant["headers"])
        if resp.status_code == 200:
            try:
                payload = resp.json()
            except ValueError:
                continue
            collected_data.append(payload)
            _collect_fields(payload)
            if plan_values or status_values:
                break

    if not (plan_values or status_values):
        db_candidates = [tmp_path / "studio_test.db"]
        for pattern in ("*.db", "*.sqlite*"):
            db_candidates.extend(sorted(tmp_path.rglob(pattern)))
        seen_dbs: set[Path] = set()
        for db_file in db_candidates:
            if not db_file.is_file() or db_file in seen_dbs:
                continue
            seen_dbs.add(db_file)
            conn = sqlite3.connect(str(db_file))
            conn.row_factory = sqlite3.Row
            try:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                for tbl in tables:
                    rows = conn.execute(f'SELECT * FROM "{tbl}"').fetchall()
                    for row in rows:
                        row_dict = dict(row)
                        row_vals = {str(v) for v in row_dict.values() if v is not None}
                        if str(tenant["tenant_id"]) in row_vals or str(tenant["user_id"]) in row_vals:
                            collected_data.append({"table": tbl, **row_dict})
                            _collect_fields(row_dict)
            finally:
                conn.close()

    if not collected_data:
        pytest.fail(
            "[CONTRACT MISMATCH] Unable to verify tenant plan/entitlement state via "
            "GET (/me|subscription|entitlement|account|tenant|billing) route or isolated SQLite DB"
        )

    raw_text = json.dumps(collected_data, default=str).lower()
    return {
        "raw_text": raw_text,
        "plan_values": plan_values,
        "status_values": status_values,
        "data": collected_data,
    }


def call_with_supported_kwargs(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Invoke fn passing only keyword arguments accepted by its signature (unless **kwargs exists)."""
    import inspect

    sig = inspect.signature(fn)
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    if has_var_kw:
        return fn(*args, **kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in sig.parameters}
    return fn(*args, **filtered)


def extract_export_artifacts(result: dict[str, Any]) -> dict[str, Any]:
    """Normalize the 5 Contract-3 export artifacts (`canvas`, `openapi`, `agents_md`, `cursorrules`, `mcp_config`)."""
    files_map = result.get("files") if isinstance(result.get("files"), dict) else {}

    def _read_if_path(val: Any, parse_json: bool = False) -> Any:
        if isinstance(val, (str, Path)):
            p = Path(str(val))
            if p.is_file():
                text = p.read_text(encoding="utf-8")
                if parse_json:
                    try:
                        return json.loads(text)
                    except json.JSONDecodeError:
                        return text
                return text
        return val

    canvas = result.get("canvas") or result.get("architecture_canvas") or files_map.get("canvas.json")
    openapi = result.get("openapi") or result.get("openapi_spec") or files_map.get("openapi.json")
    agents_md = result.get("agents_md") or result.get("AGENTS.md") or files_map.get("AGENTS.md")
    cursorrules = result.get("cursorrules") or result.get(".cursorrules") or files_map.get(".cursorrules")
    mcp_config = result.get("mcp_config") or result.get("lazy_mcp_config") or files_map.get("mcp_config.json")

    return {
        "canvas": _read_if_path(canvas, parse_json=True),
        "openapi": _read_if_path(openapi, parse_json=True),
        "agents_md": _read_if_path(agents_md, parse_json=False),
        "cursorrules": _read_if_path(cursorrules, parse_json=False),
        "mcp_config": _read_if_path(mcp_config, parse_json=True),
    }


def api_register_and_login(
    client: Any,
    email: str,
    password: str,
    tenant_name: str,
) -> dict[str, Any]:
    """Register and login a tenant user via FastAPI app routes, returning {tenant_id, user_id, token, headers}."""
    reg_path = find_app_route(client, "POST", ("register", "signup"))
    if not reg_path:
        pytest.fail("[CONTRACT MISMATCH] FastAPI app missing POST auth register/signup route")
    reg_payload = {
        "email": email,
        "password": password,
        "tenant_name": tenant_name,
        "workspace_name": tenant_name,
        "name": tenant_name,
    }
    reg_resp = client.post(reg_path, json=reg_payload)
    if reg_resp.status_code not in (200, 201):
        pytest.fail(
            f"[CONTRACT MISMATCH] Registration failed at {reg_path}: "
            f"status={reg_resp.status_code} body={reg_resp.text}"
        )
    reg_data = reg_resp.json()

    login_path = find_app_route(client, "POST", ("login", "token"))
    token = reg_data.get("access_token") or reg_data.get("token")
    login_data: dict[str, Any] = {}
    if login_path:
        login_resp = client.post(login_path, json={"email": email, "password": password})
        if login_resp.status_code != 200:
            pytest.fail(
                f"[CONTRACT MISMATCH] Login failed at {login_path}: "
                f"status={login_resp.status_code} body={login_resp.text}"
            )
        login_data = login_resp.json()
        token = login_data.get("access_token") or login_data.get("token") or token

    if not token or not isinstance(token, str):
        pytest.fail(f"[CONTRACT MISMATCH] Auth flow did not return bearer token: reg={reg_data} login={login_data}")

    tenant_id = login_data.get("tenant_id") or reg_data.get("tenant_id")
    user_id = login_data.get("user_id") or reg_data.get("user_id")
    if not tenant_id or not user_id:
        pytest.fail(f"[CONTRACT MISMATCH] Auth flow did not return tenant_id/user_id: reg={reg_data} login={login_data}")

    return {
        "tenant_id": str(tenant_id),
        "user_id": str(user_id),
        "token": token,
        "headers": {"Authorization": f"Bearer {token}"},
    }


def patch_stripe_http(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int = 200,
    body: dict[str, Any] | None = None,
    exc: Exception | None = None,
) -> list[dict[str, Any]]:
    """Mock Stripe HTTP transport across urllib, httpx, and requests and record outgoing requests."""
    payload = body if body is not None else {}
    raw_bytes = json.dumps(payload).encode("utf-8")
    captured_requests: list[dict[str, Any]] = []

    def _record_request(url: str, data: Any = None, json_body: Any = None) -> None:
        body_str = ""
        if isinstance(data, bytes):
            body_str = data.decode("utf-8", errors="replace")
        elif isinstance(data, str):
            body_str = data
        elif data is not None:
            body_str = json.dumps(data, default=str)
        elif json_body is not None:
            body_str = json.dumps(json_body, default=str)
        captured_requests.append({"url": url, "data": data, "json": json_body, "body_str": body_str})

    class _MockURLResponse:
        status = status_code

        def read(self) -> bytes:
            return raw_bytes

        def getcode(self) -> int:
            return status_code

        def __enter__(self) -> "_MockURLResponse":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    def _mock_urlopen(req: Any, *args: Any, **kwargs: Any) -> _MockURLResponse:
        url = getattr(req, "full_url", str(req))
        req_data = getattr(req, "data", None)
        _record_request(url, data=req_data)
        if exc is not None:
            raise exc
        if status_code >= 400:
            raise urllib.error.HTTPError(url, status_code, "Mocked Stripe Error", None, io.BytesIO(raw_bytes))
        return _MockURLResponse()

    monkeypatch.setattr(urllib.request, "urlopen", _mock_urlopen)

    class _MockHTTPResponse:
        def __init__(self) -> None:
            self.status_code = status_code
            self.text = raw_bytes.decode("utf-8")
            self.content = raw_bytes

        def json(self) -> dict[str, Any]:
            return payload

        def raise_for_status(self) -> None:
            if status_code >= 400:
                raise RuntimeError(f"Mocked HTTP {status_code}: {self.text}")

    def _mock_client_post(*args: Any, **kwargs: Any) -> _MockHTTPResponse:
        url = str(args[0]) if args else str(kwargs.get("url", ""))
        _record_request(url, data=kwargs.get("data"), json_body=kwargs.get("json"))
        if exc is not None:
            raise exc
        return _MockHTTPResponse()

    for pkg_name in ("httpx", "requests"):
        if importlib.util.find_spec(pkg_name) is not None:
            pkg = importlib.import_module(pkg_name)
            if hasattr(pkg, "post"):
                monkeypatch.setattr(pkg, "post", _mock_client_post)
            if pkg_name == "httpx" and hasattr(pkg, "Client"):
                monkeypatch.setattr(pkg.Client, "post", _mock_client_post)
            if pkg_name == "requests" and hasattr(pkg, "Session"):
                monkeypatch.setattr(pkg.Session, "post", _mock_client_post)

    return captured_requests


@pytest.fixture(scope="session")
def e2e() -> types.SimpleNamespace:
    """Expose shared opaque-box E2E helpers without requiring direct conftest imports in test files."""
    return types.SimpleNamespace(
        REPO_ROOT=REPO_ROOT,
        CONFLICTING_VPS_PORTS=CONFLICTING_VPS_PORTS,
        EXCLUDED_SOURCE_MARKERS=EXCLUDED_SOURCE_MARKERS,
        make_dummy_token=make_dummy_token,
        require_repo_file=require_repo_file,
        resolve_first_existing=resolve_first_existing,
        resolve_first_existing_dir=resolve_first_existing_dir,
        load_python_module=load_python_module,
        load_first_module=load_first_module,
        resolve_symbol_from_candidates=resolve_symbol_from_candidates,
        run_docker_compose_config=run_docker_compose_config,
        parse_yaml_or_compose=parse_yaml_or_compose,
        normalize_compose_ports=normalize_compose_ports,
        assert_nginx_upstream_8910=assert_nginx_upstream_8910,
        assert_nginx_docs_blocked_404=assert_nginx_docs_blocked_404,
        validate_nginx_vhost_isolated=validate_nginx_vhost_isolated,
        sign_stripe_payload=sign_stripe_payload,
        resolve_nginx_vhost_path=resolve_nginx_vhost_path,
        resolve_lazy_mcp_generator=resolve_lazy_mcp_generator,
        resolve_export_pipeline=resolve_export_pipeline,
        invoke_export_pipeline=invoke_export_pipeline,
        resolve_memory_skills_module=resolve_memory_skills_module,
        resolve_billing_auth_module=resolve_billing_auth_module,
        resolve_fastapi_app=resolve_fastapi_app,
        find_app_route=find_app_route,
        get_tenant_billing_snapshot=get_tenant_billing_snapshot,
        call_with_supported_kwargs=call_with_supported_kwargs,
        extract_export_artifacts=extract_export_artifacts,
        api_register_and_login=api_register_and_login,
        patch_stripe_http=patch_stripe_http,
    )


@pytest.fixture
def isolated_studio_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Configure isolated DB and secret env vars inside tmp_path."""
    db_path = tmp_path / "rea_studio_isolated.db"
    monkeypatch.setenv("REA_STUDIO_DB_PATH", str(db_path))
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("DB_PATH", str(db_path))
    monkeypatch.setenv("REA_AUTH_SECRET", "e2e_test_auth_signing_secret_001")
    monkeypatch.setenv("JWT_SECRET", "e2e_test_auth_signing_secret_001")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_e2e_test_secret_001")
    monkeypatch.setenv("STRIPE_API_KEY", make_dummy_token("sk_", "test_", "e2e_dummy_001"))
    monkeypatch.setenv("ENABLE_PUBLIC_DOCS", "0")
    return db_path


@pytest.fixture
def sample_repo_dir(tmp_path: Path) -> Path:
    """Create an offline synthetic FastAPI + JS sample repository in tmp_path."""
    repo = tmp_path / "sample_fastapi_js_repo"
    (repo / "frontend").mkdir(parents=True, exist_ok=True)
    (repo / "README.md").write_text(
        "# Sample Service\n\nMinimal FastAPI + JS service for offline REA Studio export verification.\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("fastapi>=0.115.0\nuvicorn>=0.30.0\n", encoding="utf-8")
    (repo / "app.py").write_text(
        'from fastapi import FastAPI\n\n'
        'app = FastAPI(title="Sample Service", version="1.0.0")\n\n'
        '@app.get("/health")\n'
        'def health() -> dict[str, str]:\n'
        '    return {"status": "ok"}\n\n'
        '@app.get("/items/{item_id}")\n'
        'def get_item(item_id: int) -> dict[str, int]:\n'
        '    return {"item_id": item_id}\n\n'
        '@app.post("/items")\n'
        'def create_item() -> dict[str, str]:\n'
        '    return {"created": "true"}\n',
        encoding="utf-8",
    )
    (repo / "frontend" / "index.js").write_text(
        'export async function fetchHealth() {\n'
        '  const res = await fetch("/health");\n'
        '  return res.json();\n'
        '}\n',
        encoding="utf-8",
    )
    (repo / "package.json").write_text(
        json.dumps({"name": "sample-frontend", "version": "1.0.0", "private": True}, indent=2),
        encoding="utf-8",
    )
    return repo


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/openapi.json":
            body = json.dumps(
                {
                    "openapi": "3.1.0",
                    "info": {"title": "Local Mock Target", "version": "1.0.0"},
                    "paths": {"/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = (
            "<!doctype html><html><head><title>Local Sample Target</title></head>"
            "<body><h1>Sample Target API</h1><a href='/openapi.json'>OpenAPI</a></body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


@pytest.fixture
def local_http_target() -> Iterator[str]:
    """Serve an offline local HTTP target on an ephemeral 127.0.0.1:0 port."""
    server = _ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
