"""Automated NODE-2 deployment, Nginx, Docker Compose, and Ops template tests."""

from __future__ import annotations

import ast
import base64
import datetime as dt
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parent.parent
DEPLOY_DIR = REPO_ROOT / "deploy"
CONFLICTING_VPS_PORTS = frozenset({8000, 8008, 8642, 8765, 8899, 18642, 18765})


def _tok(*parts: str) -> str:
    return "".join(parts)


def _load_module(rel_path: str, name: str) -> Any:
    target = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _generate_ephemeral_rsa_pem() -> tuple[bytes, rsa.RSAPrivateKey]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem_bytes, private_key


def _generate_ephemeral_cert(cert_path: Path, key_path: Path) -> None:
    pem_bytes, private_key = _generate_ephemeral_rsa_pem()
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
    key_path.write_bytes(pem_bytes)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _run_isolated_nginx_t(
    vhost_text: str,
    tmp_path: Path,
    *,
    include_limit_zones: bool = True,
) -> subprocess.CompletedProcess[str]:
    nginx_bin = "/usr/sbin/nginx" if Path("/usr/sbin/nginx").is_file() else shutil.which("nginx")
    assert nginx_bin, "nginx binary is required for isolated nginx -t validation"

    nginx_dir = tmp_path / "nginx_iso"
    for sub in ("logs", "client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (nginx_dir / sub).mkdir(parents=True, exist_ok=True)

    cert_path = nginx_dir / "fullchain.pem"
    key_path = nginx_dir / "privkey.pem"
    _generate_ephemeral_cert(cert_path, key_path)

    stub_include = nginx_dir / "stub_include.conf"
    stub_include.write_text("# isolated stub\n", encoding="utf-8")

    rewritten: list[str] = []
    for line in vhost_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("include ") and ("/etc/nginx/" in stripped or "/etc/letsencrypt/" in stripped):
            rewritten.append(f"    include {stub_include};")
        elif "ssl_certificate_key" in stripped and "/etc/letsencrypt/" in stripped:
            rewritten.append(f"    ssl_certificate_key {key_path};")
        elif "ssl_certificate" in stripped and "/etc/letsencrypt/" in stripped:
            rewritten.append(f"    ssl_certificate {cert_path};")
        elif "ssl_dhparam" in stripped and "/etc/letsencrypt/" in stripped:
            rewritten.append("    # ssl_dhparam stubbed in isolated test")
        else:
            rewritten.append(line)

    vhost_file = nginx_dir / "vhost.conf"
    vhost_file.write_text("\n".join(rewritten) + "\n", encoding="utf-8")

    zones = ""
    if include_limit_zones:
        zones = (
            "    limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;\n"
            "    limit_req_zone $binary_remote_addr zone=checkout_limit:10m rate=5r/m;\n"
        )

    main_conf = nginx_dir / "nginx_test.conf"
    main_conf.write_text(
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
        f"{zones}"
        f"    include {vhost_file};\n"
        f"}}\n",
        encoding="utf-8",
    )
    return subprocess.run(
        [nginx_bin, "-t", "-p", str(nginx_dir), "-c", str(main_conf)],
        capture_output=True,
        text=True,
        timeout=20,
    )


def _run_compose_config(tmp_path: Path, env_file: Path | None = None, json_format: bool = True) -> subprocess.CompletedProcess[str]:
    proj_dir = tmp_path / "compose_proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    if env_file is None:
        env_file = proj_dir / ".env"
        env_file.write_text(
            "\n".join(
                [
                    "APP_ENV=production",
                    "ENABLE_PUBLIC_DOCS=0",
                    "REA_STUDIO_DB_PATH=/data/rea_studio.db",
                    "DATABASE_PATH=/data/rea_studio.db",
                    "DATABASE_URL=sqlite:////data/rea_studio.db",
                    "REA_AUTH_SECRET=test_placeholder_auth_secret",
                    "STRIPE_MODE=sandbox",
                    f"STRIPE_API_KEY={_tok('sk_', 'test_', 'placeholder')}",
                    f"STRIPE_SECRET_KEY={_tok('sk_', 'test_', 'placeholder')}",
                    "STRIPE_WEBHOOK_SECRET=whsec_placeholder_test",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
    cmd = [
        "docker",
        "compose",
        "--project-directory",
        str(proj_dir),
        "--env-file",
        str(env_file),
        "-f",
        str(DEPLOY_DIR / "docker-compose.yml"),
        "config",
    ]
    if json_format:
        cmd.extend(["--format", "json"])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


class _DummyHTTPResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_DummyHTTPResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


# =============================================================================
# Docker Compose, Dockerfile & .env.example tests
# =============================================================================


def test_compose_config_json_port_binding_and_no_collisions(tmp_path: Path) -> None:
    compose_path = DEPLOY_DIR / "docker-compose.yml"
    raw_text = compose_path.read_text(encoding="utf-8")
    assert "0.0.0.0:" not in raw_text
    assert "STUDIO_LISTEN" not in raw_text

    proc = _run_compose_config(tmp_path, json_format=True)
    assert proc.returncode == 0, proc.stderr
    cfg = json.loads(proc.stdout)
    svc = cfg["services"]["rea-studio"]

    assert svc["restart"] == "unless-stopped"
    assert "no-new-privileges:true" in (svc.get("security_opt") or [])
    assert svc["logging"]["driver"] == "json-file"

    ports = svc["ports"]
    assert len(ports) == 1
    assert ports[0]["host_ip"] == "127.0.0.1"
    assert str(ports[0]["published"]) == "8910"
    assert int(ports[0]["target"]) == 8000
    assert int(ports[0]["published"]) not in CONFLICTING_VPS_PORTS

    hc_test = " ".join(svc["healthcheck"]["test"])
    assert "/health" in hc_test
    assert "/healthz" not in hc_test

    env = svc["environment"]
    for key in (
        "APP_ENV",
        "ENABLE_PUBLIC_DOCS",
        "REA_STUDIO_DB_PATH",
        "DATABASE_PATH",
        "DATABASE_URL",
        "REA_AUTH_SECRET",
        "STRIPE_MODE",
        "STRIPE_API_KEY",
        "STRIPE_SECRET_KEY",
        "STRIPE_WEBHOOK_SECRET",
    ):
        assert key in env


def test_compose_has_no_duplicate_yaml_keys() -> None:
    raw_text = (DEPLOY_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    duplicates: list[str] = []

    class _NoDupLoader(yaml.SafeLoader):
        pass

    def _construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for k_node, v_node in node.value:
            key = loader.construct_object(k_node, deep=deep)
            if key in mapping:
                duplicates.append(f"{key!r} (line {k_node.start_mark.line + 1})")
            mapping[key] = loader.construct_object(v_node, deep=deep)
        return mapping

    _NoDupLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)
    yaml.load(raw_text, Loader=_NoDupLoader)
    assert not duplicates, f"Duplicate YAML keys detected: {duplicates}"


def test_dockerfile_and_env_example_contracts(tmp_path: Path) -> None:
    dockerfile = (DEPLOY_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in dockerfile
    assert "USER rea" in dockerfile
    assert "EXPOSE 8000" in dockerfile
    assert "COPY apps /app/apps" in dockerfile
    assert "COPY packages /app/packages" in dockerfile
    assert "uvicorn" in dockerfile and "main:app" in dockerfile

    env_example = DEPLOY_DIR / ".env.example"
    assert env_example.is_file()
    env_text = env_example.read_text(encoding="utf-8")
    for required_var in (
        "APP_ENV=",
        "ENABLE_PUBLIC_DOCS=",
        "REA_STUDIO_DB_PATH=",
        "REA_AUTH_SECRET=",
        "STRIPE_MODE=",
        "STRIPE_API_KEY=",
        "STRIPE_WEBHOOK_SECRET=",
        "TRANSIP_LOGIN=",
        "TRANSIP_PRIVATE_KEY_PATH=",
    ):
        assert required_var in env_text

    # Compose also validates cleanly when passed deploy/.env.example directly
    proc = _run_compose_config(tmp_path, env_file=env_example, json_format=False)
    assert proc.returncode == 0, proc.stderr


# =============================================================================
# Nginx vhost & template tests
# =============================================================================


@pytest.mark.parametrize(
    "is_template",
    [False, True],
    ids=["studio.orionx.nl.conf", "rea-studio.conf.template"],
)
def test_nginx_vhost_and_rendered_template_pass_isolated_nginx_t(tmp_path: Path, is_template: bool) -> None:
    if is_template:
        raw = (DEPLOY_DIR / "nginx" / "rea-studio.conf.template").read_text(encoding="utf-8")
        assert "{{STUDIO_DOMAIN}}" in raw and "{{CERT_DIR}}" in raw
        text = raw.replace("{{STUDIO_DOMAIN}}", "studio.orionx.nl").replace(
            "{{CERT_DIR}}", "/etc/letsencrypt/live/studio.orionx.nl"
        )
    else:
        text = (DEPLOY_DIR / "nginx" / "studio.orionx.nl.conf").read_text(encoding="utf-8")

    proc = _run_isolated_nginx_t(text, tmp_path / "ok", include_limit_zones=True)
    assert proc.returncode == 0, f"nginx -t failed:\n{proc.stdout}\n{proc.stderr}"

    # Negative test: omitting api_limit / checkout_limit zones must fail nginx -t
    proc_missing_zones = _run_isolated_nginx_t(text, tmp_path / "no_zones", include_limit_zones=False)
    assert proc_missing_zones.returncode != 0


def test_nginx_directives_security_headers_docs_404_and_rate_limits() -> None:
    text = (DEPLOY_DIR / "nginx" / "studio.orionx.nl.conf").read_text(encoding="utf-8")
    assert "upstream " not in text
    assert "proxy_pass http://127.0.0.1:8910;" in text
    assert "server_name studio.orionx.nl;" in text
    assert "server_tokens off;" in text
    assert "listen 80;" in text and "listen [::]:80;" in text
    assert "listen 443 ssl;" in text and "listen [::]:443 ssl;" in text
    assert "/.well-known/acme-challenge/" in text
    assert "return 301 https://$host$request_uri;" in text
    assert "include /etc/letsencrypt/options-ssl-nginx.conf;" in text
    assert "ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;" in text

    for hdr in (
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Referrer-Policy",
        "Permissions-Policy",
        "Content-Security-Policy",
    ):
        assert hdr in text, f"Missing security header {hdr}"

    assert re.search(r"location\s+~\s+\^/\(docs\|openapi\\\.json\|redoc\)\(/\|\$\)\s*\{\s*return\s+404;", text)
    assert "location = /api/billing/webhook" in text
    assert "location = /api/billing/checkout" in text
    assert "limit_req zone=checkout_limit burst=5 nodelay;" in text
    assert "limit_req zone=api_limit burst=20 nodelay;" in text
    assert "proxy_http_version 1.1;" in text
    assert "proxy_set_header Upgrade $http_upgrade;" in text
    assert 'proxy_set_header Connection "upgrade";' in text
    for ph in ("Host $host;", "X-Real-IP $remote_addr;", "X-Forwarded-For $proxy_add_x_forwarded_for;", "X-Forwarded-Proto $scheme;"):
        assert ph in text


# =============================================================================
# Ops templates unit tests (TransIP DNS & Watchdog — fully mocked offline)
# =============================================================================


def test_transip_dns_auth_signature_plan_and_dry_run_default(tmp_path: Path) -> None:
    mod = _load_module("deploy/ops/transip_dns_template.py", "node2_transip_dns_template")
    pem_bytes, priv_key = _generate_ephemeral_rsa_pem()
    pem_path = tmp_path / "ephemeral_transip.pem"
    pem_path.write_bytes(pem_bytes)

    body_bytes, sig_b64 = mod.build_auth_request("orionx", pem_bytes, read_only=True, now=1700000000.0)
    payload = json.loads(body_bytes.decode("utf-8"))
    assert payload["login"] == "orionx"
    assert payload["read_only"] is True
    assert payload["expiration_time"] == "30 minutes"

    # Cryptographically verify RSA PKCS1v15 SHA-512 signature with public key
    priv_key.public_key().verify(
        base64.b64decode(sig_b64),
        body_bytes,
        padding.PKCS1v15(),
        hashes.SHA512(),
    )

    existing = [{"name": "studio", "expire": 300, "type": "A", "content": "198.51.100.10"}]
    assert mod.plan_dns_record(existing, name="studio", record_type="A", content="198.51.100.10", expire=300)["action"] == "unchanged"
    assert mod.plan_dns_record(existing, name="studio", record_type="A", content="198.51.100.20", expire=300)["action"] == "update"
    assert mod.plan_dns_record(existing, name="api", record_type="A", content="198.51.100.20", expire=300)["action"] == "create"
    # expire=None in an existing entry must not raise TypeError
    assert mod.plan_dns_record(
        [{"name": "studio", "expire": None, "type": "A", "content": "198.51.100.10"}],
        name="studio",
        record_type="A",
        content="198.51.100.10",
        expire=300,
    )["action"] == "update"

    calls: list[tuple[str, str]] = []
    auth_modes: list[bool] = []
    issued_tokens: dict[str, bool] = {}

    def fake_transport(req: Any, timeout: float) -> tuple[int, bytes]:
        calls.append((req.get_method(), req.full_url))
        if req.full_url.endswith("/auth/token"):
            auth_body = json.loads(req.data.decode("utf-8"))
            ro = bool(auth_body["read_only"])
            auth_modes.append(ro)
            tok = f"tok_{len(auth_modes)}_{'ro' if ro else 'rw'}"
            issued_tokens[tok] = ro
            return 201, json.dumps({"token": tok}).encode("utf-8")

        auth_hdr = req.get_header("Authorization") or ""
        assert auth_hdr.startswith("Bearer "), f"Missing Bearer token on {req.full_url}"
        tok = auth_hdr.split(" ", 1)[1]
        assert tok in issued_tokens, f"Unknown token {tok}"
        if req.get_method() in ("POST", "PATCH") and issued_tokens[tok]:
            return 403, json.dumps({"error": "read_only token cannot mutate DNS"}).encode("utf-8")
        if req.get_method() == "GET":
            return 200, json.dumps({"dnsEntries": existing}).encode("utf-8")
        return 204, b""

    client = mod.TransIPDNSClient(login="orionx", private_key_path=pem_path, transport=fake_transport)
    # dry_run=True default must NOT issue POST/PATCH to /dns and acquires a read_only=True token
    res_dry = mod.ensure_dns_record(client, domain="orionx.nl", name="studio", record_type="A", content="198.51.100.20")
    assert res_dry["dry_run"] is True
    assert res_dry["applied"] is False
    assert res_dry["action"] == "update"
    assert auth_modes == [True]
    assert not any(m in ("POST", "PATCH") and url.endswith("/dns") for m, url in calls)

    # dry_run=False runs get_dns_entries() (read_only=True) then MUST acquire a separate read_only=False token for PATCH
    res_patch = mod.ensure_dns_record(
        client, domain="orionx.nl", name="studio", record_type="A", content="198.51.100.20", dry_run=False
    )
    assert res_patch["applied"] is True and res_patch["action"] == "update"
    assert ("PATCH", "https://api.transip.nl/v6/domains/orionx.nl/dns") in calls
    assert auth_modes == [True, False]

    # Repeated dry_run=False reuses both cached read_only=True and read_only=False tokens without extra /auth/token calls
    res_create = mod.ensure_dns_record(
        client, domain="orionx.nl", name="newsub", record_type="A", content="198.51.100.20", dry_run=False
    )
    assert res_create["applied"] is True and res_create["action"] == "create"
    assert ("POST", "https://api.transip.nl/v6/domains/orionx.nl/dns") in calls
    assert auth_modes == [True, False]
    assert sum(1 for _, u in calls if u.endswith("/auth/token")) == 2


def test_transip_default_transport_handles_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_module("deploy/ops/transip_dns_template.py", "node2_transip_dns_template")
    pem_bytes, _ = _generate_ephemeral_rsa_pem()

    def _raise_http_error(req: Any, timeout: float = 15.0) -> Any:
        if req.full_url.endswith("/auth/token"):
            return _DummyHTTPResponse(201, json.dumps({"token": "tok_rw"}).encode("utf-8"))
        raise urllib.error.HTTPError(
            req.full_url,
            403,
            "Forbidden",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(b'{"error":"invalid token scope"}'),
        )

    monkeypatch.setattr(urllib.request, "urlopen", _raise_http_error)
    req = urllib.request.Request("https://api.transip.nl/v6/domains/orionx.nl/dns", method="PATCH")
    status, body = mod.TransIPDNSClient._default_transport(req, 5.0)
    assert status == 403
    assert body == b'{"error":"invalid token scope"}'

    client = mod.TransIPDNSClient(login="orionx", private_key_pem=pem_bytes)
    with pytest.raises(RuntimeError, match="HTTP 403"):
        client.get_dns_entries("orionx.nl")


def test_watchdog_probe_dry_run_heal_and_cli(capsys: pytest.CaptureFixture[str]) -> None:
    mod = _load_module("deploy/ops/watchdog_template.py", "node2_watchdog_template")

    ok_probe = mod.probe_health(
        "http://127.0.0.1:8910/health",
        opener=lambda req, timeout=5.0: _DummyHTTPResponse(200, b'{"status": "ok"}'),
    )
    assert ok_probe["healthy"] is True

    bad_payload = mod.probe_health(
        "http://127.0.0.1:8910/health",
        opener=lambda req, timeout=5.0: _DummyHTTPResponse(200, b'{"status": "degraded"}'),
    )
    assert bad_payload["healthy"] is False
    assert bad_payload["error"]

    for invalid_body in (b"", b"Service Unavailable", b'[{"status": "ok"}]', b"{bad json"):
        invalid_probe = mod.probe_health(
            "http://127.0.0.1:8910/health",
            opener=lambda req, timeout=5.0, body=invalid_body: _DummyHTTPResponse(200, body),
        )
        assert invalid_probe["healthy"] is False, f"HTTP 200 body {invalid_body!r} must be unhealthy"
        assert invalid_probe["error"]

    def failing_opener(req: Any, timeout: float = 5.0) -> _DummyHTTPResponse:
        raise urllib.error.URLError("connection refused")

    err_probe = mod.probe_health("http://127.0.0.1:8910/health", opener=failing_opener)
    assert err_probe["healthy"] is False

    # dry_run=True default must NOT execute restart command
    ran_cmds: list[list[str]] = []

    def fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        ran_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    dry_res = mod.run_check_cycle(
        "http://127.0.0.1:8910/health",
        opener=failing_opener,
        runner=fake_runner,
        webhook_url="",
        telegram_token="",
        telegram_chat_id="",
    )
    assert dry_res["healthy"] is False
    assert dry_res["action"] == "dry_run_restart"
    assert ran_cmds == []

    # dry_run=False runs restart command AND re-probes HTTP health
    responses = iter(
        [
            urllib.error.URLError("down"),
            _DummyHTTPResponse(200, b'{"status": "ok"}'),
        ]
    )

    def recover_opener(req: Any, timeout: float = 5.0) -> _DummyHTTPResponse:
        nxt = next(responses)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    heal_res = mod.run_check_cycle(
        "http://127.0.0.1:8910/health",
        dry_run=False,
        restart_wait=0.0,
        opener=recover_opener,
        runner=fake_runner,
        webhook_url="",
        telegram_token="",
        telegram_chat_id="",
    )
    assert heal_res["healthy"] is True
    assert heal_res["action"] == "restarted"
    assert heal_res["post_restart"]["healthy"] is True
    assert len(ran_cmds) == 1

    # Also test restart_failed when re-probe stays unhealthy
    fail_heal = mod.run_check_cycle(
        "http://127.0.0.1:8910/health",
        dry_run=False,
        restart_wait=0.0,
        opener=failing_opener,
        runner=fake_runner,
        webhook_url="",
        telegram_token="",
        telegram_chat_id="",
    )
    assert fail_heal["healthy"] is False
    assert fail_heal["action"] == "restart_failed"

    # Restart runner raising FileNotFoundError or TimeoutExpired must not crash and must emit alert
    for exc in (FileNotFoundError("docker not found"), subprocess.TimeoutExpired(["docker"], 60)):
        alert_posts: list[str] = []

        def _alert_opener(req: Any, timeout: float = 5.0) -> _DummyHTTPResponse:
            if req.full_url.endswith("/health"):
                raise urllib.error.URLError("down")
            alert_posts.append(req.data.decode("utf-8"))
            return _DummyHTTPResponse(200, b"{}")

        def _raising_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise exc

        crash_res = mod.run_check_cycle(
            "http://127.0.0.1:8910/health",
            dry_run=False,
            restart_wait=0.0,
            opener=_alert_opener,
            runner=_raising_runner,
            webhook_url="https://hooks.example.test/watchdog",
            telegram_token="",
            telegram_chat_id="",
        )
        assert crash_res["healthy"] is False
        assert crash_res["action"] == "restart_failed"
        assert crash_res["error"]
        assert len(alert_posts) == 1
        assert "restart_failed" in alert_posts[0]

    # CLI --once healthy
    orig_urlopen = urllib.request.urlopen
    try:
        urllib.request.urlopen = lambda req, timeout=5.0: _DummyHTTPResponse(200, b'{"status": "ok"}')  # type: ignore[assignment]
        rc = mod.main(["--once", "--url", "http://127.0.0.1:8910/health"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["healthy"] is True
    finally:
        urllib.request.urlopen = orig_urlopen  # type: ignore[assignment]


# =============================================================================
# Hygiene, AST & Zero-Secret Checks across deploy/ & this test file
# =============================================================================


def test_deploy_and_node2_tests_ast_and_secret_hygiene() -> None:
    secret_patterns = [
        re.compile(_tok("sk_", "live_", "[A-Za-z0-9]{10,}")),
        re.compile(_tok("whsec_", "live_", "[A-Za-z0-9]{10,}")),
        re.compile(_tok("AI", "za[0-9A-Za-z_-]{20,}")),
        re.compile(_tok("gh", "p_[A-Za-z0-9]{20,}")),
        re.compile(_tok("-----", "BEGIN ", "(?:RSA |EC |OPENSSH )?", "PRIVATE ", "KEY-----")),
    ]
    files_to_check = [
        f
        for f in DEPLOY_DIR.rglob("*")
        if f.is_file() and "__pycache__" not in f.parts and f.suffix.lower() != ".pyc"
    ] + [Path(__file__)]
    for path in files_to_check:
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".py":
            ast.parse(text, filename=str(path))
        for pat in secret_patterns:
            assert not pat.search(text), f"Secret pattern {pat.pattern} matched in {path}"
