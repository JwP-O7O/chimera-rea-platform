"""Tier 1 E2E Feature Tests (40 tests: 5 per feature F4, F5, F6, F7, F8, F9, F10, F12)."""

from __future__ import annotations

import ast
import base64
import json
import os
import re
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

# =============================================================================
# Feature F4: Isolated Docker Compose Production Config (NODE-2) — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f4_docker_compose_exists_and_passes_config(e2e: types.SimpleNamespace, tmp_path: Path) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    proc = e2e.run_docker_compose_config(compose_path, tmp_path, json_format=True)
    assert proc.returncode == 0, f"docker compose config failed: {proc.stderr}"
    parsed = json.loads(proc.stdout)
    services = parsed.get("services") or {}
    assert services, "docker-compose.yml must define at least one service"
    assert any("rea" in name.lower() or "studio" in name.lower() for name in services), (
        f"Expected rea-studio service in compose services: {list(services.keys())}"
    )


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f4_docker_compose_binds_isolated_localhost_8910(e2e: types.SimpleNamespace, tmp_path: Path) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    data = e2e.parse_yaml_or_compose(compose_path, tmp_path)
    services = data.get("services") or {}

    found_8910_localhost = False
    for svc in services.values():
        for port_info in e2e.normalize_compose_ports(svc):
            pub = port_info["published"]
            host_ip = port_info["host_ip"]
            if pub is not None:
                assert pub not in e2e.CONFLICTING_VPS_PORTS, f"Port collision with VPS port {pub}"
                if pub == 8910:
                    assert host_ip == "127.0.0.1", (
                        f"Port 8910 must bind 127.0.0.1 explicitly, got {port_info['raw']!r}"
                    )
                    found_8910_localhost = True

    assert found_8910_localhost, "deploy/docker-compose.yml must explicitly bind 127.0.0.1:8910"


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f4_docker_compose_healthcheck_targets_health_endpoint(e2e: types.SimpleNamespace, tmp_path: Path) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    data = e2e.parse_yaml_or_compose(compose_path, tmp_path)
    services = data.get("services") or {}
    studio_services = [svc for name, svc in services.items() if "studio" in name.lower() or "rea" in name.lower()]
    assert studio_services, f"No studio service found in {list(services.keys())}"

    hc = studio_services[0].get("healthcheck") or {}
    test_cmd = hc.get("test")
    assert test_cmd, "rea-studio compose service must define a healthcheck"
    joined = " ".join(test_cmd) if isinstance(test_cmd, list) else str(test_cmd)
    assert re.search(r"/health(?![A-Za-z0-9_-])", joined), (
        f"Healthcheck must probe /health, got {joined!r}"
    )


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f4_docker_compose_config_is_idempotent(e2e: types.SimpleNamespace, tmp_path: Path) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    run1 = e2e.run_docker_compose_config(compose_path, tmp_path / "run1", json_format=False)
    run2 = e2e.run_docker_compose_config(compose_path, tmp_path / "run2", json_format=False)
    assert run1.returncode == 0, run1.stderr
    assert run2.returncode == 0, run2.stderr
    norm1 = run1.stdout.replace(str((tmp_path / "run1").resolve()), "<PROJ>")
    norm2 = run2.stdout.replace(str((tmp_path / "run2").resolve()), "<PROJ>")
    assert norm1 == norm2, "Repeated docker compose config runs must be deterministic/idempotent"


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f4_docker_compose_restart_policy_and_env_isolation(e2e: types.SimpleNamespace, tmp_path: Path) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    data = e2e.parse_yaml_or_compose(compose_path, tmp_path)
    services = data.get("services") or {}
    studio_services = [svc for name, svc in services.items() if "studio" in name.lower() or "rea" in name.lower()]
    assert studio_services
    svc = studio_services[0]
    restart = str(svc.get("restart", ""))
    assert restart in ("unless-stopped", "always", "on-failure"), f"Unexpected restart policy: {restart!r}"
    env_dump = json.dumps(svc.get("environment") or {})
    live_prefix = e2e.make_dummy_token("sk_", "live_")
    wh_live_prefix = e2e.make_dummy_token("whsec_", "live_")
    assert live_prefix not in env_dump
    assert wh_live_prefix not in env_dump


# =============================================================================
# Feature F5: studio.orionx.nl Nginx Vhost/SSL & Ops Templates (NODE-2) — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f5_nginx_vhost_template_exists_and_passes_isolated_nginx_t(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    proc = e2e.validate_nginx_vhost_isolated(vhost_path, tmp_path)
    combined = f"{proc.stdout}\n{proc.stderr}"
    assert proc.returncode == 0, f"Isolated nginx -t failed for {vhost_path}:\n{combined}"
    assert "syntax is ok" in combined.lower() or "test is successful" in combined.lower()


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f5_nginx_vhost_domain_upstream_and_tls_directives(e2e: types.SimpleNamespace) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    text = vhost_path.read_text(encoding="utf-8")
    assert "studio.orionx.nl" in text
    e2e.assert_nginx_upstream_8910(text)
    assert re.search(r"listen\s+[^;]*443\s+ssl", text), "Nginx template must configure TLS on port 443"
    assert "ssl_certificate" in text and "ssl_certificate_key" in text
    assert "301" in text and "https://" in text


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f5_nginx_vhost_security_headers_and_docs_blocked(e2e: types.SimpleNamespace) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    text = vhost_path.read_text(encoding="utf-8")
    assert "server_tokens off" in text
    assert "Strict-Transport-Security" in text
    assert "X-Content-Type-Options" in text
    assert "X-Frame-Options" in text or "Content-Security-Policy" in text
    e2e.assert_nginx_docs_blocked_404(text)


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f5_nginx_vhost_rate_limits_websocket_and_proxy_headers(e2e: types.SimpleNamespace) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    text = vhost_path.read_text(encoding="utf-8")
    assert "checkout_limit" in text, "Nginx template must apply checkout_limit zone"
    assert "api_limit" in text, "Nginx template must apply api_limit zone"
    assert "/api/billing/webhook" in text or "billing" in text
    assert "Upgrade" in text and "Connection" in text
    for hdr in ("X-Forwarded-Proto", "X-Real-IP", "X-Forwarded-For"):
        assert hdr in text, f"Missing required proxy header {hdr}"


@pytest.mark.tier1
@pytest.mark.node2
@pytest.mark.e2e
def test_f5_ops_templates_follow_env_patterns_without_hardcoded_keys(e2e: types.SimpleNamespace) -> None:
    deploy_dir = e2e.REPO_ROOT / "deploy"
    if not deploy_dir.is_dir():
        pytest.fail("[MISSING ARTIFACT] deploy/ directory does not exist")
    py_files = sorted(deploy_dir.rglob("*.py"))
    sh_files = sorted(deploy_dir.rglob("*.sh"))
    all_files = sorted(deploy_dir.rglob("*"))
    non_empty = [f for f in all_files if f.is_file()]
    assert len(non_empty) >= 2, "Expected compose + nginx/ops templates under deploy/"

    pem_header = e2e.make_dummy_token("-----", "BEGIN ", "PRIVATE ", "KEY-----")
    rsa_header = e2e.make_dummy_token("-----", "BEGIN RSA ", "PRIVATE ", "KEY-----")
    for pyf in py_files:
        src = pyf.read_text(encoding="utf-8")
        ast.parse(src, filename=str(pyf))
        assert pem_header not in src and rsa_header not in src, f"Hardcoded private key in {pyf}"
    for shf in sh_files:
        src = shf.read_text(encoding="utf-8")
        assert pem_header not in src and rsa_header not in src, f"Hardcoded private key in {shf}"


# =============================================================================
# Feature F6: packages/rea-mcp & Lazy-MCP Wiring (NODE-3) — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f6_lazy_mcp_config_matches_hermes_toggle_schema(e2e: types.SimpleNamespace) -> None:
    _mod, gen_fn, _rel = e2e.resolve_lazy_mcp_generator()
    cfg = gen_fn()
    assert isinstance(cfg, dict)
    target = cfg
    if "mcp_servers" in cfg and isinstance(cfg["mcp_servers"], dict) and "rea" in cfg["mcp_servers"]:
        target = cfg["mcp_servers"]["rea"]
    elif "rea" in cfg and isinstance(cfg["rea"], dict) and "command" not in cfg:
        target = cfg["rea"]

    assert target.get("command") == "/usr/local/bin/rea"
    assert list(target.get("args") or []) == ["mcp"]
    assert target.get("lazy") is True
    assert int(target.get("timeout", 0)) == 120
    assert int(target.get("connect_timeout", 0)) == 60


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f6_lazy_mcp_config_serializes_clean_json_without_secrets(e2e: types.SimpleNamespace) -> None:
    _mod, gen_fn, _rel = e2e.resolve_lazy_mcp_generator()
    cfg = gen_fn()
    dumped = json.dumps(cfg)
    reloaded = json.loads(dumped)
    assert reloaded == cfg
    for prefix in (
        e2e.make_dummy_token("sk_", "live_"),
        e2e.make_dummy_token("AI", "za"),
        e2e.make_dummy_token("gh", "p_"),
    ):
        assert prefix not in dumped


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f6_rea_mcp_retains_mit_attribution_notice(e2e: types.SimpleNamespace) -> None:
    pkg_dir = e2e.resolve_first_existing_dir(["packages/rea-mcp"], "packages/rea-mcp")
    texts: list[str] = []
    for f in pkg_dir.rglob("*"):
        if f.is_file() and f.suffix.lower() in (".md", ".txt", ".py", ".json", ".yaml", ".yml", ""):
            texts.append(f.read_text(encoding="utf-8", errors="ignore"))
    if not texts:
        pytest.fail("[MISSING ARTIFACT] packages/rea-mcp/ contains no files yet")
    combined = "\n".join(texts)
    assert re.search(r"\bMIT\b", combined), "packages/rea-mcp must retain MIT attribution notice"
    assert "rea-agents" in combined or "chimera-harness" in combined, (
        "MIT attribution must credit upstream rea-agents / chimera-harness"
    )


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f6_rea_mcp_wraps_rea_agents_and_evidence(e2e: types.SimpleNamespace, sample_repo_dir: Path) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    pkg_dir = e2e.resolve_first_existing_dir(["packages/rea-mcp"], "packages/rea-mcp")
    py_files = list(pkg_dir.rglob("*.py"))
    if not py_files:
        pytest.fail("[MISSING ARTIFACT] packages/rea-mcp/ contains no Python files yet")
    py_texts = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in py_files)
    assert "rea" in py_texts.lower(), "packages/rea-mcp must wire rea CLI/rea-agents"
    assert any(tok in py_texts.lower() for tok in ("rea-agents", "chimera", "evidence", "verify")), (
        "packages/rea-mcp must integrate rea-agents / chimera-harness evidence or verification patterns"
    )

    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir))
    artifacts = e2e.extract_export_artifacts(res)
    assert artifacts["mcp_config"], "Export pipeline must include lazy mcp_config"
    mcp_dump = json.dumps(artifacts["mcp_config"])
    assert "/usr/local/bin/rea" in mcp_dump
    full_dump = json.dumps(res, ensure_ascii=False)
    assert any(tok in full_dump for tok in ("/health", "/items", "Sample Service", "sample_fastapi_js_repo")), (
        "packages/rea-mcp export must inspect target repo rather than returning a static stub"
    )


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f6_rea_mcp_import_has_zero_side_effects_on_ops_or_cwd(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    before_entries = set(os.listdir(tmp_path))
    _mod, gen_fn, _rel = e2e.resolve_lazy_mcp_generator()
    _ = gen_fn()
    after_entries = set(os.listdir(tmp_path))
    assert before_entries == after_entries, f"Importing/generating lazy MCP config mutated CWD: {after_entries - before_entries}"


# =============================================================================
# Feature F7: Memory-Skills Seed Catalog (NODE-3) — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f7_memory_skills_seed_directory_contains_catalog_json(e2e: types.SimpleNamespace) -> None:
    seed_dir = e2e.resolve_first_existing_dir(["packages/memory-skills/seed"], "packages/memory-skills/seed")
    json_files = list(seed_dir.glob("*.json"))
    assert json_files, "packages/memory-skills/seed/ must contain at least one seeded .json catalog file"
    parsed = json.loads(json_files[0].read_text(encoding="utf-8"))
    assert parsed, "Seed catalog JSON must be non-empty"


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f7_load_seed_patterns_returns_nonempty_catalog(e2e: types.SimpleNamespace) -> None:
    mod = e2e.resolve_memory_skills_module()
    loader = getattr(mod, "load_seed_patterns", None)
    if not callable(loader):
        pytest.fail("[CONTRACT MISMATCH] packages/memory-skills/seed missing callable load_seed_patterns()")
    patterns = loader()
    assert isinstance(patterns, list) and len(patterns) >= 1
    first = patterns[0]
    assert isinstance(first, dict)
    assert any(k in first for k in ("source_name", "pattern_name", "top_patterns", "title", "name"))


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f7_search_patterns_returns_relevant_matches(e2e: types.SimpleNamespace) -> None:
    mod = e2e.resolve_memory_skills_module()
    search_fn = getattr(mod, "search_patterns", None)
    if not callable(search_fn):
        pytest.fail("[CONTRACT MISMATCH] packages/memory-skills/seed missing callable search_patterns(query)")
    all_patterns = mod.load_seed_patterns()
    assert all_patterns
    sample_text = json.dumps(all_patterns[0]).lower()
    probe = next((w for w in ("harness", "agent", "prompt", "mcp", "verify", "pattern") if w in sample_text), None)
    assert probe is not None, "Seeded catalog entries lack recognizable domain keywords"
    matches = search_fn(probe)
    assert isinstance(matches, list) and len(matches) >= 1
    assert any(probe in json.dumps(m).lower() for m in matches)


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f7_memory_skills_decoupled_from_root_orionx_ops(e2e: types.SimpleNamespace) -> None:
    ms_dir = e2e.resolve_first_existing_dir(["packages/memory-skills"], "packages/memory-skills")
    py_files = list(ms_dir.rglob("*.py"))
    if not py_files:
        pytest.fail("[MISSING ARTIFACT] No Python files found under packages/memory-skills/")
    for py_file in py_files:
        text = py_file.read_text(encoding="utf-8")
        assert "/root/orionx/ops" not in text, f"{py_file} must not couple to /root/orionx/ops"


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f7_memory_skills_seeded_entries_cover_multiple_records(e2e: types.SimpleNamespace) -> None:
    mod = e2e.resolve_memory_skills_module()
    loader = getattr(mod, "load_seed_patterns", None)
    if not callable(loader):
        pytest.fail("[CONTRACT MISMATCH] missing load_seed_patterns()")
    patterns = loader()
    assert len(patterns) >= 2, f"Expected multiple seeded pattern entries, got {len(patterns)}"
    for item in patterns:
        assert isinstance(item, dict) and len(item) >= 2


# =============================================================================
# Feature F8: v1 Export Pipeline (NODE-3) — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f8_export_pipeline_local_repo_produces_all_five_artifacts(
    e2e: types.SimpleNamespace, sample_repo_dir: Path, tmp_path: Path
) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    out_dir = tmp_path / "export_out"
    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir), output_dir=out_dir)
    artifacts = e2e.extract_export_artifacts(res)
    for key in ("canvas", "openapi", "agents_md", "cursorrules", "mcp_config"):
        assert artifacts[key], f"Missing or empty export artifact: {key}"
    serialized = json.dumps(artifacts, ensure_ascii=False)
    assert any(tok in serialized for tok in ("/health", "/items", "Sample Service", "sample_fastapi_js_repo")), (
        "Exported artifacts must reflect target repo content, not a static stub"
    )


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f8_export_openapi_artifact_is_valid_openapi_3x(
    e2e: types.SimpleNamespace, sample_repo_dir: Path
) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir))
    openapi = e2e.extract_export_artifacts(res)["openapi"]
    if isinstance(openapi, str):
        openapi = json.loads(openapi)
    assert isinstance(openapi, dict)
    assert str(openapi.get("openapi", "")).startswith("3."), f"Expected OpenAPI 3.x, got {openapi.get('openapi')!r}"
    assert isinstance(openapi.get("info"), dict) and openapi["info"].get("title")
    paths = openapi.get("paths")
    assert isinstance(paths, dict) and len(paths) >= 1
    assert any("health" in p.lower() or "items" in p.lower() for p in paths), (
        f"OpenAPI paths must reflect sample_repo_dir routes (/health, /items), got {list(paths.keys())}"
    )


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f8_export_canvas_artifact_is_valid_graph(e2e: types.SimpleNamespace, sample_repo_dir: Path) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir))
    canvas = e2e.extract_export_artifacts(res)["canvas"]
    if isinstance(canvas, str):
        canvas = json.loads(canvas)
    assert isinstance(canvas, dict)
    nodes = canvas.get("nodes")
    edges = canvas.get("edges")
    assert isinstance(nodes, list) and len(nodes) >= 1, "Canvas graph must contain nodes"
    assert isinstance(edges, list), "Canvas graph must contain edges list"
    canvas_dump = json.dumps(canvas, ensure_ascii=False).lower()
    assert any(tok in canvas_dump for tok in ("sample", "app.py", "frontend", "health", "items", "fastapi")), (
        "Canvas graph must reflect target repository components"
    )


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f8_export_agents_md_and_cursorrules_are_substantive(
    e2e: types.SimpleNamespace, sample_repo_dir: Path
) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir))
    artifacts = e2e.extract_export_artifacts(res)
    agents_md = str(artifacts["agents_md"])
    cursorrules = str(artifacts["cursorrules"])
    assert len(agents_md.strip()) >= 20 and "#" in agents_md
    assert len(cursorrules.strip()) >= 20
    combined_lower = f"{agents_md}\n{cursorrules}".lower()
    assert any(tok in combined_lower for tok in ("sample", "fastapi", "health", "items", "app.py")), (
        "AGENTS.md / .cursorrules must reflect target repository context"
    )


@pytest.mark.tier1
@pytest.mark.node3
@pytest.mark.e2e
def test_f8_export_pipeline_url_input_offline_server(
    e2e: types.SimpleNamespace, local_http_target: str
) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    res = e2e.invoke_export_pipeline(export_fn, local_http_target)
    artifacts = e2e.extract_export_artifacts(res)
    for key in ("canvas", "openapi", "agents_md", "cursorrules", "mcp_config"):
        assert artifacts[key], f"URL export missing artifact: {key}"
    openapi_dump = json.dumps(artifacts["openapi"], ensure_ascii=False)
    assert "/health" in openapi_dump or "Local Mock Target" in openapi_dump or "Sample Target" in openapi_dump, (
        "URL export OpenAPI must reflect fetched offline HTTP target"
    )


# =============================================================================
# Feature F9: Multi-Tenant User Auth & Isolation (NODE-4) — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f9_multitenant_signup_and_login_returns_signed_token(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant_a = e2e.api_register_and_login(client, "alice@tenant-a.test", "StrongPass!123", "Tenant Alpha")
    tenant_b = e2e.api_register_and_login(client, "bob@tenant-b.test", "StrongPass!456", "Tenant Beta")
    assert tenant_a["tenant_id"] != tenant_b["tenant_id"]
    assert tenant_a["user_id"] != tenant_b["user_id"]
    assert tenant_a["token"] != tenant_b["token"]


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f9_passwords_stored_with_salted_scrypt_or_pbkdf2(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import sqlite3

    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    raw_secret_pw = "UniqueTenantPassword!987"
    _ = e2e.api_register_and_login(client, "hashcheck@tenant.test", raw_secret_pw, "Hash Check Co")
    db_file = tmp_path / "studio_test.db"
    if not db_file.is_file():
        db_candidates = list(tmp_path.rglob("*.db")) + list(tmp_path.rglob("*.sqlite*"))
        assert db_candidates, "Expected SQLite database file in tmp_path"
        db_file = db_candidates[0]

    conn = sqlite3.connect(str(db_file))
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        dumped_rows = ""
        for (tbl,) in rows:
            data = conn.execute(f"SELECT * FROM {tbl}").fetchall()
            dumped_rows += repr(data)
    finally:
        conn.close()

    assert raw_secret_pw not in dumped_rows, "Plaintext password must NEVER be stored in DB"
    dumped_lower = dumped_rows.lower()
    has_real_hash = (
        any(alg in dumped_lower for alg in ("scrypt", "pbkdf2", "argon2", "$2a$", "$2b$", "$2y$", "$argon2"))
        or re.search(r"[0-9a-f]{32,}[$:][0-9a-f]{32,}", dumped_lower) is not None
    )
    assert has_real_hash, (
        "Stored password hash must use salted scrypt/pbkdf2/argon2/bcrypt encoding"
    )


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f9_wrong_password_rejected_on_login(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    _ = e2e.api_register_and_login(client, "carol@tenant.test", "CorrectPass!123", "Carol Workspace")
    login_path = e2e.find_app_route(client, "POST", ("login", "token"))
    assert login_path, "Missing POST login route"
    resp = client.post(login_path, json={"email": "carol@tenant.test", "password": "WrongPass!999"})
    assert resp.status_code in (401, 403), f"Expected 401/403 for bad password, got {resp.status_code}"


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f9_tenant_isolation_denies_cross_tenant_resource_access(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sample_repo_dir: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant_a = e2e.api_register_and_login(client, "a@iso.test", "TenantPass!123", "Iso Alpha")
    tenant_b = e2e.api_register_and_login(client, "b@iso.test", "TenantPass!456", "Iso Beta")

    export_post = e2e.find_app_route(client, "POST", ("export",))
    assert export_post, "Missing POST export route on FastAPI app"
    create_resp = client.post(
        export_post,
        json={"target": str(sample_repo_dir)},
        headers=tenant_a["headers"],
    )
    assert create_resp.status_code in (200, 201), create_resp.text
    created = create_resp.json()
    export_id = created.get("export_id") or created.get("id") or created.get("job_id")
    assert export_id, f"Export creation must return export_id/id: {created}"

    get_route = e2e.find_app_route(client, "GET", ("export",), prefer_path_param=True)
    assert get_route, "Missing GET export route on FastAPI app"
    item_path = re.sub(r"\{[^}]+\}", str(export_id), get_route)
    if "{" not in get_route:
        item_path = f"{get_route.rstrip('/')}/{export_id}"

    ok_resp = client.get(item_path, headers=tenant_a["headers"])
    assert ok_resp.status_code == 200, ok_resp.text
    denied_resp = client.get(item_path, headers=tenant_b["headers"])
    assert denied_resp.status_code in (401, 403, 404), (
        f"Cross-tenant read must be denied, got {denied_resp.status_code}"
    )


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f9_rejects_legacy_single_admin_basic_auth(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    basic_token = base64.b64encode(b"admin:admin").decode("ascii")
    headers = {"Authorization": f"Basic {basic_token}"}

    protected_post = e2e.find_app_route(client, "POST", ("export", "checkout"))
    assert protected_post, "Expected protected POST export or checkout route"
    resp = client.post(protected_post, json={"plan": "pro", "target": "."}, headers=headers)
    assert resp.status_code == 401, f"Legacy Basic Auth must be rejected with 401, got {resp.status_code}"


# =============================================================================
# Feature F10: Stripe Checkout & Cryptographic Webhook Verification (NODE-4) — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f10_stripe_checkout_sandbox_mode_offline(
    e2e: types.SimpleNamespace, isolated_studio_env: Path
) -> None:
    mod = e2e.resolve_billing_auth_module()
    fn = getattr(mod, "create_checkout_session", None)
    if not callable(fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing create_checkout_session")
    res = e2e.call_with_supported_kwargs(
        fn,
        tenant_id="ten_sandbox_1",
        user_id="usr_sandbox_1",
        plan="pro",
        mode="sandbox",
    )
    assert isinstance(res, dict)
    assert res.get("session_id") or res.get("id")
    assert res.get("checkout_url") or res.get("url")
    assert str(res.get("mode", "sandbox")).lower() == "sandbox"


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f10_stripe_checkout_live_mode_calls_api_and_succeeds(
    e2e: types.SimpleNamespace, isolated_studio_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live_key = e2e.make_dummy_token("sk_", "live_", "mock_valid_001")
    monkeypatch.setenv("STRIPE_API_KEY", live_key)
    e2e.patch_stripe_http(
        monkeypatch,
        status_code=200,
        body={"id": "cs_live_mock_123", "url": "https://checkout.stripe.com/c/pay/cs_live_mock_123"},
    )
    mod = e2e.resolve_billing_auth_module()
    fn = getattr(mod, "create_checkout_session", None)
    if not callable(fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing create_checkout_session")
    res = e2e.call_with_supported_kwargs(
        fn,
        tenant_id="ten_live_1",
        user_id="usr_live_1",
        plan="pro",
        mode="live",
        api_key=live_key,
    )
    assert isinstance(res, dict)
    url = str(res.get("checkout_url") or res.get("url") or "")
    assert "cs_live_mock_123" in url
    assert "#sandbox" not in url


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f10_stripe_webhook_signature_accepts_valid_hmac_sha256(
    e2e: types.SimpleNamespace, isolated_studio_env: Path
) -> None:
    mod = e2e.resolve_billing_auth_module()
    verify_fn = getattr(mod, "verify_stripe_signature", None)
    if not callable(verify_fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing verify_stripe_signature")
    secret = "whsec_e2e_valid_test_secret"
    payload = json.dumps({"id": "evt_ok_1", "type": "checkout.session.completed"}).encode("utf-8")
    sig = e2e.sign_stripe_payload(payload, secret)
    assert verify_fn(payload, sig, secret, tolerance_seconds=300) is True


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f10_stripe_webhook_signature_rejects_tampered_or_wrong_secret(
    e2e: types.SimpleNamespace, isolated_studio_env: Path
) -> None:
    mod = e2e.resolve_billing_auth_module()
    verify_fn = getattr(mod, "verify_stripe_signature", None)
    if not callable(verify_fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing verify_stripe_signature")
    secret = "whsec_e2e_valid_test_secret"
    payload = json.dumps({"id": "evt_tamper_1", "amount_total": 1999}).encode("utf-8")
    sig = e2e.sign_stripe_payload(payload, secret)
    tampered = payload.replace(b"1999", b"1000")

    for test_payload, test_secret in ((tampered, secret), (payload, "whsec_wrong_secret")):
        try:
            ok = verify_fn(test_payload, sig, test_secret, tolerance_seconds=300)
            assert ok is False, "Tampered payload or wrong secret must not verify"
        except ValueError:
            pass


@pytest.mark.tier1
@pytest.mark.node4
@pytest.mark.e2e
def test_f10_stripe_webhook_idempotent_entitlement_upgrade(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "idem@tenant.test", "StrongPass!123", "Idem Tenant")
    webhook_path = e2e.find_app_route(client, "POST", ("webhook",))
    assert webhook_path, "Missing POST Stripe webhook route"

    event = {
        "id": "evt_idem_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": "cs_test_idem_001",
                "metadata": {"tenant_id": tenant["tenant_id"], "user_id": tenant["user_id"], "plan": "pro"},
                "payment_status": "paid",
            }
        },
    }
    raw = json.dumps(event).encode("utf-8")
    sig = e2e.sign_stripe_payload(raw, "whsec_e2e_test_secret_001")

    r1 = client.post(webhook_path, content=raw, headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
    r2 = client.post(webhook_path, content=raw, headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
    assert r1.status_code == 200, r1.text
    assert r2.status_code == 200, r2.text
    d1 = r1.json()
    d2 = r2.json()
    assert not d1.get("duplicate"), f"First webhook delivery must not be marked duplicate: {d1}"
    dup_status = str(d2.get("status", "")).lower()
    assert (
        d2.get("duplicate") is True
        or d2.get("already_processed") is True
        or d2.get("processed") is False
        or d2.get("idempotent") is True
        or dup_status in ("duplicate", "already_processed", "ignored", "idempotent")
    ), f"Duplicate webhook delivery must report explicit idempotent/duplicate status, got {d2}"
    snap = e2e.get_tenant_billing_snapshot(client, tenant, tmp_path)
    assert any(v in ("pro", "active", "paid") for v in snap["plan_values"] + snap["status_values"]) or (
        '"pro"' in snap["raw_text"]
    ), f"Expected upgraded tenant entitlement after webhook, got {snap}"


# =============================================================================
# Feature F12: Repo Hygiene, /health, Secret Scan & Exclusion Guard — 5 tests
# =============================================================================


@pytest.mark.tier1
@pytest.mark.hygiene
@pytest.mark.e2e
def test_f12_studio_app_health_endpoint_returns_200_ok(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("status") == "ok"


@pytest.mark.tier1
@pytest.mark.hygiene
@pytest.mark.e2e
def test_f12_repo_secret_scan_zero_real_credentials(e2e: types.SimpleNamespace) -> None:
    secret_patterns = [
        re.compile(e2e.make_dummy_token("sk_", "live_", "[A-Za-z0-9]{12,}")),
        re.compile(e2e.make_dummy_token("whsec_", "live_", "[A-Za-z0-9]{12,}")),
        re.compile(e2e.make_dummy_token("AI", "za[0-9A-Za-z_-]{20,}")),
        re.compile(e2e.make_dummy_token("gh", "p_[A-Za-z0-9]{20,}")),
        re.compile(e2e.make_dummy_token("-----", "BEGIN ", "(?:RSA |EC |OPENSSH )?", "PRIVATE ", "KEY-----")),
        re.compile(r"SMTP_PASS\s*=\s*['\"][^'\"]{6,}['\"]"),
    ]
    hits: list[str] = []
    scanned = 0
    excluded_dirs = {".git", ".workboard", "tests_e2e", "__pycache__", ".pytest_cache", "node_modules", ".venv"}
    for entry in sorted(e2e.REPO_ROOT.iterdir()):
        if entry.name in excluded_dirs:
            continue
        files_to_scan = [entry] if entry.is_file() else sorted(entry.rglob("*"))
        for path in files_to_scan:
            if not path.is_file():
                continue
            if any(part in excluded_dirs for part in path.relative_to(e2e.REPO_ROOT).parts):
                continue
            if path.suffix.lower() in (".png", ".jpg", ".pyc", ".db"):
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in secret_patterns:
                if pat.search(text):
                    hits.append(f"{path.relative_to(e2e.REPO_ROOT)} matched {pat.pattern}")
    assert scanned >= 1, "Expected repository files to scan"
    assert not hits, f"Secret scan found hits: {hits}"


@pytest.mark.tier1
@pytest.mark.hygiene
@pytest.mark.e2e
def test_f12_no_runtime_db_or_workboard_state_tracked_in_git(e2e: types.SimpleNamespace) -> None:
    proc = subprocess.run(
        ["git", "-C", str(e2e.REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    tracked = proc.stdout.splitlines()
    forbidden = [
        f
        for f in tracked
        if f.endswith((".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3"))
        or Path(f).name in ("workboard_state.json", "workboard_history.jsonl", "WORKBOARD.lock", ".env")
    ]
    assert not forbidden, f"Runtime DB/workboard/.env files must not be tracked in git: {forbidden}"


@pytest.mark.tier1
@pytest.mark.hygiene
@pytest.mark.e2e
def test_f12_excluded_assets_never_copied_or_imported(e2e: types.SimpleNamespace) -> None:
    hits: list[str] = []
    scanned = 0
    for sub in ("apps", "packages", "deploy", "tests"):
        root = e2e.REPO_ROOT / sub
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() in (".pyc", ".png"):
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8", errors="ignore")
            for marker in e2e.EXCLUDED_SOURCE_MARKERS:
                if marker in text:
                    hits.append(f"{path.relative_to(e2e.REPO_ROOT)} references {marker}")
    assert scanned >= 1, "Expected source/test files to scan"
    assert not hits, f"Excluded sources referenced in implementation/tests: {hits}"


@pytest.mark.tier1
@pytest.mark.hygiene
@pytest.mark.e2e
def test_f12_tests_rea_studio_exports_suite_present_and_passes(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    export_test_file = e2e.require_repo_file("tests/test_rea_studio_exports.py")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-o",
            f"cache_dir={tmp_path / 'pytest_cache'}",
            str(export_test_file),
        ],
        cwd=str(e2e.REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(tmp_path)},
    )
    assert proc.returncode == 0, f"tests/test_rea_studio_exports.py failed:\n{proc.stdout}\n{proc.stderr}"
