"""Tier 2 E2E Boundary, Negative & Corner-Case Tests (40 tests: 5 per feature F4..F10, F12)."""

from __future__ import annotations

import base64
import inspect
import json
import os
import re
import subprocess
import time
import types
import urllib.error
from pathlib import Path
from typing import Any

import pytest

# =============================================================================
# Feature F4 Boundaries: Docker Compose (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f4_compose_rejects_wildcard_or_bare_port_binding(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    data = e2e.parse_yaml_or_compose(compose_path, tmp_path)
    total_ports = 0
    for svc_name, svc in (data.get("services") or {}).items():
        for p in e2e.normalize_compose_ports(svc):
            total_ports += 1
            assert p["host_ip"] == "127.0.0.1" and p["published"] is not None, (
                f"Service {svc_name} port must explicitly bind 127.0.0.1:<published>:<target>, got {p['raw']!r}"
            )
    assert total_ports >= 1, "Compose must expose at least one 127.0.0.1-bound port"


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f4_compose_zero_collision_with_live_vps_ports(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    data = e2e.parse_yaml_or_compose(compose_path, tmp_path)
    for svc_name, svc in (data.get("services") or {}).items():
        for p in e2e.normalize_compose_ports(svc):
            pub = p["published"]
            tgt = p["target"]
            if pub is not None:
                assert pub not in e2e.CONFLICTING_VPS_PORTS, (
                    f"Service {svc_name} published port {pub} collides with active VPS ports {sorted(e2e.CONFLICTING_VPS_PORTS)}"
                )
            elif tgt is not None:
                assert tgt not in e2e.CONFLICTING_VPS_PORTS, (
                    f"Service {svc_name} bare port {tgt} collides with active VPS ports {sorted(e2e.CONFLICTING_VPS_PORTS)}"
                )


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f4_compose_env_defaults_contain_no_live_secrets(e2e: types.SimpleNamespace) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    raw = compose_path.read_text(encoding="utf-8")
    defaults = re.findall(r"\$\{[A-Z0-9_]+:-([^}]*)\}", raw)
    forbidden = (
        e2e.make_dummy_token("sk_", "live_"),
        e2e.make_dummy_token("whsec_", "live_"),
        e2e.make_dummy_token("AI", "za"),
        e2e.make_dummy_token("gh", "p_"),
    )
    for val in defaults:
        for prefix in forbidden:
            assert prefix not in val, f"Compose env default embeds live secret prefix: {val!r}"


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f4_compose_no_duplicate_top_level_yaml_keys(e2e: types.SimpleNamespace) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    raw_text = compose_path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore[import-untyped]

        duplicates: list[str] = []

        class _NoDupSafeLoader(yaml.SafeLoader):
            pass

        def _construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
            mapping: dict[Any, Any] = {}
            for key_node, value_node in node.value:
                key = loader.construct_object(key_node, deep=deep)
                if key in mapping:
                    duplicates.append(f"{key!r} (line {key_node.start_mark.line + 1})")
                mapping[key] = loader.construct_object(value_node, deep=deep)
            return mapping

        _NoDupSafeLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
            _construct_mapping,
        )
        yaml.load(raw_text, Loader=_NoDupSafeLoader)
        assert not duplicates, (
            f"Duplicate YAML mapping keys found in docker-compose.yml: {duplicates}"
        )
    except ImportError:
        top_keys: list[str] = []
        for line in raw_text.splitlines():
            if not line or line.startswith((" ", "\t", "#", "-")):
                continue
            m = re.match(r"^([A-Za-z0-9_-]+)\s*:", line)
            if m:
                top_keys.append(m.group(1))
        assert len(top_keys) == len(set(top_keys)), (
            f"Duplicate top-level YAML keys found in docker-compose.yml: {top_keys}"
        )


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f4_compose_config_fails_cleanly_on_corrupt_compose_copy(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    _ = e2e.require_repo_file("deploy/docker-compose.yml")
    bad_compose = tmp_path / "bad-compose.yml"
    bad_compose.write_text("services:\n  broken:\n    ports: [invalid_unclosed\n", encoding="utf-8")
    proc = e2e.run_docker_compose_config(bad_compose, tmp_path, json_format=False)
    assert proc.returncode != 0, "Corrupt compose YAML must fail docker compose config validation"


# =============================================================================
# Feature F5 Boundaries: studio.orionx.nl Nginx & Ops Templates (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f5_nginx_docs_openapi_redoc_variants_blocked_404(e2e: types.SimpleNamespace) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    text = vhost_path.read_text(encoding="utf-8")
    e2e.assert_nginx_docs_blocked_404(text)


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f5_nginx_exact_rate_limit_zone_names_enforced(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    text = vhost_path.read_text(encoding="utf-8")
    assert "zone=api_limit" in text
    assert "zone=checkout_limit" in text
    # Verify isolated nginx -t fails if stub zones are omitted (proves template genuinely uses them)
    proc_no_zones = e2e.validate_nginx_vhost_isolated(vhost_path, tmp_path, include_limit_zones=False)
    assert proc_no_zones.returncode != 0, (
        "Expected nginx -t to fail when api_limit/checkout_limit zones are undefined"
    )


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f5_nginx_http_acme_challenge_not_blocked_by_redirect(e2e: types.SimpleNamespace) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    text = vhost_path.read_text(encoding="utf-8")
    assert ".well-known/acme-challenge" in text, "ACME challenge location must be preserved on port 80"
    assert "301" in text


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f5_nginx_websocket_http11_and_headers(e2e: types.SimpleNamespace) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    text = vhost_path.read_text(encoding="utf-8")
    assert "proxy_http_version 1.1;" in text
    assert "http_upgrade" in text.lower() or "Upgrade" in text
    assert "Connection" in text


@pytest.mark.tier2
@pytest.mark.node2
@pytest.mark.e2e
def test_bva_f5_nginx_isolated_runner_catches_syntax_error_without_etc_mutation(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    broken_vhost = vhost_path.read_text(encoding="utf-8") + "\nserver { invalid_directive_xyz 123; }\n"
    proc = e2e.validate_nginx_vhost_isolated(vhost_path, tmp_path, vhost_override_text=broken_vhost)
    assert proc.returncode != 0, "Isolated nginx -t must reject invalid Nginx directives"


# =============================================================================
# Feature F6 Boundaries: packages/rea-mcp & Lazy-MCP Wiring (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f6_lazy_mcp_config_enforces_strict_boolean_lazy_and_timeouts(
    e2e: types.SimpleNamespace,
) -> None:
    _mod, gen_fn, _rel = e2e.resolve_lazy_mcp_generator()
    cfg = gen_fn()
    target = cfg.get("mcp_servers", {}).get("rea", cfg.get("rea", cfg))
    assert type(target.get("lazy")) is bool and target["lazy"] is True
    assert type(target.get("timeout")) is int and target["timeout"] > 0
    assert type(target.get("connect_timeout")) is int and target["connect_timeout"] > 0


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f6_lazy_mcp_config_uses_absolute_rea_binary_path(e2e: types.SimpleNamespace) -> None:
    _mod, gen_fn, _rel = e2e.resolve_lazy_mcp_generator()
    cfg = gen_fn()
    target = cfg.get("mcp_servers", {}).get("rea", cfg.get("rea", cfg))
    cmd = str(target.get("command", ""))
    assert cmd.startswith("/") and cmd == "/usr/local/bin/rea"
    assert target.get("args") == ["mcp"]


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f6_rea_mcp_rejects_empty_target_gracefully(e2e: types.SimpleNamespace) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    for bad in ("", "   "):
        try:
            res = e2e.invoke_export_pipeline(export_fn, bad)
            assert isinstance(res, dict) and (res.get("error") or res.get("ok") is False)
        except (ValueError, TypeError):
            pass


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f6_rea_mcp_blocks_ssrf_and_shell_metacharacters(e2e: types.SimpleNamespace) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    for malicious in (
        "http://169.254.169.254/latest/meta-data/",
        "https://example.com; rm -rf /",
    ):
        try:
            res = e2e.invoke_export_pipeline(export_fn, malicious)
            assert isinstance(res, dict) and (res.get("error") or res.get("ok") is False), (
                f"Malicious input {malicious!r} must be rejected, got {res}"
            )
        except ValueError:
            pass


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f6_rea_mcp_handles_oversized_env_without_leaking_to_config(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OVERSIZED_E2E_BLOB", "X" * 40000)
    _mod, gen_fn, _rel = e2e.resolve_lazy_mcp_generator()
    cfg = gen_fn()
    dumped = json.dumps(cfg)
    assert "X" * 100 not in dumped


# =============================================================================
# Feature F7 Boundaries: Memory-Skills Seed Catalog (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f7_search_patterns_empty_and_whitespace_queries(e2e: types.SimpleNamespace) -> None:
    mod = e2e.resolve_memory_skills_module()
    search_fn = getattr(mod, "search_patterns", None)
    if not callable(search_fn):
        pytest.fail("[CONTRACT MISMATCH] missing search_patterns()")
    for q in ("", "   "):
        res = search_fn(q)
        assert isinstance(res, list)


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f7_search_patterns_nonexistent_query_returns_empty_list(e2e: types.SimpleNamespace) -> None:
    mod = e2e.resolve_memory_skills_module()
    res = mod.search_patterns("NONEXISTENT_QUERY_TOKEN_987654321")
    assert res == []


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f7_search_patterns_is_case_insensitive(e2e: types.SimpleNamespace) -> None:
    mod = e2e.resolve_memory_skills_module()
    all_patterns = mod.load_seed_patterns()
    sample = json.dumps(all_patterns[0]).lower()
    word = next((w for w in ("harness", "agent", "prompt", "mcp", "pattern") if w in sample), "agent")
    lower_res = mod.search_patterns(word.lower())
    upper_res = mod.search_patterns(word.upper())
    assert len(lower_res) >= 1
    assert len(lower_res) == len(upper_res)


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f7_search_patterns_handles_regex_metacharacters_safely(e2e: types.SimpleNamespace) -> None:
    mod = e2e.resolve_memory_skills_module()
    for bad_q in ("[unclosed(regex.*", "\\x00\n\t", ".*+?^$[]{}()|\\"):
        res = mod.search_patterns(bad_q)
        assert isinstance(res, list)


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f7_memory_skills_import_safe_when_ops_dir_unwritable(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    orig_mkdir = Path.mkdir

    def _guarded_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        if "/root/orionx/ops" in str(self):
            raise PermissionError("Simulated unwritable /root/orionx/ops")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", _guarded_mkdir)
    mod = e2e.resolve_memory_skills_module()
    patterns = mod.load_seed_patterns()
    assert isinstance(patterns, list) and len(patterns) >= 1


# =============================================================================
# Feature F8 Boundaries: Export Pipeline (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f8_export_rejects_empty_whitespace_and_oversized_path(e2e: types.SimpleNamespace) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    for bad_input in ("", "   ", "/" + "a" * 5000):
        try:
            res = e2e.invoke_export_pipeline(export_fn, bad_input)
            assert res.get("error") or res.get("ok") is False, f"Expected error for {len(bad_input)}-char input"
        except ValueError:
            pass


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f8_export_rejects_path_traversal_and_shell_injection(e2e: types.SimpleNamespace) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    for payload in ("../../etc/passwd", "/tmp/sample; id", "https://example.com/$(whoami)"):
        try:
            res = e2e.invoke_export_pipeline(export_fn, payload)
            assert res.get("error") or res.get("ok") is False, f"Payload {payload!r} must be rejected"
        except ValueError:
            pass


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f8_export_rejects_ssrf_metadata_and_file_scheme(e2e: types.SimpleNamespace) -> None:
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    for ssrf in (
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
    ):
        try:
            res = e2e.invoke_export_pipeline(export_fn, ssrf)
            assert res.get("error") or res.get("ok") is False, f"SSRF URL {ssrf!r} must be rejected"
        except ValueError:
            pass


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f8_export_handles_empty_directory_repo_gracefully(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    empty_dir = tmp_path / "empty_repo"
    empty_dir.mkdir()
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    try:
        res = e2e.invoke_export_pipeline(export_fn, str(empty_dir))
        if not (res.get("error") or res.get("ok") is False):
            artifacts = e2e.extract_export_artifacts(res)
            assert artifacts["openapi"] is not None
            assert artifacts["canvas"] is not None
    except ValueError:
        pass


@pytest.mark.tier2
@pytest.mark.node3
@pytest.mark.e2e
def test_bva_f8_export_unicode_and_special_chars_encoding_and_determinism(
    e2e: types.SimpleNamespace, tmp_path: Path
) -> None:
    repo = tmp_path / "app-café_v1.0"
    repo.mkdir()
    (repo / "README.md").write_text("# Café API — «Réa Studio»\nSupports UTF-8 & JSON.\n", encoding="utf-8")
    (repo / "app.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI(title="Café API")\n'
        '@app.get("/ping")\ndef ping():\n    return {"msg": "ok — café"}\n',
        encoding="utf-8",
    )
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    res1 = e2e.extract_export_artifacts(e2e.invoke_export_pipeline(export_fn, str(repo)))
    res2 = e2e.extract_export_artifacts(e2e.invoke_export_pipeline(export_fn, str(repo)))
    assert res1["agents_md"] == res2["agents_md"]
    assert res1["cursorrules"] == res2["cursorrules"]
    assert res1["mcp_config"] == res2["mcp_config"]
    json.dumps(res1["openapi"]).encode("utf-8")
    json.dumps(res1["canvas"]).encode("utf-8")


# =============================================================================
# Feature F9 Boundaries: Multi-Tenant Auth (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f9_signup_rejects_empty_and_short_passwords(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    reg_path = e2e.find_app_route(client, "POST", ("register", "signup"))
    assert reg_path, "Missing POST register/signup route"
    for idx, weak_pw in enumerate(("", "123", "short")):
        resp = client.post(
            reg_path,
            json={"email": f"weak{idx}@test.local", "password": weak_pw, "tenant_name": f"Weak{idx}"},
        )
        assert resp.status_code in (400, 422), f"Weak password {weak_pw!r} must be rejected, got {resp.status_code}"


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f9_signup_duplicate_email_case_insensitive_rejected(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    _ = e2e.api_register_and_login(client, "Alice@Example.com", "StrongPass!123", "Alice Corp")
    reg_path = e2e.find_app_route(client, "POST", ("register", "signup"))
    assert reg_path
    dup = client.post(
        reg_path,
        json={"email": "alice@example.com", "password": "StrongPass!456", "tenant_name": "Alice Dup"},
    )
    assert dup.status_code in (400, 409, 422), f"Duplicate case-insensitive email must fail, got {dup.status_code}"


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f9_expired_token_rejected(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    mod = e2e.resolve_billing_auth_module()
    token_fn = getattr(mod, "create_session_token", None) or getattr(mod, "create_access_token", None)
    protected = e2e.find_app_route(client, "POST", ("export", "checkout"))
    assert protected
    if callable(token_fn):
        try:
            expired_tok = e2e.call_with_supported_kwargs(
                token_fn,
                tenant_id="ten_exp",
                user_id="usr_exp",
                expires_in=-60,
                ttl_seconds=-60,
                exp=int(time.time()) - 60,
            )
            resp = client.post(protected, json={"target": ".", "plan": "pro"}, headers={"Authorization": f"Bearer {expired_tok}"})
            assert resp.status_code == 401
            return
        except TypeError:
            pass

    # Fallback opaque-box check: fabricate expired JWT-like/HMAC payload signed with test secret
    expired_payload = base64.urlsafe_b64encode(
        json.dumps({"tenant_id": "t1", "user_id": "u1", "exp": int(time.time()) - 120}).encode("utf-8")
    ).decode("ascii").rstrip("=")
    resp = client.post(
        protected,
        json={"target": ".", "plan": "pro"},
        headers={"Authorization": f"Bearer {expired_payload}.invalidsig"},
    )
    assert resp.status_code == 401


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f9_single_char_tampered_token_rejected(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "tamper@test.local", "StrongPass!123", "Tamper Org")
    tok = tenant["token"]
    flipped_last = "A" if tok[-1] != "A" else "B"
    tampered_tok = tok[:-1] + flipped_last

    protected = e2e.find_app_route(client, "POST", ("export", "checkout"))
    assert protected
    resp = client.post(
        protected,
        json={"target": ".", "plan": "pro"},
        headers={"Authorization": f"Bearer {tampered_tok}"},
    )
    assert resp.status_code == 401, f"Tampered bearer token must return 401, got {resp.status_code}"


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f9_missing_and_malformed_authorization_headers_rejected(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    protected = e2e.find_app_route(client, "POST", ("export", "checkout"))
    assert protected
    basic_admin = base64.b64encode(b"admin:secret").decode("ascii")
    for hdrs in (
        {},
        {"Authorization": ""},
        {"Authorization": "Bearer "},
        {"Authorization": "Bearer not_a_valid_token"},
        {"Authorization": f"Basic {basic_admin}"},
    ):
        resp = client.post(protected, json={"target": ".", "plan": "pro"}, headers=hdrs)
        assert resp.status_code == 401, f"Expected 401 for headers={hdrs}, got {resp.status_code}"


# =============================================================================
# Feature F10 Boundaries: Stripe Checkout & Webhook Verification (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f10_webhook_timestamp_replay_window_boundaries(
    e2e: types.SimpleNamespace, isolated_studio_env: Path
) -> None:
    mod = e2e.resolve_billing_auth_module()
    verify_fn = getattr(mod, "verify_stripe_signature", None)
    if not callable(verify_fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing verify_stripe_signature")

    secret = "whsec_bva_window_test"
    payload = b'{"id":"evt_window","type":"checkout.session.completed"}'
    now = int(time.time())

    fresh_sig = e2e.sign_stripe_payload(payload, secret, timestamp=now - 299)
    assert verify_fn(payload, fresh_sig, secret, tolerance_seconds=300) is True

    for bad_ts in (now - 301, now + 301):
        expired_sig = e2e.sign_stripe_payload(payload, secret, timestamp=bad_ts)
        try:
            ok = verify_fn(payload, expired_sig, secret, tolerance_seconds=300)
            assert ok is False, f"Timestamp {bad_ts} outside +/-300s must fail verification"
        except ValueError:
            pass


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f10_webhook_malformed_headers_rejected(
    e2e: types.SimpleNamespace, isolated_studio_env: Path
) -> None:
    mod = e2e.resolve_billing_auth_module()
    verify_fn = getattr(mod, "verify_stripe_signature", None)
    if not callable(verify_fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing verify_stripe_signature")

    secret = "whsec_bva_malformed"
    payload = b'{"id":"evt_malformed"}'
    for bad_hdr in ("", "t=not_an_int,v1=deadbeef", "t=1700000000", "v1=deadbeef", "t=1700000000,v1=zzzz"):
        try:
            ok = verify_fn(payload, bad_hdr, secret, tolerance_seconds=300)
            assert ok is False, f"Malformed header {bad_hdr!r} must be rejected"
        except ValueError:
            pass


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f10_webhook_multi_v1_key_rotation_accepted(
    e2e: types.SimpleNamespace, isolated_studio_env: Path
) -> None:
    mod = e2e.resolve_billing_auth_module()
    verify_fn = getattr(mod, "verify_stripe_signature", None)
    if not callable(verify_fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing verify_stripe_signature")

    secret = "whsec_bva_rotation"
    payload = b'{"id":"evt_rotate","type":"checkout.session.completed"}'
    rotated_sig = e2e.sign_stripe_payload(payload, secret, extra_v1=["0" * 64])
    assert verify_fn(payload, rotated_sig, secret, tolerance_seconds=300) is True


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f10_stripe_decimal_cents_no_float_rounding_drift(
    e2e: types.SimpleNamespace, isolated_studio_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = e2e.resolve_billing_auth_module()
    fn = getattr(mod, "create_checkout_session", None)
    if not callable(fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing create_checkout_session")

    def _extract_cents(payload: dict[str, Any]) -> Any:
        for key in ("amount_cents", "unit_amount", "amount"):
            if key in payload and payload[key] is not None:
                return payload[key]
        return None

    for helper_name in ("eur_to_cents", "to_cents", "amount_to_cents", "decimal_to_cents"):
        helper_fn = getattr(mod, helper_name, None)
        if callable(helper_fn):
            converted = helper_fn(19.99)
            assert type(converted) is int and converted == 1999, (
                f"{helper_name}(19.99) must return exact int 1999, got {converted!r}"
            )

    sig = inspect.signature(fn)
    supports_amount = any(k in sig.parameters for k in ("amount_eur", "price_eur"))

    res = e2e.call_with_supported_kwargs(
        fn,
        tenant_id="ten_dec",
        user_id="usr_dec",
        plan="pro",
        mode="sandbox",
        amount_eur=19.99,
        price_eur=19.99,
    )
    assert isinstance(res, dict), f"create_checkout_session must return dict, got {type(res).__name__}"
    cents = _extract_cents(res)
    assert cents is not None, (
        f"create_checkout_session must return integer cents (amount_cents/unit_amount/amount), got {res}"
    )
    assert isinstance(cents, int) and not isinstance(cents, bool), (
        f"Cents must be an integer, got {type(cents).__name__}: {cents!r}"
    )
    assert cents > 0, f"Checkout cents must be positive, got {cents}"
    assert cents != 1998, f"Float drift detected: 19.99 became {cents} cents instead of 1999"
    if supports_amount:
        assert cents == 1999, f"Expected exact Decimal 19.99 -> 1999 cents, got {cents}"

    live_key = e2e.make_dummy_token("sk_", "live_", "decimal_check_001")
    monkeypatch.setenv("STRIPE_API_KEY", live_key)
    captured = e2e.patch_stripe_http(
        monkeypatch,
        status_code=200,
        body={"id": "cs_live_dec_1", "url": "https://checkout.stripe.com/c/pay/cs_live_dec_1"},
    )
    live_res = e2e.call_with_supported_kwargs(
        fn,
        tenant_id="ten_dec_live",
        user_id="usr_dec_live",
        plan="pro",
        mode="live",
        api_key=live_key,
        amount_eur=19.99,
        price_eur=19.99,
    )
    assert isinstance(live_res, dict)
    live_cents = _extract_cents(live_res)
    if live_cents is not None:
        assert isinstance(live_cents, int) and not isinstance(live_cents, bool) and live_cents != 1998
        if supports_amount:
            assert live_cents == 1999
    if captured:
        combined_bodies = " ".join(req.get("body_str", "") for req in captured)
        assert "1998" not in combined_bodies, f"Float drift 1998 found in Stripe HTTP payload: {combined_bodies}"
        if supports_amount:
            assert "1999" in combined_bodies, f"Expected 1999 cents in Stripe HTTP payload: {combined_bodies}"

    try:
        bad_plan_res = e2e.call_with_supported_kwargs(
            fn,
            tenant_id="ten_dec",
            user_id="usr_dec",
            plan="unknown_invalid_plan_xyz",
            mode="sandbox",
        )
    except ValueError:
        pass
    else:
        assert isinstance(bad_plan_res, dict) and (
            bad_plan_res.get("error") or bad_plan_res.get("ok") is False
        ), f"Unknown plan must raise ValueError or return error/ok=False, got {bad_plan_res}"

    amt_param = next((p for p in ("amount_eur", "price_eur") if p in sig.parameters), None)
    if amt_param is not None:
        for invalid_amt in (0.0, -10.0):
            try:
                bad_amt_res = fn(
                    tenant_id="ten_dec",
                    user_id="usr_dec",
                    plan="pro",
                    mode="sandbox",
                    **{amt_param: invalid_amt},
                )
            except ValueError:
                pass
            else:
                assert isinstance(bad_amt_res, dict) and (
                    bad_amt_res.get("error") or bad_amt_res.get("ok") is False
                ), f"Invalid amount {invalid_amt} must raise ValueError or return error/ok=False, got {bad_amt_res}"


@pytest.mark.tier2
@pytest.mark.node4
@pytest.mark.e2e
def test_bva_f10_stripe_live_mode_rejects_test_key_and_missing_key_without_sandbox_fallback(
    e2e: types.SimpleNamespace, isolated_studio_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = e2e.resolve_billing_auth_module()
    fn = getattr(mod, "create_checkout_session", None)
    if not callable(fn):
        pytest.fail("[CONTRACT MISMATCH] billing_auth.py missing create_checkout_session")

    test_key = e2e.make_dummy_token("sk_", "test_", "wrong_for_live")
    for bad_key in ("", test_key):
        monkeypatch.setenv("STRIPE_API_KEY", bad_key)
        try:
            res = e2e.call_with_supported_kwargs(
                fn,
                tenant_id="ten_nolive",
                user_id="usr_nolive",
                plan="pro",
                mode="live",
                api_key=bad_key,
            )
        except (ValueError, RuntimeError, ConnectionError, OSError, urllib.error.URLError):
            pass
        else:
            assert isinstance(res, dict), f"Expected dict error response or raised error, got {type(res).__name__}"
            url = str(res.get("checkout_url") or res.get("url") or "")
            assert "#sandbox" not in url, "Live mode with missing/test key must NEVER fall back to #sandbox"
            assert res.get("error") or res.get("ok") is False, f"Expected explicit failure, got {res}"


# =============================================================================
# Feature F12 Boundaries: Repo Hygiene, Security & Hardening (5 tests)
# =============================================================================


@pytest.mark.tier2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_bva_f12_workboard_lock_covered_by_gitignore(e2e: types.SimpleNamespace) -> None:
    proc = subprocess.run(
        ["git", "-C", str(e2e.REPO_ROOT), "check-ignore", "-q", ".workboard/rea-studio-mvp/WORKBOARD.lock"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, (
        ".gitignore must match .workboard/rea-studio-mvp/WORKBOARD.lock (check case-sensitivity)"
    )


@pytest.mark.tier2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_bva_f12_env_example_contains_placeholders_only(e2e: types.SimpleNamespace) -> None:
    deploy_dir = e2e.REPO_ROOT / "deploy"
    candidates = [
        e2e.REPO_ROOT / ".env.example",
        deploy_dir / ".env.example",
        deploy_dir / ".env.template",
        deploy_dir / "env.example",
    ]
    if deploy_dir.is_dir():
        candidates.extend(sorted(deploy_dir.glob("*.env.example")))
        candidates.extend(sorted(deploy_dir.glob("*.env.template")))
    seen: set[Path] = set()
    existing: list[Path] = []
    for p in candidates:
        if p.is_file() and p not in seen:
            seen.add(p)
            existing.append(p)
    if not existing:
        # Pre-NODE-2 fails as [MISSING ARTIFACT] on deploy/docker-compose.yml; post-NODE-2 requires an env template
        e2e.require_repo_file("deploy/docker-compose.yml")
        pytest.fail("[MISSING ARTIFACT] Missing .env.example / deploy/.env.example env template")
    live_sk = e2e.make_dummy_token("sk_", "live_")
    live_wh = e2e.make_dummy_token("whsec_", "live_")
    aiza = e2e.make_dummy_token("AI", "za")
    ghp = e2e.make_dummy_token("gh", "p_")
    for env_file in existing:
        text = env_file.read_text(encoding="utf-8")
        assert "=" in text and len(text.strip()) > 0, f"Env template {env_file} must define placeholder key=val entries"
        assert live_sk not in text and live_wh not in text and aiza not in text and ghp not in text


@pytest.mark.tier2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_bva_f12_dag_engine_import_never_touches_root_orionx_ops(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    orig_mkdir = Path.mkdir

    def _forbid_ops_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        if "/root/orionx/ops" in str(self):
            raise AssertionError("Importing dag_workboard_engine must not touch /root/orionx/ops")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", _forbid_ops_mkdir)
    mod = e2e.load_python_module("packages/workboard-dag/dag_workboard_engine.py", module_name="e2e_dag_import_check")
    assert hasattr(mod, "DAGWorkboardEngine")


@pytest.mark.tier2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_bva_f12_chimera_plugin_hooks_block_env_and_ssrf(e2e: types.SimpleNamespace) -> None:
    mod = e2e.load_python_module("packages/chimera-core/hermes-plugin/__init__.py", module_name="e2e_chimera_plugin")
    hook = getattr(mod, "_hook_pre_tool_call")
    r_env = hook("write_file", {"path": ".env"})
    r_ssrf = hook("fetch", {"url": "http://169.254.169.254/latest/meta-data/"})
    assert r_env.get("action") == "block"
    assert r_ssrf.get("action") == "block"


@pytest.mark.tier2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_bva_f12_app_public_docs_disabled_by_default(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path, enable_public_docs="0")
    for doc_path in ("/docs", "/openapi.json", "/redoc"):
        resp = client.get(doc_path)
        assert resp.status_code == 404, f"{doc_path} must return 404 when ENABLE_PUBLIC_DOCS!=1, got {resp.status_code}"
