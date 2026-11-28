"""Tier 3 E2E Cross-Feature Pairwise Integration Tests (12 tests)."""

from __future__ import annotations

import base64
import json
import re
import types
import urllib.error
from pathlib import Path

import pytest


@pytest.mark.tier3
@pytest.mark.node2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_t3_pw01_compose_port_matches_nginx_upstream_and_app_health(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    vhost_path = e2e.resolve_nginx_vhost_path()
    vhost_text = vhost_path.read_text(encoding="utf-8")

    data = e2e.parse_yaml_or_compose(compose_path, tmp_path)
    services = data.get("services") or {}
    assert any(
        p["host_ip"] == "127.0.0.1" and p["published"] == 8910
        for svc in services.values()
        for p in e2e.normalize_compose_ports(svc)
    ), "Compose must expose at least one service bound to 127.0.0.1:8910"
    e2e.assert_nginx_upstream_8910(vhost_text)

    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json().get("status") == "ok"


@pytest.mark.tier3
@pytest.mark.node2
@pytest.mark.node4
@pytest.mark.e2e
def test_t3_pw02_compose_env_vars_align_with_billing_auth_requirements(
    e2e: types.SimpleNamespace, tmp_path: Path, isolated_studio_env: Path
) -> None:
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    data = e2e.parse_yaml_or_compose(compose_path, tmp_path)
    services = data.get("services") or {}
    env_dump = json.dumps(services)
    assert any(k in env_dump for k in ("STRIPE_WEBHOOK_SECRET", "STRIPE_API_KEY", "REA_AUTH_SECRET", "DATABASE_PATH", "REA_STUDIO_DB_PATH"))
    mod = e2e.resolve_billing_auth_module()
    assert callable(getattr(mod, "create_checkout_session", None))
    assert callable(getattr(mod, "verify_stripe_signature", None))


@pytest.mark.tier3
@pytest.mark.node2
@pytest.mark.node4
@pytest.mark.e2e
def test_t3_pw03_nginx_rate_limit_locations_align_with_app_billing_and_api_routes(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    vhost_text = vhost_path.read_text(encoding="utf-8")
    assert "checkout_limit" in vhost_text
    assert "api_limit" in vhost_text

    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    webhook_route = e2e.find_app_route(client, "POST", ("webhook",))
    checkout_route = e2e.find_app_route(client, "POST", ("checkout",))
    assert webhook_route and webhook_route.startswith("/api/"), f"Unexpected webhook route: {webhook_route}"
    assert checkout_route and checkout_route.startswith("/api/"), f"Unexpected checkout route: {checkout_route}"
    assert "/api/billing/webhook" in vhost_text or "/api/billing" in vhost_text or "/api/" in vhost_text


@pytest.mark.tier3
@pytest.mark.node2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_t3_pw04_nginx_docs_404_matches_app_default_docs_disabled(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    vhost_path = e2e.resolve_nginx_vhost_path()
    vhost_text = vhost_path.read_text(encoding="utf-8")
    e2e.assert_nginx_docs_blocked_404(vhost_text)

    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path, enable_public_docs="0")
    for doc_path in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(doc_path).status_code == 404


@pytest.mark.tier3
@pytest.mark.node3
@pytest.mark.node4
@pytest.mark.e2e
def test_t3_pw05_auth_tenant_export_isolated_from_other_tenant(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sample_repo_dir: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant_a = e2e.api_register_and_login(client, "pw5a@test.local", "StrongPass!123", "PW5 Alpha")
    tenant_b = e2e.api_register_and_login(client, "pw5b@test.local", "StrongPass!456", "PW5 Beta")

    export_post = e2e.find_app_route(client, "POST", ("export",))
    assert export_post
    res_a = client.post(export_post, json={"target": str(sample_repo_dir)}, headers=tenant_a["headers"])
    assert res_a.status_code in (200, 201), res_a.text
    data_a = res_a.json()
    export_id = data_a.get("export_id") or data_a.get("id") or data_a.get("job_id")
    assert export_id

    get_route = e2e.find_app_route(client, "GET", ("export",), prefer_path_param=True)
    assert get_route
    item_path = re.sub(r"\{[^}]+\}", str(export_id), get_route)
    if "{" not in get_route:
        item_path = f"{get_route.rstrip('/')}/{export_id}"

    assert client.get(item_path, headers=tenant_a["headers"]).status_code == 200
    assert client.get(item_path, headers=tenant_b["headers"]).status_code in (401, 403, 404)


@pytest.mark.tier3
@pytest.mark.node4
@pytest.mark.e2e
def test_t3_pw06_sandbox_checkout_and_signed_webhook_unlocks_tenant_plan(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "pw6@test.local", "StrongPass!123", "PW6 Tenant")
    checkout_route = e2e.find_app_route(client, "POST", ("checkout",))
    webhook_route = e2e.find_app_route(client, "POST", ("webhook",))
    assert checkout_route and webhook_route

    c_resp = client.post(checkout_route, json={"plan": "pro", "mode": "sandbox"}, headers=tenant["headers"])
    assert c_resp.status_code in (200, 201), c_resp.text
    c_data = c_resp.json()
    session_id = c_data.get("session_id") or c_data.get("id") or "cs_test_pw6"

    event = {
        "id": "evt_pw6_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": session_id,
                "metadata": {"tenant_id": tenant["tenant_id"], "user_id": tenant["user_id"], "plan": "pro"},
                "payment_status": "paid",
            }
        },
    }
    raw = json.dumps(event).encode("utf-8")
    sig = e2e.sign_stripe_payload(raw, "whsec_e2e_test_secret_001")
    w_resp = client.post(webhook_route, content=raw, headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
    assert w_resp.status_code == 200, w_resp.text

    snap = e2e.get_tenant_billing_snapshot(client, tenant, tmp_path)
    assert any(v in ("pro", "active", "paid") for v in snap["plan_values"] + snap["status_values"]) or (
        re.search(r'"(?:plan|tier|subscription_plan)"\s*:\s*"pro"', snap["raw_text"]) is not None
    ), f"Expected tenant plan upgraded to pro/active/paid after signed webhook, got {snap}"


@pytest.mark.tier3
@pytest.mark.node3
@pytest.mark.e2e
def test_t3_pw07_memory_skills_seed_patterns_enrich_export_bundle(
    e2e: types.SimpleNamespace, sample_repo_dir: Path
) -> None:
    ms_mod = e2e.resolve_memory_skills_module()
    patterns = ms_mod.load_seed_patterns()
    assert patterns
    _mod, export_fn, _rel = e2e.resolve_export_pipeline()
    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir))
    artifacts = e2e.extract_export_artifacts(res)
    assert len(str(artifacts["agents_md"])) >= 20
    assert len(str(artifacts["cursorrules"])) >= 20


@pytest.mark.tier3
@pytest.mark.node3
@pytest.mark.e2e
def test_t3_pw08_lazy_mcp_config_integrates_with_export_pipeline(
    e2e: types.SimpleNamespace, sample_repo_dir: Path
) -> None:
    _mcp_mod, gen_fn, _ = e2e.resolve_lazy_mcp_generator()
    expected_cfg = gen_fn()
    _exp_mod, export_fn, _ = e2e.resolve_export_pipeline()
    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir))
    mcp_out = e2e.extract_export_artifacts(res)["mcp_config"]
    if isinstance(mcp_out, str):
        mcp_out = json.loads(mcp_out)
    target = mcp_out.get("mcp_servers", {}).get("rea", mcp_out.get("rea", mcp_out))
    exp_target = expected_cfg.get("mcp_servers", {}).get("rea", expected_cfg.get("rea", expected_cfg))
    assert target.get("command") == exp_target.get("command") == "/usr/local/bin/rea"
    assert target.get("lazy") is True
    assert int(target.get("timeout", 0)) == 120


@pytest.mark.tier3
@pytest.mark.node4
@pytest.mark.e2e
def test_t3_pw09_basic_auth_rejected_even_with_valid_stripe_session(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "pw9@test.local", "StrongPass!123", "PW9 Tenant")
    checkout_route = e2e.find_app_route(client, "POST", ("checkout",))
    assert checkout_route
    c_resp = client.post(checkout_route, json={"plan": "pro", "mode": "sandbox"}, headers=tenant["headers"])
    assert c_resp.status_code in (200, 201)
    session_id = c_resp.json().get("session_id") or c_resp.json().get("id")

    basic = base64.b64encode(b"admin:admin").decode("ascii")
    resp = client.post(
        checkout_route,
        json={"plan": "pro", "mode": "sandbox", "tenant_id": tenant["tenant_id"], "session_id": session_id},
        headers={"Authorization": f"Basic {basic}"},
    )
    assert resp.status_code == 401


@pytest.mark.tier3
@pytest.mark.node4
@pytest.mark.e2e
def test_t3_pw10_webhook_replay_idempotency_across_two_tenants(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    t_a = e2e.api_register_and_login(client, "pw10a@test.local", "StrongPass!123", "PW10 A")
    t_b = e2e.api_register_and_login(client, "pw10b@test.local", "StrongPass!456", "PW10 B")
    webhook_route = e2e.find_app_route(client, "POST", ("webhook",))
    assert webhook_route

    event = {
        "id": "evt_pw10_shared_id",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": "cs_pw10_a",
                "metadata": {"tenant_id": t_a["tenant_id"], "user_id": t_a["user_id"], "plan": "pro"},
                "payment_status": "paid",
            }
        },
    }
    raw = json.dumps(event).encode("utf-8")
    sig = e2e.sign_stripe_payload(raw, "whsec_e2e_test_secret_001")
    r1 = client.post(webhook_route, content=raw, headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
    r2 = client.post(webhook_route, content=raw, headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
    assert r1.status_code == 200 and r2.status_code == 200

    snap_a = e2e.get_tenant_billing_snapshot(client, t_a, tmp_path)
    assert any(v in ("pro", "active", "paid") for v in snap_a["plan_values"] + snap_a["status_values"]) or (
        re.search(r'"(?:plan|tier|subscription_plan)"\s*:\s*"pro"', snap_a["raw_text"]) is not None
    ), f"Tenant A should be upgraded after signed webhook, got {snap_a}"

    snap_b = e2e.get_tenant_billing_snapshot(client, t_b, tmp_path)
    assert not any(v in ("pro", "paid", "enterprise", "team") for v in snap_b["plan_values"]), (
        f"Tenant B plan must remain un-upgraded, got {snap_b}"
    )
    assert not any(v == "paid" for v in snap_b["status_values"]), (
        f"Tenant B billing status must not be paid, got {snap_b}"
    )
    assert re.search(r'"(?:plan|tier|subscription_plan)"\s*:\s*"pro"', snap_b["raw_text"]) is None, (
        f"Tenant B must not receive Tenant A's pro upgrade, got {snap_b}"
    )


@pytest.mark.tier3
@pytest.mark.node3
@pytest.mark.hygiene
@pytest.mark.e2e
def test_t3_pw11_export_artifacts_pass_hygiene_and_secret_scan(
    e2e: types.SimpleNamespace, sample_repo_dir: Path
) -> None:
    _mod, export_fn, _ = e2e.resolve_export_pipeline()
    res = e2e.invoke_export_pipeline(export_fn, str(sample_repo_dir))
    artifacts = e2e.extract_export_artifacts(res)
    dumped = json.dumps(artifacts, ensure_ascii=False)
    for marker in e2e.EXCLUDED_SOURCE_MARKERS:
        assert marker not in dumped
    assert e2e.make_dummy_token("sk_", "live_") not in dumped
    assert e2e.make_dummy_token("AI", "za") not in dumped


@pytest.mark.tier3
@pytest.mark.node4
@pytest.mark.e2e
def test_t3_pw12_unverified_webhook_and_live_stripe_outage_preserve_tenant_state(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "pw12@test.local", "StrongPass!123", "PW12 Tenant")
    webhook_route = e2e.find_app_route(client, "POST", ("webhook",))
    assert webhook_route

    bad_event = json.dumps(
        {
            "id": "evt_forged_pw12",
            "type": "checkout.session.completed",
            "data": {"object": {"metadata": {"tenant_id": tenant["tenant_id"], "plan": "pro"}}},
        }
    ).encode("utf-8")
    w_resp = client.post(
        webhook_route,
        content=bad_event,
        headers={"Stripe-Signature": "t=1700000000,v1=" + ("f" * 64), "Content-Type": "application/json"},
    )
    assert w_resp.status_code in (400, 401, 403)

    live_key = e2e.make_dummy_token("sk_", "live_", "outage_pw12")
    monkeypatch.setenv("STRIPE_API_KEY", live_key)
    e2e.patch_stripe_http(monkeypatch, status_code=502, body={"error": {"message": "Bad Gateway"}})
    mod = e2e.resolve_billing_auth_module()
    fn = getattr(mod, "create_checkout_session")
    try:
        res = e2e.call_with_supported_kwargs(
            fn,
            tenant_id=tenant["tenant_id"],
            user_id=tenant["user_id"],
            plan="pro",
            mode="live",
            api_key=live_key,
        )
    except (ValueError, RuntimeError, ConnectionError, OSError, urllib.error.URLError):
        pass
    else:
        assert isinstance(res, dict), f"Expected dict error response or raised error, got {type(res).__name__}"
        url = str(res.get("checkout_url") or res.get("url") or "")
        assert "#sandbox" not in url, "Live Stripe outage must NEVER fall back to #sandbox"
        assert res.get("error") or res.get("ok") is False, f"Expected explicit failure, got {res}"

    snap = e2e.get_tenant_billing_snapshot(client, tenant, tmp_path)
    assert not any(v in ("pro", "paid", "enterprise", "team") for v in snap["plan_values"]), (
        f"Unpaid tenant must remain un-upgraded after forged webhook + live 502 outage, got {snap}"
    )
    assert re.search(r'"(?:plan|tier|subscription_plan)"\s*:\s*"pro"', snap["raw_text"]) is None
