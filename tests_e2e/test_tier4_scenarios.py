"""Tier 4 E2E Real-World Multi-Step Application Scenarios (6 scenarios S1-S6)."""

from __future__ import annotations

import base64
import json
import re
import subprocess
import time
import types
import urllib.error
from pathlib import Path
from typing import Any

import pytest


@pytest.mark.tier4
@pytest.mark.node3
@pytest.mark.node4
@pytest.mark.e2e
def test_scenario_s1_tenant_onboarding_checkout_webhook_to_export(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sample_repo_dir: Path
) -> None:
    """S1: Tenant signup & login -> sandbox checkout -> signed webhook + replay -> 5-artifact export."""
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "s1@studio.test", "ScenarioPass!123", "S1 Workspace")

    checkout_route = e2e.find_app_route(client, "POST", ("checkout",))
    webhook_route = e2e.find_app_route(client, "POST", ("webhook",))
    export_route = e2e.find_app_route(client, "POST", ("export",))
    assert checkout_route and webhook_route and export_route

    c_resp = client.post(checkout_route, json={"plan": "pro", "mode": "sandbox"}, headers=tenant["headers"])
    assert c_resp.status_code in (200, 201), c_resp.text
    session_id = c_resp.json().get("session_id") or c_resp.json().get("id") or "cs_s1_sandbox"

    evt_bytes = json.dumps(
        {
            "id": "evt_s1_001",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": session_id,
                    "metadata": {"tenant_id": tenant["tenant_id"], "user_id": tenant["user_id"], "plan": "pro"},
                    "payment_status": "paid",
                }
            },
        }
    ).encode("utf-8")
    sig = e2e.sign_stripe_payload(evt_bytes, "whsec_e2e_test_secret_001")
    w1 = client.post(webhook_route, content=evt_bytes, headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
    w2 = client.post(webhook_route, content=evt_bytes, headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
    assert w1.status_code == 200 and w2.status_code == 200

    e_resp = client.post(export_route, json={"target": str(sample_repo_dir)}, headers=tenant["headers"])
    assert e_resp.status_code in (200, 201), e_resp.text
    artifacts = e2e.extract_export_artifacts(e_resp.json())
    for key in ("canvas", "openapi", "agents_md", "cursorrules", "mcp_config"):
        assert artifacts[key], f"S1 missing export artifact: {key}"


@pytest.mark.tier4
@pytest.mark.node4
@pytest.mark.e2e
def test_scenario_s2_multitenant_isolation_and_forged_billing_defense(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sample_repo_dir: Path
) -> None:
    """S2: Tenant A vs Tenant B isolation + forged/expired Stripe-Signature + Basic Auth rejection."""
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    t_a = e2e.api_register_and_login(client, "s2a@studio.test", "ScenarioPass!123", "S2 Alpha")
    t_b = e2e.api_register_and_login(client, "s2b@studio.test", "ScenarioPass!456", "S2 Beta")

    export_post = e2e.find_app_route(client, "POST", ("export",))
    export_get = e2e.find_app_route(client, "GET", ("export",), prefer_path_param=True)
    webhook_route = e2e.find_app_route(client, "POST", ("webhook",))
    assert export_post and export_get and webhook_route

    exp_a = client.post(export_post, json={"target": str(sample_repo_dir)}, headers=t_a["headers"])
    assert exp_a.status_code in (200, 201)
    exp_id = exp_a.json().get("export_id") or exp_a.json().get("id") or exp_a.json().get("job_id")
    assert exp_id

    forged_bytes = json.dumps(
        {
            "id": "evt_s2_forged",
            "type": "checkout.session.completed",
            "data": {"object": {"metadata": {"tenant_id": t_b["tenant_id"], "plan": "pro"}}},
        }
    ).encode("utf-8")
    expired_sig = e2e.sign_stripe_payload(forged_bytes, "whsec_e2e_test_secret_001", timestamp=int(time.time()) - 900)
    assert client.post(
        webhook_route,
        content=forged_bytes,
        headers={"Stripe-Signature": expired_sig, "Content-Type": "application/json"},
    ).status_code in (400, 401, 403)

    basic_hdr = {"Authorization": f"Basic {base64.b64encode(b'admin:admin').decode('ascii')}"}
    assert client.post(export_post, json={"target": str(sample_repo_dir)}, headers=basic_hdr).status_code == 401

    item_path = re.sub(r"\{[^}]+\}", str(exp_id), export_get)
    if "{" not in export_get:
        item_path = f"{export_get.rstrip('/')}/{exp_id}"
    assert client.get(item_path, headers=t_a["headers"]).status_code == 200
    assert client.get(item_path, headers=t_b["headers"]).status_code in (401, 403, 404)


@pytest.mark.tier4
@pytest.mark.node4
@pytest.mark.e2e
def test_scenario_s3_live_stripe_outage_fail_closed(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """S3: mode='live' checkout under mocked Stripe 503 outage fails closed with zero #sandbox fallback."""
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "s3@studio.test", "ScenarioPass!123", "S3 Live Outage")
    live_key = e2e.make_dummy_token("sk_", "live_", "s3_outage_key")
    monkeypatch.setenv("STRIPE_API_KEY", live_key)
    e2e.patch_stripe_http(monkeypatch, status_code=503, body={"error": {"message": "Service Unavailable"}})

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
        assert "#sandbox" not in url, "Live Stripe 503 outage must NEVER fall back to #sandbox"
        assert res.get("error") or res.get("ok") is False, f"Expected explicit failure, got {res}"

    snap = e2e.get_tenant_billing_snapshot(client, tenant, tmp_path)
    assert not any(v in ("pro", "paid", "enterprise", "team") for v in snap["plan_values"]), (
        f"Unpaid tenant must remain free/unpaid after live Stripe 503 outage, got {snap}"
    )
    assert not any(v in ("active", "paid") for v in snap["status_values"]), (
        f"Unpaid tenant billing status must not become active/paid after 503 outage, got {snap}"
    )
    assert re.search(r'"(?:plan|tier|subscription_plan)"\s*:\s*"pro"', snap["raw_text"]) is None, (
        f"Unpaid tenant must not unlock pro plan after live 503 outage, got {snap}"
    )


@pytest.mark.tier4
@pytest.mark.node2
@pytest.mark.hygiene
@pytest.mark.e2e
def test_scenario_s4_production_deploy_nginx_and_app_hardening_dry_run(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """S4: docker compose config + isolated nginx -t + FastAPI /health (200) and /docs|/openapi.json|/redoc (404)."""
    compose_path = e2e.require_repo_file("deploy/docker-compose.yml")
    vhost_path = e2e.resolve_nginx_vhost_path()

    c_proc = e2e.run_docker_compose_config(compose_path, tmp_path, json_format=True)
    assert c_proc.returncode == 0, c_proc.stderr
    assert "127.0.0.1" in c_proc.stdout and "8910" in c_proc.stdout

    n_proc = e2e.validate_nginx_vhost_isolated(vhost_path, tmp_path)
    assert n_proc.returncode == 0, f"{n_proc.stdout}\n{n_proc.stderr}"

    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path, enable_public_docs="0")
    assert client.get("/health").status_code == 200
    assert client.get("/health").json().get("status") == "ok"
    for blocked in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(blocked).status_code == 404


@pytest.mark.tier4
@pytest.mark.node3
@pytest.mark.node4
@pytest.mark.e2e
def test_scenario_s5_ssrf_traversal_injection_defense_and_recovery(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sample_repo_dir: Path
) -> None:
    """S5: Authenticated export rejects SSRF/traversal/shell injection, then exports valid sample repo cleanly."""
    client = e2e.resolve_fastapi_app(monkeypatch, tmp_path)
    tenant = e2e.api_register_and_login(client, "s5@studio.test", "ScenarioPass!123", "S5 Security")
    export_post = e2e.find_app_route(client, "POST", ("export",))
    assert export_post

    for attack_target in (
        "http://169.254.169.254/latest/meta-data/",
        "../../etc/passwd",
        "/tmp/foo; rm -rf /",
    ):
        resp = client.post(export_post, json={"target": attack_target}, headers=tenant["headers"])
        assert resp.status_code in (400, 422), f"Attack input {attack_target!r} must be rejected, got {resp.status_code}"

    ok_resp = client.post(export_post, json={"target": str(sample_repo_dir)}, headers=tenant["headers"])
    assert ok_resp.status_code in (200, 201), ok_resp.text
    artifacts = e2e.extract_export_artifacts(ok_resp.json())
    for key in ("canvas", "openapi", "agents_md", "cursorrules", "mcp_config"):
        assert artifacts[key], f"Recovery export missing {key}"


@pytest.mark.tier4
@pytest.mark.hygiene
@pytest.mark.e2e
def test_scenario_s6_release_hygiene_secret_scan_and_workboard_integrity(
    e2e: types.SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S6: Secret scan (0 hits), 0 tracked DB/runtime state, WORKBOARD.lock ignored, 0 excluded sources, DAG snapshot valid."""
    secret_patterns = [
        re.compile(e2e.make_dummy_token("sk_", "live_", "[A-Za-z0-9]{12,}")),
        re.compile(e2e.make_dummy_token("whsec_", "live_", "[A-Za-z0-9]{12,}")),
        re.compile(e2e.make_dummy_token("AI", "za[0-9A-Za-z_-]{20,}")),
        re.compile(e2e.make_dummy_token("gh", "p_[A-Za-z0-9]{20,}")),
        re.compile(e2e.make_dummy_token("-----", "BEGIN ", "(?:RSA |EC |OPENSSH )?", "PRIVATE ", "KEY-----")),
    ]
    excluded_dirs = {".git", ".workboard", "tests_e2e", "__pycache__", ".pytest_cache", "node_modules", ".venv"}
    for entry in sorted(e2e.REPO_ROOT.iterdir()):
        if entry.name in excluded_dirs:
            continue
        files_to_scan = [entry] if entry.is_file() else sorted(entry.rglob("*"))
        for p in files_to_scan:
            if not p.is_file():
                continue
            rel_parts = p.relative_to(e2e.REPO_ROOT).parts
            if any(part in excluded_dirs for part in rel_parts):
                continue
            if p.suffix.lower() in (".png", ".jpg", ".pyc", ".db"):
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            for pat in secret_patterns:
                assert not pat.search(text), f"Secret hit in {p}: {pat.pattern}"
            if rel_parts and rel_parts[0] in ("apps", "packages", "deploy", "tests"):
                for marker in e2e.EXCLUDED_SOURCE_MARKERS:
                    assert marker not in text, f"Excluded asset marker {marker} in {p}"

    ls_proc = subprocess.run(
        ["git", "-C", str(e2e.REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert ls_proc.returncode == 0
    for f in ls_proc.stdout.splitlines():
        assert not f.endswith((".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3"))
        assert Path(f).name not in ("workboard_state.json", "workboard_history.jsonl", "WORKBOARD.lock", ".env")

    ign_proc = subprocess.run(
        ["git", "-C", str(e2e.REPO_ROOT), "check-ignore", "-q", ".workboard/rea-studio-mvp/WORKBOARD.lock"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert ign_proc.returncode == 0

    wb_file = e2e.REPO_ROOT / ".workboard" / "rea-studio-mvp" / "workboard_state.json"
    assert wb_file.is_file()
    wb_data = json.loads(wb_file.read_text(encoding="utf-8"))
    assert "TASK-NODE1-001" in (wb_data.get("tasks") or {})

    orig_mkdir = Path.mkdir

    def _forbid_ops(self: Path, *args: Any, **kwargs: Any) -> None:
        if "/root/orionx/ops" in str(self):
            raise AssertionError("Workboard check must never touch /root/orionx/ops")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", _forbid_ops)
    dag_mod = e2e.load_python_module("packages/workboard-dag/dag_workboard_engine.py", module_name="e2e_s6_dag")
    engine = dag_mod.DAGWorkboardEngine(
        state_path=str(wb_file),
        history_path=str(e2e.REPO_ROOT / ".workboard" / "rea-studio-mvp" / "workboard_history.jsonl"),
        schema_path=str(e2e.REPO_ROOT / "packages" / "workboard-dag" / "workboard_schema.json"),
        lock_path=str(e2e.REPO_ROOT / ".workboard" / "rea-studio-mvp" / "WORKBOARD.lock"),
        workboard_md_path=str(e2e.REPO_ROOT / "docs" / "WORKBOARD_REA_STUDIO_MVP.md"),
        seed_if_missing=False,
    )
    snapshot = engine.load_state()
    assert "TASK-NODE4-004" in (snapshot.get("tasks") or {})
