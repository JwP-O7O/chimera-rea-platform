"""Automated NODE-6 tests for REA Studio Web UI, checkout return pages & authenticated /ws/telemetry."""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

REPO_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = REPO_ROOT / "apps" / "rea-studio"


def _tok(*parts: str) -> str:
    return "".join(parts)


def _load_main() -> Any:
    app_dir_str = str(APP_DIR)
    if app_dir_str not in sys.path:
        sys.path.insert(0, app_dir_str)
    spec = importlib.util.spec_from_file_location("rea_studio_main_node6", APP_DIR / "main.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["rea_studio_main_node6"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def studio_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "node6_studio.db"
    monkeypatch.setenv("REA_STUDIO_DB_PATH", str(db_file))
    monkeypatch.setenv("REA_AUTH_SECRET", "node6_test_hmac_secret_value_0123456789")
    monkeypatch.setenv("STRIPE_MODE", "sandbox")
    monkeypatch.setenv("ENABLE_PUBLIC_DOCS", "0")
    mod = _load_main()
    return TestClient(mod.create_app())


@pytest.mark.parametrize(
    ("path", "expected_view"),
    [
        ("/", "\"app\""),
        ("/billing/success", "\"billing_success\""),
        ("/billing/cancel", "\"billing_cancel\""),
    ],
)
def test_studio_html_routes_render_csp_safe_ui(
    studio_client: TestClient,
    path: str,
    expected_view: str,
) -> None:
    resp = studio_client.get(path)
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    html = resp.text
    assert "Chimera x REA Studio" in html
    assert expected_view in html
    assert "AGENTS.md" in html
    assert ".cursorrules" in html
    assert "OpenAPI 3.1" in html
    # Strict CSP compliance: zero external fonts/CDNs and zero innerHTML sinks
    assert "fonts.googleapis.com" not in html
    assert "fonts.gstatic.com" not in html
    assert "cdn.jsdelivr.net" not in html
    assert "unpkg.com" not in html
    assert "innerHTML" not in html


def test_sandbox_checkout_route_gated_by_stripe_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "node6_sandbox.db"
    monkeypatch.setenv("REA_STUDIO_DB_PATH", str(db_file))
    monkeypatch.setenv("REA_AUTH_SECRET", "node6_sandbox_secret_0123456789")
    mod = _load_main()

    monkeypatch.setenv("STRIPE_MODE", "sandbox")
    client = TestClient(mod.create_app())
    r_sandbox = client.get("/billing/sandbox/checkout/cs_sandbox_123")
    assert r_sandbox.status_code == 200
    assert "\"sandbox_checkout\"" in r_sandbox.text

    monkeypatch.setenv("STRIPE_MODE", "live")
    r_live = client.get("/billing/sandbox/checkout/cs_sandbox_123")
    assert r_live.status_code == 404


def test_ws_telemetry_rejects_unauthenticated_and_invalid_tokens(studio_client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as exc_missing:
        with studio_client.websocket_connect("/ws/telemetry"):
            pass
    assert exc_missing.value.code == 1008

    with pytest.raises(WebSocketDisconnect) as exc_bad:
        with studio_client.websocket_connect("/ws/telemetry?token=not.a.valid.jwt"):
            pass
    assert exc_bad.value.code == 1008

    with pytest.raises(WebSocketDisconnect) as exc_bad_hdr:
        with studio_client.websocket_connect(
            "/ws/telemetry",
            headers={"Authorization": "Bearer tampered.token.sig"},
        ):
            pass
    assert exc_bad_hdr.value.code == 1008


def test_ws_telemetry_accepts_valid_jwt_via_query_and_header(studio_client: TestClient) -> None:
    reg = studio_client.post(
        "/api/auth/register",
        json={
            "email": "telemetry@orionx.nl",
            "password": "StrongPassword123!",
            "workspace_name": "Telemetry Workspace",
        },
    )
    assert reg.status_code == 201
    payload = reg.json()
    token = payload["token"]
    tenant_id = payload["tenant_id"]
    user_id = payload["user_id"]

    # Query param auth
    with studio_client.websocket_connect(f"/ws/telemetry?token={token}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "telemetry.connected"
        assert hello["service"] == "rea-studio"
        assert hello["tenant_id"] == tenant_id
        assert hello["user_id"] == user_id

        ws.send_text("ping")
        pong1 = ws.receive_json()
        assert pong1 == {"type": "telemetry.pong", "tenant_id": tenant_id}

        ws.send_json({"type": "ping"})
        pong2 = ws.receive_json()
        assert pong2 == {"type": "telemetry.pong", "tenant_id": tenant_id}

    # Bearer header auth
    with studio_client.websocket_connect(
        "/ws/telemetry",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws_hdr:
        hello_hdr = ws_hdr.receive_json()
        assert hello_hdr["type"] == "telemetry.connected"
        assert hello_hdr["tenant_id"] == tenant_id


def test_node6_files_ast_and_secret_hygiene() -> None:
    secret_patterns = [
        re.compile(_tok("sk_", "live_", "[A-Za-z0-9]{10,}")),
        re.compile(_tok("whsec_", "live_", "[A-Za-z0-9]{10,}")),
        re.compile(_tok("AI", "za[0-9A-Za-z_-]{20,}")),
        re.compile(_tok("gh", "p_[A-Za-z0-9]{20,}")),
        re.compile(_tok("-----", "BEGIN ", "(?:RSA |EC |OPENSSH )?", "PRIVATE ", "KEY-----")),
    ]
    for path in (APP_DIR / "ui.py", APP_DIR / "main.py", Path(__file__)):
        text = path.read_text(encoding="utf-8")
        ast.parse(text, filename=str(path))
        assert _tok("generate", "Content") not in text
        for pat in secret_patterns:
            assert not pat.search(text), f"Secret pattern {pat.pattern} matched in {path}"
