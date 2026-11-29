"""Unit & contract tests for NODE-4: apps/rea-studio/billing_auth.py and main.py."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = REPO_ROOT / "apps" / "rea-studio"


def _load_module(path: Path, name: str) -> Any:
    if str(APP_DIR) not in sys.path:
        sys.path.insert(0, str(APP_DIR))
    sys.modules.pop(name, None)
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sign(payload: bytes, secret: str, ts: int | None = None, extra_v1: list[str] | None = None) -> str:
    t = int(time.time()) if ts is None else ts
    sig = hmac.new(secret.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()
    parts = [f"t={t}"]
    for extra in extra_v1 or []:
        parts.append(f"v1={extra}")
    parts.append(f"v1={sig}")
    return ",".join(parts)


@pytest.fixture
def studio_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    db_file = tmp_path / "unit_studio.db"
    monkeypatch.setenv("REA_STUDIO_DB_PATH", str(db_file))
    monkeypatch.setenv("REA_AUTH_SECRET", "unit_test_auth_secret_001")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_unit_test_secret_001")
    monkeypatch.setenv("STRIPE_API_KEY", "sk_" + "test_" + "unit_dummy_001")
    monkeypatch.setenv("ENABLE_PUBLIC_DOCS", "0")
    return db_file


def test_eur_to_cents_exact_decimal(studio_env: Path) -> None:
    ba = _load_module(APP_DIR / "billing_auth.py", "_unit_billing_auth")
    assert ba.eur_to_cents(19.99) == 1999
    assert ba.eur_to_cents("29.95") == 2995
    assert ba.eur_to_cents(100) == 10000
    for bad in (0, -5, -0.01, "abc", True):
        with pytest.raises(ValueError):
            ba.eur_to_cents(bad)  # type: ignore[arg-type]


def test_password_hash_scrypt_and_verify(studio_env: Path) -> None:
    ba = _load_module(APP_DIR / "billing_auth.py", "_unit_billing_auth")
    h1 = ba.hash_password("SuperSecret!123")
    h2 = ba.hash_password("SuperSecret!123")
    assert h1.startswith("scrypt$")
    assert h1 != h2
    assert "SuperSecret!123" not in h1
    assert ba.verify_password("SuperSecret!123", h1) is True
    assert ba.verify_password("WrongPass!123", h1) is False
    with pytest.raises(ValueError):
        ba.hash_password("short")


def test_session_token_roundtrip_expiry_and_tamper(studio_env: Path) -> None:
    ba = _load_module(APP_DIR / "billing_auth.py", "_unit_billing_auth")
    tok = ba.create_session_token("ten_1", "usr_1", email="a@b.test", expires_in=120)
    claims = ba.verify_session_token(tok)
    assert claims["tenant_id"] == "ten_1"
    assert claims["user_id"] == "usr_1"

    tampered = tok[:-1] + ("A" if tok[-1] != "A" else "B")
    with pytest.raises(ba.AuthError):
        ba.verify_session_token(tampered)

    expired = ba.create_session_token("ten_1", "usr_1", expires_in=-10)
    with pytest.raises(ba.AuthError):
        ba.verify_session_token(expired)


def test_stripe_signature_rotation_and_replay_window(studio_env: Path) -> None:
    ba = _load_module(APP_DIR / "billing_auth.py", "_unit_billing_auth")
    secret = "whsec_unit_rot"
    payload = b'{"id":"evt_1","type":"checkout.session.completed"}'
    now = int(time.time())

    assert ba.verify_stripe_signature(payload, _sign(payload, secret, ts=now - 299), secret, tolerance_seconds=300) is True
    assert ba.verify_stripe_signature(payload, _sign(payload, secret, ts=now - 301), secret, tolerance_seconds=300) is False
    assert ba.verify_stripe_signature(payload, _sign(payload, secret, ts=now + 301), secret, tolerance_seconds=300) is False
    assert ba.verify_stripe_signature(payload, _sign(payload, secret, extra_v1=["0" * 64]), secret) is True
    assert ba.verify_stripe_signature(payload, "t=bad,v1=dead", secret) is False


def test_live_checkout_fails_closed_without_sandbox_fallback(
    studio_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ba = _load_module(APP_DIR / "billing_auth.py", "_unit_billing_auth")
    # Missing or test key rejected
    with pytest.raises(ValueError):
        ba.create_checkout_session("ten_1", "usr_1", plan="pro", mode="live", api_key="")
    with pytest.raises(ValueError):
        ba.create_checkout_session("ten_1", "usr_1", plan="pro", mode="live", api_key="sk_" + "test_" + "bad")

    # HTTP 503 fails closed with BillingError (RuntimeError)
    def _fail_urlopen(*args: Any, **kwargs: Any) -> Any:
        raise urllib.error.URLError("simulated outage")

    monkeypatch.setattr(urllib.request, "urlopen", _fail_urlopen)
    with pytest.raises(ba.BillingError):
        ba.create_checkout_session("ten_1", "usr_1", plan="pro", mode="live", api_key="sk_" + "live_" + "mockunit001")


def test_fastapi_full_auth_billing_and_docs_disabled(studio_env: Path) -> None:
    main_mod = _load_module(APP_DIR / "main.py", "_unit_rea_main")
    client = TestClient(main_mod.create_app())

    assert client.get("/health").status_code == 200
    for blocked in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(blocked).status_code == 404

    r_reg = client.post(
        "/api/auth/register",
        json={"email": "Founder@OrionX.test", "password": "StrongPassword!1", "tenant_name": "OrionX"},
    )
    assert r_reg.status_code == 201
    reg = r_reg.json()
    headers = {"Authorization": f"Bearer {reg['token']}"}

    # Case-insensitive duplicate rejected
    r_dup = client.post(
        "/api/auth/register",
        json={"email": "founder@orionx.test", "password": "StrongPassword!2", "tenant_name": "Dup"},
    )
    assert r_dup.status_code == 409

    # Basic Auth rejected
    basic = base64.b64encode(b"admin:admin").decode()
    assert client.post("/api/billing/checkout", json={"plan": "pro"}, headers={"Authorization": f"Basic {basic}"}).status_code == 401

    # Sandbox checkout + signed idempotent webhook
    r_chk = client.post("/api/billing/checkout", json={"plan": "pro", "mode": "sandbox"}, headers=headers)
    assert r_chk.status_code == 201
    chk = r_chk.json()
    assert chk["mode"] == "sandbox" and chk["amount_cents"] == 4900

    evt = json.dumps(
        {
            "id": "evt_unit_001",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": chk["session_id"],
                    "metadata": {"tenant_id": reg["tenant_id"], "plan": "pro"},
                    "payment_status": "paid",
                }
            },
        }
    ).encode()
    sig = _sign(evt, "whsec_unit_test_secret_001")
    w1 = client.post("/api/billing/webhook", content=evt, headers={"Stripe-Signature": sig})
    w2 = client.post("/api/billing/webhook", content=evt, headers={"Stripe-Signature": sig})
    assert w1.status_code == 200 and w1.json()["duplicate"] is False
    assert w2.status_code == 200 and w2.json()["duplicate"] is True

    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["plan"] == "pro"
    assert me.json()["subscription_status"] == "active"


def test_http_checkout_ignores_client_price_tampering_and_rejects_bad_urls(studio_env: Path) -> None:
    main_mod = _load_module(APP_DIR / "main.py", "_unit_rea_main")
    client = TestClient(main_mod.create_app())
    r_reg = client.post(
        "/api/auth/register",
        json={"email": "tamperprice@orionx.test", "password": "StrongPassword!1", "tenant_name": "PriceCheck"},
    )
    headers = {"Authorization": f"Bearer {r_reg.json()['token']}"}

    # Client attempts to buy enterprise (€499) for €0.01 -> must still charge server-side 49900 cents
    r_chk = client.post(
        "/api/billing/checkout",
        json={"plan": "enterprise", "mode": "sandbox", "amount_eur": 0.01},
        headers=headers,
    )
    assert r_chk.status_code == 201
    assert r_chk.json()["amount_cents"] == 49900

    # Non-https redirect URL rejected
    r_bad_url = client.post(
        "/api/billing/checkout",
        json={"plan": "pro", "mode": "sandbox", "success_url": "javascript:alert(1)"},
        headers=headers,
    )
    assert r_bad_url.status_code == 400


def test_live_checkout_omits_payment_method_types_and_retries_400_managed_payments(
    studio_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ba = _load_module(APP_DIR / "billing_auth.py", "_unit_billing_auth_mp")
    live_key = "sk_" + "live_" + "mockunitmp001"

    class _FakeResp:
        def __init__(self, status: int, body: bytes) -> None:
            self.status = status
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    # Case 1: Primary call succeeds without payment_method_types
    sent_bodies: list[str] = []

    def _ok_urlopen(req: Any, timeout: float = 15) -> _FakeResp:
        sent_bodies.append(req.data.decode("utf-8"))
        return _FakeResp(
            200,
            json.dumps({"id": "cs_live_mp_ok", "url": "https://checkout.stripe.com/c/pay/cs_live_mp_ok"}).encode(),
        )

    monkeypatch.setattr(urllib.request, "urlopen", _ok_urlopen)
    res_ok = ba.create_checkout_session("ten_mp1", "usr_mp1", plan="starter", mode="live", api_key=live_key)
    assert res_ok["mode"] == "live"
    assert res_ok["checkout_url"] == "https://checkout.stripe.com/c/pay/cs_live_mp_ok"
    assert len(sent_bodies) == 1
    assert "txcd_10103001" in sent_bodies[0]
    assert "payment_method_types" not in sent_bodies[0]

    # Case 2: Primary HTTP 400 triggers single retry with managed_payments[enabled]=false, no tax_code or payment_method_types
    retry_bodies: list[str] = []

    def _retry_400_urlopen(req: Any, timeout: float = 15) -> _FakeResp:
        retry_bodies.append(req.data.decode("utf-8"))
        if len(retry_bodies) == 1:
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", hdrs=None, fp=None)
        return _FakeResp(
            200,
            json.dumps({"id": "cs_live_mp_fb", "url": "https://checkout.stripe.com/c/pay/cs_live_mp_fb"}).encode(),
        )

    monkeypatch.setattr(urllib.request, "urlopen", _retry_400_urlopen)
    res_fb = ba.create_checkout_session("ten_mp2", "usr_mp2", plan="pro", mode="live", api_key=live_key)
    assert res_fb["mode"] == "live"
    assert res_fb["checkout_url"] == "https://checkout.stripe.com/c/pay/cs_live_mp_fb"
    assert len(retry_bodies) == 2
    assert "txcd_10103001" in retry_bodies[0]
    assert "payment_method_types" not in retry_bodies[0]
    assert "managed_payments%5Benabled%5D=false" in retry_bodies[1]
    assert "payment_method_types" not in retry_bodies[1]
    assert "tax_code" not in retry_bodies[1]

    # Case 3: Both primary and retry fail with HTTP 400 -> raises BillingError (fail closed)
    def _always_400(req: Any, timeout: float = 15) -> _FakeResp:
        raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", hdrs=None, fp=None)

    monkeypatch.setattr(urllib.request, "urlopen", _always_400)
    with pytest.raises(ba.BillingError):
        ba.create_checkout_session("ten_mp3", "usr_mp3", plan="pro", mode="live", api_key=live_key)
