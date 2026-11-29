"""Multi-tenant authentication, SQLite persistence, and Stripe billing/webhook engine for REA Studio.

Security guarantees (NODE-4 / GAP-07 & GAP-08):
- Salted scrypt password hashing (no plaintext passwords ever stored).
- HMAC-SHA256 signed compact JWT session tokens with expiration & constant-time verification.
- Strict tenant scoping on users, entitlements, and export records; Basic Auth is never accepted.
- Exact Decimal-to-integer-cents currency conversion (zero IEEE-754 float rounding drift).
- Strict sandbox vs. live Stripe separation: live mode requires a live API key and fails closed
  on errors with ZERO silent fallback to sandbox URLs.
- Cryptographic Stripe-Signature (`t=...,v1=...`) HMAC-SHA256 verification with multi-v1 key
  rotation support, +/- tolerance replay protection, and atomic idempotent webhook processing.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PLAN_PRICES_CENTS: Dict[str, int] = {
    "starter": 1900,
    "pro": 4900,
    "team": 14900,
    "enterprise": 49900,
}

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_MIN_PASSWORD_LEN = 8
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_STRIPE_CHECKOUT_URL = "https://api.stripe.com/v1/checkout/sessions"
_DEFAULT_DEV_SECRET = "rea_studio_ephemeral_dev_secret_change_in_prod"


class AuthError(ValueError):
    """Raised on authentication, authorization, or token validation failure."""


class DuplicateEmailError(ValueError):
    """Raised when registering an email that already exists (case-insensitive)."""


class BillingError(RuntimeError):
    """Raised when a live Stripe billing operation fails closed."""


class WebhookSignatureError(ValueError):
    """Raised when a Stripe webhook signature is missing, malformed, expired, or invalid."""


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_db_path(db_path: Optional[str | Path] = None) -> Path:
    """Resolve the active SQLite database path from explicit argument or environment."""
    if db_path is not None:
        return Path(db_path)
    for env_key in ("REA_STUDIO_DB_PATH", "DATABASE_PATH", "DB_PATH"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            return Path(raw)
    default_data = Path("/data")
    if default_data.is_dir() and os.access(default_data, os.W_OK):
        return default_data / "rea_studio.db"
    return Path.cwd() / "rea_studio.db"


def get_auth_secret(secret: Optional[str] = None) -> str:
    """Resolve the HMAC token signing secret from argument or environment."""
    if secret is not None and secret.strip():
        return secret.strip()
    for env_key in ("REA_AUTH_SECRET", "JWT_SECRET"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            return raw
    return _DEFAULT_DEV_SECRET


def get_webhook_secret(secret: Optional[str] = None) -> str:
    """Resolve the Stripe webhook signing secret from argument or environment."""
    if secret is not None and secret.strip():
        return secret.strip()
    return os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()


def _connect(db_path: Optional[str | Path] = None) -> sqlite3.Connection:
    resolved = get_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(db_path: Optional[str | Path] = None) -> Path:
    """Initialize SQLite schema idempotently and return the resolved database path."""
    resolved = get_db_path(db_path)
    with _connect(resolved) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                subscription_status TEXT NOT NULL DEFAULT 'inactive',
                stripe_customer_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                email TEXT NOT NULL,
                email_lower TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS checkout_sessions (
                session_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                plan TEXT NOT NULL,
                mode TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                currency TEXT NOT NULL,
                status TEXT NOT NULL,
                checkout_url TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS webhook_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                tenant_id TEXT,
                payload_hash TEXT NOT NULL,
                processed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS exports (
                export_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                target TEXT NOT NULL,
                artifacts_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_exports_tenant ON exports(tenant_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
            """
        )
    return resolved


# ---------------------------------------------------------------------------
# Currency / Decimal conversion
# ---------------------------------------------------------------------------


def eur_to_cents(amount_eur: int | float | str | Decimal) -> int:
    """Convert EUR amount to exact integer cents using Decimal (zero float rounding drift)."""
    if isinstance(amount_eur, bool) or amount_eur is None:
        raise ValueError("Amount must be a positive number")
    try:
        dec = amount_eur if isinstance(amount_eur, Decimal) else Decimal(str(amount_eur).strip())
    except (InvalidOperation, ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid EUR amount: {amount_eur!r}") from exc
    if not dec.is_finite() or dec <= Decimal("0"):
        raise ValueError(f"Amount must be positive and finite, got {amount_eur!r}")
    cents_dec = (dec * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    cents = int(cents_dec)
    if cents <= 0:
        raise ValueError(f"Amount rounds to non-positive cents: {amount_eur!r}")
    return cents


to_cents = eur_to_cents
amount_to_cents = eur_to_cents
decimal_to_cents = eur_to_cents


# ---------------------------------------------------------------------------
# Password hashing (salted scrypt)
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    """Hash password with salted scrypt and return structured encoding."""
    if not isinstance(password, str) or len(password) < _MIN_PASSWORD_LEN:
        raise ValueError(f"Password must be at least {_MIN_PASSWORD_LEN} characters long")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify plaintext password against stored salted scrypt hash in constant time."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_val = int(parts[1])
        r_val = int(parts[2])
        p_val = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False
    try:
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_val,
            r=r_val,
            p=p_val,
            dklen=len(expected),
        )
    except ValueError:
        return False
    return hmac.compare_digest(derived, expected)


# ---------------------------------------------------------------------------
# Signed HS256 JWT session tokens
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str):
        raise AuthError("Empty token segment")
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except Exception as exc:
        raise AuthError("Malformed base64url segment") from exc


def create_session_token(
    tenant_id: str,
    user_id: str,
    *,
    email: str = "",
    expires_in: Optional[int] = None,
    ttl_seconds: Optional[int] = None,
    exp: Optional[int] = None,
    secret: Optional[str] = None,
) -> str:
    """Mint a signed HS256 JWT session token scoped to a specific tenant and user."""
    if not tenant_id or not user_id:
        raise ValueError("tenant_id and user_id are required")
    now = int(time.time())
    if exp is not None:
        exp_ts = int(exp)
    elif ttl_seconds is not None:
        exp_ts = now + int(ttl_seconds)
    elif expires_in is not None:
        exp_ts = now + int(expires_in)
    else:
        exp_ts = now + 3600

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user_id),
        "user_id": str(user_id),
        "tenant_id": str(tenant_id),
        "email": str(email),
        "iat": now,
        "exp": exp_ts,
        "jti": secrets.token_hex(8),
    }
    signing_key = get_auth_secret(secret).encode("utf-8")
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(signing_key, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


create_access_token = create_session_token


def verify_session_token(
    token: str,
    *,
    secret: Optional[str] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify HS256 JWT signature and expiration; return decoded claims or raise AuthError."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise AuthError("Invalid token format")
    h_b64, p_b64, sig_b64 = token.split(".")
    if not h_b64 or not p_b64 or not sig_b64:
        raise AuthError("Incomplete token")

    signing_key = get_auth_secret(secret).encode("utf-8")
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(signing_key, signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(expected_sig, sig_b64):
        raise AuthError("Invalid token signature")

    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    except Exception as exc:
        raise AuthError("Malformed token JSON") from exc

    if not isinstance(header, dict) or header.get("alg") != "HS256":
        raise AuthError("Unsupported token algorithm")
    if not isinstance(payload, dict):
        raise AuthError("Malformed token payload")

    exp_val = payload.get("exp")
    if not isinstance(exp_val, (int, float)) or isinstance(exp_val, bool):
        raise AuthError("Missing token expiration")
    current_ts = int(time.time()) if now is None else int(now)
    if int(exp_val) <= current_ts:
        raise AuthError("Token expired")

    if not payload.get("tenant_id") or not payload.get("user_id"):
        raise AuthError("Token missing tenant or user scope")
    return payload


# ---------------------------------------------------------------------------
# Multi-tenant user registration, login, and tenant state
# ---------------------------------------------------------------------------


def _validate_email(email: str) -> Tuple[str, str]:
    if not isinstance(email, str):
        raise ValueError("Email must be a string")
    cleaned = email.strip()
    if not cleaned or not _EMAIL_RE.match(cleaned):
        raise ValueError("Invalid email address")
    return cleaned, cleaned.lower()


def register_tenant_user(
    email: str,
    password: str,
    tenant_name: str = "Workspace",
    *,
    db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Create a new isolated tenant + user with salted scrypt password hash."""
    cleaned_email, email_lower = _validate_email(email)
    pw_hash = hash_password(password)
    t_name = (tenant_name or "Workspace").strip() or "Workspace"
    now_iso = _utc_now_iso()
    tenant_id = f"ten_{secrets.token_hex(12)}"
    user_id = f"usr_{secrets.token_hex(12)}"

    init_db(db_path)
    with _connect(db_path) as conn:
        existing = conn.execute(
            "SELECT user_id FROM users WHERE email_lower = ?",
            (email_lower,),
        ).fetchone()
        if existing is not None:
            raise DuplicateEmailError("An account with this email already exists")

        conn.execute(
            """
            INSERT INTO tenants (tenant_id, name, plan, subscription_status, created_at, updated_at)
            VALUES (?, ?, 'free', 'inactive', ?, ?)
            """,
            (tenant_id, t_name, now_iso, now_iso),
        )
        try:
            conn.execute(
                """
                INSERT INTO users (user_id, tenant_id, email, email_lower, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user_id, tenant_id, cleaned_email, email_lower, pw_hash, now_iso),
            )
        except sqlite3.IntegrityError as exc:
            raise DuplicateEmailError("An account with this email already exists") from exc

    token = create_session_token(tenant_id=tenant_id, user_id=user_id, email=cleaned_email)
    return {
        "user_id": user_id,
        "tenant_id": tenant_id,
        "email": cleaned_email,
        "tenant_name": t_name,
        "plan": "free",
        "subscription_status": "inactive",
        "billing_status": "inactive",
        "access_token": token,
        "token": token,
        "token_type": "bearer",
    }


def authenticate_user(
    email: str,
    password: str,
    *,
    db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Verify credentials and return signed bearer token + tenant metadata."""
    if not isinstance(email, str) or not isinstance(password, str) or not email.strip() or not password:
        raise AuthError("Invalid email or password")
    email_lower = email.strip().lower()
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT u.user_id, u.tenant_id, u.email, u.password_hash,
                   t.name AS tenant_name, t.plan, t.subscription_status
            FROM users u
            JOIN tenants t ON t.tenant_id = u.tenant_id
            WHERE u.email_lower = ?
            """,
            (email_lower,),
        ).fetchone()

    if row is None or not verify_password(password, row["password_hash"]):
        raise AuthError("Invalid email or password")

    token = create_session_token(tenant_id=row["tenant_id"], user_id=row["user_id"], email=row["email"])
    return {
        "user_id": row["user_id"],
        "tenant_id": row["tenant_id"],
        "email": row["email"],
        "tenant_name": row["tenant_name"],
        "plan": row["plan"],
        "subscription_status": row["subscription_status"],
        "billing_status": row["subscription_status"],
        "access_token": token,
        "token": token,
        "token_type": "bearer",
    }


def get_tenant_billing_state(
    tenant_id: str,
    *,
    db_path: Optional[str | Path] = None,
) -> Optional[Dict[str, Any]]:
    """Return current plan and subscription entitlement state for a single tenant."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT tenant_id, name, plan, subscription_status, stripe_customer_id, created_at, updated_at
            FROM tenants
            WHERE tenant_id = ?
            """,
            (str(tenant_id),),
        ).fetchone()
    if row is None:
        return None
    return {
        "tenant_id": row["tenant_id"],
        "tenant_name": row["name"],
        "plan": row["plan"],
        "subscription_status": row["subscription_status"],
        "billing_status": row["subscription_status"],
        "entitlement_status": row["subscription_status"],
        "stripe_customer_id": row["stripe_customer_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def store_tenant_export(
    tenant_id: str,
    user_id: str,
    target: str,
    artifacts: Dict[str, Any],
    *,
    db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Persist an export record strictly scoped to tenant_id."""
    export_id = f"exp_{secrets.token_hex(12)}"
    now_iso = _utc_now_iso()
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO exports (export_id, tenant_id, user_id, target, artifacts_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (export_id, str(tenant_id), str(user_id), str(target), json.dumps(artifacts, ensure_ascii=False), now_iso),
        )
    return {
        "export_id": export_id,
        "id": export_id,
        "tenant_id": str(tenant_id),
        "user_id": str(user_id),
        "target": str(target),
        "created_at": now_iso,
        **artifacts,
    }


def get_tenant_export(
    export_id: str,
    tenant_id: str,
    *,
    db_path: Optional[str | Path] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a single export ONLY if it belongs to tenant_id (strict cross-tenant isolation)."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT export_id, tenant_id, user_id, target, artifacts_json, created_at
            FROM exports
            WHERE export_id = ? AND tenant_id = ?
            """,
            (str(export_id), str(tenant_id)),
        ).fetchone()
    if row is None:
        return None
    artifacts = json.loads(row["artifacts_json"])
    return {
        "export_id": row["export_id"],
        "id": row["export_id"],
        "tenant_id": row["tenant_id"],
        "user_id": row["user_id"],
        "target": row["target"],
        "created_at": row["created_at"],
        **artifacts,
    }


def list_tenant_exports(
    tenant_id: str,
    *,
    limit: int = 50,
    db_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    """List export metadata exclusively for the authenticated tenant."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT export_id, tenant_id, user_id, target, created_at
            FROM exports
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (str(tenant_id), max(1, min(int(limit), 200))),
        ).fetchall()
    return [
        {
            "export_id": r["export_id"],
            "id": r["export_id"],
            "tenant_id": r["tenant_id"],
            "user_id": r["user_id"],
            "target": r["target"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Stripe Checkout (strict sandbox/live separation, zero silent fallback)
# ---------------------------------------------------------------------------


def _resolve_live_stripe_key(api_key: Optional[str] = None) -> str:
    if api_key is not None:
        key = str(api_key).strip()
    else:
        key = (os.environ.get("STRIPE_API_KEY") or os.environ.get("STRIPE_SECRET_KEY") or "").strip()
    if not key:
        raise ValueError("Live Stripe mode requires a live API key (missing key)")
    if not (key.startswith("sk_live_") or key.startswith("rk_live_")):
        raise ValueError("Live Stripe mode rejects test or malformed keys; expected live Stripe key")
    return key


def create_checkout_session(
    tenant_id: str,
    user_id: str,
    plan: str = "pro",
    *,
    mode: Optional[str] = None,
    amount_eur: Optional[int | float | str | Decimal] = None,
    currency: str = "eur",
    success_url: str = "https://studio.orionx.nl/billing/success",
    cancel_url: str = "https://studio.orionx.nl/billing/cancel",
    api_key: Optional[str] = None,
    db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Create a Stripe Checkout session in explicit 'sandbox' or 'live' mode.

    In 'live' mode, missing/test keys and upstream HTTP/network errors ALWAYS fail closed
    without ever falling back to a sandbox URL.
    """
    if not tenant_id or not user_id:
        raise ValueError("tenant_id and user_id are required")

    plan_key = str(plan or "").strip().lower()
    if plan_key not in PLAN_PRICES_CENTS:
        raise ValueError(f"Unknown billing plan: {plan!r}. Valid plans: {sorted(PLAN_PRICES_CENTS)}")

    resolved_mode = str(mode or os.environ.get("STRIPE_MODE") or "sandbox").strip().lower()
    if resolved_mode not in ("sandbox", "live"):
        raise ValueError(f"Invalid Stripe mode: {resolved_mode!r}. Expected 'sandbox' or 'live'")

    if amount_eur is not None:
        amount_cents = eur_to_cents(amount_eur)
    else:
        amount_cents = PLAN_PRICES_CENTS[plan_key]

    cur = str(currency or "eur").strip().lower()
    if len(cur) != 3 or not cur.isalpha():
        raise ValueError(f"Invalid ISO currency code: {currency!r}")

    now_iso = _utc_now_iso()

    if resolved_mode == "sandbox":
        session_id = f"cs_sandbox_{secrets.token_hex(12)}"
        checkout_url = f"https://studio.orionx.nl/billing/sandbox/checkout/{session_id}"
        init_db(db_path)
        with _connect(db_path) as conn:
            conn.execute(
                """
                INSERT INTO checkout_sessions
                    (session_id, tenant_id, user_id, plan, mode, amount_cents, currency, status, checkout_url, created_at)
                VALUES (?, ?, ?, ?, 'sandbox', ?, ?, 'open', ?, ?)
                """,
                (session_id, str(tenant_id), str(user_id), plan_key, amount_cents, cur, checkout_url, now_iso),
            )
        return {
            "ok": True,
            "mode": "sandbox",
            "session_id": session_id,
            "id": session_id,
            "checkout_url": checkout_url,
            "url": checkout_url,
            "tenant_id": str(tenant_id),
            "user_id": str(user_id),
            "plan": plan_key,
            "amount_cents": amount_cents,
            "unit_amount": amount_cents,
            "currency": cur,
        }

    # Live mode: strictly require live key and fail closed on any API error.
    live_key = _resolve_live_stripe_key(api_key)
    product_tax_code = os.environ.get("STRIPE_PRODUCT_TAX_CODE", "txcd_10103001").strip() or "txcd_10103001"
    base_fields = {
        "mode": "payment",
        "success_url": success_url,
        "cancel_url": cancel_url,
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": cur,
        "line_items[0][price_data][unit_amount]": str(amount_cents),
        "line_items[0][price_data][product_data][name]": f"REA Studio {plan_key.capitalize()} Plan",
        "metadata[tenant_id]": str(tenant_id),
        "metadata[user_id]": str(user_id),
        "metadata[plan]": plan_key,
    }
    form_fields = {
        **base_fields,
        "line_items[0][price_data][product_data][tax_code]": product_tax_code,
    }

    def _post_stripe_checkout(fields: Dict[str, str]) -> Tuple[int, bytes]:
        encoded = urllib.parse.urlencode(fields).encode("utf-8")
        req = urllib.request.Request(
            _STRIPE_CHECKOUT_URL,
            data=encoded,
            method="POST",
            headers={
                "Authorization": f"Bearer {live_key}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            code = getattr(resp, "status", None) or resp.getcode()
            return int(code), resp.read()

    try:
        status_code, raw_body = _post_stripe_checkout(form_fields)
    except urllib.error.HTTPError as exc:
        if exc.code == 400:
            fallback_fields = {
                **base_fields,
                "managed_payments[enabled]": "false",
            }
            try:
                status_code, raw_body = _post_stripe_checkout(fallback_fields)
            except urllib.error.HTTPError as fallback_exc:
                raise BillingError(f"Stripe live API returned HTTP {fallback_exc.code}") from fallback_exc
            except Exception as fallback_exc:
                raise BillingError(
                    f"Stripe live API request failed: {type(fallback_exc).__name__}"
                ) from fallback_exc
        else:
            raise BillingError(f"Stripe live API returned HTTP {exc.code}") from exc
    except Exception as exc:
        raise BillingError(f"Stripe live API request failed: {type(exc).__name__}") from exc

    if status_code < 200 or status_code >= 300:
        raise BillingError(f"Stripe live API unexpected status {status_code}")

    try:
        data = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise BillingError("Stripe live API returned invalid JSON") from exc

    session_id = str(data.get("id") or "").strip()
    checkout_url = str(data.get("url") or "").strip()
    if not session_id or not checkout_url or "#sandbox" in checkout_url:
        raise BillingError("Stripe live API response missing valid session id/url")

    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO checkout_sessions
                (session_id, tenant_id, user_id, plan, mode, amount_cents, currency, status, checkout_url, created_at)
            VALUES (?, ?, ?, ?, 'live', ?, ?, 'open', ?, ?)
            """,
            (session_id, str(tenant_id), str(user_id), plan_key, amount_cents, cur, checkout_url, now_iso),
        )

    return {
        "ok": True,
        "mode": "live",
        "session_id": session_id,
        "id": session_id,
        "checkout_url": checkout_url,
        "url": checkout_url,
        "tenant_id": str(tenant_id),
        "user_id": str(user_id),
        "plan": plan_key,
        "amount_cents": amount_cents,
        "unit_amount": amount_cents,
        "currency": cur,
    }


# ---------------------------------------------------------------------------
# Stripe-Signature HMAC-SHA256 verification & idempotent webhook processing
# ---------------------------------------------------------------------------


def verify_stripe_signature(
    payload: bytes | str,
    sig_header: str,
    webhook_secret: str,
    *,
    tolerance_seconds: int = 300,
    now: Optional[int] = None,
) -> bool:
    """Verify Stripe-Signature header (`t=<ts>,v1=<hex>`), supporting multi-v1 key rotation."""
    if not sig_header or not isinstance(sig_header, str):
        return False
    if not webhook_secret or not isinstance(webhook_secret, str):
        return False

    payload_bytes = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)

    timestamp: Optional[int] = None
    v1_signatures: List[str] = []
    for part in sig_header.split(","):
        item = part.strip()
        if not item or "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "t":
            if timestamp is not None:
                return False
            try:
                timestamp = int(v)
            except ValueError:
                return False
        elif k == "v1":
            if not _HEX64_RE.match(v):
                return False
            v1_signatures.append(v.lower())

    if timestamp is None or not v1_signatures:
        return False

    current_ts = int(time.time()) if now is None else int(now)
    if tolerance_seconds is not None and tolerance_seconds >= 0:
        if abs(current_ts - timestamp) > int(tolerance_seconds):
            return False

    signed_payload = f"{timestamp}.".encode("utf-8") + payload_bytes
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest().lower()

    matched = False
    for cand in v1_signatures:
        if hmac.compare_digest(expected, cand):
            matched = True
    return matched


def handle_webhook_event(
    raw_payload: bytes | str,
    sig_header: str,
    *,
    webhook_secret: Optional[str] = None,
    tolerance_seconds: int = 300,
    db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Verify Stripe-Signature and idempotently apply tenant entitlement upgrades."""
    secret = get_webhook_secret(webhook_secret)
    if not secret:
        raise WebhookSignatureError("Stripe webhook secret is not configured")

    payload_bytes = raw_payload.encode("utf-8") if isinstance(raw_payload, str) else bytes(raw_payload)
    if not verify_stripe_signature(payload_bytes, sig_header, secret, tolerance_seconds=tolerance_seconds):
        raise WebhookSignatureError("Invalid or expired Stripe-Signature header")

    try:
        event = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise WebhookSignatureError("Malformed webhook JSON payload") from exc

    if not isinstance(event, dict):
        raise WebhookSignatureError("Webhook payload must be a JSON object")

    event_id = str(event.get("id") or "").strip()
    event_type = str(event.get("type") or "").strip()
    if not event_id or not event_type:
        raise WebhookSignatureError("Webhook event missing id or type")

    obj = ((event.get("data") or {}).get("object") or {}) if isinstance(event.get("data"), dict) else {}
    metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    tenant_id = str(metadata.get("tenant_id") or "").strip() or None
    requested_plan = str(metadata.get("plan") or "pro").strip().lower()
    if requested_plan not in PLAN_PRICES_CENTS:
        requested_plan = "pro"

    payload_hash = hashlib.sha256(payload_bytes).hexdigest()
    now_iso = _utc_now_iso()

    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO webhook_events (event_id, event_type, tenant_id, payload_hash, processed_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event_id, event_type, tenant_id, payload_hash, now_iso),
        )
        if cur.rowcount == 0:
            return {
                "ok": True,
                "status": "duplicate",
                "duplicate": True,
                "already_processed": True,
                "processed": False,
                "idempotent": True,
                "event_id": event_id,
                "event_type": event_type,
            }

        upgraded = False
        if tenant_id and event_type in (
            "checkout.session.completed",
            "invoice.paid",
            "customer.subscription.created",
            "customer.subscription.updated",
        ):
            payment_status = str(obj.get("payment_status") or "paid").strip().lower()
            if payment_status in ("paid", "no_payment_required", "complete", "active"):
                upd = conn.execute(
                    """
                    UPDATE tenants
                    SET plan = ?, subscription_status = 'active', updated_at = ?
                    WHERE tenant_id = ?
                    """,
                    (requested_plan, now_iso, tenant_id),
                )
                upgraded = upd.rowcount > 0
                session_id = str(obj.get("id") or "").strip()
                if session_id:
                    conn.execute(
                        "UPDATE checkout_sessions SET status = 'completed' WHERE session_id = ? AND tenant_id = ?",
                        (session_id, tenant_id),
                    )
        elif tenant_id and event_type in ("customer.subscription.deleted", "invoice.payment_failed"):
            conn.execute(
                """
                UPDATE tenants
                SET plan = 'free', subscription_status = 'inactive', updated_at = ?
                WHERE tenant_id = ?
                """,
                (now_iso, tenant_id),
            )

    return {
        "ok": True,
        "status": "processed",
        "duplicate": False,
        "already_processed": False,
        "processed": True,
        "idempotent": False,
        "event_id": event_id,
        "event_type": event_type,
        "tenant_id": tenant_id,
        "plan": requested_plan if upgraded else None,
        "upgraded": upgraded,
    }
