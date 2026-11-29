"""REA Studio v1 FastAPI Application (NODE-4 runtime entrypoint).

Exposes:
- GET  /health                   -> liveness/health check
- POST /api/auth/register        -> multi-tenant registration (salted scrypt + HS256 JWT)
- POST /api/auth/login           -> credential login (rejects invalid passwords)
- GET  /api/auth/me              -> authenticated tenant & entitlement profile
- GET  /api/billing/subscription -> authenticated tenant billing snapshot
- POST /api/billing/checkout     -> self-serve Stripe checkout (sandbox/live, fail-closed)
- POST /api/billing/webhook      -> HMAC-SHA256 verified idempotent Stripe webhook
- POST /api/exports              -> authenticated v1 export pipeline (SSRF/traversal hardened)
- GET  /api/exports              -> tenant-scoped export list
- GET  /api/exports/{export_id}  -> tenant-scoped export retrieval (strict isolation)

Production hardening:
- /docs, /openapi.json, and /redoc return 404 unless ENABLE_PUBLIC_DOCS=1.
- Legacy HTTP Basic Auth is strictly rejected with 401.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

try:
    from .billing_auth import (
        AuthError,
        BillingError,
        DuplicateEmailError,
        WebhookSignatureError,
        authenticate_user,
        create_checkout_session,
        get_tenant_billing_state,
        get_tenant_export,
        handle_webhook_event,
        init_db,
        list_tenant_exports,
        register_tenant_user,
        store_tenant_export,
        verify_session_token,
    )
except ImportError:
    _THIS_DIR = str(Path(__file__).resolve().parent)
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    from billing_auth import (  # type: ignore[no-redef]
        AuthError,
        BillingError,
        DuplicateEmailError,
        WebhookSignatureError,
        authenticate_user,
        create_checkout_session,
        get_tenant_billing_state,
        get_tenant_export,
        handle_webhook_event,
        init_db,
        list_tenant_exports,
        register_tenant_user,
        store_tenant_export,
        verify_session_token,
    )

try:
    from .ui import render_studio_html
except ImportError:
    from ui import render_studio_html  # type: ignore[no-redef]


def _load_rea_mcp_exporter() -> Any:
    """Load packages/rea-mcp/exporter.py safely despite hyphenated package directory."""
    mod_name = "_rea_studio_rea_mcp_exporter"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    repo_root = Path(__file__).resolve().parents[2]
    rea_mcp_dir = repo_root / "packages" / "rea-mcp"
    exporter_path = rea_mcp_dir / "exporter.py"
    if not exporter_path.is_file():
        raise RuntimeError(f"REA export module missing: {exporter_path}")
    rea_dir_str = str(rea_mcp_dir)
    if rea_dir_str not in sys.path:
        sys.path.insert(0, rea_dir_str)
    spec = importlib.util.spec_from_file_location(mod_name, exporter_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load export spec from {exporter_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    email: str
    password: str
    tenant_name: Optional[str] = None
    workspace_name: Optional[str] = None
    name: Optional[str] = None


class LoginRequest(BaseModel):
    email: str
    password: str


class CheckoutRequest(BaseModel):
    plan: str = Field(default="pro")
    mode: Optional[str] = Field(default=None)
    currency: str = Field(default="eur")
    success_url: str = Field(default="https://studio.orionx.nl/billing/success")
    cancel_url: str = Field(default="https://studio.orionx.nl/billing/cancel")


class ExportRequest(BaseModel):
    target: str


# ---------------------------------------------------------------------------
# Auth dependency (Bearer HS256 JWT only; Basic Auth always rejected 401)
# ---------------------------------------------------------------------------


def require_bearer_auth(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not isinstance(authorization, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = parts[1].strip()
    try:
        claims = verify_session_token(token)
    except AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    return claims


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


def create_app() -> FastAPI:
    public_docs_enabled = os.environ.get("ENABLE_PUBLIC_DOCS", "0").strip() == "1"
    application = FastAPI(
        title="REA Studio API",
        version="1.0.0",
        docs_url="/docs" if public_docs_enabled else None,
        redoc_url="/redoc" if public_docs_enabled else None,
        openapi_url="/openapi.json" if public_docs_enabled else None,
    )

    init_db()

    @application.get("/health")
    def health() -> Dict[str, str]:
        return {"status": "ok", "service": "rea-studio", "version": "1.0.0"}

    @application.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
    def register(payload: RegisterRequest) -> Dict[str, Any]:
        workspace = payload.tenant_name or payload.workspace_name or payload.name or "Workspace"
        try:
            return register_tenant_user(payload.email, payload.password, workspace)
        except DuplicateEmailError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @application.post("/api/auth/login")
    def login(payload: LoginRequest) -> Dict[str, Any]:
        try:
            return authenticate_user(payload.email, payload.password)
        except AuthError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    @application.get("/api/auth/me")
    def auth_me(claims: Dict[str, Any] = Depends(require_bearer_auth)) -> Dict[str, Any]:
        state = get_tenant_billing_state(claims["tenant_id"])
        if state is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
        return {
            "user_id": claims["user_id"],
            "email": claims.get("email", ""),
            **state,
        }

    @application.get("/api/billing/subscription")
    def billing_subscription(claims: Dict[str, Any] = Depends(require_bearer_auth)) -> Dict[str, Any]:
        state = get_tenant_billing_state(claims["tenant_id"])
        if state is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
        return state

    @application.post("/api/billing/checkout", status_code=status.HTTP_201_CREATED)
    def billing_checkout(
        payload: CheckoutRequest,
        claims: Dict[str, Any] = Depends(require_bearer_auth),
    ) -> Dict[str, Any]:
        # Validate return URLs against open-redirect schemes
        for url_field in (payload.success_url, payload.cancel_url):
            if not (url_field.startswith("https://") or url_field.startswith("http://127.0.0.1")):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Checkout return URLs must use https://",
                )
        try:
            # Always derive price server-side from PLAN_PRICES_CENTS[plan]; never trust client amounts.
            return create_checkout_session(
                tenant_id=claims["tenant_id"],
                user_id=claims["user_id"],
                plan=payload.plan,
                mode=payload.mode,
                currency=payload.currency,
                success_url=payload.success_url,
                cancel_url=payload.cancel_url,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except BillingError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    @application.post("/api/billing/webhook")
    async def billing_webhook(
        request: Request,
        stripe_signature: Optional[str] = Header(default=None, alias="Stripe-Signature"),
    ) -> Dict[str, Any]:
        raw_body = await request.body()
        try:
            return handle_webhook_event(raw_body, stripe_signature or "")
        except WebhookSignatureError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @application.post("/api/exports", status_code=status.HTTP_201_CREATED)
    def create_export(
        payload: ExportRequest,
        claims: Dict[str, Any] = Depends(require_bearer_auth),
    ) -> Dict[str, Any]:
        target = (payload.target or "").strip()
        if not target:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="target is required")
        exporter = _load_rea_mcp_exporter()
        try:
            exporter.validate_export_target(target)
            result = exporter.run_export_pipeline(target)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Export failed: {exc}",
            ) from exc

        return store_tenant_export(
            tenant_id=claims["tenant_id"],
            user_id=claims["user_id"],
            target=target,
            artifacts=result,
        )

    @application.get("/api/exports")
    def list_exports(claims: Dict[str, Any] = Depends(require_bearer_auth)) -> Dict[str, Any]:
        return {"items": list_tenant_exports(claims["tenant_id"])}

    @application.get("/api/exports/{export_id}")
    def read_export(
        export_id: str,
        claims: Dict[str, Any] = Depends(require_bearer_auth),
    ) -> Dict[str, Any]:
        record = get_tenant_export(export_id, claims["tenant_id"])
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Export not found")
        return record

    @application.get("/", response_class=HTMLResponse)
    def studio_home() -> HTMLResponse:
        return HTMLResponse(content=render_studio_html("app"))

    @application.get("/billing/success", response_class=HTMLResponse)
    def billing_success_page() -> HTMLResponse:
        return HTMLResponse(content=render_studio_html("billing_success"))

    @application.get("/billing/cancel", response_class=HTMLResponse)
    def billing_cancel_page() -> HTMLResponse:
        return HTMLResponse(content=render_studio_html("billing_cancel"))

    @application.get("/billing/sandbox/checkout/{session_id}", response_class=HTMLResponse)
    def billing_sandbox_checkout_page(session_id: str) -> HTMLResponse:
        if os.environ.get("STRIPE_MODE", "sandbox").strip().lower() == "live":
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
        return HTMLResponse(content=render_studio_html("sandbox_checkout"))

    @application.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket) -> None:
        raw_token = ""
        auth_header = websocket.headers.get("authorization") or ""
        if isinstance(auth_header, str) and auth_header.strip():
            parts = auth_header.strip().split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                raw_token = parts[1].strip()
        if not raw_token:
            raw_token = (websocket.query_params.get("token") or "").strip()

        if not raw_token:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Missing bearer token")
            return

        try:
            claims = verify_session_token(raw_token)
        except AuthError:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid or expired token")
            return

        await websocket.accept()
        await websocket.send_json(
            {
                "type": "telemetry.connected",
                "service": "rea-studio",
                "version": "1.0.0",
                "tenant_id": claims["tenant_id"],
                "user_id": claims["user_id"],
            }
        )
        try:
            while True:
                raw_msg = await websocket.receive_text()
                is_ping = raw_msg.strip().lower() == "ping"
                if not is_ping:
                    try:
                        parsed = json.loads(raw_msg)
                        if isinstance(parsed, dict) and str(parsed.get("type", "")).lower() == "ping":
                            is_ping = True
                    except Exception:
                        pass
                if is_ping:
                    await websocket.send_json(
                        {
                            "type": "telemetry.pong",
                            "tenant_id": claims["tenant_id"],
                        }
                    )
        except WebSocketDisconnect:
            return

    return application


app = create_app()
