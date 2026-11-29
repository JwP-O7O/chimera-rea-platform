# Chimera × REA Studio v1.0.0 — Release Notes

- **Release Date:** 2026-11-29
- **Production Endpoint:** `https://studio.orionx.nl`
- **Role Scope:** Growth documentation (`config/roles/growth.soul.md`) — factual inventory only, verified against live production deployment and automated test suites.

---

## 1. What Shipped in v1.0.0

### Core Export Pipeline (`packages/rea-mcp/`)
- Deterministic inspection of public HTTPS URLs and local repositories / OpenAPI specs.
- Generates five structured artifacts per export run:
  1. `AGENTS.md` — operational agent instructions grounded in discovered contracts.
  2. `.cursorrules` — editor agent guidelines derived from verified project structure.
  3. `openapi` (OpenAPI 3.1 JSON) — extracted HTTP contract graph.
  4. `mcp_config` — Lazy-MCP (`lazy: true`) configuration matching `hermes-mcp-toggle` (`0` idle schema tokens).
  5. `evidence` & `gate` — Chimera verification metadata and gate evaluation record.
- Hardened against SSRF (private/link-local/CGNAT/ULA/metadata IP blocks and redirect validation), path traversal, symlink escapes, and shell metacharacters.

### Multi-Tenant Workspace, Auth & Billing (`apps/rea-studio/`)
- **Web UI (`apps/rea-studio/ui.py`):** Self-contained, CSP-compliant dark-theme single-page studio served at `GET /` with Stripe return views at `GET /billing/success` and `GET /billing/cancel`. Zero third-party font CDNs, zero trackers, and DOM-only rendering (`createElement`/`textContent`).
- **Authentication (`apps/rea-studio/billing_auth.py`):** Salted `scrypt` password hashing, HMAC-SHA256 compact JWT bearer tokens, strict tenant isolation across users/exports/entitlements, and explicit rejection of HTTP Basic Auth (`401`).
- **Authenticated Telemetry (`WS /ws/telemetry`):** Enforces HS256 JWT validation before accepting WebSocket connections (unauthorized clients closed with code `1008`).
- **Self-Serve Stripe Checkout & Webhooks:** Server-side integer-cent pricing (`Starter EUR 19`, `Pro EUR 49`, `Team EUR 149`, `Enterprise EUR 499`), Stripe Managed Payments compatibility (`tax_code: txcd_10103001`) with fail-closed live mode, and HMAC-SHA256 `Stripe-Signature` verification with replay protection and idempotent event persistence.

### Production Operations & Continuous Self-Attestation (`deploy/`)
- Containerized FastAPI runtime (`rea-studio-app`, non-root `rea` user, `no-new-privileges:true`) bound strictly to `127.0.0.1:8910` behind Let's Encrypt TLS Nginx (`studio.orionx.nl`) with 7 security headers, rate limiting (`api_limit`, `checkout_limit`), and `404` blocking on `/docs`, `/openapi.json`, and `/redoc`.
- Automated 5-minute health watchdog (`rea-studio-watchdog.timer`) and nightly Spoor B security attestation (`rea-studio-nightly-scan.timer` at `03:15 UTC`) auditing TLS expiry, Nginx headers, host posture (`ufw`/`fail2ban`/`auditd`), and runtime `.env` `0600` permissions, mirrored additively to Google Drive.
- Off-host AES-256 GPG encrypted host config backup (`deploy/ops/encrypted_config_backup.py`) with automated round-trip SHA-256 decryption verification.

---

## 2. Verification Evidence

- **Unit & Integration Test Suite (`pytest -q`):** `174+` passing tests (`0` failures) covering DAG engine, deploy configs, export pipeline, multi-tenant auth/billing, Web UI/WebSocket auth, security hardening, and continuous ops.
- **4-Tier E2E Test Suite (`pytest tests_e2e -q`):** `98/98` passing (`0` failures).
- **Live Production Smoke Verification (`https://studio.orionx.nl`):** Verified HTTPS `200` on `/health`, `/`, `/billing/success`, `/billing/cancel`, `404` on `/docs` and `/openapi.json`, live register/login/export (`https://orionx.nl`), live Stripe Checkout session (`cs_live_...`), Spoor B security scan (`overall_status: ok`, `0` alerts), and active systemd timers.
