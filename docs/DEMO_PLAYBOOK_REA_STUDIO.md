# REA Studio v1.0.0 — Reproducible Live Demo Playbook

This playbook walks through a live, verifiable 5-minute demonstration of **Chimera × REA Studio** at `https://studio.orionx.nl` using either a browser or standard CLI tools (`curl` + `python3`).

---

## Part A — Browser Demo Flow (`https://studio.orionx.nl`)

1. **Verify Live Service Status:**
   - Open `https://studio.orionx.nl/`.
   - Confirm the top status bar shows `API: ok` and the `v1.0.0` badge.
   - Optional security verification: visit `https://studio.orionx.nl/docs` and confirm production blocks public Swagger UI with `404`.
2. **Create an Isolated Tenant Workspace:**
   - Click **Create workspace**, enter a workspace name, email address, and password (minimum 8 characters), and click **Create workspace**.
   - Confirm the navigation bar updates with the tenant badge and `Telemetry: live (<tenant_id>)` via authenticated `wss://studio.orionx.nl/ws/telemetry`.
3. **Run a Deterministic Target Export:**
   - Under **Export Studio**, enter a public HTTPS URL such as `https://orionx.nl` and click **Run Export Pipeline**.
   - Inspect each generated tab (`AGENTS.md`, `.cursorrules`, `OpenAPI 3.1`, `MCP Config`, `Chimera Evidence`, `Verification Gate`).
   - Click **Download Active Artifact** to save `AGENTS.md` or `openapi.json` locally.
   - Verify the export appears in **Tenant Export History** and reloads cleanly via **Inspect**.
4. **Launch Self-Serve Stripe Checkout:**
   - Under **Subscription & Self-Serve Checkout**, review the transparent server-enforced EUR plans (`Starter EUR 19`, `Pro EUR 49`, `Team EUR 149`, `Enterprise EUR 499`).
   - Click **Checkout Starter** to launch a live hosted Stripe Checkout session on `checkout.stripe.com`.
   - Returning via cancel lands cleanly on `https://studio.orionx.nl/billing/cancel`; completing payment returns to `https://studio.orionx.nl/billing/success` and updates tenant entitlements via signed webhook (`POST /api/billing/webhook`).

---

## Part B — Reproducible CLI Demo (`curl` + `python3`)

```bash
# 1. Health & production header check
curl -fsS -D - https://studio.orionx.nl/health

# 2. Verify /docs is blocked in production (expects 404)
curl -s -o /dev/null -w "HTTP %{http_code}\n" https://studio.orionx.nl/docs

# 3. Register workspace, inspect profile, and run deterministic export
python3 - <<'PY'
import json, secrets, urllib.request

BASE = "https://studio.orionx.nl"

def api(method, path, body=None, token=None):
    hdrs = {"User-Agent": "REA-Demo/1.0"}
    data = json.dumps(body).encode() if body is not None else None
    if data:
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.status, json.loads(r.read().decode())

email = f"demo-{secrets.token_hex(4)}@example.org"
st, reg = api("POST", "/api/auth/register", {
    "email": email,
    "password": f"DemoPass!{secrets.token_hex(4)}",
    "workspace_name": "Demo Engineering",
})
tok = reg["token"]
_, me = api("GET", "/api/auth/me", token=tok)
_, exp = api("POST", "/api/exports", {"target": "https://orionx.nl"}, token=tok)
print("Tenant:", me["tenant_id"], "| Export:", exp["export_id"], "| Gate passed:", exp["gate"]["passed"])
print("Generated artifacts:", sorted([k for k in ("agents_md", "cursorrules", "openapi", "mcp_config", "evidence") if exp.get(k)]))
PY
```

---

## Part C — Operational & Security Proof Points

- **Daily Self-Attestation:** `deploy/ops/nightly_attestation_runner.py` runs daily via `rea-studio-nightly-scan.timer` (`03:15 UTC`) and publishes `YYYY-MM-DD.json` + `YYYY-MM-DD_ATTESTATION.md` with TLS expiry days, Nginx security header status, host posture (`ufw`/`fail2ban`/`auditd`), and `.env` `0600` verification.
- **Auto-Healing Watchdog:** `rea-studio-watchdog.timer` probes `https://studio.orionx.nl/health` every 5 minutes and automatically restarts `rea-studio` via Docker Compose if unhealthy.
