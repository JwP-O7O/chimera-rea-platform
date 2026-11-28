# REA Studio MVP — Deployment Runbook (NODE-2)
STATUS: PREPARED — NO MUTATIONS APPLIED TO LIVE VPS, NGINX, OR DNS.
Activation approval: only after full E2E/QA sign-off and explicit operator approval.

## Artifacts in `deploy/`
- `deploy/docker-compose.yml` — Runs `rea-studio` container bound strictly to `127.0.0.1:8910:8000`, probing `/health`, with `rea_studio_data:/data` persistence and `no-new-privileges:true`.
- `deploy/Dockerfile` — `python:3.12-slim` image running as non-root `rea` user with `apps/` and `packages/` copied from repo root (`context: ..`).
- `deploy/.env.example` (and `deploy/rea-studio.env.example`) — Placeholder-only environment templates (never commit real secrets).
- `deploy/nginx/studio.orionx.nl.conf` — Production vhost config for `studio.orionx.nl` matching `/etc/nginx/conf.d/security.conf` (`api_limit`, `checkout_limit`), TLS/Certbot includes, security headers, WebSocket upgrade headers, and `404` blocking for `/docs`, `/openapi.json`, and `/redoc`.
- `deploy/nginx/rea-studio.conf.template` — Parameterized Nginx vhost template (`{{STUDIO_DOMAIN}}`, `{{CERT_DIR}}`).
- `deploy/ops/transip_dns_template.py` — Standalone TransIP v6 RSA-SHA512 DNS helper template (`dry_run=True` default).
- `deploy/ops/watchdog_template.py` — Standalone HTTP `/health` watchdog template (`dry_run=True` default, post-restart HTTP re-probe, `--once` CLI mode).

## Local Validation (Safe, Zero Live Mutation)
1. `docker compose --env-file deploy/.env.example -f deploy/docker-compose.yml config`
2. `python3 -m pytest tests/test_node2_deploy.py -v`

## Rollout Procedure (Only After Explicit Approval)
1. `mkdir -p /root/orionx/runtime/rea-studio && cp deploy/.env.example /root/orionx/runtime/rea-studio/.env && chmod 600 /root/orionx/runtime/rea-studio/.env`
2. Populate secrets in `/root/orionx/runtime/rea-studio/.env` (`REA_AUTH_SECRET`, `STRIPE_API_KEY`, `STRIPE_WEBHOOK_SECRET`, `DATABASE_URL`).
3. Preview DNS plan (`--dry-run` default): `python3 deploy/ops/transip_dns_template.py --domain orionx.nl --name studio --type A --content <VPS_IP>` (pass `--apply` only when approved).
4. Issue TLS cert: `certbot certonly --webroot -w /var/www/html -d studio.orionx.nl`.
5. Install vhost: copy `deploy/nginx/studio.orionx.nl.conf` to `/etc/nginx/sites-available/studio.orionx.nl`, symlink to `sites-enabled/`, run `nginx -t` (must pass before reload).
6. Build & start container: `docker compose --env-file /root/orionx/runtime/rea-studio/.env -f deploy/docker-compose.yml up -d --build`.
7. Verify health: `curl -fsS http://127.0.0.1:8910/health` and `curl -fsS https://studio.orionx.nl/health`.
8. Run watchdog single-cycle check: `python3 deploy/ops/watchdog_template.py --once`.

## Rollback
- Stop container: `docker compose -f deploy/docker-compose.yml down`
- Disable vhost: remove `/etc/nginx/sites-enabled/studio.orionx.nl`, verify `nginx -t`, and reload Nginx.
