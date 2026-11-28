# REA Studio MVP — deployment-runbook (NODE-2)
STATUS: VOORBEREID — GEEN ENKELE MUTATIE OP DE LIVE VPS UITGEVOERD.
Activatiegoedkeuring: alleen JwP, na groene NODE-3-testsuite.

## Wat al staat
- `deploy/docker-compose.yml` — app-container bindt uitsluitend op `127.0.0.1:8910` (loopback-only, publiek verkeer loopt uitsluitend via host-nginx).
- `deploy/nginx/rea-studio.conf.template` — vhost met TLS-terminatie + securityheaders; placeholders `{{STUDIO_DOMAIN}}` / `{{CERT_DIR}}`.
- `deploy/rea-studio.env.example` — sleutelnamen (waarden blijven buiten Git, zie `.gitignore`).

## Rollout (pas uitvoeren na akkoord; elke stap met een gat = stoppen)
1. `mkdir -p /root/orionx/runtime/rea-studio && cp deploy/rea-studio.env.example /root/orionx/runtime/rea-studio/rea-studio.env`
2. ENV invullen op VPS (`DATABASE_URL` etc.); `chmod 600 ...rea-studio.env`.
3. Subdomain koppelen: DNS-record voor `studio.orionx.nl` → VPS-IP (via transip_client of paneel) + wachten op propagatie.
4. Cert ophalen: `certbot certonly --webroot -w /var/www/html -d studio.orionx.nl`.
5. Nginx-template renderen (vul beide placeholders) → `/etc/nginx/sites-available/rea-studio` + symlink naar `sites-enabled` → `nginx -t` MOET groen zijn vóór reload.
6. Build: `cd /root/orionx/projects/chimera-rea-platform/deploy && docker compose build`.
7. Start: `docker compose up -d`, dan `curl -fsS http://127.0.0.1:8910/healthz` MOET 200 geven.
8. Live-check via TLS: `curl -fsSI https://studio.orionx.nl/healthz`.
9. Finaal: gehele suite (`pytest tests/ tests_e2e/ -q`) MOET groen zijn; pas daarna spreken over publieke lancering.

## Bewaking en terugdraaien
- Terugdraaien: `docker compose down` (de nginx-vhost uitzetten met symlink-delete + `nginx -t && systemctl reload nginx`).
- Logging beperkt (json-file max 10 MB × 5 rotaties); geen secrets in logs.

## Ruimte voor het cybersporenblok (NODE-5)
Na fix van NODE-5 wordt dit runbook uitgebreid met: ufw-/fail2ban-aansturing, unattended-upgrades-verificatie, en de cyberagency-scannerhook rond de studio-build.
