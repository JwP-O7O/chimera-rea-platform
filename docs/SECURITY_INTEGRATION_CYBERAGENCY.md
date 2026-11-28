# Cyberagency-securityintegratie — PLAN (NODE-5, status: GEPLAND, wacht op NODE-2/3 groen)

Datum: 2026-11-28 · Eigenaar: JwP · Gate: alleen uitvoeren na groene tests + expliciet akkoord.

## Doel
De bestaande cybersecurity-agency-infrastructuur (domains `scan.orionx.nl`, `agency.orionx.nl`, klantrapport-formats in `Gdrive:cyberagency/04_CLIENT_PORTAL_EN_REPORTS`) aan de REA Studio-serverstack koppelen, zodat de studio-hoster zelf continu gescand/verhard blijft én dezelfde rapportpipeline voor klanten kan draaien.

## Spoor A — Serverhardening VPS (baselines, allemaal te verifiëren, niet blíjvend muteren zonder akkoord)
1. **UFW**: beleid `deny incoming, allow outgoing`; open enkel 80/443 + ZeroTier (9993/udp) + SSH-bron ter keuze. Controle: `ufw status verbose` (want nu is alles vermoedelijk open achter provider-firewall?).
2. **fail2ban**: sshd-jail aan; controle `fail2ban-client status sshd`.
3. **Unattended-upgrades**: security-updates automatisch; controle `systemctl is-active unattended-upgrades` + apt-config.
4. **SSH**: passwords uit, keys-only (`PasswordAuthentication no`), `PermitRootLogin prohibit-password`. LET OP: termux-bridge gebruikt wachtwoord op poort 8022 via ZeroTier — blijft bewust binnen overlay, niet in dit spoor aanpassen zonder JwP.
5. **Secretshygiëne**: env-bestanden 0600, nooit in images/logs/git; API-sleutels in `/root/orionx/runtime/*/` (buiten repo) — sluit direct aan bij NODE-4-defectlijst (stripe live/sandbox-confusie, geen `Stripe-Signature`-verificatie).
6. **AVG/isolatie**: leads en `90_KLUIZEN_VERSLEUTELD` uit Drive-mounts van tenantcontainers houden — environment-basisregel, geen volume-mount naar klantcontainers.

## Spoor B — Cyberagency-scanner als interne controlemachine
1. Scannerwrapper schrijven in `apps/rea-studio/security/scan_wrapper.sh`: elke nacht een certprobe (expiratie < 14 dagen → melding), container-CVE-snapshot (`docker scan` of trivy indien geïnstalleerd), header-check tegen de securityheaders uit `deploy/nginx/`.
2. Output → JSON-rapport in `reports/nightly/YYYY-MM-DD.json`, samengevat via de orionx_watchdog-meldingketen.
3. Einddoel: dezelfde rapportsjablonen als de cyberagency-klantenflow — de studio bewijst haar eigen systeem dagelijks.

## Volgorde & gates
- Alleen starten na DONE NODE-2 + NODE-3.
- Elke hardening-activatie wordt 1-op-1 gedaan met terugdraaicommando in de zelfde commit/PR-notitie.
- Maak-eerst-test suite: standaard pytest set; bovendien post-hardening-rook test `ssh -o PasswordAuthentication=no root@localhost` MOET werken met key, `ufw status` expected etc.
