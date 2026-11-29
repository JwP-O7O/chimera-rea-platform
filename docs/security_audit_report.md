# Security Audit Report & Hardening Plan

Status: **geverifieerd op de live VPS, 2026-11-28** (Alles hieronder is direct
gecontroleerd op dit systeem, niet aangenomen.)

## 1. Geverifieerde Serverstatus

| Onderdeel | Status (geverifieerd) |
|---|---|
| OS / Kernel | Ubuntu 24.04.5 LTS, kernel 6.8.0-151-generic, hostname `empire-command-center`, administratie als `root` |
| Firewall (UFW) | **Actief**, default deny (incoming), allow (outgoing), deny (routed); alleen 22/tcp, 80/tcp, 443/tcp open (v4+v6) |
| SSH | `PasswordAuthentication no`, `PermitRootLogin prohibit-password`, `PubkeyAuthentication yes` → **key-only**, geen wachtwoordlogins |
| fail2ban | 1.0.2-3ubuntu0.1 geïnstalleerd, service **active + enabled**; `/etc/fail2ban/jail.local` actief met `bantime = 1h`, `findtime = 10m`, `maxretry = 3`, `sshd` `mode = aggressive` (backend systemd, banaction nftables) |
| auditd | **Active + enabled** met **10 geladen regels** (identity/sudoers/`sshd_config`/`authorized_keys` + SUID-watch op `/usr/bin`, `/usr/sbin`) |
| unattended-upgrades | 2.9.1 geïnstalleerd, service **active + enabled**; `20auto-upgrades`: Update-Package-Lists "1", Unattended-Upgrade "1" |
| Root-crontab | Afwezig ("no crontab for root") |
| System-wide cron & systemd timers | Enkel standaardpakket-entries in `/etc/cron.*` + geverifieerde `systemd`-timers (`orionx-autonomous-loop.timer`, `certbot.timer`, `apt-daily*`) |
| Listening-ports | Zie volledige geverifieerde poortinventaris hieronder (publiek beperkt tot `nginx` 80/443 en `zerotier-one` 9993; alle overige applicaties uitsluitend op loopback `127.0.0.1`) |

### fail2ban-client status sshd & `/etc/fail2ban/jail.local` (2026-11-28)
- `/etc/fail2ban/jail.local` actief geconfigureerd: `bantime = 1h`, `findtime = 10m`, `maxretry = 3`, jail `sshd` met `mode = aggressive`.
- Currently failed: 2 — Total failed: 891
- Currently banned: 0 — Total banned: 20
- Conclusie: jail werkt, heeft in het verleden al 20 bans uitgevoerd, en draait sinds 2026-11-28 onder strengere `jail.local`-parameters (`maxretry = 3`, `mode = aggressive`).

### auditd-status & regels (2026-11-28)
- Service `auditd`: **active + enabled**.
- **10 geladen regels** geverifieerd via `auditctl -l`:
  - Identity-bestanden (`/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`)
  - Privilege- & SSH-configuratie (`/etc/sudoers`, `/etc/sudoers.d`, `/etc/ssh/sshd_config`, `/root/.ssh/authorized_keys`)
  - SUID/uitvoeringswatch op `/usr/bin` en `/usr/sbin`

### Volledige geverifieerde Listening-Ports Inventaris (2026-11-28)

| Scope | Service | Poort(en) | Bind / Bereikbaarheid |
|---|---|---|---|
| **Publiek** | `nginx` | 80/tcp, 443/tcp | Publieke HTTP/HTTPS reverse proxy (UFW allow 80/443) |
| **Publiek / Overlay** | `zerotier-one` | 9993/udp | ZeroTier mesh-overlay transport |
| **Loopback** | `hermes` | 8642/tcp, 18642/tcp | `127.0.0.1` — hoofd-gateway + dev-gateway (zie §3) |
| **Loopback** | `chimera-harness` | 8765/tcp, 18765/tcp | `127.0.0.1` — prod/dev-splits (zie §3) |
| **Loopback** | `hae_command_center` | 8899/tcp | `127.0.0.1` — uitsluitend lokaal bereikbaar |
| **Loopback** | `unified_agency` | 8000/tcp | `127.0.0.1` — uitsluitend lokaal bereikbaar |
| **Loopback** | `content-agency` | 8008/tcp | `127.0.0.1` — uitsluitend lokaal bereikbaar |
| **Loopback** | `ollama` | 11434/tcp | `127.0.0.1` — lokale LLM-inference, niet publiek blootgesteld |

### `/etc/cron.*` en `systemd` timers controle (read-only, 2026-11-28)
- `/etc/cron.d/`: `certbot`, `e2scrub_all`, `sysstat` (+ `.placeholder`) — alle drie eigendom van pakketten (`certbot`/`e2fsprogs`/`sysstat`), inhoud conventioneel.
- `/etc/cron.daily/`: `apport`, `apt-compat`, `dpkg`, `logrotate`, `man-db`, `sysstat` — alle standaard Ubuntu-scripts.
- `/etc/cron.hourly/`: leeg. `/etc/cron.weekly/`: alleen `man-db`.
- **`systemd` timers** (naast cron actief op deze Ubuntu 24.04 VPS): o.a. `orionx-autonomous-loop.timer`, `certbot.timer`, `apt-daily.timer` / `apt-daily-upgrade.timer` (`apt-daily*`) en standaard systeemtimers (`systemd-tmpfiles-clean.timer`, `e2scrub_all.timer`, `fstrim.timer`).
- Geen onbekende of verdachte cron- of timer-entries gevonden.

## 2. World-writable & SUID — ALLEEN GERAPPORTEERD (geen chmod/chown)

Conform harde regel 2 zijn er **geen** chmod/chown/scripts uitgevoerd; uitsluitend gelezen
(scan exclusief /proc, /sys, /snap en sticky-bit mappen):

- **World-writable bestanden: 258, en zonder uitzondering `.lock`-bestanden**
  in tool-caches: /root/.hermes (114), /opt/chimera-hermes (110), /root/.cache (30),
  /tmp (3), /root/.local (1). Dit zijn normale lockfiles van uv/Hermes-processen;
  nobody-write op lockfiles in caches is verwacht gedrag en geen risico dat om
  actie vraagt. Ook niet buiten de caches gevonden.
- **SUID-binaries: 14** — volledig standaard Ubuntu-set: at, chfn, chsh, fusermount3,
  gpasswd, mount, newgrp, passwd, su, sudo, umount, dbus-daemon-launch-helper,
  ssh-keysign, polkit-agent-helper-1. Afwijkende/onzekere SUID-bestanden: **geen**.

## 3. Dubbele processen — oorzaak vastgesteld (read-only, niets gekilled)

| Poort | PID | Wat het is | Waarom dubbel (verklaard) |
|---|---|---|---|
| hermes **8642** | 43969 | hoofd-gateway, `HERMES_HOME=/root/.hermes` | Profiel-default van deze agent-omgeving, loopt onder `systemd --user` (ppid 1019) |
| hermes **18642** | 16748 | tweede gateway, `HERMES_HOME=/opt/chimera-hermes/dev/hermes_home` | Development-instantie van het chimera-project — andere HOME, dus onafhankelijk proces, terecht gescheiden |
| chimera-harness **8765** | 13131 (+daemon 13132) | `/opt/chimera-hermes/**prod**/venv` | PRODUCTIE-installatie, eigen venv en workspace |
| chimera-harness **18765** | 43533 (+daemon 43534) | `/opt/chimera-hermes/**dev**/venv` | DEVELOPMENT-installatie, eigen venv en workspace |

Conclusie: géén losgeslagen duplicaten. Het gaat om bewuste **prod/dev-splits**
(chimera-harness) plus een **hoofd-gateway naast een dev-gateway** (hermes met
verschillende HERMES_HOMEs). Alle vier poorten binden uitsluitend op
`127.0.0.1` en zijn dus onbereikbaar vanaf internet. Processen onaangetast gelaten.

## 4. Hardening Plan — bijgewerkt met de harde regels

Harde regels (bindend, van JwP):

1. **GEEN wijzigingen** aan `/etc/ssh/sshd_config`, `/etc/sudoers` of UFW —
   UFW is al actief met default deny + 22/80/443, SSH staat al op key-only, en er is
   bewust nog geen non-root sudo-gebruiker.   → Status: gerespecteerd; SSH/UFW/sudoers
   zijn **af** en worden hier niet meer als open punt genoemd.
2. **GEEN automatische chmod/chown** op world-writable files of SUID-binaries —
   uitsluitend read-only rapportage.   → Uitgevoerd, zie §2.
3. **Stap GCM-keyring vervalt** — headless VPS, geen desktop-keyring van toepassing.
4. **Wel uitvoeren**: `unattended-upgrades` + `fail2ban` actief met sshd-jail;
   read-only controle `/etc/cron.*`.   → Beide waren al geïnstalleerd én actief
   (active + enabled), sshd-jail staat aan; cron gecontroleerd, schoon. Zie §1.
5. **Dubbele processen read-only onderzoeken** zonder iets te killen.   → Verklaard
   als prod/dev-splits, zie §3.

### Actuele planningsstatus

| Stap | Actie | Status |
|---|---|---|
| 1 | Missing checks herhalen (ports, WW-list, SUID-list, systemd timers) | DONE 2026-11-28 (§1, §2) |
| 2 | SSH-hardening | DONE (was al key-only; NIET meer aanpassen — regel 1) |
| 3 | Firewall | DONE (UFW al actief; NIET meer wijzigen — regel 1) |
| 4 | unattended-upgrades + fail2ban (`jail.local` met `bantime=1h`, `findtime=10m`, `maxretry=3`, `sshd mode=aggressive`) | DONE 2026-11-28 (regel 4); periodiek meegenomen in Spoor B-rapportage |
| 5 | World-writable & SUID-audit | Rapport-only (regel 2); inventory in §2 |
| 6 | Sudoers-review | Read-only bekeken; enkel standaard root-regels; GEEN wijziging (regel 1) |
| 7 | GCM-keyring | **OVERGESLAGEN** (regel 3: headless VPS) |
| 8 | Intrusion detection (`auditd`) | DONE 2026-11-28 — service active + enabled met 10 geladen regels (§1) |
| 9 | Spoor B interne security-scanner (`apps/rea-studio/security/scan_wrapper.sh`) | DONE 2026-11-28 — read-only wrapper + pytest-suite (§5) |
| 10 | Off-host encrypted backup van kritieke configs | Open — zie §6 (wacht op akkoord) |
| 11 | Documentatie versiebeheer | Dit rapport is versiebeheerd in de repo |

## 5. Spoor B — Cyberagency-securityintegratie (`apps/rea-studio/security/scan_wrapper.sh`)

Ter uitvoering van Spoor B uit `docs/SECURITY_INTEGRATION_CYBERAGENCY.md` is de read-only
nightly scannerwrapper gebouwd in `apps/rea-studio/security/scan_wrapper.sh`:

- **Uitvoeringsmodi:**
  - `--output-dir <dir>` (default `reports/nightly`): schrijft atomair naar `<dir>/YYYY-MM-DD.json`.
  - `--domain <domain>` (default `studio.orionx.nl`) en `--nginx-conf <path>` (default `deploy/nginx/studio.orionx.nl.conf`).
  - `--offline` / `--dry-run`: draait volledig offline zonder netwerk-, Docker- of live host-calls (deterministisch testbaar in CI/pytest).
  - `--watchdog-summary`: print één compacte JSON-samenvattingsregel naar stdout, direct verwerkbaar door `deploy/ops/watchdog_template.py` en de `orionx_watchdog`-meldingketen.
- **Vier gestructureerde controles (`checks`):**
  1. `tls_cert`: controleert TLS-certificaatexpiratie (alert bij `< 14` dagen; schoon `skipped`/`not_live` bij offline modus of niet-actief certificaat).
  2. `nginx_headers`: controleert aanwezigheid van `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`, `Permissions-Policy`, `Content-Security-Policy` én `return 404` blokkade voor `/docs`, `/openapi.json` en `/redoc`.
  3. `container_cve`: controleert `trivy`/`docker`-beschikbaarheid en lokale image-status (degradeert schoon naar `skipped`/`not_live` indien offline of image nog niet gebouwd).
  4. `host_posture`: read-only statussamenvatting van `fail2ban-client`, `auditctl` en `ufw` (nooit muterend; netjes `skipped` in `--offline`).
- **JSON-schema (`schema_version: "1.0"`):** `schema_version`, `generated_at`, `domain`, `mode`, `overall_status` (`ok`/`warn`/`fail`), `checks`, `alerts`.

## 6. Voorgestelde vervolgstappen (wacht op akkoord)

De volgende verbeteringen zijn geïdentificeerd maar **bewust nog niet op de live VPS toegepast**;
ze wachten op expliciet akkoord van JwP:

1. **Nginx static-asset header inheritance:** Bij toekomstige `location`-blokken voor statische assets (waar een eigen `add_header Cache-Control ...` wordt gezet) verifiëren dat Nginx's `add_header`-overervingsgedrag de server-level securityheaders niet overschrijft (bijv. via gedeelde `include snippets/security-headers.conf;`).
2. **`/ws/telemetry` authenticatie:** Authenticatie/token-validatie afdwingen op het WebSocket-endpoint (`/ws/telemetry` onder `location ^~ /ws/`) voordat `studio.orionx.nl` publiek live gaat.
3. **`.env` bestandsrechten (`chmod 0600`):** Expliciete permissiecheck en `chmod 0600` op runtime `.env`-bestanden buiten de repo (`/root/orionx/runtime/*/`), zodat alleen `root`/service-eigenaar geheimen kan lezen.
4. **`journald` schijfruimte-cap:** Een bovengrens instellen via `/etc/systemd/journald.conf.d/size-cap.conf` (bijv. `SystemMaxUse=500M`) om schijfverzadiging door logpieken te voorkomen.
5. **Off-host encrypted backup:** Periodieke versleutelde backup van kritieke configuraties (`/etc/ssh`, `/etc/sudoers`, `/etc/ufw`, `/etc/fail2ban`, `/etc/audit`) naar een externe/off-host opslaglocatie na akkoord op doellocatie en sleutelbeheer.
6. **Kernel `send_redirects=0`:** Via `/etc/sysctl.d/99-orionx-hardening.conf` expliciet `net.ipv4.conf.all.send_redirects = 0` en `net.ipv4.conf.default.send_redirects = 0` activeren (niet-routing VPS).
7. **Geaccepteerde risico's (formeel vastleggen):**
   - Root-administratie via SSH key-only zonder aparte non-root sudo-gebruiker (conform harde regel 1).
   - ZeroTier-overlay (`9993/udp`) en `termux-bridge` op poort `8022` uitsluitend binnen de overlay.
   - De 258 `.lock`-bestanden in tool-caches (`/root/.hermes`, `/opt/chimera-hermes`, `/root/.cache`, `/tmp`, `/root/.local`) zoals gedocumenteerd in §2 (conform harde regel 2).

---
*Rapport bijgewerkt 2026-11-28. Geen credentials of tokens in dit document;
gevoelige waarden altijd [REDACTED].*
## 7. Uitgevoerde Vervolgstappen — Sprint 3 (2026-11-29)

Na expliciet akkoord van JwP zijn alle geplande vervolgstappen uit §6 uitgevoerd en geverifieerd zonder de 5 harde regels uit §4 te schenden (geen wijzigingen aan `sshd_config`, `sudoers`, UFW, `.lock`-rechten of lopende services):

1. **§6.1 Nginx shared security-headers snippet:** `deploy/nginx/snippets/rea-studio-security-headers.conf` aangemaakt en geïnstalleerd onder `/etc/nginx/snippets/rea-studio-security-headers.conf` (`nginx -t` groen).
2. **§6.2 `/ws/telemetry` JWT-authenticatie:** Geïmplementeerd in `apps/rea-studio/main.py` (`NODE-6`); ongeauthenticeerde verbindingen worden gesloten met WebSocket-code `1008` (`WS_1008_POLICY_VIOLATION`).
3. **§6.3 Runtime `.env` `0600`-audit:** `/root/orionx/runtime/rea-studio/.env` geverifieerd op `0600` én als geautomatiseerde read-only check (`runtime_env_perms`) toegevoegd aan `apps/rea-studio/security/scan_wrapper.sh`.
4. **§6.4 `journald` schijfruimte-cap:** Geverifieerd actief via `/etc/systemd/journald.conf.d/99-size-limit.conf` (`SystemMaxUse=200M`, `MaxRetentionSec=14day`).
5. **§6.5 Off-host AES-256 GPG configuratieback-up:** `deploy/ops/encrypted_config_backup.py` geïmplementeerd (exclusief SSH/TLS-privésleutels, met automatische round-trip decryptie-SHA-256-verificatie) en eerste versleutelde bundel (`37` bestanden, `roundtrip_verified: true`) via zero-deletion `rclone copy --update` geüpload naar `Gdrive:90_KLUIZEN_VERSLEUTELD/vps_config_backups/`.
6. **§6.6 Kernel `send_redirects=0`:** Geactiveerd via `/etc/sysctl.d/99-zz-orionx-hardening.conf` en live geverifieerd (`net.ipv4.conf.all.send_redirects = 0`, `net.ipv4.conf.default.send_redirects = 0`).
