# Security Audit Report & Hardening Plan

Status: **geverifieerd op de live VPS, 2026-11-28** ( Alles hieronder is direct
gecontroleerd op dit systeem, niet aangenomen. )

## 1. Geverifieerde Serverstatus

| Onderdeel | Status (geverifieerd) |
|---|---|
| OS / Kernel | Ubuntu 24.04.5 LTS, kernel 6.8.0-151-generic, hostname `empire-command-center`, administratie als `root` |
| Firewall (UFW) | **Actief**, default deny (incoming), allow (outgoing), deny (routed); alleen 22/tcp, 80/tcp, 443/tcp open (v4+v6) |
| SSH | `PasswordAuthentication no`, `PermitRootLogin prohibit-password`, `PubkeyAuthentication yes` → **key-only**, geen wachtwoordlogins |
| fail2ban | 1.0.2-3ubuntu0.1 geïnstalleerd, service **active + enabled**; jail `sshd` enabled (backend systemd, banaction nftables) |
| unattended-upgrades | 2.9.1 geïnstalleerd, service **active + enabled**; `20auto-upgrades`: Update-Package-Lists "1", Unattended-Upgrade "1" |
| Root-crontab | Afwezig ("no crontab for root") |
| System-wide cron | Enkel standaardpakket-entries (zie §2) |
| Listening-ports (apps) | Uitsluitend loopback: hermes 8642+18642, chimera-harness 8765+18765, rechtreeks bereikbaar via host |

### fail2ban-client status sshd (2026-11-28)
- Currently failed: 2 — Total failed: 891
- Currently banned: 0 — Total banned: 20
- Conclusie: jail werkt, heeft in het verleden al 20 bans uitgevoerd, momenteel rustig.

### /etc/cron.* controle (read-only, 2026-11-28)
- `/etc/cron.d/`: `certbot`, `e2scrub_all`, `sysstat` (+ .placeholder) — alle drie eigendom van pakketten (certbot/e2fsprogs/sysstat), inhoud conventioneel.
- `/etc/cron.daily/`: `apport`, `apt-compat`, `dpkg`, `logrotate`, `man-db`, `sysstat` — alle standaard Ubuntu-scripts.
- `/etc/cron.hourly/`: leeg. `/etc/cron.weekly/`: alleen `man-db`.
- Geen onbekende of verdachte entries gevonden.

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
| 1 | Missing checks herhalen (ports, WW-list, SUID-list) | DONE 2026-11-28 (§1, §2) |
| 2 | SSH-hardening | DONE (was al key-only; NIET meer aanpassen — regel 1) |
| 3 | Firewall | DONE (UFW al actief; NIET meer wijzigen — regel 1) |
| 4 | unattended-upgrades + fail2ban | DONE / al actief (regel 4); periodiek `fail2ban-client status sshd` en `systemctl status unattended-upgrades` napluizen |
| 5 | World-writable & SUID-audit | Rapport-only (regel 2); inventory in §2 |
| 6 | Sudoers-review | Read-only bekeken; enkel standaard root-regels; GEEN wijziging (regel 1) |
| 7 | GCM-keyring | **OVERGESLAGEN** (regel 3: headless VPS) |
| 8 | Intrusion detection (auditd) | Optioneel/open — alleen op expliciet verzoek installeren |
| 9 | Encrypted backup van kritieke configs (/etc/ssh, /etc/sudoers, /etc/ufw) | Open — wachten op akkoord schrijflocatie |
| 10 | Documentatie versiebeheer | Dit rapport is versiebeheerd in de repo |

## 5. Open punten (nog niet uitgevoerd, wachten op beslissing)

- (optioneel) `auditd` installeren en basisregels zetten.
- (optioneel) encrypted backup-job van bovenstaande configs.
- Periodieke samenvatting van `fail2ban-client status sshd` meesturen in de
  nightly-watchdog (koppelt aan docs/SECURITY_INTEGRATION_CYBERAGENCY.md).

---
*Rapport gegenereerd 2026-11-28. Geen credentials of tokens in dit document;
gevoelige waarden altijd [REDACTED].*
