Je opereert in TEAMWORK-auditmodus (rol: resource-auditor) voor project chimera-rea-platform (/root/orionx/projects/chimera-rea-platform, lees de README.md kort als orientatie).

OPDRACHT: Voer een grondige, LEES-ONLY inventarisatie uit van bruikbare hulpmiddelen (herbruikbare code, tools, skills, MCP-servers, templates, datasets, drivers, licenses) op drie domeinen, en identificeer wat direct bruikbaar is voor REA Studio (SaaS-builder met agentrolien en DAG-werkbord):

1. SERVER (deze VPS): doorzoek gestructureerd /root/empire, /root/orionx, /root/content-agency, /root/.hermes (skills/plugins/cron), /opt, /srv en draaiende services (systemctl list-units --type=service --state=running, ss -tlnp). Negeer grote binary/log/data dirs (voer geen volle find-scans uit op /proc, /sys, /var/lib/docker).
2. LOKALE OPSLAG: dezelfde VPS-bestandssystemen buiten bovengenoemde paden (df -h, grootste bruikbare mappen onder /home,/data,/media indien aanwezig) plus bestandsformaten (pdf, csv, md, ipynb, zip) die hergebruikt kunnen worden.
3. GOOGLE DRIVE: gebruik rclone (remote: Gdrive:, zie ~/.config/rclone/rclone.conf). Maak eerst een mapoverzicht op hoofdniveau (rclone lsd Gdrive: --max-depth 1), identificeer relevante mappen voor code/docs/assets en noteer hun namen en ondekkingswaarde; RAK NIET heel de drive recursief door — selectief indien nuttig (max 2 niveaus diep).

BELEID: maak geen bestanden buiten /root/.hermes/cache/scratch en het rapport-bestand; wijzig niets; roep GEEN externe APIs aan behalve read-only rclone gegen Gdrive.

OUTPUT (exact dit formaat, Markdown, max ~400 regels) naar het einde als je antwoord, en tegelijk opgeslagen in /root/orionx/projects/chimera-rea-platform/docs/AUDIT_RESOURCES_SERVER_DRIVE.md:

# RESOURCE-AUDIT — SERVER / LOKALE OPSLAG / GOOGLE DRIVE
## Samenvatting (5 regels)
## Domein 1: Server — tabel: Pad/Bron | Wat | Waarom bruikbaar | Actie建议 (integreren/ignoreren/licentiecheck)
## Domein 2: Lokale opslag — zelfde tabelformaat
## Domein 3: Google Drive — zelfde tabelformaat
## Top-10 snel op te pakken integraties (rangschikking met verwachte impact voor REA Studio)
## Risico's & aandachtspunten (sec/lir/privacy bij hergebruik)
