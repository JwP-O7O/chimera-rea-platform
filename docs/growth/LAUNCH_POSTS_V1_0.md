# REA Studio v1.0.0 — Launch Posts (NL & EN, Ready for Review)

> **Editorial Standard:** Technical, concrete, verifiable claims only. Zero hype buzzwords, zero fabricated testimonials, zero unverified certifications.

---

## 1. LinkedIn Post (Nederlands — Engineering & MKB-Tech Doelgroep)

**Titel:** Chimera × REA Studio v1.0 draait live op `studio.orionx.nl`

Vandaag hebben we **Chimera × REA Studio v1.0** live gezet op `https://studio.orionx.nl`.

Veel engineering-teams gebruiken inmiddels AI-coding-agents, maar missen een consistente, verifieerbare manier om bestaande webapplicaties en API-contracten om te zetten naar gestructureerde agent-context zonder handmatig knip- en plakwerk.

Wat v1.0 concreet levert:
- **Deterministische exportpipeline:** Geef een publieke HTTPS-URL op en genereer direct vijf gekoppelde artefacten: `AGENTS.md`, `.cursorrules`, een OpenAPI 3.1-contract, een Lazy-MCP-configuratie (`0` idle schema-tokens) en een Chimera-verificatierapport.
- **Multi-tenant werkruimte:** Gescheiden klantdata met salted `scrypt`-wachtwoordhashing, HS256-JWT-sessies en JWT-geauthenticeerde WebSocket-telemetrie (`/ws/telemetry`).
- **Transparante self-serve checkout:** Vier vaste EUR-pakketten (Starter €19, Pro €49, Team €149, Enterprise €499) via Stripe Checkout met server-side prijsafdwinging en cryptografische `Stripe-Signature` HMAC-SHA256 webhook-verificatie.
- **Dagelijkse zelf-attestatie:** De productie-omgeving controleert zichzelf elke nacht automatisch op TLS-geldigheid, Nginx-securityheaders, `/docs`-blokkade, host-posture (`ufw`, `fail2ban`, `auditd`) en `0600`-rechten op runtime-`.env`-bestanden.

Zelf testen kan direct via `https://studio.orionx.nl`. Feedback van engineers en architecten is welkom.

---

## 2. Technical Announcement (English — Developer / Architecture Community)

**Title:** Shipping Chimera × REA Studio v1.0: Deterministic `AGENTS.md`, `.cursorrules`, OpenAPI 3.1 & Lazy-MCP Exports

We have deployed **Chimera × REA Studio v1.0** live at `https://studio.orionx.nl`.

Instead of relying on ad-hoc prompts to onboard coding agents onto an existing web service or codebase, REA Studio runs an SSRF-hardened inspection pipeline and emits deterministic, downloadable workspace artifacts:
- `AGENTS.md` and `.cursorrules` grounded in observed routes and metadata
- OpenAPI 3.1 JSON contract extraction
- Lazy-MCP configuration (`lazy: true`) to avoid loading unused tool schemas into agent context
- Chimera verification gate & evidence payloads per export run

### Security & Operations Built Into v1.0
- **Tenant Isolation:** Salted `scrypt` password hashing, HS256 JWT bearer authentication (HTTP Basic Auth rejected `401`), and JWT-gated `/ws/telemetry` (`1008` policy close on unauthorized clients).
- **Billing Integrity:** Server-side integer-cent pricing via Stripe Managed Payments with fail-closed live checkout and replay-protected HMAC-SHA256 webhook verification.
- **Continuous Verification:** Every release is verified by `174+` unit/integration tests and a `98`-case 4-tier E2E suite, backed in production by a 5-minute health watchdog and nightly Spoor B security attestation reports.

Explore the live workspace at `https://studio.orionx.nl` or follow the step-by-step walkthrough in `docs/DEMO_PLAYBOOK_REA_STUDIO.md`.
