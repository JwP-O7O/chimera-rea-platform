# Roadmap — REA-STUDIO-MVP

Opbouw: elk werkitem is een DAG-node op het workboard (`.workboard/rea-studio-mvp`),
gedragen door de vier rollen uit `config/roles/`. maker-checker: QA-Reviewer
valideert elke Builder-levering vóór een node op DONE gaat.

## Sprint 1 (kernflow)

- **NODE-1-AUDIT** (architect, CRITICAL, RESEARCH)
  Audit van de huidige REA Studio-codebasis en welke v1-kernflowonderdelen
  ontbreken. Artifact: `docs/REA_STUDIO_V1_AUDIT.md`.
- **NODE-2-VPS-DEPLOY** (builder, HIGH, EXECUTION, depends: NODE-1)
  Productiedeployment: Docker + reverse proxy op de VPS. Artifact: `deploy/docker-compose.yml`.
- **NODE-3-EXPORT-TESTS** (builder, HIGH, VERIFY, depends: NODE-1)
  Exportpipeline (AGENTS.md / .cursorrules / OpenAPI) + geautomatiseerde tests.
  Artifact: `tests/test_rea_studio_exports.py`.
- **NODE-4-AUTH-STRIPE** (builder, HIGH, EXECUTION, depends: NODE-2+3)
  Stripe self-serve checkout + basis-user-auth. Artifact: `apps/rea-studio/billing_auth.py`.

## Gedisciplineerde startprocedure

Voordat een agent NODE-1-AUDIT claimt, rapporteert deze eerst de DAG-structuur
en eventuele conflicten (dubbele IDs, dependency-loops, unlockbaren), zodat het
board deterministic start.

## Definitie van done (spoor A)

REA Studio draait op de VPS achter een reverse proxy, is exporteerbaar als AGENTS.md /
.cursorrules / OpenAPI, heeft automatische tests en een werkende
self-serve-checkout. Alles daarna wordt pas gebouwd als de kernflow het levert.
