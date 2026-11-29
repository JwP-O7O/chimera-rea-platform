# Chimera Signature Design System — OrionX AI (`DESIGN.md`)

> **Scope:** Single-project visual specification for the **Chimera** framework and **Chimera × REA Studio** (`https://studio.orionx.nl`), built by **OrionX AI**.
> **Status:** Active (`v1.1.0`) — Enforced for all web interfaces, dashboards, exports, and visual artifacts inside `chimera-rea-platform`.

---

## 1. Brand & Legal Identity Guardrails

- **Company Name:** `OrionX AI`
- **Framework & Product Name:** `Chimera` / `Chimera × REA Studio`
- **Registration Status (Pre-KvK Hard Rule):** `OrionX AI` does **not** yet have a Dutch KvK registration. Agents and templates MUST NEVER fabricate, guess, or render placeholder KvK numbers, BTW/VAT numbers, fake client logos, synthetic testimonials, or unverified certification claims.
- **Voice & Tone:** Precision engineering, transparent, concrete, verifiable. Zero hype buzzwords (`revolutionair`, `gamechanger`, `10x`, `laatste kans`).

---

## 2. Aesthetic Anchor: Swiss Industrial Telemetry

Chimera interfaces reject soft, generic "AI SaaS" templates. Every screen is designed like a precision laboratory instrument blended with Swiss editorial typography:

- **Architectural Surfaces (Obsidian & Graphite):**
  - `--bg-void`: `#07090E` (primary canvas)
  - `--bg-panel`: `#0D111A` (primary panel surface)
  - `--bg-elevated`: `#141A26` (interactive / secondary field surface)
  - `--bg-code`: `#05070B` (terminal & artifact inspector well)
- **Structural Grid Hairlines:**
  - `--line-subtle`: `#1C2434` (1px architectural borders)
  - `--line-strong`: `#2C3952` (focused / active dividers)
- **Typography & Ink Hierarchy:**
  - `--ink-primary`: `#EDF2FA` (high-contrast primary text, WCAG AAA on `#07090E`)
  - `--ink-secondary`: `#97A6BF` (technical descriptors & labels)
  - `--ink-muted`: `#64748B` (indices, metadata, section coordinates)
- **Functional Signal Accents (Never Decorative Glow Blobs):**
  - `--signal-cyan`: `#06B6D4` (primary interactive action & live focus)
  - `--signal-cyan-hover`: `#22D3EE`
  - `--signal-ok`: `#10B981` (verified healthy / passed gate)
  - `--signal-amber`: `#F59E0B` (caution / sandbox / cancel state)
  - `--signal-err`: `#EF4444` (hard failure / sign-out / rejection)

---

## 3. Anti-AI-Slop Blacklist (Strictly Prohibited)

Every pull request or UI artifact inside Chimera is rejected if it introduces any of the following LLM clichés:
1. **No Purple/Indigo AI Glows:** Never use `#6366f1`, `#8b5cf6`, purple-to-pink hero gradients, or giant blurred background orbs.
2. **No Generic Bubbly SaaS Cards:** Avoid oversized `border-radius: 16px+` floating cards with drop shadows; use crisp `2px`–`4px` architectural radii and `1px` structural hairlines.
3. **No Emoji as UI Icons:** Never use Unicode emojis inside buttons, headers, status pills, or feature rows. Use crisp inline geometric `<svg>` glyphs (`stroke-width="1.5"`, `fill="none"`).
4. **No Generic 3-Column Feature Boilerplate:** Use asymmetric editorial grids, numbered specification indices (`01 //`, `02 //`, `03 //`), and live functional instrumentation.
5. **No External CDN / Font Leakage Under Strict CSP:** Never inject unapproved third-party fonts or script CDNs (`fonts.googleapis.com`, `unpkg.com`, `cdn.jsdelivr.net`). Rely on tuned system UI & monospace stacks with strict `font-variant-numeric: tabular-nums`.
6. **No `innerHTML` Sinks:** All dynamic UI rendering MUST use DOM APIs (`document.createElement`, `textContent`).

---

## 4. Typography, Tabular Metrics & Motion Physics

- **Display & UI Stack:** `ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif` with tight display tracking (`-0.025em`) and uppercase tracked micro-labels (`0.1em`, `11px`).
- **Telemetry & Code Stack:** `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace`.
- **Tabular Alignment:** Every price (`EUR 19`, `EUR 49`, `EUR 149`, `EUR 499`), tenant ID, export ID, and live status badge uses `font-variant-numeric: tabular-nums`.
- **Tactile Motion Physics (Emil Kowalski / GSAP Standard):**
  - Easing curve: `cubic-bezier(0.22, 1, 0.36, 1)` (fast response, smooth deceleration, zero bouncy overshoot).
  - Micro-interaction duration: `160ms`–`220ms` (`border-color`, `background-color`, `transform`).
  - Always include `@media (prefers-reduced-motion: reduce)` disabling non-essential transitions and animations.
