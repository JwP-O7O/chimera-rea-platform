"""CSP-compliant, XSS-safe Swiss Industrial Telemetry Web UI for Chimera x REA Studio (NODE-6 / NODE-11).

Design & compliance invariants (DESIGN.md):
- Swiss Industrial Telemetry aesthetic: obsidian surfaces, 1px architectural hairlines, 2px-4px radii.
- Zero external fonts, CDNs, or third-party scripts/trackers (strict self-hosted CSP).
- Zero innerHTML usage with dynamic/untrusted data (DOM API createElement/textContent only).
- Zero AI-slop clichés (no purple/indigo glows, no emoji icons; inline geometric SVG glyphs only).
- Brand attribution: OrionX AI (pre-KvK; zero fabricated KvK numbers, testimonials, or fake logos).
"""

from __future__ import annotations

import json

_VALID_VIEWS = frozenset({"app", "billing_success", "billing_cancel", "sandbox_checkout"})

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Chimera x REA Studio — OrionX AI</title>
  <style>
    :root {
      --bg-void: #07090e;
      --bg-panel: #0d111a;
      --bg-elevated: #141a26;
      --bg-code: #05070b;
      --line-subtle: #1c2434;
      --line-strong: #2c3952;
      --ink-primary: #edf2fa;
      --ink-secondary: #97a6bf;
      --ink-muted: #64748b;
      --signal-cyan: #06b6d4;
      --signal-cyan-hover: #22d3ee;
      --signal-ok: #10b981;
      --signal-amber: #f59e0b;
      --signal-err: #ef4444;
      --ease: cubic-bezier(0.22, 1, 0.36, 1);
      --radius: 3px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background-color: var(--bg-void);
      background-image:
        linear-gradient(to right, rgba(28, 36, 52, 0.28) 1px, transparent 1px),
        linear-gradient(to bottom, rgba(28, 36, 52, 0.28) 1px, transparent 1px);
      background-size: 48px 48px;
      color: var(--ink-primary);
      font-family: var(--sans);
      line-height: 1.5;
      min-height: 100vh;
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--signal-cyan); text-decoration: none; }
    a:hover { color: var(--signal-cyan-hover); text-decoration: underline; }
    .num { font-variant-numeric: tabular-nums; }

    header {
      border-bottom: 1px solid var(--line-subtle);
      background: rgba(7, 9, 14, 0.94);
      position: sticky;
      top: 0;
      z-index: 20;
    }
    .nav {
      max-width: 1240px;
      margin: 0 auto;
      padding: 12px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      font-weight: 700;
      font-size: 14px;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }
    .brand-mark {
      width: 24px;
      height: 24px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border: 1px solid var(--signal-cyan);
      background: rgba(6, 182, 212, 0.08);
      border-radius: var(--radius);
      color: var(--signal-cyan);
    }
    .nav-status {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .tag {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 8px;
      border-radius: var(--radius);
      background: var(--bg-panel);
      border: 1px solid var(--line-subtle);
      color: var(--ink-secondary);
      font-size: 11px;
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
      letter-spacing: 0.03em;
    }
    .tag.ok { color: var(--signal-ok); border-color: rgba(16, 185, 129, 0.45); background: rgba(16, 185, 129, 0.06); }
    .tag.warn { color: var(--signal-amber); border-color: rgba(245, 158, 11, 0.45); background: rgba(245, 158, 11, 0.06); }
    .tag.accent { color: var(--signal-cyan); border-color: rgba(6, 182, 212, 0.45); }

    main {
      max-width: 1240px;
      margin: 0 auto;
      padding: 28px 24px 72px;
      display: grid;
      gap: 20px;
    }

    .banner {
      padding: 12px 16px;
      border-radius: var(--radius);
      border: 1px solid var(--line-strong);
      border-left: 3px solid var(--signal-cyan);
      background: var(--bg-panel);
      font-size: 13px;
      font-family: var(--mono);
      display: none;
    }
    .banner.visible { display: block; }
    .banner.success { border-left-color: var(--signal-ok); color: #a7f3d0; }
    .banner.warn { border-left-color: var(--signal-amber); color: #fde68a; }
    .banner.info { border-left-color: var(--signal-cyan); color: #cffafe; }

    .hero {
      background: var(--bg-panel);
      border: 1px solid var(--line-subtle);
      border-radius: var(--radius);
      display: grid;
      grid-template-columns: minmax(0, 1.65fr) minmax(260px, 1fr);
      overflow: hidden;
    }
    @media (max-width: 860px) {
      .hero { grid-template-columns: 1fr; }
      .hero-spec { border-left: none !important; border-top: 1px solid var(--line-subtle); }
    }
    .hero-main {
      padding: 28px 30px;
    }
    .eyebrow {
      font-family: var(--mono);
      font-size: 11px;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--signal-cyan);
      margin-bottom: 10px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .hero h1 {
      margin: 0 0 12px;
      font-size: clamp(24px, 3vw, 32px);
      line-height: 1.18;
      letter-spacing: -0.025em;
      font-weight: 700;
    }
    .hero p {
      margin: 0 0 18px;
      color: var(--ink-secondary);
      font-size: 14px;
      max-width: 66ch;
    }
    .spec-tags {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .hero-spec {
      border-left: 1px solid var(--line-subtle);
      background: var(--bg-code);
      padding: 22px 24px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 12px;
      font-family: var(--mono);
      font-size: 12px;
    }
    .spec-row {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--line-subtle);
      gap: 12px;
    }
    .spec-row:last-child { border-bottom: none; padding-bottom: 0; }
    .spec-k { color: var(--ink-muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; }
    .spec-v { color: var(--ink-primary); font-variant-numeric: tabular-nums; text-align: right; }

    .workspace-grid {
      display: grid;
      grid-template-columns: minmax(300px, 0.92fr) minmax(360px, 1.38fr);
      gap: 20px;
    }
    @media (max-width: 920px) {
      .workspace-grid { grid-template-columns: 1fr; }
    }

    .panel {
      background: var(--bg-panel);
      border: 1px solid var(--line-subtle);
      border-radius: var(--radius);
      display: flex;
      flex-direction: column;
    }
    .panel-head {
      padding: 13px 20px;
      border-bottom: 1px solid var(--line-subtle);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      background: rgba(20, 26, 38, 0.55);
    }
    .panel-title {
      margin: 0;
      font-size: 12px;
      font-family: var(--mono);
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--ink-primary);
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .panel-idx { color: var(--signal-cyan); }
    .panel-body { padding: 20px; }

    .muted { color: var(--ink-secondary); font-size: 13px; margin-top: 0; }
    label {
      display: block;
      font-family: var(--mono);
      font-size: 11px;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--ink-secondary);
      margin: 12px 0 5px;
    }
    input, select {
      width: 100%;
      padding: 10px 12px;
      border-radius: var(--radius);
      border: 1px solid var(--line-strong);
      background: var(--bg-code);
      color: var(--ink-primary);
      font-family: var(--mono);
      font-size: 13px;
      transition: border-color 180ms var(--ease), box-shadow 180ms var(--ease);
    }
    input:focus, select:focus {
      outline: none;
      border-color: var(--signal-cyan);
      box-shadow: 0 0 0 2px rgba(6, 182, 212, 0.18);
    }

    .btn-row {
      display: flex;
      gap: 8px;
      margin-top: 14px;
      flex-wrap: wrap;
    }
    button {
      cursor: pointer;
      padding: 8px 14px;
      border-radius: var(--radius);
      border: 1px solid var(--line-strong);
      background: var(--bg-elevated);
      color: var(--ink-primary);
      font-family: var(--mono);
      font-weight: 600;
      font-size: 12px;
      letter-spacing: 0.04em;
      transition: border-color 160ms var(--ease), background-color 160ms var(--ease), color 160ms var(--ease), transform 160ms var(--ease);
    }
    button:hover:not(:disabled) {
      border-color: var(--signal-cyan);
      background: #1a2335;
    }
    button:active:not(:disabled) { transform: translateY(1px); }
    button.primary {
      background: var(--signal-cyan);
      color: #031318;
      border-color: var(--signal-cyan);
    }
    button.primary:hover:not(:disabled) {
      background: var(--signal-cyan-hover);
      border-color: var(--signal-cyan-hover);
    }
    button.danger {
      border-color: rgba(239, 68, 68, 0.55);
      color: #fecaca;
      background: rgba(239, 68, 68, 0.08);
    }
    button.danger:hover:not(:disabled) {
      border-color: var(--signal-err);
      background: rgba(239, 68, 68, 0.16);
    }
    button:disabled { opacity: 0.5; cursor: not-allowed; }

    .tabs {
      display: flex;
      gap: 6px;
      margin-bottom: 12px;
      flex-wrap: wrap;
    }
    .tab.active {
      background: var(--signal-cyan);
      color: #031318;
      border-color: var(--signal-cyan);
    }

    .plans {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
      gap: 10px;
      margin-top: 12px;
    }
    .plan-card {
      background: var(--bg-code);
      border: 1px solid var(--line-subtle);
      border-radius: var(--radius);
      padding: 14px 12px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 10px;
      transition: border-color 180ms var(--ease);
    }
    .plan-card:hover { border-color: var(--line-strong); }
    .plan-name {
      font-family: var(--mono);
      font-size: 11px;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--ink-secondary);
    }
    .plan-price {
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
      font-size: 20px;
      font-weight: 700;
      color: var(--ink-primary);
      margin: 4px 0;
    }
    .plan-desc { font-size: 12px; color: var(--ink-muted); line-height: 1.4; }

    .msg {
      margin-top: 10px;
      font-family: var(--mono);
      font-size: 12px;
      min-height: 18px;
      color: var(--ink-secondary);
    }
    .msg.err { color: #fca5a5; }
    .msg.ok { color: #6ee7b7; }

    .export-list {
      display: grid;
      gap: 6px;
      margin-top: 10px;
      max-height: 240px;
      overflow-y: auto;
    }
    .export-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 9px 12px;
      border-radius: var(--radius);
      background: var(--bg-code);
      border: 1px solid var(--line-subtle);
      font-family: var(--mono);
      font-size: 12px;
      font-variant-numeric: tabular-nums;
    }
    pre {
      background: var(--bg-code);
      border: 1px solid var(--line-subtle);
      border-radius: var(--radius);
      padding: 16px;
      overflow-x: auto;
      max-height: 400px;
      font-family: var(--mono);
      font-size: 12px;
      line-height: 1.55;
      color: #dbeafe;
      white-space: pre-wrap;
      word-break: break-word;
      margin: 0;
    }
    .hidden { display: none !important; }
    footer {
      max-width: 1240px;
      margin: 0 auto;
      padding: 18px 24px 32px;
      border-top: 1px solid var(--line-subtle);
      color: var(--ink-muted);
      font-family: var(--mono);
      font-size: 11px;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      letter-spacing: 0.04em;
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        transition-duration: 0.01ms !important;
        animation-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <header>
    <div class="nav">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
            <rect x="2" y="2" width="12" height="12" />
            <path d="M5 8h6M8 5v6" />
          </svg>
        </span>
        <span>Chimera x REA Studio</span>
        <span class="tag accent">ORIONX AI</span>
        <span class="tag num">v1.0.0</span>
      </div>
      <div class="nav-status">
        <span id="health-pill" class="tag">API: checking</span>
        <span id="ws-pill" class="tag">Telemetry: signed out</span>
        <span id="tenant-pill" class="tag hidden"></span>
        <button id="logout-btn" class="danger hidden" type="button">Sign out</button>
      </div>
    </div>
  </header>

  <main>
    <div id="view-banner" class="banner" role="status"></div>

    <section class="hero">
      <div class="hero-main">
        <div class="eyebrow">
          <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
            <polygon points="8,1 15,8 8,15 1,8" />
          </svg>
          <span>CHIMERA FRAMEWORK // CONTRACT &amp; AGENT ENVIRONMENT STUDIO</span>
        </div>
        <h1>Deterministic Agent Blueprints &amp; Verifiable API Contracts</h1>
        <p>
          Inspect live HTTPS targets and repositories through an SSRF-hardened pipeline to emit
          <strong>AGENTS.md</strong>, <strong>.cursorrules</strong>, <strong>OpenAPI 3.1</strong> schemas,
          Lazy MCP configs, and SHA-256 Chimera verification evidence inside an isolated multi-tenant workspace.
        </p>
        <div class="spec-tags">
          <span class="tag">AGENTS.md</span>
          <span class="tag">.cursorrules</span>
          <span class="tag">OpenAPI 3.1</span>
          <span class="tag">Lazy MCP (0 idle tokens)</span>
          <span class="tag">SHA-256 Chimera Evidence</span>
        </div>
      </div>
      <div class="hero-spec" aria-label="Runtime Specification">
        <div class="spec-row"><span class="spec-k">Framework</span><span class="spec-v">Chimera</span></div>
        <div class="spec-row"><span class="spec-k">Operator</span><span class="spec-v">OrionX AI</span></div>
        <div class="spec-row"><span class="spec-k">Auth</span><span class="spec-v">scrypt + HS256 JWT</span></div>
        <div class="spec-row"><span class="spec-k">Billing</span><span class="spec-v">Stripe Managed (EUR)</span></div>
        <div class="spec-row"><span class="spec-k">Telemetry</span><span class="spec-v">WSS / JWT-Gated</span></div>
      </div>
    </section>

    <section class="workspace-grid">
      <div class="panel" id="auth-card">
        <div class="panel-head">
          <h2 class="panel-title"><span class="panel-idx">01 //</span> Workspace Access</h2>
          <span id="auth-mode-label" class="tag">Bearer JWT</span>
        </div>
        <div class="panel-body">
          <div class="tabs">
            <button id="tab-login" class="tab active" type="button">Sign in</button>
            <button id="tab-register" class="tab" type="button">Create workspace</button>
          </div>
          <form id="auth-form">
            <div id="workspace-field" class="hidden">
              <label for="workspace-input">Workspace name</label>
              <input id="workspace-input" type="text" placeholder="OrionX AI Engineering" autocomplete="organization" />
            </div>
            <label for="email-input">Work email</label>
            <input id="email-input" type="email" required placeholder="engineer@company.nl" autocomplete="email" />
            <label for="password-input">Password (min 8 chars)</label>
            <input id="password-input" type="password" required minlength="8" autocomplete="current-password" />
            <div class="btn-row">
              <button id="auth-submit" class="primary" type="submit">Sign in</button>
            </div>
          </form>
          <div id="auth-msg" class="msg" role="alert"></div>
        </div>
      </div>

      <div class="panel" id="billing-card">
        <div class="panel-head">
          <h2 class="panel-title"><span class="panel-idx">02 //</span> Entitlements &amp; Checkout</h2>
          <span id="plan-pill" class="tag">Plan: guest</span>
        </div>
        <div class="panel-body">
          <p class="muted" id="billing-summary">
            Sign in to inspect tenant entitlements or launch a Stripe Checkout session. Prices are enforced server-side in integer EUR cents.
          </p>
          <div class="plans" id="plans-grid"></div>
          <div id="billing-msg" class="msg" role="alert"></div>
        </div>
      </div>
    </section>

    <section class="panel" id="export-card">
      <div class="panel-head">
        <h2 class="panel-title"><span class="panel-idx">03 //</span> Contract Export Engine</h2>
        <span class="tag">POST /api/exports</span>
      </div>
      <div class="panel-body">
        <p class="muted">
          Enter a public HTTPS target URL (e.g. <code>https://orionx.nl</code>) to run the SSRF-hardened inspection pipeline and persist verifiable artifacts scoped strictly to your tenant.
        </p>
        <form id="export-form">
          <label for="target-input">Target HTTPS URL</label>
          <input id="target-input" type="text" placeholder="https://orionx.nl" required />
          <div class="btn-row">
            <button id="export-submit" class="primary" type="submit">Run Export Pipeline</button>
            <button id="refresh-exports-btn" type="button">Refresh History</button>
          </div>
        </form>
        <div id="export-msg" class="msg" role="alert"></div>

        <div id="export-history-wrap" class="hidden">
          <label>Tenant Export History</label>
          <div id="export-list" class="export-list"></div>
        </div>

        <div id="export-viewer" class="hidden" style="margin-top: 18px;">
          <div class="tabs" id="artifact-tabs"></div>
          <div class="btn-row" style="margin-top: 0; margin-bottom: 10px;">
            <button id="download-artifact-btn" type="button">Download Active Artifact</button>
          </div>
          <pre id="artifact-pre"></pre>
        </div>
      </div>
    </section>
  </main>

  <footer>
    <span>CHIMERA x REA STUDIO // ORIONX AI</span>
    <span><a href="/">Studio Home</a> &middot; <a href="/health">Health JSON</a></span>
  </footer>

  <script>
    (function () {
      "use strict";

      const INITIAL_VIEW = __INITIAL_VIEW_JSON__;
      const TOKEN_KEY = "rea_studio_jwt";
      const PLANS = [
        { id: "starter", name: "Starter", price: "EUR 19", desc: "Solo workspace & contract exports" },
        { id: "pro", name: "Pro", price: "EUR 49", desc: "Continuous export & evidence verification" },
        { id: "team", name: "Team", price: "EUR 149", desc: "Multi-workflow engineering teams" },
        { id: "enterprise", name: "Enterprise", price: "EUR 499", desc: "High-volume governance & audits" }
      ];
      const ARTIFACT_KEYS = [
        { key: "agents_md", label: "AGENTS.md", filename: "AGENTS.md", isJson: false },
        { key: "cursorrules", label: ".cursorrules", filename: ".cursorrules", isJson: false },
        { key: "openapi", label: "OpenAPI 3.1", filename: "openapi.json", isJson: true },
        { key: "mcp_config", label: "MCP Config", filename: "mcp_config.json", isJson: true },
        { key: "evidence", label: "Chimera Evidence", filename: "evidence.json", isJson: true },
        { key: "gate", label: "Verification Gate", filename: "gate.json", isJson: true }
      ];

      let authMode = "login";
      let activeExport = null;
      let activeArtifactKey = "agents_md";
      let telemetrySocket = null;
      let pingTimer = null;

      const el = (id) => document.getElementById(id);

      function getToken() {
        try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch (_) { return ""; }
      }
      function setToken(tok) {
        try {
          if (tok) { sessionStorage.setItem(TOKEN_KEY, tok); }
          else { sessionStorage.removeItem(TOKEN_KEY); }
        } catch (_) {}
      }

      function setMsg(id, text, kind) {
        const node = el(id);
        node.textContent = text || "";
        node.className = "msg" + (kind ? " " + kind : "");
      }

      function showViewBanner() {
        const banner = el("view-banner");
        if (INITIAL_VIEW === "billing_success") {
          banner.textContent = "STRIPE CHECKOUT COMPLETE // Refreshing workspace subscription entitlements.";
          banner.className = "banner visible success";
        } else if (INITIAL_VIEW === "billing_cancel") {
          banner.textContent = "CHECKOUT CANCELED // No charge made. Select a plan below whenever ready.";
          banner.className = "banner visible warn";
        } else if (INITIAL_VIEW === "sandbox_checkout") {
          banner.textContent = "SANDBOX PREVIEW // Live mode redirects directly to checkout.stripe.com.";
          banner.className = "banner visible info";
        }
      }

      async function apiFetch(path, options) {
        const opts = Object.assign({ headers: {} }, options || {});
        const tok = getToken();
        if (tok) {
          opts.headers["Authorization"] = "Bearer " + tok;
        }
        if (opts.body && !opts.headers["Content-Type"]) {
          opts.headers["Content-Type"] = "application/json";
        }
        const res = await fetch(path, opts);
        let data = {};
        try { data = await res.json(); } catch (_) {}
        if (!res.ok) {
          throw new Error(data.detail || ("HTTP " + res.status));
        }
        return data;
      }

      async function checkHealth() {
        const pill = el("health-pill");
        try {
          const data = await apiFetch("/health");
          pill.textContent = "API: " + (data.status || "ok");
          pill.className = "tag ok";
        } catch (err) {
          pill.textContent = "API: unreachable";
          pill.className = "tag warn";
        }
      }

      function disconnectTelemetry() {
        if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
        if (telemetrySocket) {
          try { telemetrySocket.close(); } catch (_) {}
          telemetrySocket = null;
        }
        const pill = el("ws-pill");
        pill.textContent = "Telemetry: signed out";
        pill.className = "tag";
      }

      function connectTelemetry() {
        disconnectTelemetry();
        const tok = getToken();
        if (!tok) { return; }
        const pill = el("ws-pill");
        pill.textContent = "Telemetry: connecting";
        const proto = window.location.protocol === "https:" ? "wss://" : "ws://";
        const wsUrl = proto + window.location.host + "/ws/telemetry?token=" + encodeURIComponent(tok);
        try {
          telemetrySocket = new WebSocket(wsUrl);
        } catch (_) {
          pill.textContent = "Telemetry: unavailable";
          pill.className = "tag warn";
          return;
        }
        telemetrySocket.addEventListener("message", function (ev) {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === "telemetry.connected") {
              pill.textContent = "Telemetry: live (" + (msg.tenant_id || "tenant") + ")";
              pill.className = "tag ok";
            }
          } catch (_) {}
        });
        telemetrySocket.addEventListener("open", function () {
          pingTimer = setInterval(function () {
            if (telemetrySocket && telemetrySocket.readyState === WebSocket.OPEN) {
              telemetrySocket.send(JSON.stringify({ type: "ping" }));
            }
          }, 25000);
        });
        telemetrySocket.addEventListener("close", function () {
          if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
          if (getToken()) {
            pill.textContent = "Telemetry: closed";
            pill.className = "tag warn";
          }
        });
      }

      function renderPlans() {
        const grid = el("plans-grid");
        grid.textContent = "";
        PLANS.forEach(function (plan) {
          const card = document.createElement("div");
          card.className = "plan-card";

          const top = document.createElement("div");
          const title = document.createElement("div");
          title.className = "plan-name";
          title.textContent = plan.name;
          const price = document.createElement("div");
          price.className = "plan-price num";
          price.textContent = plan.price;
          const desc = document.createElement("div");
          desc.className = "plan-desc";
          desc.textContent = plan.desc;
          top.appendChild(title);
          top.appendChild(price);
          top.appendChild(desc);

          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "primary";
          btn.textContent = "Checkout " + plan.name;
          btn.addEventListener("click", function () { startCheckout(plan.id); });

          card.appendChild(top);
          card.appendChild(btn);
          grid.appendChild(card);
        });
      }

      async function startCheckout(planId) {
        if (!getToken()) {
          setMsg("billing-msg", "Sign in or create a workspace first to launch checkout.", "err");
          return;
        }
        setMsg("billing-msg", "Creating Stripe checkout session for " + planId + "...", "");
        try {
          const res = await apiFetch("/api/billing/checkout", {
            method: "POST",
            body: JSON.stringify({
              plan: planId,
              currency: "eur",
              success_url: window.location.origin + "/billing/success",
              cancel_url: window.location.origin + "/billing/cancel"
            })
          });
          const targetUrl = res.checkout_url || res.url || "";
          if (targetUrl.startsWith("https://") || targetUrl.startsWith("http://127.0.0.1")) {
            setMsg("billing-msg", "Redirecting to Stripe Checkout (" + (res.mode || "live") + ")...", "ok");
            window.location.assign(targetUrl);
          } else {
            setMsg("billing-msg", "Checkout session created (" + (res.session_id || "ok") + ").", "ok");
          }
        } catch (err) {
          setMsg("billing-msg", "Checkout error: " + err.message, "err");
        }
      }

      async function loadWorkspaceState() {
        const tok = getToken();
        const tenantPill = el("tenant-pill");
        const logoutBtn = el("logout-btn");
        const planPill = el("plan-pill");
        const billingSummary = el("billing-summary");
        if (!tok) {
          tenantPill.classList.add("hidden");
          logoutBtn.classList.add("hidden");
          planPill.textContent = "Plan: guest";
          planPill.className = "tag";
          billingSummary.textContent = "Sign in to inspect tenant entitlements or launch a Stripe Checkout session. Prices are enforced server-side in integer EUR cents.";
          el("export-history-wrap").classList.add("hidden");
          disconnectTelemetry();
          return;
        }
        try {
          const me = await apiFetch("/api/auth/me");
          const sub = await apiFetch("/api/billing/subscription");
          tenantPill.textContent = (me.tenant_name || "Workspace") + " (" + (me.email || "") + ")";
          tenantPill.classList.remove("hidden");
          logoutBtn.classList.remove("hidden");
          planPill.textContent = "Plan: " + (sub.plan || "free") + " [" + (sub.subscription_status || "inactive") + "]";
          planPill.className = sub.subscription_status === "active" ? "tag ok" : "tag";
          billingSummary.textContent = "Tenant " + (sub.tenant_id || "") + " — entitlement status: " + (sub.entitlement_status || "inactive") + ".";
          connectTelemetry();
          await refreshExports();
        } catch (err) {
          setToken("");
          disconnectTelemetry();
          setMsg("auth-msg", "Session expired. Please sign in again.", "err");
        }
      }

      function renderArtifactTabs() {
        const container = el("artifact-tabs");
        container.textContent = "";
        ARTIFACT_KEYS.forEach(function (spec) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "tab" + (activeArtifactKey === spec.key ? " active" : "");
          btn.textContent = spec.label;
          btn.addEventListener("click", function () {
            activeArtifactKey = spec.key;
            renderArtifactTabs();
            renderArtifactContent();
          });
          container.appendChild(btn);
        });
      }

      function getActiveArtifactText() {
        if (!activeExport) { return ""; }
        const spec = ARTIFACT_KEYS.find(function (s) { return s.key === activeArtifactKey; }) || ARTIFACT_KEYS[0];
        const val = activeExport[spec.key];
        if (val === undefined || val === null) { return ""; }
        return typeof val === "string" ? val : JSON.stringify(val, null, 2);
      }

      function renderArtifactContent() {
        if (!activeExport) { return; }
        el("export-viewer").classList.remove("hidden");
        el("artifact-pre").textContent = getActiveArtifactText();
      }

      function showExportRecord(rec) {
        activeExport = rec;
        renderArtifactTabs();
        renderArtifactContent();
      }

      async function refreshExports() {
        if (!getToken()) { return; }
        try {
          const data = await apiFetch("/api/exports");
          const items = Array.isArray(data.items) ? data.items : [];
          const list = el("export-list");
          list.textContent = "";
          el("export-history-wrap").classList.toggle("hidden", items.length === 0);
          items.forEach(function (item) {
            const row = document.createElement("div");
            row.className = "export-item";
            const info = document.createElement("span");
            info.textContent = (item.target || "target") + " // " + (item.created_at || "");
            const btn = document.createElement("button");
            btn.type = "button";
            btn.textContent = "Inspect";
            btn.addEventListener("click", async function () {
              try {
                const detail = await apiFetch("/api/exports/" + encodeURIComponent(item.export_id || item.id));
                showExportRecord(detail);
              } catch (err) {
                setMsg("export-msg", "Failed to load export: " + err.message, "err");
              }
            });
            row.appendChild(info);
            row.appendChild(btn);
            list.appendChild(row);
          });
        } catch (err) {
          setMsg("export-msg", "Could not load exports: " + err.message, "err");
        }
      }

      el("tab-login").addEventListener("click", function () {
        authMode = "login";
        el("tab-login").classList.add("active");
        el("tab-register").classList.remove("active");
        el("workspace-field").classList.add("hidden");
        el("auth-submit").textContent = "Sign in";
        setMsg("auth-msg", "", "");
      });

      el("tab-register").addEventListener("click", function () {
        authMode = "register";
        el("tab-register").classList.add("active");
        el("tab-login").classList.remove("active");
        el("workspace-field").classList.remove("hidden");
        el("auth-submit").textContent = "Create workspace";
        setMsg("auth-msg", "", "");
      });

      el("auth-form").addEventListener("submit", async function (ev) {
        ev.preventDefault();
        const email = el("email-input").value.trim();
        const password = el("password-input").value;
        const workspace = el("workspace-input").value.trim();
        const endpoint = authMode === "register" ? "/api/auth/register" : "/api/auth/login";
        const body = authMode === "register"
          ? { email: email, password: password, workspace_name: workspace || "Workspace" }
          : { email: email, password: password };
        setMsg("auth-msg", "Authenticating...", "");
        try {
          const data = await apiFetch(endpoint, { method: "POST", body: JSON.stringify(body) });
          setToken(data.token || data.access_token || "");
          setMsg("auth-msg", "Signed in to " + (data.tenant_name || "workspace") + ".", "ok");
          el("password-input").value = "";
          await loadWorkspaceState();
        } catch (err) {
          setMsg("auth-msg", err.message, "err");
        }
      });

      el("logout-btn").addEventListener("click", function () {
        setToken("");
        activeExport = null;
        el("export-viewer").classList.add("hidden");
        setMsg("auth-msg", "Signed out.", "");
        loadWorkspaceState();
      });

      el("export-form").addEventListener("submit", async function (ev) {
        ev.preventDefault();
        if (!getToken()) {
          setMsg("export-msg", "Sign in first to run tenant-scoped exports.", "err");
          return;
        }
        const target = el("target-input").value.trim();
        if (!target) { return; }
        setMsg("export-msg", "Running SSRF-hardened export pipeline...", "");
        try {
          const rec = await apiFetch("/api/exports", {
            method: "POST",
            body: JSON.stringify({ target: target })
          });
          setMsg("export-msg", "Export completed (" + (rec.export_id || rec.id || "ok") + ").", "ok");
          showExportRecord(rec);
          await refreshExports();
        } catch (err) {
          setMsg("export-msg", "Export failed: " + err.message, "err");
        }
      });

      el("refresh-exports-btn").addEventListener("click", refreshExports);

      el("download-artifact-btn").addEventListener("click", function () {
        if (!activeExport) { return; }
        const spec = ARTIFACT_KEYS.find(function (s) { return s.key === activeArtifactKey; }) || ARTIFACT_KEYS[0];
        const blob = new Blob([getActiveArtifactText()], { type: spec.isJson ? "application/json" : "text/plain" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.setAttribute("href", url);
        a.setAttribute("download", spec.filename);
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      });

      showViewBanner();
      renderPlans();
      checkHealth();
      loadWorkspaceState();
    })();
  </script>
</body>
</html>
"""


def render_studio_html(view: str = "app") -> str:
    """Render the self-contained Chimera x REA Studio HTML5 UI for the requested view."""
    safe_view = view if view in _VALID_VIEWS else "app"
    return _HTML_TEMPLATE.replace("__INITIAL_VIEW_JSON__", json.dumps(safe_view))
