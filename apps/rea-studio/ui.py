"""CSP-compliant, XSS-safe single-page Web UI for Chimera x REA Studio (NODE-6).

Design & compliance invariants:
- Zero external fonts, CDNs, or third-party scripts/trackers (strict self-hosted CSP).
- Zero innerHTML usage with dynamic/untrusted data (DOM API createElement/textContent only).
- Factual product copy & transparent PLAN_PRICES_CENTS pricing (no fabricated claims/reviews).
"""

from __future__ import annotations

import json

_VALID_VIEWS = frozenset({"app", "billing_success", "billing_cancel", "sandbox_checkout"})

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Chimera x REA Studio</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #192234;
      --border: #26324a;
      --text: #e6edf7;
      --muted: #93a4bf;
      --accent: #38bdf8;
      --accent-2: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
      --radius: 12px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: radial-gradient(circle at top right, #13213c 0%, var(--bg) 52%);
      color: var(--text);
      line-height: 1.5;
      min-height: 100vh;
    }
    a { color: var(--accent); text-decoration: none; }
    header {
      border-bottom: 1px solid var(--border);
      background: rgba(11, 15, 23, 0.9);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .nav {
      max-width: 1180px;
      margin: 0 auto;
      padding: 14px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      letter-spacing: 0.02em;
    }
    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--accent);
      box-shadow: 0 0 12px var(--accent);
    }
    .nav-status {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      font-size: 13px;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
      font-size: 12px;
      font-family: var(--mono);
    }
    .pill.ok { color: var(--accent-2); border-color: rgba(34, 197, 94, 0.4); }
    .pill.warn { color: var(--warn); border-color: rgba(245, 158, 11, 0.4); }
    main {
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 20px 64px;
      display: grid;
      gap: 20px;
    }
    .banner {
      padding: 14px 18px;
      border-radius: var(--radius);
      border: 1px solid var(--border);
      background: var(--surface-2);
      font-size: 14px;
      display: none;
    }
    .banner.visible { display: block; }
    .banner.success { border-color: rgba(34, 197, 94, 0.55); background: rgba(34, 197, 94, 0.12); color: #bbf7d0; }
    .banner.warn { border-color: rgba(245, 158, 11, 0.55); background: rgba(245, 158, 11, 0.12); color: #fde68a; }
    .banner.info { border-color: rgba(56, 189, 248, 0.55); background: rgba(56, 189, 248, 0.12); color: #bae6fd; }
    .hero {
      background: linear-gradient(135deg, rgba(25, 34, 52, 0.92), rgba(18, 24, 38, 0.95));
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 26px;
    }
    .hero h1 { margin: 0 0 8px; font-size: 26px; }
    .hero p { margin: 0 0 16px; color: var(--muted); max-width: 780px; }
    .caps {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 20px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px;
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 17px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .muted { color: var(--muted); font-size: 13px; }
    label {
      display: block;
      font-size: 12px;
      color: var(--muted);
      margin: 10px 0 4px;
    }
    input, select {
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 14px;
    }
    input:focus, select:focus {
      outline: 2px solid rgba(56, 189, 248, 0.45);
      border-color: var(--accent);
    }
    .btn-row {
      display: flex;
      gap: 10px;
      margin-top: 14px;
      flex-wrap: wrap;
    }
    button {
      cursor: pointer;
      padding: 9px 15px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      font-weight: 600;
      font-size: 13px;
    }
    button.primary {
      background: var(--accent);
      color: #06131f;
      border-color: var(--accent);
    }
    button.danger {
      border-color: rgba(239, 68, 68, 0.5);
      color: #fecaca;
    }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    .tabs {
      display: flex;
      gap: 6px;
      margin-bottom: 10px;
      flex-wrap: wrap;
    }
    .tab.active {
      background: var(--accent);
      color: #06131f;
      border-color: var(--accent);
    }
    .plans {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px;
      margin-top: 10px;
    }
    .plan-card {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 8px;
    }
    .plan-price {
      font-family: var(--mono);
      font-size: 18px;
      font-weight: 700;
      color: var(--accent);
    }
    .msg {
      margin-top: 10px;
      font-size: 13px;
      min-height: 20px;
      color: var(--muted);
    }
    .msg.err { color: #fca5a5; }
    .msg.ok { color: #86efac; }
    .export-list {
      display: grid;
      gap: 8px;
      margin-top: 12px;
      max-height: 240px;
      overflow-y: auto;
    }
    .export-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 12px;
      border-radius: 8px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      font-size: 13px;
    }
    pre {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      overflow-x: auto;
      max-height: 360px;
      font-family: var(--mono);
      font-size: 12px;
      color: #dbeafe;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .hidden { display: none !important; }
    footer {
      max-width: 1180px;
      margin: 0 auto;
      padding: 0 20px 28px;
      color: var(--muted);
      font-size: 12px;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }
  </style>
</head>
<body>
  <header>
    <div class="nav">
      <div class="brand">
        <span class="brand-dot"></span>
        <span>Chimera x REA Studio</span>
        <span class="pill">v1.0.0</span>
      </div>
      <div class="nav-status">
        <span id="health-pill" class="pill">API: checking</span>
        <span id="ws-pill" class="pill">Telemetry: signed out</span>
        <span id="tenant-pill" class="pill hidden"></span>
        <button id="logout-btn" class="danger hidden" type="button">Sign out</button>
      </div>
    </div>
  </header>

  <main>
    <div id="view-banner" class="banner" role="status"></div>

    <section class="hero">
      <h1>Deterministic Agent Environment &amp; Contract Export Studio</h1>
      <p>
        Inspect web targets and repositories to produce deterministic <strong>AGENTS.md</strong>,
        <strong>.cursorrules</strong>, <strong>OpenAPI 3.1</strong> contracts, Lazy MCP configurations,
        and SHA-256 Chimera verification evidence inside an isolated multi-tenant workspace.
      </p>
      <div class="caps">
        <span class="pill">AGENTS.md</span>
        <span class="pill">.cursorrules</span>
        <span class="pill">OpenAPI 3.1</span>
        <span class="pill">Lazy MCP Config</span>
        <span class="pill">SHA-256 Chimera Evidence</span>
        <span class="pill">SSRF-Hardened Pipeline</span>
      </div>
    </section>

    <section class="grid-2">
      <div class="card" id="auth-card">
        <h2>
          <span>Workspace Access</span>
          <span id="auth-mode-label" class="pill">Sign in or Register</span>
        </h2>
        <div class="tabs">
          <button id="tab-login" class="tab active" type="button">Sign in</button>
          <button id="tab-register" class="tab" type="button">Create workspace</button>
        </div>
        <form id="auth-form">
          <div id="workspace-field" class="hidden">
            <label for="workspace-input">Workspace name</label>
            <input id="workspace-input" type="text" placeholder="OrionX Engineering" autocomplete="organization" />
          </div>
          <label for="email-input">Work email</label>
          <input id="email-input" type="email" required placeholder="engineer@company.nl" autocomplete="email" />
          <label for="password-input">Password (minimum 8 characters)</label>
          <input id="password-input" type="password" required minlength="8" autocomplete="current-password" />
          <div class="btn-row">
            <button id="auth-submit" class="primary" type="submit">Sign in</button>
          </div>
        </form>
        <div id="auth-msg" class="msg" role="alert"></div>
      </div>

      <div class="card" id="billing-card">
        <h2>
          <span>Subscription &amp; Self-Serve Checkout</span>
          <span id="plan-pill" class="pill">Plan: guest</span>
        </h2>
        <p class="muted" id="billing-summary">
          Sign in to view tenant entitlements or start a Stripe Checkout session. Prices are enforced server-side in EUR.
        </p>
        <div class="plans" id="plans-grid"></div>
        <div id="billing-msg" class="msg" role="alert"></div>
      </div>
    </section>

    <section class="card" id="export-card">
      <h2>
        <span>Export Studio</span>
        <span class="pill">POST /api/exports</span>
      </h2>
      <p class="muted">
        Enter a public HTTPS target URL (e.g. <code>https://orionx.nl</code>) to generate verifiable agent artifacts scoped strictly to your tenant.
      </p>
      <form id="export-form">
        <label for="target-input">Target URL</label>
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

      <div id="export-viewer" class="hidden" style="margin-top: 16px;">
        <div class="tabs" id="artifact-tabs"></div>
        <div class="btn-row" style="margin-top: 0; margin-bottom: 10px;">
          <button id="download-artifact-btn" type="button">Download Active Artifact</button>
        </div>
        <pre id="artifact-pre"></pre>
      </div>
    </section>
  </main>

  <footer>
    <span>Chimera x REA Studio &mdash; OrionX AI Technologies</span>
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
          banner.textContent = "Stripe Checkout completed. Refreshing your workspace subscription entitlements.";
          banner.className = "banner visible success";
        } else if (INITIAL_VIEW === "billing_cancel") {
          banner.textContent = "Checkout was canceled. No charge was made; you can select a plan below whenever ready.";
          banner.className = "banner visible warn";
        } else if (INITIAL_VIEW === "sandbox_checkout") {
          banner.textContent = "Sandbox checkout preview active. In live production mode, checkout redirects directly to Stripe.";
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
          pill.className = "pill ok";
        } catch (err) {
          pill.textContent = "API: unreachable";
          pill.className = "pill warn";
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
        pill.className = "pill";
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
          pill.className = "pill warn";
          return;
        }
        telemetrySocket.addEventListener("message", function (ev) {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === "telemetry.connected") {
              pill.textContent = "Telemetry: live (" + (msg.tenant_id || "tenant") + ")";
              pill.className = "pill ok";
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
            pill.className = "pill warn";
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
          const title = document.createElement("strong");
          title.textContent = plan.name;
          const price = document.createElement("div");
          price.className = "plan-price";
          price.textContent = plan.price;
          const desc = document.createElement("div");
          desc.className = "muted";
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
          billingSummary.textContent = "Sign in to view tenant entitlements or start a Stripe Checkout session. Prices are enforced server-side in EUR.";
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
          planPill.className = sub.subscription_status === "active" ? "pill ok" : "pill";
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
            info.textContent = (item.target || "target") + " — " + (item.created_at || "");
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
