(() => {
  "use strict";

  // =========================================================================
  // Application State
  // =========================================================================
  const state = {
    token: sessionStorage.getItem("keyward_admin_token") || "",
    connected: false,
    principal: null, // { actor_id, auth_method, is_super_admin, scoped_org_id, roles, scopes }
    activeTab: "overview",
    activeOrgId: "",
    activeProjectId: "",
    orgs: [],
    projects: [],
    users: [],
    userRoles: {}, // { [userId]: Role[] }
    roles: [],
    permissions: [],
    rolePermissions: {}, // { [roleId]: Permission[] }
    groups: [],
    groupDetails: {}, // { [groupId]: { members: User[], roles: Role[] } }
    orgPolicy: null,
    domains: [],
    webhooks: [],
    outbox: [],
    idps: [],
    scimTokens: [],
    ldapDirs: [],
    samlSps: [],
    samlIdps: [],
    agents: [],
    delegations: [],
    clients: [],
    hooks: [],
    auditItems: [],
    auditTotal: 0,
    auditOffset: 0,
    auditLimit: 25,
    auditCategory: "all",
    userFilterStatus: "all",
    userSearchQuery: "",
    clientSearchQuery: "",
    agentSearchQuery: "",
    telemetryTab: "readyz",
    telemetry: {
      readyz: null,
      jwks: null,
      discovery: null,
      mcp: null,
      metrics: null,
      readyzLatencyMs: null,
    },
    lastCreatedSecret: "",
    lastCreatedAgentSecret: "",
    cmdSelectedIdx: 0,
    cmdFiltered: [],
  };

  const TAB_TITLES = {
    overview: "Overview",
    orgs: "Orgs & Projects",
    users: "Users",
    roles: "Roles & RBAC",
    clients: "OAuth 2.1 Clients",
    agents: "AI Agents & MCP",
    audit: "Audit Logs",
    hooks: "Wasm Hooks",
    policies: "Policies & Domains",
    webhooks: "Webhooks & Outbox",
    federation: "SSO & SCIM 2.0",
    enterprise: "LDAP & SAML 2.0",
  };

  // =========================================================================
  // Crisp Inline SVG Icon Helpers
  // =========================================================================
  const ICON = {
    eye: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`,
    copy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
    trash: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>`,
    edit: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>`,
    target: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>`,
    shieldPlus: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="14"/><line x1="9" y1="11" x2="15" y2="11"/></svg>`,
    userCheck: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><polyline points="17 11 19 13 23 9"/></svg>`,
    userSlash: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="18" y1="8" x2="23" y2="13"/><line x1="23" y1="8" x2="18" y2="13"/></svg>`,
    unlock: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>`,
    check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
    key: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`,
    users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
    terminal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
    send: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>`,
    extLink: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`,
    refresh: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>`,
    power: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>`,
  };

  // =========================================================================
  // DOM & Utility Helpers
  // =========================================================================
  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function slugify(str) {
    return String(str || "")
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48);
  }

  function initials(nameOrEmail) {
    const clean = String(nameOrEmail || "?").trim();
    const parts = clean.split(/[\s@._-]+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return clean.slice(0, 2).toUpperCase();
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  }

  function timeAgo(iso) {
    if (!iso) return "";
    const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
    if (diffSec < 60) return `${diffSec}s ago`;
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return `${Math.floor(diffSec / 86400)}d ago`;
  }

  function bytesToBase64(uint8) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < uint8.length; i += chunk) {
      binary += String.fromCharCode.apply(null, uint8.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  async function copyText(text, label = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(String(text));
      toast(label, "success");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = String(text);
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(label, "success");
    }
  }

  // =========================================================================
  // Toast Notifications
  // =========================================================================
  function toast(message, type = "info") {
    const stack = $("toast-stack");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    const color =
      type === "success" ? "#34d399" : type === "error" ? "#f87171" : "#60a5fa";
    el.innerHTML = `<span style="width:8px;height:8px;border-radius:50%;background:${color};flex-shrink:0;"></span><span>${esc(message)}</span>`;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(4px)";
      el.style.transition = "all 0.2s ease";
      setTimeout(() => el.remove(), 220);
    }, 3600);
  }

  // =========================================================================
  // Floating Viewport-Clamped Tooltip
  // =========================================================================
  const tooltipEl = $("tooltip-bubble");
  let activeTooltipTarget = null;

  function showTooltip(target) {
    const text = target?.getAttribute("data-tooltip");
    if (!text) return;
    activeTooltipTarget = target;
    tooltipEl.textContent = text;
    tooltipEl.classList.add("visible");

    const rect = target.getBoundingClientRect();
    const tipRect = tooltipEl.getBoundingClientRect();
    let left = rect.left + rect.width / 2;
    const minLeft = tipRect.width / 2 + 10;
    const maxLeft = window.innerWidth - tipRect.width / 2 - 10;
    left = Math.max(minLeft, Math.min(maxLeft, left));

    let top = rect.top - tipRect.height - 8;
    if (top < 8) {
      top = rect.bottom + 8;
    }
    tooltipEl.style.left = `${left}px`;
    tooltipEl.style.top = `${top}px`;
  }

  function hideTooltip() {
    activeTooltipTarget = null;
    tooltipEl.classList.remove("visible");
  }

  document.addEventListener("pointerover", (e) => {
    const target = e.target.closest("[data-tooltip]");
    if (target) showTooltip(target);
  });
  document.addEventListener("pointerout", (e) => {
    if (activeTooltipTarget && !activeTooltipTarget.contains(e.relatedTarget)) {
      hideTooltip();
    }
  });
  document.addEventListener("focusin", (e) => {
    const target = e.target.closest("[data-tooltip]");
    if (target) showTooltip(target);
  });
  document.addEventListener("focusout", hideTooltip);
  document.addEventListener("scroll", hideTooltip, true);
  document.addEventListener("click", hideTooltip);

  // =========================================================================
  // Custom Glass Confirm Modal (Zero Native confirm())
  // =========================================================================
  let confirmResolver = null;

  function confirmDialog({ title, message, confirmText = "Delete", danger = true }) {
    $("confirm-title").textContent = title;
    $("confirm-message").textContent = message;
    const okBtn = $("btn-confirm-ok");
    okBtn.textContent = confirmText;
    okBtn.className = danger ? "btn btn-danger" : "btn btn-primary";
    $("confirm-modal").classList.remove("hidden");
    okBtn.focus();

    return new Promise((resolve) => {
      confirmResolver = resolve;
    });
  }

  function resolveConfirm(result) {
    $("confirm-modal").classList.add("hidden");
    if (confirmResolver) {
      const fn = confirmResolver;
      confirmResolver = null;
      fn(result);
    }
  }

  $("btn-confirm-cancel").addEventListener("click", () => resolveConfirm(false));
  $("btn-confirm-ok").addEventListener("click", () => resolveConfirm(true));
  $("confirm-modal").addEventListener("click", (e) => {
    if (e.target === $("confirm-modal")) resolveConfirm(false);
  });

  // =========================================================================
  // Slide-Over Drawer Engine
  // =========================================================================
  function openDrawer({ title, bodyHtml, footHtml = "", onMount = null }) {
    $("drawer-title").textContent = title;
    $("drawer-body").innerHTML = bodyHtml;
    $("drawer-foot").innerHTML = footHtml;
    $("drawer-foot").classList.toggle("hidden", !footHtml);
    $("drawer-backdrop").classList.remove("hidden");
    if (typeof onMount === "function") onMount($("drawer"));
  }

  function closeDrawer() {
    $("drawer-backdrop").classList.add("hidden");
  }

  $("btn-drawer-close").addEventListener("click", closeDrawer);
  $("drawer-backdrop").addEventListener("click", (e) => {
    if (e.target === $("drawer-backdrop")) closeDrawer();
  });

  // =========================================================================
  // Theme & Collapsible Sidebar
  // =========================================================================
  function applyTheme(theme) {
    const isLight = theme === "light";
    document.documentElement.setAttribute("data-theme", isLight ? "light" : "dark");
    localStorage.setItem("keyward_admin_theme", isLight ? "light" : "dark");
    $("theme-icon-sun").classList.toggle("hidden", isLight);
    $("theme-icon-moon").classList.toggle("hidden", !isLight);
    $("btn-theme").setAttribute(
      "data-tooltip",
      isLight ? "Switch to dark mode" : "Switch to light mode"
    );
  }

  function applyRailCollapsed(collapsed) {
    $("app-shell").classList.toggle("collapsed", collapsed);
    $("btn-expand-rail").classList.toggle("hidden", !collapsed);
    localStorage.setItem("keyward_admin_rail", collapsed ? "collapsed" : "expanded");
  }

  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "light" ? "dark" : "light");
  });
  $("btn-collapse-rail").addEventListener("click", () => applyRailCollapsed(true));
  $("btn-expand-rail").addEventListener("click", () => applyRailCollapsed(false));

  // =========================================================================
  // Safe API Client Wrapper
  // =========================================================================
  async function api(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const needsAuth = options.auth !== false;
    if (needsAuth) {
      if (!state.token) {
        openAuthModal();
        throw new Error("Admin API key is not connected");
      }
      headers["Authorization"] = `Bearer ${state.token}`;
    }
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }

    const resp = await fetch(path, {
      method: options.method || "GET",
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });

    if (resp.status === 401 && needsAuth) {
      disconnectAdmin(false);
      openAuthModal();
      throw new Error("Unauthorized — invalid or expired Admin API key");
    }

    if (resp.status === 204) return null;

    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { message: text };
      }
    }

    if (!resp.ok) {
      const msg =
        data?.error_description ||
        data?.error ||
        data?.message ||
        `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return data;
  }

  // =========================================================================
  // Admin Auth Connect Modal
  // =========================================================================
  function updateAuthUI() {
    const statusBtn = $("btn-auth-status");
    const statusLabel = $("auth-status-label");
    const notice = $("auth-notice");
    const disconnectBtn = $("btn-modal-disconnect");

    if (state.connected) {
      statusBtn.classList.remove("locked");
      statusBtn.classList.add("connected");
      if (state.principal) {
        if (state.principal.is_super_admin) {
          statusLabel.textContent =
            state.principal.auth_method === "oidc_jwt" ? "Super Admin (OIDC)" : "Super Admin";
        } else {
          const org = state.orgs.find((o) => o.id === state.principal.scoped_org_id);
          statusLabel.textContent = org ? `Org Admin · ${org.slug}` : "Org Admin";
        }
      } else {
        statusLabel.textContent = "Admin Connected";
      }
      notice.classList.add("hidden");
      disconnectBtn.classList.remove("hidden");
    } else {
      statusBtn.classList.remove("connected");
      statusBtn.classList.add("locked");
      statusLabel.textContent = "Connect Admin";
      notice.classList.remove("hidden");
      disconnectBtn.classList.add("hidden");
    }
  }

  function openAuthModal() {
    $("modal-admin-key").value = state.token || "";
    $("auth-modal").classList.remove("hidden");
    setTimeout(() => $("modal-admin-key").focus(), 30);
  }

  function closeAuthModal() {
    $("auth-modal").classList.add("hidden");
  }

  function disconnectAdmin(notify = true) {
    state.token = "";
    state.connected = false;
    state.principal = null;
    state.orgs = [];
    state.projects = [];
    state.users = [];
    state.userRoles = {};
    state.roles = [];
    state.clients = [];
    state.hooks = [];
    state.auditItems = [];
    state.auditTotal = 0;
    state.activeOrgId = "";
    state.activeProjectId = "";
    sessionStorage.removeItem("keyward_admin_token");
    updateAuthUI();
    renderOrgSelectors();
    updateSidebarCounts();
    updateTopologyAndPosture();
    renderRecentActivity();
    if (notify) toast("Disconnected from Admin API", "info");
  }

  async function connectWithKey(key, silent = false) {
    const trimmed = String(key || "").trim();
    if (!trimmed) {
      toast("Please enter an Admin API key or OIDC token", "error");
      return false;
    }
    state.token = trimmed;
    try {
      const [me, orgs] = await Promise.all([
        api("/api/v1/admin/me").catch(() => null),
        api("/api/v1/orgs"),
      ]);
      sessionStorage.setItem("keyward_admin_token", trimmed);
      state.connected = true;
      state.principal = me;
      state.orgs = Array.isArray(orgs) ? orgs : [];
      if (!state.activeOrgId || !state.orgs.some((o) => o.id === state.activeOrgId)) {
        state.activeOrgId = state.orgs[0]?.id || "";
      }
      updateAuthUI();
      closeAuthModal();
      await loadOrgScopeData();
      if (!silent) {
        const tier = me && !me.is_super_admin ? "Delegated Org Admin" : "Super Admin";
        toast(`Connected as ${tier}`, "success");
      }
      return true;
    } catch (err) {
      state.connected = false;
      state.principal = null;
      state.token = "";
      sessionStorage.removeItem("keyward_admin_token");
      updateAuthUI();
      if (!silent) toast(err.message || "Authentication failed", "error");
      return false;
    }
  }

  function b64urlEncode(bytes) {
    let bin = "";
    bytes.forEach((b) => (bin += String.fromCharCode(b)));
    return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  }

  function setAuthModalMode(mode) {
    document.querySelectorAll(".auth-mode-tab").forEach((btn) => {
      const active = btn.dataset.authMode === mode;
      btn.classList.toggle("active", active);
      btn.style.borderColor = active ? "var(--accent)" : "";
      btn.style.color = active ? "var(--text)" : "";
    });
    document.querySelectorAll("[data-auth-panel]").forEach((panel) => {
      panel.classList.toggle("hidden", panel.dataset.authPanel !== mode);
    });
  }

  document.querySelectorAll(".auth-mode-tab").forEach((btn) => {
    btn.addEventListener("click", () => setAuthModalMode(btn.dataset.authMode));
  });

  const oidcRedirectHint = $("oidc-admin-redirect-hint");
  if (oidcRedirectHint) {
    oidcRedirectHint.textContent = `${window.location.origin}/admin`;
  }

  const btnOidcCancel = $("btn-oidc-cancel");
  if (btnOidcCancel) btnOidcCancel.addEventListener("click", closeAuthModal);

  const formAdminOidc = $("form-admin-oidc");
  if (formAdminOidc) {
    formAdminOidc.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const orgSlug = $("oidc-admin-org").value.trim();
        const clientId = $("oidc-admin-client").value.trim();
        const scope = $("oidc-admin-scope").value.trim() || "openid profile email";
        const redirectUri = `${window.location.origin}/admin`;

        const verifierBytes = new Uint8Array(32);
        crypto.getRandomValues(verifierBytes);
        const verifier = b64urlEncode(verifierBytes);
        const challengeDigest = await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(verifier)
        );
        const challenge = b64urlEncode(new Uint8Array(challengeDigest));
        const stBytes = new Uint8Array(16);
        crypto.getRandomValues(stBytes);
        const oauthState = b64urlEncode(stBytes);

        sessionStorage.setItem(
          "keyward_admin_oidc_pkce",
          JSON.stringify({ verifier, state: oauthState, clientId, redirectUri })
        );

        const params = new URLSearchParams({
          org_slug: orgSlug,
          response_type: "code",
          client_id: clientId,
          redirect_uri: redirectUri,
          scope,
          state: oauthState,
          code_challenge: challenge,
          code_challenge_method: "S256",
        });
        window.location.assign(`/login?${params.toString()}`);
      } catch (err) {
        toast(err.message || "Failed to start OIDC sign-in", "error");
      }
    });
  }

  async function maybeHandleOidcAdminCallback() {
    const qs = new URLSearchParams(window.location.search);
    const code = qs.get("code");
    const returnedState = qs.get("state");
    const errParam = qs.get("error");
    if (errParam) {
      toast(`OIDC login error: ${qs.get("error_description") || errParam}`, "error");
      window.history.replaceState({}, "", "/admin");
      return false;
    }
    if (!code) return false;

    const raw = sessionStorage.getItem("keyward_admin_oidc_pkce");
    sessionStorage.removeItem("keyward_admin_oidc_pkce");
    window.history.replaceState({}, "", "/admin");
    if (!raw) return false;

    try {
      const saved = JSON.parse(raw);
      if (saved.state && returnedState !== saved.state) {
        throw new Error("OIDC state mismatch — aborted for CSRF protection");
      }
      const body = new URLSearchParams({
        grant_type: "authorization_code",
        client_id: saved.clientId,
        code,
        redirect_uri: saved.redirectUri,
        code_verifier: saved.verifier,
      });
      const resp = await fetch("/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      });
      const tok = await resp.json();
      if (!resp.ok || !tok.access_token) {
        throw new Error(tok.error_description || tok.error || "Token exchange failed");
      }
      return await connectWithKey(tok.access_token, false);
    } catch (err) {
      toast(err.message || "OIDC admin sign-in failed", "error");
      return false;
    }
  }

  $("btn-auth-status").addEventListener("click", openAuthModal);
  $("btn-open-auth-banner").addEventListener("click", openAuthModal);
  $("btn-auth-modal-close").addEventListener("click", closeAuthModal);
  $("btn-auth-cancel").addEventListener("click", closeAuthModal);
  $("auth-modal").addEventListener("click", (e) => {
    if (e.target === $("auth-modal")) closeAuthModal();
  });
  $("btn-fill-dev-key").addEventListener("click", () => {
    $("modal-admin-key").value = "dev-admin-secret";
    $("modal-admin-key").focus();
  });
  $("btn-modal-disconnect").addEventListener("click", () => {
    closeAuthModal();
    disconnectAdmin(true);
  });
  $("form-admin-auth").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("btn-auth-submit");
    btn.disabled = true;
    btn.textContent = "Verifying…";
    await connectWithKey($("modal-admin-key").value, false);
    btn.disabled = false;
    btn.textContent = "Connect";
  });

  // =========================================================================
  // Tab Navigation & Sync
  // =========================================================================
  function switchTab(tab) {
    if (!TAB_TITLES[tab]) return;
    state.activeTab = tab;
    $("breadcrumb-current").textContent = TAB_TITLES[tab];

    document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    Object.keys(TAB_TITLES).forEach((t) => {
      const el = $(`tab-${t}`);
      if (el) el.classList.toggle("hidden", t !== tab);
    });

    renderActiveTab();
  }

  document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
      closeMobileSidebar();
    });
  });

  function closeMobileSidebar() {
    const sb = document.querySelector(".sidebar");
    const bd = $("mobile-sidebar-backdrop");
    if (sb) sb.classList.remove("mobile-open");
    if (bd) bd.classList.add("hidden");
  }

  if ($("btn-mobile-sidebar")) {
    $("btn-mobile-sidebar").addEventListener("click", () => {
      const sb = document.querySelector(".sidebar");
      const bd = $("mobile-sidebar-backdrop");
      if (!sb) return;
      const opening = !sb.classList.contains("mobile-open");
      sb.classList.toggle("mobile-open", opening);
      if (bd) bd.classList.toggle("hidden", !opening);
    });
  }
  if ($("mobile-sidebar-backdrop")) {
    $("mobile-sidebar-backdrop").addEventListener("click", closeMobileSidebar);
  }

  document.querySelectorAll(".topo-node[data-jump]").forEach((node) => {
    node.addEventListener("click", () => switchTab(node.dataset.jump));
  });

  $("btn-view-all-audit").addEventListener("click", () => switchTab("audit"));

  $("btn-refresh").addEventListener("click", async () => {
    await loadPublicTelemetry();
    if (state.connected) {
      await refreshOrgsAndScope();
      toast("Workspace synced", "info");
    } else {
      toast("Telemetry refreshed", "info");
    }
  });

  // =========================================================================
  // Public Telemetry (/readyz, JWKS, OIDC Discovery)
  // =========================================================================
  async function loadPublicTelemetry() {
    const t0 = performance.now();
    try {
      const [readyz, jwks, discovery, mcp, metricsText] = await Promise.all([
        api("/readyz", { auth: false }),
        api("/.well-known/jwks.json", { auth: false }),
        api("/.well-known/openid-configuration", { auth: false }),
        api("/.well-known/oauth-protected-resource", { auth: false }).catch(() => null),
        fetch("/metrics").then((r) => (r.ok ? r.text() : "")).catch(() => ""),
      ]);
      const latency = Math.max(1, Math.round(performance.now() - t0));
      state.telemetry = {
        readyz,
        jwks,
        discovery,
        mcp,
        metrics: metricsText,
        readyzLatencyMs: latency,
      };

      const healthy = readyz?.status === "ready";
      $("kpi-health").textContent = healthy ? "Healthy" : "Degraded";
      $("kpi-health").style.color = healthy ? "#34d399" : "#fbbf24";
      $("kpi-health-foot").textContent = `DB: ${readyz?.database?.status || "?"} · ${latency}ms probe`;

      const kid = readyz?.signing_key?.active_kid || jwks?.keys?.[0]?.kid || "—";
      const keyCount = Array.isArray(jwks?.keys) ? jwks.keys.length : 0;
      $("kpi-kid").textContent = kid;
      $("kpi-jwks-count").textContent = `${keyCount} active public key${keyCount === 1 ? "" : "s"} in JWKS`;
      $("topo-kid-short").textContent = `kid: ${kid.slice(0, 14)}`;

      renderTelemetryCode();
      updateTopologyAndPosture();
    } catch (err) {
      $("kpi-health").textContent = "Unreachable";
      $("kpi-health").style.color = "#f87171";
      $("kpi-health-foot").textContent = err.message || "Probe failed";
    }
  }

  function renderTelemetryCode() {
    const payload = state.telemetry[state.telemetryTab];
    if (typeof payload === "string") {
      $("telemetry-json").textContent = payload || "No metrics recorded yet.";
      return;
    }
    $("telemetry-json").textContent = payload
      ? JSON.stringify(payload, null, 2)
      : "No telemetry loaded yet.";
  }

  document.querySelectorAll(".sub-tab[data-telemetry]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.telemetryTab = btn.dataset.telemetry;
      document.querySelectorAll(".sub-tab[data-telemetry]").forEach((b) =>
        b.classList.toggle("active", b === btn)
      );
      renderTelemetryCode();
    });
  });

  $("btn-copy-telemetry").addEventListener("click", () => {
    copyText($("telemetry-json").textContent, "Telemetry JSON copied");
  });

  // =========================================================================
  // Organization & Project Scope Loading
  // =========================================================================
  async function refreshOrgsAndScope() {
    if (!state.connected) return;
    try {
      const orgs = await api("/api/v1/orgs");
      state.orgs = Array.isArray(orgs) ? orgs : [];
      if (!state.activeOrgId || !state.orgs.some((o) => o.id === state.activeOrgId)) {
        state.activeOrgId = state.orgs[0]?.id || "";
      }
      await loadOrgScopeData();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function loadOrgScopeData() {
    renderOrgSelectors();
    if (!state.connected || !state.activeOrgId) {
      state.projects = [];
      state.users = [];
      state.userRoles = {};
      state.roles = [];
      state.clients = [];
      state.hooks = [];
      state.webhooks = [];
      state.outbox = [];
      state.idps = [];
      state.scimTokens = [];
      state.ldapDirs = [];
      state.samlSps = [];
      state.samlIdps = [];
      state.agents = [];
      state.delegations = [];
      state.auditItems = [];
      state.auditTotal = 0;
      state.activeProjectId = "";
      renderProjectSelectors();
      updateSidebarCounts();
      updateTopologyAndPosture();
      renderActiveTab();
      return;
    }

    try {
      const [projects, users, hooks, auditPage, groups, orgPolicy, domains, webhooks, outbox, idps, scimTokens, ldapDirs, samlSps, samlIdps, agents, delegations] = await Promise.all([
        api(`/api/v1/orgs/${state.activeOrgId}/projects`),
        api(`/api/v1/orgs/${state.activeOrgId}/users`),
        api(`/api/v1/orgs/${state.activeOrgId}/hooks`),
        api(`/api/v1/orgs/${state.activeOrgId}/audit-logs?limit=${state.auditLimit}&offset=${state.auditOffset}`),
        api(`/api/v1/orgs/${state.activeOrgId}/groups`),
        api(`/api/v1/orgs/${state.activeOrgId}/policy`),
        api(`/api/v1/orgs/${state.activeOrgId}/domains`),
        api(`/api/v1/orgs/${state.activeOrgId}/webhooks`),
        api(`/api/v1/orgs/${state.activeOrgId}/outbox?limit=50`),
        api(`/api/v1/orgs/${state.activeOrgId}/identity-providers`),
        api(`/api/v1/orgs/${state.activeOrgId}/scim-tokens`),
        api(`/api/v1/orgs/${state.activeOrgId}/ldap-directories`),
        api(`/api/v1/orgs/${state.activeOrgId}/saml/sps`),
        api(`/api/v1/orgs/${state.activeOrgId}/saml/idps`),
        api(`/api/v1/orgs/${state.activeOrgId}/agents`).catch(() => []),
        api(`/api/v1/orgs/${state.activeOrgId}/delegations?limit=100`).catch(() => []),
      ]);

      state.projects = Array.isArray(projects) ? projects : [];
      state.users = Array.isArray(users) ? users : [];
      state.hooks = Array.isArray(hooks) ? hooks : [];
      state.groups = Array.isArray(groups) ? groups : [];
      state.orgPolicy = orgPolicy || null;
      state.domains = Array.isArray(domains) ? domains : [];
      state.webhooks = Array.isArray(webhooks) ? webhooks : [];
      state.outbox = Array.isArray(outbox) ? outbox : [];
      state.idps = Array.isArray(idps) ? idps : [];
      state.scimTokens = Array.isArray(scimTokens) ? scimTokens : [];
      state.ldapDirs = Array.isArray(ldapDirs) ? ldapDirs : [];
      state.samlSps = Array.isArray(samlSps) ? samlSps : [];
      state.samlIdps = Array.isArray(samlIdps) ? samlIdps : [];
      state.agents = Array.isArray(agents) ? agents : [];
      state.delegations = Array.isArray(delegations) ? delegations : [];
      state.auditItems = Array.isArray(auditPage?.items) ? auditPage.items : [];
      state.auditTotal = Number(auditPage?.total ?? state.auditItems.length);

      if (
        !state.activeProjectId ||
        !state.projects.some((p) => p.id === state.activeProjectId)
      ) {
        state.activeProjectId = state.projects[0]?.id || "";
      }

      renderProjectSelectors();
      await Promise.all([loadProjectScopeData(), loadAllUserRoles(), loadAllGroupDetails()]);

      updateSidebarCounts();
      updateTopologyAndPosture();
      renderRecentActivity();
      renderActiveTab();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function loadProjectScopeData() {
    if (!state.connected || !state.activeProjectId) {
      state.roles = [];
      state.permissions = [];
      state.rolePermissions = {};
      state.clients = [];
      updateSidebarCounts();
      updateTopologyAndPosture();
      return;
    }
    try {
      const [roles, permissions, clients] = await Promise.all([
        api(`/api/v1/projects/${state.activeProjectId}/roles`),
        api(`/api/v1/projects/${state.activeProjectId}/permissions`),
        api(`/api/v1/projects/${state.activeProjectId}/clients`),
      ]);
      state.roles = Array.isArray(roles) ? roles : [];
      state.permissions = Array.isArray(permissions) ? permissions : [];
      state.clients = Array.isArray(clients) ? clients : [];
      const rpMap = {};
      await Promise.all(
        state.roles.map(async (r) => {
          try {
            rpMap[r.id] = await api(`/api/v1/roles/${r.id}/permissions`);
          } catch {
            rpMap[r.id] = [];
          }
        })
      );
      state.rolePermissions = rpMap;
      updateSidebarCounts();
      updateTopologyAndPosture();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function loadAllGroupDetails() {
    const map = {};
    if (!state.connected || !state.groups.length) {
      state.groupDetails = map;
      return;
    }
    await Promise.all(
      state.groups.map(async (g) => {
        try {
          const [members, roles] = await Promise.all([
            api(`/api/v1/groups/${g.id}/members`),
            api(`/api/v1/groups/${g.id}/roles`),
          ]);
          map[g.id] = {
            members: Array.isArray(members) ? members : [],
            roles: Array.isArray(roles) ? roles : [],
          };
        } catch {
          map[g.id] = { members: [], roles: [] };
        }
      })
    );
    state.groupDetails = map;
  }

  async function loadAllUserRoles() {
    const map = {};
    if (!state.connected || !state.users.length) {
      state.userRoles = map;
      return;
    }
    await Promise.all(
      state.users.map(async (u) => {
        try {
          const roles = await api(`/api/v1/users/${u.id}/roles`);
          map[u.id] = Array.isArray(roles) ? roles : [];
        } catch {
          map[u.id] = [];
        }
      })
    );
    state.userRoles = map;
  }

  function renderOrgSelectors() {
    const sel = $("global-org-select");
    if (!state.orgs.length) {
      sel.innerHTML = `<option value="">No organizations</option>`;
      $("tenant-dot").style.background = "var(--amber)";
      return;
    }
    $("tenant-dot").style.background = "var(--emerald)";
    sel.innerHTML = state.orgs
      .map(
        (o) =>
          `<option value="${esc(o.id)}" ${o.id === state.activeOrgId ? "selected" : ""}>${esc(o.name)} (${esc(o.slug)})</option>`
      )
      .join("");
  }

  function renderProjectSelectors() {
    const html = state.projects.length
      ? state.projects
          .map(
            (p) =>
              `<option value="${esc(p.id)}" ${p.id === state.activeProjectId ? "selected" : ""}>Project: ${esc(p.name)}</option>`
          )
          .join("")
      : `<option value="">No projects in org</option>`;
    $("roles-project-select").innerHTML = html;
    $("clients-project-select").innerHTML = html;
  }

  $("global-org-select").addEventListener("change", async (e) => {
    state.activeOrgId = e.target.value;
    state.activeProjectId = "";
    state.auditOffset = 0;
    await loadOrgScopeData();
  });

  async function handleProjectSwitch(e) {
    state.activeProjectId = e.target.value;
    $("roles-project-select").value = state.activeProjectId;
    $("clients-project-select").value = state.activeProjectId;
    await loadProjectScopeData();
    renderActiveTab();
  }
  $("roles-project-select").addEventListener("change", handleProjectSwitch);
  $("clients-project-select").addEventListener("change", handleProjectSwitch);

  function updateSidebarCounts() {
    const dash = state.connected ? "0" : "—";
    $("count-orgs").textContent = state.connected ? String(state.orgs.length) : dash;
    $("count-users").textContent = state.connected ? String(state.users.length) : dash;
    $("count-roles").textContent = state.connected ? String(state.roles.length) : dash;
    $("count-clients").textContent = state.connected ? String(state.clients.length) : dash;
    if ($("count-agents")) $("count-agents").textContent = state.connected ? String(state.agents.length) : dash;
    $("count-audit").textContent = state.connected ? String(state.auditTotal) : dash;
    $("count-hooks").textContent = state.connected ? String(state.hooks.length) : dash;
    $("count-domains").textContent = state.connected ? String(state.domains.length) : dash;
    $("count-webhooks").textContent = state.connected ? String(state.webhooks.length + state.outbox.length) : dash;
    $("count-federation").textContent = state.connected ? String(state.idps.length + state.scimTokens.length) : dash;
    $("count-enterprise").textContent = state.connected ? String(state.ldapDirs.length + state.samlSps.length + state.samlIdps.length) : dash;
  }

  // =========================================================================
  // Overview: Posture Gauge, SVG Topology Graph & Recent Security Activity
  // =========================================================================
  function updateTopologyAndPosture() {
    const ready = state.telemetry.readyz?.status === "ready";
    const hasKey = Boolean(state.telemetry.readyz?.signing_key?.active_kid);

    // Calculate live security posture score (out of 100)
    let score = 0;
    if (ready) score += 35; // DB & cluster ready
    if (hasKey) score += 25; // Active EdDSA/ES256 signing key
    if (state.connected) score += 15; // Authenticated admin control plane
    if (state.auditTotal > 0) score += 10; // Append-only audit trail active
    if (state.clients.length > 0) score += 8; // OAuth 2.1 PKCE clients configured
    if (state.hooks.length > 0 || state.roles.length > 0) score += 7; // RBAC / Wasm policies

    $("kpi-posture-score").textContent = `${score}%`;
    const circumference = 113.1;
    const offset = circumference - (circumference * score) / 100;
    const arc = $("posture-gauge-arc");
    arc.style.strokeDashoffset = String(offset.toFixed(1));
    arc.style.stroke = score >= 80 ? "#10b981" : score >= 50 ? "#3b82f6" : "#f59e0b";

    // Footprint KPI
    if (state.connected) {
      $("kpi-footprint").textContent = `${state.users.length} users`;
      $("kpi-footprint-sub").textContent = `${state.orgs.length} orgs · ${state.projects.length} projects · ${state.clients.length} clients`;
    } else {
      $("kpi-footprint").textContent = "—";
      $("kpi-footprint-sub").textContent = "Connect Admin Key to load tenants";
    }

    // Topology SVG nodes & dynamic Hosted Login Portal link
    const activeOrg = state.orgs.find((o) => o.id === state.activeOrgId);
    const railLogin = $("rail-login-link");
    if (railLogin) {
      railLogin.href = activeOrg
        ? `/login?org_slug=${encodeURIComponent(activeOrg.slug)}`
        : "/login";
    }
    $("topo-tenant-badge").textContent = activeOrg
      ? `Scope: ${activeOrg.slug}`
      : "No tenant active";
    $("topo-org-name").textContent = activeOrg
      ? activeOrg.name.slice(0, 12)
      : "Unscoped";
    $("topo-org-count").textContent = `${state.orgs.length} org${state.orgs.length === 1 ? "" : "s"}`;
    $("topo-projects-val").textContent = `${state.projects.length} project${state.projects.length === 1 ? "" : "s"}`;
    $("topo-clients-val").textContent = `${state.clients.length} OAuth 2.1 client${state.clients.length === 1 ? "" : "s"}`;
    $("topo-users-val").textContent = `${state.users.length} identit${state.users.length === 1 ? "y" : "ies"}`;
    $("topo-roles-val").textContent = `${state.roles.length} RBAC role${state.roles.length === 1 ? "" : "s"}`;
    $("topo-hooks-val").textContent = `${state.hooks.length} Wasm hook${state.hooks.length === 1 ? "" : "s"}`;
  }

  function eventTone(eventType) {
    const t = String(eventType || "").toLowerCase();
    if (t.includes("fail") || t.includes("revok") || t.includes("delet") || t.includes("deny")) {
      return "danger";
    }
    if (t.includes("wasm") || t.includes("token") || t.includes("deleg")) {
      return "purple";
    }
    if (t.includes("creat") || t.includes("login") || t.includes("assign") || t.includes("verif")) {
      return "ok";
    }
    return "blue";
  }

  function renderRecentActivity() {
    const list = $("recent-activity-list");
    if (!state.connected) {
      list.innerHTML = `<div class="empty-state"><strong>Console locked</strong>Connect your Admin API Key to stream immutable audit events.</div>`;
      return;
    }
    if (!state.auditItems.length) {
      list.innerHTML = `<div class="empty-state"><strong>No audit events yet</strong>Security and admin actions will appear here in real time.</div>`;
      return;
    }
    list.innerHTML = state.auditItems
      .slice(0, 6)
      .map((item, idx) => {
        const tone = eventTone(item.event_type);
        return `
          <div class="activity-item" data-recent-idx="${idx}">
            <div class="activity-left">
              <span class="activity-dot ${tone}"></span>
              <div style="min-width:0;">
                <div class="activity-title truncate">${esc(item.event_type)}</div>
                <div class="activity-meta truncate">${esc(item.actor_id || "system")} · ${esc(item.ip_address || "local")}</div>
              </div>
            </div>
            <span class="activity-meta" style="flex-shrink:0;">${esc(timeAgo(item.created_at))}</span>
          </div>
        `;
      })
      .join("");

    list.querySelectorAll(".activity-item").forEach((row) => {
      row.addEventListener("click", () => {
        const item = state.auditItems[Number(row.dataset.recentIdx)];
        if (item) inspectAuditLog(item);
      });
    });
  }

  $("btn-rotate-key").addEventListener("click", async () => {
    const ok = await confirmDialog({
      title: "Rotate Active Signing Key?",
      message:
        "A new EdDSA/ES256 keypair will be generated and promoted as active. Existing public keys remain in JWKS to verify in-flight tokens.",
      confirmText: "Rotate Key",
      danger: false,
    });
    if (!ok) return;
    try {
      const res = await api("/api/v1/keys/rotate", { method: "POST" });
      toast(`Rotated active signing key → ${res.active_kid}`, "success");
      await loadPublicTelemetry();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("btn-overview-new-user").addEventListener("click", () => {
    if (!state.connected) return openAuthModal();
    openCreateUserDrawer();
  });

  // =========================================================================
  // Active Tab Renderer Dispatch
  // =========================================================================
  function renderActiveTab() {
    switch (state.activeTab) {
      case "overview":
        renderRecentActivity();
        updateTopologyAndPosture();
        break;
      case "orgs":
        renderOrgsAndProjects();
        break;
      case "users":
        renderUsersTable();
        break;
      case "roles":
        renderRolesTable();
        break;
      case "clients":
        renderClientsTable();
        break;
      case "agents":
        renderAgentsTab();
        break;
      case "audit":
        renderAuditTable();
        break;
      case "hooks":
        renderHooksTable();
        break;
      case "policies":
        renderPoliciesTab();
        break;
      case "webhooks":
        renderWebhooksAndOutboxTab();
        break;
      case "federation":
        renderFederationTab();
        break;
      case "enterprise":
        renderEnterpriseTab();
        break;
    }
  }

  // =========================================================================
  // TAB: Organizations & Projects
  // =========================================================================
  function renderOrgsAndProjects() {
    const orgsBody = $("orgs-tbody");
    $("orgs-total-badge").textContent = `${state.orgs.length} organization${state.orgs.length === 1 ? "" : "s"}`;

    if (!state.connected) {
      orgsBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>Admin API disconnected</strong>Connect with your Admin API Key to view organizations.</td></tr>`;
    } else if (!state.orgs.length) {
      orgsBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No organizations yet</strong>Click "+ New Organization" to create your first tenant.</td></tr>`;
    } else {
      orgsBody.innerHTML = state.orgs
        .map((o) => {
          const isCurrent = o.id === state.activeOrgId;
          return `
            <tr>
              <td>
                <strong>${esc(o.name)}</strong>
                ${isCurrent ? `<span class="badge ok" style="margin-left:8px;">Active Scope</span>` : ""}
              </td>
              <td class="mono">${esc(o.slug)}</td>
              <td class="mono muted">${esc(o.id)}</td>
              <td class="muted">${esc(fmtDate(o.created_at))}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn ok" type="button" data-action="scope-org" data-id="${esc(o.id)}" data-tooltip="Set as active tenant scope">${ICON.target}</button>
                  <button class="icon-btn" type="button" data-action="edit-org" data-id="${esc(o.id)}" data-tooltip="Edit organization">${ICON.edit}</button>
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(o.id)}" data-tooltip="Copy organization ID">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-org" data-id="${esc(o.id)}" data-tooltip="Delete organization">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");
    }

    const activeOrg = state.orgs.find((o) => o.id === state.activeOrgId);
    $("projects-org-name").textContent = activeOrg ? activeOrg.slug : "—";
    $("projects-total-badge").textContent = `${state.projects.length} project${state.projects.length === 1 ? "" : "s"}`;
    const projBody = $("projects-tbody");

    if (!state.connected || !activeOrg) {
      projBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No active organization</strong>Select an organization to inspect its projects.</td></tr>`;
    } else if (!state.projects.length) {
      projBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No projects in ${esc(activeOrg.name)}</strong>Click "+ New Project" to create one.</td></tr>`;
    } else {
      projBody.innerHTML = state.projects
        .map((p) => {
          const isCurrent = p.id === state.activeProjectId;
          return `
            <tr>
              <td>
                <strong>${esc(p.name)}</strong>
                ${isCurrent ? `<span class="badge blue" style="margin-left:8px;">Selected</span>` : ""}
              </td>
              <td class="mono">${esc(p.slug)}</td>
              <td class="mono muted">${esc(p.id)}</td>
              <td class="muted">${esc(fmtDate(p.created_at))}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn ok" type="button" data-action="scope-project" data-id="${esc(p.id)}" data-tooltip="Inspect project clients & roles">${ICON.target}</button>
                  <button class="icon-btn" type="button" data-action="edit-project" data-id="${esc(p.id)}" data-tooltip="Edit project">${ICON.edit}</button>
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(p.id)}" data-tooltip="Copy project ID">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-project" data-id="${esc(p.id)}" data-tooltip="Delete project">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");
    }
  }

  function openCreateOrgDrawer(existing = null) {
    if (!state.connected) return openAuthModal();
    const isEdit = Boolean(existing);
    openDrawer({
      title: isEdit ? `Edit Organization` : "New Organization",
      bodyHtml: `
        <form id="drawer-form-org">
          <div class="field">
            <label class="field-label" for="d-org-name">Organization Name</label>
            <input type="text" id="d-org-name" value="${esc(existing?.name || "")}" placeholder="Acme Corporation" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-org-slug">Tenant Slug</label>
            <input type="text" id="d-org-slug" value="${esc(existing?.slug || "")}" placeholder="acme" required />
            <p class="muted" style="font-size:12px;margin:5px 0 0;">Used in hosted login URLs: <span class="mono">/login?org_slug=&lt;slug&gt;</span></p>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-org">${isEdit ? "Save Changes" : "Create Organization"}</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const nameEl = drawer.querySelector("#d-org-name");
        const slugEl = drawer.querySelector("#d-org-slug");
        let slugTouched = isEdit;
        slugEl.addEventListener("input", () => (slugTouched = true));
        nameEl.addEventListener("input", () => {
          if (!slugTouched) slugEl.value = slugify(nameEl.value);
        });
        nameEl.focus();

        drawer.querySelector("#drawer-form-org").addEventListener("submit", async (e) => {
          e.preventDefault();
          const payload = {
            name: nameEl.value.trim(),
            slug: slugEl.value.trim(),
          };
          try {
            if (isEdit) {
              await api(`/api/v1/orgs/${existing.id}`, { method: "PUT", body: payload });
              toast(`Updated organization "${payload.name}"`, "success");
            } else {
              const created = await api("/api/v1/orgs", { method: "POST", body: payload });
              state.activeOrgId = created.id;
              toast(`Created organization "${created.name}"`, "success");
            }
            closeDrawer();
            await refreshOrgsAndScope();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openCreateProjectDrawer(existing = null) {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Create or select an organization first", "error");
    const isEdit = Boolean(existing);
    openDrawer({
      title: isEdit ? "Edit Project" : "New Project",
      bodyHtml: `
        <form id="drawer-form-project">
          <div class="field">
            <label class="field-label" for="d-proj-name">Project Name</label>
            <input type="text" id="d-proj-name" value="${esc(existing?.name || "")}" placeholder="Core Platform" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-proj-slug">Project Slug</label>
            <input type="text" id="d-proj-slug" value="${esc(existing?.slug || "")}" placeholder="core-platform" required />
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-project">${isEdit ? "Save Changes" : "Create Project"}</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const nameEl = drawer.querySelector("#d-proj-name");
        const slugEl = drawer.querySelector("#d-proj-slug");
        let slugTouched = isEdit;
        slugEl.addEventListener("input", () => (slugTouched = true));
        nameEl.addEventListener("input", () => {
          if (!slugTouched) slugEl.value = slugify(nameEl.value);
        });
        nameEl.focus();

        drawer.querySelector("#drawer-form-project").addEventListener("submit", async (e) => {
          e.preventDefault();
          const payload = {
            name: nameEl.value.trim(),
            slug: slugEl.value.trim(),
          };
          try {
            if (isEdit) {
              await api(`/api/v1/projects/${existing.id}`, { method: "PUT", body: payload });
              toast(`Updated project "${payload.name}"`, "success");
            } else {
              const created = await api(`/api/v1/orgs/${state.activeOrgId}/projects`, {
                method: "POST",
                body: payload,
              });
              state.activeProjectId = created.id;
              toast(`Created project "${created.name}"`, "success");
            }
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  $("btn-new-org").addEventListener("click", () => openCreateOrgDrawer(null));
  $("btn-new-project").addEventListener("click", () => openCreateProjectDrawer(null));

  // =========================================================================
  // TAB: Users
  // =========================================================================
  function renderUsersTable() {
    const tbody = $("users-tbody");
    if (!state.connected || !state.activeOrgId) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No organization selected</strong>Connect your Admin API Key to manage users.</td></tr>`;
      return;
    }

    const q = state.userSearchQuery.trim().toLowerCase();
    const filtered = state.users.filter((u) => {
      if (state.userFilterStatus === "active" && !u.active) return false;
      if (state.userFilterStatus === "disabled" && u.active) return false;
      if (!q) return true;
      return (
        (u.email || "").toLowerCase().includes(q) ||
        (u.username || "").toLowerCase().includes(q) ||
        (u.display_name || "").toLowerCase().includes(q)
      );
    });

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No matching users</strong>Adjust filters or click "+ New User" to create an identity.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((u) => {
        const roles = state.userRoles[u.id] || [];
        const rolesHtml = roles.length
          ? `<div class="role-list">${roles
              .map(
                (r) => `
                  <span class="role-chip">
                    ${esc(r.name)}
                    <button class="chip-remove" type="button" data-action="revoke-role" data-user-id="${esc(u.id)}" data-role-id="${esc(r.id)}" data-tooltip="Revoke role ${esc(r.name)}" aria-label="Revoke role">×</button>
                  </span>
                `
              )
              .join("")}</div>`
          : `<span class="muted">None</span>`;

        const isLocked = u.locked_until && new Date(u.locked_until).getTime() > Date.now();
        const statusBadge = isLocked
          ? `<span class="badge warn"><span class="dot"></span>Locked</span>`
          : u.active
          ? `<span class="badge ok"><span class="dot"></span>Active</span>`
          : `<span class="badge danger"><span class="dot"></span>Disabled</span>`;

        return `
          <tr>
            <td>
              <div class="user-cell">
                <span class="avatar">${esc(initials(u.display_name || u.email))}</span>
                <div style="min-width:0;">
                  <div style="font-weight:600;">${esc(u.email)}</div>
                  <div class="muted" style="font-size:12px;">${esc(u.display_name || "No display name")}${u.email_verified ? " · Verified" : ""}</div>
                </div>
              </div>
            </td>
            <td class="mono">${esc(u.username)}</td>
            <td>${rolesHtml}</td>
            <td>${statusBadge}</td>
            <td>
              <div class="actions-cell">
                <button class="icon-btn" type="button" data-action="inspect-user" data-id="${esc(u.id)}" data-tooltip="Inspect user, sessions & PATs">${ICON.eye}</button>
                ${isLocked ? `<button class="icon-btn ok" type="button" data-action="unlock-user" data-id="${esc(u.id)}" data-tooltip="Unlock locked account">${ICON.unlock}</button>` : ""}
                <button class="icon-btn ok" type="button" data-action="assign-user-role" data-id="${esc(u.id)}" data-tooltip="Assign RBAC role">${ICON.shieldPlus}</button>
                <button class="icon-btn ${u.active ? "warn" : "ok"}" type="button" data-action="toggle-user" data-id="${esc(u.id)}" data-tooltip="${u.active ? "Disable account" : "Enable account"}">${u.active ? ICON.userSlash : ICON.userCheck}</button>
                <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(u.id)}" data-tooltip="Copy user ID">${ICON.copy}</button>
                <button class="icon-btn danger" type="button" data-action="delete-user" data-id="${esc(u.id)}" data-tooltip="Delete user">${ICON.trash}</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  $("user-search").addEventListener("input", (e) => {
    state.userSearchQuery = e.target.value;
    renderUsersTable();
  });

  document.querySelectorAll("#user-status-chips .chip-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.userFilterStatus = btn.dataset.userFilter;
      document
        .querySelectorAll("#user-status-chips .chip-btn")
        .forEach((b) => b.classList.toggle("active", b === btn));
      renderUsersTable();
    });
  });

  function openCreateUserDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "New User Identity",
      bodyHtml: `
        <form id="drawer-form-user">
          <div class="field">
            <label class="field-label" for="d-u-email">Email Address</label>
            <input type="email" id="d-u-email" placeholder="alice@acme.test" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-u-username">Username</label>
            <input type="text" id="d-u-username" placeholder="alice" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-u-name">Display Name (optional)</label>
            <input type="text" id="d-u-name" placeholder="Alice Rivera" />
          </div>
          <div class="field">
            <label class="field-label" for="d-u-password">Initial Password (min 8 chars, Argon2id hashed)</label>
            <input type="password" id="d-u-password" minlength="8" placeholder="Leave blank for passwordless / passkey-only" />
          </div>
          <label class="checkbox-pill">
            <input type="checkbox" id="d-u-verified" checked />
            Mark email as verified
          </label>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-user">Create User</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const emailEl = drawer.querySelector("#d-u-email");
        const userEl = drawer.querySelector("#d-u-username");
        let userTouched = false;
        userEl.addEventListener("input", () => (userTouched = true));
        emailEl.addEventListener("input", () => {
          if (!userTouched && emailEl.value.includes("@")) {
            userEl.value = emailEl.value.split("@")[0].replace(/[^a-zA-Z0-9._-]/g, "");
          }
        });
        emailEl.focus();

        drawer.querySelector("#drawer-form-user").addEventListener("submit", async (e) => {
          e.preventDefault();
          const pwd = drawer.querySelector("#d-u-password").value;
          const payload = {
            email: emailEl.value.trim(),
            username: userEl.value.trim(),
            display_name: drawer.querySelector("#d-u-name").value.trim() || null,
            password: pwd ? pwd : null,
            email_verified: drawer.querySelector("#d-u-verified").checked,
          };
          try {
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/users`, {
              method: "POST",
              body: payload,
            });
            toast(`Created user ${created.email}`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  async function inspectUserDrawer(user) {
    const roles = state.userRoles[user.id] || [];
    let sessions = [];
    let pats = [];
    try {
      [sessions, pats] = await Promise.all([
        api(`/api/v1/users/${user.id}/sessions`),
        api(`/api/v1/users/${user.id}/pats`),
      ]);
    } catch {
      // non-fatal
    }
    const isLocked = user.locked_until && new Date(user.locked_until).getTime() > Date.now();
    openDrawer({
      title: user.display_name || user.email,
      bodyHtml: `
        <div class="kv-list">
          <div class="kv-row"><span class="k">User ID</span><span class="v mono">${esc(user.id)}</span></div>
          <div class="kv-row"><span class="k">Email</span><span class="v">${esc(user.email)}</span></div>
          <div class="kv-row"><span class="k">Username</span><span class="v mono">${esc(user.username)}</span></div>
          <div class="kv-row"><span class="k">Status</span><span class="v">${isLocked ? `<span class="badge warn">Locked</span>` : user.active ? `<span class="badge ok">Active</span>` : `<span class="badge danger">Disabled</span>`}</span></div>
          <div class="kv-row"><span class="k">Failed Logins</span><span class="v mono">${esc(user.failed_login_attempts || 0)}</span></div>
          <div class="kv-row"><span class="k">Active Sessions</span><span class="v mono">${sessions.length}</span></div>
          <div class="kv-row"><span class="k">Assigned Roles</span><span class="v">${roles.length ? roles.map((r) => `<span class="badge blue" style="margin-left:4px;">${esc(r.name)}</span>`).join("") : "None"}</span></div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
          ${isLocked ? `<button class="btn btn-secondary btn-sm" type="button" id="d-unlock-user">Unlock Account</button>` : ""}
          <button class="btn btn-danger btn-sm" type="button" id="d-revoke-sessions">Revoke All Sessions (${sessions.length})</button>
          <button class="btn btn-secondary btn-sm" type="button" id="d-issue-pat">+ Issue Personal Access Token</button>
        </div>
        <div id="d-pat-secret-wrap" class="secret-callout hidden">
          <div class="secret-callout-head"><span>One-Time PAT Token (copy now)</span></div>
          <pre class="code-box" id="d-pat-secret-pre"></pre>
        </div>
        ${pats.length ? `<div style="margin-bottom:14px;"><strong style="font-size:12px;">Personal Access Tokens (${pats.length})</strong><div style="margin-top:6px;display:grid;gap:6px;">${pats.map((p) => `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 10px;border-radius:8px;background:var(--bg-subtle);border:1px solid var(--border);font-size:12px;"><span><strong>${esc(p.name)}</strong> <span class="mono muted">${esc(p.token_prefix)}…</span></span>${p.revoked_at ? `<span class="badge danger">Revoked</span>` : `<button class="btn btn-danger btn-sm" type="button" data-revoke-pat="${esc(p.id)}">Revoke</button>`}</div>`).join("")}</div></div>` : ""}
        <h4 style="margin:14px 0 10px;font-size:13px;">Update Profile or Reset Password</h4>
        <form id="drawer-form-edit-user">
          <div class="field">
            <label class="field-label" for="d-eu-name">Display Name</label>
            <input type="text" id="d-eu-name" value="${esc(user.display_name || "")}" />
          </div>
          <div class="field">
            <label class="field-label" for="d-eu-pwd">New Password (enforces org password policy)</label>
            <input type="password" id="d-eu-pwd" minlength="8" placeholder="Leave blank to keep current password" />
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Close</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-edit-user">Save Updates</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const unlockBtn = drawer.querySelector("#d-unlock-user");
        if (unlockBtn) {
          unlockBtn.addEventListener("click", async () => {
            try {
              await api(`/api/v1/users/${user.id}/unlock`, { method: "POST" });
              toast(`Unlocked ${user.email}`, "success");
              closeDrawer();
              await loadOrgScopeData();
            } catch (err) {
              toast(err.message, "error");
            }
          });
        }
        drawer.querySelector("#d-revoke-sessions").addEventListener("click", async () => {
          try {
            const res = await api(`/api/v1/users/${user.id}/sessions`, { method: "DELETE" });
            toast(`Revoked ${res.revoked_count} active session(s)`, "success");
            inspectUserDrawer(user);
          } catch (err) {
            toast(err.message, "error");
          }
        });
        drawer.querySelector("#d-issue-pat").addEventListener("click", async () => {
          try {
            const res = await api(`/api/v1/users/${user.id}/pats`, {
              method: "POST",
              body: { name: `cli-pat-${Date.now().toString().slice(-4)}`, scopes: ["openid", "profile", "email"], expires_in_days: 90 },
            });
            drawer.querySelector("#d-pat-secret-pre").textContent = res.token;
            drawer.querySelector("#d-pat-secret-wrap").classList.remove("hidden");
            toast("Personal Access Token created — copy it now!", "success");
          } catch (err) {
            toast(err.message, "error");
          }
        });
        drawer.querySelectorAll("[data-revoke-pat]").forEach((b) => {
          b.addEventListener("click", async () => {
            try {
              await api(`/api/v1/pats/${b.dataset.revokePat}`, { method: "DELETE" });
              toast("PAT revoked", "success");
              inspectUserDrawer(user);
            } catch (err) {
              toast(err.message, "error");
            }
          });
        });
        drawer.querySelector("#drawer-form-edit-user").addEventListener("submit", async (e) => {
          e.preventDefault();
          const pwd = drawer.querySelector("#d-eu-pwd").value;
          const payload = {
            display_name: drawer.querySelector("#d-eu-name").value.trim(),
            ...(pwd ? { password: pwd } : {}),
          };
          try {
            await api(`/api/v1/users/${user.id}`, { method: "PUT", body: payload });
            toast(`Updated ${user.email}`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openInviteUserDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Invite User to Organization",
      bodyHtml: `
        <form id="drawer-form-invite">
          <div class="field">
            <label class="field-label" for="d-inv-email">Recipient Email</label>
            <input type="email" id="d-inv-email" placeholder="new.teammate@acme.test" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-inv-role">Optional Auto-Assigned Role</label>
            <select id="d-inv-role">
              <option value="">No initial role</option>
              ${state.roles.map((r) => `<option value="${esc(r.id)}">${esc(r.name)}</option>`).join("")}
            </select>
          </div>
          <div id="d-inv-result" class="secret-callout hidden">
            <div class="secret-callout-head"><span>Invitation Link (also captured in Dev Outbox)</span></div>
            <pre class="code-box" id="d-inv-url"></pre>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Close</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-invite">Send Invitation</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#d-inv-email").focus();
        drawer.querySelector("#drawer-form-invite").addEventListener("submit", async (e) => {
          e.preventDefault();
          const roleId = drawer.querySelector("#d-inv-role").value || null;
          try {
            const inv = await api(`/api/v1/orgs/${state.activeOrgId}/invitations`, {
              method: "POST",
              body: { email: drawer.querySelector("#d-inv-email").value.trim(), role_id: roleId },
            });
            drawer.querySelector("#d-inv-url").textContent = inv.accept_url;
            drawer.querySelector("#d-inv-result").classList.remove("hidden");
            toast(`Invitation sent to ${inv.email}`, "success");
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  $("btn-new-user").addEventListener("click", openCreateUserDrawer);
  $("btn-invite-user").addEventListener("click", openInviteUserDrawer);

  // =========================================================================
  // TAB: Roles, Permissions & Groups
  // =========================================================================
  function renderRolesTable() {
    const tbody = $("roles-tbody");
    $("roles-total-badge").textContent = `${state.roles.length} role${state.roles.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeProjectId) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No project selected</strong>Select or create a project to manage RBAC roles.</td></tr>`;
    } else if (!state.roles.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No roles defined</strong>Click "+ New Role" to define project roles.</td></tr>`;
    } else {
      tbody.innerHTML = state.roles
        .map((r) => {
          const perms = state.rolePermissions[r.id] || [];
          const permsHtml = perms.length
            ? `<div class="role-list">${perms
                .map(
                  (p) => `
                    <span class="role-chip" style="background:var(--emerald-soft);border-color:rgba(16,185,129,0.35);color:#34d399;">
                      ${esc(p.name)}
                      <button class="chip-remove" type="button" data-action="detach-role-perm" data-role-id="${esc(r.id)}" data-perm-id="${esc(p.id)}" data-tooltip="Detach permission ${esc(p.name)}">×</button>
                    </span>
                  `
                )
                .join("")}</div>`
            : `<span class="muted">None attached</span>`;
          return `
            <tr>
              <td><span class="badge blue">${esc(r.name)}</span></td>
              <td>${permsHtml}</td>
              <td class="muted">${esc(r.description || "—")}</td>
              <td class="muted">${esc(fmtDate(r.created_at))}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn ok" type="button" data-action="attach-role-perm" data-id="${esc(r.id)}" data-tooltip="Attach permission to role">${ICON.key}</button>
                  <button class="icon-btn ok" type="button" data-action="assign-specific-role" data-id="${esc(r.id)}" data-tooltip="Assign role to user">${ICON.shieldPlus}</button>
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(r.id)}" data-tooltip="Copy role ID">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-role" data-id="${esc(r.id)}" data-tooltip="Delete role">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");
    }

    // Project Permissions table
    const pBody = $("permissions-tbody");
    $("perms-total-badge").textContent = `${state.permissions.length} permission${state.permissions.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeProjectId) {
      pBody.innerHTML = `<tr><td colspan="3" class="empty-state">Select a project to manage permissions.</td></tr>`;
    } else if (!state.permissions.length) {
      pBody.innerHTML = `<tr><td colspan="3" class="empty-state"><strong>No permissions yet</strong>Click "+ New Permission" (e.g. billing:read).</td></tr>`;
    } else {
      pBody.innerHTML = state.permissions
        .map(
          (p) => `
            <tr>
              <td><span class="badge ok">${esc(p.name)}</span></td>
              <td class="muted">${esc(p.description || "—")}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(p.name)}" data-tooltip="Copy permission name">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-permission" data-id="${esc(p.id)}" data-tooltip="Delete permission">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `
        )
        .join("");
    }

    // Organization Groups table
    const gBody = $("groups-tbody");
    $("groups-total-badge").textContent = `${state.groups.length} group${state.groups.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      gBody.innerHTML = `<tr><td colspan="3" class="empty-state">Select an organization to manage groups.</td></tr>`;
    } else if (!state.groups.length) {
      gBody.innerHTML = `<tr><td colspan="3" class="empty-state"><strong>No groups yet</strong>Create groups to assign roles to teams at once.</td></tr>`;
    } else {
      gBody.innerHTML = state.groups
        .map((g) => {
          const det = state.groupDetails[g.id] || { members: [], roles: [] };
          const roleChips = det.roles.map((r) => `<span class="badge blue" style="margin-right:4px;">${esc(r.name)}</span>`).join("");
          return `
            <tr>
              <td>
                <strong>${esc(g.name)}</strong>
                <div class="muted" style="font-size:12px;">${esc(g.description || "—")}</div>
              </td>
              <td>
                <div class="muted" style="font-size:12px;margin-bottom:4px;">${det.members.length} member(s)</div>
                <div>${roleChips || `<span class="muted">No roles</span>`}</div>
              </td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn" type="button" data-action="manage-group" data-id="${esc(g.id)}" data-tooltip="Manage group members & roles">${ICON.users}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-group" data-id="${esc(g.id)}" data-tooltip="Delete group">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");
    }
  }

  function openCreatePermissionDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeProjectId) return toast("Select or create a project first", "error");
    const presets = ["billing:read", "billing:write", "users:manage", "projects:admin", "audit:read", "docs:write"];
    openDrawer({
      title: "New Project Permission",
      bodyHtml: `
        <form id="drawer-form-perm">
          <div class="field">
            <label class="field-label">Quick Presets</label>
            <div class="filter-chips">${presets.map((p) => `<button class="chip-btn" type="button" data-perm-preset="${esc(p)}">${esc(p)}</button>`).join("")}</div>
          </div>
          <div class="field">
            <label class="field-label" for="d-p-name">Permission Name</label>
            <input type="text" id="d-p-name" placeholder="billing:read" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-p-desc">Description</label>
            <textarea id="d-p-desc" rows="2" placeholder="Read access to billing & invoices"></textarea>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-perm">Create Permission</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const nameEl = drawer.querySelector("#d-p-name");
        drawer.querySelectorAll("[data-perm-preset]").forEach((b) => {
          b.addEventListener("click", () => { nameEl.value = b.dataset.permPreset; nameEl.focus(); });
        });
        nameEl.focus();
        drawer.querySelector("#drawer-form-perm").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/projects/${state.activeProjectId}/permissions`, {
              method: "POST",
              body: { name: nameEl.value.trim(), description: drawer.querySelector("#d-p-desc").value.trim() || null },
            });
            toast(`Created permission "${created.name}"`, "success");
            closeDrawer();
            await loadProjectScopeData();
            renderActiveTab();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openAttachPermissionDrawer(roleId) {
    if (!state.permissions.length) return toast("Create a project permission first", "error");
    const role = state.roles.find((r) => r.id === roleId);
    openDrawer({
      title: `Attach Permission → ${role ? role.name : "Role"}`,
      bodyHtml: `
        <form id="drawer-form-attach-perm">
          <div class="field">
            <label class="field-label" for="d-ap-perm">Select Project Permission</label>
            <select id="d-ap-perm" required>${state.permissions.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("")}</select>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-attach-perm">Attach Permission</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#drawer-form-attach-perm").addEventListener("submit", async (e) => {
          e.preventDefault();
          const pid = drawer.querySelector("#d-ap-perm").value;
          try {
            await api(`/api/v1/roles/${roleId}/permissions/${pid}`, { method: "POST" });
            toast("Permission attached to role", "success");
            closeDrawer();
            await loadProjectScopeData();
            renderActiveTab();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openCreateGroupDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "New Organization Group",
      bodyHtml: `
        <form id="drawer-form-group">
          <div class="field">
            <label class="field-label" for="d-g-name">Group Name</label>
            <input type="text" id="d-g-name" placeholder="Platform Engineering" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-g-desc">Description</label>
            <textarea id="d-g-desc" rows="2" placeholder="Core infrastructure engineers"></textarea>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-group">Create Group</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#d-g-name").focus();
        drawer.querySelector("#drawer-form-group").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/groups`, {
              method: "POST",
              body: { name: drawer.querySelector("#d-g-name").value.trim(), description: drawer.querySelector("#d-g-desc").value.trim() || null },
            });
            toast(`Created group "${created.name}"`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openManageGroupDrawer(group) {
    const det = state.groupDetails[group.id] || { members: [], roles: [] };
    openDrawer({
      title: `Group · ${group.name}`,
      bodyHtml: `
        <div class="field">
          <label class="field-label">Members (${det.members.length})</label>
          <div class="role-list" style="margin-bottom:10px;">${det.members.length ? det.members.map((u) => `<span class="role-chip">${esc(u.email)} <button class="chip-remove" type="button" data-gm-rem="${esc(u.id)}">×</button></span>`).join("") : `<span class="muted">No members yet</span>`}</div>
          ${state.users.length ? `<div style="display:flex;gap:8px;"><select id="d-gm-user">${state.users.map((u) => `<option value="${esc(u.id)}">${esc(u.email)}</option>`).join("")}</select><button class="btn btn-secondary btn-sm" type="button" id="d-gm-add">Add</button></div>` : ""}
        </div>
        <div class="field" style="margin-top:18px;">
          <label class="field-label">Assigned Roles (${det.roles.length})</label>
          <div class="role-list" style="margin-bottom:10px;">${det.roles.length ? det.roles.map((r) => `<span class="role-chip">${esc(r.name)} <button class="chip-remove" type="button" data-gr-rem="${esc(r.id)}">×</button></span>`).join("") : `<span class="muted">No roles assigned</span>`}</div>
          ${state.roles.length ? `<div style="display:flex;gap:8px;"><select id="d-gr-role">${state.roles.map((r) => `<option value="${esc(r.id)}">${esc(r.name)}</option>`).join("")}</select><button class="btn btn-secondary btn-sm" type="button" id="d-gr-add">Assign</button></div>` : `<span class="muted">Select a project with roles to assign.</span>`}
        </div>
      `,
      footHtml: `<button class="btn btn-secondary" type="button" id="d-close">Done</button>`,
      onMount(drawer) {
        drawer.querySelector("#d-close").addEventListener("click", closeDrawer);
        const addMemberBtn = drawer.querySelector("#d-gm-add");
        if (addMemberBtn) {
          addMemberBtn.addEventListener("click", async () => {
            try {
              const uid = drawer.querySelector("#d-gm-user").value;
              await api(`/api/v1/groups/${group.id}/members/${uid}`, { method: "POST" });
              toast("Member added to group", "success");
              await loadAllGroupDetails();
              renderRolesTable();
              openManageGroupDrawer(group);
            } catch (err) { toast(err.message, "error"); }
          });
        }
        drawer.querySelectorAll("[data-gm-rem]").forEach((b) => {
          b.addEventListener("click", async () => {
            try {
              await api(`/api/v1/groups/${group.id}/members/${b.dataset.gmRem}`, { method: "DELETE" });
              toast("Member removed from group", "success");
              await loadAllGroupDetails();
              renderRolesTable();
              openManageGroupDrawer(group);
            } catch (err) { toast(err.message, "error"); }
          });
        });
        const addRoleBtn = drawer.querySelector("#d-gr-add");
        if (addRoleBtn) {
          addRoleBtn.addEventListener("click", async () => {
            try {
              const rid = drawer.querySelector("#d-gr-role").value;
              await api(`/api/v1/groups/${group.id}/roles/${rid}`, { method: "POST" });
              toast("Role assigned to group", "success");
              await loadAllGroupDetails();
              renderRolesTable();
              openManageGroupDrawer(group);
            } catch (err) { toast(err.message, "error"); }
          });
        }
        drawer.querySelectorAll("[data-gr-rem]").forEach((b) => {
          b.addEventListener("click", async () => {
            try {
              await api(`/api/v1/groups/${group.id}/roles/${b.dataset.grRem}`, { method: "DELETE" });
              toast("Role revoked from group", "success");
              await loadAllGroupDetails();
              renderRolesTable();
              openManageGroupDrawer(group);
            } catch (err) { toast(err.message, "error"); }
          });
        });
      },
    });
  }

  $("btn-new-permission").addEventListener("click", openCreatePermissionDrawer);
  $("btn-new-group").addEventListener("click", openCreateGroupDrawer);

  function openCreateRoleDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeProjectId) return toast("Select or create a project first", "error");
    const presets = [
      { name: "admin", desc: "Full administrative access across this project" },
      { name: "developer", desc: "Read/write access to application resources and APIs" },
      { name: "viewer", desc: "Read-only access to dashboards and records" },
      { name: "billing:read", desc: "Inspect invoices, plans, and usage telemetry" },
      { name: "billing:write", desc: "Manage subscriptions and payment methods" },
      { name: "users:manage", desc: "Invite, suspend, and manage tenant users" },
      { name: "support", desc: "Customer support and troubleshooting access" },
    ];
    const presetHtml = presets
      .map(
        (p) =>
          `<button class="chip-btn" type="button" data-role-preset="${esc(p.name)}" data-role-desc="${esc(p.desc)}">${esc(p.name)}</button>`
      )
      .join("");

    openDrawer({
      title: "New RBAC Role",
      bodyHtml: `
        <div class="auth-notice" style="padding:12px 14px;margin-bottom:16px;">
          <div>
            <strong style="font-size:12.5px;">How RBAC Roles &amp; Permissions Work</strong>
            <p style="font-size:12px;margin:3px 0 0;">
              Roles are project-scoped labels automatically emitted in every user's JWT <span class="mono">"roles": [...]</span> claim.
              Use broad roles (<span class="mono">admin</span>, <span class="mono">viewer</span>) or fine-grained <span class="mono">resource:action</span> permissions (<span class="mono">billing:read</span>),
              or expand roles into custom claims with a Wasmtime hook.
              <a href="/docs/rbac-roles" target="_blank" rel="noopener">Read RBAC Guide →</a>
            </p>
          </div>
        </div>
        <form id="drawer-form-role">
          <div class="field">
            <label class="field-label">Quick Presets (click to fill)</label>
            <div class="filter-chips" id="d-role-presets">${presetHtml}</div>
          </div>
          <div class="field">
            <label class="field-label" for="d-r-name">Role or Permission Name</label>
            <input type="text" id="d-r-name" placeholder="e.g. admin, editor, billing:read" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-r-desc">Description</label>
            <textarea id="d-r-desc" rows="3" placeholder="What this role authorizes in your application"></textarea>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-role">Create Role</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const nameEl = drawer.querySelector("#d-r-name");
        const descEl = drawer.querySelector("#d-r-desc");
        drawer.querySelectorAll("[data-role-preset]").forEach((btn) => {
          btn.addEventListener("click", () => {
            nameEl.value = btn.dataset.rolePreset;
            descEl.value = btn.dataset.roleDesc;
            drawer
              .querySelectorAll("[data-role-preset]")
              .forEach((b) => b.classList.toggle("active", b === btn));
            nameEl.focus();
          });
        });
        nameEl.focus();
        drawer.querySelector("#drawer-form-role").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/projects/${state.activeProjectId}/roles`, {
              method: "POST",
              body: {
                name: nameEl.value.trim(),
                description: descEl.value.trim() || null,
              },
            });
            toast(`Created role "${created.name}"`, "success");
            closeDrawer();
            await loadProjectScopeData();
            renderActiveTab();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openAssignRoleDrawer({ presetUserId = "", presetRoleId = "" } = {}) {
    if (!state.connected) return openAuthModal();
    if (!state.users.length) return toast("Create a user in this organization first", "error");
    if (!state.roles.length) return toast("Create a role in the active project first", "error");

    const userOpts = state.users
      .map(
        (u) =>
          `<option value="${esc(u.id)}" ${u.id === presetUserId ? "selected" : ""}>${esc(u.email)} (${esc(u.username)})</option>`
      )
      .join("");
    const roleOpts = state.roles
      .map(
        (r) =>
          `<option value="${esc(r.id)}" ${r.id === presetRoleId ? "selected" : ""}>${esc(r.name)}</option>`
      )
      .join("");

    openDrawer({
      title: "Assign RBAC Role to User",
      bodyHtml: `
        <form id="drawer-form-assign">
          <div class="field">
            <label class="field-label" for="d-as-user">Target User</label>
            <select id="d-as-user" required>${userOpts}</select>
          </div>
          <div class="field">
            <label class="field-label" for="d-as-role">Project Role</label>
            <select id="d-as-role" required>${roleOpts}</select>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-assign">Assign Role</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#drawer-form-assign").addEventListener("submit", async (e) => {
          e.preventDefault();
          const uid = drawer.querySelector("#d-as-user").value;
          const rid = drawer.querySelector("#d-as-role").value;
          try {
            await api(`/api/v1/users/${uid}/roles/${rid}`, { method: "POST" });
            toast("Role assigned to user", "success");
            closeDrawer();
            await loadAllUserRoles();
            renderActiveTab();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  $("btn-new-role").addEventListener("click", openCreateRoleDrawer);
  $("btn-assign-role").addEventListener("click", () => openAssignRoleDrawer());

  // =========================================================================
  // TAB: OAuth 2.1 Clients
  // =========================================================================
  function renderClientsTable() {
    const tbody = $("clients-tbody");
    $("clients-total-badge").textContent = `${state.clients.length} client${state.clients.length === 1 ? "" : "s"}`;

    if (!state.connected || !state.activeProjectId) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No project selected</strong>Select or create a project to manage OAuth 2.1 clients.</td></tr>`;
      return;
    }
    if (!state.clients.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No OAuth 2.1 clients registered</strong>Click "+ New OAuth Client" to register an app or AI agent.</td></tr>`;
      return;
    }

    const q = (state.clientSearchQuery || "").trim().toLowerCase();
    const filteredClients = state.clients.filter(
      (c) =>
        !q ||
        String(c.name || "").toLowerCase().includes(q) ||
        String(c.client_id || "").toLowerCase().includes(q) ||
        String(c.client_type || "").toLowerCase().includes(q)
    );
    if (!filteredClients.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No matching OAuth 2.1 clients</strong>Try adjusting your search query.</td></tr>`;
      return;
    }

    tbody.innerHTML = filteredClients
      .map((c) => {
        const isConf = String(c.client_type || "").toLowerCase() === "confidential";
        const typeBadge = isConf
          ? `<span class="badge purple">Confidential</span>`
          : `<span class="badge ok">Public (PKCE)</span>`;
        const grantsHtml = (c.grant_types || [])
          .map((g) => {
            const short = g.includes("token-exchange")
              ? "token-exchange"
              : g.includes("device_code")
              ? "device_code"
              : g;
            return `<span class="badge" style="margin:2px 4px 2px 0;">${esc(short)}</span>`;
          })
          .join("");

        return `
          <tr>
            <td><strong>${esc(c.name)}</strong></td>
            <td class="mono">${esc(c.client_id)}</td>
            <td>${typeBadge}</td>
            <td>${grantsHtml || "—"}</td>
            <td>
              <div class="actions-cell">
                <button class="icon-btn ok" type="button" data-action="inspect-client" data-id="${esc(c.id)}" data-tooltip="Inspect client & copy curl quickstart">${ICON.terminal}</button>
                <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(c.client_id)}" data-tooltip="Copy client_id">${ICON.copy}</button>
                <button class="icon-btn danger" type="button" data-action="delete-client" data-id="${esc(c.id)}" data-tooltip="Delete OAuth client">${ICON.trash}</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function openCreateClientDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeProjectId) return toast("Select or create a project first", "error");
    openDrawer({
      title: "New OAuth 2.1 Client",
      bodyHtml: `
        <form id="drawer-form-client">
          <div class="field">
            <label class="field-label" for="d-c-name">Application Name</label>
            <input type="text" id="d-c-name" placeholder="Web Dashboard SPA" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-c-id">Custom Client ID (optional)</label>
            <input type="text" id="d-c-id" placeholder="Leave blank to auto-generate kw_client_…" />
          </div>
          <div class="field">
            <label class="field-label" for="d-c-type">Client Type</label>
            <select id="d-c-type">
              <option value="public">Public (SPA / Mobile — PKCE S256)</option>
              <option value="confidential">Confidential (Backend / Service / AI Agent)</option>
            </select>
          </div>
          <div class="field">
            <label class="field-label" for="d-c-uris">Redirect URIs (one per line or comma-separated)</label>
            <textarea id="d-c-uris" rows="2" placeholder="http://localhost:8080/login">http://localhost:8080/login</textarea>
          </div>
          <div class="field">
            <label class="field-label" for="d-c-scopes">Allowed Scopes (space or comma-separated)</label>
            <input type="text" id="d-c-scopes" value="openid profile email offline_access" />
          </div>
          <div class="field">
            <label class="field-label">Enabled Grant Types</label>
            <div class="checkbox-grid">
              <label class="checkbox-pill"><input type="checkbox" name="grant" value="authorization_code" checked />authorization_code</label>
              <label class="checkbox-pill"><input type="checkbox" name="grant" value="refresh_token" checked />refresh_token</label>
              <label class="checkbox-pill"><input type="checkbox" name="grant" value="client_credentials" />client_credentials</label>
              <label class="checkbox-pill"><input type="checkbox" name="grant" value="urn:ietf:params:oauth:grant-type:token-exchange" />RFC 8693 token-exchange</label>
              <label class="checkbox-pill"><input type="checkbox" name="grant" value="urn:ietf:params:oauth:grant-type:device_code" />RFC 8628 device_code</label>
            </div>
          </div>
          <div class="field">
            <label class="field-label" for="d-c-post-logout">Post-Logout Redirect URIs (optional, OIDC Logout)</label>
            <input type="text" id="d-c-post-logout" placeholder="https://app.example.com/signed-out" />
          </div>
          <div class="field">
            <label class="field-label" for="d-c-bcl">Back-Channel Logout URI (optional, RFC 8417)</label>
            <input type="url" id="d-c-bcl" placeholder="https://app.example.com/oidc/backchannel-logout" />
          </div>
          <div class="field">
            <label class="field-label" for="d-c-pem">Public Key PEM (optional — RFC 7523 private_key_jwt)</label>
            <textarea id="d-c-pem" rows="3" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"></textarea>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-client">Register Client</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#d-c-name").focus();
        drawer.querySelector("#drawer-form-client").addEventListener("submit", async (e) => {
          e.preventDefault();
          const uris = drawer
            .querySelector("#d-c-uris")
            .value.split(/[\n,]+/)
            .map((s) => s.trim())
            .filter(Boolean);
          const scopes = drawer
            .querySelector("#d-c-scopes")
            .value.split(/[\s,]+/)
            .map((s) => s.trim())
            .filter(Boolean);
          const grants = Array.from(
            drawer.querySelectorAll('input[name="grant"]:checked')
          ).map((cb) => cb.value);

          const customId = drawer.querySelector("#d-c-id").value.trim();
          const pubPem = drawer.querySelector("#d-c-pem").value.trim();
          const postLogoutUris = drawer
            .querySelector("#d-c-post-logout")
            .value.split(/[\n,]+/)
            .map((s) => s.trim())
            .filter(Boolean);
          const bclUri = drawer.querySelector("#d-c-bcl").value.trim();
          const payload = {
            name: drawer.querySelector("#d-c-name").value.trim(),
            ...(customId ? { client_id: customId } : {}),
            client_type: drawer.querySelector("#d-c-type").value,
            redirect_uris: uris,
            allowed_scopes: scopes,
            grant_types: grants,
            ...(pubPem ? { public_key_pem: pubPem } : {}),
            ...(postLogoutUris.length ? { post_logout_redirect_uris: postLogoutUris } : {}),
            ...(bclUri ? { backchannel_logout_uri: bclUri } : {}),
          };
          try {
            const res = await api(`/api/v1/projects/${state.activeProjectId}/clients`, {
              method: "POST",
              body: payload,
            });
            toast(`Registered client "${res.client.name}"`, "success");
            if (res.client_secret) {
              state.lastCreatedSecret = res.client_secret;
              $("client-secret-pre").textContent =
                `client_id:     ${res.client.client_id}\nclient_secret: ${res.client_secret}`;
              $("client-secret-box").classList.remove("hidden");
            }
            closeDrawer();
            await loadProjectScopeData();
            renderActiveTab();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function inspectClientDrawer(client) {
    const origin = window.location.origin;
    const grants = client.grant_types || [];
    const scopes = (client.allowed_scopes || ["openid"]).join(" ");
    let snippet = "";

    if (grants.includes("client_credentials")) {
      snippet = `curl -sS -X POST ${origin}/oauth2/token \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=client_credentials" \\\n  -d "client_id=${client.client_id}" \\\n  -d "client_secret=<CLIENT_SECRET>" \\\n  -d "scope=${scopes}"`;
    } else if (grants.includes("urn:ietf:params:oauth:grant-type:token-exchange")) {
      snippet = `curl -sS -X POST ${origin}/oauth2/token \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \\\n  -d "client_id=${client.client_id}" \\\n  -d "client_secret=<CLIENT_SECRET>" \\\n  -d "subject_token=<USER_ACCESS_TOKEN>" \\\n  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \\\n  -d "scope=openid profile"`;
    } else {
      const redir = client.redirect_uris?.[0] || `${origin}/login`;
      snippet = `# 1. Start OAuth 2.1 Authorization Code + PKCE S256\n${origin}/oauth2/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(redir)}&scope=${encodeURIComponent(scopes)}&code_challenge=<S256_CHALLENGE>&code_challenge_method=S256\n\n# 2. Exchange authorization code for EdDSA JWT\ncurl -sS -X POST ${origin}/oauth2/token \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=${client.client_id}" \\\n  -d "code=<AUTH_CODE>" \\\n  -d "redirect_uri=${redir}" \\\n  -d "code_verifier=<PKCE_VERIFIER>"`;
    }

    openDrawer({
      title: client.name,
      bodyHtml: `
        <div class="kv-list">
          <div class="kv-row"><span class="k">Client ID</span><span class="v mono">${esc(client.client_id)}</span></div>
          <div class="kv-row"><span class="k">Record ID</span><span class="v mono">${esc(client.id)}</span></div>
          <div class="kv-row"><span class="k">Type</span><span class="v">${esc(client.client_type)}</span></div>
          <div class="kv-row"><span class="k">Allowed Scopes</span><span class="v mono">${esc(scopes)}</span></div>
          <div class="kv-row"><span class="k">Grant Types</span><span class="v mono">${esc(grants.join(", "))}</span></div>
          <div class="kv-row"><span class="k">Redirect URIs</span><span class="v mono">${esc((client.redirect_uris || []).join("\n") || "None")}</span></div>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin:16px 0 8px;">
          <strong style="font-size:12.5px;">Quickstart Integration Snippet</strong>
          <button class="btn btn-secondary btn-sm" type="button" id="d-copy-curl">Copy Snippet</button>
        </div>
        <pre class="code-box">${esc(snippet)}</pre>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-close">Close</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-close").addEventListener("click", closeDrawer);
        drawer
          .querySelector("#d-copy-curl")
          .addEventListener("click", () => copyText(snippet, "Integration snippet copied"));
      },
    });
  }

  $("btn-new-client").addEventListener("click", openCreateClientDrawer);
  $("btn-copy-secret").addEventListener("click", () => {
    if (state.lastCreatedSecret) copyText(state.lastCreatedSecret, "Client secret copied");
  });
  $("btn-dismiss-secret").addEventListener("click", () => {
    state.lastCreatedSecret = "";
    $("client-secret-box").classList.add("hidden");
  });

  // =========================================================================
  // TAB: AI Agents & MCP Identity (RFC 8693 / 7591 / 8707 / 9728 + Kill Switch)
  // =========================================================================
  function formatActChain(act) {
    const hops = [];
    let cur = act;
    while (cur && typeof cur === "object") {
      if (cur.sub) hops.push(cur.sub);
      cur = cur.act;
    }
    return hops.length ? hops.reverse().join(" → ") : "—";
  }

  function renderAgentsTab() {
    const agentsBody = $("agents-tbody");
    const delBody = $("delegations-tbody");
    if (!agentsBody || !delBody) return;

    const activeDelCount = state.delegations.filter((d) => d.active).length;
    const suspendedCount = state.agents.filter((a) => a.client?.agent_suspended).length;

    if ($("kpi-agents-total")) $("kpi-agents-total").textContent = String(state.agents.length);
    if ($("kpi-delegations-active")) $("kpi-delegations-active").textContent = String(activeDelCount);
    if ($("kpi-agents-suspended")) $("kpi-agents-suspended").textContent = String(suspendedCount);
    if ($("agents-total-badge")) {
      $("agents-total-badge").textContent = `${state.agents.length} agent${state.agents.length === 1 ? "" : "s"}`;
    }
    if ($("delegations-total-badge")) {
      $("delegations-total-badge").textContent = `${state.delegations.length} delegation${state.delegations.length === 1 ? "" : "s"}`;
    }

    if (!state.connected || !state.activeOrgId) {
      agentsBody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>Admin API disconnected</strong>Connect with your Admin API Key to manage AI agents.</td></tr>`;
      delBody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No organization selected</strong></td></tr>`;
      return;
    }

    if (!state.agents.length) {
      agentsBody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No AI agents registered in this organization</strong>Click "+ Register AI Agent" or POST to <code>/oauth2/register</code> (RFC 7591).</td></tr>`;
    } else {
      const aq = (state.agentSearchQuery || "").trim().toLowerCase();
      const filteredAgents = state.agents.filter(
        (item) =>
          !aq ||
          String(item.client?.name || "").toLowerCase().includes(aq) ||
          String(item.client?.client_id || "").toLowerCase().includes(aq)
      );
      if (!filteredAgents.length) {
        agentsBody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No matching AI agents</strong>Try adjusting your search query.</td></tr>`;
      } else {
      agentsBody.innerHTML = filteredAgents
        .map((item) => {
          const c = item.client;
          const suspended = Boolean(c.agent_suspended);
          const statusBadge = suspended
            ? `<span class="badge danger">Suspended (Kill Switch)</span>`
            : `<span class="badge ok">Active</span>`;
          const ttlLabel = c.agent_max_ttl_secs ? `${c.agent_max_ttl_secs}s max TTL` : "Default TTL";
          const resList = (c.agent_allowed_resources || []).length
            ? c.agent_allowed_resources.map((r) => `<span class="badge" style="margin:2px 4px 2px 0;">${esc(r)}</span>`).join("")
            : `<span class="muted">Any RFC 8707 resource</span>`;
          const toggleBtn = suspended
            ? `<button class="icon-btn ok" type="button" data-action="resume-agent" data-id="${esc(c.id)}" data-tooltip="Resume AI agent (deactivate kill switch)">${ICON.power}</button>`
            : `<button class="icon-btn danger" type="button" data-action="suspend-agent" data-id="${esc(c.id)}" data-tooltip="KILL SWITCH: Suspend agent &amp; revoke all active tokens">${ICON.power}</button>`;

          return `
            <tr>
              <td><strong>${esc(c.name)}</strong><div class="muted" style="font-size:11.5px;">${esc((c.allowed_scopes || []).join(" "))}</div></td>
              <td class="mono">${esc(c.client_id)}</td>
              <td><div style="font-size:12px;margin-bottom:4px;"><strong>${esc(ttlLabel)}</strong></div>${resList}</td>
              <td><span class="badge ${item.active_delegations > 0 ? "ok" : ""}">${item.active_delegations} active</span> <span class="muted" style="font-size:11.5px;">(${item.total_delegations} total)</span></td>
              <td>${statusBadge}</td>
              <td>
                <div class="actions-cell">
                  ${toggleBtn}
                  <button class="icon-btn" type="button" data-action="inspect-agent" data-id="${esc(c.id)}" data-tooltip="Inspect agent &amp; RFC 8693 curl snippet">${ICON.terminal}</button>
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(c.client_id)}" data-tooltip="Copy agent client_id">${ICON.copy}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");
      }
    }

    if (!state.delegations.length) {
      delBody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No AI agent delegations yet</strong>When an AI agent exchanges a human token via RFC 8693, live delegation chains appear here.</td></tr>`;
    } else {
      delBody.innerHTML = state.delegations
        .map((d) => {
          const human = d.user_email || d.user_id;
          const chain = formatActChain(d.actor_chain);
          let statusBadge = `<span class="badge ok">Active</span>`;
          if (d.revoked_at) {
            statusBadge = `<span class="badge danger">Revoked (${esc(d.revoked_by || "admin")})</span>`;
          } else if (!d.active) {
            statusBadge = `<span class="badge">Expired</span>`;
          }
          const scopesHtml = String(d.scope || "")
            .split(/\s+/)
            .filter(Boolean)
            .map((s) => `<span class="badge purple" style="margin:2px 4px 2px 0;">${esc(s)}</span>`)
            .join("");
          const resHtml = d.resource ? `<div class="mono" style="font-size:11px;margin-top:4px;">aud: ${esc(d.resource)}</div>` : "";
          const revokeBtn = d.active
            ? `<button class="icon-btn danger" type="button" data-action="revoke-delegation" data-id="${esc(d.id)}" data-tooltip="Revoke this delegated token immediately">${ICON.trash}</button>`
            : `<span class="muted" style="font-size:11.5px;">—</span>`;

          return `
            <tr>
              <td><strong>${esc(human)}</strong><div class="mono muted" style="font-size:11px;">${esc(String(d.user_id).slice(0, 14))}…</div></td>
              <td><span class="mono" style="font-size:12px;">Human → ${esc(chain)}</span></td>
              <td>${scopesHtml}${resHtml}</td>
              <td class="mono" style="font-size:12px;">${esc(new Date(d.expires_at).toLocaleTimeString())}</td>
              <td>${statusBadge}</td>
              <td class="align-right"><div class="actions-cell">${revokeBtn}</div></td>
            </tr>
          `;
        })
        .join("");
    }
  }

  function openCreateAgentDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeProjectId) return toast("Select or create a project first", "error");
    openDrawer({
      title: "Register AI Agent (RFC 8693 / MCP)",
      bodyHtml: `
        <form id="drawer-form-agent">
          <div class="field">
            <label class="field-label" for="d-ag-name">AI Agent Name</label>
            <input type="text" id="d-ag-name" placeholder="NovaShop Shopping Assistant" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-ag-id">Agent Client ID (optional)</label>
            <input type="text" id="d-ag-id" placeholder="my-ai-assistant" />
          </div>
          <div class="field">
            <label class="field-label" for="d-ag-scopes">Allowed Delegatable Scopes (space-separated)</label>
            <input type="text" id="d-ag-scopes" value="openid profile email orders:read orders:create" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-ag-ttl">Max Delegated Token TTL (seconds, 30–900)</label>
            <input type="number" id="d-ag-ttl" min="30" max="900" value="300" />
          </div>
          <div class="field">
            <label class="field-label" for="d-ag-resources">Allowed RFC 8707 Resource URIs (one per line, optional)</label>
            <textarea id="d-ag-resources" rows="3" placeholder="http://localhost:3000/api&#10;https://mcp.example.com"></textarea>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-agent">Register AI Agent</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#drawer-form-agent").addEventListener("submit", async (e) => {
          e.preventDefault();
          const scopes = drawer.querySelector("#d-ag-scopes").value.trim().split(/\s+/).filter(Boolean);
          const resources = drawer
            .querySelector("#d-ag-resources")
            .value.split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean);
          const ttlRaw = Number(drawer.querySelector("#d-ag-ttl").value);
          const payload = {
            name: drawer.querySelector("#d-ag-name").value.trim(),
            client_id: drawer.querySelector("#d-ag-id").value.trim() || undefined,
            client_type: "confidential",
            allowed_scopes: scopes,
            grant_types: ["urn:ietf:params:oauth:grant-type:token-exchange"],
            is_agent: true,
            agent_max_ttl_secs: Number.isFinite(ttlRaw) && ttlRaw >= 30 ? ttlRaw : 300,
            agent_allowed_resources: resources,
          };
          try {
            const res = await api(`/api/v1/projects/${state.activeProjectId}/clients`, {
              method: "POST",
              body: payload,
            });
            toast(`Registered AI agent "${res.client.name}"`, "success");
            if (res.client_secret) {
              state.lastCreatedAgentSecret = res.client_secret;
              $("agent-secret-pre").textContent =
                `client_id:     ${res.client.client_id}\nclient_secret: ${res.client_secret}`;
              $("agent-secret-box").classList.remove("hidden");
            }
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  if ($("btn-new-agent")) $("btn-new-agent").addEventListener("click", openCreateAgentDrawer);
  if ($("btn-refresh-agents")) $("btn-refresh-agents").addEventListener("click", () => loadOrgScopeData());
  if ($("btn-copy-agent-secret")) {
    $("btn-copy-agent-secret").addEventListener("click", () => {
      if (state.lastCreatedAgentSecret) copyText(state.lastCreatedAgentSecret, "AI agent client secret copied");
    });
  }
  if ($("btn-dismiss-agent-secret")) {
    $("btn-dismiss-agent-secret").addEventListener("click", () => {
      state.lastCreatedAgentSecret = "";
      $("agent-secret-box").classList.add("hidden");
    });
  }
  if ($("clients-search")) {
    $("clients-search").addEventListener("input", (e) => {
      state.clientSearchQuery = e.target.value;
      renderClientsTable();
    });
  }
  if ($("agents-search")) {
    $("agents-search").addEventListener("input", (e) => {
      state.agentSearchQuery = e.target.value;
      renderAgentsTab();
    });
  }

  // =========================================================================
  // TAB: Audit Logs (Read-Only + Quick Category Filters + Slide-Over Inspector)
  // =========================================================================
  function matchesAuditCategory(eventType, category) {
    if (category === "all") return true;
    const t = String(eventType || "").toLowerCase();
    switch (category) {
      case "auth":
        return t.startsWith("auth.") || t.startsWith("mfa.") || t.startsWith("passkey.") || t.startsWith("flow.");
      case "oauth":
        return t.startsWith("oauth.") || t.startsWith("token.") || t.startsWith("client.");
      case "user":
        return t.startsWith("user.");
      case "role":
        return t.startsWith("role.");
      case "agent":
        return t.startsWith("agent.") || t.includes("token_exchanged") || t.includes("dynamically_registered");
      case "enterprise":
        return t.startsWith("ldap.") || t.startsWith("saml.") || t.startsWith("scim.") || t.startsWith("sso.");
      case "wasm":
        return t.startsWith("wasm");
      case "org":
        return t.startsWith("org.") || t.startsWith("project.");
      default:
        return true;
    }
  }

  async function fetchAuditLogs() {
    if (!state.connected || !state.activeOrgId) return;
    const params = new URLSearchParams();
    const limit = state.auditCategory === "all" ? state.auditLimit : 100;
    params.set("limit", String(limit));
    params.set("offset", String(state.auditOffset));

    const ev = $("audit-event-filter").value.trim();
    const actor = $("audit-actor-filter").value.trim();
    if (ev) params.set("event_type", ev);
    if (actor) params.set("actor_id", actor);

    try {
      const page = await api(`/api/v1/orgs/${state.activeOrgId}/audit-logs?${params.toString()}`);
      state.auditItems = Array.isArray(page?.items) ? page.items : [];
      state.auditTotal = Number(page?.total ?? state.auditItems.length);
      updateSidebarCounts();
      renderAuditTable();
      renderRecentActivity();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderAuditTable() {
    const tbody = $("audit-tbody");
    if (!state.connected || !state.activeOrgId) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No organization selected</strong>Connect your Admin API Key to inspect immutable audit logs.</td></tr>`;
      $("audit-page-info").textContent = "Showing 0 of 0";
      $("btn-audit-prev").disabled = true;
      $("btn-audit-next").disabled = true;
      return;
    }

    const visible = state.auditItems.filter((item) =>
      matchesAuditCategory(item.event_type, state.auditCategory)
    );

    if (!visible.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No matching audit events</strong>Try clearing category or exact filters.</td></tr>`;
    } else {
      tbody.innerHTML = visible
        .map((item, idx) => {
          const tone = eventTone(item.event_type);
          const metaStr = JSON.stringify(item.metadata || {});
          const preview = metaStr.length > 64 ? `${metaStr.slice(0, 64)}…` : metaStr;
          return `
            <tr class="clickable" data-audit-idx="${idx}">
              <td class="muted" style="white-space:nowrap;">${esc(fmtDate(item.created_at))}</td>
              <td><span class="badge ${tone}">${esc(item.event_type)}</span></td>
              <td class="mono">${esc(item.actor_id || "system")}</td>
              <td class="mono muted">${esc(item.ip_address || "—")}</td>
              <td class="mono muted truncate" style="max-width:260px;">${esc(preview)}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn" type="button" data-tooltip="Inspect full audit entry">${ICON.eye}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");

      tbody.querySelectorAll("tr[data-audit-idx]").forEach((tr) => {
        tr.addEventListener("click", () => {
          const item = visible[Number(tr.dataset.auditIdx)];
          if (item) inspectAuditLog(item);
        });
      });
    }

    const start = state.auditTotal === 0 ? 0 : state.auditOffset + 1;
    const end = Math.min(state.auditTotal, state.auditOffset + state.auditItems.length);
    $("audit-page-info").textContent =
      state.auditCategory === "all"
        ? `Showing ${start}–${end} of ${state.auditTotal} immutable entries`
        : `Showing ${visible.length} filtered entries (from ${state.auditTotal} total)`;
    $("btn-audit-prev").disabled = state.auditOffset <= 0;
    $("btn-audit-next").disabled = state.auditOffset + state.auditLimit >= state.auditTotal;
  }

  function inspectAuditLog(entry) {
    const jsonStr = JSON.stringify(entry, null, 2);
    openDrawer({
      title: `Audit Event · ${entry.event_type}`,
      bodyHtml: `
        <div class="kv-list">
          <div class="kv-row"><span class="k">Entry ID</span><span class="v mono">${esc(entry.id)}</span></div>
          <div class="kv-row"><span class="k">Event Type</span><span class="v"><span class="badge ${eventTone(entry.event_type)}">${esc(entry.event_type)}</span></span></div>
          <div class="kv-row"><span class="k">Timestamp</span><span class="v mono">${esc(entry.created_at)}</span></div>
          <div class="kv-row"><span class="k">Actor ID</span><span class="v mono">${esc(entry.actor_id || "system")}</span></div>
          <div class="kv-row"><span class="k">IP Address</span><span class="v mono">${esc(entry.ip_address || "—")}</span></div>
          <div class="kv-row"><span class="k">User Agent</span><span class="v muted">${esc(entry.user_agent || "—")}</span></div>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin:14px 0 8px;">
          <strong style="font-size:12.5px;">Full Immutable Payload</strong>
          <button class="btn btn-secondary btn-sm" type="button" id="d-copy-audit">Copy JSON</button>
        </div>
        <pre class="code-box">${esc(jsonStr)}</pre>
      `,
      footHtml: `<button class="btn btn-secondary" type="button" id="d-close">Close</button>`,
      onMount(drawer) {
        drawer.querySelector("#d-close").addEventListener("click", closeDrawer);
        drawer
          .querySelector("#d-copy-audit")
          .addEventListener("click", () => copyText(jsonStr, "Audit payload copied"));
      },
    });
  }

  document.querySelectorAll("#audit-category-chips .chip-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      state.auditCategory = btn.dataset.auditCat;
      state.auditOffset = 0;
      document
        .querySelectorAll("#audit-category-chips .chip-btn")
        .forEach((b) => b.classList.toggle("active", b === btn));
      await fetchAuditLogs();
    });
  });

  $("form-audit-filter").addEventListener("submit", async (e) => {
    e.preventDefault();
    state.auditOffset = 0;
    await fetchAuditLogs();
  });

  $("btn-audit-reset").addEventListener("click", async () => {
    $("audit-event-filter").value = "";
    $("audit-actor-filter").value = "";
    state.auditCategory = "all";
    state.auditOffset = 0;
    document
      .querySelectorAll("#audit-category-chips .chip-btn")
      .forEach((b) => b.classList.toggle("active", b.dataset.auditCat === "all"));
    await fetchAuditLogs();
  });

  $("btn-audit-prev").addEventListener("click", async () => {
    state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
    await fetchAuditLogs();
  });

  $("btn-audit-next").addEventListener("click", async () => {
    state.auditOffset += state.auditLimit;
    await fetchAuditLogs();
  });

  $("btn-export-audit").addEventListener("click", () => {
    if (!state.auditItems.length) return toast("No audit entries to export", "info");
    const blob = new Blob([JSON.stringify(state.auditItems, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `keyward-audit-logs-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast("Exported audit logs JSON", "success");
  });

  // =========================================================================
  // TAB: Sandboxed Wasm Hooks
  // =========================================================================
  function renderHooksTable() {
    const tbody = $("hooks-tbody");
    $("hooks-total-badge").textContent = `${state.hooks.length} hook${state.hooks.length === 1 ? "" : "s"}`;

    if (!state.connected || !state.activeOrgId) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No organization selected</strong>Connect your Admin API Key to manage Wasmtime hooks.</td></tr>`;
      return;
    }
    if (!state.hooks.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state"><strong>No Wasm hooks deployed</strong>Click "+ Upload Wasm Hook" to deploy a sandboxed .wasm module.</td></tr>`;
      return;
    }

    tbody.innerHTML = state.hooks
      .map(
        (h) => `
          <tr>
            <td><strong>${esc(h.name)}</strong></td>
            <td><span class="badge purple">${esc(h.hook_type)}</span></td>
            <td class="mono">${Number(h.fuel_limit || 0).toLocaleString()}</td>
            <td class="mono">${esc(h.timeout_ms)} ms</td>
            <td>${h.enabled ? `<span class="badge ok"><span class="dot"></span>Enabled</span>` : `<span class="badge warn">Disabled</span>`}</td>
            <td>
              <div class="actions-cell">
                <button class="icon-btn" type="button" data-action="inspect-hook" data-id="${esc(h.id)}" data-tooltip="Inspect Wasm hook">${ICON.eye}</button>
                <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(h.id)}" data-tooltip="Copy hook ID">${ICON.copy}</button>
                <button class="icon-btn danger" type="button" data-action="delete-hook" data-id="${esc(h.id)}" data-tooltip="Delete Wasm hook">${ICON.trash}</button>
              </div>
            </td>
          </tr>
        `
      )
      .join("");
  }

  function openUploadHookDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Upload Sandboxed Wasm Hook",
      bodyHtml: `
        <form id="drawer-form-hook">
          <div class="field">
            <label class="field-label" for="d-h-name">Hook Name</label>
            <input type="text" id="d-h-name" placeholder="plan-tier-claim-enricher" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-h-type">Lifecycle Trigger Point</label>
            <select id="d-h-type">
              <option value="pre_token_issue">pre_token_issue (JWT claim enrichment / deny)</option>
              <option value="post_login">post_login (Post-authentication policy)</option>
              <option value="on_user_created">on_user_created (User provisioning hook)</option>
            </select>
          </div>
          <div class="field">
            <label class="field-label" for="d-h-file">Compiled .wasm Binary</label>
            <input type="file" id="d-h-file" accept=".wasm,application/wasm" required />
            <p class="muted mono" id="d-h-file-info" style="font-size:11.5px;margin:5px 0 0;">No file selected · Zero network/FS access inside Wasmtime</p>
          </div>
          <div class="grid-2">
            <div class="field">
              <label class="field-label" for="d-h-fuel">Fuel Limit</label>
              <input type="number" id="d-h-fuel" value="1000000" min="1000" max="50000000" />
            </div>
            <div class="field">
              <label class="field-label" for="d-h-timeout">Timeout (ms)</label>
              <input type="number" id="d-h-timeout" value="100" min="5" max="1000" />
            </div>
          </div>
          <label class="checkbox-pill">
            <input type="checkbox" id="d-h-enabled" checked />
            Enable hook immediately on upload
          </label>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-hook">Deploy Hook</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const fileEl = drawer.querySelector("#d-h-file");
        fileEl.addEventListener("change", () => {
          const f = fileEl.files?.[0];
          drawer.querySelector("#d-h-file-info").textContent = f
            ? `${f.name} · ${(f.size / 1024).toFixed(1)} KB`
            : "No file selected";
        });
        drawer.querySelector("#d-h-name").focus();

        drawer.querySelector("#drawer-form-hook").addEventListener("submit", async (e) => {
          e.preventDefault();
          const file = fileEl.files?.[0];
          if (!file) return toast("Please select a .wasm binary", "error");
          try {
            const buf = new Uint8Array(await file.arrayBuffer());
            const wasmBase64 = bytesToBase64(buf);
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/hooks`, {
              method: "POST",
              body: {
                name: drawer.querySelector("#d-h-name").value.trim(),
                hook_type: drawer.querySelector("#d-h-type").value,
                wasm_base64: wasmBase64,
                enabled: drawer.querySelector("#d-h-enabled").checked,
                fuel_limit: Number(drawer.querySelector("#d-h-fuel").value) || 1000000,
                timeout_ms: Number(drawer.querySelector("#d-h-timeout").value) || 100,
              },
            });
            toast(`Deployed Wasm hook "${created.name}"`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function inspectHookDrawer(hook) {
    const cleanMeta = {
      id: hook.id,
      org_id: hook.org_id,
      name: hook.name,
      hook_type: hook.hook_type,
      enabled: hook.enabled,
      fuel_limit: hook.fuel_limit,
      timeout_ms: hook.timeout_ms,
      created_at: hook.created_at,
      updated_at: hook.updated_at,
    };
    openDrawer({
      title: `Wasm Hook · ${hook.name}`,
      bodyHtml: `
        <div class="kv-list">
          <div class="kv-row"><span class="k">Hook ID</span><span class="v mono">${esc(hook.id)}</span></div>
          <div class="kv-row"><span class="k">Trigger Point</span><span class="v"><span class="badge purple">${esc(hook.hook_type)}</span></span></div>
          <div class="kv-row"><span class="k">Fuel Budget</span><span class="v mono">${Number(hook.fuel_limit || 0).toLocaleString()} ops</span></div>
          <div class="kv-row"><span class="k">Timeout</span><span class="v mono">${esc(hook.timeout_ms)} ms</span></div>
          <div class="kv-row"><span class="k">Status</span><span class="v">${hook.enabled ? "Enabled" : "Disabled"}</span></div>
        </div>
        <pre class="code-box">${esc(JSON.stringify(cleanMeta, null, 2))}</pre>
      `,
      footHtml: `<button class="btn btn-secondary" type="button" id="d-close">Close</button>`,
      onMount(drawer) {
        drawer.querySelector("#d-close").addEventListener("click", closeDrawer);
      },
    });
  }

  $("btn-new-hook").addEventListener("click", openUploadHookDrawer);

  // =========================================================================
  // TAB: Policies, Branding & Verified Domains
  // =========================================================================
  function renderPoliciesTab() {
    const activeOrg = state.orgs.find((o) => o.id === state.activeOrgId);
    $("policy-org-badge").textContent = activeOrg ? `Org: ${activeOrg.slug}` : "No Org";
    const p = state.orgPolicy;
    if (p) {
      $("pol-min-len").value = p.min_password_length ?? 8;
      $("pol-req-upper").checked = Boolean(p.require_uppercase);
      $("pol-req-lower").checked = Boolean(p.require_lowercase);
      $("pol-req-num").checked = Boolean(p.require_number);
      $("pol-req-sym").checked = Boolean(p.require_symbol);
      $("pol-lockout-max").value = p.lockout_max_attempts ?? 0;
      $("pol-lockout-dur").value = p.lockout_duration_secs ?? 900;
      $("pol-req-mfa").checked = Boolean(p.require_mfa);
      $("pol-allow-signup").checked = p.allow_self_signup !== false;
      $("pol-req-email-verify").checked = Boolean(p.require_email_verification);
      $("pol-brand-title").value = p.brand_title || "";
      $("pol-brand-logo").value = p.brand_logo_url || "";
      $("pol-brand-color").value = p.brand_primary_color || "";
    }

    const tbody = $("domains-tbody");
    $("domains-total-badge").textContent = `${state.domains.length} domain${state.domains.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Select an organization to manage verified domains.</td></tr>`;
      return;
    }
    if (!state.domains.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No domains configured</strong>Add a domain (e.g. acme.com) for automatic login discovery.</td></tr>`;
      return;
    }
    tbody.innerHTML = state.domains
      .map(
        (d) => `
          <tr>
            <td><strong>${esc(d.domain)}</strong></td>
            <td class="mono muted">${esc(d.verification_token)}</td>
            <td>${d.verified ? `<span class="badge ok"><span class="dot"></span>Verified</span>` : `<span class="badge warn">Pending</span>`}</td>
            <td class="muted">${esc(fmtDate(d.created_at))}</td>
            <td>
              <div class="actions-cell">
                ${!d.verified ? `<button class="icon-btn ok" type="button" data-action="verify-domain" data-id="${esc(d.id)}" data-tooltip="Mark domain verified">${ICON.check}</button>` : ""}
                <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(d.verification_token)}" data-tooltip="Copy DNS TXT token">${ICON.copy}</button>
                <button class="icon-btn danger" type="button" data-action="delete-domain" data-id="${esc(d.id)}" data-tooltip="Delete domain">${ICON.trash}</button>
              </div>
            </td>
          </tr>
        `
      )
      .join("");
  }

  $("form-org-policy").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.connected || !state.activeOrgId) return openAuthModal();
    try {
      const updated = await api(`/api/v1/orgs/${state.activeOrgId}/policy`, {
        method: "PUT",
        body: {
          min_password_length: Number($("pol-min-len").value) || 8,
          require_uppercase: $("pol-req-upper").checked,
          require_lowercase: $("pol-req-lower").checked,
          require_number: $("pol-req-num").checked,
          require_symbol: $("pol-req-sym").checked,
          lockout_max_attempts: Number($("pol-lockout-max").value) || 0,
          lockout_duration_secs: Number($("pol-lockout-dur").value) || 900,
          require_mfa: $("pol-req-mfa").checked,
          allow_self_signup: $("pol-allow-signup").checked,
          require_email_verification: $("pol-req-email-verify").checked,
          brand_title: $("pol-brand-title").value.trim(),
          brand_logo_url: $("pol-brand-logo").value.trim(),
          brand_primary_color: $("pol-brand-color").value.trim(),
        },
      });
      state.orgPolicy = updated;
      toast("Organization security & branding policy saved", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("btn-new-domain").addEventListener("click", () => {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Add Organization Domain",
      bodyHtml: `
        <form id="drawer-form-domain">
          <div class="field">
            <label class="field-label" for="d-dom-name">Email Domain</label>
            <input type="text" id="d-dom-name" placeholder="acme.com" required />
            <p class="muted" style="font-size:12px;margin:5px 0 0;">Users entering <code>alice@acme.com</code> on <code>/login</code> will auto-discover this organization and branding.</p>
          </div>
          <label class="checkbox-pill">
            <input type="checkbox" id="d-dom-verified" />
            Mark verified immediately (admin override)
          </label>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-domain">Add Domain</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#d-dom-name").focus();
        drawer.querySelector("#drawer-form-domain").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/domains`, {
              method: "POST",
              body: { domain: drawer.querySelector("#d-dom-name").value.trim(), verified: drawer.querySelector("#d-dom-verified").checked },
            });
            toast(`Added domain ${created.domain}`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  });

  // =========================================================================
  // TAB: Webhooks & Dev Email Outbox (Phase 6)
  // =========================================================================
  function renderWebhooksAndOutboxTab() {
    const whBody = $("webhooks-tbody");
    $("webhooks-total-badge").textContent = `${state.webhooks.length} webhook${state.webhooks.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      whBody.innerHTML = `<tr><td colspan="5" class="empty-state">Select an organization to manage signed webhooks.</td></tr>`;
    } else if (!state.webhooks.length) {
      whBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No webhooks configured</strong>Click "+ New Webhook" to stream HMAC-SHA256 signed identity events.</td></tr>`;
    } else {
      whBody.innerHTML = state.webhooks
        .map(
          (w) => `
            <tr>
              <td class="mono" style="font-size:12.5px;">${esc(w.url)}</td>
              <td>${(w.events || []).map((ev) => `<span class="badge blue" style="margin-right:4px;">${esc(ev)}</span>`).join("")}</td>
              <td>${w.enabled ? `<span class="badge ok"><span class="dot"></span>Enabled</span>` : `<span class="badge warn">Disabled</span>`}</td>
              <td class="muted">${esc(fmtDate(w.created_at))}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn ok" type="button" data-action="test-webhook" data-id="${esc(w.id)}" data-tooltip="Send signed test ping">${ICON.send}</button>
                  <button class="icon-btn" type="button" data-action="inspect-webhook" data-id="${esc(w.id)}" data-tooltip="Inspect delivery logs">${ICON.eye}</button>
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(w.id)}" data-tooltip="Copy webhook ID">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-webhook" data-id="${esc(w.id)}" data-tooltip="Delete webhook">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `
        )
        .join("");
    }

    const obBody = $("outbox-tbody");
    $("outbox-total-badge").textContent = `${state.outbox.length} message${state.outbox.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      obBody.innerHTML = `<tr><td colspan="5" class="empty-state">Select an organization to view captured dev emails.</td></tr>`;
    } else if (!state.outbox.length) {
      obBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>Dev Outbox is empty</strong>Sign-up verification links, password resets, magic links, 6-digit OTPs, and invitations appear here automatically.</td></tr>`;
    } else {
      obBody.innerHTML = state.outbox
        .map(
          (m) => `
            <tr>
              <td><strong>${esc(m.to_email)}</strong></td>
              <td><span class="badge purple">${esc(m.purpose)}</span></td>
              <td>
                <div>${esc(m.subject)}</div>
                ${m.otp_code ? `<span class="badge ok mono" style="margin-top:4px;">OTP: ${esc(m.otp_code)}</span>` : ""}
              </td>
              <td class="muted">${esc(fmtDate(m.created_at))}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn" type="button" data-action="inspect-outbox" data-id="${esc(m.id)}" data-tooltip="Inspect full email">${ICON.eye}</button>
                  ${m.otp_code ? `<button class="icon-btn ok" type="button" data-action="copy-text" data-val="${esc(m.otp_code)}" data-tooltip="Copy 6-digit OTP">${ICON.key}</button>` : ""}
                  ${m.action_url ? `<button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(m.action_url)}" data-tooltip="Copy action link">${ICON.copy}</button><a class="icon-btn ok" href="${esc(m.action_url)}" target="_blank" rel="noopener" data-tooltip="Open link in new tab">${ICON.extLink}</a>` : ""}
                </div>
              </td>
            </tr>
          `
        )
        .join("");
    }
  }

  function openCreateWebhookDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "New Signed Outbound Webhook",
      bodyHtml: `
        <form id="drawer-form-webhook">
          <div class="field">
            <label class="field-label" for="d-wh-url">Target Endpoint URL (HTTP/HTTPS)</label>
            <input type="url" id="d-wh-url" placeholder="https://api.example.com/webhooks/keyward" required />
          </div>
          <div class="field">
            <label class="field-label" for="d-wh-events">Subscribed Events (comma-separated, or * for all)</label>
            <input type="text" id="d-wh-events" value="*" required />
            <p class="muted" style="font-size:11.5px;margin:5px 0 0;">Examples: <code>*</code>, <code>user.registered</code>, <code>user.email_verified</code>, <code>user.password_reset</code>, <code>org.invitation_created</code></p>
          </div>
          <div id="d-wh-secret-wrap" class="secret-callout hidden">
            <div class="secret-callout-head"><span>One-Time HMAC-SHA256 Signing Secret (copy now)</span></div>
            <pre class="code-box" id="d-wh-secret-pre"></pre>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Close</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-webhook">Create Webhook</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#d-wh-url").focus();
        drawer.querySelector("#drawer-form-webhook").addEventListener("submit", async (e) => {
          e.preventDefault();
          const events = drawer
            .querySelector("#d-wh-events")
            .value.split(",")
            .map((s) => s.trim())
            .filter(Boolean);
          try {
            const res = await api(`/api/v1/orgs/${state.activeOrgId}/webhooks`, {
              method: "POST",
              body: { url: drawer.querySelector("#d-wh-url").value.trim(), events, enabled: true },
            });
            drawer.querySelector("#d-wh-secret-pre").textContent = res.signing_secret;
            drawer.querySelector("#d-wh-secret-wrap").classList.remove("hidden");
            toast("Webhook registered — copy signing secret now!", "success");
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  async function inspectWebhookDrawer(wh) {
    let deliveries = [];
    try {
      deliveries = await api(`/api/v1/webhooks/${wh.id}/deliveries?limit=25`);
    } catch {
      deliveries = [];
    }
    openDrawer({
      title: "Webhook Deliveries",
      bodyHtml: `
        <div class="kv-list">
          <div class="kv-row"><span class="k">Webhook ID</span><span class="v mono">${esc(wh.id)}</span></div>
          <div class="kv-row"><span class="k">Endpoint</span><span class="v mono">${esc(wh.url)}</span></div>
          <div class="kv-row"><span class="k">Events</span><span class="v">${esc((wh.events || []).join(", "))}</span></div>
        </div>
        <h4 style="margin:12px 0 8px;font-size:13px;">Recent Delivery Attempts (${deliveries.length})</h4>
        ${
          deliveries.length
            ? deliveries
                .map(
                  (d) => `
                  <div style="padding:10px;margin-bottom:8px;border-radius:8px;background:var(--bg-subtle);border:1px solid var(--border);font-size:12px;">
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
                      <strong>${esc(d.event_type)}</strong>
                      ${d.response_status && d.response_status < 300 ? `<span class="badge ok">HTTP ${d.response_status}</span>` : `<span class="badge danger">${d.response_status ? `HTTP ${d.response_status}` : "Network Error"}</span>`}
                    </div>
                    <div class="muted">${esc(fmtDate(d.delivered_at))}${d.error ? ` · ${esc(d.error)}` : ""}</div>
                  </div>
                `
                )
                .join("")
            : `<p class="muted">No deliveries recorded yet. Click "Send signed test ping" to verify connectivity.</p>`
        }
      `,
      footHtml: `<button class="btn btn-secondary" type="button" id="d-close">Close</button>`,
      onMount(drawer) {
        drawer.querySelector("#d-close").addEventListener("click", closeDrawer);
      },
    });
  }

  function inspectOutboxDrawer(msg) {
    openDrawer({
      title: `Email · ${msg.purpose}`,
      bodyHtml: `
        <div class="kv-list">
          <div class="kv-row"><span class="k">To</span><span class="v">${esc(msg.to_email)}</span></div>
          <div class="kv-row"><span class="k">Subject</span><span class="v">${esc(msg.subject)}</span></div>
          <div class="kv-row"><span class="k">Sent</span><span class="v">${esc(fmtDate(msg.created_at))}</span></div>
          ${msg.otp_code ? `<div class="kv-row"><span class="k">6-Digit OTP</span><span class="v mono"><strong>${esc(msg.otp_code)}</strong></span></div>` : ""}
        </div>
        ${msg.action_url ? `<div class="field"><label class="field-label">Action Link</label><pre class="code-box" style="white-space:pre-wrap;word-break:break-all;">${esc(msg.action_url)}</pre></div>` : ""}
        <div class="field"><label class="field-label">Email Body</label><pre class="code-box" style="white-space:pre-wrap;">${esc(msg.body_text)}</pre></div>
      `,
      footHtml: `
        ${msg.action_url ? `<a class="btn btn-primary" href="${esc(msg.action_url)}" target="_blank" rel="noopener">Open Action Link</a>` : ""}
        <button class="btn btn-secondary" type="button" id="d-close">Close</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-close").addEventListener("click", closeDrawer);
      },
    });
  }

  $("btn-new-webhook").addEventListener("click", openCreateWebhookDrawer);
  $("btn-clear-outbox").addEventListener("click", async () => {
    if (!state.connected || !state.activeOrgId) return openAuthModal();
    try {
      const res = await api(`/api/v1/orgs/${state.activeOrgId}/outbox`, { method: "DELETE" });
      toast(`Cleared ${res.deleted} dev outbox message(s)`, "success");
      await loadOrgScopeData();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // =========================================================================
  // TAB: External SSO & SCIM 2.0 Provisioning (Phase 7)
  // =========================================================================
  function renderFederationTab() {
    const idpBody = $("idps-tbody");
    $("idps-total-badge").textContent = `${state.idps.length} provider${state.idps.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      idpBody.innerHTML = `<tr><td colspan="5" class="empty-state">Select an organization to configure External SSO providers.</td></tr>`;
    } else if (!state.idps.length) {
      idpBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No external identity providers</strong>Click "+ Add Identity Provider" to connect Google, GitHub, Microsoft Entra ID, Okta, or generic OIDC.</td></tr>`;
    } else {
      idpBody.innerHTML = state.idps
        .map((p) => {
          const cbUrl = `${window.location.origin}/auth/sso/${p.slug}/callback`;
          return `
            <tr>
              <td>
                <strong>${esc(p.name)}</strong>
                <div class="muted mono" style="font-size:11.5px;">slug: ${esc(p.slug)}</div>
              </td>
              <td>
                <span class="badge blue">${esc(p.provider_type)}</span>
                <div class="muted mono" style="font-size:11px;margin-top:4px;">${esc(cbUrl)}</div>
              </td>
              <td>
                <span class="badge ${p.auto_create_user ? "ok" : "warn"}">${p.auto_create_user ? "JIT On" : "JIT Off"}</span>
                <span class="badge ${p.auto_link_verified_email ? "purple" : ""}" style="margin-left:4px;">${p.auto_link_verified_email ? "Verified-Email Auto-Link" : "Strict Link"}</span>
              </td>
              <td>${p.enabled ? `<span class="badge ok"><span class="dot"></span>Enabled</span>` : `<span class="badge warn">Disabled</span>`}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(cbUrl)}" data-tooltip="Copy Callback URL">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-idp" data-id="${esc(p.id)}" data-tooltip="Delete provider">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");
    }

    const scimBody = $("scim-tbody");
    $("scim-total-badge").textContent = `${state.scimTokens.length} token${state.scimTokens.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      scimBody.innerHTML = `<tr><td colspan="5" class="empty-state">Select an organization to manage SCIM 2.0 tokens.</td></tr>`;
    } else if (!state.scimTokens.length) {
      scimBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No SCIM 2.0 tokens issued</strong>Click "+ Issue SCIM Token" to connect Okta, Entra ID, or JumpCloud provisioning to <code>/scim/v2</code>.</td></tr>`;
    } else {
      scimBody.innerHTML = state.scimTokens
        .map(
          (t) => `
            <tr>
              <td><strong>${esc(t.name)}</strong></td>
              <td class="mono muted">${esc(t.token_prefix)}…</td>
              <td class="muted">${t.last_used_at ? esc(fmtDate(t.last_used_at)) : "Never"}</td>
              <td>${t.revoked_at ? `<span class="badge danger">Revoked</span>` : `<span class="badge ok"><span class="dot"></span>Active</span>`}</td>
              <td>
                <div class="actions-cell">
                  ${!t.revoked_at ? `<button class="icon-btn danger" type="button" data-action="revoke-scim-token" data-id="${esc(t.id)}" data-tooltip="Revoke SCIM token">${ICON.trash}</button>` : ""}
                </div>
              </td>
            </tr>
          `
        )
        .join("");
    }
  }

  function openCreateIdpDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Add External Identity Provider",
      bodyHtml: `
        <form id="drawer-form-idp">
          <div class="grid-2">
            <div class="field">
              <label class="field-label" for="d-idp-type">Provider Preset</label>
              <select id="d-idp-type">
                <option value="google">Google (OIDC preset)</option>
                <option value="github">GitHub (OAuth preset)</option>
                <option value="microsoft">Microsoft Entra ID (OIDC preset)</option>
                <option value="okta">Okta (OIDC)</option>
                <option value="generic_oidc">Generic OIDC</option>
              </select>
            </div>
            <div class="field">
              <label class="field-label" for="d-idp-slug">Slug</label>
              <input type="text" id="d-idp-slug" value="google" required />
            </div>
          </div>
          <div class="field">
            <label class="field-label" for="d-idp-name">Display Name (shown on Login button)</label>
            <input type="text" id="d-idp-name" value="Google" required />
          </div>
          <div class="grid-2">
            <div class="field">
              <label class="field-label" for="d-idp-cid">Client ID</label>
              <input type="text" id="d-idp-cid" required />
            </div>
            <div class="field">
              <label class="field-label" for="d-idp-csec">Client Secret</label>
              <input type="password" id="d-idp-csec" required />
            </div>
          </div>
          <div class="field">
            <label class="field-label" for="d-idp-issuer">Issuer URL (optional — auto-discovers Okta / Generic OIDC endpoints)</label>
            <input type="url" id="d-idp-issuer" placeholder="https://dev-123456.okta.com/oauth2/default" />
          </div>
          <div class="field">
            <label class="field-label" for="d-idp-auth">Authorization URL (auto-filled for Google/GitHub/Microsoft or Issuer Discovery)</label>
            <input type="url" id="d-idp-auth" placeholder="Leave blank for preset or discovery" />
          </div>
          <div class="field">
            <label class="field-label" for="d-idp-tok">Token URL</label>
            <input type="url" id="d-idp-tok" placeholder="Leave blank for preset" />
          </div>
          <div class="field">
            <label class="field-label" for="d-idp-ui">UserInfo URL</label>
            <input type="url" id="d-idp-ui" placeholder="Leave blank for preset" />
          </div>
          <label class="checkbox-pill">
            <input type="checkbox" id="d-idp-jit" checked />
            Auto-create new users on first SSO login (JIT provisioning)
          </label>
          <label class="checkbox-pill" style="margin-top:8px;">
            <input type="checkbox" id="d-idp-link" />
            Auto-link existing account by email ONLY when IdP asserts email_verified=true
          </label>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-idp">Save Provider</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        const typeEl = drawer.querySelector("#d-idp-type");
        typeEl.addEventListener("change", () => {
          const labels = { google: "Google", github: "GitHub", microsoft: "Microsoft", okta: "Okta", generic_oidc: "Corporate SSO" };
          drawer.querySelector("#d-idp-slug").value = typeEl.value.replace("_oidc", "");
          drawer.querySelector("#d-idp-name").value = labels[typeEl.value] || "SSO";
        });
        drawer.querySelector("#drawer-form-idp").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/identity-providers`, {
              method: "POST",
              body: {
                provider_type: typeEl.value,
                slug: drawer.querySelector("#d-idp-slug").value.trim(),
                name: drawer.querySelector("#d-idp-name").value.trim(),
                client_id: drawer.querySelector("#d-idp-cid").value.trim(),
                client_secret: drawer.querySelector("#d-idp-csec").value,
                issuer_url: drawer.querySelector("#d-idp-issuer").value.trim() || null,
                authorization_url: drawer.querySelector("#d-idp-auth").value.trim() || null,
                token_url: drawer.querySelector("#d-idp-tok").value.trim() || null,
                userinfo_url: drawer.querySelector("#d-idp-ui").value.trim() || null,
                auto_create_user: drawer.querySelector("#d-idp-jit").checked,
                auto_link_verified_email: drawer.querySelector("#d-idp-link").checked,
                enabled: true,
              },
            });
            toast(`Configured SSO provider "${created.name}"`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openCreateScimTokenDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Issue SCIM 2.0 Bearer Token",
      bodyHtml: `
        <form id="drawer-form-scim">
          <div class="field">
            <label class="field-label" for="d-scim-name">Integration Name</label>
            <input type="text" id="d-scim-name" placeholder="Okta Directory Sync" required />
            <p class="muted" style="font-size:12px;margin:5px 0 0;">SCIM 2.0 Base URL: <code>${esc(window.location.origin)}/scim/v2</code></p>
          </div>
          <div id="d-scim-secret-wrap" class="secret-callout hidden">
            <div class="secret-callout-head"><span>One-Time SCIM Bearer Token (copy now)</span></div>
            <pre class="code-box" id="d-scim-secret-pre"></pre>
          </div>
        </form>
      `,
      footHtml: `
        <button class="btn btn-secondary" type="button" id="d-cancel">Close</button>
        <button class="btn btn-primary" type="submit" form="drawer-form-scim">Generate Token</button>
      `,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#d-scim-name").focus();
        drawer.querySelector("#drawer-form-scim").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const res = await api(`/api/v1/orgs/${state.activeOrgId}/scim-tokens`, {
              method: "POST",
              body: { name: drawer.querySelector("#d-scim-name").value.trim() },
            });
            drawer.querySelector("#d-scim-secret-pre").textContent = res.token;
            drawer.querySelector("#d-scim-secret-wrap").classList.remove("hidden");
            toast("SCIM 2.0 bearer token generated — copy it now!", "success");
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  $("btn-new-idp").addEventListener("click", openCreateIdpDrawer);
  $("btn-new-scim-token").addEventListener("click", openCreateScimTokenDrawer);

  // =========================================================================
  // TAB: LDAP / Active Directory & SAML 2.0 (Phase 8)
  // =========================================================================
  function renderEnterpriseTab() {
    const activeOrg = state.orgs.find((o) => o.id === state.activeOrgId);
    const orgSlug = activeOrg?.slug || "acme";

    const ldapBody = $("ldap-tbody");
    $("ldap-total-badge").textContent = `${state.ldapDirs.length} director${state.ldapDirs.length === 1 ? "y" : "ies"}`;
    if (!state.connected || !state.activeOrgId) {
      ldapBody.innerHTML = `<tr><td colspan="5" class="empty-state">Select an organization to manage LDAP / Active Directory directories.</td></tr>`;
    } else if (!state.ldapDirs.length) {
      ldapBody.innerHTML = `<tr><td colspan="5" class="empty-state"><strong>No LDAP directories configured</strong>Click "+ Add LDAP / AD" for pure-Rust bind-auth pass-through and user/group sync.</td></tr>`;
    } else {
      ldapBody.innerHTML = state.ldapDirs
        .map(
          (d) => `
            <tr>
              <td>
                <strong>${esc(d.name)}</strong>
                <div class="muted mono" style="font-size:11.5px;">slug: ${esc(d.slug)}</div>
              </td>
              <td>
                <div class="mono" style="font-size:12px;">${esc(d.server_url)} ${d.start_tls ? `<span class="badge ok">StartTLS</span>` : ""}</div>
                <div class="muted mono" style="font-size:11px;">${esc(d.base_dn)}</div>
              </td>
              <td>${d.sync_interval_secs > 0 ? `<span class="badge purple">Every ${d.sync_interval_secs}s</span>` : `<span class="badge">On-demand</span>`}</td>
              <td class="muted">${d.last_synced_at ? esc(fmtDate(d.last_synced_at)) : "Never"}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn ok" type="button" data-action="test-ldap" data-id="${esc(d.id)}" data-tooltip="Test LDAP bind connection">${ICON.check}</button>
                  <button class="icon-btn" type="button" data-action="sync-ldap" data-id="${esc(d.id)}" data-tooltip="Sync users & groups now">${ICON.refresh}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-ldap" data-id="${esc(d.id)}" data-tooltip="Delete LDAP directory">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `
        )
        .join("");
    }

    const spBody = $("saml-sps-tbody");
    $("saml-sps-badge").textContent = `${state.samlSps.length} SP${state.samlSps.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      spBody.innerHTML = `<tr><td colspan="3" class="empty-state">Select an organization to manage SAML Service Providers.</td></tr>`;
    } else if (!state.samlSps.length) {
      spBody.innerHTML = `<tr><td colspan="3" class="empty-state"><strong>No SAML SPs</strong>Add AWS, Salesforce, or Datadog to trust Keyward as a SAML 2.0 IdP.</td></tr>`;
    } else {
      spBody.innerHTML = state.samlSps
        .map(
          (sp) => `
            <tr>
              <td>
                <strong>${esc(sp.name)}</strong>
                <div class="muted mono" style="font-size:11px;">${esc(sp.entity_id)}</div>
              </td>
              <td class="mono muted" style="font-size:11.5px;">${esc(sp.acs_url)}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(`${window.location.origin}/saml/idp/${orgSlug}/sso?sp_entity_id=${encodeURIComponent(sp.entity_id)}`)}" data-tooltip="Copy IdP-initiated SSO URL">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-saml-sp" data-id="${esc(sp.id)}" data-tooltip="Delete SAML SP">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `
        )
        .join("");
    }

    const idpBody = $("saml-idps-tbody");
    $("saml-idps-badge").textContent = `${state.samlIdps.length} IdP${state.samlIdps.length === 1 ? "" : "s"}`;
    if (!state.connected || !state.activeOrgId) {
      idpBody.innerHTML = `<tr><td colspan="3" class="empty-state">Select an organization to manage external SAML IdPs.</td></tr>`;
    } else if (!state.samlIdps.length) {
      idpBody.innerHTML = `<tr><td colspan="3" class="empty-state"><strong>No external SAML IdPs</strong>Connect Okta, ADFS, or Shibboleth so Keyward acts as a SAML 2.0 SP.</td></tr>`;
    } else {
      idpBody.innerHTML = state.samlIdps
        .map((idp) => {
          const acs = `${window.location.origin}/saml/sp/${orgSlug}/${idp.slug}/acs`;
          const meta = `${window.location.origin}/saml/sp/${orgSlug}/${idp.slug}/metadata`;
          return `
            <tr>
              <td>
                <strong>${esc(idp.name)}</strong>
                <div class="muted mono" style="font-size:11px;">slug: ${esc(idp.slug)}</div>
              </td>
              <td class="mono muted" style="font-size:11.5px;">${esc(idp.sso_url)}</td>
              <td>
                <div class="actions-cell">
                  <button class="icon-btn ok" type="button" data-action="copy-text" data-val="${esc(meta)}" data-tooltip="Copy Keyward SP Metadata URL">${ICON.extLink}</button>
                  <button class="icon-btn" type="button" data-action="copy-text" data-val="${esc(acs)}" data-tooltip="Copy Keyward SP ACS URL">${ICON.copy}</button>
                  <button class="icon-btn danger" type="button" data-action="delete-saml-idp" data-id="${esc(idp.id)}" data-tooltip="Delete SAML IdP">${ICON.trash}</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("");
    }
  }

  function openCreateLdapDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Add LDAP / Active Directory",
      bodyHtml: `
        <form id="drawer-form-ldap">
          <div class="grid-2">
            <div class="field"><label class="field-label" for="d-ldap-name">Directory Name</label><input type="text" id="d-ldap-name" placeholder="Corp Active Directory" required /></div>
            <div class="field"><label class="field-label" for="d-ldap-slug">Slug</label><input type="text" id="d-ldap-slug" placeholder="corp-ad" required /></div>
          </div>
          <div class="field"><label class="field-label" for="d-ldap-url">LDAP Server URL (ldap:// or ldaps://)</label><input type="text" id="d-ldap-url" placeholder="ldaps://ldap.acme.internal:636" required /></div>
          <div class="grid-2">
            <div class="field"><label class="field-label" for="d-ldap-binddn">Service Bind DN</label><input type="text" id="d-ldap-binddn" placeholder="cn=readonly,dc=acme,dc=com" required /></div>
            <div class="field"><label class="field-label" for="d-ldap-bindpw">Service Bind Password</label><input type="password" id="d-ldap-bindpw" required /></div>
          </div>
          <div class="field"><label class="field-label" for="d-ldap-basedn">Base DN</label><input type="text" id="d-ldap-basedn" placeholder="ou=users,dc=acme,dc=com" required /></div>
          <div class="field"><label class="field-label" for="d-ldap-ufilter">User Search Filter</label><input type="text" id="d-ldap-ufilter" value="(&(objectClass=inetOrgPerson)(|(uid={username})(mail={username})))" required /></div>
          <div class="grid-2">
            <div class="field"><label class="field-label" for="d-ldap-gfilter">Group Filter (optional)</label><input type="text" id="d-ldap-gfilter" placeholder="(objectClass=groupOfNames)" /></div>
            <div class="field"><label class="field-label" for="d-ldap-sync">Periodic Sync (secs, 0 = manual)</label><input type="number" id="d-ldap-sync" min="0" value="0" /></div>
          </div>
          <label class="checkbox-pill"><input type="checkbox" id="d-ldap-starttls" />Use StartTLS upgrade</label>
        </form>
      `,
      footHtml: `<button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button><button class="btn btn-primary" type="submit" form="drawer-form-ldap">Save Directory</button>`,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#drawer-form-ldap").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/ldap-directories`, {
              method: "POST",
              body: {
                name: drawer.querySelector("#d-ldap-name").value.trim(),
                slug: drawer.querySelector("#d-ldap-slug").value.trim(),
                server_url: drawer.querySelector("#d-ldap-url").value.trim(),
                bind_dn: drawer.querySelector("#d-ldap-binddn").value.trim(),
                bind_password: drawer.querySelector("#d-ldap-bindpw").value,
                base_dn: drawer.querySelector("#d-ldap-basedn").value.trim(),
                user_filter: drawer.querySelector("#d-ldap-ufilter").value.trim(),
                group_filter: drawer.querySelector("#d-ldap-gfilter").value.trim() || null,
                sync_interval_secs: Number(drawer.querySelector("#d-ldap-sync").value) || 0,
                start_tls: drawer.querySelector("#d-ldap-starttls").checked,
                enabled: true,
              },
            });
            toast(`Added LDAP directory "${created.name}"`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openCreateSamlSpDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Add SAML 2.0 Service Provider",
      bodyHtml: `
        <form id="drawer-form-saml-sp">
          <div class="field"><label class="field-label" for="d-ssp-name">Application Name</label><input type="text" id="d-ssp-name" placeholder="AWS IAM Identity Center" required /></div>
          <div class="field"><label class="field-label" for="d-ssp-entity">SP Entity ID</label><input type="text" id="d-ssp-entity" placeholder="https://sp.example.com/metadata" required /></div>
          <div class="field"><label class="field-label" for="d-ssp-acs">Assertion Consumer Service (ACS) URL</label><input type="url" id="d-ssp-acs" placeholder="https://sp.example.com/saml/acs" required /></div>
          <label class="checkbox-pill"><input type="checkbox" id="d-ssp-sign" checked />Sign SAML assertions with RSA-SHA256 XML-DSig</label>
        </form>
      `,
      footHtml: `<button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button><button class="btn btn-primary" type="submit" form="drawer-form-saml-sp">Register SAML SP</button>`,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#drawer-form-saml-sp").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/saml/sps`, {
              method: "POST",
              body: {
                name: drawer.querySelector("#d-ssp-name").value.trim(),
                entity_id: drawer.querySelector("#d-ssp-entity").value.trim(),
                acs_url: drawer.querySelector("#d-ssp-acs").value.trim(),
                sign_assertions: drawer.querySelector("#d-ssp-sign").checked,
                enabled: true,
              },
            });
            toast(`Registered SAML SP "${created.name}"`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  function openCreateSamlIdpDrawer() {
    if (!state.connected) return openAuthModal();
    if (!state.activeOrgId) return toast("Select an organization first", "error");
    openDrawer({
      title: "Add External SAML 2.0 Identity Provider",
      bodyHtml: `
        <form id="drawer-form-saml-idp">
          <div class="grid-2">
            <div class="field"><label class="field-label" for="d-sidp-name">Provider Name</label><input type="text" id="d-sidp-name" placeholder="Okta SAML" required /></div>
            <div class="field"><label class="field-label" for="d-sidp-slug">Slug</label><input type="text" id="d-sidp-slug" placeholder="okta-saml" required /></div>
          </div>
          <div class="field"><label class="field-label" for="d-sidp-entity">IdP Entity ID</label><input type="text" id="d-sidp-entity" placeholder="http://www.okta.com/exk123" required /></div>
          <div class="field"><label class="field-label" for="d-sidp-sso">IdP Single Sign-On URL</label><input type="url" id="d-sidp-sso" placeholder="https://acme.okta.com/app/sso/saml" required /></div>
          <div class="field"><label class="field-label" for="d-sidp-cert">IdP Signing X.509 Certificate (PEM)</label><textarea id="d-sidp-cert" rows="4" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----" required></textarea></div>
          <label class="checkbox-pill"><input type="checkbox" id="d-sidp-jit" checked />Auto-create users on first SAML login (JIT)</label>
          <label class="checkbox-pill" style="margin-top:8px;"><input type="checkbox" id="d-sidp-link" />Auto-link existing local accounts by verified email</label>
        </form>
      `,
      footHtml: `<button class="btn btn-secondary" type="button" id="d-cancel">Cancel</button><button class="btn btn-primary" type="submit" form="drawer-form-saml-idp">Save SAML IdP</button>`,
      onMount(drawer) {
        drawer.querySelector("#d-cancel").addEventListener("click", closeDrawer);
        drawer.querySelector("#drawer-form-saml-idp").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const created = await api(`/api/v1/orgs/${state.activeOrgId}/saml/idps`, {
              method: "POST",
              body: {
                name: drawer.querySelector("#d-sidp-name").value.trim(),
                slug: drawer.querySelector("#d-sidp-slug").value.trim(),
                entity_id: drawer.querySelector("#d-sidp-entity").value.trim(),
                sso_url: drawer.querySelector("#d-sidp-sso").value.trim(),
                x509_cert_pem: drawer.querySelector("#d-sidp-cert").value.trim(),
                auto_create_user: drawer.querySelector("#d-sidp-jit").checked,
                auto_link_verified_email: drawer.querySelector("#d-sidp-link").checked,
                enabled: true,
              },
            });
            toast(`Added external SAML IdP "${created.name}"`, "success");
            closeDrawer();
            await loadOrgScopeData();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    });
  }

  $("btn-new-ldap").addEventListener("click", openCreateLdapDrawer);
  $("btn-new-saml-sp").addEventListener("click", openCreateSamlSpDrawer);
  $("btn-new-saml-idp").addEventListener("click", openCreateSamlIdpDrawer);
  $("btn-copy-saml-idp-meta").addEventListener("click", () => {
    const activeOrg = state.orgs.find((o) => o.id === state.activeOrgId);
    const slug = activeOrg?.slug || "acme";
    copyText(`${window.location.origin}/saml/idp/${slug}/metadata`, "SAML IdP Metadata URL copied");
  });
  $("btn-rotate-saml-key").addEventListener("click", async () => {
    if (!state.connected) return openAuthModal();
    const ok = await confirmDialog({
      title: "Rotate SAML 2.0 X.509 Signing Certificate?",
      message: "A fresh RSA-2048 X.509 signing certificate will be generated and promoted as active. Previous certificates remain published in IdP Metadata XML for zero-downtime rollover.",
      confirmText: "Rotate Certificate",
      danger: false,
    });
    if (!ok) return;
    try {
      const k = await api("/api/v1/saml/keys/rotate", { method: "POST" });
      toast(`Rotated SAML X.509 key → ${k.kid}`, "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // =========================================================================
  // Delegated Table Action Handler (All Icon Buttons & Role Revoke Chips)
  // =========================================================================
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-action]");
    if (!btn) return;
    e.stopPropagation();

    const action = btn.dataset.action;
    const id = btn.dataset.id;

    try {
      switch (action) {
        case "copy-text":
          await copyText(btn.dataset.val || "", "Copied to clipboard");
          break;

        case "scope-org":
          state.activeOrgId = id;
          state.activeProjectId = "";
          state.auditOffset = 0;
          await loadOrgScopeData();
          toast("Switched active organization scope", "info");
          break;

        case "edit-org": {
          const org = state.orgs.find((o) => o.id === id);
          if (org) openCreateOrgDrawer(org);
          break;
        }

        case "delete-org": {
          const org = state.orgs.find((o) => o.id === id);
          if (!org) break;
          const ok = await confirmDialog({
            title: `Delete "${org.name}"?`,
            message:
              "This permanently removes the organization, its projects, users, roles, OAuth clients, and Wasm hooks.",
            confirmText: "Delete Organization",
          });
          if (!ok) break;
          await api(`/api/v1/orgs/${id}`, { method: "DELETE" });
          toast(`Deleted organization "${org.name}"`, "success");
          await refreshOrgsAndScope();
          break;
        }

        case "scope-project":
          state.activeProjectId = id;
          renderProjectSelectors();
          await loadProjectScopeData();
          switchTab("clients");
          break;

        case "edit-project": {
          const proj = state.projects.find((p) => p.id === id);
          if (proj) openCreateProjectDrawer(proj);
          break;
        }

        case "delete-project": {
          const proj = state.projects.find((p) => p.id === id);
          if (!proj) break;
          const ok = await confirmDialog({
            title: `Delete project "${proj.name}"?`,
            message: "All roles and OAuth 2.1 clients under this project will be deleted.",
            confirmText: "Delete Project",
          });
          if (!ok) break;
          await api(`/api/v1/projects/${id}`, { method: "DELETE" });
          toast(`Deleted project "${proj.name}"`, "success");
          await loadOrgScopeData();
          break;
        }

        case "inspect-user": {
          const u = state.users.find((x) => x.id === id);
          if (u) inspectUserDrawer(u);
          break;
        }

        case "assign-user-role":
          openAssignRoleDrawer({ presetUserId: id });
          break;

        case "revoke-role": {
          const uid = btn.dataset.userId;
          const rid = btn.dataset.roleId;
          await api(`/api/v1/users/${uid}/roles/${rid}`, { method: "DELETE" });
          toast("Role revoked from user", "success");
          await loadAllUserRoles();
          renderUsersTable();
          break;
        }

        case "toggle-user": {
          const u = state.users.find((x) => x.id === id);
          if (!u) break;
          await api(`/api/v1/users/${id}`, {
            method: "PUT",
            body: { active: !u.active },
          });
          toast(
            `${u.email} ${u.active ? "disabled" : "re-enabled"}`,
            "success"
          );
          await loadOrgScopeData();
          break;
        }

        case "delete-user": {
          const u = state.users.find((x) => x.id === id);
          if (!u) break;
          const ok = await confirmDialog({
            title: `Delete user "${u.email}"?`,
            message: "This revokes active sessions and permanently removes the user account.",
            confirmText: "Delete User",
          });
          if (!ok) break;
          await api(`/api/v1/users/${id}`, { method: "DELETE" });
          toast(`Deleted user ${u.email}`, "success");
          await loadOrgScopeData();
          break;
        }

        case "unlock-user":
          await api(`/api/v1/users/${id}/unlock`, { method: "POST" });
          toast("User account unlocked", "success");
          await loadOrgScopeData();
          break;

        case "attach-role-perm":
          openAttachPermissionDrawer(id);
          break;

        case "detach-role-perm":
          await api(`/api/v1/roles/${btn.dataset.roleId}/permissions/${btn.dataset.permId}`, { method: "DELETE" });
          toast("Permission detached from role", "success");
          await loadProjectScopeData();
          renderRolesTable();
          break;

        case "delete-permission": {
          const p = state.permissions.find((x) => x.id === id);
          if (!p) break;
          const ok = await confirmDialog({
            title: `Delete permission "${p.name}"?`,
            message: "This detaches the permission from all roles.",
            confirmText: "Delete Permission",
          });
          if (!ok) break;
          await api(`/api/v1/permissions/${id}`, { method: "DELETE" });
          toast(`Deleted permission "${p.name}"`, "success");
          await loadProjectScopeData();
          renderRolesTable();
          break;
        }

        case "manage-group": {
          const g = state.groups.find((x) => x.id === id);
          if (g) openManageGroupDrawer(g);
          break;
        }

        case "delete-group": {
          const g = state.groups.find((x) => x.id === id);
          if (!g) break;
          const ok = await confirmDialog({
            title: `Delete group "${g.name}"?`,
            message: "All members will lose roles inherited exclusively through this group.",
            confirmText: "Delete Group",
          });
          if (!ok) break;
          await api(`/api/v1/groups/${id}`, { method: "DELETE" });
          toast(`Deleted group "${g.name}"`, "success");
          await loadOrgScopeData();
          break;
        }

        case "verify-domain":
          await api(`/api/v1/domains/${id}/verify`, { method: "POST" });
          toast("Domain marked as verified", "success");
          await loadOrgScopeData();
          break;

        case "delete-domain": {
          const d = state.domains.find((x) => x.id === id);
          if (!d) break;
          const ok = await confirmDialog({
            title: `Remove domain "${d.domain}"?`,
            message: "Auto-discovery for this email domain will stop immediately.",
            confirmText: "Delete Domain",
          });
          if (!ok) break;
          await api(`/api/v1/domains/${id}`, { method: "DELETE" });
          toast(`Deleted domain ${d.domain}`, "success");
          await loadOrgScopeData();
          break;
        }

        case "assign-specific-role":
          openAssignRoleDrawer({ presetRoleId: id });
          break;

        case "delete-role": {
          const r = state.roles.find((x) => x.id === id);
          if (!r) break;
          const ok = await confirmDialog({
            title: `Delete role "${r.name}"?`,
            message: "This removes the role and revokes it from all assigned users.",
            confirmText: "Delete Role",
          });
          if (!ok) break;
          await api(`/api/v1/roles/${id}`, { method: "DELETE" });
          toast(`Deleted role "${r.name}"`, "success");
          await Promise.all([loadProjectScopeData(), loadAllUserRoles()]);
          renderActiveTab();
          break;
        }

        case "inspect-client": {
          const c = state.clients.find((x) => x.id === id);
          if (c) inspectClientDrawer(c);
          break;
        }

        case "delete-client": {
          const c = state.clients.find((x) => x.id === id);
          if (!c) break;
          const ok = await confirmDialog({
            title: `Delete OAuth client "${c.name}"?`,
            message: `Client ID "${c.client_id}" will immediately stop issuing tokens.`,
            confirmText: "Delete Client",
          });
          if (!ok) break;
          await api(`/api/v1/clients/${id}`, { method: "DELETE" });
          toast(`Deleted OAuth client "${c.name}"`, "success");
          await loadProjectScopeData();
          renderActiveTab();
          break;
        }

        case "suspend-agent": {
          const a = state.agents.find((x) => x.client.id === id);
          if (!a) break;
          const ok = await confirmDialog({
            title: `Activate Kill Switch for "${a.client.name}"?`,
            message: `This immediately suspends "${a.client.client_id}" and revokes all ${a.active_delegations} active delegated token(s).`,
            confirmText: "Suspend Agent Now",
          });
          if (!ok) break;
          const res = await api(`/api/v1/orgs/${state.activeOrgId}/agents/${id}/suspend`, { method: "POST" });
          toast(`Kill switch activated — ${res.revoked_delegations} active delegation(s) revoked`, "success");
          await loadOrgScopeData();
          break;
        }

        case "resume-agent": {
          const a = state.agents.find((x) => x.client.id === id);
          if (!a) break;
          await api(`/api/v1/orgs/${state.activeOrgId}/agents/${id}/resume`, { method: "POST" });
          toast(`Resumed AI agent "${a.client.name}"`, "success");
          await loadOrgScopeData();
          break;
        }

        case "inspect-agent": {
          const a = state.agents.find((x) => x.client.id === id);
          if (a) inspectClientDrawer(a.client);
          break;
        }

        case "revoke-delegation": {
          const ok = await confirmDialog({
            title: "Revoke AI Agent Delegation?",
            message: "This delegated JWT will immediately fail verification and introspection.",
            confirmText: "Revoke Delegation",
          });
          if (!ok) break;
          await api(`/api/v1/delegations/${id}`, { method: "DELETE" });
          toast("Delegation revoked immediately", "success");
          await loadOrgScopeData();
          break;
        }

        case "inspect-hook": {
          const h = state.hooks.find((x) => x.id === id);
          if (h) inspectHookDrawer(h);
          break;
        }

        case "delete-hook": {
          const h = state.hooks.find((x) => x.id === id);
          if (!h) break;
          const ok = await confirmDialog({
            title: `Delete Wasm hook "${h.name}"?`,
            message: `This immediately detaches "${h.name}" from ${h.hook_type}.`,
            confirmText: "Delete Hook",
          });
          if (!ok) break;
          await api(`/api/v1/hooks/${id}`, { method: "DELETE" });
          toast(`Deleted Wasm hook "${h.name}"`, "success");
          await loadOrgScopeData();
          break;
        }

        case "test-webhook": {
          const delivery = await api(`/api/v1/webhooks/${id}/test`, { method: "POST" });
          if (delivery.response_status && delivery.response_status < 300) {
            toast(`Test ping succeeded (HTTP ${delivery.response_status})`, "success");
          } else {
            toast(`Test ping failed: ${delivery.error || `HTTP ${delivery.response_status}`}`, "error");
          }
          break;
        }

        case "inspect-webhook": {
          const w = state.webhooks.find((x) => x.id === id);
          if (w) await inspectWebhookDrawer(w);
          break;
        }

        case "delete-webhook": {
          const w = state.webhooks.find((x) => x.id === id);
          if (!w) break;
          const ok = await confirmDialog({
            title: `Delete webhook?`,
            message: `Events will no longer be delivered to ${w.url}.`,
            confirmText: "Delete Webhook",
          });
          if (!ok) break;
          await api(`/api/v1/webhooks/${id}`, { method: "DELETE" });
          toast("Deleted webhook endpoint", "success");
          await loadOrgScopeData();
          break;
        }

        case "inspect-outbox": {
          const m = state.outbox.find((x) => x.id === id);
          if (m) inspectOutboxDrawer(m);
          break;
        }

        case "delete-idp": {
          const p = state.idps.find((x) => x.id === id);
          if (!p) break;
          const ok = await confirmDialog({
            title: `Remove SSO provider "${p.name}"?`,
            message: "Users will no longer be able to sign in with this external provider.",
            confirmText: "Delete Provider",
          });
          if (!ok) break;
          await api(`/api/v1/identity-providers/${id}`, { method: "DELETE" });
          toast(`Deleted SSO provider "${p.name}"`, "success");
          await loadOrgScopeData();
          break;
        }

        case "revoke-scim-token": {
          await api(`/api/v1/scim-tokens/${id}`, { method: "DELETE" });
          toast("SCIM 2.0 token revoked", "success");
          await loadOrgScopeData();
          break;
        }

        case "test-ldap": {
          const res = await api(`/api/v1/ldap-directories/${id}/test`, { method: "POST" });
          toast(res.message || "LDAP bind succeeded", "success");
          break;
        }

        case "sync-ldap": {
          const rep = await api(`/api/v1/ldap-directories/${id}/sync`, { method: "POST" });
          toast(`LDAP sync done: +${rep.users_created} users, ${rep.groups_synced} groups`, "success");
          await loadOrgScopeData();
          break;
        }

        case "delete-ldap": {
          const d = state.ldapDirs.find((x) => x.id === id);
          const ok = await confirmDialog({
            title: `Delete LDAP directory "${d?.name || id}"?`,
            message: "Bind authentication and periodic directory sync will stop immediately.",
            confirmText: "Delete Directory",
          });
          if (!ok) break;
          await api(`/api/v1/ldap-directories/${id}`, { method: "DELETE" });
          toast("Deleted LDAP directory", "success");
          await loadOrgScopeData();
          break;
        }

        case "delete-saml-sp": {
          const sp = state.samlSps.find((x) => x.id === id);
          const ok = await confirmDialog({
            title: `Delete SAML Service Provider "${sp?.name || id}"?`,
            message: "Users will no longer be able to SSO into this SAML 2.0 application.",
            confirmText: "Delete SAML SP",
          });
          if (!ok) break;
          await api(`/api/v1/saml/sps/${id}`, { method: "DELETE" });
          toast("Deleted SAML Service Provider", "success");
          await loadOrgScopeData();
          break;
        }

        case "delete-saml-idp": {
          const idp = state.samlIdps.find((x) => x.id === id);
          const ok = await confirmDialog({
            title: `Delete external SAML IdP "${idp?.name || id}"?`,
            message: "Sign-in via this external SAML 2.0 Identity Provider will be removed.",
            confirmText: "Delete SAML IdP",
          });
          if (!ok) break;
          await api(`/api/v1/saml/idps/${id}`, { method: "DELETE" });
          toast("Deleted SAML Identity Provider", "success");
          await loadOrgScopeData();
          break;
        }
      }
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // =========================================================================
  // Command Palette (Cmd+K / Ctrl+K)
  // =========================================================================
  function buildCommandItems() {
    const items = [
      { label: "Go to Overview", sub: "Navigation", run: () => switchTab("overview") },
      { label: "Go to Organizations & Projects", sub: "Navigation", run: () => switchTab("orgs") },
      { label: "Go to Users", sub: "Navigation", run: () => switchTab("users") },
      { label: "Go to Roles & RBAC", sub: "Navigation", run: () => switchTab("roles") },
      { label: "Go to OAuth 2.1 Clients", sub: "Navigation", run: () => switchTab("clients") },
      { label: "Go to AI Agents & MCP", sub: "Navigation", run: () => switchTab("agents") },
      { label: "Go to Immutable Audit Logs", sub: "Navigation", run: () => switchTab("audit") },
      { label: "Go to Sandboxed Wasm Hooks", sub: "Navigation", run: () => switchTab("hooks") },
      { label: "Go to Policies & Domains", sub: "Navigation", run: () => switchTab("policies") },
      { label: "Go to Webhooks & Dev Outbox", sub: "Navigation", run: () => switchTab("webhooks") },
      { label: "Go to External SSO & SCIM 2.0", sub: "Navigation", run: () => switchTab("federation") },
      { label: "Go to LDAP / AD & SAML 2.0", sub: "Navigation", run: () => switchTab("enterprise") },
      { label: "Add LDAP / Active Directory", sub: "Action", run: () => openCreateLdapDrawer() },
      { label: "Add SAML 2.0 Service Provider", sub: "Action", run: () => openCreateSamlSpDrawer() },
      { label: "Add External SAML 2.0 IdP", sub: "Action", run: () => openCreateSamlIdpDrawer() },
      { label: "Add External Identity Provider", sub: "Action", run: () => openCreateIdpDrawer() },
      { label: "Issue SCIM 2.0 Provisioning Token", sub: "Action", run: () => openCreateScimTokenDrawer() },
      { label: "Create New Organization", sub: "Action", run: () => openCreateOrgDrawer(null) },
      { label: "Create New Project", sub: "Action", run: () => openCreateProjectDrawer(null) },
      { label: "Create New User", sub: "Action", run: () => openCreateUserDrawer() },
      { label: "Invite User to Organization", sub: "Action", run: () => openInviteUserDrawer() },
      { label: "Create Signed Webhook", sub: "Action", run: () => openCreateWebhookDrawer() },
      { label: "Create New RBAC Role", sub: "Action", run: () => openCreateRoleDrawer() },
      { label: "Assign Role to User", sub: "Action", run: () => openAssignRoleDrawer() },
      { label: "Register OAuth 2.1 Client", sub: "Action", run: () => openCreateClientDrawer() },
      { label: "Register AI Agent (RFC 8693 / MCP)", sub: "Action", run: () => openCreateAgentDrawer() },
      { label: "Upload Sandboxed Wasm Hook", sub: "Action", run: () => openUploadHookDrawer() },
      {
        label: "Toggle Dark / Light Theme",
        sub: "Appearance",
        run: () => $("btn-theme").click(),
      },
      {
        label: state.connected ? "Manage Admin API Connection" : "Connect Admin API Key",
        sub: "Security",
        run: () => openAuthModal(),
      },
    ];

    state.orgs.forEach((o) => {
      items.push({
        label: `Switch Tenant → ${o.name}`,
        sub: `org:${o.slug}`,
        run: async () => {
          state.activeOrgId = o.id;
          state.activeProjectId = "";
          await loadOrgScopeData();
          toast(`Switched to ${o.name}`, "info");
        },
      });
    });

    state.users.forEach((u) => {
      items.push({
        label: `Inspect User · ${u.email}`,
        sub: `@${u.username}`,
        run: () => {
          switchTab("users");
          inspectUserDrawer(u);
        },
      });
    });

    state.clients.forEach((c) => {
      items.push({
        label: `Inspect Client · ${c.name}`,
        sub: c.client_id,
        run: () => {
          switchTab("clients");
          inspectClientDrawer(c);
        },
      });
    });

    return items;
  }

  function renderCmdList(query = "") {
    const q = query.trim().toLowerCase();
    const all = buildCommandItems();
    state.cmdFiltered = q
      ? all.filter(
          (i) =>
            i.label.toLowerCase().includes(q) || i.sub.toLowerCase().includes(q)
        )
      : all;
    state.cmdSelectedIdx = 0;

    const list = $("cmd-list");
    if (!state.cmdFiltered.length) {
      list.innerHTML = `<div class="empty-state" style="padding:24px;">No matching commands or resources</div>`;
      return;
    }

    list.innerHTML = state.cmdFiltered
      .slice(0, 14)
      .map(
        (item, idx) => `
          <button class="cmd-item ${idx === 0 ? "selected" : ""}" type="button" data-cmd-idx="${idx}">
            <span>${esc(item.label)}</span>
            <span class="cmd-item-sub">${esc(item.sub)}</span>
          </button>
        `
      )
      .join("");

    list.querySelectorAll(".cmd-item").forEach((el) => {
      el.addEventListener("click", () => executeCmdIndex(Number(el.dataset.cmdIdx)));
    });
  }

  function executeCmdIndex(idx) {
    const item = state.cmdFiltered[idx];
    if (!item) return;
    closeCmdPalette();
    item.run();
  }

  function openCmdPalette() {
    $("cmd-input").value = "";
    renderCmdList("");
    $("cmd-modal").classList.remove("hidden");
    setTimeout(() => $("cmd-input").focus(), 20);
  }

  function closeCmdPalette() {
    $("cmd-modal").classList.add("hidden");
  }

  $("btn-cmd").addEventListener("click", openCmdPalette);
  $("cmd-modal").addEventListener("click", (e) => {
    if (e.target === $("cmd-modal")) closeCmdPalette();
  });
  $("cmd-input").addEventListener("input", (e) => renderCmdList(e.target.value));
  $("cmd-input").addEventListener("keydown", (e) => {
    const max = Math.min(state.cmdFiltered.length, 14) - 1;
    if (max < 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      state.cmdSelectedIdx = Math.min(max, state.cmdSelectedIdx + 1);
      updateCmdHighlight();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      state.cmdSelectedIdx = Math.max(0, state.cmdSelectedIdx - 1);
      updateCmdHighlight();
    } else if (e.key === "Enter") {
      e.preventDefault();
      executeCmdIndex(state.cmdSelectedIdx);
    }
  });

  function updateCmdHighlight() {
    $("cmd-list")
      .querySelectorAll(".cmd-item")
      .forEach((el, i) => el.classList.toggle("selected", i === state.cmdSelectedIdx));
  }

  // Global Keyboard Shortcuts
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if ($("cmd-modal").classList.contains("hidden")) {
        openCmdPalette();
      } else {
        closeCmdPalette();
      }
      return;
    }
    if (e.key === "Escape") {
      if (!$("confirm-modal").classList.contains("hidden")) return resolveConfirm(false);
      if (!$("cmd-modal").classList.contains("hidden")) return closeCmdPalette();
      if (!$("auth-modal").classList.contains("hidden")) return closeAuthModal();
      if (!$("drawer-backdrop").classList.contains("hidden")) return closeDrawer();
    }
  });

  // =========================================================================
  // Boot
  // =========================================================================
  async function init() {
    const savedTheme = localStorage.getItem("keyward_admin_theme") || "dark";
    applyTheme(savedTheme);

    const savedRail = localStorage.getItem("keyward_admin_rail");
    if (savedRail === "collapsed") applyRailCollapsed(true);

    updateAuthUI();
    await loadPublicTelemetry();

    const handledOidc = await maybeHandleOidcAdminCallback();
    if (!handledOidc && state.token) {
      await connectWithKey(state.token, true);
    }
  }

  init();
})();
