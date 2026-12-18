(() => {
  const tokenInput = document.getElementById("admin-token");
  const globalOrgSelect = document.getElementById("global-org-select");
  const connPill = document.getElementById("conn-pill");
  const connPillText = document.getElementById("conn-pill-text");
  const lockedBanner = document.getElementById("locked-banner");
  const btnDisconnect = document.getElementById("btn-disconnect");
  const toastStack = document.getElementById("toast-stack");
  const tooltipEl = document.getElementById("tooltip-bubble");

  // Crisp inline SVG icons for table actions
  const ICONS = {
    select: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
    copy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
    trash: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>`,
    userOff: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="18" y1="8" x2="23" y2="13"/><line x1="23" y1="8" x2="18" y2="13"/></svg>`,
    userCheck: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><polyline points="17 11 19 13 23 9"/></svg>`,
  };

  // Floating tooltip controller (never clipped by scrollable tables)
  function showTooltip(target) {
    const text = target.getAttribute("data-tooltip");
    if (!text) return;
    tooltipEl.textContent = text;
    tooltipEl.classList.add("visible");
    const rect = target.getBoundingClientRect();
    const tipRect = tooltipEl.getBoundingClientRect();
    let left = rect.left + rect.width / 2;
    const minLeft = tipRect.width / 2 + 10;
    const maxLeft = window.innerWidth - tipRect.width / 2 - 10;
    left = Math.max(minLeft, Math.min(maxLeft, left));
    let top = rect.top - tipRect.height - 8;
    if (top < 8) top = rect.bottom + 8;
    tooltipEl.style.left = `${left}px`;
    tooltipEl.style.top = `${top}px`;
  }

  function hideTooltip() {
    tooltipEl.classList.remove("visible");
  }

  document.addEventListener("pointerover", (e) => {
    const el = e.target.closest("[data-tooltip]");
    if (el) showTooltip(el);
  });
  document.addEventListener("pointerout", (e) => {
    const el = e.target.closest("[data-tooltip]");
    if (el) hideTooltip();
  });
  document.addEventListener("focusin", (e) => {
    const el = e.target.closest("[data-tooltip]");
    if (el) showTooltip(el);
  });
  document.addEventListener("focusout", (e) => {
    const el = e.target.closest("[data-tooltip]");
    if (el) hideTooltip();
  });
  document.addEventListener("click", hideTooltip);
  window.addEventListener("scroll", hideTooltip, true);

  const state = {
    connected: false,
    activeTab: "overview",
    orgs: [],
    activeOrgId: "",
    projects: [],
    users: [],
    userRoles: {},
    roles: [],
    clients: [],
    hooks: [],
    auditOffset: 0,
    auditLimit: 25,
    auditTotal: 0,
    lastCreatedSecret: "",
  };

  // ---- Utilities ----
  function toast(msg, kind = "info") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    toastStack.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function slugify(str) {
    return str
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  }

  function eventBadgeClass(eventType) {
    if (!eventType) return "";
    if (eventType.includes("failed") || eventType.includes("denied") || eventType.includes("reuse")) return "danger";
    if (eventType.startsWith("oauth.")) return "blue";
    if (eventType.startsWith("wasm_hook.")) return "purple";
    if (eventType.startsWith("config.") || eventType.startsWith("totp.") || eventType.startsWith("passkey.")) return "ok";
    return "";
  }

  function uint8ToBase64(bytes) {
    const chunkSize = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize)));
    }
    return btoa(parts.join(""));
  }

  async function copyText(text, label = "Copied to clipboard.") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label, "success");
    } catch {
      toast("Clipboard copy blocked by browser.", "error");
    }
  }

  function authHeaders() {
    const token = tokenInput.value.trim();
    return token ? { Authorization: `Bearer ${token}` } : {};
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      ...opts,
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(),
        ...(opts.headers || {}),
      },
    });
    const text = await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { error_description: text };
      }
    }
    if (!res.ok) {
      const msg = (data && (data.error_description || data.error)) || `HTTP ${res.status}`;
      if (res.status === 401) {
        setConnected(false);
      }
      throw new Error(msg);
    }
    return data;
  }

  function setConnected(isConnected) {
    state.connected = isConnected;
    connPill.className = `conn-pill ${isConnected ? "connected" : "locked"}`;
    connPillText.textContent = isConnected ? "Admin Connected" : "Not Connected";
    lockedBanner.classList.toggle("hidden", isConnected);
    btnDisconnect.classList.toggle("hidden", !isConnected);
    if (!isConnected) {
      state.orgs = [];
      state.activeOrgId = "";
      globalOrgSelect.innerHTML = `<option value="">Not connected</option>`;
      document.getElementById("kpi-orgs").textContent = "—";
      document.getElementById("kpi-audit").textContent = "—";
    }
  }

  // ---- Navigation & Global Tenant Switcher ----
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      state.activeTab = tab;
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll("main > section").forEach((s) => {
        s.classList.toggle("hidden", s.id !== `tab-${tab}`);
      });
      loadActiveTab();
    });
  });

  globalOrgSelect.addEventListener("change", () => {
    state.activeOrgId = globalOrgSelect.value;
    state.auditOffset = 0;
    document.getElementById("created-secret-box").classList.add("hidden");
    loadActiveTab();
    loadOverviewAdminKpis();
  });

  async function loadActiveTab() {
    if (state.activeTab === "overview") {
      await loadOverview();
      return;
    }
    if (!state.connected) {
      toast("Connect with your Admin Bearer Token first.", "info");
      return;
    }
    if (state.orgs.length === 0) {
      await loadOrgs();
    }
    switch (state.activeTab) {
      case "orgs":
        await loadOrgs();
        await loadProjects();
        break;
      case "users":
        await loadUsers();
        break;
      case "roles":
        await Promise.all([loadProjects(), loadUsers()]);
        await loadRoles();
        break;
      case "clients":
        await loadProjects();
        await loadClients();
        break;
      case "audit":
        await loadAudit();
        break;
      case "hooks":
        await loadHooks();
        break;
    }
  }

  // ---- Connect / Disconnect ----
  async function connectWithToken(token, silent = false) {
    const trimmed = token.trim();
    if (!trimmed) {
      setConnected(false);
      if (!silent) toast("Enter an Admin Bearer Token.", "error");
      return false;
    }
    tokenInput.value = trimmed;
    try {
      await loadOrgs();
      sessionStorage.setItem("keyward_admin_token", trimmed);
      setConnected(true);
      if (!silent) toast("Connected to Keyward Admin API.", "success");
      await loadOverviewAdminKpis();
      if (state.activeTab !== "overview") {
        await loadActiveTab();
      }
      return true;
    } catch (err) {
      setConnected(false);
      if (!silent) toast(`Connection failed: ${err.message}`, "error");
      return false;
    }
  }

  document.getElementById("form-connect").addEventListener("submit", async (e) => {
    e.preventDefault();
    await connectWithToken(tokenInput.value, false);
  });

  btnDisconnect.addEventListener("click", () => {
    sessionStorage.removeItem("keyward_admin_token");
    tokenInput.value = "";
    setConnected(false);
    toast("Disconnected from Admin API.", "info");
  });

  // ---- 1. Overview ----
  async function loadOverview() {
    try {
      const [readyzRes, jwksRes, discRes] = await Promise.all([
        fetch("/readyz"),
        fetch("/.well-known/jwks.json"),
        fetch("/.well-known/openid-configuration"),
      ]);
      const [readyz, jwks, disc] = await Promise.all([
        readyzRes.json(),
        jwksRes.json(),
        discRes.json(),
      ]);

      const isReady = readyz.status === "ready";
      document.getElementById("kpi-health").textContent = isReady ? "Healthy" : "Degraded";
      document.getElementById("kpi-db-latency").textContent =
        readyz.database && readyz.database.latency_ms != null
          ? `DB connected (${readyz.database.latency_ms} ms)`
          : "DB status unavailable";
      const badge = document.getElementById("overview-ready-badge");
      badge.textContent = isReady ? "ready" : "not_ready";
      badge.className = `badge ${isReady ? "ok" : "danger"}`;

      const activeKid = (readyz.signing_key && readyz.signing_key.active_kid) || "—";
      const keyCount = Array.isArray(jwks.keys) ? jwks.keys.length : 0;
      document.getElementById("kpi-kid").textContent = activeKid;
      document.getElementById("kpi-jwks-count").textContent = `${keyCount} key(s) published in JWKS`;

      document.getElementById("readyz-out").textContent = JSON.stringify(readyz, null, 2);
      document.getElementById("jwks-out").textContent = JSON.stringify(jwks, null, 2);
      document.getElementById("discovery-out").textContent = JSON.stringify(disc, null, 2);

      if (state.connected) {
        await loadOverviewAdminKpis();
      }
    } catch (err) {
      toast(`Failed to load cluster overview: ${err.message}`, "error");
    }
  }

  async function loadOverviewAdminKpis() {
    if (!state.connected) return;
    document.getElementById("kpi-orgs").textContent = String(state.orgs.length);
    if (!state.activeOrgId) {
      document.getElementById("kpi-audit").textContent = "0";
      return;
    }
    try {
      const page = await api(`/api/v1/orgs/${state.activeOrgId}/audit-logs?limit=1&offset=0`);
      document.getElementById("kpi-audit").textContent = String(page.total);
    } catch {
      document.getElementById("kpi-audit").textContent = "—";
    }
  }

  document.getElementById("btn-refresh-overview").addEventListener("click", loadOverview);
  document.getElementById("btn-rotate-key").addEventListener("click", async () => {
    if (!state.connected) {
      toast("Connect with your Admin Bearer Token to rotate signing keys.", "error");
      return;
    }
    if (!confirm("Rotate the active signing key now? Existing tokens remain verifiable via JWKS.")) return;
    try {
      const res = await api("/api/v1/keys/rotate", { method: "POST", body: "{}" });
      toast(`Active signing key rotated to ${res.active_kid}`, "success");
      await loadOverview();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // ---- 2. Organizations & Projects ----
  function syncGlobalOrgDropdown() {
    const prev = state.activeOrgId;
    if (state.orgs.length === 0) {
      globalOrgSelect.innerHTML = `<option value="">No organizations yet</option>`;
      state.activeOrgId = "";
      return;
    }
    globalOrgSelect.innerHTML = state.orgs
      .map((o) => `<option value="${escapeHtml(o.id)}">${escapeHtml(o.name)} (${escapeHtml(o.slug)})</option>`)
      .join("");
    if (prev && state.orgs.some((o) => o.id === prev)) {
      state.activeOrgId = prev;
    } else {
      state.activeOrgId = state.orgs[0].id;
    }
    globalOrgSelect.value = state.activeOrgId;
  }

  async function loadOrgs() {
    state.orgs = await api("/api/v1/orgs");
    syncGlobalOrgDropdown();
    const tbody = document.getElementById("orgs-table");
    if (state.orgs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No organizations found. Create one above.</td></tr>`;
      return;
    }
    tbody.innerHTML = state.orgs
      .map(
        (o) => `<tr>
          <td><strong>${escapeHtml(o.name)}</strong></td>
          <td class="mono">${escapeHtml(o.slug)}</td>
          <td class="mono">${escapeHtml(o.id)}</td>
          <td class="actions-cell">
            <button type="button" class="icon-btn ok" data-select-org="${escapeHtml(o.id)}" data-tooltip="Switch active tenant to this organization" aria-label="Select organization">${ICONS.select}</button>
            <button type="button" class="icon-btn" data-copy-org="${escapeHtml(o.id)}" data-tooltip="Copy organization UUID" aria-label="Copy organization UUID">${ICONS.copy}</button>
            <button type="button" class="icon-btn danger" data-delete-org="${escapeHtml(o.id)}" data-org-name="${escapeHtml(o.name)}" data-tooltip="Delete organization and all nested resources" aria-label="Delete organization">${ICONS.trash}</button>
          </td>
        </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-select-org]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeOrgId = btn.getAttribute("data-select-org");
        globalOrgSelect.value = state.activeOrgId;
        loadProjects();
        loadOverviewAdminKpis();
        toast("Switched active tenant.", "info");
      });
    });
    tbody.querySelectorAll("[data-copy-org]").forEach((btn) => {
      btn.addEventListener("click", () =>
        copyText(btn.getAttribute("data-copy-org"), "Copied organization ID.")
      );
    });
    tbody.querySelectorAll("[data-delete-org]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-delete-org");
        const name = btn.getAttribute("data-org-name");
        if (!confirm(`Delete organization "${name}" and all its projects, users, and clients?`)) return;
        try {
          await api(`/api/v1/orgs/${id}`, { method: "DELETE" });
          toast(`Deleted organization "${name}".`, "success");
          await loadOrgs();
          await loadProjects();
          await loadOverviewAdminKpis();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  }

  async function loadProjects() {
    const rolesSel = document.getElementById("roles-project-select");
    const clientsSel = document.getElementById("clients-project-select");
    const tbody = document.getElementById("projects-table");

    if (!state.activeOrgId) {
      state.projects = [];
      rolesSel.innerHTML = `<option value="">No project</option>`;
      clientsSel.innerHTML = `<option value="">No project</option>`;
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Create or select an organization first.</td></tr>`;
      return;
    }

    try {
      const prevRoleProj = rolesSel.value;
      const prevClientProj = clientsSel.value;
      state.projects = await api(`/api/v1/orgs/${state.activeOrgId}/projects`);

      const optsHtml = state.projects.length
        ? state.projects
            .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.slug)})</option>`)
            .join("")
        : `<option value="">No projects in tenant</option>`;

      rolesSel.innerHTML = optsHtml;
      clientsSel.innerHTML = optsHtml;
      if (prevRoleProj && state.projects.some((p) => p.id === prevRoleProj)) rolesSel.value = prevRoleProj;
      if (prevClientProj && state.projects.some((p) => p.id === prevClientProj)) clientsSel.value = prevClientProj;

      if (state.projects.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No projects in this organization yet.</td></tr>`;
      } else {
        tbody.innerHTML = state.projects
          .map(
            (p) => `<tr>
              <td><strong>${escapeHtml(p.name)}</strong></td>
              <td class="mono">${escapeHtml(p.slug)}</td>
              <td class="mono">${escapeHtml(p.id)}</td>
              <td class="actions-cell">
                <button type="button" class="icon-btn" data-copy-proj="${escapeHtml(p.id)}" data-tooltip="Copy project UUID" aria-label="Copy project UUID">${ICONS.copy}</button>
                <button type="button" class="icon-btn danger" data-delete-proj="${escapeHtml(p.id)}" data-proj-name="${escapeHtml(p.name)}" data-tooltip="Delete project, roles, and OAuth clients" aria-label="Delete project">${ICONS.trash}</button>
              </td>
            </tr>`
          )
          .join("");

        tbody.querySelectorAll("[data-copy-proj]").forEach((btn) => {
          btn.addEventListener("click", () =>
            copyText(btn.getAttribute("data-copy-proj"), "Copied project ID.")
          );
        });
        tbody.querySelectorAll("[data-delete-proj]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const id = btn.getAttribute("data-delete-proj");
            const name = btn.getAttribute("data-proj-name");
            if (!confirm(`Delete project "${name}" and its roles & OAuth clients?`)) return;
            try {
              await api(`/api/v1/projects/${id}`, { method: "DELETE" });
              toast(`Deleted project "${name}".`, "success");
              await loadProjects();
            } catch (err) {
              toast(err.message, "error");
            }
          });
        });
      }
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // Auto-slug helpers
  document.getElementById("org-name").addEventListener("input", (e) => {
    const slugEl = document.getElementById("org-slug");
    if (!slugEl.dataset.touched) slugEl.value = slugify(e.target.value);
  });
  document.getElementById("org-slug").addEventListener("input", (e) => {
    e.target.dataset.touched = e.target.value ? "1" : "";
  });
  document.getElementById("proj-name").addEventListener("input", (e) => {
    const slugEl = document.getElementById("proj-slug");
    if (!slugEl.dataset.touched) slugEl.value = slugify(e.target.value);
  });
  document.getElementById("proj-slug").addEventListener("input", (e) => {
    e.target.dataset.touched = e.target.value ? "1" : "";
  });

  document.getElementById("btn-refresh-orgs").addEventListener("click", async () => {
    await loadOrgs();
    await loadProjects();
  });

  document.getElementById("form-create-org").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.connected) return toast("Connect first.", "error");
    try {
      const created = await api("/api/v1/orgs", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("org-name").value.trim(),
          slug: document.getElementById("org-slug").value.trim(),
        }),
      });
      e.target.reset();
      document.getElementById("org-slug").dataset.touched = "";
      state.activeOrgId = created.id;
      toast(`Created organization "${created.name}".`, "success");
      await loadOrgs();
      await loadProjects();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("form-create-project").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeOrgId) return toast("Select or create an organization first.", "error");
    try {
      const created = await api(`/api/v1/orgs/${state.activeOrgId}/projects`, {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("proj-name").value.trim(),
          slug: document.getElementById("proj-slug").value.trim(),
        }),
      });
      e.target.reset();
      document.getElementById("proj-slug").dataset.touched = "";
      toast(`Created project "${created.name}".`, "success");
      await loadProjects();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // ---- 3. Users ----
  function renderUsersTable() {
    const tbody = document.getElementById("users-table");
    const q = document.getElementById("users-search").value.trim().toLowerCase();
    const filtered = state.users.filter(
      (u) => !q || u.email.toLowerCase().includes(q) || u.username.toLowerCase().includes(q)
    );

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No users found.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((u) => {
        const assigned = state.userRoles[u.id] || [];
        const rolesHtml = assigned.length
          ? `<div class="role-list">${assigned
              .map(
                (r) => `<span class="role-chip">${escapeHtml(r.name)}<button type="button" class="chip-remove" data-revoke-user="${escapeHtml(u.id)}" data-revoke-role="${escapeHtml(r.id)}" data-tooltip="Revoke role '${escapeHtml(r.name)}' from user" aria-label="Revoke role">&times;</button></span>`
              )
              .join("")}</div>`
          : `<span class="muted">—</span>`;
        return `<tr>
          <td>
            <div><strong>${escapeHtml(u.email)}</strong></div>
            ${u.display_name ? `<div class="muted" style="font-size:12px;">${escapeHtml(u.display_name)}</div>` : ""}
          </td>
          <td class="mono">${escapeHtml(u.username)}</td>
          <td>${rolesHtml}</td>
          <td><span class="badge ${u.active ? "ok" : "warn"}">${u.active ? "active" : "disabled"}</span></td>
          <td class="mono">${escapeHtml(u.id)}</td>
          <td class="actions-cell">
            <button type="button" class="icon-btn ${u.active ? "warn" : "ok"}" data-toggle-user="${escapeHtml(u.id)}" data-active="${u.active ? "1" : "0"}" data-tooltip="${u.active ? "Disable user account" : "Enable user account"}" aria-label="${u.active ? "Disable user" : "Enable user"}">
              ${u.active ? ICONS.userOff : ICONS.userCheck}
            </button>
            <button type="button" class="icon-btn" data-copy-user="${escapeHtml(u.id)}" data-tooltip="Copy user UUID" aria-label="Copy user UUID">${ICONS.copy}</button>
            <button type="button" class="icon-btn danger" data-delete-user="${escapeHtml(u.id)}" data-user-email="${escapeHtml(u.email)}" data-tooltip="Permanently delete user" aria-label="Delete user">${ICONS.trash}</button>
          </td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("[data-revoke-role]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = btn.getAttribute("data-revoke-user");
        const rid = btn.getAttribute("data-revoke-role");
        try {
          await api(`/api/v1/users/${uid}/roles/${rid}`, { method: "DELETE" });
          toast("Role revoked from user.", "success");
          await loadUsers();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });

    tbody.querySelectorAll("[data-copy-user]").forEach((btn) => {
      btn.addEventListener("click", () =>
        copyText(btn.getAttribute("data-copy-user"), "Copied user ID.")
      );
    });

    tbody.querySelectorAll("[data-toggle-user]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-toggle-user");
        const currentlyActive = btn.getAttribute("data-active") === "1";
        try {
          await api(`/api/v1/users/${id}`, {
            method: "PUT",
            body: JSON.stringify({ active: !currentlyActive }),
          });
          toast(`User ${currentlyActive ? "disabled" : "enabled"}.`, "success");
          await loadUsers();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });

    tbody.querySelectorAll("[data-delete-user]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-delete-user");
        const email = btn.getAttribute("data-user-email");
        if (!confirm(`Delete user "${email}"?`)) return;
        try {
          await api(`/api/v1/users/${id}`, { method: "DELETE" });
          toast(`Deleted user "${email}".`, "success");
          await loadUsers();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  }

  async function loadUsers() {
    const assignUserSel = document.getElementById("assign-user-select");
    if (!state.activeOrgId) {
      state.users = [];
      state.userRoles = {};
      assignUserSel.innerHTML = `<option value="">No users</option>`;
      renderUsersTable();
      return;
    }
    try {
      state.users = await api(`/api/v1/orgs/${state.activeOrgId}/users`);
      const roleEntries = await Promise.all(
        state.users.map(async (u) => {
          try {
            const roles = await api(`/api/v1/users/${u.id}/roles`);
            return [u.id, roles];
          } catch {
            return [u.id, []];
          }
        })
      );
      state.userRoles = Object.fromEntries(roleEntries);
      assignUserSel.innerHTML = state.users.length
        ? state.users
            .map((u) => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.email)} (${escapeHtml(u.username)})</option>`)
            .join("")
        : `<option value="">No users in tenant</option>`;
      renderUsersTable();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  document.getElementById("users-search").addEventListener("input", renderUsersTable);
  document.getElementById("btn-refresh-users").addEventListener("click", loadUsers);

  document.getElementById("form-create-user").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeOrgId) return toast("Select an organization first.", "error");
    const displayName = document.getElementById("user-display-name").value.trim();
    try {
      await api(`/api/v1/orgs/${state.activeOrgId}/users`, {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("user-email").value.trim(),
          username: document.getElementById("user-username").value.trim(),
          display_name: displayName || null,
          password: document.getElementById("user-password").value,
          email_verified: true,
        }),
      });
      e.target.reset();
      toast("User created with Argon2id credential.", "success");
      await loadUsers();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // ---- 4. Roles & RBAC ----
  async function loadRoles() {
    const projectId = document.getElementById("roles-project-select").value;
    const assignRoleSel = document.getElementById("assign-role-select");
    const tbody = document.getElementById("roles-table");

    if (!projectId) {
      state.roles = [];
      assignRoleSel.innerHTML = `<option value="">No roles</option>`;
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Create or select a project to manage roles.</td></tr>`;
      return;
    }

    try {
      state.roles = await api(`/api/v1/projects/${projectId}/roles`);
      assignRoleSel.innerHTML = state.roles.length
        ? state.roles.map((r) => `<option value="${escapeHtml(r.id)}">${escapeHtml(r.name)}</option>`).join("")
        : `<option value="">No roles in project</option>`;

      if (state.roles.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No roles defined in this project.</td></tr>`;
        return;
      }

      tbody.innerHTML = state.roles
        .map(
          (r) => `<tr>
            <td><span class="badge blue">${escapeHtml(r.name)}</span></td>
            <td class="muted">${escapeHtml(r.description || "—")}</td>
            <td class="mono">${escapeHtml(r.id)}</td>
            <td class="actions-cell">
              <button type="button" class="icon-btn" data-copy-role="${escapeHtml(r.id)}" data-tooltip="Copy role UUID" aria-label="Copy role UUID">${ICONS.copy}</button>
              <button type="button" class="icon-btn danger" data-delete-role="${escapeHtml(r.id)}" data-role-name="${escapeHtml(r.name)}" data-tooltip="Delete role from project" aria-label="Delete role">${ICONS.trash}</button>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("[data-copy-role]").forEach((btn) => {
        btn.addEventListener("click", () =>
          copyText(btn.getAttribute("data-copy-role"), "Copied role ID.")
        );
      });
      tbody.querySelectorAll("[data-delete-role]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.getAttribute("data-delete-role");
          const name = btn.getAttribute("data-role-name");
          if (!confirm(`Delete role "${name}"?`)) return;
          try {
            await api(`/api/v1/roles/${id}`, { method: "DELETE" });
            toast(`Deleted role "${name}".`, "success");
            await loadRoles();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  document.getElementById("roles-project-select").addEventListener("change", loadRoles);

  document.getElementById("form-create-role").addEventListener("submit", async (e) => {
    e.preventDefault();
    const projectId = document.getElementById("roles-project-select").value;
    if (!projectId) return toast("Create a project first.", "error");
    const desc = document.getElementById("role-desc").value.trim();
    try {
      await api(`/api/v1/projects/${projectId}/roles`, {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("role-name").value.trim(),
          description: desc || null,
        }),
      });
      e.target.reset();
      toast("Role created.", "success");
      await loadRoles();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("form-assign-role").addEventListener("submit", async (e) => {
    e.preventDefault();
    const userId = document.getElementById("assign-user-select").value;
    const roleId = document.getElementById("assign-role-select").value;
    if (!userId || !roleId) return toast("Select both a user and a role.", "error");
    try {
      await api(`/api/v1/users/${userId}/roles/${roleId}`, { method: "POST", body: "{}" });
      toast("Role assigned to user.", "success");
      await loadUsers();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // ---- 5. OAuth 2.1 Clients ----
  async function loadClients() {
    const projectId = document.getElementById("clients-project-select").value;
    const tbody = document.getElementById("clients-table");
    if (!projectId) {
      state.clients = [];
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Create or select a project to manage OAuth clients.</td></tr>`;
      return;
    }

    try {
      state.clients = await api(`/api/v1/projects/${projectId}/clients`);
      if (state.clients.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No OAuth clients in this project yet.</td></tr>`;
        return;
      }
      tbody.innerHTML = state.clients
        .map(
          (c) => `<tr>
            <td><strong>${escapeHtml(c.name)}</strong></td>
            <td class="mono">${escapeHtml(c.client_id)}</td>
            <td><span class="badge ${c.client_type === "confidential" ? "purple" : "ok"}">${escapeHtml(c.client_type)}</span></td>
            <td class="mono">${escapeHtml((c.allowed_scopes || []).join(" "))}</td>
            <td class="mono">${escapeHtml((c.grant_types || []).join(", "))}</td>
            <td class="actions-cell">
              <button type="button" class="icon-btn" data-copy-cid="${escapeHtml(c.client_id)}" data-tooltip="Copy OAuth client_id" aria-label="Copy client ID">${ICONS.copy}</button>
              <button type="button" class="icon-btn danger" data-delete-client="${escapeHtml(c.id)}" data-client-name="${escapeHtml(c.name)}" data-tooltip="Delete OAuth 2.1 client" aria-label="Delete OAuth client">${ICONS.trash}</button>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("[data-copy-cid]").forEach((btn) => {
        btn.addEventListener("click", () =>
          copyText(btn.getAttribute("data-copy-cid"), "Copied client_id.")
        );
      });
      tbody.querySelectorAll("[data-delete-client]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.getAttribute("data-delete-client");
          const name = btn.getAttribute("data-client-name");
          if (!confirm(`Delete OAuth client "${name}"?`)) return;
          try {
            await api(`/api/v1/clients/${id}`, { method: "DELETE" });
            toast(`Deleted client "${name}".`, "success");
            await loadClients();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  document.getElementById("clients-project-select").addEventListener("change", () => {
    document.getElementById("created-secret-box").classList.add("hidden");
    loadClients();
  });
  document.getElementById("btn-refresh-clients").addEventListener("click", loadClients);

  document.getElementById("btn-copy-secret").addEventListener("click", () => {
    if (state.lastCreatedSecret) copyText(state.lastCreatedSecret, "Copied client_secret.");
  });

  document.getElementById("form-create-client").addEventListener("submit", async (e) => {
    e.preventDefault();
    const projectId = document.getElementById("clients-project-select").value;
    if (!projectId) return toast("Create a project in Orgs & Projects first.", "error");

    const customCid = document.getElementById("client-id-opt").value.trim();
    const redirects = document
      .getElementById("client-redirects")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const scopes = document
      .getElementById("client-scopes")
      .value.split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const grants = Array.from(document.querySelectorAll('input[name="grant_type"]:checked')).map(
      (cb) => cb.value
    );

    if (grants.length === 0) {
      return toast("Select at least one grant type.", "error");
    }

    try {
      const res = await api(`/api/v1/projects/${projectId}/clients`, {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("client-name").value.trim(),
          client_id: customCid || null,
          client_type: document.getElementById("client-type").value,
          redirect_uris: redirects,
          allowed_scopes: scopes,
          grant_types: grants,
        }),
      });

      const secretBox = document.getElementById("created-secret-box");
      if (res.client_secret) {
        state.lastCreatedSecret = res.client_secret;
        document.getElementById("created-client-secret").textContent =
          `client_id:     ${res.client.client_id}\nclient_secret: ${res.client_secret}`;
        secretBox.classList.remove("hidden");
      } else {
        state.lastCreatedSecret = "";
        secretBox.classList.add("hidden");
      }

      e.target.reset();
      document.getElementById("client-scopes").value = "openid profile email offline_access";
      toast(`Created OAuth client "${res.client.name}".`, "success");
      await loadClients();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // ---- 6. Append-Only Audit Logs ----
  async function loadAudit() {
    const tbody = document.getElementById("audit-table");
    const infoEl = document.getElementById("audit-page-info");
    const btnPrev = document.getElementById("btn-audit-prev");
    const btnNext = document.getElementById("btn-audit-next");

    if (!state.activeOrgId) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Select an organization to view audit logs.</td></tr>`;
      return;
    }

    const q = new URLSearchParams({
      limit: String(state.auditLimit),
      offset: String(state.auditOffset),
    });
    const eventType = document.getElementById("audit-event-filter").value.trim();
    const actorId = document.getElementById("audit-actor-filter").value.trim();
    if (eventType) q.set("event_type", eventType);
    if (actorId) q.set("actor_id", actorId);

    try {
      const page = await api(`/api/v1/orgs/${state.activeOrgId}/audit-logs?${q.toString()}`);
      state.auditTotal = page.total;

      if (page.items.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No audit events match the current filter.</td></tr>`;
      } else {
        tbody.innerHTML = page.items
          .map((row) => {
            const metaPretty = JSON.stringify(row.metadata);
            return `<tr>
              <td class="mono" style="white-space:nowrap;">${escapeHtml(formatTime(row.created_at))}</td>
              <td><span class="badge ${eventBadgeClass(row.event_type)}">${escapeHtml(row.event_type)}</span></td>
              <td class="mono">${escapeHtml(row.actor_id || "—")}</td>
              <td class="mono meta-cell" title="Click to expand/collapse">${escapeHtml(metaPretty)}</td>
            </tr>`;
          })
          .join("");

        tbody.querySelectorAll(".meta-cell").forEach((cell) => {
          cell.addEventListener("click", () => cell.classList.toggle("expanded"));
        });
      }

      const startIdx = page.total === 0 ? 0 : state.auditOffset + 1;
      const endIdx = Math.min(state.auditOffset + page.items.length, page.total);
      infoEl.textContent = `Showing ${startIdx}–${endIdx} of ${page.total} events`;
      btnPrev.disabled = state.auditOffset <= 0;
      btnNext.disabled = state.auditOffset + state.auditLimit >= page.total;
    } catch (err) {
      toast(err.message, "error");
    }
  }

  document.getElementById("form-audit-filter").addEventListener("submit", (e) => {
    e.preventDefault();
    state.auditOffset = 0;
    loadAudit();
  });
  document.getElementById("btn-audit-clear").addEventListener("click", () => {
    document.getElementById("audit-event-filter").value = "";
    document.getElementById("audit-actor-filter").value = "";
    state.auditOffset = 0;
    loadAudit();
  });
  document.getElementById("btn-audit-prev").addEventListener("click", () => {
    state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
    loadAudit();
  });
  document.getElementById("btn-audit-next").addEventListener("click", () => {
    if (state.auditOffset + state.auditLimit < state.auditTotal) {
      state.auditOffset += state.auditLimit;
      loadAudit();
    }
  });

  // ---- 7. Sandboxed Wasmtime Hooks ----
  async function loadHooks() {
    const tbody = document.getElementById("hooks-table");
    if (!state.activeOrgId) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">Select an organization to view Wasm hooks.</td></tr>`;
      return;
    }
    try {
      state.hooks = await api(`/api/v1/orgs/${state.activeOrgId}/hooks`);
      if (state.hooks.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="empty-state">No WebAssembly hooks uploaded for this organization.</td></tr>`;
        return;
      }
      tbody.innerHTML = state.hooks
        .map(
          (h) => `<tr>
            <td><strong>${escapeHtml(h.name)}</strong></td>
            <td><span class="badge purple">${escapeHtml(h.hook_type)}</span></td>
            <td class="mono">${Number(h.fuel_limit).toLocaleString()} fuel &bull; ${h.timeout_ms}ms</td>
            <td class="mono">${escapeHtml(formatTime(h.created_at))}</td>
            <td class="actions-cell">
              <button type="button" class="icon-btn danger" data-delete-hook="${escapeHtml(h.id)}" data-hook-name="${escapeHtml(h.name)}" data-tooltip="Remove sandboxed Wasm hook" aria-label="Delete Wasm hook">${ICONS.trash}</button>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("[data-delete-hook]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.getAttribute("data-delete-hook");
          const name = btn.getAttribute("data-hook-name");
          if (!confirm(`Delete Wasm hook "${name}"?`)) return;
          try {
            await api(`/api/v1/hooks/${id}`, { method: "DELETE" });
            toast(`Deleted Wasm hook "${name}".`, "success");
            await loadHooks();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  document.getElementById("btn-refresh-hooks").addEventListener("click", loadHooks);
  document.getElementById("form-create-hook").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeOrgId) return toast("Select an organization first.", "error");
    const file = document.getElementById("hook-file").files[0];
    if (!file) return toast("Select a .wasm binary file.", "error");
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const wasm_base64 = uint8ToBase64(bytes);
      const fuel_limit = parseInt(document.getElementById("hook-fuel").value, 10) || 1000000;
      const timeout_ms = parseInt(document.getElementById("hook-timeout").value, 10) || 50;

      await api(`/api/v1/orgs/${state.activeOrgId}/hooks`, {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("hook-name").value.trim(),
          hook_type: document.getElementById("hook-type").value,
          wasm_base64,
          fuel_limit,
          timeout_ms,
        }),
      });
      e.target.reset();
      document.getElementById("hook-fuel").value = "1000000";
      document.getElementById("hook-timeout").value = "50";
      toast("Sandboxed Wasm hook uploaded & validated.", "success");
      await loadHooks();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // ---- Boot ----
  (async function init() {
    await loadOverview();
    const saved = sessionStorage.getItem("keyward_admin_token");
    if (saved) {
      await connectWithToken(saved, true);
    }
  })();
})();
