(() => {
  const alertEl = document.getElementById("admin-alert");
  const tokenInput = document.getElementById("admin-token");
  tokenInput.value = sessionStorage.getItem("keyward_admin_token") || "";

  let cachedOrgs = [];

  function notify(msg, kind = "info") {
    alertEl.textContent = msg;
    alertEl.className = `alert ${kind}`;
  }
  function clearNotify() {
    alertEl.className = "alert hidden";
  }

  function authHeaders() {
    const token = tokenInput.value.trim();
    return token ? { Authorization: `Bearer ${token}` } : {};
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...authHeaders(), ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    const data = text ? JSON.parse(text) : null;
    if (!res.ok) {
      throw new Error((data && (data.error_description || data.error)) || `HTTP ${res.status}`);
    }
    return data;
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
  }

  // Navigation tabs
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      document.querySelectorAll("main > section").forEach((s) => {
        s.classList.toggle("hidden", s.id !== `tab-${tab}`);
      });
      if (tab !== "overview") refreshOrgs();
    });
  });

  document.getElementById("btn-save-token").addEventListener("click", () => {
    sessionStorage.setItem("keyward_admin_token", tokenInput.value.trim());
    notify("Admin bearer token saved in sessionStorage.", "success");
    refreshOrgs();
  });

  async function loadOverview() {
    try {
      const [readyz, disc] = await Promise.all([
        fetch("/readyz").then((r) => r.json()),
        fetch("/.well-known/openid-configuration").then((r) => r.json()),
      ]);
      document.getElementById("readyz-out").textContent = JSON.stringify(readyz, null, 2);
      document.getElementById("discovery-out").textContent = JSON.stringify(disc, null, 2);
    } catch (e) {
      notify(e.message, "error");
    }
  }

  document.getElementById("btn-refresh-readyz").addEventListener("click", loadOverview);
  document.getElementById("btn-rotate-key").addEventListener("click", async () => {
    try {
      const res = await api("/api/v1/keys/rotate", { method: "POST", body: "{}" });
      notify(`Rotated active signing key to ${res.active_kid}`, "success");
      await loadOverview();
    } catch (e) {
      notify(e.message, "error");
    }
  });

  function populateOrgSelects() {
    const ids = ["users-org-select", "clients-org-select", "audit-org-select", "hooks-org-select"];
    ids.forEach((id) => {
      const sel = document.getElementById(id);
      const prev = sel.value;
      sel.innerHTML = cachedOrgs
        .map((o) => `<option value="${escapeHtml(o.id)}">${escapeHtml(o.name)} (${escapeHtml(o.slug)})</option>`)
        .join("");
      if (prev && cachedOrgs.some((o) => o.id === prev)) sel.value = prev;
    });
  }

  async function refreshOrgs() {
    if (!tokenInput.value.trim()) return;
    try {
      clearNotify();
      cachedOrgs = await api("/api/v1/orgs");
      populateOrgSelects();
      document.getElementById("orgs-table").innerHTML = cachedOrgs
        .map(
          (o) => `<tr>
            <td>${escapeHtml(o.name)}</td>
            <td class="mono">${escapeHtml(o.slug)}</td>
            <td class="mono">${escapeHtml(o.id)}</td>
            <td><button class="secondary" onclick="window.__createQuickProj('${escapeHtml(o.id)}')">+ Project</button></td>
          </tr>`
        )
        .join("");
      await loadProjectsForClients();
    } catch (e) {
      notify(e.message, "error");
    }
  }

  window.__createQuickProj = async (orgId) => {
    const name = prompt("Project name:", "Default App");
    if (!name) return;
    const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    try {
      await api(`/api/v1/orgs/${orgId}/projects`, {
        method: "POST",
        body: JSON.stringify({ name, slug }),
      });
      notify(`Created project '${name}'`, "success");
      await loadProjectsForClients();
    } catch (e) {
      notify(e.message, "error");
    }
  };

  document.getElementById("form-create-org").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/v1/orgs", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("org-name").value.trim(),
          slug: document.getElementById("org-slug").value.trim(),
        }),
      });
      e.target.reset();
      notify("Organization created.", "success");
      await refreshOrgs();
    } catch (err) {
      notify(err.message, "error");
    }
  });

  async function loadUsers() {
    const orgId = document.getElementById("users-org-select").value;
    if (!orgId) return;
    try {
      const users = await api(`/api/v1/orgs/${orgId}/users`);
      document.getElementById("users-table").innerHTML = users
        .map(
          (u) => `<tr>
            <td>${escapeHtml(u.email)}</td>
            <td>${escapeHtml(u.username)}</td>
            <td><span class="badge ${u.active ? "ok" : "warn"}">${u.active ? "active" : "inactive"}</span></td>
            <td class="mono">${escapeHtml(u.id)}</td>
          </tr>`
        )
        .join("");
    } catch (e) {
      notify(e.message, "error");
    }
  }

  document.getElementById("btn-load-users").addEventListener("click", loadUsers);
  document.getElementById("form-create-user").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = document.getElementById("users-org-select").value;
    try {
      await api(`/api/v1/orgs/${orgId}/users`, {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("user-email").value.trim(),
          username: document.getElementById("user-username").value.trim(),
          password: document.getElementById("user-password").value,
          email_verified: true,
        }),
      });
      e.target.reset();
      notify("User created.", "success");
      await loadUsers();
    } catch (err) {
      notify(err.message, "error");
    }
  });

  async function loadProjectsForClients() {
    const orgId = document.getElementById("clients-org-select").value;
    const sel = document.getElementById("clients-project-select");
    if (!orgId) {
      sel.innerHTML = "";
      return;
    }
    try {
      const projects = await api(`/api/v1/orgs/${orgId}/projects`);
      sel.innerHTML = projects
        .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.slug)})</option>`)
        .join("");
      await loadClients();
    } catch (e) {
      notify(e.message, "error");
    }
  }

  async function loadClients() {
    const projectId = document.getElementById("clients-project-select").value;
    if (!projectId) {
      document.getElementById("clients-table").innerHTML = "";
      return;
    }
    try {
      const clients = await api(`/api/v1/projects/${projectId}/clients`);
      document.getElementById("clients-table").innerHTML = clients
        .map(
          (c) => `<tr>
            <td>${escapeHtml(c.name)}</td>
            <td class="mono">${escapeHtml(c.client_id)}</td>
            <td><span class="badge">${escapeHtml(c.client_type)}</span></td>
            <td class="mono">${escapeHtml((c.grant_types || []).join(", "))}</td>
          </tr>`
        )
        .join("");
    } catch (e) {
      notify(e.message, "error");
    }
  }

  document.getElementById("clients-org-select").addEventListener("change", loadProjectsForClients);
  document.getElementById("clients-project-select").addEventListener("change", loadClients);
  document.getElementById("btn-create-project").addEventListener("click", () => {
    const orgId = document.getElementById("clients-org-select").value;
    if (orgId) window.__createQuickProj(orgId);
  });

  document.getElementById("form-create-client").addEventListener("submit", async (e) => {
    e.preventDefault();
    const projectId = document.getElementById("clients-project-select").value;
    const redirect = document.getElementById("client-redirect").value.trim();
    try {
      const res = await api(`/api/v1/projects/${projectId}/clients`, {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("client-name").value.trim(),
          client_type: document.getElementById("client-type").value,
          redirect_uris: redirect ? [redirect] : [],
        }),
      });
      const secretBox = document.getElementById("created-client-secret");
      if (res.client_secret) {
        secretBox.textContent = `Save this client_secret now (shown once):\nclient_id: ${res.client.client_id}\nclient_secret: ${res.client_secret}`;
        secretBox.classList.remove("hidden");
      } else {
        secretBox.classList.add("hidden");
      }
      e.target.reset();
      notify("OAuth client created.", "success");
      await loadClients();
    } catch (err) {
      notify(err.message, "error");
    }
  });

  async function loadAudit() {
    const orgId = document.getElementById("audit-org-select").value;
    if (!orgId) return;
    const eventType = document.getElementById("audit-event-filter").value.trim();
    const q = new URLSearchParams({ limit: "50" });
    if (eventType) q.set("event_type", eventType);
    try {
      const page = await api(`/api/v1/orgs/${orgId}/audit-logs?${q.toString()}`);
      document.getElementById("audit-table").innerHTML = page.items
        .map(
          (row) => `<tr>
            <td class="mono">${escapeHtml(row.created_at)}</td>
            <td><span class="badge">${escapeHtml(row.event_type)}</span></td>
            <td class="mono">${escapeHtml(row.actor_id || "-")}</td>
            <td class="mono">${escapeHtml(JSON.stringify(row.metadata))}</td>
          </tr>`
        )
        .join("");
    } catch (e) {
      notify(e.message, "error");
    }
  }
  document.getElementById("btn-load-audit").addEventListener("click", loadAudit);

  async function loadHooks() {
    const orgId = document.getElementById("hooks-org-select").value;
    if (!orgId) return;
    try {
      const hooks = await api(`/api/v1/orgs/${orgId}/hooks`);
      document.getElementById("hooks-table").innerHTML = hooks
        .map(
          (h) => `<tr>
            <td>${escapeHtml(h.name)}</td>
            <td><span class="badge">${escapeHtml(h.hook_type)}</span></td>
            <td class="mono">${h.fuel_limit} fuel / ${h.timeout_ms}ms</td>
            <td><button class="danger" onclick="window.__deleteHook('${escapeHtml(h.id)}')">Delete</button></td>
          </tr>`
        )
        .join("");
    } catch (e) {
      notify(e.message, "error");
    }
  }

  window.__deleteHook = async (id) => {
    try {
      await api(`/api/v1/hooks/${id}`, { method: "DELETE" });
      notify("Hook deleted.", "success");
      await loadHooks();
    } catch (e) {
      notify(e.message, "error");
    }
  };

  document.getElementById("btn-load-hooks").addEventListener("click", loadHooks);
  document.getElementById("form-create-hook").addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgId = document.getElementById("hooks-org-select").value;
    const file = document.getElementById("hook-file").files[0];
    if (!file) return;
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      buf.forEach((b) => (bin += String.fromCharCode(b)));
      const wasm_base64 = btoa(bin);
      await api(`/api/v1/orgs/${orgId}/hooks`, {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("hook-name").value.trim(),
          hook_type: document.getElementById("hook-type").value,
          wasm_base64,
        }),
      });
      e.target.reset();
      notify("Wasm hook uploaded.", "success");
      await loadHooks();
    } catch (err) {
      notify(err.message, "error");
    }
  });

  loadOverview();
})();
