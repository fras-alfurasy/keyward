(() => {
  const qs = new URLSearchParams(window.location.search);
  let flowId = null;
  let csrfToken = null;
  let currentOrgSlug = qs.get("org_slug") || "acme";

  const elAlert = document.getElementById("alert");
  const sections = {
    start: document.getElementById("step-start"),
    password: document.getElementById("step-password"),
    register: document.getElementById("step-register"),
    forgot: document.getElementById("step-forgot"),
    magic: document.getElementById("step-magic"),
    invite: document.getElementById("step-invite"),
    totp: document.getElementById("step-totp"),
    consent: document.getElementById("step-consent"),
    complete: document.getElementById("step-complete"),
    oauthResult: document.getElementById("step-oauth-result"),
  };

  function showAlert(msg, kind = "error") {
    elAlert.textContent = msg;
    elAlert.className = `alert ${kind}`;
  }

  function clearAlert() {
    elAlert.className = "alert hidden";
    elAlert.textContent = "";
  }

  function showStep(name) {
    Object.entries(sections).forEach(([k, el]) => {
      el.classList.toggle("hidden", k !== name);
    });
  }

  function oauthParamsFromUrl() {
    const clientId = qs.get("client_id");
    if (!clientId) return null;
    return {
      response_type: qs.get("response_type") || "code",
      client_id: clientId,
      redirect_uri: qs.get("redirect_uri") || "",
      scope: qs.get("scope") || undefined,
      state: qs.get("state") || undefined,
      nonce: qs.get("nonce") || undefined,
      code_challenge: qs.get("code_challenge") || undefined,
      code_challenge_method: qs.get("code_challenge_method") || "S256",
      resource: qs.get("resource") || undefined,
    };
  }

  async function apiJson(url, opts = {}) {
    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (csrfToken && !headers["X-CSRF-Token"]) {
      headers["X-CSRF-Token"] = csrfToken;
    }
    const res = await fetch(url, {
      credentials: "same-origin",
      ...opts,
      headers,
    });
    const text = await res.text();
    const data = text ? JSON.parse(text) : null;
    if (!res.ok) {
      throw new Error((data && (data.error_description || data.error)) || `HTTP ${res.status}`);
    }
    return data;
  }

  function base64UrlEncode(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = "";
    arr.forEach((b) => (bin += String.fromCharCode(b)));
    return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  }

  function base64UrlDecode(str) {
    const normalized = String(str || "").replaceAll("-", "+").replaceAll("_", "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function prepareCreationOptions(raw) {
    const pk = Object.assign({}, raw.publicKey || raw);
    pk.challenge = base64UrlDecode(pk.challenge);
    if (pk.user && pk.user.id) {
      pk.user = Object.assign({}, pk.user, { id: base64UrlDecode(pk.user.id) });
    }
    if (Array.isArray(pk.excludeCredentials)) {
      pk.excludeCredentials = pk.excludeCredentials.map((c) =>
        Object.assign({}, c, { id: base64UrlDecode(c.id) })
      );
    }
    return pk;
  }

  function prepareRequestOptions(raw) {
    const pk = Object.assign({}, raw.publicKey || raw);
    pk.challenge = base64UrlDecode(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      pk.allowCredentials = pk.allowCredentials.map((c) =>
        Object.assign({}, c, { id: base64UrlDecode(c.id) })
      );
    }
    return pk;
  }

  function serializeRegistrationCredential(cred) {
    const resp = cred.response;
    const payload = {
      id: cred.id,
      rawId: base64UrlEncode(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: base64UrlEncode(resp.attestationObject),
        clientDataJSON: base64UrlEncode(resp.clientDataJSON),
      },
      extensions:
        typeof cred.getClientExtensionResults === "function"
          ? cred.getClientExtensionResults()
          : {},
    };
    if (typeof resp.getTransports === "function") {
      const transports = resp.getTransports();
      if (Array.isArray(transports) && transports.length) {
        payload.response.transports = transports;
      }
    }
    return payload;
  }

  function serializeAssertionCredential(cred) {
    const resp = cred.response;
    const payload = {
      id: cred.id,
      rawId: base64UrlEncode(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: base64UrlEncode(resp.authenticatorData),
        clientDataJSON: base64UrlEncode(resp.clientDataJSON),
        signature: base64UrlEncode(resp.signature),
      },
      extensions:
        typeof cred.getClientExtensionResults === "function"
          ? cred.getClientExtensionResults()
          : {},
    };
    if (resp.userHandle && resp.userHandle.byteLength > 0) {
      payload.response.userHandle = base64UrlEncode(resp.userHandle);
    }
    return payload;
  }

  function decodeJwtPayload(jwt) {
    const part = jwt.split(".")[1].replaceAll("-", "+").replaceAll("_", "/");
    const padded = part + "=".repeat((4 - (part.length % 4)) % 4);
    return JSON.parse(atob(padded));
  }

  async function applyOrgDiscovery(emailOrSlug) {
    try {
      const q = emailOrSlug.includes("@")
        ? `email=${encodeURIComponent(emailOrSlug)}`
        : `org_slug=${encodeURIComponent(emailOrSlug)}`;
      const disc = await apiJson(`/auth/discover?${q}`, { method: "GET" });
      if (disc) {
        const regLink = document.getElementById("link-create-account");
        if (regLink) regLink.classList.toggle("hidden", disc.allow_self_signup === false);
      }
      if (disc && disc.branding) {
        if (disc.branding.brand_title) {
          document.getElementById("brand-title").textContent = disc.branding.brand_title;
        }
        if (disc.branding.brand_logo_url) {
          document.getElementById("brand-logo").src = disc.branding.brand_logo_url;
        }
        if (disc.branding.brand_primary_color) {
          document.documentElement.style.setProperty("--accent", disc.branding.brand_primary_color);
        }
      }
      return disc ? disc.org_slug : emailOrSlug;
    } catch {
      return emailOrSlug;
    }
  }

  async function refreshActiveSessions() {
    const statusEl = document.getElementById("sessions-status-text");
    const preEl = document.getElementById("sessions-list-out");
    if (!statusEl || !preEl) return;
    try {
      const list = await apiJson("/auth/sessions", { method: "GET" });
      statusEl.textContent = `${list.length} active session(s) on your account.`;
      preEl.textContent = JSON.stringify(
        list.map((s) => ({
          id: s.id,
          ip: s.ip_address,
          user_agent: s.user_agent,
          expires_at: s.expires_at,
        })),
        null,
        2
      );
    } catch (err) {
      statusEl.textContent = `Could not load sessions: ${err.message}`;
    }
  }

  async function refreshConnectedAgents() {
    const statusEl = document.getElementById("agents-status-text");
    const boxEl = document.getElementById("agents-list-box");
    if (!statusEl || !boxEl) return;
    try {
      const list = await apiJson("/auth/agents", { method: "GET" });
      const activeList = (Array.isArray(list) ? list : []).filter((d) => d.active);
      if (!activeList.length) {
        statusEl.textContent = "No AI agents currently hold delegated access to your account.";
        boxEl.innerHTML = "";
        return;
      }
      statusEl.textContent = `${activeList.length} active AI agent delegation(s) acting on your behalf:`;
      boxEl.innerHTML = activeList
        .map((d) => {
          const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
          const exp = new Date(d.expires_at).toLocaleTimeString();
          return `<div style="border:1px solid var(--border);border-radius:10px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:10px;">
            <div style="min-width:0;">
              <div style="font-weight:600;font-size:13px;">${esc(d.agent_client_id)}</div>
              <div class="muted" style="font-size:11.5px;margin-top:2px;">Scopes: <code>${esc(d.scope)}</code>${d.resource ? ` · Target: <code>${esc(d.resource)}</code>` : ""} · Expires ${esc(exp)}</div>
            </div>
            <button type="button" class="secondary" data-revoke-agent="${esc(d.id)}" style="flex-shrink:0;padding:6px 10px;font-size:12px;">Revoke</button>
          </div>`;
        })
        .join("");
      boxEl.querySelectorAll("[data-revoke-agent]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await apiJson(`/auth/agents/${btn.dataset.revokeAgent}`, { method: "DELETE" });
            showAlert("AI agent delegation revoked immediately!", "success");
            await refreshConnectedAgents();
          } catch (err) {
            showAlert(err.message);
          }
        });
      });
    } catch (err) {
      statusEl.textContent = `Could not load connected AI agents: ${err.message}`;
    }
  }

  async function refreshPasskeys() {
    const statusEl = document.getElementById("passkeys-status-text");
    const boxEl = document.getElementById("passkeys-list-box");
    if (!statusEl || !boxEl) return;
    try {
      const list = await apiJson("/auth/passkeys", { method: "GET" });
      const items = Array.isArray(list) ? list : [];
      if (!items.length) {
        statusEl.textContent = "No passkeys enrolled yet. Add Touch ID, Face ID, or a hardware security key.";
        boxEl.innerHTML = "";
        return;
      }
      statusEl.textContent = `${items.length} enrolled passkey(s) on your account:`;
      boxEl.innerHTML = items
        .map((pk) => {
          const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
          const created = pk.created_at ? new Date(pk.created_at).toLocaleDateString() : "";
          return `<div style="border:1px solid var(--border);border-radius:10px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:10px;">
            <div style="min-width:0;">
              <div style="font-weight:600;font-size:13px;">${esc(pk.name || "Passkey")}</div>
              <div class="muted" style="font-size:11.5px;margin-top:2px;">ID: <code>${esc((pk.credential_id || pk.id).slice(0, 18))}…</code>${created ? ` · Added ${esc(created)}` : ""}</div>
            </div>
            <button type="button" class="secondary" data-delete-passkey="${esc(pk.id)}" style="flex-shrink:0;padding:6px 10px;font-size:12px;">Remove</button>
          </div>`;
        })
        .join("");
      boxEl.querySelectorAll("[data-delete-passkey]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await apiJson(`/auth/passkeys/${btn.dataset.deletePasskey}`, { method: "DELETE" });
            showAlert("Passkey removed.", "success");
            await refreshPasskeys();
          } catch (err) {
            showAlert(err.message);
          }
        });
      });
    } catch (err) {
      statusEl.textContent = `Could not load passkeys: ${err.message}`;
    }
  }

  async function refreshTotpStatus() {
    const statusEl = document.getElementById("totp-status-text");
    try {
      const st = await apiJson("/auth/mfa/totp/status", { method: "GET" });
      if (st.enabled) {
        statusEl.textContent = `TOTP MFA is enabled (${st.remaining_backup_codes} unused backup codes remaining).`;
      } else if (st.enrolled) {
        statusEl.textContent = "TOTP enrollment started — confirm your 6-digit code to enable.";
      } else {
        statusEl.textContent = "TOTP MFA is not enabled yet.";
      }
    } catch (err) {
      statusEl.textContent = `Could not load TOTP status: ${err.message}`;
    }
  }

  function renderFlow(view) {
    clearAlert();
    flowId = view.flow_id;

    if (view.step === "password" || view.step === "passkey") {
      showStep("password");
    } else if (view.step === "totp") {
      showStep("totp");
    } else if (view.step === "consent") {
      const oauth = view.oauth || {};
      document.getElementById("consent-summary").textContent =
        `${oauth.client_name || oauth.client_id} requests access to scopes: ${(oauth.scopes || []).join(", ")}.`;
      showStep("consent");
    } else if (view.step === "complete") {
      const result = view.result || {};
      if (result.redirect_url) {
        window.location.assign(result.redirect_url);
        return;
      }
      csrfToken = result.csrf_token || csrfToken;
      document.getElementById("complete-message").textContent =
        `Signed in as ${view.user ? view.user.email : "user"}. Your session cookie is active.`;
      document.getElementById("complete-details").textContent = JSON.stringify(
        {
          user: view.user ? view.user.email : null,
          username: view.user ? view.user.username : null,
          completed_factors: view.completed_factors,
          session_id: result.session_id,
        },
        null,
        2
      );
      showStep("complete");
      refreshPasskeys();
      refreshTotpStatus();
      refreshActiveSessions();
      refreshConnectedAgents();
    }
  }

  async function startFlow(orgSlugOrEmail) {
    try {
      clearAlert();
      const resolvedSlug = await applyOrgDiscovery(orgSlugOrEmail);
      currentOrgSlug = resolvedSlug;
      if (orgSlugOrEmail.includes("@")) {
        document.getElementById("identifier").value = orgSlugOrEmail;
      }
      const payload = { org_slug: resolvedSlug };
      const oauth = oauthParamsFromUrl();
      if (oauth) payload.oauth = oauth;
      const view = await apiJson("/api/v1/flows/start", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      renderFlow(view);
      loadSsoProviders(resolvedSlug);
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function loadSsoProviders(orgSlug) {
    const box = document.getElementById("sso-providers-box");
    if (!box) return;
    try {
      const [oidcProviders, samlProviders] = await Promise.all([
        apiJson(`/auth/sso/providers?org_slug=${encodeURIComponent(orgSlug)}`, { method: "GET" }).catch(() => []),
        apiJson(`/auth/saml/providers?org_slug=${encodeURIComponent(orgSlug)}`, { method: "GET" }).catch(() => []),
      ]);
      const oauth = oauthParamsFromUrl();
      let redirectQuery = "";
      if (oauth && oauth.client_id && oauth.redirect_uri) {
        const p = new URLSearchParams({
          response_type: oauth.response_type || "code",
          client_id: oauth.client_id,
          redirect_uri: oauth.redirect_uri,
        });
        if (oauth.scope) p.set("scope", oauth.scope);
        if (oauth.state) p.set("state", oauth.state);
        if (oauth.nonce) p.set("nonce", oauth.nonce);
        if (oauth.code_challenge) p.set("code_challenge", oauth.code_challenge);
        if (oauth.code_challenge_method) p.set("code_challenge_method", oauth.code_challenge_method);
        if (oauth.resource) p.set("resource", oauth.resource);
        redirectQuery = `&redirect_after=${encodeURIComponent(`/oauth2/authorize?${p.toString()}`)}`;
      }
      const links = [];
      if (Array.isArray(oidcProviders)) {
        oidcProviders.forEach((p) => {
          links.push(
            `<a class="secondary full" style="display:block;text-align:center;text-decoration:none;padding:10px;border-radius:8px;border:1px solid var(--border);color:inherit;font-size:13.5px;font-weight:600;" href="/auth/sso/${encodeURIComponent(p.slug)}/start?org_slug=${encodeURIComponent(orgSlug)}${redirectQuery}">Continue with ${p.name.replace(/</g, "&lt;")}</a>`
          );
        });
      }
      if (Array.isArray(samlProviders)) {
        samlProviders.forEach((p) => {
          links.push(
            `<a class="secondary full" style="display:block;text-align:center;text-decoration:none;padding:10px;border-radius:8px;border:1px solid var(--border);color:inherit;font-size:13.5px;font-weight:600;" href="/saml/sp/${encodeURIComponent(orgSlug)}/${encodeURIComponent(p.slug)}/login">Continue with ${p.name.replace(/</g, "&lt;")} (SAML 2.0)</a>`
          );
        });
      }
      if (links.length) {
        box.innerHTML = links.join("");
        box.classList.remove("hidden");
      } else {
        box.innerHTML = "";
        box.classList.add("hidden");
      }
    } catch {
      box.classList.add("hidden");
    }
  }

  const btnRevokeAll = document.getElementById("btn-revoke-all-sessions");
  if (btnRevokeAll) {
    btnRevokeAll.addEventListener("click", async () => {
      try {
        const res = await apiJson("/auth/sessions", { method: "DELETE" });
        showAlert(`Revoked ${res.revoked_count} active session(s). Please sign in again.`, "info");
        showStep("start");
      } catch (err) {
        showAlert(err.message);
      }
    });
  }

  document.getElementById("form-start").addEventListener("submit", async (e) => {
    e.preventDefault();
    const slug = document.getElementById("org-slug").value.trim();
    if (slug) await startFlow(slug);
  });

  document.getElementById("form-password").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const view = await apiJson(`/api/v1/flows/${flowId}/submit`, {
        method: "POST",
        body: JSON.stringify({
          action: "password",
          identifier: document.getElementById("identifier").value.trim(),
          password: document.getElementById("password").value,
        }),
      });
      renderFlow(view);
    } catch (err) {
      showAlert(err.message);
    }
  });

  document.getElementById("btn-passkey").addEventListener("click", async () => {
    const identifier = document.getElementById("identifier").value.trim();
    if (!identifier) {
      showAlert("Enter your email or username first to start passkey sign-in.");
      return;
    }
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showAlert("WebAuthn Passkeys require a modern browser on HTTPS or localhost.");
      return;
    }
    try {
      clearAlert();
      const startView = await apiJson(`/api/v1/flows/${flowId}/submit`, {
        method: "POST",
        body: JSON.stringify({ action: "passkey_start", identifier }),
      });
      const ch = startView.passkey_challenge;
      if (!ch || !ch.public_key) {
        showAlert("Server did not return a WebAuthn authentication challenge.");
        return;
      }
      showAlert("Touch your authenticator or confirm passkey prompt...", "info");
      const publicKey = prepareRequestOptions(ch.public_key);
      const assertion = await navigator.credentials.get({ publicKey });
      if (!assertion) {
        showAlert("Passkey authentication was cancelled.");
        return;
      }
      const finishView = await apiJson(`/api/v1/flows/${flowId}/submit`, {
        method: "POST",
        body: JSON.stringify({
          action: "passkey",
          challenge_id: ch.challenge_id,
          credential: serializeAssertionCredential(assertion),
        }),
      });
      renderFlow(finishView);
    } catch (err) {
      showAlert(err.name === "NotAllowedError" ? "Passkey prompt was cancelled or timed out." : err.message);
    }
  });

  const btnPasskeyEnroll = document.getElementById("btn-passkey-enroll");
  if (btnPasskeyEnroll) {
    btnPasskeyEnroll.addEventListener("click", async () => {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        showAlert("WebAuthn Passkeys require a modern browser on HTTPS or localhost.");
        return;
      }
      try {
        clearAlert();
        const started = await apiJson("/auth/passkeys/register/start", {
          method: "POST",
          body: "{}",
        });
        showAlert("Complete passkey registration on your device...", "info");
        const publicKey = prepareCreationOptions(started.public_key);
        const credential = await navigator.credentials.create({ publicKey });
        if (!credential) {
          showAlert("Passkey registration was cancelled.");
          return;
        }
        const deviceNameInput = document.getElementById("passkey-device-name");
        const deviceName = deviceNameInput ? deviceNameInput.value.trim() : "";
        await apiJson("/auth/passkeys/register/finish", {
          method: "POST",
          body: JSON.stringify({
            challenge_id: started.challenge_id,
            name: deviceName || "Browser Passkey",
            credential: serializeRegistrationCredential(credential),
          }),
        });
        if (deviceNameInput) deviceNameInput.value = "";
        showAlert("Passkey enrolled successfully! You can now sign in passwordlessly.", "success");
        await refreshPasskeys();
      } catch (err) {
        showAlert(err.name === "NotAllowedError" ? "Passkey enrollment was cancelled or timed out." : err.message);
      }
    });
  }

  document.getElementById("form-totp").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const view = await apiJson(`/api/v1/flows/${flowId}/submit`, {
        method: "POST",
        body: JSON.stringify({
          action: "totp",
          code: document.getElementById("totp-code").value.trim(),
        }),
      });
      renderFlow(view);
    } catch (err) {
      showAlert(err.message);
    }
  });

  async function submitConsent(approve) {
    try {
      const view = await apiJson(`/api/v1/flows/${flowId}/submit`, {
        method: "POST",
        body: JSON.stringify({ action: "consent", approve }),
      });
      renderFlow(view);
    } catch (err) {
      showAlert(err.message);
    }
  }

  document.getElementById("btn-approve").addEventListener("click", () => submitConsent(true));
  document.getElementById("btn-deny").addEventListener("click", () => submitConsent(false));

  // Self-service TOTP enrollment
  document.getElementById("btn-totp-enroll").addEventListener("click", async () => {
    try {
      clearAlert();
      const res = await apiJson("/auth/mfa/totp/enroll", { method: "POST", body: "{}" });
      document.getElementById("totp-secret").textContent = res.secret_base32;
      document.getElementById("totp-uri").textContent = res.otpauth_uri;
      document.getElementById("totp-backups").textContent = res.backup_codes.join("\n");
      document.getElementById("totp-enroll-box").classList.remove("hidden");
      showAlert("TOTP secret generated. Add it to your authenticator app and enter a 6-digit code below.", "info");
    } catch (err) {
      showAlert(err.message);
    }
  });

  document.getElementById("form-totp-confirm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      clearAlert();
      await apiJson("/auth/mfa/totp/confirm", {
        method: "POST",
        body: JSON.stringify({ code: document.getElementById("totp-confirm-code").value.trim() }),
      });
      document.getElementById("totp-enroll-box").classList.add("hidden");
      showAlert("TOTP MFA enabled! Next sign-in will prompt for your 2FA code.", "success");
      await refreshTotpStatus();
    } catch (err) {
      showAlert(err.message);
    }
  });

  // Self-service Logout
  document.getElementById("btn-logout").addEventListener("click", async () => {
    try {
      await apiJson("/auth/logout", { method: "POST" });
      csrfToken = null;
      flowId = null;
      showAlert("Signed out successfully.", "success");
      showStep("start");
    } catch (err) {
      showAlert(err.message);
    }
  });

  // Built-in OAuth 2.1 + PKCE demo launcher (org-aware)
  document.getElementById("btn-test-oauth").addEventListener("click", async () => {
    try {
      const defaultClientId = currentOrgSlug === "acme" ? "acme-web" : `${currentOrgSlug}-web`;
      const clientId = qs.get("demo_client_id") || defaultClientId;
      const randomBytes = new Uint8Array(32);
      crypto.getRandomValues(randomBytes);
      const verifier = base64UrlEncode(randomBytes);
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      const challenge = base64UrlEncode(new Uint8Array(digest));
      const state = base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)));
      const redirectUri = `${window.location.origin}/login`;

      sessionStorage.setItem("kw_pkce_verifier", verifier);
      sessionStorage.setItem("kw_pkce_state", state);
      sessionStorage.setItem("kw_pkce_redirect", redirectUri);
      sessionStorage.setItem("kw_pkce_client_id", clientId);

      const authParams = new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: redirectUri,
        scope: currentOrgSlug === "acme" ? "openid profile email offline_access docs:read docs:write" : "openid profile email",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      // Since session cookie is already active, /oauth2/authorize issues the code immediately
      window.location.assign(`/oauth2/authorize?${authParams.toString()}`);
    } catch (err) {
      showAlert(`PKCE demo requires Web Crypto (localhost/HTTPS): ${err.message}`);
    }
  });

  document.getElementById("btn-back-login").addEventListener("click", () => {
    window.location.assign(`/login?org_slug=${encodeURIComponent(currentOrgSlug)}`);
  });

  // Self-Service Navigation & Forms (Phase 6)
  document.getElementById("link-create-account").addEventListener("click", (e) => {
    e.preventDefault();
    clearAlert();
    showStep("register");
  });
  document.getElementById("link-forgot-pwd").addEventListener("click", (e) => {
    e.preventDefault();
    clearAlert();
    const idVal = document.getElementById("identifier").value.trim();
    if (idVal.includes("@")) document.getElementById("forgot-email").value = idVal;
    showStep("forgot");
  });
  document.getElementById("btn-open-magic").addEventListener("click", () => {
    clearAlert();
    const idVal = document.getElementById("identifier").value.trim();
    if (idVal.includes("@")) document.getElementById("magic-email").value = idVal;
    showStep("magic");
  });
  ["btn-back-from-register", "btn-back-from-forgot", "btn-back-from-magic", "btn-back-from-invite"].forEach((id) => {
    document.getElementById(id).addEventListener("click", () => {
      clearAlert();
      showStep(flowId ? "password" : "start");
    });
  });

  document.getElementById("form-register").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      clearAlert();
      const out = await apiJson("/auth/register", {
        method: "POST",
        body: JSON.stringify({
          org_slug: currentOrgSlug,
          email: document.getElementById("reg-email").value.trim(),
          username: document.getElementById("reg-username").value.trim() || null,
          display_name: document.getElementById("reg-display").value.trim() || null,
          password: document.getElementById("reg-password").value,
        }),
      });
      showAlert(
        out.email_verification_required
          ? `Account created for ${out.user.email}. Please check your email (or Admin Dev Outbox) to verify your address before signing in.`
          : `Account created for ${out.user.email}! A verification email was sent — you can sign in now.`,
        "success"
      );
      document.getElementById("identifier").value = out.user.email;
      showStep(flowId ? "password" : "start");
    } catch (err) {
      showAlert(err.message);
    }
  });

  document.getElementById("form-forgot-request").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      clearAlert();
      const res = await apiJson("/auth/password-reset/request", {
        method: "POST",
        body: JSON.stringify({
          org_slug: currentOrgSlug,
          email: document.getElementById("forgot-email").value.trim(),
        }),
      });
      showAlert(res.message || "Reset link sent.", "info");
    } catch (err) {
      showAlert(err.message);
    }
  });

  document.getElementById("form-forgot-confirm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      clearAlert();
      const res = await apiJson("/auth/password-reset/confirm", {
        method: "POST",
        body: JSON.stringify({
          token: document.getElementById("reset-token").value.trim(),
          new_password: document.getElementById("reset-new-password").value,
        }),
      });
      showAlert(`Password updated (${res.revoked_sessions} prior session(s) revoked). You can sign in now.`, "success");
      showStep(flowId ? "password" : "start");
    } catch (err) {
      showAlert(err.message);
    }
  });

  document.getElementById("form-magic-request").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      clearAlert();
      const res = await apiJson("/auth/magic-link/request", {
        method: "POST",
        body: JSON.stringify({
          org_slug: currentOrgSlug,
          email: document.getElementById("magic-email").value.trim(),
        }),
      });
      showAlert(res.message || "Magic link & 6-digit code sent.", "info");
    } catch (err) {
      showAlert(err.message);
    }
  });

  function showDirectLoginComplete(resp, methodLabel) {
    const oauth = oauthParamsFromUrl();
    if (oauth && oauth.client_id && oauth.redirect_uri) {
      const p = new URLSearchParams({
        response_type: oauth.response_type || "code",
        client_id: oauth.client_id,
        redirect_uri: oauth.redirect_uri,
      });
      if (oauth.scope) p.set("scope", oauth.scope);
      if (oauth.state) p.set("state", oauth.state);
      if (oauth.nonce) p.set("nonce", oauth.nonce);
      if (oauth.code_challenge) p.set("code_challenge", oauth.code_challenge);
      if (oauth.code_challenge_method) p.set("code_challenge_method", oauth.code_challenge_method);
      if (oauth.resource) p.set("resource", oauth.resource);
      window.location.assign(`/oauth2/authorize?${p.toString()}`);
      return;
    }
    csrfToken = resp.csrf_token || csrfToken;
    document.getElementById("complete-message").textContent =
      `Signed in as ${resp.user ? resp.user.email : "user"} via ${methodLabel}. Your session cookie is active.`;
    document.getElementById("complete-details").textContent = JSON.stringify(
      {
        user: resp.user ? resp.user.email : null,
        username: resp.user ? resp.user.username : null,
        completed_factors: [methodLabel],
        session_id: resp.session_id,
      },
      null,
      2
    );
    showStep("complete");
    refreshPasskeys();
    refreshTotpStatus();
    refreshActiveSessions();
    refreshConnectedAgents();
  }

  document.getElementById("form-magic-verify").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      clearAlert();
      const resp = await apiJson("/auth/magic-link/verify", {
        method: "POST",
        body: JSON.stringify({
          org_slug: currentOrgSlug,
          email: document.getElementById("magic-email").value.trim(),
          code: document.getElementById("magic-code").value.trim(),
        }),
      });
      showAlert("Passwordless sign-in succeeded!", "success");
      showDirectLoginComplete(resp, "magic_link_otp");
    } catch (err) {
      showAlert(err.message);
    }
  });

  document.getElementById("form-invite-accept").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      clearAlert();
      const user = await apiJson("/auth/invitations/accept", {
        method: "POST",
        body: JSON.stringify({
          token: document.getElementById("invite-token").value.trim(),
          username: document.getElementById("invite-username").value.trim() || null,
          display_name: document.getElementById("invite-display").value.trim() || null,
          password: document.getElementById("invite-password").value,
        }),
      });
      showAlert(`Welcome ${user.email}! Your invited account is now active — sign in below.`, "success");
      document.getElementById("identifier").value = user.email;
      await startFlow(currentOrgSlug);
    } catch (err) {
      showAlert(err.message);
    }
  });

  // Handle OAuth 2.1 callback (?code=...&state=...) when testing PKCE in browser
  async function handleOAuthCallback(code, state) {
    const expectedState = sessionStorage.getItem("kw_pkce_state");
    const verifier = sessionStorage.getItem("kw_pkce_verifier");
    const redirectUri = sessionStorage.getItem("kw_pkce_redirect") || `${window.location.origin}/login`;
    if (!verifier) {
      showAlert("Received OAuth code, but no PKCE code_verifier was found in sessionStorage.");
      return;
    }
    if (expectedState && state !== expectedState) {
      showAlert("OAuth state mismatch — possible CSRF attempt.");
      return;
    }
    try {
      const form = new URLSearchParams({
        grant_type: "authorization_code",
        client_id: sessionStorage.getItem("kw_pkce_client_id") || "acme-web",
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      });
      const res = await fetch("/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      const tokens = await res.json();
      if (!res.ok) {
        throw new Error(tokens.error_description || tokens.error || `HTTP ${res.status}`);
      }
      sessionStorage.removeItem("kw_pkce_verifier");
      sessionStorage.removeItem("kw_pkce_state");

      const claims = decodeJwtPayload(tokens.access_token);
      const userinfo = await fetch("/oauth2/userinfo", {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      }).then((r) => r.json());

      document.getElementById("oauth-claims-out").textContent = JSON.stringify(claims, null, 2);
      document.getElementById("oauth-userinfo-out").textContent = JSON.stringify(userinfo, null, 2);
      showStep("oauthResult");
      showAlert("PKCE S256 token exchange succeeded!", "success");
    } catch (err) {
      showAlert(err.message);
    }
  }

  const callbackCode = qs.get("code");
  const callbackError = qs.get("error");
  const verifyToken = qs.get("verify_token");
  const resetToken = qs.get("reset_token");
  const magicToken = qs.get("magic_token");
  const inviteToken = qs.get("invite_token");
  const initialOrg = qs.get("org_slug");

  if (callbackError) {
    showAlert(`OAuth error: ${callbackError} (${qs.get("error_description") || ""})`);
    showStep("start");
  } else if (callbackCode) {
    handleOAuthCallback(callbackCode, qs.get("state"));
  } else if (verifyToken) {
    (async () => {
      try {
        const user = await apiJson("/auth/verify-email", {
          method: "POST",
          body: JSON.stringify({ token: verifyToken }),
        });
        showAlert(`Email verified for ${user.email}! You can sign in now.`, "success");
        if (initialOrg) {
          document.getElementById("org-slug").value = initialOrg;
          await startFlow(initialOrg);
          document.getElementById("identifier").value = user.email;
        }
      } catch (err) {
        showAlert(err.message);
      }
    })();
  } else if (resetToken) {
    if (initialOrg) applyOrgDiscovery(initialOrg);
    document.getElementById("reset-token").value = resetToken;
    showStep("forgot");
    showAlert("Enter your new password below to complete the reset.", "info");
  } else if (magicToken) {
    (async () => {
      try {
        if (initialOrg) await applyOrgDiscovery(initialOrg);
        const resp = await apiJson("/auth/magic-link/verify", {
          method: "POST",
          body: JSON.stringify({ token: magicToken }),
        });
        showAlert("Signed in via magic link!", "success");
        showDirectLoginComplete(resp, "magic_link");
      } catch (err) {
        showAlert(err.message);
        showStep("start");
      }
    })();
  } else if (inviteToken) {
    if (initialOrg) applyOrgDiscovery(initialOrg);
    document.getElementById("invite-token").value = inviteToken;
    showStep("invite");
  } else if (qs.get("sso") === "ok") {
    showAlert("Signed in via External SSO! Your session cookie is active.", "success");
    if (initialOrg) applyOrgDiscovery(initialOrg);
    showStep("complete");
    refreshPasskeys();
    refreshTotpStatus();
    refreshActiveSessions();
    refreshConnectedAgents();
  } else if (initialOrg) {
    document.getElementById("org-slug").value = initialOrg;
    startFlow(initialOrg);
  }
})();
