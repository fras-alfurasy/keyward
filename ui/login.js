(() => {
  const qs = new URLSearchParams(window.location.search);
  let flowId = null;
  let csrfToken = null;
  let currentOrgSlug = qs.get("org_slug") || "acme";

  const elAlert = document.getElementById("alert");
  const sections = {
    start: document.getElementById("step-start"),
    password: document.getElementById("step-password"),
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
    let bin = "";
    bytes.forEach((b) => (bin += String.fromCharCode(b)));
    return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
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
      refreshTotpStatus();
      refreshActiveSessions();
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
    } catch (err) {
      showAlert(err.message);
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
    try {
      const startView = await apiJson(`/api/v1/flows/${flowId}/submit`, {
        method: "POST",
        body: JSON.stringify({ action: "passkey_start", identifier }),
      });
      if (!window.PublicKeyCredential || !startView.passkey_challenge) {
        showAlert("WebAuthn Passkeys are not supported in this browser context.");
        return;
      }
      showAlert("Passkey challenge issued. Complete verification with your authenticator.", "info");
    } catch (err) {
      showAlert(err.message);
    }
  });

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

  // Built-in OAuth 2.1 + PKCE demo launcher
  document.getElementById("btn-test-oauth").addEventListener("click", async () => {
    try {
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

      const authParams = new URLSearchParams({
        response_type: "code",
        client_id: "acme-web",
        redirect_uri: redirectUri,
        scope: "openid profile email offline_access docs:read docs:write",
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
        client_id: "acme-web",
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
  if (callbackError) {
    showAlert(`OAuth error: ${callbackError} (${qs.get("error_description") || ""})`);
    showStep("start");
  } else if (callbackCode) {
    handleOAuthCallback(callbackCode, qs.get("state"));
  } else {
    const initialOrg = qs.get("org_slug");
    if (initialOrg) {
      document.getElementById("org-slug").value = initialOrg;
      startFlow(initialOrg);
    }
  }
})();
