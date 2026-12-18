(() => {
  const qs = new URLSearchParams(window.location.search);
  let flowId = null;

  const elAlert = document.getElementById("alert");
  const sections = {
    start: document.getElementById("step-start"),
    password: document.getElementById("step-password"),
    totp: document.getElementById("step-totp"),
    consent: document.getElementById("step-consent"),
    complete: document.getElementById("step-complete"),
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
    const res = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    const data = text ? JSON.parse(text) : null;
    if (!res.ok) {
      throw new Error((data && (data.error_description || data.error)) || `HTTP ${res.status}`);
    }
    return data;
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
      document.getElementById("complete-message").textContent =
        "Your Keyward session is active.";
      document.getElementById("complete-details").textContent = JSON.stringify(
        {
          user: view.user ? view.user.email : null,
          completed_factors: view.completed_factors,
          session_id: result.session_id,
        },
        null,
        2
      );
      showStep("complete");
    }
  }

  async function startFlow(orgSlug) {
    try {
      clearAlert();
      const payload = { org_slug: orgSlug };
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

  // Auto-start if org_slug was passed in URL
  const initialOrg = qs.get("org_slug");
  if (initialOrg) {
    document.getElementById("org-slug").value = initialOrg;
    startFlow(initialOrg);
  }
})();
