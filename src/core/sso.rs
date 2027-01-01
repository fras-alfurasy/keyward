use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::auth::{AuthService, LoginContext, LoginOutput};
use crate::core::crypto::{constant_time_eq, generate_random_token, sha256_b64url, SecretCipher};
use crate::core::notifier::NotifierService;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::federation::{
    ExternalIdentity, IdentityProvider, ProviderType, PublicIdentityProvider, SsoAuthState,
};
use crate::domain::ids::{ExternalIdentityId, UserId};
use crate::domain::user::User;
use crate::storage::Storage;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::sync::Arc;
use url::Url;

/// Discovered OIDC provider endpoints from `{issuer}/.well-known/openid-configuration`.
#[derive(Debug, Clone)]
pub struct DiscoveredOidcEndpoints {
    pub authorization_url: String,
    pub token_url: String,
    pub userinfo_url: String,
}

/// Validates that `redirect_after` is a safe relative application path (preventing open redirects).
pub fn sanitize_redirect_after(raw: Option<String>) -> Result<Option<String>, DomainError> {
    let Some(val) = raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !val.starts_with('/') || val.starts_with("//") || val.contains('\r') || val.contains('\n') {
        return Err(DomainError::InvalidRequest(
            "redirect_after must be a relative path starting with '/'".to_string(),
        ));
    }
    Ok(Some(val))
}

#[derive(Clone)]
pub struct SsoService {
    config: Arc<AppConfig>,
    storage: Storage,
    auth: AuthService,
    notifier: NotifierService,
    audit: AuditService,
    cipher: SecretCipher,
    http: reqwest::Client,
}

#[derive(Debug, Clone)]
pub struct SsoCallbackOutput {
    pub login: LoginOutput,
    pub org_slug: String,
    pub provider_slug: String,
    pub jit_created: bool,
    pub linked_existing: bool,
    pub redirect_after: Option<String>,
}

#[derive(Debug)]
struct ExternalProfile {
    subject: String,
    email: Option<String>,
    email_verified: bool,
    username: Option<String>,
    display_name: Option<String>,
}

impl SsoService {
    pub fn new(
        config: Arc<AppConfig>,
        storage: Storage,
        auth: AuthService,
        notifier: NotifierService,
        audit: AuditService,
        cipher: SecretCipher,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent("Keyward-SSO/1.0")
            .build()
            .expect("valid reqwest client");
        Self {
            config,
            storage,
            auth,
            notifier,
            audit,
            cipher,
            http,
        }
    }

    pub fn callback_url(&self, provider_slug: &str) -> String {
        format!(
            "{}/auth/sso/{}/callback",
            self.config.issuer(),
            provider_slug
        )
    }

    /// Auto-discover authorization, token, and userinfo URLs from an upstream OIDC issuer's
    /// `/.well-known/openid-configuration` document (useful for Okta, Auth0, Keycloak, Entra ID).
    pub async fn discover_oidc_endpoints(
        &self,
        issuer_url: &str,
    ) -> Result<DiscoveredOidcEndpoints, DomainError> {
        let trimmed = issuer_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(DomainError::InvalidRequest(
                "issuer_url must be non-empty".to_string(),
            ));
        }
        let well_known = format!("{trimmed}/.well-known/openid-configuration");
        let resp = self
            .http
            .get(&well_known)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                DomainError::InvalidRequest(format!(
                    "failed to fetch OIDC discovery document '{well_known}': {e}"
                ))
            })?;

        if !resp.status().is_success() {
            return Err(DomainError::InvalidRequest(format!(
                "OIDC discovery at '{well_known}' returned HTTP {}",
                resp.status()
            )));
        }

        let doc: Value = resp.json().await.map_err(|e| {
            DomainError::InvalidRequest(format!("invalid OIDC discovery JSON: {e}"))
        })?;

        let authorization_url = doc
            .get("authorization_endpoint")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DomainError::InvalidRequest(
                    "OIDC discovery document missing 'authorization_endpoint'".to_string(),
                )
            })?
            .to_string();
        let token_url = doc
            .get("token_endpoint")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DomainError::InvalidRequest(
                    "OIDC discovery document missing 'token_endpoint'".to_string(),
                )
            })?
            .to_string();
        let userinfo_url = doc
            .get("userinfo_endpoint")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DomainError::InvalidRequest(
                    "OIDC discovery document missing 'userinfo_endpoint'".to_string(),
                )
            })?
            .to_string();

        Ok(DiscoveredOidcEndpoints {
            authorization_url,
            token_url,
            userinfo_url,
        })
    }

    pub async fn list_public_providers(
        &self,
        org_slug: &str,
    ) -> Result<Vec<PublicIdentityProvider>, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_slug(&org_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;
        let providers = self.storage.idps.list_by_org(org.id).await?;
        Ok(providers
            .iter()
            .filter(|p| p.enabled)
            .map(PublicIdentityProvider::from)
            .collect())
    }

    pub async fn start_login(
        &self,
        org_slug: &str,
        provider_slug: &str,
        redirect_after: Option<String>,
    ) -> Result<String, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_slug(&org_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;

        let idp = self
            .storage
            .idps
            .get_by_org_and_slug(org.id, &provider_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| {
                DomainError::NotFound(format!(
                    "identity provider '{provider_slug}' not found for org '{}'",
                    org.slug
                ))
            })?;

        if !idp.enabled {
            return Err(DomainError::AccessDenied(
                "this identity provider is currently disabled".to_string(),
            ));
        }

        let safe_redirect = sanitize_redirect_after(redirect_after)?;

        let raw_state = generate_random_token(32);
        let pkce_verifier = generate_random_token(48);
        let code_challenge = sha256_b64url(&pkce_verifier);
        let nonce = generate_random_token(24);
        let now = Utc::now();

        let state_rec = SsoAuthState {
            state_hash: sha256_b64url(&raw_state),
            org_id: org.id,
            provider_id: idp.id,
            pkce_verifier,
            nonce: nonce.clone(),
            redirect_after: safe_redirect,
            expires_at: now + Duration::minutes(10),
            used_at: None,
            created_at: now,
        };
        self.storage.idps.create_sso_state(&state_rec).await?;

        let mut url = Url::parse(&idp.authorization_url)
            .map_err(|e| DomainError::Internal(format!("invalid provider authorization_url: {e}")))?;
        let callback = self.callback_url(&idp.slug);
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("response_type", "code");
            pairs.append_pair("client_id", &idp.client_id);
            pairs.append_pair("redirect_uri", &callback);
            pairs.append_pair("scope", &idp.scopes.join(" "));
            pairs.append_pair("state", &raw_state);
            if idp.provider_type != ProviderType::Github {
                pairs.append_pair("nonce", &nonce);
                pairs.append_pair("code_challenge", &code_challenge);
                pairs.append_pair("code_challenge_method", "S256");
            }
        }

        Ok(url.into())
    }

    pub async fn handle_callback(
        &self,
        provider_slug: &str,
        code: &str,
        raw_state: &str,
        ctx: LoginContext,
    ) -> Result<SsoCallbackOutput, DomainError> {
        let now = Utc::now();
        let state_hash = sha256_b64url(raw_state.trim());
        let state_rec = self
            .storage
            .idps
            .consume_sso_state(&state_hash, now)
            .await?
            .ok_or_else(|| {
                DomainError::Unauthorized("invalid, expired, or already used SSO state".to_string())
            })?;

        if state_rec.expires_at <= now {
            return Err(DomainError::Unauthorized(
                "SSO authentication state expired".to_string(),
            ));
        }

        let idp = self
            .storage
            .idps
            .get_by_id(state_rec.provider_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("identity provider no longer exists".to_string()))?;

        if idp.slug != provider_slug.trim().to_ascii_lowercase() || !idp.enabled {
            return Err(DomainError::AccessDenied(
                "identity provider mismatch or disabled".to_string(),
            ));
        }

        let org = self
            .storage
            .orgs
            .get_by_id(idp.org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("organization not found".to_string()))?;

        // 1. Exchange authorization code at upstream token endpoint
        let callback_uri = self.callback_url(&idp.slug);
        let decrypted_secret = self.cipher.decrypt(&idp.client_secret)?;
        let mut form_params = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", callback_uri),
            ("client_id", idp.client_id.clone()),
            ("client_secret", decrypted_secret),
        ];
        if idp.provider_type != ProviderType::Github {
            form_params.push(("code_verifier", state_rec.pkce_verifier.clone()));
        }

        let token_resp = self
            .http
            .post(&idp.token_url)
            .header("Accept", "application/json")
            .form(&form_params)
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("upstream SSO token request failed: {e}")))?;

        if !token_resp.status().is_success() {
            let status = token_resp.status();
            let text = token_resp.text().await.unwrap_or_default();
            return Err(DomainError::Unauthorized(format!(
                "upstream SSO token exchange failed ({status}): {text}"
            )));
        }

        let token_json: Value = token_resp
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("invalid upstream token JSON: {e}")))?;

        let upstream_access_token = token_json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DomainError::Unauthorized("upstream SSO response missing access_token".to_string())
            })?;

        // 1b. Per OIDC Core §3.1.3.7: if upstream returns an id_token, verify nonce matches our SSO state
        if let Some(id_token) = token_json.get("id_token").and_then(|v| v.as_str()) {
            verify_upstream_id_token_nonce(id_token, &state_rec.nonce)?;
        }

        // 2. Fetch upstream user profile (including GitHub /user/emails verified fallback)
        let profile = self
            .fetch_external_profile(&idp, upstream_access_token)
            .await?;

        // 3. Resolve local Keyward user (Linked -> Verified Email Auto-Link -> JIT Provision)
        let (user, jit_created, linked_existing) = self
            .resolve_or_provision_user(&idp, &profile, &ctx)
            .await?;

        if !user.active {
            return Err(DomainError::AccessDenied(
                "user account is disabled".to_string(),
            ));
        }

        let method = format!("sso:{}", idp.provider_type.as_str());
        let login = self
            .auth
            .create_session_for_user(user, &method, ctx.clone())
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org.id),
                    Some(login.user.id.to_string()),
                    "auth.sso_login_succeeded",
                    json!({
                        "provider_id": idp.id,
                        "provider_slug": idp.slug,
                        "provider_type": idp.provider_type.as_str(),
                        "provider_subject": profile.subject,
                        "jit_created": jit_created,
                        "linked_existing": linked_existing,
                    }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(SsoCallbackOutput {
            login,
            org_slug: org.slug,
            provider_slug: idp.slug,
            jit_created,
            linked_existing,
            redirect_after: state_rec.redirect_after,
        })
    }

    async fn fetch_external_profile(
        &self,
        idp: &IdentityProvider,
        access_token: &str,
    ) -> Result<ExternalProfile, DomainError> {
        let resp = self
            .http
            .get(&idp.userinfo_url)
            .bearer_auth(access_token)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("upstream userinfo request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(DomainError::Unauthorized(format!(
                "upstream userinfo returned HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("invalid upstream userinfo JSON: {e}")))?;

        let subject = body
            .get("sub")
            .and_then(|v| v.as_str().map(str::to_string))
            .or_else(|| {
                body.get("id").and_then(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .or_else(|| v.as_i64().map(|n| n.to_string()))
                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                })
            })
            .ok_or_else(|| {
                DomainError::Unauthorized("upstream profile missing subject ('sub' or 'id')".to_string())
            })?;

        let mut email = body
            .get("email")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let mut email_verified = body
            .get("email_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // GitHub `/user` omits private emails and never includes `email_verified`.
        // Query `/user/emails` (enabled by `user:email` scope) to resolve the primary verified address.
        if idp.provider_type == ProviderType::Github && (email.is_none() || !email_verified) {
            if let Some((gh_email, gh_verified)) =
                self.fetch_github_verified_email(&idp.userinfo_url, access_token).await
            {
                email = Some(gh_email);
                email_verified = gh_verified;
            }
        }

        let username = body
            .get("preferred_username")
            .or_else(|| body.get("login"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let display_name = body
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Ok(ExternalProfile {
            subject,
            email,
            email_verified,
            username,
            display_name,
        })
    }

    async fn fetch_github_verified_email(
        &self,
        userinfo_url: &str,
        access_token: &str,
    ) -> Option<(String, bool)> {
        let emails_url = format!("{}/emails", userinfo_url.trim_end_matches('/'));
        let resp = self
            .http
            .get(&emails_url)
            .bearer_auth(access_token)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .ok()?;

        if !resp.status().is_success() {
            return None;
        }
        let entries: Vec<Value> = resp.json().await.ok()?;

        // Prefer primary + verified email, then any verified email
        let pick = entries
            .iter()
            .find(|e| {
                e.get("primary").and_then(|v| v.as_bool()) == Some(true)
                    && e.get("verified").and_then(|v| v.as_bool()) == Some(true)
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.get("verified").and_then(|v| v.as_bool()) == Some(true))
            })?;

        let addr = pick
            .get("email")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())?;
        let verified = pick
            .get("verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Some((addr, verified))
    }

    async fn resolve_or_provision_user(
        &self,
        idp: &IdentityProvider,
        profile: &ExternalProfile,
        ctx: &LoginContext,
    ) -> Result<(User, bool, bool), DomainError> {
        let now = Utc::now();

        // 1. Existing link by (provider_id, provider_subject)
        if let Some(link) = self
            .storage
            .idps
            .get_external_identity(idp.id, &profile.subject)
            .await?
        {
            let user = self
                .storage
                .users
                .get_by_id(link.user_id)
                .await?
                .ok_or_else(|| DomainError::NotFound("linked user not found".to_string()))?;
            return Ok((user, false, false));
        }

        // 2. Check if an account with the same email already exists in this org
        if let Some(email) = &profile.email {
            if let Some(existing) = self.storage.users.get_by_email(idp.org_id, email).await? {
                // Takeover guard: NEVER auto-link unless explicitly enabled AND upstream verified email!
                if !idp.auto_link_verified_email || !profile.email_verified {
                    self.audit
                        .record(
                            AuditLogEntry::new(
                                Some(idp.org_id),
                                Some(existing.id.to_string()),
                                "auth.sso_link_blocked",
                                json!({
                                    "provider_slug": idp.slug,
                                    "email": email,
                                    "auto_link_enabled": idp.auto_link_verified_email,
                                    "upstream_email_verified": profile.email_verified,
                                }),
                            )
                            .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                        )
                        .await;
                    return Err(DomainError::AccessDenied(
                        "account exists with this email; automatic linking requires auto_link_verified_email and a verified upstream email".to_string(),
                    ));
                }

                let link = ExternalIdentity {
                    id: ExternalIdentityId::new(),
                    org_id: idp.org_id,
                    user_id: existing.id,
                    provider_id: idp.id,
                    provider_subject: profile.subject.clone(),
                    provider_email: Some(email.clone()),
                    created_at: now,
                };
                self.storage.idps.create_external_identity(&link).await?;
                return Ok((existing, false, true));
            }
        }

        // 3. Just-In-Time (JIT) Provisioning
        if !idp.auto_create_user {
            return Err(DomainError::AccessDenied(
                "no linked account found and JIT user provisioning is disabled for this provider"
                    .to_string(),
            ));
        }

        let email = profile.email.clone().unwrap_or_else(|| {
            format!(
                "{}@{}.sso.local",
                profile
                    .subject
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect::<String>(),
                idp.slug
            )
        });

        let base_username = profile
            .username
            .clone()
            .unwrap_or_else(|| email.split('@').next().unwrap_or("sso_user").to_string());
        let username = if self
            .storage
            .users
            .get_by_username(idp.org_id, &base_username)
            .await?
            .is_some()
        {
            format!("{}_{}", base_username, &generate_random_token(4)[..4])
        } else {
            base_username
        };

        let user = User {
            id: UserId::new(),
            org_id: idp.org_id,
            email: email.clone(),
            username,
            display_name: profile.display_name.clone(),
            email_verified: profile.email_verified,
            active: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        self.storage.users.create_with_credential(&user, None).await?;

        let link = ExternalIdentity {
            id: ExternalIdentityId::new(),
            org_id: idp.org_id,
            user_id: user.id,
            provider_id: idp.id,
            provider_subject: profile.subject.clone(),
            provider_email: profile.email.clone(),
            created_at: now,
        };
        self.storage.idps.create_external_identity(&link).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(idp.org_id),
                    Some(user.id.to_string()),
                    "user.jit_provisioned",
                    json!({
                        "provider_id": idp.id,
                        "provider_slug": idp.slug,
                        "email": user.email,
                        "email_verified": user.email_verified,
                    }),
                )
                .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
            )
            .await;

        self.notifier
            .dispatch_webhook_event(
                idp.org_id,
                "user.jit_provisioned",
                json!({
                    "user_id": user.id,
                    "email": user.email,
                    "provider_slug": idp.slug,
                }),
            )
            .await;

        Ok((user, true, false))
    }
}

/// Verifies the `nonce` claim inside an upstream OIDC `id_token` received directly
/// over TLS from the provider's token endpoint (OIDC Core §3.1.3.7).
fn verify_upstream_id_token_nonce(id_token: &str, expected_nonce: &str) -> Result<(), DomainError> {
    let parts: Vec<&str> = id_token.split('.').collect();
    if parts.len() != 3 {
        return Err(DomainError::Unauthorized(
            "upstream SSO returned malformed id_token JWT".to_string(),
        ));
    }
    let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| {
        DomainError::Unauthorized("upstream SSO id_token payload is not valid base64url".to_string())
    })?;
    let claims: Value = serde_json::from_slice(&payload_bytes).map_err(|_| {
        DomainError::Unauthorized("upstream SSO id_token payload is not valid JSON".to_string())
    })?;
    if let Some(nonce) = claims.get("nonce").and_then(|v| v.as_str()) {
        if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
            return Err(DomainError::Unauthorized(
                "upstream SSO id_token nonce mismatch".to_string(),
            ));
        }
    }
    Ok(())
}
