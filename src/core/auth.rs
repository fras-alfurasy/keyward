use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::crypto::{
    constant_time_eq, generate_random_token, hash_secret_async, sha256_b64url, verify_secret_async,
};
use crate::core::telemetry::KeywardMetrics;
use crate::core::wasm::WasmRunner;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, SessionId, UserId};
use crate::domain::org::Organization;
use crate::domain::policy::{OrgBranding, OrgPolicy, PersonalAccessToken};
use crate::domain::session::Session;
use crate::domain::user::User;
use crate::storage::Storage;
use chrono::{Duration, Utc};
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Clone)]
pub struct AuthService {
    config: Arc<AppConfig>,
    storage: Storage,
    wasm: WasmRunner,
    audit: AuditService,
    metrics: KeywardMetrics,
}

#[derive(Debug, Clone)]
pub struct LoginContext {
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LoginOutput {
    pub user: User,
    pub session_id: SessionId,
    pub session_token: String,
    pub csrf_token: String,
    pub expires_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredOrg {
    pub org_id: OrgId,
    pub org_slug: String,
    pub org_name: String,
    pub require_mfa: bool,
    pub allow_self_signup: bool,
    pub require_email_verification: bool,
    pub branding: OrgBranding,
}

impl AuthService {
    pub fn new(
        config: Arc<AppConfig>,
        storage: Storage,
        wasm: WasmRunner,
        audit: AuditService,
        metrics: KeywardMetrics,
    ) -> Self {
        Self {
            config,
            storage,
            wasm,
            audit,
            metrics,
        }
    }

    pub async fn get_org_policy(&self, org_id: OrgId) -> Result<OrgPolicy, DomainError> {
        Ok(self
            .storage
            .org_policies
            .get_by_org(org_id)
            .await?
            .unwrap_or_else(|| OrgPolicy::default_for_org(org_id)))
    }

    pub async fn validate_password_for_org(
        &self,
        org_id: OrgId,
        password: &str,
    ) -> Result<(), DomainError> {
        let policy = self.get_org_policy(org_id).await?;
        policy.validate_password(password)
    }

    /// Zitadel-style organization auto-discovery by verified email domain or explicit `org_slug`.
    pub async fn discover_org(
        &self,
        email: Option<&str>,
        org_slug: Option<&str>,
    ) -> Result<DiscoveredOrg, DomainError> {
        let org: Organization = if let Some(slug) = org_slug.filter(|s| !s.trim().is_empty()) {
            self.storage
                .orgs
                .get_by_slug(&slug.trim().to_ascii_lowercase())
                .await?
                .ok_or_else(|| DomainError::NotFound(format!("organization '{slug}' not found")))?
        } else if let Some(addr) = email.filter(|s| s.contains('@')) {
            let domain = addr
                .split('@')
                .nth(1)
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .ok_or_else(|| DomainError::InvalidRequest("invalid email address".to_string()))?;
            let verified = self
                .storage
                .org_domains
                .get_verified_by_domain(&domain)
                .await?
                .ok_or_else(|| {
                    DomainError::NotFound(format!("no verified organization for domain '{domain}'"))
                })?;
            self.storage
                .orgs
                .get_by_id(verified.org_id)
                .await?
                .ok_or_else(|| DomainError::NotFound("organization not found".to_string()))?
        } else {
            return Err(DomainError::InvalidRequest(
                "provide either email or org_slug".to_string(),
            ));
        };

        let policy = self.get_org_policy(org.id).await?;
        Ok(DiscoveredOrg {
            org_id: org.id,
            org_slug: org.slug,
            org_name: org.name,
            require_mfa: policy.require_mfa,
            allow_self_signup: policy.allow_self_signup,
            require_email_verification: policy.require_email_verification,
            branding: policy.branding(),
        })
    }

    /// Shared password verifier enforcing active state, brute-force account lockout,
    /// Argon2id constant-time password verification, lockout counters, and reset on success.
    pub async fn verify_password_credentials(
        &self,
        org_id: OrgId,
        identifier: &str,
        password: &str,
        ctx: &LoginContext,
        from_flow: bool,
    ) -> Result<User, DomainError> {
        let user = if identifier.contains('@') {
            self.storage
                .users
                .get_by_email(org_id, &identifier.trim().to_ascii_lowercase())
                .await?
        } else {
            self.storage
                .users
                .get_by_username(org_id, identifier.trim())
                .await?
        };

        let Some(user) = user else {
            let _ = hash_secret_async("dummy-timing-equalizer".to_string()).await;
            self.metrics.record_login_attempt("password", "failed");
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(org_id),
                        None,
                        "auth.login_failed",
                        json!({ "reason": "unknown_user", "flow": from_flow }),
                    )
                    .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                )
                .await;
            return Err(DomainError::Unauthorized("invalid credentials".to_string()));
        };

        if !user.active {
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(user.org_id),
                        Some(user.id.to_string()),
                        "auth.login_failed",
                        json!({ "reason": "inactive_user", "flow": from_flow }),
                    )
                    .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                )
                .await;
            return Err(DomainError::Unauthorized(
                "user account is inactive".to_string(),
            ));
        }

        let now = Utc::now();
        if let Some(until) = user.locked_until {
            if until > now {
                self.metrics.record_login_attempt("password", "locked");
                self.audit
                    .record(
                        AuditLogEntry::new(
                            Some(user.org_id),
                            Some(user.id.to_string()),
                            "auth.login_failed",
                            json!({
                                "reason": "account_locked",
                                "locked_until": until,
                                "flow": from_flow,
                            }),
                        )
                        .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                    )
                    .await;
                return Err(DomainError::AccessDenied(
                    "account temporarily locked due to repeated failed login attempts".to_string(),
                ));
            }
        }

        let cred = self
            .storage
            .users
            .get_credential(user.id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid credentials".to_string()))?;

        if !verify_secret_async(password.to_string(), cred.password_hash.clone()).await? {
            self.metrics.record_login_attempt("password", "failed");
            let policy = self.get_org_policy(user.org_id).await?;
            let next_attempts = user.failed_login_attempts.saturating_add(1);
            let locked_until =
                if policy.lockout_max_attempts > 0 && next_attempts >= policy.lockout_max_attempts {
                    let secs = policy.lockout_duration_secs.max(30) as i64;
                    Some(now + Duration::seconds(secs))
                } else {
                    None
                };

            self.storage
                .users
                .set_lockout_state(user.id, next_attempts, locked_until)
                .await?;

            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(user.org_id),
                        Some(user.id.to_string()),
                        "auth.login_failed",
                        json!({
                            "reason": "invalid_password",
                            "failed_attempts": next_attempts,
                            "flow": from_flow,
                        }),
                    )
                    .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                )
                .await;

            if let Some(until) = locked_until {
                self.audit
                    .record(
                        AuditLogEntry::new(
                            Some(user.org_id),
                            Some(user.id.to_string()),
                            "auth.account_locked",
                            json!({
                                "failed_attempts": next_attempts,
                                "locked_until": until,
                            }),
                        )
                        .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                    )
                    .await;
            }

            return Err(DomainError::Unauthorized("invalid credentials".to_string()));
        }

        // Successful password verification: reset failed attempts / expired lock
        if user.failed_login_attempts > 0 || user.locked_until.is_some() {
            self.storage.users.set_lockout_state(user.id, 0, None).await?;
        }

        let policy = self.get_org_policy(user.org_id).await?;
        if policy.require_email_verification && !user.email_verified {
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(user.org_id),
                        Some(user.id.to_string()),
                        "auth.login_failed",
                        json!({ "reason": "email_not_verified", "flow": from_flow }),
                    )
                    .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                )
                .await;
            return Err(DomainError::AccessDenied(
                "email verification is required before signing in".to_string(),
            ));
        }

        Ok(user)
    }

    #[tracing::instrument(name = "auth.login_with_password", skip(self, password, ctx))]
    pub async fn login_with_password(
        &self,
        org_id: Option<OrgId>,
        org_slug: Option<&str>,
        identifier: &str,
        password: &str,
        ctx: LoginContext,
    ) -> Result<LoginOutput, DomainError> {
        let resolved_org_id = match (org_id, org_slug) {
            (Some(id), _) => id,
            (None, Some(slug)) => self
                .storage
                .orgs
                .get_by_slug(slug)
                .await?
                .ok_or_else(|| DomainError::Unauthorized("invalid credentials".to_string()))?
                .id,
            (None, None) => {
                // Attempt verified email domain auto-discovery!
                if let Some(domain) = identifier.split('@').nth(1) {
                    if let Some(d) = self
                        .storage
                        .org_domains
                        .get_verified_by_domain(&domain.trim().to_ascii_lowercase())
                        .await?
                    {
                        d.org_id
                    } else {
                        return Err(DomainError::InvalidRequest(
                            "either org_id, org_slug, or a verified email domain is required"
                                .to_string(),
                        ));
                    }
                } else {
                    return Err(DomainError::InvalidRequest(
                        "either org_id or org_slug is required".to_string(),
                    ));
                }
            }
        };

        let user = self
            .verify_password_credentials(resolved_org_id, identifier, password, &ctx, false)
            .await?;

        self.wasm
            .run_post_login(
                user.org_id,
                json!({
                    "org_id": user.org_id,
                    "user_id": user.id,
                    "email": user.email,
                    "username": user.username,
                    "method": "password",
                    "ip_address": ctx.ip_address,
                    "user_agent": ctx.user_agent,
                }),
            )
            .await?;

        self.create_session_for_user(user, "password", ctx).await
    }

    pub async fn create_session_for_user(
        &self,
        user: User,
        method: &str,
        ctx: LoginContext,
    ) -> Result<LoginOutput, DomainError> {
        let now = Utc::now();
        let session_token = generate_random_token(32);
        let csrf_token = generate_random_token(24);
        let expires_at = now + Duration::seconds(self.config.tokens.session_ttl_secs as i64);

        let session = Session {
            id: SessionId::new(),
            token_hash: sha256_b64url(&session_token),
            user_id: user.id,
            org_id: user.org_id,
            csrf_token: csrf_token.clone(),
            ip_address: ctx.ip_address.clone(),
            user_agent: ctx.user_agent.clone(),
            expires_at,
            revoked_at: None,
            created_at: now,
        };

        self.storage.sessions.create(&session).await?;

        self.metrics.record_login_attempt(method, "succeeded");
        self.audit
            .record(
                AuditLogEntry::new(
                    Some(user.org_id),
                    Some(user.id.to_string()),
                    "auth.login_succeeded",
                    json!({ "session_id": session.id, "method": method }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(LoginOutput {
            user,
            session_id: session.id,
            session_token,
            csrf_token,
            expires_at,
        })
    }

    pub async fn get_active_session(&self, raw_session_token: &str) -> Result<Session, DomainError> {
        let token_hash = sha256_b64url(raw_session_token);
        let session = self
            .storage
            .sessions
            .get_by_token_hash(&token_hash)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid session".to_string()))?;

        if session.revoked_at.is_some() || session.expires_at <= Utc::now() {
            return Err(DomainError::Unauthorized(
                "session expired or revoked".to_string(),
            ));
        }

        Ok(session)
    }

    pub async fn list_active_sessions(&self, user_id: UserId) -> Result<Vec<Session>, DomainError> {
        self.storage
            .sessions
            .list_active_by_user(user_id, Utc::now())
            .await
    }

    pub async fn revoke_user_session(
        &self,
        user_id: UserId,
        session_id: SessionId,
    ) -> Result<bool, DomainError> {
        let Some(sess) = self.storage.sessions.get_by_id(session_id).await? else {
            return Ok(false);
        };
        if sess.user_id != user_id {
            return Err(DomainError::AccessDenied(
                "session does not belong to user".to_string(),
            ));
        }
        self.storage.sessions.revoke(session_id, Utc::now()).await
    }

    pub async fn revoke_all_user_sessions(&self, user_id: UserId) -> Result<u64, DomainError> {
        self.storage
            .sessions
            .revoke_all_for_user(user_id, Utc::now())
            .await
    }

    pub async fn logout(
        &self,
        raw_session_token: &str,
        provided_csrf: Option<&str>,
        ctx: LoginContext,
    ) -> Result<(), DomainError> {
        let session = self.get_active_session(raw_session_token).await?;

        let csrf = provided_csrf
            .ok_or_else(|| DomainError::AccessDenied("missing CSRF token".to_string()))?;
        if !constant_time_eq(csrf.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(DomainError::AccessDenied("invalid CSRF token".to_string()));
        }

        self.storage.sessions.revoke(session.id, Utc::now()).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(session.org_id),
                    Some(session.user_id.to_string()),
                    "auth.logout",
                    json!({ "session_id": session.id }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(())
    }

    /// Verifies a Personal Access Token (`kw_pat_<prefix>_<secret>`) using prefix lookup + Argon2id hash.
    pub async fn verify_pat(
        &self,
        raw_pat: &str,
    ) -> Result<(PersonalAccessToken, User), DomainError> {
        if !raw_pat.starts_with("kw_pat_") || raw_pat.len() < 18 {
            return Err(DomainError::Unauthorized(
                "invalid personal access token".to_string(),
            ));
        }
        let prefix = &raw_pat[..15];
        let candidates = self.storage.pats.list_by_prefix(prefix).await?;
        let now = Utc::now();

        for pat in candidates {
            if pat.revoked_at.is_some() {
                continue;
            }
            if let Some(exp) = pat.expires_at {
                if exp <= now {
                    continue;
                }
            }
            if verify_secret_async(raw_pat.to_string(), pat.token_hash.clone()).await? {
                let user = self
                    .storage
                    .users
                    .get_by_id(pat.user_id)
                    .await?
                    .ok_or_else(|| DomainError::Unauthorized("user not found".to_string()))?;
                if !user.active {
                    return Err(DomainError::Unauthorized("user is inactive".to_string()));
                }
                let _ = self.storage.pats.touch_last_used(pat.id, now).await;
                return Ok((pat, user));
            }
        }

        Err(DomainError::Unauthorized(
            "invalid or revoked personal access token".to_string(),
        ))
    }
}
