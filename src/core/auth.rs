use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::crypto::{
    constant_time_eq, generate_random_token, hash_secret, sha256_b64url, verify_secret,
};
use crate::core::telemetry::KeywardMetrics;
use crate::core::wasm::WasmRunner;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, SessionId};
use crate::domain::session::Session;
use crate::domain::user::User;
use crate::storage::Storage;
use chrono::{Duration, Utc};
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
                return Err(DomainError::InvalidRequest(
                    "either org_id or org_slug is required".to_string(),
                ))
            }
        };

        let user = if identifier.contains('@') {
            self.storage
                .users
                .get_by_email(resolved_org_id, identifier)
                .await?
        } else {
            self.storage
                .users
                .get_by_username(resolved_org_id, identifier)
                .await?
        };

        let Some(user) = user else {
            // Perform a dummy Argon2id work factor to reduce user-enumeration timing signals.
            let _ = hash_secret("dummy-timing-equalizer");
            self.metrics.record_login_attempt("password", "failed");
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(resolved_org_id),
                        None,
                        "auth.login_failed",
                        json!({ "reason": "unknown_user" }),
                    )
                    .with_request_context(ctx.ip_address, ctx.user_agent),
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
                        json!({ "reason": "inactive_user" }),
                    )
                    .with_request_context(ctx.ip_address, ctx.user_agent),
                )
                .await;
            return Err(DomainError::Unauthorized("user account is inactive".to_string()));
        }

        let cred = self
            .storage
            .users
            .get_credential(user.id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid credentials".to_string()))?;

        if !verify_secret(password, &cred.password_hash)? {
            self.metrics.record_login_attempt("password", "failed");
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(user.org_id),
                        Some(user.id.to_string()),
                        "auth.login_failed",
                        json!({ "reason": "invalid_password" }),
                    )
                    .with_request_context(ctx.ip_address, ctx.user_agent),
                )
                .await;
            return Err(DomainError::Unauthorized("invalid credentials".to_string()));
        }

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
            return Err(DomainError::Unauthorized("session expired or revoked".to_string()));
        }

        Ok(session)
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
}
