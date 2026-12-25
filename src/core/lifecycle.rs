use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::auth::{AuthService, LoginContext, LoginOutput};
use crate::core::crypto::{
    constant_time_eq, generate_random_token, hash_secret_async, sha256_b64url,
};
use crate::core::notifier::NotifierService;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, RoleId, UserId, VerificationTokenId};
use crate::domain::lifecycle::{TokenPurpose, VerificationToken};
use crate::domain::org::Organization;
use crate::domain::rbac::UserRole;
use crate::domain::user::{User, UserCredential};
use crate::storage::Storage;
use chrono::{DateTime, Duration, Utc};
use rand::rngs::OsRng;
use rand::Rng;
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Clone)]
pub struct LifecycleService {
    config: Arc<AppConfig>,
    storage: Storage,
    auth: AuthService,
    notifier: NotifierService,
    audit: AuditService,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterOutput {
    pub user: User,
    pub email_verification_required: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvitationCreated {
    pub id: VerificationTokenId,
    pub org_id: OrgId,
    pub email: String,
    pub role_id: Option<RoleId>,
    pub expires_at: DateTime<Utc>,
    pub accept_url: String,
}

impl LifecycleService {
    pub fn new(
        config: Arc<AppConfig>,
        storage: Storage,
        auth: AuthService,
        notifier: NotifierService,
        audit: AuditService,
    ) -> Self {
        Self {
            config,
            storage,
            auth,
            notifier,
            audit,
        }
    }

    fn generate_6_digit_otp() -> String {
        let code: u32 = OsRng.gen_range(0..1_000_000);
        format!("{code:06}")
    }

    fn build_login_action_url(&self, org_slug: &str, param_name: &str, raw_token: &str) -> String {
        let base = format!("{}/login", self.config.issuer());
        if let Ok(mut url) = url::Url::parse(&base) {
            url.query_pairs_mut()
                .append_pair("org_slug", org_slug)
                .append_pair(param_name, raw_token);
            return url.to_string();
        }
        format!("{base}?org_slug={org_slug}&{param_name}={raw_token}")
    }

    async fn resolve_org(
        &self,
        org_slug: Option<&str>,
        email: Option<&str>,
    ) -> Result<Organization, DomainError> {
        if let Some(slug) = org_slug.filter(|s| !s.trim().is_empty()) {
            return self
                .storage
                .orgs
                .get_by_slug(&slug.trim().to_ascii_lowercase())
                .await?
                .ok_or_else(|| DomainError::NotFound(format!("organization '{slug}' not found")));
        }
        if let Some(addr) = email.filter(|s| s.contains('@')) {
            if let Some(domain) = addr.split('@').nth(1).map(|d| d.trim().to_ascii_lowercase()) {
                if let Some(verified) = self
                    .storage
                    .org_domains
                    .get_verified_by_domain(&domain)
                    .await?
                {
                    if let Some(org) = self.storage.orgs.get_by_id(verified.org_id).await? {
                        return Ok(org);
                    }
                }
            }
        }
        Err(DomainError::InvalidRequest(
            "org_slug or verified email domain is required".to_string(),
        ))
    }

    pub async fn register(
        &self,
        org_slug: Option<&str>,
        email: &str,
        username: Option<&str>,
        display_name: Option<String>,
        password: &str,
        ctx: LoginContext,
    ) -> Result<RegisterOutput, DomainError> {
        let email = email.trim().to_ascii_lowercase();
        if !email.contains('@') || email.len() < 5 {
            return Err(DomainError::InvalidRequest(
                "a valid email address is required".to_string(),
            ));
        }

        let org = self.resolve_org(org_slug, Some(&email)).await?;
        let policy = self.auth.get_org_policy(org.id).await?;
        if !policy.allow_self_signup {
            return Err(DomainError::AccessDenied(
                "self-registration is disabled for this organization".to_string(),
            ));
        }

        policy.validate_password(password)?;

        let derived_username = username
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| {
                email
                    .split('@')
                    .next()
                    .unwrap_or("user")
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                    .collect()
            });
        if derived_username.is_empty() {
            return Err(DomainError::InvalidRequest(
                "username cannot be empty".to_string(),
            ));
        }

        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            org_id: org.id,
            email: email.clone(),
            username: derived_username,
            display_name,
            email_verified: false,
            active: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let cred = UserCredential {
            user_id: user.id,
            password_hash: hash_secret_async(password.to_string()).await?,
            created_at: now,
            updated_at: now,
        };

        self.storage
            .users
            .create_with_credential(&user, Some(&cred))
            .await?;

        let raw_token = generate_random_token(32);
        let verification = VerificationToken {
            id: VerificationTokenId::new(),
            org_id: org.id,
            user_id: Some(user.id),
            email: user.email.clone(),
            purpose: TokenPurpose::EmailVerify,
            token_hash: sha256_b64url(&raw_token),
            code_hash: None,
            role_id: None,
            expires_at: now + Duration::hours(24),
            used_at: None,
            created_at: now,
        };
        self.storage.verification_tokens.create(&verification).await?;

        let action_url = self.build_login_action_url(&org.slug, "verify_token", &raw_token);
        let body = format!(
            "Welcome to {}!\n\nVerify your email address by opening the link below (valid for 24 hours):\n{}\n\nVerification token: {}",
            org.name, action_url, raw_token
        );

        self.notifier
            .send_email(
                org.id,
                &user.email,
                &format!("Verify your email for {}", org.name),
                &body,
                Some(action_url),
                None,
                TokenPurpose::EmailVerify.as_str(),
            )
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org.id),
                    Some(user.id.to_string()),
                    "user.registered",
                    json!({ "email": user.email, "username": user.username, "self_signup": true }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        self.notifier
            .dispatch_webhook_event(
                org.id,
                "user.registered",
                json!({
                    "user_id": user.id,
                    "org_id": org.id,
                    "email": user.email,
                    "username": user.username,
                    "email_verified": user.email_verified,
                }),
            )
            .await;

        Ok(RegisterOutput {
            user,
            email_verification_required: policy.require_email_verification,
        })
    }

    pub async fn verify_email(
        &self,
        raw_token: &str,
        ctx: LoginContext,
    ) -> Result<User, DomainError> {
        let token_hash = sha256_b64url(raw_token.trim());
        let token = self
            .storage
            .verification_tokens
            .get_by_token_hash(&token_hash)
            .await?
            .ok_or_else(|| DomainError::InvalidRequest("invalid verification token".to_string()))?;

        let now = Utc::now();
        if token.purpose != TokenPurpose::EmailVerify {
            return Err(DomainError::InvalidRequest(
                "token is not an email verification token".to_string(),
            ));
        }
        if token.used_at.is_some() || token.expires_at <= now {
            return Err(DomainError::InvalidRequest(
                "verification token expired or already used".to_string(),
            ));
        }
        let user_id = token
            .user_id
            .ok_or_else(|| DomainError::InvalidRequest("verification token missing user".to_string()))?;

        if !self.storage.verification_tokens.mark_used(token.id, now).await? {
            return Err(DomainError::InvalidRequest(
                "verification token already used".to_string(),
            ));
        }

        let mut user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".to_string()))?;
        user.email_verified = true;
        user.updated_at = now;
        self.storage.users.update(&user).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(user.org_id),
                    Some(user.id.to_string()),
                    "user.email_verified",
                    json!({ "email": user.email }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        self.notifier
            .dispatch_webhook_event(
                user.org_id,
                "user.email_verified",
                json!({ "user_id": user.id, "email": user.email }),
            )
            .await;

        Ok(user)
    }

    /// Anti-enumeration password reset request: always returns `Ok(())` even if the email does not exist.
    pub async fn request_password_reset(
        &self,
        org_slug: Option<&str>,
        email: &str,
        ctx: LoginContext,
    ) -> Result<(), DomainError> {
        let email = email.trim().to_ascii_lowercase();
        if !email.contains('@') {
            return Ok(());
        }

        let Ok(org) = self.resolve_org(org_slug, Some(&email)).await else {
            return Ok(());
        };
        let Some(user) = self.storage.users.get_by_email(org.id, &email).await? else {
            return Ok(());
        };
        if !user.active {
            return Ok(());
        }

        let now = Utc::now();
        let raw_token = generate_random_token(32);
        let token = VerificationToken {
            id: VerificationTokenId::new(),
            org_id: org.id,
            user_id: Some(user.id),
            email: user.email.clone(),
            purpose: TokenPurpose::PasswordReset,
            token_hash: sha256_b64url(&raw_token),
            code_hash: None,
            role_id: None,
            expires_at: now + Duration::hours(1),
            used_at: None,
            created_at: now,
        };
        self.storage.verification_tokens.create(&token).await?;

        let action_url = self.build_login_action_url(&org.slug, "reset_token", &raw_token);
        let body = format!(
            "A password reset was requested for your {} account.\n\nReset your password here (valid for 1 hour):\n{}\n\nReset token: {}",
            org.name, action_url, raw_token
        );

        self.notifier
            .send_email(
                org.id,
                &user.email,
                &format!("Reset your {} password", org.name),
                &body,
                Some(action_url),
                None,
                TokenPurpose::PasswordReset.as_str(),
            )
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org.id),
                    Some(user.id.to_string()),
                    "auth.password_reset_requested",
                    json!({ "email": user.email }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(())
    }

    pub async fn confirm_password_reset(
        &self,
        raw_token: &str,
        new_password: &str,
        ctx: LoginContext,
    ) -> Result<u64, DomainError> {
        let token_hash = sha256_b64url(raw_token.trim());
        let token = self
            .storage
            .verification_tokens
            .get_by_token_hash(&token_hash)
            .await?
            .ok_or_else(|| DomainError::InvalidRequest("invalid password reset token".to_string()))?;

        let now = Utc::now();
        if token.purpose != TokenPurpose::PasswordReset {
            return Err(DomainError::InvalidRequest(
                "token is not a password reset token".to_string(),
            ));
        }
        if token.used_at.is_some() || token.expires_at <= now {
            return Err(DomainError::InvalidRequest(
                "password reset token expired or already used".to_string(),
            ));
        }

        let user_id = token
            .user_id
            .ok_or_else(|| DomainError::InvalidRequest("reset token missing user".to_string()))?;
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".to_string()))?;

        // Validate password strength before consuming token so user can correct a weak password
        self.auth
            .validate_password_for_org(user.org_id, new_password)
            .await?;

        if !self.storage.verification_tokens.mark_used(token.id, now).await? {
            return Err(DomainError::InvalidRequest(
                "password reset token already used".to_string(),
            ));
        }

        let cred = UserCredential {
            user_id: user.id,
            password_hash: hash_secret_async(new_password.to_string()).await?,
            created_at: now,
            updated_at: now,
        };
        self.storage.users.upsert_credential(&cred).await?;
        self.storage.users.set_lockout_state(user.id, 0, None).await?;
        let revoked_sessions = self
            .storage
            .sessions
            .revoke_all_for_user(user.id, now)
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(user.org_id),
                    Some(user.id.to_string()),
                    "auth.password_reset_completed",
                    json!({ "revoked_sessions": revoked_sessions }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        self.notifier
            .dispatch_webhook_event(
                user.org_id,
                "user.password_reset",
                json!({ "user_id": user.id, "email": user.email, "revoked_sessions": revoked_sessions }),
            )
            .await;

        Ok(revoked_sessions)
    }

    /// Requests a passwordless Magic Link + 6-digit Email OTP (anti-enumeration).
    pub async fn request_magic_link(
        &self,
        org_slug: Option<&str>,
        email: &str,
        ctx: LoginContext,
    ) -> Result<(), DomainError> {
        let email = email.trim().to_ascii_lowercase();
        if !email.contains('@') {
            return Ok(());
        }

        let Ok(org) = self.resolve_org(org_slug, Some(&email)).await else {
            return Ok(());
        };
        let Some(user) = self.storage.users.get_by_email(org.id, &email).await? else {
            return Ok(());
        };
        if !user.active {
            return Ok(());
        }

        let now = Utc::now();
        let raw_token = generate_random_token(32);
        let otp_code = Self::generate_6_digit_otp();
        let token = VerificationToken {
            id: VerificationTokenId::new(),
            org_id: org.id,
            user_id: Some(user.id),
            email: user.email.clone(),
            purpose: TokenPurpose::MagicLink,
            token_hash: sha256_b64url(&raw_token),
            code_hash: Some(sha256_b64url(&otp_code)),
            role_id: None,
            expires_at: now + Duration::minutes(15),
            used_at: None,
            created_at: now,
        };
        self.storage.verification_tokens.create(&token).await?;

        let action_url = self.build_login_action_url(&org.slug, "magic_token", &raw_token);
        let body = format!(
            "Sign in to {} with one click (valid for 15 minutes):\n{}\n\nOr enter this 6-digit one-time code: {}",
            org.name, action_url, otp_code
        );

        self.notifier
            .send_email(
                org.id,
                &user.email,
                &format!("Your {} sign-in link & code ({})", org.name, otp_code),
                &body,
                Some(action_url),
                Some(otp_code),
                TokenPurpose::MagicLink.as_str(),
            )
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org.id),
                    Some(user.id.to_string()),
                    "auth.magic_link_requested",
                    json!({ "email": user.email }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(())
    }

    pub async fn verify_magic_link(
        &self,
        raw_token: Option<&str>,
        org_slug: Option<&str>,
        email: Option<&str>,
        otp_code: Option<&str>,
        ctx: LoginContext,
    ) -> Result<LoginOutput, DomainError> {
        let now = Utc::now();
        let token = if let Some(tok) = raw_token.filter(|s| !s.trim().is_empty()) {
            let found = self
                .storage
                .verification_tokens
                .get_by_token_hash(&sha256_b64url(tok.trim()))
                .await?
                .ok_or_else(|| DomainError::Unauthorized("invalid magic link token".to_string()))?;
            if found.purpose != TokenPurpose::MagicLink {
                return Err(DomainError::Unauthorized("invalid magic link token".to_string()));
            }
            found
        } else if let (Some(addr), Some(code)) = (
            email.filter(|s| !s.trim().is_empty()),
            otp_code.filter(|s| !s.trim().is_empty()),
        ) {
            let norm_email = addr.trim().to_ascii_lowercase();
            let org = self.resolve_org(org_slug, Some(&norm_email)).await?;
            let found = self
                .storage
                .verification_tokens
                .get_latest_by_email_and_purpose(org.id, &norm_email, TokenPurpose::MagicLink)
                .await?
                .ok_or_else(|| DomainError::Unauthorized("invalid or expired code".to_string()))?;
            let Some(expected_hash) = &found.code_hash else {
                return Err(DomainError::Unauthorized("invalid or expired code".to_string()));
            };
            let candidate_hash = sha256_b64url(code.trim());
            if !constant_time_eq(expected_hash.as_bytes(), candidate_hash.as_bytes()) {
                return Err(DomainError::Unauthorized("invalid or expired code".to_string()));
            }
            found
        } else {
            return Err(DomainError::InvalidRequest(
                "provide either token or email + code".to_string(),
            ));
        };

        if token.used_at.is_some() || token.expires_at <= now {
            return Err(DomainError::Unauthorized(
                "magic link or code expired or already used".to_string(),
            ));
        }

        let user_id = token
            .user_id
            .ok_or_else(|| DomainError::Unauthorized("invalid magic link token".to_string()))?;

        if !self.storage.verification_tokens.mark_used(token.id, now).await? {
            return Err(DomainError::Unauthorized(
                "magic link or code already used".to_string(),
            ));
        }

        let mut user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("user not found".to_string()))?;
        if !user.active {
            return Err(DomainError::Unauthorized("user account is inactive".to_string()));
        }
        if let Some(until) = user.locked_until {
            if until > now {
                return Err(DomainError::AccessDenied(
                    "account is temporarily locked".to_string(),
                ));
            }
        }

        if !user.email_verified {
            user.email_verified = true;
            user.updated_at = now;
            self.storage.users.update(&user).await?;
        }

        self.auth
            .create_session_for_user(user, "magic_link", ctx)
            .await
    }

    pub async fn create_invitation(
        &self,
        org_id: OrgId,
        email: &str,
        role_id: Option<RoleId>,
        actor_id: &str,
        ctx: LoginContext,
    ) -> Result<InvitationCreated, DomainError> {
        let email = email.trim().to_ascii_lowercase();
        if !email.contains('@') {
            return Err(DomainError::InvalidRequest(
                "a valid email address is required".to_string(),
            ));
        }

        let org = self
            .storage
            .orgs
            .get_by_id(org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_id}' not found")))?;

        if self.storage.users.get_by_email(org_id, &email).await?.is_some() {
            return Err(DomainError::Conflict(format!(
                "user '{email}' already exists in this organization"
            )));
        }

        if let Some(rid) = role_id {
            let role = self
                .storage
                .roles
                .get_by_id(rid)
                .await?
                .ok_or_else(|| DomainError::NotFound(format!("role '{rid}' not found")))?;
            if role.org_id != org_id {
                return Err(DomainError::InvalidRequest(
                    "role does not belong to this organization".to_string(),
                ));
            }
        }

        let now = Utc::now();
        let expires_at = now + Duration::days(7);
        let raw_token = generate_random_token(32);
        let token = VerificationToken {
            id: VerificationTokenId::new(),
            org_id,
            user_id: None,
            email: email.clone(),
            purpose: TokenPurpose::OrgInvite,
            token_hash: sha256_b64url(&raw_token),
            code_hash: None,
            role_id,
            expires_at,
            used_at: None,
            created_at: now,
        };
        self.storage.verification_tokens.create(&token).await?;

        let accept_url = self.build_login_action_url(&org.slug, "invite_token", &raw_token);
        let body = format!(
            "You have been invited to join {} on Keyward!\n\nAccept your invitation and set your password (valid for 7 days):\n{}\n\nInvitation token: {}",
            org.name, accept_url, raw_token
        );

        self.notifier
            .send_email(
                org_id,
                &email,
                &format!("You're invited to join {}", org.name),
                &body,
                Some(accept_url.clone()),
                None,
                TokenPurpose::OrgInvite.as_str(),
            )
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org_id),
                    Some(actor_id.to_string()),
                    "org.invitation_created",
                    json!({ "invitation_id": token.id, "email": email, "role_id": role_id }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        self.notifier
            .dispatch_webhook_event(
                org_id,
                "org.invitation_created",
                json!({ "invitation_id": token.id, "email": email, "role_id": role_id }),
            )
            .await;

        Ok(InvitationCreated {
            id: token.id,
            org_id,
            email,
            role_id,
            expires_at,
            accept_url,
        })
    }

    pub async fn accept_invitation(
        &self,
        raw_token: &str,
        username: Option<&str>,
        display_name: Option<String>,
        password: &str,
        ctx: LoginContext,
    ) -> Result<User, DomainError> {
        let token_hash = sha256_b64url(raw_token.trim());
        let token = self
            .storage
            .verification_tokens
            .get_by_token_hash(&token_hash)
            .await?
            .ok_or_else(|| DomainError::InvalidRequest("invalid invitation token".to_string()))?;

        let now = Utc::now();
        if token.purpose != TokenPurpose::OrgInvite {
            return Err(DomainError::InvalidRequest(
                "token is not an organization invitation".to_string(),
            ));
        }
        if token.used_at.is_some() || token.expires_at <= now {
            return Err(DomainError::InvalidRequest(
                "invitation expired or already accepted".to_string(),
            ));
        }

        // Validate password before marking invite used
        self.auth
            .validate_password_for_org(token.org_id, password)
            .await?;

        let derived_username = username
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| {
                token
                    .email
                    .split('@')
                    .next()
                    .unwrap_or("member")
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                    .collect()
            });

        if !self.storage.verification_tokens.mark_used(token.id, now).await? {
            return Err(DomainError::InvalidRequest(
                "invitation already accepted".to_string(),
            ));
        }

        let user = User {
            id: UserId::new(),
            org_id: token.org_id,
            email: token.email.clone(),
            username: derived_username,
            display_name,
            email_verified: true,
            active: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let cred = UserCredential {
            user_id: user.id,
            password_hash: hash_secret_async(password.to_string()).await?,
            created_at: now,
            updated_at: now,
        };
        self.storage
            .users
            .create_with_credential(&user, Some(&cred))
            .await?;

        if let Some(rid) = token.role_id {
            self.storage
                .roles
                .assign_user(&UserRole {
                    user_id: user.id,
                    role_id: rid,
                    assigned_at: now,
                })
                .await?;
        }

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(token.org_id),
                    Some(user.id.to_string()),
                    "org.invitation_accepted",
                    json!({ "invitation_id": token.id, "email": user.email, "role_id": token.role_id }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        self.notifier
            .dispatch_webhook_event(
                token.org_id,
                "org.invitation_accepted",
                json!({ "user_id": user.id, "email": user.email, "role_id": token.role_id }),
            )
            .await;

        Ok(user)
    }
}
