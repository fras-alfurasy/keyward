use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::auth::{AuthService, LoginContext, LoginOutput};
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, PasskeyRecordId, UserId, WebAuthnChallengeId};
use crate::domain::user::{UserPasskey, WebAuthnChallenge, WebAuthnFlowType};
use crate::storage::Storage;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;
use url::Url;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn,
    WebauthnBuilder,
};

#[derive(Clone)]
pub struct PasskeyService {
    config: Arc<AppConfig>,
    storage: Storage,
    auth: AuthService,
    audit: AuditService,
}

#[derive(Debug, Clone, Serialize)]
pub struct PasskeyRegistrationStart {
    pub challenge_id: WebAuthnChallengeId,
    pub rp_id: String,
    pub public_key: CreationChallengeResponse,
}

#[derive(Debug, Clone, Serialize)]
pub struct PasskeyAuthenticationStart {
    pub challenge_id: WebAuthnChallengeId,
    pub rp_id: String,
    pub public_key: RequestChallengeResponse,
}

impl PasskeyService {
    pub fn new(
        config: Arc<AppConfig>,
        storage: Storage,
        auth: AuthService,
        audit: AuditService,
    ) -> Self {
        Self {
            config,
            storage,
            auth,
            audit,
        }
    }

    /// Build a WebAuthn relying-party instance scoped to the organization and issuer RP ID.
    fn build_webauthn(&self, org_name: &str) -> Result<(Webauthn, String), DomainError> {
        let (rp_id, rp_origin) = resolve_rp_id_and_origin(&self.config.issuer_url)?;
        let rp_name = format!("Keyward ({org_name})");
        let webauthn = WebauthnBuilder::new(&rp_id, &rp_origin)
            .map_err(|e| DomainError::Internal(format!("invalid WebAuthn RP config: {e}")))?
            .rp_name(&rp_name)
            .build()
            .map_err(|e| DomainError::Internal(format!("failed to build WebAuthn engine: {e}")))?;
        Ok((webauthn, rp_id))
    }

    pub async fn start_registration(
        &self,
        user_id: UserId,
        org_id: OrgId,
    ) -> Result<PasskeyRegistrationStart, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_id(org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_id}' not found")))?;
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;

        let (webauthn, rp_id) = self.build_webauthn(&org.name)?;

        let existing = self.storage.passkeys.list_user_passkeys(user_id).await?;
        let exclude_credentials: Vec<CredentialID> = existing
            .iter()
            .filter_map(|p| serde_json::from_value::<Passkey>(p.passkey_json.clone()).ok())
            .map(|pk| pk.cred_id().clone())
            .collect();

        let display_name = user.display_name.as_deref().unwrap_or(&user.username);
        let (ccr, reg_state) = webauthn
            .start_passkey_registration(
                user.id.as_uuid(),
                &user.username,
                display_name,
                if exclude_credentials.is_empty() {
                    None
                } else {
                    Some(exclude_credentials)
                },
            )
            .map_err(|e| DomainError::Crypto(format!("passkey registration start failed: {e}")))?;

        let now = Utc::now();
        let challenge = WebAuthnChallenge {
            id: WebAuthnChallengeId::new(),
            org_id,
            user_id: Some(user_id),
            flow_type: WebAuthnFlowType::Registration,
            state_json: serde_json::to_value(&reg_state)
                .map_err(|e| DomainError::Internal(e.to_string()))?,
            expires_at: now + Duration::minutes(5),
            used_at: None,
            created_at: now,
        };
        self.storage.passkeys.create_challenge(&challenge).await?;

        Ok(PasskeyRegistrationStart {
            challenge_id: challenge.id,
            rp_id,
            public_key: ccr,
        })
    }

    pub async fn finish_registration(
        &self,
        user_id: UserId,
        org_id: OrgId,
        challenge_id: WebAuthnChallengeId,
        name: Option<String>,
        credential: RegisterPublicKeyCredential,
        ctx: LoginContext,
    ) -> Result<UserPasskey, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_id(org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_id}' not found")))?;

        let challenge = self
            .storage
            .passkeys
            .get_challenge(challenge_id)
            .await?
            .ok_or_else(|| DomainError::InvalidRequest("invalid challenge_id".to_string()))?;

        let now = Utc::now();
        if challenge.flow_type != WebAuthnFlowType::Registration
            || challenge.org_id != org_id
            || challenge.user_id != Some(user_id)
        {
            return Err(DomainError::AccessDenied(
                "challenge does not match user or organization".to_string(),
            ));
        }
        if challenge.used_at.is_some() || challenge.expires_at <= now {
            return Err(DomainError::InvalidGrant(
                "webauthn registration challenge expired or already used".to_string(),
            ));
        }

        if !self
            .storage
            .passkeys
            .mark_challenge_used(challenge.id, now)
            .await?
        {
            return Err(DomainError::InvalidGrant(
                "webauthn registration challenge already used".to_string(),
            ));
        }

        let reg_state: PasskeyRegistration = serde_json::from_value(challenge.state_json)
            .map_err(|e| DomainError::Internal(format!("corrupt registration state: {e}")))?;

        let (webauthn, _) = self.build_webauthn(&org.name)?;
        let passkey = webauthn
            .finish_passkey_registration(&credential, &reg_state)
            .map_err(|e| {
                DomainError::InvalidRequest(format!("passkey registration failed: {e}"))
            })?;

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(passkey.cred_id().as_ref());
        let record = UserPasskey {
            id: PasskeyRecordId::new(),
            user_id,
            org_id,
            credential_id: cred_id_b64.clone(),
            name,
            passkey_json: serde_json::to_value(&passkey)
                .map_err(|e| DomainError::Internal(e.to_string()))?,
            created_at: now,
            last_used_at: None,
        };

        self.storage.passkeys.create_passkey(&record).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org_id),
                    Some(user_id.to_string()),
                    "passkey.added",
                    json!({
                        "passkey_id": record.id,
                        "credential_id": cred_id_b64,
                        "name": record.name,
                    }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(record)
    }

    pub async fn start_authentication(
        &self,
        org_id: Option<OrgId>,
        org_slug: Option<&str>,
        identifier: &str,
    ) -> Result<PasskeyAuthenticationStart, DomainError> {
        let org = match (org_id, org_slug) {
            (Some(id), _) => self.storage.orgs.get_by_id(id).await?,
            (None, Some(slug)) => self.storage.orgs.get_by_slug(slug).await?,
            (None, None) => {
                return Err(DomainError::InvalidRequest(
                    "either org_id or org_slug is required".to_string(),
                ))
            }
        }
        .ok_or_else(|| DomainError::NotFound("organization not found".to_string()))?;

        let user = if identifier.contains('@') {
            self.storage.users.get_by_email(org.id, identifier).await?
        } else {
            self.storage
                .users
                .get_by_username(org.id, identifier)
                .await?
        }
        .ok_or_else(|| DomainError::Unauthorized("no passkeys found for user".to_string()))?;

        if !user.active {
            return Err(DomainError::Unauthorized(
                "user account is inactive".to_string(),
            ));
        }

        let stored = self.storage.passkeys.list_user_passkeys(user.id).await?;
        let passkeys: Vec<Passkey> = stored
            .iter()
            .map(|p| {
                serde_json::from_value::<Passkey>(p.passkey_json.clone())
                    .map_err(|e| DomainError::Storage(format!("invalid stored passkey: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;

        if passkeys.is_empty() {
            return Err(DomainError::Unauthorized(
                "user has no registered passkeys".to_string(),
            ));
        }

        let (webauthn, rp_id) = self.build_webauthn(&org.name)?;
        let (rcr, auth_state) = webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|e| DomainError::Crypto(format!("passkey auth start failed: {e}")))?;

        let now = Utc::now();
        let challenge = WebAuthnChallenge {
            id: WebAuthnChallengeId::new(),
            org_id: org.id,
            user_id: Some(user.id),
            flow_type: WebAuthnFlowType::Authentication,
            state_json: serde_json::to_value(&auth_state)
                .map_err(|e| DomainError::Internal(e.to_string()))?,
            expires_at: now + Duration::minutes(5),
            used_at: None,
            created_at: now,
        };
        self.storage.passkeys.create_challenge(&challenge).await?;

        Ok(PasskeyAuthenticationStart {
            challenge_id: challenge.id,
            rp_id,
            public_key: rcr,
        })
    }

    pub async fn finish_authentication(
        &self,
        challenge_id: WebAuthnChallengeId,
        credential: PublicKeyCredential,
        ctx: LoginContext,
    ) -> Result<LoginOutput, DomainError> {
        let challenge = self
            .storage
            .passkeys
            .get_challenge(challenge_id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid challenge_id".to_string()))?;

        let now = Utc::now();
        if challenge.flow_type != WebAuthnFlowType::Authentication {
            return Err(DomainError::InvalidRequest(
                "challenge is not an authentication challenge".to_string(),
            ));
        }
        if challenge.used_at.is_some() || challenge.expires_at <= now {
            return Err(DomainError::Unauthorized(
                "webauthn authentication challenge expired or already used".to_string(),
            ));
        }

        if !self
            .storage
            .passkeys
            .mark_challenge_used(challenge.id, now)
            .await?
        {
            return Err(DomainError::Unauthorized(
                "webauthn authentication challenge already used".to_string(),
            ));
        }

        let org = self
            .storage
            .orgs
            .get_by_id(challenge.org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("organization not found".to_string()))?;
        let user_id = challenge
            .user_id
            .ok_or_else(|| DomainError::Unauthorized("challenge missing user binding".to_string()))?;
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("user not found".to_string()))?;

        if !user.active {
            return Err(DomainError::Unauthorized(
                "user account is inactive".to_string(),
            ));
        }

        let auth_state: PasskeyAuthentication = serde_json::from_value(challenge.state_json)
            .map_err(|e| DomainError::Internal(format!("corrupt authentication state: {e}")))?;

        let (webauthn, _) = self.build_webauthn(&org.name)?;
        let auth_result = match webauthn.finish_passkey_authentication(&credential, &auth_state) {
            Ok(res) => res,
            Err(err) => {
                self.audit
                    .record(
                        AuditLogEntry::new(
                            Some(org.id),
                            Some(user.id.to_string()),
                            "auth.login_failed",
                            json!({ "method": "passkey", "reason": err.to_string() }),
                        )
                        .with_request_context(ctx.ip_address, ctx.user_agent),
                    )
                    .await;
                return Err(DomainError::Unauthorized(
                    "passkey verification failed".to_string(),
                ));
            }
        };

        // Update matching passkey counter & last_used_at
        let stored = self.storage.passkeys.list_user_passkeys(user.id).await?;
        for record in stored {
            if let Ok(mut pk) = serde_json::from_value::<Passkey>(record.passkey_json.clone()) {
                if pk.cred_id() == auth_result.cred_id() {
                    pk.update_credential(&auth_result);
                    let updated_json = serde_json::to_value(&pk)
                        .map_err(|e| DomainError::Internal(e.to_string()))?;
                    self.storage
                        .passkeys
                        .update_passkey_state(record.id, &updated_json, now)
                        .await?;
                    break;
                }
            }
        }

        self.auth
            .create_session_for_user(user, "passkey", ctx)
            .await
    }

    pub async fn list_user_passkeys(&self, user_id: UserId) -> Result<Vec<UserPasskey>, DomainError> {
        self.storage.passkeys.list_user_passkeys(user_id).await
    }

    pub async fn delete_passkey(
        &self,
        user_id: UserId,
        org_id: OrgId,
        passkey_id: PasskeyRecordId,
        ctx: LoginContext,
    ) -> Result<(), DomainError> {
        let deleted = self
            .storage
            .passkeys
            .delete_passkey(passkey_id, user_id)
            .await?;
        if !deleted {
            return Err(DomainError::NotFound(format!(
                "passkey '{passkey_id}' not found"
            )));
        }
        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org_id),
                    Some(user_id.to_string()),
                    "passkey.deleted",
                    json!({ "passkey_id": passkey_id }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;
        Ok(())
    }
}

fn resolve_rp_id_and_origin(issuer: &Url) -> Result<(String, Url), DomainError> {
    let host = issuer.host_str().unwrap_or("localhost");
    if host == "127.0.0.1" || host == "::1" || host == "[::1]" {
        let mut origin = issuer.clone();
        origin
            .set_host(Some("localhost"))
            .map_err(|e| DomainError::Internal(format!("failed to normalize localhost origin: {e}")))?;
        origin.set_path("");
        origin.set_query(None);
        return Ok(("localhost".to_string(), origin));
    }

    let mut origin = issuer.clone();
    origin.set_path("");
    origin.set_query(None);
    Ok((host.to_string(), origin))
}
