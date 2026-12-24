use crate::domain::error::DomainError;
use crate::domain::ids::{BackupCodeId, OrgId, PasskeyRecordId, UserId, WebAuthnChallengeId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub org_id: OrgId,
    pub email: String,
    pub username: String,
    pub display_name: Option<String>,
    pub email_verified: bool,
    pub active: bool,
    #[serde(default)]
    pub failed_login_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UserCredential {
    pub user_id: UserId,
    pub password_hash: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPasskey {
    pub id: PasskeyRecordId,
    pub user_id: UserId,
    pub org_id: OrgId,
    pub credential_id: String,
    pub name: Option<String>,
    #[serde(skip_serializing)]
    pub passkey_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebAuthnFlowType {
    Registration,
    Authentication,
}

impl WebAuthnFlowType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Registration => "registration",
            Self::Authentication => "authentication",
        }
    }
}

impl FromStr for WebAuthnFlowType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "registration" => Ok(Self::Registration),
            "authentication" => Ok(Self::Authentication),
            other => Err(DomainError::InvalidRequest(format!(
                "invalid webauthn flow_type '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WebAuthnChallenge {
    pub id: WebAuthnChallengeId,
    pub org_id: OrgId,
    pub user_id: Option<UserId>,
    pub flow_type: WebAuthnFlowType,
    pub state_json: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UserTotp {
    pub user_id: UserId,
    pub org_id: OrgId,
    pub secret_base32: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub verified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct UserBackupCode {
    pub id: BackupCodeId,
    pub user_id: UserId,
    pub code_hash: String,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}
