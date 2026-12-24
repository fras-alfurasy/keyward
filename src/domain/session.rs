use crate::domain::error::DomainError;
use crate::domain::ids::{FlowId, OrgId, SessionId, UserId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub id: SessionId,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub user_id: UserId,
    pub org_id: OrgId,
    #[serde(skip_serializing)]
    pub csrf_token: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowStep {
    Password,
    Passkey,
    Totp,
    Consent,
    Complete,
}

impl FlowStep {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::Consent => "consent",
            Self::Complete => "complete",
        }
    }
}

impl fmt::Display for FlowStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FlowStep {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "password" => Ok(Self::Password),
            "passkey" => Ok(Self::Passkey),
            "totp" => Ok(Self::Totp),
            "consent" => Ok(Self::Consent),
            "complete" => Ok(Self::Complete),
            other => Err(DomainError::InvalidRequest(format!(
                "invalid auth flow step '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthFlowRecord {
    pub id: FlowId,
    pub org_id: OrgId,
    pub user_id: Option<UserId>,
    pub current_step: FlowStep,
    pub oauth_params_json: Option<serde_json::Value>,
    pub state_json: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
