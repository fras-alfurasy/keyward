use crate::domain::error::DomainError;
use crate::domain::ids::{
    AgentDelegationId, OAuthClientRecordId, OrgId, ProjectId, RefreshTokenId, TokenFamilyId,
    UserId,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    Public,
    Confidential,
}

impl ClientType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Confidential => "confidential",
        }
    }
}

impl fmt::Display for ClientType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ClientType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "public" => Ok(Self::Public),
            "confidential" => Ok(Self::Confidential),
            other => Err(DomainError::InvalidRequest(format!(
                "invalid client_type '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    EdDSA,
    ES256,
    RS256,
}

impl SigningAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::ES256 => "ES256",
            Self::RS256 => "RS256",
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningAlgorithm {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "EdDSA" => Ok(Self::EdDSA),
            "ES256" => Ok(Self::ES256),
            "RS256" => Ok(Self::RS256),
            other => Err(DomainError::InvalidRequest(format!(
                "unsupported signing algorithm '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: OAuthClientRecordId,
    pub org_id: OrgId,
    pub project_id: ProjectId,
    pub client_id: String,
    #[serde(skip_serializing)]
    pub client_secret_hash: Option<String>,
    pub name: String,
    pub client_type: ClientType,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub grant_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub is_agent: bool,
    #[serde(default)]
    pub agent_suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_max_ttl_secs: Option<i64>,
    #[serde(default)]
    pub agent_allowed_resources: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl OAuthClient {
    pub fn allows_resource(&self, resource: &str) -> bool {
        if self.agent_allowed_resources.is_empty() {
            return true;
        }
        self.agent_allowed_resources.iter().any(|r| r == resource)
    }

    pub fn is_ai_agent(&self) -> bool {
        self.is_agent
            || self
                .grant_types
                .iter()
                .any(|g| g == "urn:ietf:params:oauth:grant-type:token-exchange")
    }
    pub fn supports_grant(&self, grant_type: &str) -> bool {
        self.grant_types.iter().any(|g| g == grant_type)
    }

    pub fn allows_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|u| u == uri)
    }

    pub fn allows_post_logout_redirect_uri(&self, uri: &str) -> bool {
        self.post_logout_redirect_uris.iter().any(|u| u == uri)
    }

    pub fn validate_scopes(&self, requested: &[String]) -> Result<Vec<String>, DomainError> {
        if requested.is_empty() {
            return Ok(self.allowed_scopes.clone());
        }
        for scope in requested {
            if !self.allowed_scopes.iter().any(|s| s == scope) {
                return Err(DomainError::InvalidScope(format!(
                    "scope '{scope}' is not allowed for client '{}'",
                    self.client_id
                )));
            }
        }
        Ok(requested.to_vec())
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizationCode {
    pub code_hash: String,
    pub client_id: String,
    pub user_id: UserId,
    pub org_id: OrgId,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub nonce: Option<String>,
    pub resource: Option<String>,
    pub auth_time: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RefreshToken {
    pub id: RefreshTokenId,
    pub token_hash: String,
    pub family_id: TokenFamilyId,
    pub client_id: String,
    pub user_id: UserId,
    pub org_id: OrgId,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub replaced_by_id: Option<RefreshTokenId>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SigningKeyRecord {
    pub kid: String,
    pub algorithm: SigningAlgorithm,
    pub public_jwk: serde_json::Value,
    pub private_key_pem: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// Live record of an RFC 8693 AI Agent delegated token issued on behalf of a human principal.
/// Enables real-time delegation chain inspection, user self-service revocation, and instant
/// per-agent kill-switch enforcement during token verification and introspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDelegation {
    pub id: AgentDelegationId,
    pub org_id: OrgId,
    pub user_id: UserId,
    pub agent_client_id: String,
    pub token_jti: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    pub actor_chain: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    pub created_at: DateTime<Utc>,
}
