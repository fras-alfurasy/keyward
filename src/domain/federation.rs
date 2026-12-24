use crate::domain::error::DomainError;
use crate::domain::ids::{DeviceCodeId, ExternalIdentityId, IdpId, OrgId, ScimTokenId, UserId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderType {
    Google,
    Github,
    Microsoft,
    Okta,
    GenericOidc,
}

impl ProviderType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Github => "github",
            Self::Microsoft => "microsoft",
            Self::Okta => "okta",
            Self::GenericOidc => "generic_oidc",
        }
    }

    /// Built-in OAuth/OIDC endpoint presets so admins only need client_id + client_secret for social providers.
    pub fn default_endpoints(&self) -> Option<(&'static str, &'static str, &'static str, Vec<String>)> {
        match self {
            Self::Google => Some((
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                "https://openidconnect.googleapis.com/v1/userinfo",
                vec!["openid".into(), "email".into(), "profile".into()],
            )),
            Self::Github => Some((
                "https://github.com/login/oauth/authorize",
                "https://github.com/login/oauth/access_token",
                "https://api.github.com/user",
                vec!["read:user".into(), "user:email".into()],
            )),
            Self::Microsoft => Some((
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                "https://graph.microsoft.com/oidc/userinfo",
                vec!["openid".into(), "email".into(), "profile".into()],
            )),
            Self::Okta | Self::GenericOidc => None,
        }
    }
}

impl fmt::Display for ProviderType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "google" => Ok(Self::Google),
            "github" => Ok(Self::Github),
            "microsoft" => Ok(Self::Microsoft),
            "okta" => Ok(Self::Okta),
            "generic_oidc" => Ok(Self::GenericOidc),
            other => Err(DomainError::InvalidRequest(format!(
                "invalid identity provider type '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityProvider {
    pub id: IdpId,
    pub org_id: OrgId,
    pub name: String,
    pub slug: String,
    pub provider_type: ProviderType,
    pub client_id: String,
    #[serde(skip_serializing)]
    pub client_secret: String,
    pub issuer_url: Option<String>,
    pub authorization_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub scopes: Vec<String>,
    /// JIT provision a new local user when no external identity link exists.
    pub auto_create_user: bool,
    /// Automatically link to an existing local user with matching email ONLY when the IdP asserts `email_verified = true`.
    pub auto_link_verified_email: bool,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Public summary safe to expose on `/login` before authentication.
#[derive(Debug, Clone, Serialize)]
pub struct PublicIdentityProvider {
    pub id: IdpId,
    pub name: String,
    pub slug: String,
    pub provider_type: ProviderType,
}

impl From<&IdentityProvider> for PublicIdentityProvider {
    fn from(p: &IdentityProvider) -> Self {
        Self {
            id: p.id,
            name: p.name.clone(),
            slug: p.slug.clone(),
            provider_type: p.provider_type,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalIdentity {
    pub id: ExternalIdentityId,
    pub org_id: OrgId,
    pub user_id: UserId,
    pub provider_id: IdpId,
    pub provider_subject: String,
    pub provider_email: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SsoAuthState {
    pub state_hash: String,
    pub org_id: OrgId,
    pub provider_id: IdpId,
    pub pkce_verifier: String,
    pub nonce: String,
    pub redirect_after: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCodeStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
}

impl DeviceCodeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Consumed => "consumed",
        }
    }
}

impl FromStr for DeviceCodeStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            "consumed" => Ok(Self::Consumed),
            other => Err(DomainError::InvalidRequest(format!(
                "invalid device code status '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeviceCodeRecord {
    pub id: DeviceCodeId,
    pub device_code_hash: String,
    pub user_code: String,
    pub client_id: String,
    pub org_id: OrgId,
    pub scope: String,
    pub status: DeviceCodeStatus,
    pub user_id: Option<UserId>,
    pub interval_secs: i32,
    pub last_polled_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimToken {
    pub id: ScimTokenId,
    pub org_id: OrgId,
    pub name: String,
    pub token_prefix: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}
