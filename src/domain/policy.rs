use crate::domain::error::DomainError;
use crate::domain::ids::{OrgDomainId, OrgId, PatId, UserId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgPolicy {
    pub org_id: OrgId,
    pub min_password_length: i32,
    pub require_uppercase: bool,
    pub require_lowercase: bool,
    pub require_number: bool,
    pub require_symbol: bool,
    /// Number of consecutive failed password attempts before account lockout (0 = disabled).
    pub lockout_max_attempts: i32,
    /// Duration of automatic account lockout in seconds.
    pub lockout_duration_secs: i32,
    /// Require MFA (TOTP or Passkey) for users in this organization.
    pub require_mfa: bool,
    /// Allow public self-registration in this organization.
    pub allow_self_signup: bool,
    /// Require verified email before allowing password login.
    pub require_email_verification: bool,
    pub brand_title: Option<String>,
    pub brand_logo_url: Option<String>,
    pub brand_primary_color: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgBranding {
    pub brand_title: Option<String>,
    pub brand_logo_url: Option<String>,
    pub brand_primary_color: Option<String>,
}

impl OrgPolicy {
    pub fn default_for_org(org_id: OrgId) -> Self {
        Self {
            org_id,
            min_password_length: 8,
            require_uppercase: false,
            require_lowercase: false,
            require_number: false,
            require_symbol: false,
            lockout_max_attempts: 0,
            lockout_duration_secs: 900,
            require_mfa: false,
            allow_self_signup: true,
            require_email_verification: false,
            brand_title: None,
            brand_logo_url: None,
            brand_primary_color: None,
            updated_at: Utc::now(),
        }
    }

    pub fn branding(&self) -> OrgBranding {
        OrgBranding {
            brand_title: self.brand_title.clone(),
            brand_logo_url: self.brand_logo_url.clone(),
            brand_primary_color: self.brand_primary_color.clone(),
        }
    }

    pub fn validate_password(&self, password: &str) -> Result<(), DomainError> {
        let min_len = self.min_password_length.max(8) as usize;
        if password.chars().count() < min_len {
            return Err(DomainError::InvalidRequest(format!(
                "password must be at least {min_len} characters"
            )));
        }
        if self.require_uppercase && !password.chars().any(|c| c.is_ascii_uppercase()) {
            return Err(DomainError::InvalidRequest(
                "password must contain at least one uppercase letter".to_string(),
            ));
        }
        if self.require_lowercase && !password.chars().any(|c| c.is_ascii_lowercase()) {
            return Err(DomainError::InvalidRequest(
                "password must contain at least one lowercase letter".to_string(),
            ));
        }
        if self.require_number && !password.chars().any(|c| c.is_ascii_digit()) {
            return Err(DomainError::InvalidRequest(
                "password must contain at least one number".to_string(),
            ));
        }
        if self.require_symbol
            && !password
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace())
        {
            return Err(DomainError::InvalidRequest(
                "password must contain at least one symbol".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgDomain {
    pub id: OrgDomainId,
    pub org_id: OrgId,
    pub domain: String,
    pub verification_token: String,
    pub verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonalAccessToken {
    pub id: PatId,
    pub org_id: OrgId,
    pub user_id: UserId,
    pub name: String,
    pub token_prefix: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}
