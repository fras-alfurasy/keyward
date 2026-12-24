use crate::domain::ids::{LdapDirectoryId, OrgId, SamlIdpId, SamlKeyId, SamlSpId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapDirectory {
    pub id: LdapDirectoryId,
    pub org_id: OrgId,
    pub name: String,
    pub slug: String,
    pub server_url: String,
    pub start_tls: bool,
    pub bind_dn: String,
    #[serde(skip_serializing)]
    pub bind_password: String,
    pub base_dn: String,
    pub user_filter: String,
    pub group_filter: Option<String>,
    pub email_attr: String,
    pub username_attr: String,
    pub display_name_attr: String,
    pub group_name_attr: String,
    pub group_member_attr: String,
    pub sync_interval_secs: i32,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlSigningKey {
    pub id: SamlKeyId,
    pub kid: String,
    pub cert_pem: String,
    #[serde(skip_serializing)]
    pub private_key_pem: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
}

impl SamlSigningKey {
    /// Returns raw Base64 body of the X.509 certificate without PEM headers/newlines for XML `<ds:X509Certificate>`.
    pub fn cert_base64_body(&self) -> String {
        self.cert_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlServiceProvider {
    pub id: SamlSpId,
    pub org_id: OrgId,
    pub name: String,
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub name_id_format: String,
    pub sign_assertions: bool,
    pub attribute_mapping: HashMap<String, String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlIdentityProvider {
    pub id: SamlIdpId,
    pub org_id: OrgId,
    pub name: String,
    pub slug: String,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: Option<String>,
    pub x509_cert_pem: String,
    pub auto_create_user: bool,
    pub auto_link_verified_email: bool,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicSamlIdp {
    pub id: SamlIdpId,
    pub name: String,
    pub slug: String,
    pub entity_id: String,
}

impl From<&SamlIdentityProvider> for PublicSamlIdp {
    fn from(p: &SamlIdentityProvider) -> Self {
        Self {
            id: p.id,
            name: p.name.clone(),
            slug: p.slug.clone(),
            entity_id: p.entity_id.clone(),
        }
    }
}
