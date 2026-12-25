use crate::domain::oauth::ClientType;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub organizations: Vec<OrgSpec>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgSpec {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub policy: Option<OrgPolicySpec>,
    #[serde(default)]
    pub groups: Vec<GroupSpec>,
    #[serde(default)]
    pub projects: Vec<ProjectSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrgPolicySpec {
    #[serde(default)]
    pub min_password_length: Option<i32>,
    #[serde(default)]
    pub require_uppercase: Option<bool>,
    #[serde(default)]
    pub require_lowercase: Option<bool>,
    #[serde(default)]
    pub require_number: Option<bool>,
    #[serde(default)]
    pub require_symbol: Option<bool>,
    #[serde(default)]
    pub lockout_max_attempts: Option<i32>,
    #[serde(default)]
    pub lockout_duration_secs: Option<i32>,
    #[serde(default)]
    pub require_mfa: Option<bool>,
    #[serde(default)]
    pub allow_self_signup: Option<bool>,
    #[serde(default)]
    pub require_email_verification: Option<bool>,
    #[serde(default)]
    pub brand_title: Option<String>,
    #[serde(default)]
    pub brand_logo_url: Option<String>,
    #[serde(default)]
    pub brand_primary_color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSpec {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub permissions: Vec<PermissionSpec>,
    #[serde(default)]
    pub roles: Vec<RoleSpec>,
    #[serde(default)]
    pub clients: Vec<ClientSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSpec {
    pub client_id: String,
    pub name: String,
    pub client_type: ClientType,
    /// Optional plaintext secret (prefer `client_secret_env` in Git repositories).
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Optional environment variable name containing the confidential client secret.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default = "default_scopes")]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_grants")]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub public_key_pem: Option<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub is_agent: bool,
    #[serde(default)]
    pub agent_max_ttl_secs: Option<i64>,
    #[serde(default)]
    pub agent_allowed_resources: Vec<String>,
}

fn default_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ]
}

fn default_grants() -> Vec<String> {
    vec![
        "authorization_code".to_string(),
        "refresh_token".to_string(),
    ]
}

impl ClientSpec {
    pub fn resolve_secret(&self) -> Result<Option<String>> {
        if let Some(env_name) = &self.client_secret_env {
            let val = std::env::var(env_name).with_context(|| {
                format!(
                    "client '{}' references missing environment variable '{}'",
                    self.client_id, env_name
                )
            })?;
            return Ok(Some(val));
        }
        Ok(self.client_secret.clone())
    }
}

impl IdentityConfig {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read identity file '{}'", path.display()))?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let cfg: Self = match ext.as_str() {
            "toml" => toml::from_str(&raw)
                .with_context(|| format!("failed to parse TOML identity file '{}'", path.display()))?,
            "yaml" | "yml" => serde_yaml::from_str(&raw)
                .with_context(|| format!("failed to parse YAML identity file '{}'", path.display()))?,
            other => {
                // Fallback: try YAML first (superset of JSON), then TOML
                serde_yaml::from_str(&raw)
                    .or_else(|_| toml::from_str(&raw))
                    .with_context(|| {
                        format!(
                            "failed to parse identity file '{}' (unknown extension '{other}')",
                            path.display()
                        )
                    })?
            }
        };

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported identity config version {}; expected 1", self.version);
        }

        let mut org_slugs = HashSet::new();
        let mut client_ids = HashSet::new();

        for org in &self.organizations {
            let slug = org.slug.trim().to_ascii_lowercase();
            if slug.is_empty() || org.name.trim().is_empty() {
                bail!("organization slug and name must be non-empty");
            }
            if !org_slugs.insert(slug.clone()) {
                bail!("duplicate organization slug '{slug}' in config");
            }

            let mut project_slugs = HashSet::new();
            for proj in &org.projects {
                let pslug = proj.slug.trim().to_ascii_lowercase();
                if pslug.is_empty() || proj.name.trim().is_empty() {
                    bail!("project slug and name must be non-empty in org '{slug}'");
                }
                if !project_slugs.insert(pslug.clone()) {
                    bail!("duplicate project slug '{pslug}' in org '{slug}'");
                }

                let mut role_names = HashSet::new();
                for role in &proj.roles {
                    let rname = role.name.trim().to_string();
                    if rname.is_empty() {
                        bail!("role name must be non-empty in project '{slug}/{pslug}'");
                    }
                    if !role_names.insert(rname.clone()) {
                        bail!("duplicate role '{rname}' in project '{slug}/{pslug}'");
                    }
                }

                for client in &proj.clients {
                    let cid = client.client_id.trim().to_string();
                    if cid.is_empty() || client.name.trim().is_empty() {
                        bail!("client_id and name must be non-empty in project '{slug}/{pslug}'");
                    }
                    if !client_ids.insert(cid.clone()) {
                        bail!("duplicate client_id '{cid}' across identity config");
                    }
                    if client.client_type == ClientType::Public
                        && (client.client_secret.is_some() || client.client_secret_env.is_some())
                    {
                        bail!("public client '{cid}' cannot specify client_secret");
                    }
                }
            }
        }

        Ok(())
    }
}
