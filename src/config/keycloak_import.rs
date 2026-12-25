//! Keycloak Realm JSON -> Keyward Declarative GitOps YAML Importer.
//!
//! Reads a standard Keycloak realm export (`realm-export.json`) and converts it
//! into a validated [`IdentityConfig`] YAML specification plus a human-readable
//! migration report detailing any skipped system clients, wildcard redirect URI
//! cleanups, or environment variables required for confidential client secrets.

use crate::config::gitops::{
    ClientSpec, GroupSpec, IdentityConfig, OrgPolicySpec, OrgSpec, ProjectSpec, RoleSpec,
};
use crate::domain::oauth::ClientType;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

const KEYCLOAK_SYSTEM_CLIENTS: &[&str] = &[
    "account",
    "account-console",
    "admin-cli",
    "broker",
    "realm-management",
    "security-admin-console",
];

#[derive(Debug, Clone, Default)]
pub struct KeycloakImportOptions {
    pub org_slug_override: Option<String>,
    pub project_slug: String,
    pub include_system_clients: bool,
    pub include_secrets: bool,
}

#[derive(Debug, Clone)]
pub struct KeycloakImportOutcome {
    pub config: IdentityConfig,
    pub imported_clients: usize,
    pub imported_roles: usize,
    pub imported_groups: usize,
    pub detected_users: usize,
    pub secret_env_vars: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeycloakRealmExport {
    realm: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    registration_allowed: Option<bool>,
    #[serde(default)]
    verify_email: Option<bool>,
    #[serde(default)]
    brute_force_protected: Option<bool>,
    #[serde(default)]
    failure_factor: Option<i32>,
    #[serde(default)]
    wait_increment_seconds: Option<i32>,
    #[serde(default)]
    password_policy: Option<String>,
    #[serde(default)]
    roles: Option<KeycloakRolesSection>,
    #[serde(default)]
    groups: Vec<KeycloakGroup>,
    #[serde(default)]
    clients: Vec<KeycloakClient>,
    #[serde(default)]
    users: Vec<serde_json::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeycloakRolesSection {
    #[serde(default)]
    realm: Vec<KeycloakRole>,
    #[serde(default)]
    client: BTreeMap<String, Vec<KeycloakRole>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeycloakRole {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeycloakGroup {
    name: String,
    #[serde(default)]
    sub_groups: Vec<KeycloakGroup>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeycloakClient {
    client_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    public_client: bool,
    #[serde(default)]
    bearer_only: bool,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default = "default_true")]
    standard_flow_enabled: bool,
    #[serde(default)]
    service_accounts_enabled: bool,
    #[serde(default)]
    direct_access_grants_enabled: bool,
    #[serde(default)]
    default_client_scopes: Vec<String>,
    #[serde(default)]
    optional_client_scopes: Vec<String>,
    #[serde(default)]
    attributes: HashMap<String, String>,
}

fn default_true() -> bool {
    true
}

pub fn import_keycloak_realm_file(
    path: &Path,
    opts: &KeycloakImportOptions,
) -> Result<KeycloakImportOutcome> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read Keycloak realm export '{}'", path.display()))?;
    import_keycloak_realm_str(&raw, opts)
}

pub fn import_keycloak_realm_str(
    json_str: &str,
    opts: &KeycloakImportOptions,
) -> Result<KeycloakImportOutcome> {
    let realm: KeycloakRealmExport =
        serde_json::from_str(json_str).context("failed to parse Keycloak realm JSON")?;

    let raw_slug = opts
        .org_slug_override
        .as_deref()
        .unwrap_or(&realm.realm);
    let org_slug = sanitize_slug(raw_slug);
    if org_slug.is_empty() {
        bail!("Keycloak realm name '{}' produced an empty organization slug", realm.realm);
    }

    let org_name = realm
        .display_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| realm.realm.clone());

    let project_slug = if opts.project_slug.trim().is_empty() {
        "default".to_string()
    } else {
        sanitize_slug(&opts.project_slug)
    };

    let mut warnings = Vec::new();
    let mut secret_env_vars = Vec::new();

    // 1. Map Password & Lockout Policy
    let mut policy = parse_keycloak_password_policy(realm.password_policy.as_deref());
    if let Some(reg) = realm.registration_allowed {
        policy.allow_self_signup = Some(reg);
    }
    if let Some(verify) = realm.verify_email {
        policy.require_email_verification = Some(verify);
    }
    if realm.brute_force_protected.unwrap_or(false) {
        policy.lockout_max_attempts = Some(realm.failure_factor.unwrap_or(5).max(1));
        policy.lockout_duration_secs = Some(realm.wait_increment_seconds.unwrap_or(300).max(30));
    }

    // 2. Flatten nested Keycloak groups
    let mut groups = Vec::new();
    let mut seen_groups = HashSet::new();
    for g in &realm.groups {
        flatten_group(g, None, &mut groups, &mut seen_groups);
    }

    // 3. Collect realm roles & non-system client roles
    let mut roles = Vec::new();
    let mut seen_roles = HashSet::new();
    if let Some(role_sec) = &realm.roles {
        for r in &role_sec.realm {
            if is_default_keycloak_role(&r.name, &realm.realm) {
                continue;
            }
            if seen_roles.insert(r.name.clone()) {
                roles.push(RoleSpec {
                    name: r.name.clone(),
                    description: clean_keycloak_description(r.description.as_deref()),
                    permissions: Vec::new(),
                });
            }
        }
        for (client_id, client_roles) in &role_sec.client {
            if !opts.include_system_clients && is_system_client(client_id) {
                continue;
            }
            for r in client_roles {
                let scoped_name = if seen_roles.contains(&r.name) {
                    format!("{client_id}:{}", r.name)
                } else {
                    r.name.clone()
                };
                if seen_roles.insert(scoped_name.clone()) {
                    roles.push(RoleSpec {
                        name: scoped_name,
                        description: clean_keycloak_description(r.description.as_deref()),
                        permissions: Vec::new(),
                    });
                }
            }
        }
    }

    // 4. Convert OIDC clients
    let mut clients = Vec::new();
    let mut seen_clients = HashSet::new();
    for kc in &realm.clients {
        if !kc.enabled {
            warnings.push(format!("Skipped disabled client '{}'", kc.client_id));
            continue;
        }
        if !opts.include_system_clients && is_system_client(&kc.client_id) {
            continue;
        }
        if let Some(proto) = kc.protocol.as_deref() {
            if proto != "openid-connect" {
                warnings.push(format!(
                    "Client '{}' uses protocol '{}' (configure via SAML 2.0 Admin API instead of OAuth 2.1 clients)",
                    kc.client_id, proto
                ));
                continue;
            }
        }
        if kc.bearer_only {
            warnings.push(format!(
                "Skipped bearer-only resource server '{}'; resource servers verify Keyward JWKS directly",
                kc.client_id
            ));
            continue;
        }
        if !seen_clients.insert(kc.client_id.clone()) {
            continue;
        }

        let client_type = if kc.public_client {
            ClientType::Public
        } else {
            ClientType::Confidential
        };

        let (client_secret, client_secret_env) = match client_type {
            ClientType::Public => (None, None),
            ClientType::Confidential => {
                if opts.include_secrets {
                    (kc.secret.clone(), None)
                } else {
                    let env_name = format!(
                        "KEYWARD_SECRET_{}",
                        sanitize_env_var(&kc.client_id)
                    );
                    secret_env_vars.push(env_name.clone());
                    (None, Some(env_name))
                }
            }
        };

        let mut redirect_uris = Vec::new();
        for uri in &kc.redirect_uris {
            let trimmed = uri.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('*') {
                warnings.push(format!(
                    "Client '{}': OAuth 2.1 forbids wildcard redirect URI '{}' — replace with exact callback URL(s)",
                    kc.client_id, trimmed
                ));
                continue;
            }
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                redirect_uris.push(trimmed.to_string());
            }
        }

        let mut grant_types = Vec::new();
        if kc.standard_flow_enabled {
            grant_types.push("authorization_code".to_string());
            grant_types.push("refresh_token".to_string());
        }
        if kc.service_accounts_enabled && client_type == ClientType::Confidential {
            grant_types.push("client_credentials".to_string());
        }
        if kc.direct_access_grants_enabled {
            warnings.push(format!(
                "Client '{}': ROPC (directAccessGrantsEnabled) is removed in OAuth 2.1 — use authorization_code + PKCE or /api/v1/flows",
                kc.client_id
            ));
        }
        if grant_types.is_empty() {
            grant_types.push("authorization_code".to_string());
            grant_types.push("refresh_token".to_string());
        }

        let mut allowed_scopes: Vec<String> = vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ];
        for s in kc
            .default_client_scopes
            .iter()
            .chain(kc.optional_client_scopes.iter())
        {
            let clean = s.trim();
            if matches!(
                clean,
                "openid" | "profile" | "email" | "offline_access" | "roles" | "web-origins" | "acr"
            ) {
                if clean == "offline_access" && !allowed_scopes.iter().any(|x| x == "offline_access")
                {
                    allowed_scopes.push("offline_access".to_string());
                }
                continue;
            }
            if !clean.is_empty() && !allowed_scopes.iter().any(|x| x == clean) {
                allowed_scopes.push(clean.to_string());
            }
        }

        let post_logout_redirect_uris: Vec<String> = kc
            .attributes
            .get("post.logout.redirect.uris")
            .map(|raw| {
                raw.split("##")
                    .map(str::trim)
                    .filter(|u| !u.is_empty() && !u.contains('*') && (u.starts_with("http://") || u.starts_with("https://")))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let backchannel_logout_uri = kc
            .attributes
            .get("backchannel.logout.url")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let display_name = kc
            .name
            .clone()
            .filter(|s| !s.trim().is_empty() && !s.starts_with("${"))
            .unwrap_or_else(|| kc.client_id.clone());

        clients.push(ClientSpec {
            client_id: kc.client_id.clone(),
            name: display_name,
            client_type,
            client_secret,
            client_secret_env,
            redirect_uris,
            allowed_scopes,
            grant_types,
            public_key_pem: None,
            post_logout_redirect_uris,
            backchannel_logout_uri,
            is_agent: false,
            agent_max_ttl_secs: None,
            agent_allowed_resources: Vec::new(),
        });
    }

    if !realm.users.is_empty() {
        warnings.push(format!(
            "Detected {} user(s) in Keycloak export. Provision users via SCIM 2.0, Admin API, or invite/password-reset flow (Keycloak PBKDF2 password hashes are not imported into GitOps YAML).",
            realm.users.len()
        ));
    }

    let imported_clients = clients.len();
    let imported_roles = roles.len();
    let imported_groups = groups.len();
    let detected_users = realm.users.len();

    let config = IdentityConfig {
        version: 1,
        organizations: vec![OrgSpec {
            slug: org_slug,
            name: org_name,
            policy: Some(policy),
            groups,
            projects: vec![ProjectSpec {
                slug: project_slug,
                name: format!("{} Default Project", realm.realm),
                permissions: Vec::new(),
                roles,
                clients,
            }],
        }],
    };

    config.validate()?;

    Ok(KeycloakImportOutcome {
        config,
        imported_clients,
        imported_roles,
        imported_groups,
        detected_users,
        secret_env_vars,
        warnings,
    })
}

fn flatten_group(
    group: &KeycloakGroup,
    parent: Option<&str>,
    out: &mut Vec<GroupSpec>,
    seen: &mut HashSet<String>,
) {
    let full = match parent {
        Some(p) => format!("{p}/{}", group.name.trim()),
        None => group.name.trim().to_string(),
    };
    if !full.is_empty() && seen.insert(full.clone()) {
        out.push(GroupSpec {
            name: full.clone(),
            description: Some("Imported from Keycloak".to_string()),
        });
    }
    for sub in &group.sub_groups {
        flatten_group(sub, Some(&full), out, seen);
    }
}

fn parse_keycloak_password_policy(raw: Option<&str>) -> OrgPolicySpec {
    let mut policy = OrgPolicySpec::default();
    let Some(text) = raw else {
        return policy;
    };
    for part in text.split(" and ") {
        let token = part.trim();
        if let Some(val) = extract_paren_int(token, "length") {
            policy.min_password_length = Some(val.clamp(6, 128));
        } else if let Some(val) = extract_paren_int(token, "upperCase") {
            policy.require_uppercase = Some(val > 0);
        } else if let Some(val) = extract_paren_int(token, "lowerCase") {
            policy.require_lowercase = Some(val > 0);
        } else if let Some(val) = extract_paren_int(token, "digits") {
            policy.require_number = Some(val > 0);
        } else if let Some(val) = extract_paren_int(token, "specialChars") {
            policy.require_symbol = Some(val > 0);
        }
    }
    policy
}

fn extract_paren_int(token: &str, name: &str) -> Option<i32> {
    let rest = token.strip_prefix(name)?.trim();
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    inner.trim().parse::<i32>().ok()
}

fn is_system_client(client_id: &str) -> bool {
    KEYCLOAK_SYSTEM_CLIENTS.contains(&client_id)
}

fn is_default_keycloak_role(role_name: &str, realm_name: &str) -> bool {
    matches!(role_name, "offline_access" | "uma_authorization")
        || role_name == format!("default-roles-{realm_name}")
        || role_name.starts_with("default-roles-")
}

fn clean_keycloak_description(desc: Option<&str>) -> Option<String> {
    desc.map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("${"))
        .map(str::to_string)
}

fn sanitize_slug(input: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in input.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

fn sanitize_env_var(input: &str) -> String {
    let mut out = String::new();
    let mut prev_us = false;
    for ch in input.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    out.trim_end_matches('_').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_keycloak_realm_to_valid_gitops_config() {
        let sample = r#"{
            "realm": "Acme Corp",
            "displayName": "Acme Corporation",
            "registrationAllowed": true,
            "verifyEmail": true,
            "bruteForceProtected": true,
            "failureFactor": 6,
            "waitIncrementSeconds": 600,
            "passwordPolicy": "length(12) and upperCase(1) and lowerCase(1) and digits(1) and specialChars(1)",
            "roles": {
                "realm": [
                    { "name": "default-roles-acme corp", "description": "${role_default-roles}" },
                    { "name": "offline_access" },
                    { "name": "org_admin", "description": "Organization Administrator" },
                    { "name": "billing_editor", "description": "Manage invoices" }
                ],
                "client": {
                    "account": [{ "name": "view-profile" }],
                    "shop-web": [{ "name": "orders:write", "description": "Create orders" }]
                }
            },
            "groups": [
                {
                    "name": "Engineering",
                    "subGroups": [{ "name": "Platform" }]
                }
            ],
            "clients": [
                {
                    "clientId": "account-console",
                    "protocol": "openid-connect",
                    "publicClient": true
                },
                {
                    "clientId": "shop-web",
                    "name": "NovaShop Web",
                    "protocol": "openid-connect",
                    "publicClient": true,
                    "standardFlowEnabled": true,
                    "redirectUris": ["https://shop.acme.test/callback", "https://shop.acme.test/*"],
                    "attributes": {
                        "post.logout.redirect.uris": "https://shop.acme.test/##https://shop.acme.test/bye"
                    }
                },
                {
                    "clientId": "billing-api",
                    "protocol": "openid-connect",
                    "publicClient": false,
                    "secret": "super-secret-kc",
                    "standardFlowEnabled": true,
                    "serviceAccountsEnabled": true,
                    "directAccessGrantsEnabled": true,
                    "redirectUris": ["https://billing.acme.test/cb"],
                    "attributes": {
                        "backchannel.logout.url": "https://billing.acme.test/backchannel"
                    }
                }
            ],
            "users": [{ "username": "alice" }]
        }"#;

        let outcome = import_keycloak_realm_str(sample, &KeycloakImportOptions::default()).unwrap();
        assert_eq!(outcome.config.version, 1);
        assert_eq!(outcome.config.organizations.len(), 1);

        let org = &outcome.config.organizations[0];
        assert_eq!(org.slug, "acme-corp");
        assert_eq!(org.name, "Acme Corporation");

        let pol = org.policy.as_ref().unwrap();
        assert_eq!(pol.min_password_length, Some(12));
        assert_eq!(pol.require_uppercase, Some(true));
        assert_eq!(pol.require_symbol, Some(true));
        assert_eq!(pol.lockout_max_attempts, Some(6));
        assert_eq!(pol.lockout_duration_secs, Some(600));
        assert_eq!(pol.allow_self_signup, Some(true));
        assert_eq!(pol.require_email_verification, Some(true));

        assert_eq!(outcome.imported_groups, 2);
        assert_eq!(org.groups[0].name, "Engineering");
        assert_eq!(org.groups[1].name, "Engineering/Platform");

        assert_eq!(outcome.imported_roles, 3); // org_admin, billing_editor, orders:write
        assert_eq!(outcome.imported_clients, 2); // shop-web, billing-api (account-console skipped)
        assert_eq!(outcome.detected_users, 1);
        assert_eq!(outcome.secret_env_vars, vec!["KEYWARD_SECRET_BILLING_API"]);

        let proj = &org.projects[0];
        let web = proj.clients.iter().find(|c| c.client_id == "shop-web").unwrap();
        assert_eq!(web.client_type, ClientType::Public);
        assert_eq!(web.redirect_uris, vec!["https://shop.acme.test/callback"]);
        assert_eq!(web.post_logout_redirect_uris.len(), 2);

        let api = proj.clients.iter().find(|c| c.client_id == "billing-api").unwrap();
        assert_eq!(api.client_type, ClientType::Confidential);
        assert_eq!(api.client_secret, None);
        assert_eq!(api.client_secret_env.as_deref(), Some("KEYWARD_SECRET_BILLING_API"));
        assert!(api.grant_types.contains(&"client_credentials".to_string()));
        assert_eq!(
            api.backchannel_logout_uri.as_deref(),
            Some("https://billing.acme.test/backchannel")
        );
        // Should warn about wildcard redirect URI, ROPC, and users
        assert!(outcome.warnings.len() >= 3);
    }
}
