use crate::api::error::ApiError;
use crate::core::crypto::constant_time_eq;
use crate::core::oidc::{parse_scope_list, RequestMeta};
use crate::core::CoreServices;
use crate::domain::error::DomainError;
use crate::domain::ids::{
    AgentDelegationId, GroupId, IdpId, LdapDirectoryId, OAuthClientRecordId, OrgDomainId, OrgId,
    PatId, PermissionId, ProjectId, RoleId, SamlIdpId, SamlSpId, ScimTokenId, UserId, WasmHookId,
    WebhookId,
};
use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, COOKIE, USER_AGENT};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::str::FromStr;

pub const SESSION_COOKIE_NAME: &str = "keyward_session";
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Administrative authorization tier for `/api/v1/*` control-plane callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRole {
    /// Instance-wide super administrator (bootstrap API key, `keyward:admin` scope, or `super_admin` role).
    SuperAdmin,
    /// Delegated organization administrator restricted strictly to a single `OrgId`.
    OrgAdmin(OrgId),
}

/// Authenticated admin caller (via static `admin_api_key` or Keyward OIDC access token
/// with `keyward:admin` / `keyward:org_admin` scope or `super_admin` / `org_admin` RBAC role).
#[derive(Debug, Clone)]
pub struct AdminPrincipal {
    pub actor_id: String,
    pub auth_method: String,
    pub role: AdminRole,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
}

impl AdminPrincipal {
    pub fn is_super_admin(&self) -> bool {
        matches!(self.role, AdminRole::SuperAdmin)
    }

    pub fn scoped_org_id(&self) -> Option<OrgId> {
        match self.role {
            AdminRole::SuperAdmin => None,
            AdminRole::OrgAdmin(org_id) => Some(org_id),
        }
    }

    pub fn require_super_admin(&self) -> Result<(), DomainError> {
        if self.is_super_admin() {
            Ok(())
        } else {
            Err(DomainError::AccessDenied(
                "operation requires instance-wide super_admin privileges".to_string(),
            ))
        }
    }

    pub fn require_org_access(&self, target_org_id: OrgId) -> Result<(), DomainError> {
        match self.role {
            AdminRole::SuperAdmin => Ok(()),
            AdminRole::OrgAdmin(allowed_org_id) if allowed_org_id == target_org_id => Ok(()),
            AdminRole::OrgAdmin(allowed_org_id) => Err(DomainError::AccessDenied(format!(
                "delegated org_admin is restricted to organization '{allowed_org_id}'"
            ))),
        }
    }
}

/// Enforce strict cross-tenant isolation for delegated `OrgAdmin` callers across all
/// `/api/v1/*` routes so no handler can accidentally leak or mutate another org's resources.
async fn enforce_org_admin_path_scope(
    state: &CoreServices,
    allowed_org_id: OrgId,
    path: &str,
) -> Result<(), DomainError> {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // Expect paths like: ["api", "v1", "<resource>", "<id>", ...]
    if segs.len() < 4 || segs[0] != "api" || segs[1] != "v1" {
        return Ok(());
    }
    let resource = segs[2];
    let id_str = segs[3];

    let check = |target_org: Option<OrgId>| -> Result<(), DomainError> {
        if let Some(org_id) = target_org {
            if org_id != allowed_org_id {
                return Err(DomainError::AccessDenied(format!(
                    "delegated org_admin is restricted to organization '{allowed_org_id}'"
                )));
            }
        }
        Ok(())
    };

    match resource {
        "orgs" => {
            if let Ok(org_id) = OrgId::from_str(id_str) {
                check(Some(org_id))?;
            }
        }
        "projects" => {
            if let Ok(id) = ProjectId::from_str(id_str) {
                check(state.storage.projects.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "users" => {
            if let Ok(id) = UserId::from_str(id_str) {
                check(state.storage.users.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "roles" => {
            if let Ok(id) = RoleId::from_str(id_str) {
                check(state.storage.roles.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "clients" => {
            if let Ok(id) = OAuthClientRecordId::from_str(id_str) {
                check(state.storage.clients.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "hooks" => {
            if let Ok(id) = WasmHookId::from_str(id_str) {
                check(
                    state
                        .storage
                        .wasm_hooks
                        .get_by_id(id)
                        .await?
                        .map(|x| x.org_id),
                )?;
            }
        }
        "permissions" => {
            if let Ok(id) = PermissionId::from_str(id_str) {
                check(
                    state
                        .storage
                        .permissions
                        .get_by_id(id)
                        .await?
                        .map(|x| x.org_id),
                )?;
            }
        }
        "groups" => {
            if let Ok(id) = GroupId::from_str(id_str) {
                check(state.storage.groups.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "domains" => {
            if let Ok(id) = OrgDomainId::from_str(id_str) {
                check(
                    state
                        .storage
                        .org_domains
                        .get_by_id(id)
                        .await?
                        .map(|x| x.org_id),
                )?;
            }
        }
        "pats" => {
            if let Ok(id) = PatId::from_str(id_str) {
                check(state.storage.pats.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "webhooks" => {
            if let Ok(id) = WebhookId::from_str(id_str) {
                check(state.storage.webhooks.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "identity-providers" => {
            if let Ok(id) = IdpId::from_str(id_str) {
                check(state.storage.idps.get_by_id(id).await?.map(|x| x.org_id))?;
            }
        }
        "scim-tokens" => {
            if let Ok(id) = ScimTokenId::from_str(id_str) {
                let owned = state
                    .storage
                    .scim_tokens
                    .list_by_org(allowed_org_id)
                    .await?
                    .iter()
                    .any(|t| t.id == id);
                if !owned {
                    return Err(DomainError::AccessDenied(format!(
                        "delegated org_admin is restricted to organization '{allowed_org_id}'"
                    )));
                }
            }
        }
        "ldap-directories" => {
            if let Ok(id) = LdapDirectoryId::from_str(id_str) {
                check(
                    state
                        .storage
                        .ldap_directories
                        .get_by_id(id)
                        .await?
                        .map(|x| x.org_id),
                )?;
            }
        }
        "delegations" => {
            if let Ok(id) = AgentDelegationId::from_str(id_str) {
                check(
                    state
                        .storage
                        .agent_delegations
                        .get_by_id(id)
                        .await?
                        .map(|x| x.org_id),
                )?;
            }
        }
        "saml" if segs.len() >= 5 => match segs[3] {
            "sps" => {
                if let Ok(id) = SamlSpId::from_str(segs[4]) {
                    check(state.storage.saml.get_sp_by_id(id).await?.map(|x| x.org_id))?;
                }
            }
            "idps" => {
                if let Ok(id) = SamlIdpId::from_str(segs[4]) {
                    check(state.storage.saml.get_idp_by_id(id).await?.map(|x| x.org_id))?;
                }
            }
            _ => {}
        },
        _ => {}
    }

    Ok(())
}

impl FromRequestParts<CoreServices> for AdminPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &CoreServices,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(&parts.headers).ok_or_else(|| {
            ApiError(DomainError::Unauthorized(
                "missing Bearer authorization header".to_string(),
            ))
        })?;

        if let Some(configured_key) = state.config.admin_api_key.as_deref() {
            if !configured_key.is_empty()
                && constant_time_eq(token.as_bytes(), configured_key.as_bytes())
            {
                return Ok(Self {
                    actor_id: "admin_api_key".to_string(),
                    auth_method: "api_key".to_string(),
                    role: AdminRole::SuperAdmin,
                    roles: vec!["super_admin".to_string()],
                    scopes: vec!["keyward:admin".to_string()],
                });
            }
        }

        if let Ok(claims) = state.oidc.verify_access_token(token).await {
            let scopes = parse_scope_list(Some(&claims.scope));
            let has_super_scope = scopes.iter().any(|s| s == "keyward:admin");
            let has_super_role = claims
                .roles
                .iter()
                .any(|r| r == "super_admin" || r == "keyward:super_admin");

            if has_super_scope || has_super_role {
                return Ok(Self {
                    actor_id: claims.sub,
                    auth_method: "oidc_jwt".to_string(),
                    role: AdminRole::SuperAdmin,
                    roles: claims.roles,
                    scopes,
                });
            }

            let has_org_admin_scope = scopes.iter().any(|s| s == "keyward:org_admin");
            let has_org_admin_role = claims
                .roles
                .iter()
                .any(|r| r == "org_admin" || r == "keyward:org_admin");

            if has_org_admin_scope || has_org_admin_role {
                let scoped_org = OrgId::from_str(&claims.org_id).map_err(|_| {
                    ApiError(DomainError::Unauthorized(
                        "invalid org_id claim in access token".to_string(),
                    ))
                })?;

                enforce_org_admin_path_scope(state, scoped_org, parts.uri.path()).await?;

                return Ok(Self {
                    actor_id: claims.sub,
                    auth_method: "oidc_jwt".to_string(),
                    role: AdminRole::OrgAdmin(scoped_org),
                    roles: claims.roles,
                    scopes,
                });
            }

            return Err(ApiError(DomainError::AccessDenied(
                "missing required 'keyward:admin', 'keyward:org_admin' scope or admin RBAC role"
                    .to_string(),
            )));
        }

        Err(ApiError(DomainError::Unauthorized(
            "invalid admin credentials".to_string(),
        )))
    }
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

/// Extract HTTP Basic credentials `(client_id, client_secret)` per RFC 6749 §2.3.1.
pub fn extract_basic_auth(headers: &HeaderMap) -> Result<Option<(String, String)>, DomainError> {
    let Some(val) = headers.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let raw = val
        .to_str()
        .map_err(|_| DomainError::InvalidClient("invalid Authorization header".to_string()))?;
    let Some((scheme, encoded)) = raw.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }

    let decoded = STANDARD
        .decode(encoded.trim())
        .map_err(|_| DomainError::InvalidClient("malformed Basic auth encoding".to_string()))?;
    let text = String::from_utf8(decoded)
        .map_err(|_| DomainError::InvalidClient("invalid UTF-8 in Basic auth".to_string()))?;
    let (raw_id, raw_secret) = text
        .split_once(':')
        .ok_or_else(|| DomainError::InvalidClient("malformed Basic auth credentials".to_string()))?;

    let client_id = form_percent_decode(raw_id)?;
    let client_secret = form_percent_decode(raw_secret)?;
    Ok(Some((client_id, client_secret)))
}

fn form_percent_decode(input: &str) -> Result<String, DomainError> {
    // application/x-www-form-urlencoded decoding via serde_urlencoded
    let pair = format!("v={input}");
    #[derive(serde::Deserialize)]
    struct Wrapper {
        v: String,
    }
    serde_urlencoded::from_str::<Wrapper>(&pair)
        .map(|w| w.v)
        .map_err(|_| DomainError::InvalidClient("invalid percent-encoding in Basic auth".to_string()))
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(cookie_header) = val.to_str() else {
            continue;
        };
        for part in cookie_header.split(';') {
            let trimmed = part.trim();
            if let Some((name, value)) = trimmed.split_once('=') {
                if name.trim() == SESSION_COOKIE_NAME && !value.trim().is_empty() {
                    return Some(value.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn extract_csrf_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn extract_request_meta(headers: &HeaderMap) -> RequestMeta {
    let ip_address = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .or_else(|| headers.get("x-real-ip").and_then(|v| v.to_str().ok()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    RequestMeta {
        ip_address,
        user_agent,
    }
}

pub fn build_session_cookie(token: &str, max_age_secs: u64, secure: bool) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite=Lax"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn clear_session_cookie(secure: bool) -> String {
    let mut cookie = format!("{SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}
