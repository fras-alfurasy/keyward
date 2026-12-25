use crate::api::error::{ApiError, OAuthError};
use crate::api::middleware::{
    extract_bearer_token, extract_csrf_header, extract_request_meta, extract_session_cookie,
    AdminPrincipal,
};
use crate::core::crypto::{constant_time_eq, generate_random_token, hash_secret_async};
use crate::core::oidc::GRANT_TYPE_TOKEN_EXCHANGE;
use crate::core::CoreServices;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{AgentDelegationId, OAuthClientRecordId, OrgId};
use crate::domain::oauth::{AgentDelegation, ClientType, OAuthClient};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use url::Url;

// =========================================================================
// RFC 9728: OAuth 2.0 Protected Resource Metadata (MCP Discovery Standard)
// =========================================================================

pub async fn protected_resource_metadata(State(core): State<CoreServices>) -> Json<serde_json::Value> {
    let issuer = core.config.issuer();
    Json(json!({
        "resource": issuer,
        "authorization_servers": [issuer],
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "scopes_supported": ["openid", "profile", "email", "offline_access"],
        "bearer_methods_supported": ["header"],
        "resource_signing_alg_values_supported": core.keys.supported_algorithms().await,
        "resource_documentation": format!("{issuer}/docs/agent-delegation"),
        "mcp_oauth_extensions": {
            "dynamic_client_registration": format!("{issuer}/oauth2/register"),
            "token_exchange_grant": GRANT_TYPE_TOKEN_EXCHANGE,
            "resource_indicators_rfc8707": true
        }
    }))
}

// =========================================================================
// RFC 7591: OAuth 2.0 Dynamic Client Registration (MCP / AI Agent Onboarding)
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct DynamicRegisterRequest {
    pub client_name: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub scope: Option<String>,
    /// Keyward multi-tenant & AI Agent extensions:
    pub org_slug: Option<String>,
    pub project_slug: Option<String>,
    #[serde(default)]
    pub is_agent: Option<bool>,
    pub agent_max_ttl_secs: Option<i64>,
    #[serde(default)]
    pub agent_allowed_resources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DynamicRegisterResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub client_id_issued_at: i64,
    pub client_secret_expires_at: i64,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub scope: String,
    pub org_slug: String,
    pub project_slug: String,
    pub is_agent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_max_ttl_secs: Option<i64>,
    pub agent_allowed_resources: Vec<String>,
}

pub async fn dynamic_client_register(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<DynamicRegisterRequest>,
) -> Result<(StatusCode, Json<DynamicRegisterResponse>), OAuthError> {
    let meta = extract_request_meta(&headers);
    core.rate_limiter
        .check_ip(meta.ip_address.as_deref(), "/oauth2/register")?;

    let client_name = req.client_name.trim();
    if client_name.is_empty() {
        return Err(OAuthError(DomainError::InvalidRequest(
            "client_name is required for RFC 7591 dynamic client registration".to_string(),
        )));
    }

    // Check if caller authenticated with Admin API key (allows registering even when self-signup is disabled)
    let is_admin = match (
        extract_bearer_token(&headers),
        core.config.admin_api_key.as_deref(),
    ) {
        (Some(provided), Some(expected)) if !expected.is_empty() => {
            constant_time_eq(provided.as_bytes(), expected.as_bytes())
        }
        _ => false,
    };

    // Resolve target org & project
    let org = if let Some(slug) = req.org_slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        core.storage
            .orgs
            .get_by_slug(&slug.to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{slug}' not found")))?
    } else {
        core.storage
            .orgs
            .list()
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                DomainError::InvalidRequest(
                    "no organization exists yet; specify org_slug or bootstrap an organization first"
                        .to_string(),
                )
            })?
    };

    if !is_admin {
        let policy = core.storage.org_policies.get_by_org(org.id).await?;
        let allow_open = policy.map(|p| p.allow_self_signup).unwrap_or(true);
        if !allow_open {
            return Err(OAuthError(DomainError::AccessDenied(
                "dynamic client registration requires admin Bearer token when org self-registration is disabled"
                    .to_string(),
            )));
        }
    }

    let project = if let Some(pslug) = req
        .project_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        core.storage
            .projects
            .get_by_slug(org.id, &pslug.to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("project '{pslug}' not found")))?
    } else {
        core.storage
            .projects
            .list_by_org(org.id)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                DomainError::InvalidRequest(format!(
                    "organization '{}' has no project; create a project first",
                    org.slug
                ))
            })?
    };

    // Validate redirect_uris (must be valid absolute URLs)
    for uri in &req.redirect_uris {
        let parsed = Url::parse(uri).map_err(|e| {
            DomainError::InvalidRequest(format!("invalid redirect_uri '{uri}': {e}"))
        })?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err(OAuthError(DomainError::InvalidRequest(format!(
                "redirect_uri '{uri}' must use http or https scheme"
            ))));
        }
    }

    for res_uri in &req.agent_allowed_resources {
        let parsed = Url::parse(res_uri).map_err(|e| {
            DomainError::InvalidRequest(format!("invalid agent_allowed_resource '{res_uri}': {e}"))
        })?;
        if parsed.fragment().is_some() {
            return Err(OAuthError(DomainError::InvalidRequest(format!(
                "RFC 8707 resource URI '{res_uri}' must not include a fragment"
            ))));
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("none")
        .trim()
        .to_string();
    let client_type = match auth_method.as_str() {
        "none" => ClientType::Public,
        "client_secret_basic" | "client_secret_post" => ClientType::Confidential,
        other => {
            return Err(OAuthError(DomainError::InvalidRequest(format!(
                "unsupported token_endpoint_auth_method '{other}' (expected 'none', 'client_secret_basic', or 'client_secret_post')"
            ))));
        }
    };

    let grant_types = if req.grant_types.is_empty() {
        if req.is_agent == Some(true) && client_type == ClientType::Confidential {
            vec![GRANT_TYPE_TOKEN_EXCHANGE.to_string()]
        } else {
            vec!["authorization_code".to_string(), "refresh_token".to_string()]
        }
    } else {
        req.grant_types.clone()
    };

    // Public clients cannot use token-exchange (RFC 8693 requires confidential client auth)
    if client_type == ClientType::Public
        && grant_types.iter().any(|g| g == GRANT_TYPE_TOKEN_EXCHANGE)
    {
        return Err(OAuthError(DomainError::InvalidRequest(
            "token-exchange grant requires confidential client authentication (client_secret_basic or client_secret_post)"
                .to_string(),
        )));
    }

    let allowed_scopes: Vec<String> = req
        .scope
        .as_deref()
        .map(|s| {
            s.split_whitespace()
                .map(str::to_string)
                .collect::<Vec<String>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ]
        });

    let is_agent = req.is_agent.unwrap_or_else(|| {
        grant_types.iter().any(|g| g == GRANT_TYPE_TOKEN_EXCHANGE)
            || client_name.to_ascii_lowercase().contains("mcp")
            || client_name.to_ascii_lowercase().contains("agent")
    });

    let client_id = if is_agent {
        format!("kw_agent_{}", generate_random_token(14))
    } else {
        format!("kw_dcr_{}", generate_random_token(14))
    };

    let (plain_secret, secret_hash) = match client_type {
        ClientType::Confidential => {
            let secret = format!("kw_secret_{}", generate_random_token(32));
            let hash = hash_secret_async(secret.clone()).await?;
            (Some(secret), Some(hash))
        }
        ClientType::Public => (None, None),
    };

    let agent_max_ttl_secs = req.agent_max_ttl_secs.map(|v| v.clamp(30, 900));
    let now = Utc::now();
    let client = OAuthClient {
        id: OAuthClientRecordId::new(),
        org_id: org.id,
        project_id: project.id,
        client_id: client_id.clone(),
        client_secret_hash: secret_hash,
        name: client_name.to_string(),
        client_type,
        redirect_uris: req.redirect_uris.clone(),
        allowed_scopes: allowed_scopes.clone(),
        grant_types: grant_types.clone(),
        public_key_pem: None,
        post_logout_redirect_uris: Vec::new(),
        backchannel_logout_uri: None,
        is_agent,
        agent_suspended: false,
        agent_max_ttl_secs,
        agent_allowed_resources: req.agent_allowed_resources.clone(),
        created_at: now,
        updated_at: now,
    };

    core.storage.clients.create(&client).await?;

    core.audit
        .record(
            AuditLogEntry::new(
                Some(org.id),
                Some(if is_admin { "admin:dcr" } else { "dcr:public" }.to_string()),
                "oauth.client_dynamically_registered",
                json!({
                    "client_record_id": client.id,
                    "client_id": client.client_id,
                    "client_name": client.name,
                    "client_type": client.client_type.as_str(),
                    "is_agent": client.is_agent,
                    "grant_types": client.grant_types,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    let response_types = if req.response_types.is_empty() {
        if grant_types.iter().any(|g| g == "authorization_code") {
            vec!["code".to_string()]
        } else {
            Vec::new()
        }
    } else {
        req.response_types
    };

    Ok((
        StatusCode::CREATED,
        Json(DynamicRegisterResponse {
            client_id,
            client_secret: plain_secret,
            client_id_issued_at: now.timestamp(),
            client_secret_expires_at: 0,
            client_name: client.name,
            redirect_uris: client.redirect_uris,
            grant_types: client.grant_types,
            response_types,
            token_endpoint_auth_method: auth_method,
            scope: allowed_scopes.join(" "),
            org_slug: org.slug,
            project_slug: project.slug,
            is_agent: client.is_agent,
            agent_max_ttl_secs: client.agent_max_ttl_secs,
            agent_allowed_resources: client.agent_allowed_resources,
        }),
    ))
}

// =========================================================================
// Admin AI Agents & Delegation Control Plane
// =========================================================================

#[derive(Debug, Serialize)]
pub struct AgentSummary {
    pub client: OAuthClient,
    pub active_delegations: usize,
    pub total_delegations: usize,
}

pub async fn list_org_agents(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<AgentSummary>>, ApiError> {
    let clients = core.storage.clients.list_by_org(org_id).await?;
    let delegations = core.storage.agent_delegations.list_by_org(org_id, 200).await?;
    let now = Utc::now();

    let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
    for d in &delegations {
        let entry = counts.entry(d.agent_client_id.clone()).or_insert((0, 0));
        entry.1 += 1;
        if d.revoked_at.is_none() && d.expires_at > now {
            entry.0 += 1;
        }
    }

    let agents: Vec<AgentSummary> = clients
        .into_iter()
        .filter(|c| c.is_ai_agent())
        .map(|client| {
            let (active, total) = counts.get(&client.client_id).copied().unwrap_or((0, 0));
            AgentSummary {
                client,
                active_delegations: active,
                total_delegations: total,
            }
        })
        .collect();

    Ok(Json(agents))
}

#[derive(Debug, Serialize)]
pub struct KillSwitchResponse {
    pub client_id: String,
    pub status: &'static str,
    pub agent_suspended: bool,
    pub revoked_delegations: u64,
}

pub async fn suspend_agent(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path((org_id, client_record_id)): Path<(OrgId, OAuthClientRecordId)>,
) -> Result<Json<KillSwitchResponse>, ApiError> {
    let mut client = core
        .storage
        .clients
        .get_by_id(client_record_id)
        .await?
        .filter(|c| c.org_id == org_id)
        .ok_or_else(|| DomainError::NotFound(format!("agent client '{client_record_id}' not found")))?;

    let now = Utc::now();
    client.agent_suspended = true;
    client.updated_at = now;
    core.storage.clients.update(&client).await?;

    let revoked = core
        .storage
        .agent_delegations
        .revoke_all_for_agent(org_id, &client.client_id, now, "agent_kill_switch")
        .await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "agent.suspended",
                json!({
                    "client_record_id": client.id,
                    "agent_client_id": client.client_id,
                    "revoked_delegations": revoked,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(Json(KillSwitchResponse {
        client_id: client.client_id,
        status: "suspended",
        agent_suspended: true,
        revoked_delegations: revoked,
    }))
}

pub async fn resume_agent(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path((org_id, client_record_id)): Path<(OrgId, OAuthClientRecordId)>,
) -> Result<Json<KillSwitchResponse>, ApiError> {
    let mut client = core
        .storage
        .clients
        .get_by_id(client_record_id)
        .await?
        .filter(|c| c.org_id == org_id)
        .ok_or_else(|| DomainError::NotFound(format!("agent client '{client_record_id}' not found")))?;

    let now = Utc::now();
    client.agent_suspended = false;
    client.updated_at = now;
    core.storage.clients.update(&client).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "agent.resumed",
                json!({
                    "client_record_id": client.id,
                    "agent_client_id": client.client_id,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(Json(KillSwitchResponse {
        client_id: client.client_id,
        status: "active",
        agent_suspended: false,
        revoked_delegations: 0,
    }))
}

#[derive(Debug, Deserialize)]
pub struct DelegationListQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct DelegationView {
    #[serde(flatten)]
    pub delegation: AgentDelegation,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
}

pub async fn list_org_delegations(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
    Query(q): Query<DelegationListQuery>,
) -> Result<Json<Vec<DelegationView>>, ApiError> {
    let delegations = core
        .storage
        .agent_delegations
        .list_by_org(org_id, q.limit.unwrap_or(100))
        .await?;
    let users = core.storage.users.list_by_org(org_id).await?;
    let user_map: HashMap<_, _> = users.into_iter().map(|u| (u.id, u)).collect();
    let now = Utc::now();

    let views = delegations
        .into_iter()
        .map(|d| {
            let active = d.revoked_at.is_none() && d.expires_at > now;
            let user = user_map.get(&d.user_id);
            DelegationView {
                user_email: user.map(|u| u.email.clone()),
                user_display_name: user.and_then(|u| u.display_name.clone()),
                delegation: d,
                active,
            }
        })
        .collect();

    Ok(Json(views))
}

pub async fn admin_revoke_delegation(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(delegation_id): Path<AgentDelegationId>,
) -> Result<StatusCode, ApiError> {
    let existing = core
        .storage
        .agent_delegations
        .get_by_id(delegation_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("delegation '{delegation_id}' not found")))?;

    core.storage
        .agent_delegations
        .revoke(delegation_id, Utc::now(), "admin")
        .await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(existing.org_id),
                Some(principal.actor_id),
                "agent.delegation_revoked",
                json!({
                    "delegation_id": delegation_id,
                    "agent_client_id": existing.agent_client_id,
                    "user_id": existing.user_id,
                    "revoked_by": "admin",
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// User Self-Service: "Connected AI Agents" (/auth/agents)
// =========================================================================

pub async fn list_my_agents(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Json<Vec<DelegationView>>, ApiError> {
    let raw_session = extract_session_cookie(&headers)
        .ok_or_else(|| DomainError::Unauthorized("active user session cookie is required".to_string()))?;
    let session = core.auth.get_active_session(&raw_session).await?;

    let delegations = core
        .storage
        .agent_delegations
        .list_by_user(session.user_id, 50)
        .await?;
    let now = Utc::now();

    let views = delegations
        .into_iter()
        .map(|d| {
            let active = d.revoked_at.is_none() && d.expires_at > now;
            DelegationView {
                delegation: d,
                active,
                user_email: None,
                user_display_name: None,
            }
        })
        .collect();

    Ok(Json(views))
}

pub async fn revoke_my_agent_delegation(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(delegation_id): Path<AgentDelegationId>,
) -> Result<StatusCode, ApiError> {
    let raw_session = extract_session_cookie(&headers)
        .ok_or_else(|| DomainError::Unauthorized("active user session cookie is required".to_string()))?;
    let session = core.auth.get_active_session(&raw_session).await?;

    let csrf = extract_csrf_header(&headers)
        .ok_or_else(|| DomainError::AccessDenied("missing X-CSRF-Token header".to_string()))?;
    if !constant_time_eq(csrf.as_bytes(), session.csrf_token.as_bytes()) {
        return Err(ApiError(DomainError::AccessDenied(
            "invalid CSRF token".to_string(),
        )));
    }

    let revoked = core
        .storage
        .agent_delegations
        .revoke_by_user_and_id(session.user_id, delegation_id, Utc::now())
        .await?;
    if !revoked {
        return Err(ApiError(DomainError::NotFound(
            "active AI agent delegation not found".to_string(),
        )));
    }

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(session.org_id),
                Some(session.user_id.to_string()),
                "agent.delegation_revoked",
                json!({
                    "delegation_id": delegation_id,
                    "revoked_by": "user",
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}
