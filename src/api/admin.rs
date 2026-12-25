use crate::api::error::ApiError;
use crate::api::middleware::{extract_request_meta, AdminPrincipal};
use crate::core::crypto::{generate_random_token, hash_secret_async};
use crate::core::wasm::{DEFAULT_FUEL_LIMIT, DEFAULT_TIMEOUT_MS};
use crate::core::CoreServices;
use crate::domain::audit::{AuditLogEntry, AuditLogFilter, AuditLogPage};
use crate::domain::error::DomainError;
use crate::domain::hook::{HookType, WasmHook};
use crate::domain::ids::{OAuthClientRecordId, OrgId, ProjectId, RoleId, UserId, WasmHookId};
use crate::domain::oauth::{ClientType, OAuthClient};
use crate::domain::org::{Organization, Project};
use crate::domain::rbac::{Role, UserRole};
use crate::domain::user::{User, UserCredential};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

// ---- Admin Identity Introspection ----

#[derive(Debug, Serialize)]
pub struct AdminMeResponse {
    pub actor_id: String,
    pub auth_method: String,
    pub is_super_admin: bool,
    pub scoped_org_id: Option<OrgId>,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
}

pub async fn admin_me(principal: AdminPrincipal) -> Json<AdminMeResponse> {
    Json(AdminMeResponse {
        actor_id: principal.actor_id.clone(),
        auth_method: principal.auth_method.clone(),
        is_super_admin: principal.is_super_admin(),
        scoped_org_id: principal.scoped_org_id(),
        roles: principal.roles,
        scopes: principal.scopes,
    })
}

// ---- Organizations ----

#[derive(Debug, Deserialize)]
pub struct CreateOrgRequest {
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateOrgRequest {
    pub name: Option<String>,
    pub slug: Option<String>,
}

pub async fn create_org(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Json(req): Json<CreateOrgRequest>,
) -> Result<(StatusCode, Json<Organization>), ApiError> {
    principal.require_super_admin()?;
    if req.name.trim().is_empty() || req.slug.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "name and slug are required".to_string(),
        )));
    }
    let now = Utc::now();
    let org = Organization {
        id: OrgId::new(),
        name: req.name.trim().to_string(),
        slug: req.slug.trim().to_ascii_lowercase(),
        created_at: now,
        updated_at: now,
    };
    core.storage.orgs.create(&org).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org.id),
                Some(principal.actor_id),
                "org.created",
                json!({ "org_id": org.id, "slug": org.slug }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(org)))
}

pub async fn list_orgs(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
) -> Result<Json<Vec<Organization>>, ApiError> {
    if let Some(org_id) = principal.scoped_org_id() {
        let org = core.storage.orgs.get_by_id(org_id).await?;
        return Ok(Json(org.into_iter().collect()));
    }
    Ok(Json(core.storage.orgs.list().await?))
}

pub async fn get_org(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Organization>, ApiError> {
    let org = core
        .storage
        .orgs
        .get_by_id(org_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("organization '{org_id}' not found")))?;
    Ok(Json(org))
}

pub async fn update_org(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
    Json(req): Json<UpdateOrgRequest>,
) -> Result<Json<Organization>, ApiError> {
    let mut org = core
        .storage
        .orgs
        .get_by_id(org_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("organization '{org_id}' not found")))?;
    if let Some(name) = req.name {
        org.name = name.trim().to_string();
    }
    if let Some(slug) = req.slug {
        org.slug = slug.trim().to_ascii_lowercase();
    }
    org.updated_at = Utc::now();
    core.storage.orgs.update(&org).await?;
    Ok(Json(org))
}

pub async fn delete_org(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<StatusCode, ApiError> {
    principal.require_super_admin()?;
    let deleted = core.storage.orgs.delete(org_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "organization '{org_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Projects ----

#[derive(Debug, Deserialize)]
pub struct CreateProjectRequest {
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateProjectRequest {
    pub name: Option<String>,
    pub slug: Option<String>,
}

pub async fn create_project(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateProjectRequest>,
) -> Result<(StatusCode, Json<Project>), ApiError> {
    if req.name.trim().is_empty() || req.slug.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "name and slug are required".to_string(),
        )));
    }
    let now = Utc::now();
    let project = Project {
        id: ProjectId::new(),
        org_id,
        name: req.name.trim().to_string(),
        slug: req.slug.trim().to_ascii_lowercase(),
        created_at: now,
        updated_at: now,
    };
    core.storage.projects.create(&project).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "project.created",
                json!({ "project_id": project.id, "slug": project.slug }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(project)))
}

pub async fn list_projects(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<Project>>, ApiError> {
    Ok(Json(core.storage.projects.list_by_org(org_id).await?))
}

pub async fn get_project(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(project_id): Path<ProjectId>,
) -> Result<Json<Project>, ApiError> {
    let project = core
        .storage
        .projects
        .get_by_id(project_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("project '{project_id}' not found")))?;
    Ok(Json(project))
}

pub async fn update_project(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(project_id): Path<ProjectId>,
    Json(req): Json<UpdateProjectRequest>,
) -> Result<Json<Project>, ApiError> {
    let mut project = core
        .storage
        .projects
        .get_by_id(project_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("project '{project_id}' not found")))?;
    if let Some(name) = req.name {
        project.name = name.trim().to_string();
    }
    if let Some(slug) = req.slug {
        project.slug = slug.trim().to_ascii_lowercase();
    }
    project.updated_at = Utc::now();
    core.storage.projects.update(&project).await?;
    Ok(Json(project))
}

pub async fn delete_project(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(project_id): Path<ProjectId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.projects.delete(project_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "project '{project_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Users ----

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub email: String,
    pub username: String,
    pub display_name: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserRequest {
    pub email: Option<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email_verified: Option<bool>,
    pub active: Option<bool>,
    pub password: Option<String>,
}

pub async fn create_user(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<User>), ApiError> {
    if req.email.trim().is_empty() || req.username.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "email and username are required".to_string(),
        )));
    }
    let now = Utc::now();
    let user = User {
        id: UserId::new(),
        org_id,
        email: req.email.trim().to_ascii_lowercase(),
        username: req.username.trim().to_string(),
        display_name: req.display_name,
        email_verified: req.email_verified,
        active: true,
        failed_login_attempts: 0,
        locked_until: None,
        created_at: now,
        updated_at: now,
    };

    let credential = match req.password {
        Some(pwd) => {
            core.auth.validate_password_for_org(org_id, &pwd).await?;
            Some(UserCredential {
                user_id: user.id,
                password_hash: hash_secret_async(pwd.clone()).await?,
                created_at: now,
                updated_at: now,
            })
        }
        None => None,
    };

    core.storage
        .users
        .create_with_credential(&user, credential.as_ref())
        .await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "user.created",
                json!({ "user_id": user.id, "email": user.email }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    core.wasm
        .run_on_user_created(
            org_id,
            json!({
                "org_id": org_id,
                "user_id": user.id,
                "email": user.email,
                "username": user.username,
                "display_name": user.display_name,
            }),
        )
        .await;

    Ok((StatusCode::CREATED, Json(user)))
}

pub async fn list_users(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<User>>, ApiError> {
    Ok(Json(core.storage.users.list_by_org(org_id).await?))
}

pub async fn get_user(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(user_id): Path<UserId>,
) -> Result<Json<User>, ApiError> {
    let user = core
        .storage
        .users
        .get_by_id(user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;
    Ok(Json(user))
}

pub async fn update_user(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(user_id): Path<UserId>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<User>, ApiError> {
    let mut user = core
        .storage
        .users
        .get_by_id(user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;

    if let Some(email) = req.email {
        user.email = email.trim().to_ascii_lowercase();
    }
    if let Some(username) = req.username {
        user.username = username.trim().to_string();
    }
    if let Some(display_name) = req.display_name {
        user.display_name = Some(display_name);
    }
    if let Some(verified) = req.email_verified {
        user.email_verified = verified;
    }
    if let Some(active) = req.active {
        user.active = active;
    }
    let now = Utc::now();
    user.updated_at = now;
    core.storage.users.update(&user).await?;

    if let Some(pwd) = req.password {
        core.auth
            .validate_password_for_org(user.org_id, &pwd)
            .await?;
        let cred = UserCredential {
            user_id: user.id,
            password_hash: hash_secret_async(pwd.clone()).await?,
            created_at: now,
            updated_at: now,
        };
        core.storage.users.upsert_credential(&cred).await?;
    }

    Ok(Json(user))
}

pub async fn delete_user(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(user_id): Path<UserId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.users.delete(user_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "user '{user_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Roles ----

#[derive(Debug, Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub description: Option<String>,
}

pub async fn create_role(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(project_id): Path<ProjectId>,
    Json(req): Json<CreateRoleRequest>,
) -> Result<(StatusCode, Json<Role>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "role name is required".to_string(),
        )));
    }
    let project = core
        .storage
        .projects
        .get_by_id(project_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("project '{project_id}' not found")))?;

    let role = Role {
        id: RoleId::new(),
        org_id: project.org_id,
        project_id,
        name: req.name.trim().to_string(),
        description: req.description,
        created_at: Utc::now(),
    };
    core.storage.roles.create(&role).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(project.org_id),
                Some(principal.actor_id),
                "role.created",
                json!({ "role_id": role.id, "project_id": project_id, "name": role.name }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(role)))
}

pub async fn list_roles(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(project_id): Path<ProjectId>,
) -> Result<Json<Vec<Role>>, ApiError> {
    Ok(Json(core.storage.roles.list_by_project(project_id).await?))
}

pub async fn delete_role(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(role_id): Path<RoleId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.roles.delete(role_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "role '{role_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn assign_role(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path((user_id, role_id)): Path<(UserId, RoleId)>,
) -> Result<StatusCode, ApiError> {
    let user = core
        .storage
        .users
        .get_by_id(user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;
    let role = core
        .storage
        .roles
        .get_by_id(role_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("role '{role_id}' not found")))?;

    if user.org_id != role.org_id {
        return Err(ApiError(DomainError::InvalidRequest(
            "user and role must belong to the same organization".to_string(),
        )));
    }

    let ur = UserRole {
        user_id,
        role_id,
        assigned_at: Utc::now(),
    };
    core.storage.roles.assign_user(&ur).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(user.org_id),
                Some(principal.actor_id),
                "role.assigned",
                json!({ "user_id": user_id, "role_id": role_id, "role_name": role.name }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_role(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path((user_id, role_id)): Path<(UserId, RoleId)>,
) -> Result<StatusCode, ApiError> {
    let removed = core.storage.roles.revoke_user(user_id, role_id).await?;
    if !removed {
        return Err(ApiError(DomainError::NotFound(
            "role assignment not found".to_string(),
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_user_roles(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(user_id): Path<UserId>,
) -> Result<Json<Vec<Role>>, ApiError> {
    Ok(Json(core.storage.roles.list_user_roles(user_id, None).await?))
}

// ---- OAuth Clients ----

#[derive(Debug, Deserialize)]
pub struct CreateClientRequest {
    pub name: String,
    pub client_id: Option<String>,
    pub client_type: ClientType,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    pub public_key_pem: Option<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub is_agent: bool,
    pub agent_max_ttl_secs: Option<i64>,
    #[serde(default)]
    pub agent_allowed_resources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CreatedClientResponse {
    pub client: OAuthClient,
    /// Returned once on creation for confidential clients; never retrievable again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateClientRequest {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub allowed_scopes: Option<Vec<String>>,
    pub grant_types: Option<Vec<String>>,
    pub public_key_pem: Option<String>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub backchannel_logout_uri: Option<String>,
    pub is_agent: Option<bool>,
    pub agent_suspended: Option<bool>,
    pub agent_max_ttl_secs: Option<i64>,
    pub agent_allowed_resources: Option<Vec<String>>,
}

pub async fn create_client(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(project_id): Path<ProjectId>,
    Json(req): Json<CreateClientRequest>,
) -> Result<(StatusCode, Json<CreatedClientResponse>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "client name is required".to_string(),
        )));
    }
    let project = core
        .storage
        .projects
        .get_by_id(project_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("project '{project_id}' not found")))?;

    let client_id = req
        .client_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("kw_client_{}", generate_random_token(16)));

    let (plain_secret, secret_hash) = match req.client_type {
        ClientType::Confidential => {
            let secret = format!("kw_secret_{}", generate_random_token(32));
            let hash = hash_secret_async(secret.clone()).await?;
            (Some(secret), Some(hash))
        }
        ClientType::Public => (None, None),
    };

    let allowed_scopes = if req.allowed_scopes.is_empty() {
        vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ]
    } else {
        req.allowed_scopes
    };

    let grant_types = if req.grant_types.is_empty() {
        vec!["authorization_code".to_string(), "refresh_token".to_string()]
    } else {
        req.grant_types
    };

    let now = Utc::now();
    let client = OAuthClient {
        id: OAuthClientRecordId::new(),
        org_id: project.org_id,
        project_id,
        client_id,
        client_secret_hash: secret_hash,
        name: req.name.trim().to_string(),
        client_type: req.client_type,
        redirect_uris: req.redirect_uris,
        allowed_scopes,
        grant_types,
        public_key_pem: req
            .public_key_pem
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        post_logout_redirect_uris: req.post_logout_redirect_uris,
        backchannel_logout_uri: req
            .backchannel_logout_uri
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        is_agent: req.is_agent,
        agent_suspended: false,
        agent_max_ttl_secs: req.agent_max_ttl_secs.map(|v| v.clamp(30, 900)),
        agent_allowed_resources: req.agent_allowed_resources,
        created_at: now,
        updated_at: now,
    };

    core.storage.clients.create(&client).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(project.org_id),
                Some(principal.actor_id),
                "client.created",
                json!({
                    "client_record_id": client.id,
                    "client_id": client.client_id,
                    "client_type": client.client_type.as_str(),
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(CreatedClientResponse {
            client,
            client_secret: plain_secret,
        }),
    ))
}

pub async fn list_clients(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(project_id): Path<ProjectId>,
) -> Result<Json<Vec<OAuthClient>>, ApiError> {
    Ok(Json(core.storage.clients.list_by_project(project_id).await?))
}

pub async fn get_client(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(client_record_id): Path<OAuthClientRecordId>,
) -> Result<Json<OAuthClient>, ApiError> {
    let client = core
        .storage
        .clients
        .get_by_id(client_record_id)
        .await?
        .ok_or_else(|| {
            DomainError::NotFound(format!("oauth client '{client_record_id}' not found"))
        })?;
    Ok(Json(client))
}

pub async fn update_client(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(client_record_id): Path<OAuthClientRecordId>,
    Json(req): Json<UpdateClientRequest>,
) -> Result<Json<OAuthClient>, ApiError> {
    let mut client = core
        .storage
        .clients
        .get_by_id(client_record_id)
        .await?
        .ok_or_else(|| {
            DomainError::NotFound(format!("oauth client '{client_record_id}' not found"))
        })?;

    if let Some(name) = req.name {
        client.name = name.trim().to_string();
    }
    if let Some(uris) = req.redirect_uris {
        client.redirect_uris = uris;
    }
    if let Some(scopes) = req.allowed_scopes {
        client.allowed_scopes = scopes;
    }
    if let Some(grants) = req.grant_types {
        client.grant_types = grants;
    }
    if let Some(pem) = req.public_key_pem {
        let trimmed = pem.trim().to_string();
        client.public_key_pem = (!trimmed.is_empty()).then_some(trimmed);
    }
    if let Some(post_logout) = req.post_logout_redirect_uris {
        client.post_logout_redirect_uris = post_logout;
    }
    if let Some(bcl) = req.backchannel_logout_uri {
        let trimmed = bcl.trim().to_string();
        client.backchannel_logout_uri = (!trimmed.is_empty()).then_some(trimmed);
    }
    if let Some(is_agent) = req.is_agent {
        client.is_agent = is_agent;
    }
    if let Some(suspended) = req.agent_suspended {
        client.agent_suspended = suspended;
    }
    if let Some(ttl) = req.agent_max_ttl_secs {
        client.agent_max_ttl_secs = Some(ttl.clamp(30, 900));
    }
    if let Some(resources) = req.agent_allowed_resources {
        client.agent_allowed_resources = resources;
    }
    client.updated_at = Utc::now();
    core.storage.clients.update(&client).await?;
    Ok(Json(client))
}

pub async fn delete_client(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(client_record_id): Path<OAuthClientRecordId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.clients.delete(client_record_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "oauth client '{client_record_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Signing Key Rotation ----

#[derive(Debug, Serialize)]
pub struct RotateKeyResponse {
    pub active_kid: String,
}

pub async fn rotate_signing_key(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
) -> Result<Json<RotateKeyResponse>, ApiError> {
    principal.require_super_admin()?;
    let active_kid = core.keys.rotate_key().await?;
    Ok(Json(RotateKeyResponse { active_kid }))
}

// ---- Append-Only Audit Logs (Read-Only Query API) ----

#[derive(Debug, Deserialize)]
pub struct AuditLogQueryParams {
    pub event_type: Option<String>,
    pub actor_id: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_org_audit_logs(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
    Query(params): Query<AuditLogQueryParams>,
) -> Result<Json<AuditLogPage>, ApiError> {
    let filter = AuditLogFilter {
        org_id: Some(org_id),
        event_type: params.event_type.filter(|s| !s.trim().is_empty()),
        actor_id: params.actor_id.filter(|s| !s.trim().is_empty()),
        since: params.since,
        until: params.until,
        limit: params.limit.unwrap_or(50),
        offset: params.offset.unwrap_or(0),
    };
    let page = core.storage.audit_logs.query(&filter).await?;
    Ok(Json(page))
}

// ---- Sandboxed Wasm Hooks ----

#[derive(Debug, Deserialize)]
pub struct CreateWasmHookRequest {
    pub name: String,
    pub hook_type: HookType,
    /// Base64-encoded `.wasm` binary bytes.
    pub wasm_base64: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub fuel_limit: Option<u64>,
    pub timeout_ms: Option<u32>,
}

fn default_enabled() -> bool {
    true
}

pub async fn create_wasm_hook(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateWasmHookRequest>,
) -> Result<(StatusCode, Json<WasmHook>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "hook name is required".to_string(),
        )));
    }
    let wasm_bytes = STANDARD
        .decode(req.wasm_base64.trim())
        .map_err(|e| DomainError::InvalidRequest(format!("invalid wasm_base64: {e}")))?;

    core.wasm.validate_module(&wasm_bytes)?;

    let now = Utc::now();
    let hook = WasmHook {
        id: WasmHookId::new(),
        org_id,
        name: req.name.trim().to_string(),
        hook_type: req.hook_type,
        wasm_bytes,
        enabled: req.enabled,
        fuel_limit: req.fuel_limit.unwrap_or(DEFAULT_FUEL_LIMIT).clamp(1_000, 50_000_000),
        timeout_ms: req.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS).clamp(5, 1_000),
        created_at: now,
        updated_at: now,
    };

    core.storage.wasm_hooks.create(&hook).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "wasm_hook.created",
                json!({
                    "hook_id": hook.id,
                    "name": hook.name,
                    "hook_type": hook.hook_type.as_str(),
                    "fuel_limit": hook.fuel_limit,
                    "timeout_ms": hook.timeout_ms,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(hook)))
}

pub async fn list_wasm_hooks(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<WasmHook>>, ApiError> {
    Ok(Json(core.storage.wasm_hooks.list_by_org(org_id).await?))
}

pub async fn delete_wasm_hook(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(hook_id): Path<WasmHookId>,
) -> Result<StatusCode, ApiError> {
    let existing = core.storage.wasm_hooks.get_by_id(hook_id).await?;
    let deleted = core.storage.wasm_hooks.delete(hook_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "wasm hook '{hook_id}' not found"
        ))));
    }
    if let Some(hook) = existing {
        let meta = extract_request_meta(&headers);
        core.audit
            .record(
                AuditLogEntry::new(
                    Some(hook.org_id),
                    Some(principal.actor_id),
                    "wasm_hook.deleted",
                    json!({ "hook_id": hook.id, "name": hook.name }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}
