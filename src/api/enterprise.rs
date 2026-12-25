use crate::api::error::ApiError;
use crate::api::middleware::{
    extract_csrf_header, extract_request_meta, extract_session_cookie, AdminPrincipal,
};
use crate::core::auth::DiscoveredOrg;
use crate::core::crypto::{constant_time_eq, generate_random_token, hash_secret_async};
use crate::core::CoreServices;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{
    GroupId, OrgDomainId, OrgId, PatId, PermissionId, ProjectId, RoleId, SessionId, UserId,
};
use crate::domain::policy::{OrgDomain, OrgPolicy, PersonalAccessToken};
use crate::domain::rbac::{Group, GroupMember, GroupRole, Permission, Role, RolePermission};
use crate::domain::session::Session;
use crate::domain::user::User;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

// =========================================================================
// Public Organization Discovery & Branding (Zitadel-Style)
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct DiscoverQuery {
    pub email: Option<String>,
    pub org_slug: Option<String>,
}

pub async fn discover_org(
    State(core): State<CoreServices>,
    Query(q): Query<DiscoverQuery>,
) -> Result<Json<DiscoveredOrg>, ApiError> {
    let discovered = core
        .auth
        .discover_org(q.email.as_deref(), q.org_slug.as_deref())
        .await?;
    Ok(Json(discovered))
}

// =========================================================================
// Self-Service Active Sessions & Personal Access Tokens
// =========================================================================

async fn require_session(
    core: &CoreServices,
    headers: &HeaderMap,
    verify_csrf: bool,
) -> Result<Session, DomainError> {
    let raw = extract_session_cookie(headers)
        .ok_or_else(|| DomainError::Unauthorized("missing session cookie".to_string()))?;
    let session = core.auth.get_active_session(&raw).await?;
    if verify_csrf {
        let csrf = extract_csrf_header(headers)
            .ok_or_else(|| DomainError::AccessDenied("missing CSRF token".to_string()))?;
        if !constant_time_eq(csrf.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(DomainError::AccessDenied("invalid CSRF token".to_string()));
        }
    }
    Ok(session)
}

pub async fn list_my_sessions(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Json<Vec<Session>>, ApiError> {
    let session = require_session(&core, &headers, false).await?;
    let sessions = core.auth.list_active_sessions(session.user_id).await?;
    Ok(Json(sessions))
}

pub async fn revoke_my_session(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(session_id): Path<SessionId>,
) -> Result<StatusCode, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let revoked = core
        .auth
        .revoke_user_session(session.user_id, session_id)
        .await?;
    if !revoked {
        return Err(ApiError(DomainError::NotFound(
            "active session not found".to_string(),
        )));
    }
    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(session.org_id),
                Some(session.user_id.to_string()),
                "session.revoked",
                json!({ "session_id": session_id }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_all_my_sessions(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let revoked = core.auth.revoke_all_user_sessions(session.user_id).await?;
    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(session.org_id),
                Some(session.user_id.to_string()),
                "session.revoked_all",
                json!({ "revoked_count": revoked }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;
    Ok(Json(json!({ "revoked_count": revoked })))
}

#[derive(Debug, Deserialize)]
pub struct CreatePatRequest {
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub expires_in_days: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct CreatedPatResponse {
    pub pat: PersonalAccessToken,
    /// Returned once on creation; never retrievable again.
    pub token: String,
}

async fn issue_pat_for_user(
    core: &CoreServices,
    user: &User,
    actor_id: String,
    headers: &HeaderMap,
    req: CreatePatRequest,
) -> Result<CreatedPatResponse, DomainError> {
    if req.name.trim().is_empty() {
        return Err(DomainError::InvalidRequest(
            "token name is required".to_string(),
        ));
    }
    let raw_secret = format!("kw_pat_{}", generate_random_token(32));
    let token_prefix = raw_secret[..15].to_string();
    let token_hash = hash_secret_async(raw_secret.clone()).await?;
    let now = Utc::now();
    let expires_at = req
        .expires_in_days
        .map(|d| now + Duration::days(d.clamp(1, 365) as i64));
    let scopes = if req.scopes.is_empty() {
        vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ]
    } else {
        req.scopes
    };

    let pat = PersonalAccessToken {
        id: PatId::new(),
        org_id: user.org_id,
        user_id: user.id,
        name: req.name.trim().to_string(),
        token_prefix,
        token_hash,
        scopes,
        expires_at,
        last_used_at: None,
        revoked_at: None,
        created_at: now,
    };
    core.storage.pats.create(&pat).await?;

    let meta = extract_request_meta(headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(user.org_id),
                Some(actor_id),
                "pat.created",
                json!({
                    "pat_id": pat.id,
                    "user_id": user.id,
                    "name": pat.name,
                    "prefix": pat.token_prefix,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(CreatedPatResponse {
        pat,
        token: raw_secret,
    })
}

pub async fn create_my_pat(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<CreatePatRequest>,
) -> Result<(StatusCode, Json<CreatedPatResponse>), ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let user = core
        .storage
        .users
        .get_by_id(session.user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound("user not found".to_string()))?;
    let created = issue_pat_for_user(&core, &user, user.id.to_string(), &headers, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn list_my_pats(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Json<Vec<PersonalAccessToken>>, ApiError> {
    let session = require_session(&core, &headers, false).await?;
    let pats = core.storage.pats.list_by_user(session.user_id).await?;
    Ok(Json(pats))
}

pub async fn revoke_my_pat(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(pat_id): Path<PatId>,
) -> Result<StatusCode, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let pat = core
        .storage
        .pats
        .get_by_id(pat_id)
        .await?
        .ok_or_else(|| DomainError::NotFound("personal access token not found".to_string()))?;
    if pat.user_id != session.user_id {
        return Err(ApiError(DomainError::AccessDenied(
            "token does not belong to user".to_string(),
        )));
    }
    core.storage.pats.revoke(pat_id, Utc::now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// Admin: Permissions & Role-Permission Bindings
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreatePermissionRequest {
    pub name: String,
    pub description: Option<String>,
}

pub async fn create_permission(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(project_id): Path<ProjectId>,
    Json(req): Json<CreatePermissionRequest>,
) -> Result<(StatusCode, Json<Permission>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "permission name is required".to_string(),
        )));
    }
    let project = core
        .storage
        .projects
        .get_by_id(project_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("project '{project_id}' not found")))?;

    let perm = Permission {
        id: PermissionId::new(),
        org_id: project.org_id,
        project_id,
        name: req.name.trim().to_string(),
        description: req.description,
        created_at: Utc::now(),
    };
    core.storage.permissions.create(&perm).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(project.org_id),
                Some(principal.actor_id),
                "permission.created",
                json!({ "permission_id": perm.id, "project_id": project_id, "name": perm.name }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(perm)))
}

pub async fn list_permissions(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(project_id): Path<ProjectId>,
) -> Result<Json<Vec<Permission>>, ApiError> {
    Ok(Json(
        core.storage.permissions.list_by_project(project_id).await?,
    ))
}

pub async fn delete_permission(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(permission_id): Path<PermissionId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.permissions.delete(permission_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "permission '{permission_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn attach_permission_to_role(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path((role_id, permission_id)): Path<(RoleId, PermissionId)>,
) -> Result<StatusCode, ApiError> {
    let role = core
        .storage
        .roles
        .get_by_id(role_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("role '{role_id}' not found")))?;
    let perm = core
        .storage
        .permissions
        .get_by_id(permission_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("permission '{permission_id}' not found")))?;

    if role.project_id != perm.project_id {
        return Err(ApiError(DomainError::InvalidRequest(
            "role and permission must belong to the same project".to_string(),
        )));
    }

    let binding = RolePermission {
        role_id,
        permission_id,
        assigned_at: Utc::now(),
    };
    core.storage.permissions.attach_to_role(&binding).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(role.org_id),
                Some(principal.actor_id),
                "role.permission_attached",
                json!({
                    "role_id": role_id,
                    "role_name": role.name,
                    "permission_id": permission_id,
                    "permission_name": perm.name,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn detach_permission_from_role(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path((role_id, permission_id)): Path<(RoleId, PermissionId)>,
) -> Result<StatusCode, ApiError> {
    let removed = core
        .storage
        .permissions
        .detach_from_role(role_id, permission_id)
        .await?;
    if !removed {
        return Err(ApiError(DomainError::NotFound(
            "role-permission binding not found".to_string(),
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_role_permissions(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(role_id): Path<RoleId>,
) -> Result<Json<Vec<Permission>>, ApiError> {
    Ok(Json(
        core.storage
            .permissions
            .list_role_permissions(role_id)
            .await?,
    ))
}

// =========================================================================
// Admin: User Groups, Memberships & Group-Role Bindings
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub description: Option<String>,
}

pub async fn create_group(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<Group>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "group name is required".to_string(),
        )));
    }
    let now = Utc::now();
    let group = Group {
        id: GroupId::new(),
        org_id,
        name: req.name.trim().to_string(),
        description: req.description,
        created_at: now,
        updated_at: now,
    };
    core.storage.groups.create(&group).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "group.created",
                json!({ "group_id": group.id, "name": group.name }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(group)))
}

pub async fn list_groups(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<Group>>, ApiError> {
    Ok(Json(core.storage.groups.list_by_org(org_id).await?))
}

pub async fn delete_group(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(group_id): Path<GroupId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.groups.delete(group_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "group '{group_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn add_group_member(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path((group_id, user_id)): Path<(GroupId, UserId)>,
) -> Result<StatusCode, ApiError> {
    let group = core
        .storage
        .groups
        .get_by_id(group_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("group '{group_id}' not found")))?;
    let user = core
        .storage
        .users
        .get_by_id(user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;

    if group.org_id != user.org_id {
        return Err(ApiError(DomainError::InvalidRequest(
            "group and user must belong to the same organization".to_string(),
        )));
    }

    core.storage
        .groups
        .add_member(&GroupMember {
            group_id,
            user_id,
            added_at: Utc::now(),
        })
        .await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(group.org_id),
                Some(principal.actor_id),
                "group.member_added",
                json!({ "group_id": group_id, "user_id": user_id }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_group_member(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path((group_id, user_id)): Path<(GroupId, UserId)>,
) -> Result<StatusCode, ApiError> {
    let removed = core.storage.groups.remove_member(group_id, user_id).await?;
    if !removed {
        return Err(ApiError(DomainError::NotFound(
            "group membership not found".to_string(),
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_group_members(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(group_id): Path<GroupId>,
) -> Result<Json<Vec<User>>, ApiError> {
    Ok(Json(core.storage.groups.list_members(group_id).await?))
}

pub async fn assign_group_role(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path((group_id, role_id)): Path<(GroupId, RoleId)>,
) -> Result<StatusCode, ApiError> {
    let group = core
        .storage
        .groups
        .get_by_id(group_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("group '{group_id}' not found")))?;
    let role = core
        .storage
        .roles
        .get_by_id(role_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("role '{role_id}' not found")))?;

    if group.org_id != role.org_id {
        return Err(ApiError(DomainError::InvalidRequest(
            "group and role must belong to the same organization".to_string(),
        )));
    }

    core.storage
        .groups
        .assign_role(&GroupRole {
            group_id,
            role_id,
            assigned_at: Utc::now(),
        })
        .await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(group.org_id),
                Some(principal.actor_id),
                "group.role_assigned",
                json!({ "group_id": group_id, "role_id": role_id, "role_name": role.name }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_group_role(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path((group_id, role_id)): Path<(GroupId, RoleId)>,
) -> Result<StatusCode, ApiError> {
    let removed = core.storage.groups.revoke_role(group_id, role_id).await?;
    if !removed {
        return Err(ApiError(DomainError::NotFound(
            "group role assignment not found".to_string(),
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_group_roles(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(group_id): Path<GroupId>,
) -> Result<Json<Vec<Role>>, ApiError> {
    Ok(Json(core.storage.groups.list_group_roles(group_id).await?))
}

// =========================================================================
// Admin: Org Security Policies & Custom Login Branding
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct UpsertOrgPolicyRequest {
    pub min_password_length: Option<i32>,
    pub require_uppercase: Option<bool>,
    pub require_lowercase: Option<bool>,
    pub require_number: Option<bool>,
    pub require_symbol: Option<bool>,
    pub lockout_max_attempts: Option<i32>,
    pub lockout_duration_secs: Option<i32>,
    pub require_mfa: Option<bool>,
    pub allow_self_signup: Option<bool>,
    pub require_email_verification: Option<bool>,
    pub brand_title: Option<String>,
    pub brand_logo_url: Option<String>,
    pub brand_primary_color: Option<String>,
}

pub async fn get_org_policy(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<OrgPolicy>, ApiError> {
    let policy = core.auth.get_org_policy(org_id).await?;
    Ok(Json(policy))
}

pub async fn upsert_org_policy(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<UpsertOrgPolicyRequest>,
) -> Result<Json<OrgPolicy>, ApiError> {
    let _org = core
        .storage
        .orgs
        .get_by_id(org_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("organization '{org_id}' not found")))?;

    let mut policy = core.auth.get_org_policy(org_id).await?;
    if let Some(v) = req.min_password_length {
        policy.min_password_length = v.clamp(8, 128);
    }
    if let Some(v) = req.require_uppercase {
        policy.require_uppercase = v;
    }
    if let Some(v) = req.require_lowercase {
        policy.require_lowercase = v;
    }
    if let Some(v) = req.require_number {
        policy.require_number = v;
    }
    if let Some(v) = req.require_symbol {
        policy.require_symbol = v;
    }
    if let Some(v) = req.lockout_max_attempts {
        policy.lockout_max_attempts = v.clamp(0, 100);
    }
    if let Some(v) = req.lockout_duration_secs {
        policy.lockout_duration_secs = v.clamp(30, 86_400);
    }
    if let Some(v) = req.require_mfa {
        policy.require_mfa = v;
    }
    if let Some(v) = req.allow_self_signup {
        policy.allow_self_signup = v;
    }
    if let Some(v) = req.require_email_verification {
        policy.require_email_verification = v;
    }
    if let Some(v) = req.brand_title {
        let t = v.trim().to_string();
        policy.brand_title = (!t.is_empty()).then_some(t);
    }
    if let Some(v) = req.brand_logo_url {
        let t = v.trim().to_string();
        policy.brand_logo_url = (!t.is_empty()).then_some(t);
    }
    if let Some(v) = req.brand_primary_color {
        let t = v.trim().to_string();
        policy.brand_primary_color = (!t.is_empty()).then_some(t);
    }
    policy.updated_at = Utc::now();

    core.storage.org_policies.upsert(&policy).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "org.policy_updated",
                json!({
                    "min_password_length": policy.min_password_length,
                    "lockout_max_attempts": policy.lockout_max_attempts,
                    "require_mfa": policy.require_mfa,
                    "allow_self_signup": policy.allow_self_signup,
                    "require_email_verification": policy.require_email_verification,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(Json(policy))
}

// =========================================================================
// Admin: Verified Organization Domains
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateDomainRequest {
    pub domain: String,
    #[serde(default)]
    pub verified: bool,
}

pub async fn create_org_domain(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateDomainRequest>,
) -> Result<(StatusCode, Json<OrgDomain>), ApiError> {
    let clean = req.domain.trim().to_ascii_lowercase();
    if clean.is_empty() || !clean.contains('.') || clean.contains('@') || clean.contains(' ') {
        return Err(ApiError(DomainError::InvalidRequest(
            "valid domain name is required (e.g. acme.com)".to_string(),
        )));
    }
    let now = Utc::now();
    let domain = OrgDomain {
        id: OrgDomainId::new(),
        org_id,
        domain: clean,
        verification_token: format!("keyward-verify={}", generate_random_token(18)),
        verified: req.verified,
        verified_at: req.verified.then_some(now),
        created_at: now,
    };
    core.storage.org_domains.create(&domain).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "org.domain_added",
                json!({ "domain_id": domain.id, "domain": domain.domain, "verified": domain.verified }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(domain)))
}

pub async fn list_org_domains(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<OrgDomain>>, ApiError> {
    Ok(Json(core.storage.org_domains.list_by_org(org_id).await?))
}

pub async fn verify_org_domain(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(domain_id): Path<OrgDomainId>,
) -> Result<Json<OrgDomain>, ApiError> {
    let existing = core
        .storage
        .org_domains
        .get_by_id(domain_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("domain '{domain_id}' not found")))?;

    let now = Utc::now();
    core.storage.org_domains.mark_verified(domain_id, now).await?;

    let updated = OrgDomain {
        verified: true,
        verified_at: Some(now),
        ..existing
    };

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(updated.org_id),
                Some(principal.actor_id),
                "org.domain_verified",
                json!({ "domain_id": updated.id, "domain": updated.domain }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(Json(updated))
}

pub async fn delete_org_domain(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(domain_id): Path<OrgDomainId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.org_domains.delete(domain_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "domain '{domain_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// Admin: User Sessions, Account Unlock & Personal Access Tokens
// =========================================================================

pub async fn admin_list_user_sessions(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(user_id): Path<UserId>,
) -> Result<Json<Vec<Session>>, ApiError> {
    Ok(Json(core.auth.list_active_sessions(user_id).await?))
}

pub async fn admin_revoke_user_sessions(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(user_id): Path<UserId>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = core
        .storage
        .users
        .get_by_id(user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;
    let count = core.auth.revoke_all_user_sessions(user_id).await?;
    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(user.org_id),
                Some(principal.actor_id),
                "session.admin_revoked_all",
                json!({ "user_id": user_id, "revoked_count": count }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;
    Ok(Json(json!({ "revoked_count": count })))
}

pub async fn admin_unlock_user(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(user_id): Path<UserId>,
) -> Result<Json<User>, ApiError> {
    let mut user = core
        .storage
        .users
        .get_by_id(user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;
    core.storage.users.set_lockout_state(user_id, 0, None).await?;
    user.failed_login_attempts = 0;
    user.locked_until = None;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(user.org_id),
                Some(principal.actor_id),
                "user.unlocked",
                json!({ "user_id": user_id }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(Json(user))
}

pub async fn admin_create_user_pat(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(user_id): Path<UserId>,
    Json(req): Json<CreatePatRequest>,
) -> Result<(StatusCode, Json<CreatedPatResponse>), ApiError> {
    let user = core
        .storage
        .users
        .get_by_id(user_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;
    let created = issue_pat_for_user(&core, &user, principal.actor_id, &headers, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn admin_list_user_pats(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(user_id): Path<UserId>,
) -> Result<Json<Vec<PersonalAccessToken>>, ApiError> {
    Ok(Json(core.storage.pats.list_by_user(user_id).await?))
}

pub async fn admin_revoke_pat(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(pat_id): Path<PatId>,
) -> Result<StatusCode, ApiError> {
    let existing = core
        .storage
        .pats
        .get_by_id(pat_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("pat '{pat_id}' not found")))?;
    core.storage.pats.revoke(pat_id, Utc::now()).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(existing.org_id),
                Some(principal.actor_id),
                "pat.revoked",
                json!({ "pat_id": pat_id, "user_id": existing.user_id }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}
