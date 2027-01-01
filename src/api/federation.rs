use crate::api::error::ApiError;
use crate::api::middleware::{
    build_session_cookie, extract_bearer_token, extract_request_meta, AdminPrincipal,
};
use crate::core::auth::LoginContext;
use crate::core::scim::{ScimGroupPayload, ScimPatchRequest, ScimUserPayload};
use crate::core::CoreServices;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::federation::{
    IdentityProvider, ProviderType, PublicIdentityProvider, ScimToken,
};
use crate::domain::ids::{GroupId, IdpId, OrgId, ScimTokenId, UserId};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::str::FromStr;

// =========================================================================
// Public External SSO Brokering (Google, GitHub, Microsoft, Okta, OIDC)
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct OrgSlugQuery {
    pub org_slug: String,
    pub redirect_after: Option<String>,
}

pub async fn list_public_providers(
    State(core): State<CoreServices>,
    Query(q): Query<OrgSlugQuery>,
) -> Result<Json<Vec<PublicIdentityProvider>>, ApiError> {
    let list = core.sso.list_public_providers(&q.org_slug).await?;
    Ok(Json(list))
}

pub async fn sso_start(
    State(core): State<CoreServices>,
    Path(provider_slug): Path<String>,
    Query(q): Query<OrgSlugQuery>,
) -> Result<Response, ApiError> {
    let auth_url = core
        .sso
        .start_login(&q.org_slug, &provider_slug, q.redirect_after)
        .await?;
    Ok(Redirect::temporary(&auth_url).into_response())
}

#[derive(Debug, Deserialize)]
pub struct SsoCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub format: Option<String>,
}

pub async fn sso_callback(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(provider_slug): Path<String>,
    Query(q): Query<SsoCallbackQuery>,
) -> Result<Response, ApiError> {
    let wants_json = q.format.as_deref() == Some("json")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|a| a.contains("application/json"))
            .unwrap_or(false);

    if let Some(err_code) = q.error.as_deref().filter(|s| !s.trim().is_empty()) {
        let desc = q
            .error_description
            .as_deref()
            .unwrap_or("External SSO sign-in was cancelled or denied");
        if wants_json {
            return Err(ApiError(DomainError::AccessDenied(format!(
                "upstream SSO error '{err_code}': {desc}"
            ))));
        }
        let encoded = serde_urlencoded::to_string([
            ("error", err_code),
            ("error_description", desc),
        ])
        .unwrap_or_default();
        return Ok(Redirect::to(&format!("/login?{encoded}")).into_response());
    }

    let code = q.code.as_deref().filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        DomainError::InvalidRequest("missing required 'code' parameter in SSO callback".to_string())
    })?;
    let state = q.state.as_deref().filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        DomainError::InvalidRequest("missing required 'state' parameter in SSO callback".to_string())
    })?;

    let meta = extract_request_meta(&headers);
    let out = core
        .sso
        .handle_callback(
            &provider_slug,
            code,
            state,
            LoginContext {
                ip_address: meta.ip_address,
                user_agent: meta.user_agent,
            },
        )
        .await?;

    let cookie = build_session_cookie(
        &out.login.session_token,
        core.config.tokens.session_ttl_secs,
        core.config.secure_cookies(),
    );

    let mut resp = if wants_json {
        Json(json!({
            "user": out.login.user,
            "session_id": out.login.session_id,
            "csrf_token": out.login.csrf_token,
            "expires_at": out.login.expires_at,
            "provider_slug": out.provider_slug,
            "jit_created": out.jit_created,
            "linked_existing": out.linked_existing,
        }))
        .into_response()
    } else {
        let dest = out
            .redirect_after
            .unwrap_or_else(|| format!("/login?org_slug={}&sso=ok", out.org_slug));
        Redirect::to(&dest).into_response()
    };

    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|e| DomainError::Internal(format!("invalid cookie header: {e}")))?,
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Ok(resp)
}

// =========================================================================
// Admin: External Identity Providers
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateIdpRequest {
    pub name: String,
    pub slug: String,
    pub provider_type: String,
    pub client_id: String,
    pub client_secret: String,
    pub issuer_url: Option<String>,
    pub authorization_url: Option<String>,
    pub token_url: Option<String>,
    pub userinfo_url: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "default_true")]
    pub auto_create_user: bool,
    #[serde(default)]
    pub auto_link_verified_email: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

pub async fn create_idp(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateIdpRequest>,
) -> Result<(StatusCode, Json<IdentityProvider>), ApiError> {
    let provider_type = ProviderType::from_str(req.provider_type.trim())?;
    let defaults = provider_type.default_endpoints();

    let missing_any_endpoint = req
        .authorization_url
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
        || req
            .token_url
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        || req
            .userinfo_url
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty();

    let discovered = if defaults.is_none() && missing_any_endpoint {
        if let Some(issuer) = req
            .issuer_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(core.sso.discover_oidc_endpoints(issuer).await?)
        } else {
            None
        }
    } else {
        None
    };

    let authorization_url = req
        .authorization_url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| defaults.as_ref().map(|d| d.0.to_string()))
        .or_else(|| discovered.as_ref().map(|d| d.authorization_url.clone()))
        .ok_or_else(|| {
            DomainError::InvalidRequest("authorization_url (or issuer_url for OIDC discovery) is required for this provider_type".to_string())
        })?;
    let token_url = req
        .token_url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| defaults.as_ref().map(|d| d.1.to_string()))
        .or_else(|| discovered.as_ref().map(|d| d.token_url.clone()))
        .ok_or_else(|| {
            DomainError::InvalidRequest("token_url (or issuer_url for OIDC discovery) is required for this provider_type".to_string())
        })?;
    let userinfo_url = req
        .userinfo_url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| defaults.as_ref().map(|d| d.2.to_string()))
        .or_else(|| discovered.as_ref().map(|d| d.userinfo_url.clone()))
        .ok_or_else(|| {
            DomainError::InvalidRequest("userinfo_url (or issuer_url for OIDC discovery) is required for this provider_type".to_string())
        })?;

    let scopes = if !req.scopes.is_empty() {
        req.scopes
    } else if let Some(d) = defaults {
        d.3
    } else {
        vec!["openid".into(), "email".into(), "profile".into()]
    };

    let slug = req.slug.trim().to_ascii_lowercase();
    if slug.is_empty() || req.name.trim().is_empty() || req.client_id.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "name, slug, and client_id are required".to_string(),
        )));
    }

    let now = Utc::now();
    let idp = IdentityProvider {
        id: IdpId::new(),
        org_id,
        name: req.name.trim().to_string(),
        slug,
        provider_type,
        client_id: req.client_id.trim().to_string(),
        client_secret: core.cipher.encrypt(&req.client_secret)?,
        issuer_url: req.issuer_url.filter(|s| !s.trim().is_empty()),
        authorization_url,
        token_url,
        userinfo_url,
        scopes,
        auto_create_user: req.auto_create_user,
        auto_link_verified_email: req.auto_link_verified_email,
        enabled: req.enabled,
        created_at: now,
        updated_at: now,
    };

    core.storage.idps.create(&idp).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "idp.created",
                json!({
                    "idp_id": idp.id,
                    "slug": idp.slug,
                    "provider_type": idp.provider_type.as_str(),
                    "auto_create_user": idp.auto_create_user,
                    "auto_link_verified_email": idp.auto_link_verified_email,
                }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(idp)))
}

pub async fn list_idps(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<IdentityProvider>>, ApiError> {
    Ok(Json(core.storage.idps.list_by_org(org_id).await?))
}

pub async fn delete_idp(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(idp_id): Path<IdpId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.idps.delete(idp_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "identity provider '{idp_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// Admin: SCIM 2.0 Bearer Tokens
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateScimTokenRequest {
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct CreatedScimTokenResponse {
    pub scim_token: ScimToken,
    /// Returned once upon creation.
    pub token: String,
}

pub async fn create_scim_token(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateScimTokenRequest>,
) -> Result<(StatusCode, Json<CreatedScimTokenResponse>), ApiError> {
    let (scim_token, token) = core
        .scim
        .create_token(org_id, &req.name, &principal.actor_id)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedScimTokenResponse { scim_token, token }),
    ))
}

pub async fn list_scim_tokens(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<ScimToken>>, ApiError> {
    Ok(Json(core.storage.scim_tokens.list_by_org(org_id).await?))
}

pub async fn revoke_scim_token(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(token_id): Path<ScimTokenId>,
) -> Result<StatusCode, ApiError> {
    let revoked = core.storage.scim_tokens.revoke(token_id, Utc::now()).await?;
    if !revoked {
        return Err(ApiError(DomainError::NotFound(format!(
            "SCIM token '{token_id}' not found or already revoked"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// SCIM 2.0 Provisioning Protocol Endpoints (/scim/v2/*)
// =========================================================================

fn scim_response(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    resp
}

fn scim_error(err: DomainError) -> Response {
    let (status, detail) = match err {
        DomainError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m),
        DomainError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        DomainError::Conflict(m) => (StatusCode::CONFLICT, m),
        DomainError::InvalidRequest(m) => (StatusCode::BAD_REQUEST, m),
        DomainError::AccessDenied(m) => (StatusCode::FORBIDDEN, m),
        other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    };
    scim_response(
        status,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": status.as_u16().to_string(),
            "detail": detail,
        }),
    )
}

async fn require_scim_org(core: &CoreServices, headers: &HeaderMap) -> Result<OrgId, Response> {
    let raw = extract_bearer_token(headers)
        .ok_or_else(|| scim_error(DomainError::Unauthorized("missing SCIM Bearer token".to_string())))?;
    let (_, org_id) = core.scim.verify_token(raw).await.map_err(scim_error)?;
    Ok(org_id)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimListQuery {
    pub filter: Option<String>,
    pub start_index: Option<usize>,
    pub count: Option<usize>,
}

pub async fn scim_list_users(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Query(q): Query<ScimListQuery>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core
        .scim
        .list_users(
            org_id,
            q.filter.as_deref(),
            q.start_index.unwrap_or(1),
            q.count.unwrap_or(50),
        )
        .await
    {
        Ok(val) => scim_response(StatusCode::OK, val),
        Err(e) => scim_error(e),
    }
}

fn scim_serialize<T: serde::Serialize>(status: StatusCode, value: T) -> Response {
    match serde_json::to_value(value) {
        Ok(v) => scim_response(status, v),
        Err(e) => scim_error(DomainError::Internal(format!(
            "failed to serialize SCIM response: {e}"
        ))),
    }
}

pub async fn scim_create_user(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(payload): Json<ScimUserPayload>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.create_user(org_id, payload).await {
        Ok(user) => scim_serialize(StatusCode::CREATED, user),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_get_user(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(user_id): Path<UserId>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.get_user(org_id, user_id).await {
        Ok(user) => scim_serialize(StatusCode::OK, user),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_replace_user(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(user_id): Path<UserId>,
    Json(payload): Json<ScimUserPayload>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.replace_user(org_id, user_id, payload).await {
        Ok(user) => scim_serialize(StatusCode::OK, user),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_patch_user(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(user_id): Path<UserId>,
    Json(patch): Json<ScimPatchRequest>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.patch_user(org_id, user_id, patch).await {
        Ok(user) => scim_serialize(StatusCode::OK, user),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_delete_user(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(user_id): Path<UserId>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.delete_user(org_id, user_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_list_groups(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Query(q): Query<ScimListQuery>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core
        .scim
        .list_groups(
            org_id,
            q.filter.as_deref(),
            q.start_index.unwrap_or(1),
            q.count.unwrap_or(50),
        )
        .await
    {
        Ok(val) => scim_response(StatusCode::OK, val),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_create_group(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(payload): Json<ScimGroupPayload>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.create_group(org_id, payload).await {
        Ok(group) => scim_serialize(StatusCode::CREATED, group),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_get_group(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(group_id): Path<GroupId>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.get_group(org_id, group_id).await {
        Ok(group) => scim_serialize(StatusCode::OK, group),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_patch_group(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(group_id): Path<GroupId>,
    Json(patch): Json<ScimPatchRequest>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.patch_group(org_id, group_id, patch).await {
        Ok(group) => scim_serialize(StatusCode::OK, group),
        Err(e) => scim_error(e),
    }
}

pub async fn scim_delete_group(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(group_id): Path<GroupId>,
) -> Response {
    let org_id = match require_scim_org(&core, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match core.scim.delete_group(org_id, group_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => scim_error(e),
    }
}
