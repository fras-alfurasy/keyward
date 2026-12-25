use crate::api::error::ApiError;
use crate::api::middleware::{
    build_session_cookie, extract_request_meta, extract_session_cookie, AdminPrincipal,
};
use crate::core::auth::LoginContext;
use crate::core::ldap::{LdapSyncReport, LdapTestResult};
use crate::core::CoreServices;
use crate::domain::audit::AuditLogEntry;
use crate::domain::enterprise_protocols::{
    LdapDirectory, PublicSamlIdp, SamlIdentityProvider, SamlServiceProvider, SamlSigningKey,
};
use crate::domain::error::DomainError;
use crate::domain::ids::{LdapDirectoryId, OrgId, SamlIdpId, SamlSpId};
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

// =========================================================================
// Admin: Pure-Rust LDAP / Active Directory Federation
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateLdapDirRequest {
    pub name: String,
    pub slug: String,
    pub server_url: String,
    #[serde(default)]
    pub start_tls: bool,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    pub group_filter: Option<String>,
    #[serde(default = "default_email_attr")]
    pub email_attr: String,
    #[serde(default = "default_username_attr")]
    pub username_attr: String,
    #[serde(default = "default_display_attr")]
    pub display_name_attr: String,
    #[serde(default = "default_group_name_attr")]
    pub group_name_attr: String,
    #[serde(default = "default_group_member_attr")]
    pub group_member_attr: String,
    #[serde(default)]
    pub sync_interval_secs: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_user_filter() -> String {
    "(&(objectClass=inetOrgPerson)(|(uid={username})(mail={username})))".to_string()
}
fn default_email_attr() -> String {
    "mail".to_string()
}
fn default_username_attr() -> String {
    "uid".to_string()
}
fn default_display_attr() -> String {
    "cn".to_string()
}
fn default_group_name_attr() -> String {
    "cn".to_string()
}
fn default_group_member_attr() -> String {
    "member".to_string()
}
fn default_true() -> bool {
    true
}

pub async fn create_ldap_directory(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateLdapDirRequest>,
) -> Result<(StatusCode, Json<LdapDirectory>), ApiError> {
    let url_lower = req.server_url.trim().to_ascii_lowercase();
    if !url_lower.starts_with("ldap://") && !url_lower.starts_with("ldaps://") {
        return Err(ApiError(DomainError::InvalidRequest(
            "server_url must start with ldap:// or ldaps://".to_string(),
        )));
    }
    let slug = req.slug.trim().to_ascii_lowercase();
    if slug.is_empty() || req.name.trim().is_empty() || req.base_dn.trim().is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "name, slug, and base_dn are required".to_string(),
        )));
    }

    let now = Utc::now();
    let dir = LdapDirectory {
        id: LdapDirectoryId::new(),
        org_id,
        name: req.name.trim().to_string(),
        slug,
        server_url: req.server_url.trim().to_string(),
        start_tls: req.start_tls,
        bind_dn: req.bind_dn.trim().to_string(),
        bind_password: core.cipher.encrypt(&req.bind_password)?,
        base_dn: req.base_dn.trim().to_string(),
        user_filter: req.user_filter,
        group_filter: req.group_filter.filter(|s| !s.trim().is_empty()),
        email_attr: req.email_attr,
        username_attr: req.username_attr,
        display_name_attr: req.display_name_attr,
        group_name_attr: req.group_name_attr,
        group_member_attr: req.group_member_attr,
        sync_interval_secs: req.sync_interval_secs.max(0),
        last_synced_at: None,
        enabled: req.enabled,
        created_at: now,
        updated_at: now,
    };

    core.storage.ldap_directories.create(&dir).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "ldap.directory_created",
                json!({ "directory_id": dir.id, "slug": dir.slug, "server_url": dir.server_url }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(dir)))
}

pub async fn list_ldap_directories(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<LdapDirectory>>, ApiError> {
    Ok(Json(core.storage.ldap_directories.list_by_org(org_id).await?))
}

pub async fn delete_ldap_directory(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(dir_id): Path<LdapDirectoryId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.ldap_directories.delete(dir_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "LDAP directory '{dir_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_ldap_directory(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(dir_id): Path<LdapDirectoryId>,
) -> Result<Json<LdapTestResult>, ApiError> {
    let res = core.ldap.test_connection(dir_id).await?;
    Ok(Json(res))
}

pub async fn sync_ldap_directory(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    Path(dir_id): Path<LdapDirectoryId>,
) -> Result<Json<LdapSyncReport>, ApiError> {
    let report = core.ldap.sync_directory(dir_id, &principal.actor_id).await?;
    Ok(Json(report))
}

// =========================================================================
// Admin: SAML 2.0 Service Providers, Identity Providers & X.509 Key Rotation
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateSamlSpRequest {
    pub name: String,
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    #[serde(default = "default_name_id_format")]
    pub name_id_format: String,
    #[serde(default = "default_true")]
    pub sign_assertions: bool,
    #[serde(default)]
    pub attribute_mapping: HashMap<String, String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_name_id_format() -> String {
    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string()
}

pub async fn create_saml_sp(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateSamlSpRequest>,
) -> Result<(StatusCode, Json<SamlServiceProvider>), ApiError> {
    if req.name.trim().is_empty() || req.entity_id.trim().is_empty() || req.acs_url.trim().is_empty()
    {
        return Err(ApiError(DomainError::InvalidRequest(
            "name, entity_id, and acs_url are required".to_string(),
        )));
    }
    let now = Utc::now();
    let sp = SamlServiceProvider {
        id: SamlSpId::new(),
        org_id,
        name: req.name.trim().to_string(),
        entity_id: req.entity_id.trim().to_string(),
        acs_url: req.acs_url.trim().to_string(),
        slo_url: req.slo_url.filter(|s| !s.trim().is_empty()),
        name_id_format: req.name_id_format,
        sign_assertions: req.sign_assertions,
        attribute_mapping: req.attribute_mapping,
        enabled: req.enabled,
        created_at: now,
        updated_at: now,
    };
    core.storage.saml.create_sp(&sp).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "saml.sp_created",
                json!({ "sp_id": sp.id, "entity_id": sp.entity_id, "acs_url": sp.acs_url }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(sp)))
}

pub async fn list_saml_sps(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<SamlServiceProvider>>, ApiError> {
    Ok(Json(core.storage.saml.list_sps_by_org(org_id).await?))
}

pub async fn delete_saml_sp(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(sp_id): Path<SamlSpId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.saml.delete_sp(sp_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "SAML SP '{sp_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct CreateSamlIdpRequest {
    pub name: String,
    pub slug: String,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: Option<String>,
    pub x509_cert_pem: String,
    #[serde(default = "default_true")]
    pub auto_create_user: bool,
    #[serde(default)]
    pub auto_link_verified_email: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn create_saml_idp(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateSamlIdpRequest>,
) -> Result<(StatusCode, Json<SamlIdentityProvider>), ApiError> {
    let slug = req.slug.trim().to_ascii_lowercase();
    if slug.is_empty()
        || req.name.trim().is_empty()
        || req.entity_id.trim().is_empty()
        || req.sso_url.trim().is_empty()
        || !req.x509_cert_pem.contains("BEGIN CERTIFICATE")
    {
        return Err(ApiError(DomainError::InvalidRequest(
            "name, slug, entity_id, sso_url, and valid PEM x509_cert_pem are required".to_string(),
        )));
    }
    let now = Utc::now();
    let idp = SamlIdentityProvider {
        id: SamlIdpId::new(),
        org_id,
        name: req.name.trim().to_string(),
        slug,
        entity_id: req.entity_id.trim().to_string(),
        sso_url: req.sso_url.trim().to_string(),
        slo_url: req.slo_url.filter(|s| !s.trim().is_empty()),
        x509_cert_pem: req.x509_cert_pem.trim().to_string(),
        auto_create_user: req.auto_create_user,
        auto_link_verified_email: req.auto_link_verified_email,
        enabled: req.enabled,
        created_at: now,
        updated_at: now,
    };
    core.storage.saml.create_idp(&idp).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "saml.idp_created",
                json!({ "idp_id": idp.id, "slug": idp.slug, "entity_id": idp.entity_id }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((StatusCode::CREATED, Json(idp)))
}

pub async fn list_saml_idps(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<SamlIdentityProvider>>, ApiError> {
    Ok(Json(core.storage.saml.list_idps_by_org(org_id).await?))
}

pub async fn delete_saml_idp(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(idp_id): Path<SamlIdpId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.saml.delete_idp(idp_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "SAML IdP '{idp_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_saml_keys(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
) -> Result<Json<Vec<SamlSigningKey>>, ApiError> {
    principal.require_super_admin()?;
    Ok(Json(core.storage.saml.list_keys().await?))
}

pub async fn rotate_saml_key(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
) -> Result<Json<SamlSigningKey>, ApiError> {
    principal.require_super_admin()?;
    let key = core.saml.rotate_signing_key(&principal.actor_id).await?;
    Ok(Json(key))
}

// =========================================================================
// Public SAML 2.0 Protocol Endpoints (IdP Metadata/SSO & SP Metadata/Login/ACS)
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct OrgSlugQuery {
    pub org_slug: String,
}

pub async fn list_public_saml_idps(
    State(core): State<CoreServices>,
    Query(q): Query<OrgSlugQuery>,
) -> Result<Json<Vec<PublicSamlIdp>>, ApiError> {
    Ok(Json(core.saml.list_public_idps(&q.org_slug).await?))
}

pub async fn saml_idp_metadata(
    State(core): State<CoreServices>,
    Path(org_slug): Path<String>,
) -> Result<Response, ApiError> {
    let xml = core.saml.idp_metadata_xml(&org_slug).await?;
    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct SamlSsoParams {
    #[serde(rename = "SAMLRequest")]
    pub saml_request: Option<String>,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
    /// Optional IdP-initiated SP entity_id when no AuthnRequest is supplied.
    pub sp_entity_id: Option<String>,
    pub format: Option<String>,
}

async fn handle_idp_sso(
    core: CoreServices,
    headers: HeaderMap,
    org_slug: String,
    params: SamlSsoParams,
    deflated: bool,
) -> Result<Response, ApiError> {
    let org = core
        .storage
        .orgs
        .get_by_slug(&org_slug.trim().to_ascii_lowercase())
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;

    let (sp_entity_id, in_response_to): (String, Option<String>) =
        if let Some(req_b64) = params.saml_request.as_deref() {
        #[cfg(feature = "saml")]
        {
            let parsed = crate::core::saml::SamlService::parse_authn_request(req_b64, deflated)?;
            (parsed.issuer, Some(parsed.id))
        }
        #[cfg(not(feature = "saml"))]
        {
            let _ = (req_b64, deflated);
            return Err(ApiError(DomainError::InvalidRequest(
                "SAML feature is disabled".to_string(),
            )));
        }
    } else if let Some(entity_id) = params.sp_entity_id.clone() {
        (entity_id, None)
    } else {
        return Err(ApiError(DomainError::InvalidRequest(
            "provide either SAMLRequest or sp_entity_id".to_string(),
        )));
    };

    let sp = core
        .storage
        .saml
        .get_sp_by_entity_id(org.id, &sp_entity_id)
        .await?
        .ok_or_else(|| {
            DomainError::NotFound(format!(
                "SAML Service Provider '{sp_entity_id}' is not registered in org '{}'",
                org.slug
            ))
        })?;
    if !sp.enabled {
        return Err(ApiError(DomainError::AccessDenied(
            "SAML Service Provider is disabled".to_string(),
        )));
    }

    let Some(raw_session) = extract_session_cookie(&headers) else {
        return Ok(Redirect::to(&format!("/login?org_slug={}", org.slug)).into_response());
    };
    let session = core.auth.get_active_session(&raw_session).await?;
    if session.org_id != org.id {
        return Err(ApiError(DomainError::AccessDenied(
            "active session belongs to a different organization".to_string(),
        )));
    }
    let user = core
        .storage
        .users
        .get_by_id(session.user_id)
        .await?
        .ok_or_else(|| DomainError::Unauthorized("user not found".to_string()))?;

    let out = core
        .saml
        .issue_idp_saml_response(
            &org.slug,
            &sp,
            &user,
            in_response_to.as_deref(),
            params.relay_state,
        )
        .await?;

    if params.format.as_deref() == Some("json") {
        return Ok(Json(json!({
            "acs_url": out.acs_url,
            "SAMLResponse": out.saml_response_b64,
            "RelayState": out.relay_state,
        }))
        .into_response());
    }

    Ok(Html(out.html_form).into_response())
}

pub async fn saml_idp_sso_get(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(org_slug): Path<String>,
    Query(params): Query<SamlSsoParams>,
) -> Result<Response, ApiError> {
    handle_idp_sso(core, headers, org_slug, params, true).await
}

pub async fn saml_idp_sso_post(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(org_slug): Path<String>,
    Form(params): Form<SamlSsoParams>,
) -> Result<Response, ApiError> {
    handle_idp_sso(core, headers, org_slug, params, false).await
}

pub async fn saml_sp_metadata(
    State(core): State<CoreServices>,
    Path((org_slug, idp_slug)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let xml = core.saml.sp_metadata_xml(&org_slug, &idp_slug).await?;
    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct RelayStateQuery {
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

pub async fn saml_sp_login(
    State(core): State<CoreServices>,
    Path((org_slug, idp_slug)): Path<(String, String)>,
    Query(q): Query<RelayStateQuery>,
) -> Result<Response, ApiError> {
    let url = core
        .saml
        .build_sp_authn_redirect(&org_slug, &idp_slug, q.relay_state.as_deref())
        .await?;
    Ok(Redirect::temporary(&url).into_response())
}

#[derive(Debug, Deserialize)]
pub struct SamlAcsForm {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    #[serde(rename = "RelayState")]
    #[allow(dead_code)]
    pub relay_state: Option<String>,
    pub format: Option<String>,
}

pub async fn saml_sp_acs(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path((org_slug, idp_slug)): Path<(String, String)>,
    Form(form): Form<SamlAcsForm>,
) -> Result<Response, ApiError> {
    let meta = extract_request_meta(&headers);
    let out = core
        .saml
        .consume_sp_acs_response(
            &org_slug,
            &idp_slug,
            &form.saml_response,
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

    let wants_json = form.format.as_deref() == Some("json")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|a| a.contains("application/json"))
            .unwrap_or(false);

    let mut resp = if wants_json {
        Json(json!({
            "user": out.login.user,
            "session_id": out.login.session_id,
            "csrf_token": out.login.csrf_token,
            "idp_slug": out.idp_slug,
            "jit_created": out.jit_created,
            "linked_existing": out.linked_existing,
        }))
        .into_response()
    } else {
        Redirect::to(&format!("/login?org_slug={}&sso=ok", out.org_slug)).into_response()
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
