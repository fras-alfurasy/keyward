use crate::api::error::ApiError;
use crate::api::middleware::{
    build_session_cookie, clear_session_cookie, extract_csrf_header, extract_request_meta,
    extract_session_cookie,
};
use crate::core::auth::LoginContext;
use crate::core::crypto::constant_time_eq;
use crate::core::passkey::{PasskeyAuthenticationStart, PasskeyRegistrationStart};
use crate::core::totp::{TotpEnrollmentOutput, TotpStatus, TotpVerificationMethod};
use crate::core::CoreServices;
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, PasskeyRecordId, SessionId, WebAuthnChallengeId};
use crate::domain::session::Session;
use crate::domain::user::{User, UserPasskey};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub org_id: Option<OrgId>,
    pub org_slug: Option<String>,
    /// Email address or username.
    pub identifier: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub user: User,
    pub session_id: SessionId,
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
}

pub async fn login(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let meta = extract_request_meta(&headers);
    core.rate_limiter
        .check_ip(meta.ip_address.as_deref(), "/auth/login")?;
    let org_scope = req
        .org_slug
        .as_deref()
        .map(str::to_string)
        .or_else(|| req.org_id.map(|id| id.to_string()))
        .unwrap_or_default();
    core.rate_limiter
        .check_account(&format!("{org_scope}:{}", req.identifier), "/auth/login")?;

    let login_ctx = LoginContext {
        ip_address: meta.ip_address,
        user_agent: meta.user_agent,
    };

    let output = match core
        .auth
        .login_with_password(
            req.org_id,
            req.org_slug.as_deref(),
            &req.identifier,
            &req.password,
            login_ctx.clone(),
        )
        .await
    {
        Ok(out) => out,
        Err(DomainError::Unauthorized(orig_err)) => {
            // Fall back to pure-Rust LDAP / Active Directory bind-auth pass-through if configured
            let resolved_org = match (req.org_id, req.org_slug.as_deref()) {
                (Some(id), _) => Some(id),
                (None, Some(slug)) => core.storage.orgs.get_by_slug(slug).await?.map(|o| o.id),
                (None, None) => None,
            };
            if let Some(oid) = resolved_org {
                if let Some(ldap_user) = core
                    .ldap
                    .try_bind_auth(oid, &req.identifier, &req.password)
                    .await?
                {
                    core.auth
                        .create_session_for_user(ldap_user, "ldap", login_ctx)
                        .await?
                } else {
                    return Err(ApiError(DomainError::Unauthorized(orig_err)));
                }
            } else {
                return Err(ApiError(DomainError::Unauthorized(orig_err)));
            }
        }
        Err(other) => return Err(ApiError(other)),
    };

    let cookie = build_session_cookie(
        &output.session_token,
        core.config.tokens.session_ttl_secs,
        core.config.secure_cookies(),
    );

    let mut resp = Json(LoginResponse {
        user: output.user,
        session_id: output.session_id,
        csrf_token: output.csrf_token,
        expires_at: output.expires_at,
    })
    .into_response();

    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|e| DomainError::Internal(format!("invalid cookie header: {e}")))?,
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Ok(resp)
}

pub async fn logout(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let raw_session = extract_session_cookie(&headers)
        .ok_or_else(|| DomainError::Unauthorized("missing session cookie".to_string()))?;
    let csrf = extract_csrf_header(&headers);
    let meta = extract_request_meta(&headers);

    core.auth
        .logout(
            &raw_session,
            csrf,
            LoginContext {
                ip_address: meta.ip_address,
                user_agent: meta.user_agent,
            },
        )
        .await?;

    let cleared = clear_session_cookie(core.config.secure_cookies());
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cleared)
            .map_err(|e| DomainError::Internal(format!("invalid cookie header: {e}")))?,
    );
    Ok(resp)
}

async fn require_session(
    core: &CoreServices,
    headers: &HeaderMap,
    verify_csrf: bool,
) -> Result<Session, ApiError> {
    let raw_session = extract_session_cookie(headers)
        .ok_or_else(|| DomainError::Unauthorized("missing session cookie".to_string()))?;
    let session = core.auth.get_active_session(&raw_session).await?;
    if verify_csrf {
        let csrf = extract_csrf_header(headers)
            .ok_or_else(|| DomainError::AccessDenied("missing CSRF token".to_string()))?;
        if !constant_time_eq(csrf.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(ApiError(DomainError::AccessDenied(
                "invalid CSRF token".to_string(),
            )));
        }
    }
    Ok(session)
}

fn login_ctx(headers: &HeaderMap) -> LoginContext {
    let meta = extract_request_meta(headers);
    LoginContext {
        ip_address: meta.ip_address,
        user_agent: meta.user_agent,
    }
}

// ---- WebAuthn Passkeys ----

pub async fn passkey_register_start(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Json<PasskeyRegistrationStart>, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let started = core
        .passkeys
        .start_registration(session.user_id, session.org_id)
        .await?;
    Ok(Json(started))
}

#[derive(Debug, Deserialize)]
pub struct PasskeyRegisterFinishRequest {
    pub challenge_id: WebAuthnChallengeId,
    pub name: Option<String>,
    pub credential: RegisterPublicKeyCredential,
}

pub async fn passkey_register_finish(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<PasskeyRegisterFinishRequest>,
) -> Result<(StatusCode, Json<UserPasskey>), ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let passkey = core
        .passkeys
        .finish_registration(
            session.user_id,
            session.org_id,
            req.challenge_id,
            req.name,
            req.credential,
            login_ctx(&headers),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(passkey)))
}

#[derive(Debug, Deserialize)]
pub struct PasskeyLoginStartRequest {
    pub org_id: Option<OrgId>,
    pub org_slug: Option<String>,
    pub identifier: String,
}

pub async fn passkey_login_start(
    State(core): State<CoreServices>,
    Json(req): Json<PasskeyLoginStartRequest>,
) -> Result<Json<PasskeyAuthenticationStart>, ApiError> {
    let started = core
        .passkeys
        .start_authentication(req.org_id, req.org_slug.as_deref(), &req.identifier)
        .await?;
    Ok(Json(started))
}

#[derive(Debug, Deserialize)]
pub struct PasskeyLoginFinishRequest {
    pub challenge_id: WebAuthnChallengeId,
    pub credential: PublicKeyCredential,
}

pub async fn passkey_login_finish(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<PasskeyLoginFinishRequest>,
) -> Result<Response, ApiError> {
    let output = core
        .passkeys
        .finish_authentication(req.challenge_id, req.credential, login_ctx(&headers))
        .await?;

    let cookie = build_session_cookie(
        &output.session_token,
        core.config.tokens.session_ttl_secs,
        core.config.secure_cookies(),
    );

    let mut resp = Json(LoginResponse {
        user: output.user,
        session_id: output.session_id,
        csrf_token: output.csrf_token,
        expires_at: output.expires_at,
    })
    .into_response();

    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|e| DomainError::Internal(format!("invalid cookie header: {e}")))?,
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Ok(resp)
}

pub async fn list_passkeys(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserPasskey>>, ApiError> {
    let session = require_session(&core, &headers, false).await?;
    let list = core.passkeys.list_user_passkeys(session.user_id).await?;
    Ok(Json(list))
}

pub async fn delete_passkey(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(passkey_id): Path<PasskeyRecordId>,
) -> Result<StatusCode, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    core.passkeys
        .delete_passkey(
            session.user_id,
            session.org_id,
            passkey_id,
            login_ctx(&headers),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- TOTP MFA ----

pub async fn totp_enroll(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let output: TotpEnrollmentOutput = core
        .totp
        .enroll(session.user_id, session.org_id, login_ctx(&headers))
        .await?;

    let mut resp = Json(output).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct TotpCodeRequest {
    pub code: String,
}

#[derive(Debug, Serialize)]
pub struct TotpVerifyResponse {
    pub verified: bool,
    pub method: TotpVerificationMethod,
}

pub async fn totp_confirm(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeRequest>,
) -> Result<StatusCode, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    core.totp
        .confirm_enrollment(session.user_id, &req.code, login_ctx(&headers))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn totp_verify(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeRequest>,
) -> Result<Json<TotpVerifyResponse>, ApiError> {
    let session = require_session(&core, &headers, true).await?;
    let method = core
        .totp
        .verify(session.user_id, &req.code, login_ctx(&headers))
        .await?;
    Ok(Json(TotpVerifyResponse {
        verified: true,
        method,
    }))
}

pub async fn totp_status(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Json<TotpStatus>, ApiError> {
    let session = require_session(&core, &headers, false).await?;
    let status = core.totp.status(session.user_id).await?;
    Ok(Json(status))
}
