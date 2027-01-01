use crate::api::error::OAuthError;
use crate::api::middleware::{
    clear_session_cookie, extract_basic_auth, extract_bearer_token, extract_csrf_header,
    extract_request_meta, extract_session_cookie,
};
use crate::core::crypto::constant_time_eq;
use crate::core::oidc::{AuthorizeParams, GRANT_TYPE_DEVICE_CODE, GRANT_TYPE_TOKEN_EXCHANGE};
use crate::core::CoreServices;
use crate::domain::error::DomainError;
use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use url::Url;

pub async fn discovery(State(core): State<CoreServices>) -> impl IntoResponse {
    Json(core.oidc.discovery_document().await)
}

pub async fn jwks(State(core): State<CoreServices>) -> impl IntoResponse {
    Json(core.oidc.jwks().await)
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeForm {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
    pub csrf_token: Option<String>,
    pub approve: Option<bool>,
}

fn build_authorize_error_redirect(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Result<Response, OAuthError> {
    let mut url = Url::parse(redirect_uri)
        .map_err(|e| DomainError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("error", error);
        pairs.append_pair("error_description", description);
        if let Some(st) = state {
            pairs.append_pair("state", st);
        }
    }
    Ok(Redirect::to(url.as_str()).into_response())
}

pub async fn authorize_get(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Result<Response, OAuthError> {
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("text/html"))
        .unwrap_or(false);

    // Per RFC 6749 §4.1.2.1 & OIDC Core §3.1.2.6: verify client_id + exact redirect_uri FIRST.
    // Never redirect errors to an unverified redirect_uri.
    core.oidc
        .validate_client_and_redirect_uri(&query.client_id, &query.redirect_uri)
        .await?;

    let state_clone = query.state.clone();
    let redirect_uri_clone = query.redirect_uri.clone();

    let params = AuthorizeParams {
        response_type: query.response_type,
        client_id: query.client_id,
        redirect_uri: query.redirect_uri,
        scope: query.scope,
        state: query.state,
        nonce: query.nonce,
        code_challenge: query.code_challenge,
        code_challenge_method: query.code_challenge_method,
        resource: query.resource,
    };

    let validated = match core.oidc.validate_authorize_request(&params).await {
        Ok(v) => v,
        Err(err) if wants_html => {
            let (code, desc) = match &err {
                DomainError::UnsupportedResponseType(d) => ("unsupported_response_type", d.as_str()),
                DomainError::InvalidScope(d) => ("invalid_scope", d.as_str()),
                DomainError::UnauthorizedClient(d) => ("unauthorized_client", d.as_str()),
                DomainError::AccessDenied(d) => ("access_denied", d.as_str()),
                DomainError::InvalidRequest(d) => ("invalid_request", d.as_str()),
                _ => return Err(OAuthError(err)),
            };
            return build_authorize_error_redirect(
                &redirect_uri_clone,
                code,
                desc,
                state_clone.as_deref(),
            );
        }
        Err(err) => return Err(OAuthError(err)),
    };

    let prompts: Vec<&str> = query
        .prompt
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    let prompt_none = prompts.contains(&"none");
    let prompt_login = prompts.contains(&"login");

    // OIDC Core §3.1.2.1: `prompt=none` cannot be combined with other prompt values
    if prompt_none && prompts.len() > 1 {
        return build_authorize_error_redirect(
            &validated.redirect_uri,
            "invalid_request",
            "prompt=none cannot be combined with other prompt values",
            validated.state.as_deref(),
        );
    }

    let session = match extract_session_cookie(&headers) {
        Some(raw_session) => core.auth.get_active_session(&raw_session).await.ok(),
        None => None,
    };

    // OIDC Core §3.1.2.1: enforce `max_age` freshness against real session authentication time
    let session_too_old = match (&session, query.max_age) {
        (Some(s), Some(max_age)) => {
            let age_secs = (chrono::Utc::now() - s.created_at).num_seconds();
            age_secs > max_age as i64
        }
        _ => false,
    };

    let has_valid_org_session = session
        .as_ref()
        .map(|s| s.org_id == validated.org_id && !session_too_old)
        .unwrap_or(false);

    // OIDC Core §3.1.2.1: `prompt=none` MUST NEVER display a login page — return login_required redirect
    if prompt_none && !has_valid_org_session {
        return build_authorize_error_redirect(
            &validated.redirect_uri,
            "login_required",
            "end-user authentication is required",
            validated.state.as_deref(),
        );
    }

    let needs_browser_login = wants_html && (prompt_login || !has_valid_org_session);

    if needs_browser_login {
        let org_slug = core
            .storage
            .orgs
            .get_by_id(validated.org_id)
            .await
            .ok()
            .flatten()
            .map(|o| o.slug)
            .unwrap_or_else(|| "default".to_string());
        let mut login_qs: Vec<(&str, String)> = vec![
            ("org_slug", org_slug),
            ("response_type", "code".to_string()),
            ("client_id", validated.client_id.clone()),
            ("redirect_uri", validated.redirect_uri.clone()),
            ("scope", validated.scopes.join(" ")),
            ("code_challenge", validated.code_challenge.clone()),
            (
                "code_challenge_method",
                validated.code_challenge_method.clone(),
            ),
        ];
        if let Some(st) = &validated.state {
            login_qs.push(("state", st.clone()));
        }
        if let Some(nc) = &validated.nonce {
            login_qs.push(("nonce", nc.clone()));
        }
        if let Some(res) = &validated.resource {
            login_qs.push(("resource", res.clone()));
        }
        let encoded = serde_urlencoded::to_string(&login_qs).unwrap_or_default();
        return Ok(Redirect::to(&format!("/login?{encoded}")).into_response());
    }

    let Some(session) = session.filter(|_| !session_too_old && !prompt_login) else {
        if extract_session_cookie(&headers).is_some() && !session_too_old && !prompt_login {
            return Err(OAuthError(DomainError::Unauthorized(
                "session expired or invalid".to_string(),
            )));
        }
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "login_required",
                "error_description": "user authentication is required before authorizing this client",
                "authorization_request": validated,
            })),
        )
            .into_response());
    };

    let redirect_to = core
        .oidc
        .issue_authorization_code(
            &validated,
            session.user_id,
            session.org_id,
            session.created_at,
            extract_request_meta(&headers),
        )
        .await?;

    Ok(Redirect::to(&redirect_to).into_response())
}

pub async fn authorize_post(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeForm>,
) -> Result<Response, OAuthError> {
    let params = AuthorizeParams {
        response_type: form.response_type,
        client_id: form.client_id,
        redirect_uri: form.redirect_uri,
        scope: form.scope,
        state: form.state,
        nonce: form.nonce,
        code_challenge: form.code_challenge,
        code_challenge_method: form.code_challenge_method,
        resource: form.resource,
    };

    let validated = core.oidc.validate_authorize_request(&params).await?;

    let raw_session = extract_session_cookie(&headers).ok_or_else(|| {
        DomainError::Unauthorized("active user session cookie is required".to_string())
    })?;
    let session = core.auth.get_active_session(&raw_session).await?;

    let provided_csrf = form
        .csrf_token
        .as_deref()
        .or_else(|| extract_csrf_header(&headers))
        .ok_or_else(|| DomainError::AccessDenied("missing CSRF token".to_string()))?;

    if !constant_time_eq(provided_csrf.as_bytes(), session.csrf_token.as_bytes()) {
        return Err(OAuthError(DomainError::AccessDenied(
            "invalid CSRF token".to_string(),
        )));
    }

    if form.approve == Some(false) {
        let mut url = Url::parse(&validated.redirect_uri)
            .map_err(|e| DomainError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("error", "access_denied");
            pairs.append_pair("error_description", "resource owner denied the request");
            if let Some(st) = &validated.state {
                pairs.append_pair("state", st);
            }
        }
        return Ok(Redirect::to(url.as_str()).into_response());
    }

    let redirect_to = core
        .oidc
        .issue_authorization_code(
            &validated,
            session.user_id,
            session.org_id,
            session.created_at,
            extract_request_meta(&headers),
        )
        .await?;

    Ok(Redirect::to(&redirect_to).into_response())
}

#[derive(Debug, Deserialize)]
pub struct TokenRequestForm {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    // RFC 7523 private_key_jwt client assertion parameters
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    // RFC 8693 Token Exchange parameters
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub requested_token_type: Option<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
    // RFC 8628 Device Authorization Grant parameter
    pub device_code: Option<String>,
}

pub async fn token(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Form(form): Form<TokenRequestForm>,
) -> Result<Response, OAuthError> {
    let meta = extract_request_meta(&headers);
    core.rate_limiter
        .check_ip(meta.ip_address.as_deref(), "/oauth2/token")?;

    let (client_id, client_secret) =
        resolve_client_credentials(&headers, form.client_id.as_deref(), form.client_secret.as_deref())?;
    if let Some(cid) = client_id.as_deref() {
        core.rate_limiter.check_account(cid, "/oauth2/token")?;
    }
    let client = core
        .oidc
        .authenticate_client_full(
            client_id.as_deref(),
            client_secret.as_deref(),
            form.client_assertion_type.as_deref(),
            form.client_assertion.as_deref(),
        )
        .await?;

    let token_resp = match form.grant_type.as_str() {
        "authorization_code" => {
            let code = form.code.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest("missing required parameter 'code'".to_string())
            })?;
            let redirect_uri = form.redirect_uri.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest("missing required parameter 'redirect_uri'".to_string())
            })?;
            let code_verifier = form.code_verifier.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest(
                    "missing required PKCE parameter 'code_verifier'".to_string(),
                )
            })?;
            core.oidc
                .exchange_authorization_code(&client, code, redirect_uri, code_verifier, meta)
                .await?
        }
        "client_credentials" => {
            core.oidc
                .client_credentials_grant(&client, form.scope.as_deref(), meta)
                .await?
        }
        "refresh_token" => {
            let rt = form.refresh_token.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest(
                    "missing required parameter 'refresh_token'".to_string(),
                )
            })?;
            core.oidc
                .refresh_token_grant(&client, rt, form.scope.as_deref(), meta)
                .await?
        }
        GRANT_TYPE_TOKEN_EXCHANGE => {
            let subject_token = form.subject_token.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest(
                    "missing required parameter 'subject_token'".to_string(),
                )
            })?;
            let subject_token_type = form.subject_token_type.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest(
                    "missing required parameter 'subject_token_type'".to_string(),
                )
            })?;
            let audience = form.audience.as_deref().or(form.resource.as_deref());
            core.oidc
                .token_exchange_grant(
                    &client,
                    subject_token,
                    subject_token_type,
                    form.requested_token_type.as_deref(),
                    form.scope.as_deref(),
                    audience,
                    meta,
                )
                .await?
        }
        GRANT_TYPE_DEVICE_CODE => {
            let device_code = form.device_code.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest("missing required parameter 'device_code'".to_string())
            })?;
            core.oidc
                .device_code_grant(&client, device_code, meta)
                .await?
        }
        other => {
            return Err(OAuthError(DomainError::UnsupportedGrantType(format!(
                "grant_type '{other}' is not supported"
            ))));
        }
    };

    let mut resp = Json(token_resp).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequestForm {
    pub token: String,
    #[allow(dead_code)]
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
}

pub async fn revoke(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Form(form): Form<RevokeRequestForm>,
) -> Result<StatusCode, OAuthError> {
    let (client_id, client_secret) =
        resolve_client_credentials(&headers, form.client_id.as_deref(), form.client_secret.as_deref())?;
    let client = core
        .oidc
        .authenticate_client_full(
            client_id.as_deref(),
            client_secret.as_deref(),
            form.client_assertion_type.as_deref(),
            form.client_assertion.as_deref(),
        )
        .await?;

    core.oidc
        .revoke_token(&client, &form.token, extract_request_meta(&headers))
        .await?;

    Ok(StatusCode::OK)
}

#[derive(Debug, Deserialize)]
pub struct IntrospectRequestForm {
    pub token: String,
    #[allow(dead_code)]
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
}

pub async fn introspect(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Form(form): Form<IntrospectRequestForm>,
) -> Result<Response, OAuthError> {
    let (client_id, client_secret) =
        resolve_client_credentials(&headers, form.client_id.as_deref(), form.client_secret.as_deref())?;
    let client = core
        .oidc
        .authenticate_client_full(
            client_id.as_deref(),
            client_secret.as_deref(),
            form.client_assertion_type.as_deref(),
            form.client_assertion.as_deref(),
        )
        .await?;

    if client.client_type != crate::domain::oauth::ClientType::Confidential {
        return Err(OAuthError(DomainError::UnauthorizedClient(
            "token introspection requires a confidential client".to_string(),
        )));
    }

    let result = core.oidc.introspect_token(&form.token).await?;
    let mut resp = Json(result).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

pub async fn userinfo(
    State(core): State<CoreServices>,
    headers: HeaderMap,
) -> Result<Response, OAuthError> {
    let access_token = extract_bearer_token(&headers).ok_or_else(|| {
        DomainError::Unauthorized("missing Bearer access token".to_string())
    })?;

    let info = if access_token.starts_with("kw_pat_") {
        let (pat, user) = core.auth.verify_pat(access_token).await?;
        core.oidc.userinfo_for_pat(&pat, &user).await?
    } else {
        core.oidc.userinfo(access_token).await?
    };
    let mut resp = Json(info).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

fn resolve_client_credentials(
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Result<(Option<String>, Option<String>), DomainError> {
    let basic = extract_basic_auth(headers)?;
    match (basic, body_client_id, body_client_secret) {
        (Some((basic_id, _)), Some(body_id), Some(_)) => {
            if basic_id != body_id {
                return Err(DomainError::InvalidRequest(
                    "multiple conflicting client authentication methods provided".to_string(),
                ));
            }
            Err(DomainError::InvalidRequest(
                "client must not use both Basic auth and body client_secret".to_string(),
            ))
        }
        (Some((basic_id, basic_secret)), Some(body_id), None) => {
            if basic_id != body_id {
                return Err(DomainError::InvalidRequest(
                    "client_id in body does not match Basic auth".to_string(),
                ));
            }
            Ok((Some(basic_id), Some(basic_secret)))
        }
        (Some((basic_id, basic_secret)), None, _) => Ok((Some(basic_id), Some(basic_secret))),
        (None, id, secret) => Ok((id.map(str::to_string), secret.map(str::to_string))),
    }
}

// =========================================================================
// RFC 8628 Device Authorization Endpoint & User Approval
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct DeviceAuthForm {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub scope: Option<String>,
}

pub async fn device_authorization(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Form(form): Form<DeviceAuthForm>,
) -> Result<Response, OAuthError> {
    let meta = extract_request_meta(&headers);
    core.rate_limiter
        .check_ip(meta.ip_address.as_deref(), "/oauth2/device_authorization")?;

    let (client_id, client_secret) =
        resolve_client_credentials(&headers, form.client_id.as_deref(), form.client_secret.as_deref())?;
    let client = core
        .oidc
        .authenticate_client_full(
            client_id.as_deref(),
            client_secret.as_deref(),
            form.client_assertion_type.as_deref(),
            form.client_assertion.as_deref(),
        )
        .await?;

    let payload = core
        .oidc
        .start_device_authorization(&client, form.scope.as_deref(), meta)
        .await?;

    let mut resp = Json(payload).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct DeviceDecisionRequest {
    pub user_code: String,
    pub approve: bool,
}

pub async fn device_decision(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<DeviceDecisionRequest>,
) -> Result<Json<serde_json::Value>, OAuthError> {
    let raw_session = extract_session_cookie(&headers)
        .ok_or_else(|| DomainError::Unauthorized("sign in required before approving a device".to_string()))?;
    let session = core.auth.get_active_session(&raw_session).await?;

    let csrf = extract_csrf_header(&headers)
        .ok_or_else(|| DomainError::AccessDenied("missing CSRF token".to_string()))?;
    if !constant_time_eq(csrf.as_bytes(), session.csrf_token.as_bytes()) {
        return Err(OAuthError(DomainError::AccessDenied(
            "invalid CSRF token".to_string(),
        )));
    }

    core.oidc
        .decide_device_authorization(
            &req.user_code,
            session.user_id,
            session.org_id,
            req.approve,
            extract_request_meta(&headers),
        )
        .await?;

    Ok(Json(json!({
        "status": if req.approve { "approved" } else { "denied" }
    })))
}

// =========================================================================
// OIDC RP-Initiated Logout (GET/POST /oauth2/logout) + Back-Channel Fan-out
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct OidcLogoutParams {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

async fn handle_oidc_logout(
    core: CoreServices,
    headers: HeaderMap,
    params: OidcLogoutParams,
) -> Result<Response, OAuthError> {
    let raw_session = extract_session_cookie(&headers);
    let (redirect_uri, backchannel_notified) = core
        .oidc
        .rp_initiated_logout(
            raw_session.as_deref(),
            params.id_token_hint.as_deref(),
            params.client_id.as_deref(),
            params.post_logout_redirect_uri.as_deref(),
            params.state.as_deref(),
            extract_request_meta(&headers),
        )
        .await?;

    let cleared = clear_session_cookie(core.config.secure_cookies());
    let mut resp = if let Some(target) = redirect_uri {
        Redirect::to(&target).into_response()
    } else {
        Json(json!({
            "status": "logged_out",
            "backchannel_notified": backchannel_notified,
        }))
        .into_response()
    };

    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cleared)
            .map_err(|e| DomainError::Internal(format!("invalid cookie header: {e}")))?,
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

pub async fn oidc_logout_get(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Query(params): Query<OidcLogoutParams>,
) -> Result<Response, OAuthError> {
    handle_oidc_logout(core, headers, params).await
}

pub async fn oidc_logout_post(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Form(params): Form<OidcLogoutParams>,
) -> Result<Response, OAuthError> {
    handle_oidc_logout(core, headers, params).await
}
