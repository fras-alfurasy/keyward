use crate::api::error::ApiError;
use crate::core::crypto::constant_time_eq;
use crate::core::oidc::{parse_scope_list, RequestMeta};
use crate::core::CoreServices;
use crate::domain::error::DomainError;
use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, COOKIE, USER_AGENT};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

pub const SESSION_COOKIE_NAME: &str = "keyward_session";
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Authenticated admin caller (via static `admin_api_key` or JWT with `keyward:admin` scope).
#[derive(Debug, Clone)]
pub struct AdminPrincipal {
    pub actor_id: String,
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
                });
            }
        }

        if let Ok(claims) = state.oidc.verify_access_token(token).await {
            let scopes = parse_scope_list(Some(&claims.scope));
            if scopes.iter().any(|s| s == "keyward:admin") {
                return Ok(Self {
                    actor_id: claims.sub,
                });
            }
            return Err(ApiError(DomainError::AccessDenied(
                "missing required 'keyward:admin' scope".to_string(),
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
