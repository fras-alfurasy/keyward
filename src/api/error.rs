use crate::domain::error::DomainError;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

/// RFC 6749 compliant OAuth 2.1 JSON error payload.
#[derive(Debug, Serialize)]
pub struct OAuthErrorBody {
    pub error: &'static str,
    pub error_description: String,
}

/// API error wrapper that renders RFC 6749 JSON payloads on OAuth endpoints
/// and structured JSON errors on management endpoints.
#[derive(Debug)]
pub struct OAuthError(pub DomainError);

impl From<DomainError> for OAuthError {
    fn from(value: DomainError) -> Self {
        Self(value)
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let mut retry_after: Option<u64> = None;
        let (status, code, desc) = match self.0 {
            DomainError::InvalidRequest(d) => (StatusCode::BAD_REQUEST, "invalid_request", d),
            DomainError::InvalidClient(d) => (StatusCode::UNAUTHORIZED, "invalid_client", d),
            DomainError::InvalidGrant(d) => (StatusCode::BAD_REQUEST, "invalid_grant", d),
            DomainError::UnauthorizedClient(d) => {
                (StatusCode::BAD_REQUEST, "unauthorized_client", d)
            }
            DomainError::UnsupportedGrantType(d) => {
                (StatusCode::BAD_REQUEST, "unsupported_grant_type", d)
            }
            DomainError::UnsupportedResponseType(d) => {
                (StatusCode::BAD_REQUEST, "unsupported_response_type", d)
            }
            DomainError::InvalidScope(d) => (StatusCode::BAD_REQUEST, "invalid_scope", d),
            DomainError::AccessDenied(d) => (StatusCode::FORBIDDEN, "access_denied", d),
            DomainError::AuthorizationPending(d) => {
                (StatusCode::BAD_REQUEST, "authorization_pending", d)
            }
            DomainError::SlowDown(d) => (StatusCode::BAD_REQUEST, "slow_down", d),
            DomainError::ExpiredToken(d) => (StatusCode::BAD_REQUEST, "expired_token", d),
            DomainError::Unauthorized(d) => (StatusCode::UNAUTHORIZED, "invalid_token", d),
            DomainError::NotFound(d) => (StatusCode::NOT_FOUND, "not_found", d),
            DomainError::Conflict(d) => (StatusCode::CONFLICT, "conflict", d),
            DomainError::RateLimited {
                retry_after_secs,
                message,
            } => {
                retry_after = Some(retry_after_secs);
                (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded", message)
            }
            DomainError::Storage(d) | DomainError::Crypto(d) | DomainError::Internal(d) => {
                tracing::error!(error = %d, "internal server error during OAuth request");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "an internal server error occurred".to_string(),
                )
            }
        };

        let mut resp = (
            status,
            Json(OAuthErrorBody {
                error: code,
                error_description: desc,
            }),
        )
            .into_response();

        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp.headers_mut()
            .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        if let Some(secs) = retry_after {
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
        }
        if status == StatusCode::UNAUTHORIZED {
            let auth_header = if code == "invalid_client" {
                "Basic realm=\"keyward\""
            } else {
                "Bearer error=\"invalid_token\""
            };
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(auth_header),
            );
        }
        resp
    }
}

#[derive(Debug)]
pub struct ApiError(pub DomainError);

impl From<DomainError> for ApiError {
    fn from(value: DomainError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut retry_after: Option<u64> = None;
        let (status, code, desc) = match self.0 {
            DomainError::InvalidRequest(d) => (StatusCode::BAD_REQUEST, "invalid_request", d),
            DomainError::Unauthorized(d) | DomainError::InvalidClient(d) => {
                (StatusCode::UNAUTHORIZED, "unauthorized", d)
            }
            DomainError::AccessDenied(d) | DomainError::UnauthorizedClient(d) => {
                (StatusCode::FORBIDDEN, "forbidden", d)
            }
            DomainError::NotFound(d) => (StatusCode::NOT_FOUND, "not_found", d),
            DomainError::Conflict(d) => (StatusCode::CONFLICT, "conflict", d),
            DomainError::RateLimited {
                retry_after_secs,
                message,
            } => {
                retry_after = Some(retry_after_secs);
                (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded", message)
            }
            DomainError::InvalidGrant(d)
            | DomainError::UnsupportedGrantType(d)
            | DomainError::UnsupportedResponseType(d)
            | DomainError::InvalidScope(d)
            | DomainError::AuthorizationPending(d)
            | DomainError::SlowDown(d)
            | DomainError::ExpiredToken(d) => (StatusCode::BAD_REQUEST, "bad_request", d),
            DomainError::Storage(d) | DomainError::Crypto(d) | DomainError::Internal(d) => {
                tracing::error!(error = %d, "internal server error during API request");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "an internal server error occurred".to_string(),
                )
            }
        };

        let mut resp = (
            status,
            Json(OAuthErrorBody {
                error: code,
                error_description: desc,
            }),
        )
            .into_response();
        if let Some(secs) = retry_after {
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
        }
        resp
    }
}
