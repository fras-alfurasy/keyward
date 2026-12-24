use thiserror::Error;

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("invalid client: {0}")]
    InvalidClient(String),

    #[error("invalid grant: {0}")]
    InvalidGrant(String),

    #[error("unauthorized client: {0}")]
    UnauthorizedClient(String),

    #[error("unsupported grant type: {0}")]
    UnsupportedGrantType(String),

    #[error("unsupported response type: {0}")]
    UnsupportedResponseType(String),

    #[error("invalid scope: {0}")]
    InvalidScope(String),

    #[error("access denied: {0}")]
    AccessDenied(String),

    #[error("authorization pending: {0}")]
    AuthorizationPending(String),

    #[error("slow down: {0}")]
    SlowDown(String),

    #[error("expired token: {0}")]
    ExpiredToken(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("rate limit exceeded: {message}")]
    RateLimited {
        retry_after_secs: u64,
        message: String,
    },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("internal error: {0}")]
    Internal(String),
}
