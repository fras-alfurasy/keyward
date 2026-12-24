use crate::api::auth::LoginResponse;
use crate::api::error::ApiError;
use crate::api::middleware::{build_session_cookie, extract_request_meta, AdminPrincipal};
use crate::core::auth::LoginContext;
use crate::core::crypto::generate_random_token;
use crate::core::lifecycle::{InvitationCreated, RegisterOutput};
use crate::core::CoreServices;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, RoleId, WebhookId};
use crate::domain::lifecycle::{OutboxMessage, WebhookDelivery, WebhookEndpoint};
use crate::domain::user::User;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;

fn ctx_from_headers(headers: &HeaderMap) -> LoginContext {
    let meta = extract_request_meta(headers);
    LoginContext {
        ip_address: meta.ip_address,
        user_agent: meta.user_agent,
    }
}

// =========================================================================
// Public Self-Service User Lifecycle
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub org_slug: Option<String>,
    pub email: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub password: String,
}

pub async fn register(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterOutput>), ApiError> {
    let ctx = ctx_from_headers(&headers);
    core.rate_limiter
        .check_ip(ctx.ip_address.as_deref(), "/auth/register")?;
    core.rate_limiter
        .check_account(&req.email.to_ascii_lowercase(), "/auth/register")?;

    let out = core
        .lifecycle
        .register(
            req.org_slug.as_deref(),
            &req.email,
            req.username.as_deref(),
            req.display_name,
            &req.password,
            ctx,
        )
        .await?;

    Ok((StatusCode::CREATED, Json(out)))
}

#[derive(Debug, Deserialize)]
pub struct VerifyEmailRequest {
    pub token: String,
}

pub async fn verify_email(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<VerifyEmailRequest>,
) -> Result<Json<User>, ApiError> {
    let ctx = ctx_from_headers(&headers);
    core.rate_limiter
        .check_ip(ctx.ip_address.as_deref(), "/auth/verify-email")?;
    let user = core.lifecycle.verify_email(&req.token, ctx).await?;
    Ok(Json(user))
}

#[derive(Debug, Deserialize)]
pub struct PasswordResetRequestPayload {
    pub org_slug: Option<String>,
    pub email: String,
}

pub async fn request_password_reset(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<PasswordResetRequestPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = ctx_from_headers(&headers);
    core.rate_limiter
        .check_ip(ctx.ip_address.as_deref(), "/auth/password-reset/request")?;
    core.rate_limiter
        .check_account(&req.email.to_ascii_lowercase(), "/auth/password-reset/request")?;

    core.lifecycle
        .request_password_reset(req.org_slug.as_deref(), &req.email, ctx)
        .await?;

    Ok(Json(json!({
        "status": "ok",
        "message": "If an account matches that email, a password reset link has been sent."
    })))
}

#[derive(Debug, Deserialize)]
pub struct PasswordResetConfirmPayload {
    pub token: String,
    pub new_password: String,
}

pub async fn confirm_password_reset(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<PasswordResetConfirmPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = ctx_from_headers(&headers);
    core.rate_limiter
        .check_ip(ctx.ip_address.as_deref(), "/auth/password-reset/confirm")?;

    let revoked_sessions = core
        .lifecycle
        .confirm_password_reset(&req.token, &req.new_password, ctx)
        .await?;

    Ok(Json(json!({
        "status": "password_updated",
        "revoked_sessions": revoked_sessions,
    })))
}

#[derive(Debug, Deserialize)]
pub struct MagicLinkRequestPayload {
    pub org_slug: Option<String>,
    pub email: String,
}

pub async fn request_magic_link(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<MagicLinkRequestPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ctx = ctx_from_headers(&headers);
    core.rate_limiter
        .check_ip(ctx.ip_address.as_deref(), "/auth/magic-link/request")?;
    core.rate_limiter
        .check_account(&req.email.to_ascii_lowercase(), "/auth/magic-link/request")?;

    core.lifecycle
        .request_magic_link(req.org_slug.as_deref(), &req.email, ctx)
        .await?;

    Ok(Json(json!({
        "status": "ok",
        "message": "If an account matches that email, a sign-in link and 6-digit code have been sent."
    })))
}

#[derive(Debug, Deserialize)]
pub struct MagicLinkVerifyPayload {
    pub token: Option<String>,
    pub org_slug: Option<String>,
    pub email: Option<String>,
    pub code: Option<String>,
}

pub async fn verify_magic_link(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<MagicLinkVerifyPayload>,
) -> Result<Response, ApiError> {
    let ctx = ctx_from_headers(&headers);
    core.rate_limiter
        .check_ip(ctx.ip_address.as_deref(), "/auth/magic-link/verify")?;

    let output = core
        .lifecycle
        .verify_magic_link(
            req.token.as_deref(),
            req.org_slug.as_deref(),
            req.email.as_deref(),
            req.code.as_deref(),
            ctx,
        )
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

#[derive(Debug, Deserialize)]
pub struct AcceptInvitationRequest {
    pub token: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub password: String,
}

pub async fn accept_invitation(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Json(req): Json<AcceptInvitationRequest>,
) -> Result<(StatusCode, Json<User>), ApiError> {
    let ctx = ctx_from_headers(&headers);
    core.rate_limiter
        .check_ip(ctx.ip_address.as_deref(), "/auth/invitations/accept")?;

    let user = core
        .lifecycle
        .accept_invitation(
            &req.token,
            req.username.as_deref(),
            req.display_name,
            &req.password,
            ctx,
        )
        .await?;

    Ok((StatusCode::CREATED, Json(user)))
}

// =========================================================================
// Admin: Invitations, Dev Outbox & Signed Outbound Webhooks
// =========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateInvitationRequest {
    pub email: String,
    pub role_id: Option<RoleId>,
}

pub async fn create_invitation(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateInvitationRequest>,
) -> Result<(StatusCode, Json<InvitationCreated>), ApiError> {
    let ctx = ctx_from_headers(&headers);
    let inv = core
        .lifecycle
        .create_invitation(org_id, &req.email, req.role_id, &principal.actor_id, ctx)
        .await?;
    Ok((StatusCode::CREATED, Json(inv)))
}

#[derive(Debug, Deserialize)]
pub struct LimitQuery {
    pub limit: Option<i64>,
}

pub async fn list_outbox(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<Vec<OutboxMessage>>, ApiError> {
    let msgs = core
        .storage
        .outbox
        .list_by_org(org_id, q.limit.unwrap_or(50))
        .await?;
    Ok(Json(msgs))
}

pub async fn clear_outbox(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let deleted = core.storage.outbox.clear_by_org(org_id).await?;
    Ok(Json(json!({ "deleted": deleted })))
}

#[derive(Debug, Deserialize)]
pub struct CreateWebhookRequest {
    pub url: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default = "default_webhook_events")]
    pub events: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_webhook_events() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct CreatedWebhookResponse {
    pub webhook: WebhookEndpoint,
    /// Returned once upon creation so the receiver can verify `X-Keyward-Signature`.
    pub signing_secret: String,
}

pub async fn create_webhook(
    State(core): State<CoreServices>,
    principal: AdminPrincipal,
    headers: HeaderMap,
    Path(org_id): Path<OrgId>,
    Json(req): Json<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<CreatedWebhookResponse>), ApiError> {
    let url = req.url.trim().to_string();
    let parsed = url::Url::parse(&url)
        .map_err(|_| DomainError::InvalidRequest("webhook url must be a valid http(s) URL".to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError(DomainError::InvalidRequest(
            "webhook url must use http or https scheme".to_string(),
        )));
    }
    if req.events.is_empty() {
        return Err(ApiError(DomainError::InvalidRequest(
            "at least one event (or '*') must be subscribed".to_string(),
        )));
    }

    let secret = req
        .secret
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("whsec_{}", generate_random_token(24)));

    let now = Utc::now();
    let webhook = WebhookEndpoint {
        id: WebhookId::new(),
        org_id,
        url,
        secret: secret.clone(),
        events: req.events,
        enabled: req.enabled,
        created_at: now,
        updated_at: now,
    };
    core.storage.webhooks.create(&webhook).await?;

    let meta = extract_request_meta(&headers);
    core.audit
        .record(
            AuditLogEntry::new(
                Some(org_id),
                Some(principal.actor_id),
                "webhook.created",
                json!({ "webhook_id": webhook.id, "url": webhook.url, "events": webhook.events }),
            )
            .with_request_context(meta.ip_address, meta.user_agent),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(CreatedWebhookResponse {
            webhook,
            signing_secret: secret,
        }),
    ))
}

pub async fn list_webhooks(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(org_id): Path<OrgId>,
) -> Result<Json<Vec<WebhookEndpoint>>, ApiError> {
    Ok(Json(core.storage.webhooks.list_by_org(org_id).await?))
}

pub async fn delete_webhook(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(webhook_id): Path<WebhookId>,
) -> Result<StatusCode, ApiError> {
    let deleted = core.storage.webhooks.delete(webhook_id).await?;
    if !deleted {
        return Err(ApiError(DomainError::NotFound(format!(
            "webhook '{webhook_id}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_webhook_deliveries(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(webhook_id): Path<WebhookId>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<Vec<WebhookDelivery>>, ApiError> {
    Ok(Json(
        core.storage
            .webhooks
            .list_deliveries(webhook_id, q.limit.unwrap_or(50))
            .await?,
    ))
}

pub async fn test_webhook(
    State(core): State<CoreServices>,
    _principal: AdminPrincipal,
    Path(webhook_id): Path<WebhookId>,
) -> Result<Json<WebhookDelivery>, ApiError> {
    let delivery = core.notifier.send_test_webhook(webhook_id).await?;
    Ok(Json(delivery))
}
