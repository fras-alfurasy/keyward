use crate::api::error::ApiError;
use crate::api::middleware::{build_session_cookie, extract_request_meta};
use crate::core::auth::LoginContext;
use crate::core::flow::{FlowSubmitInput, FlowView, StartFlowInput};
use crate::core::CoreServices;
use crate::domain::error::DomainError;
use crate::domain::ids::FlowId;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

pub async fn start_flow(
    State(core): State<CoreServices>,
    Json(req): Json<StartFlowInput>,
) -> Result<(StatusCode, Json<FlowView>), ApiError> {
    let view = core.flows.start(req).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub async fn get_flow(
    State(core): State<CoreServices>,
    Path(flow_id): Path<FlowId>,
) -> Result<Json<FlowView>, ApiError> {
    let view = core.flows.get(flow_id).await?;
    Ok(Json(view))
}

pub async fn submit_flow(
    State(core): State<CoreServices>,
    headers: HeaderMap,
    Path(flow_id): Path<FlowId>,
    Json(req): Json<FlowSubmitInput>,
) -> Result<Response, ApiError> {
    let meta = extract_request_meta(&headers);
    let outcome = core
        .flows
        .submit(
            flow_id,
            req,
            LoginContext {
                ip_address: meta.ip_address,
                user_agent: meta.user_agent,
            },
        )
        .await?;

    let mut resp = Json(outcome.view).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    if let Some(session_token) = outcome.new_session_token {
        let cookie = build_session_cookie(
            &session_token,
            core.config.tokens.session_ttl_secs,
            core.config.secure_cookies(),
        );
        resp.headers_mut().insert(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie)
                .map_err(|e| DomainError::Internal(format!("invalid cookie header: {e}")))?,
        );
    }

    Ok(resp)
}
