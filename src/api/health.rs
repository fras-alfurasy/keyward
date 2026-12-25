use crate::core::CoreServices;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::time::Instant;

/// Liveness probe: confirms the HTTP server process is responsive.
pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

/// Prometheus metrics scrape endpoint (`text/plain; version=0.0.4`).
pub async fn metrics(State(core): State<CoreServices>) -> Response {
    let body = core.metrics.render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

/// Readiness probe: verifies database connectivity and active signing key availability.
#[tracing::instrument(name = "health.readyz", skip(core))]
pub async fn readyz(State(core): State<CoreServices>) -> Response {
    let start = Instant::now();
    let db_result = core.storage.health.ping().await;
    let db_ms = start.elapsed().as_secs_f64() * 1000.0;

    let db_ok = db_result.is_ok();
    core.metrics
        .record_db_ping(if db_ok { "ok" } else { "error" }, db_ms);

    let jwks = core.keys.public_jwks().await;
    let active_kid = core.keys.active_kid().await;
    let has_keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| !arr.is_empty());

    if db_ok && has_keys {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "database": {
                    "status": "ok",
                    "latency_ms": (db_ms * 100.0).round() / 100.0
                },
                "signing_key": {
                    "status": "ok",
                    "active_kid": active_kid
                }
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
                "database": {
                    "status": if db_ok { "ok" } else { "error" },
                    "error": db_result.err().map(|e| e.to_string())
                },
                "signing_key": {
                    "status": if has_keys { "ok" } else { "missing" }
                }
            })),
        )
            .into_response()
    }
}
