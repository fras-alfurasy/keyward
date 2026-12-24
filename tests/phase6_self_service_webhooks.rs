#![cfg(feature = "sqlite")]

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use axum::Router;
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::AppConfig;
use keyward::core::notifier::NotifierService;
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase6-admin-secret";

async fn setup_app() -> Router {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse("http://127.0.0.1:8080").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());
    cfg.rate_limit.ip_per_minute = 500;
    cfg.rate_limit.account_per_minute = 500;

    let sqlite = Arc::new(
        SqliteStorage::connect_and_migrate(&cfg.database_url)
            .await
            .expect("sqlite init"),
    );
    let storage = Storage::from_backend(sqlite);
    let core = CoreServices::initialize(cfg, storage)
        .await
        .expect("core init");
    build_router(core)
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let txt = String::from_utf8(bytes.to_vec()).unwrap();
    serde_json::from_str(&txt).unwrap_or_else(|e| panic!("invalid json ({e}): {txt}"))
}

async fn admin_post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    if status == StatusCode::NO_CONTENT {
        return (status, Value::Null);
    }
    (status, body_json(resp).await)
}

async fn admin_put(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    (status, body_json(resp).await)
}

async fn admin_get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    (status, body_json(resp).await)
}

async fn public_post(app: &Router, uri: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    (status, headers, body_json(resp).await)
}

fn extract_query_param(raw_url: &str, key: &str) -> String {
    let parsed = Url::parse(raw_url).expect("valid action_url");
    parsed
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| panic!("missing query param '{key}' in '{raw_url}'"))
}

fn extract_cookie_pair(headers: &HeaderMap) -> String {
    let set_cookie = headers
        .get(header::SET_COOKIE)
        .expect("missing Set-Cookie")
        .to_str()
        .unwrap();
    set_cookie.split(';').next().unwrap().to_string()
}

#[tokio::test]
async fn test_self_signup_dev_outbox_and_email_verification_gate() {
    let app = setup_app().await;

    let (st, org) = admin_post(
        &app,
        "/api/v1/orgs",
        json!({ "name": "Acme Corp", "slug": "acme" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let org_id = org["id"].as_str().unwrap();

    // Require email verification before password sign-in
    let (st, pol) = admin_put(
        &app,
        &format!("/api/v1/orgs/{org_id}/policy"),
        json!({
            "allow_self_signup": true,
            "require_email_verification": true,
            "min_password_length": 10
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pol["require_email_verification"], true);

    // Weak password rejected by org policy
    let (st, _, _) = public_post(
        &app,
        "/auth/register",
        json!({
            "org_slug": "acme",
            "email": "newuser@acme.test",
            "password": "short"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid self-registration succeeds and dispatches email to Dev Outbox
    let (st, _, reg) = public_post(
        &app,
        "/auth/register",
        json!({
            "org_slug": "acme",
            "email": "newuser@acme.test",
            "display_name": "New User",
            "password": "StrongPassword123!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(reg["user"]["email_verified"], false);
    assert_eq!(reg["email_verification_required"], true);

    // Password login blocked before email verification
    let (st, _, _) = public_post(
        &app,
        "/auth/login",
        json!({
            "org_slug": "acme",
            "identifier": "newuser@acme.test",
            "password": "StrongPassword123!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Inspect Dev Outbox and extract verification token
    let (st, outbox) = admin_get(&app, &format!("/api/v1/orgs/{org_id}/outbox")).await;
    assert_eq!(st, StatusCode::OK);
    let msgs = outbox.as_array().unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["purpose"], "email_verify");
    let verify_token = extract_query_param(msgs[0]["action_url"].as_str().unwrap(), "verify_token");

    // Verify email
    let (st, _, verified_user) = public_post(
        &app,
        "/auth/verify-email",
        json!({ "token": verify_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(verified_user["email_verified"], true);

    // Replaying single-use verification token must fail
    let (st, _, _) = public_post(
        &app,
        "/auth/verify-email",
        json!({ "token": verify_token }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Password login now succeeds
    let (st, _, login_res) = public_post(
        &app,
        "/auth/login",
        json!({
            "org_slug": "acme",
            "identifier": "newuser@acme.test",
            "password": "StrongPassword123!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login_res["user"]["email"], "newuser@acme.test");

    // Disable self-signup -> new registrations blocked
    let (st, _) = admin_put(
        &app,
        &format!("/api/v1/orgs/{org_id}/policy"),
        json!({ "allow_self_signup": false }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = public_post(
        &app,
        "/auth/register",
        json!({
            "org_slug": "acme",
            "email": "blocked@acme.test",
            "password": "StrongPassword123!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_password_reset_revokes_active_sessions() {
    let app = setup_app().await;

    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "Beta", "slug": "beta" })).await;
    let org_id = org["id"].as_str().unwrap();

    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "alice@beta.test",
            "username": "alice",
            "password": "OldPassword123!",
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Login to establish an active session
    let (st, headers, _) = public_post(
        &app,
        "/auth/login",
        json!({
            "org_slug": "beta",
            "identifier": "alice@beta.test",
            "password": "OldPassword123!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_cookie_pair(&headers);

    // Anti-enumeration: unknown email returns 200 OK
    let (st, _, _) = public_post(
        &app,
        "/auth/password-reset/request",
        json!({ "org_slug": "beta", "email": "ghost@beta.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Request password reset for alice
    let (st, _, _) = public_post(
        &app,
        "/auth/password-reset/request",
        json!({ "org_slug": "beta", "email": "alice@beta.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, outbox) = admin_get(&app, &format!("/api/v1/orgs/{org_id}/outbox")).await;
    let reset_token = extract_query_param(outbox[0]["action_url"].as_str().unwrap(), "reset_token");

    // Confirm password reset
    let (st, _, res) = public_post(
        &app,
        "/auth/password-reset/confirm",
        json!({
            "token": reset_token,
            "new_password": "BrandNewPassword999!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["revoked_sessions"], 1);

    // Prior session cookie must now be rejected
    let sess_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/sessions")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), StatusCode::UNAUTHORIZED);

    // Old password fails, new password succeeds
    let (st, _, _) = public_post(
        &app,
        "/auth/login",
        json!({ "org_slug": "beta", "identifier": "alice", "password": "OldPassword123!" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = public_post(
        &app,
        "/auth/login",
        json!({ "org_slug": "beta", "identifier": "alice", "password": "BrandNewPassword999!" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn test_magic_link_and_six_digit_otp_passwordless_login() {
    let app = setup_app().await;

    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "Gamma", "slug": "gamma" })).await;
    let org_id = org["id"].as_str().unwrap();

    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "magic@gamma.test",
            "username": "magic",
            "password": "Password123!",
            "email_verified": false
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. Request magic link + 6-digit OTP and sign in with OTP code
    let (st, _, _) = public_post(
        &app,
        "/auth/magic-link/request",
        json!({ "org_slug": "gamma", "email": "magic@gamma.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, outbox) = admin_get(&app, &format!("/api/v1/orgs/{org_id}/outbox")).await;
    let otp = outbox[0]["otp_code"].as_str().unwrap().to_string();
    assert_eq!(otp.len(), 6);

    let (st, headers, login) = public_post(
        &app,
        "/auth/magic-link/verify",
        json!({ "org_slug": "gamma", "email": "magic@gamma.test", "code": otp }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login["user"]["email_verified"], true);
    assert!(headers.get(header::SET_COOKIE).is_some());

    // Replaying same OTP fails
    let (st, _, _) = public_post(
        &app,
        "/auth/magic-link/verify",
        json!({ "org_slug": "gamma", "email": "magic@gamma.test", "code": otp }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Request another magic link and sign in via magic_token URL param
    let (st, _, _) = public_post(
        &app,
        "/auth/magic-link/request",
        json!({ "org_slug": "gamma", "email": "magic@gamma.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, outbox2) = admin_get(&app, &format!("/api/v1/orgs/{org_id}/outbox")).await;
    let magic_token = extract_query_param(outbox2[0]["action_url"].as_str().unwrap(), "magic_token");

    let (st, headers2, _) = public_post(
        &app,
        "/auth/magic-link/verify",
        json!({ "token": magic_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(headers2.get(header::SET_COOKIE).is_some());
}

#[tokio::test]
async fn test_org_invitation_auto_assigns_role() {
    let app = setup_app().await;

    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "Delta", "slug": "delta" })).await;
    let org_id = org["id"].as_str().unwrap();

    let (_, proj) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({ "name": "Core", "slug": "core" }),
    )
    .await;
    let proj_id = proj["id"].as_str().unwrap();

    let (_, role) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/roles"),
        json!({ "name": "billing-editor", "description": "Can edit billing" }),
    )
    .await;
    let role_id = role["id"].as_str().unwrap();

    // Admin invites user with role_id
    let (st, inv) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/invitations"),
        json!({ "email": "invited@delta.test", "role_id": role_id }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let invite_token = extract_query_param(inv["accept_url"].as_str().unwrap(), "invite_token");

    // User accepts invitation
    let (st, _, user) = public_post(
        &app,
        "/auth/invitations/accept",
        json!({
            "token": invite_token,
            "display_name": "Invited Teammate",
            "password": "InvitePassword123!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(user["email"], "invited@delta.test");
    assert_eq!(user["email_verified"], true);
    let user_id = user["id"].as_str().unwrap();

    // Verify invited role was automatically assigned
    let (st, roles) = admin_get(&app, &format!("/api/v1/users/{user_id}/roles")).await;
    assert_eq!(st, StatusCode::OK);
    let role_names: Vec<&str> = roles
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(role_names, vec!["billing-editor"]);
}

#[tokio::test]
async fn test_hmac_signed_outbound_webhooks_and_docs_route() {
    #[derive(Clone)]
    struct ReceivedHook {
        event: String,
        signature: String,
        body: Vec<u8>,
    }

    let captured: Arc<Mutex<Vec<ReceivedHook>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = captured.clone();

    let receiver = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let store = captured_clone.clone();
            async move {
                let event = headers
                    .get("X-Keyward-Event")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let signature = headers
                    .get("X-Keyward-Signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                store.lock().await.push(ReceivedHook {
                    event,
                    signature,
                    body: body.to_vec(),
                });
                StatusCode::OK
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, receiver).await.unwrap();
    });

    let app = setup_app().await;
    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "Echo", "slug": "echo" })).await;
    let org_id = org["id"].as_str().unwrap();

    // Register webhook
    let (st, created) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/webhooks"),
        json!({
            "url": format!("http://{addr}/hook"),
            "events": ["user.registered", "webhook.test"],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let webhook_id = created["webhook"]["id"].as_str().unwrap();
    let signing_secret = created["signing_secret"].as_str().unwrap().to_string();
    assert!(signing_secret.starts_with("whsec_"));

    // Send test ping
    let (st, test_delivery) =
        admin_post(&app, &format!("/api/v1/webhooks/{webhook_id}/test"), json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(test_delivery["response_status"], 200);

    // Trigger live user.registered event
    let (st, _, _) = public_post(
        &app,
        "/auth/register",
        json!({
            "org_slug": "echo",
            "email": "hooked@echo.test",
            "password": "WebhookPassword123!"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Verify receiver got both signed deliveries with valid HMAC-SHA256 signatures
    let received = captured.lock().await;
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].event, "webhook.test");
    assert_eq!(received[1].event, "user.registered");
    for item in received.iter() {
        assert!(
            NotifierService::verify_signature(&signing_secret, &item.body, &item.signature),
            "HMAC signature verification failed for event {}",
            item.event
        );
        assert!(
            !NotifierService::verify_signature("wrong-secret", &item.body, &item.signature),
            "Wrong secret must fail HMAC verification"
        );
    }

    // Verify delivery log endpoint lists both attempts
    let (st, deliveries) =
        admin_get(&app, &format!("/api/v1/webhooks/{webhook_id}/deliveries")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deliveries.as_array().unwrap().len(), 2);

    // Verify new docs route serves 200 OK
    let docs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/docs/self-service-webhooks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(docs_resp.status(), StatusCode::OK);

    server_handle.abort();
}
