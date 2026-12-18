#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::AppConfig;
use keyward::core::crypto::{generate_random_token, sha256_b64url};
use keyward::core::oidc::{GRANT_TYPE_TOKEN_EXCHANGE, TOKEN_TYPE_ACCESS_TOKEN};
use keyward::core::totp::build_totp;
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase3-admin-secret-key";

struct TestApp {
    router: Router,
    core: CoreServices,
}

async fn setup_app() -> TestApp {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse("https://idp.acme.test").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());

    let sqlite = Arc::new(
        SqliteStorage::connect_and_migrate(&cfg.database_url)
            .await
            .expect("sqlite init"),
    );
    let storage = Storage::from_backend(sqlite);
    let core = CoreServices::initialize(cfg, storage)
        .await
        .expect("core init");
    let router = build_router(core.clone());

    TestApp { router, core }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

async fn admin_post(app: &Router, path: &str, payload: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = if status == StatusCode::NO_CONTENT {
        Value::Null
    } else {
        body_json(resp).await
    };
    (status, body)
}

fn basic_auth(client_id: &str, client_secret: &str) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{client_id}:{client_secret}"))
    )
}

/// Builds a real WebAssembly binary conforming to Keyward's zero-import
/// `memory` + `alloc` + `handle` ABI that returns the given static JSON payload.
fn build_static_json_hook_wasm(response_json: &str) -> Vec<u8> {
    let escaped: String = response_json
        .bytes()
        .map(|b| format!("\\{b:02x}"))
        .collect();
    let len = response_json.len();
    let out_offset: u64 = 1024;
    let packed: i64 = ((out_offset << 32) | (len as u64)) as i64;
    let wat_src = format!(
        r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const {out_offset}) "{escaped}")
          (func (export "alloc") (param $len i32) (result i32)
            i32.const 4096
          )
          (func (export "handle") (param $ptr i32) (param $len i32) (result i64)
            i64.const {packed}
          )
        )
        "#
    );
    wat::parse_str(&wat_src).expect("valid WAT module")
}

/// Builds a malicious infinite-loop Wasm module to verify fuel & timeout sandboxing.
fn build_infinite_loop_wasm() -> Vec<u8> {
    let wat_src = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param $len i32) (result i32)
            i32.const 4096
          )
          (func (export "handle") (param $ptr i32) (param $len i32) (result i64)
            (loop $forever
              br $forever
            )
            i64.const 0
          )
        )
    "#;
    wat::parse_str(wat_src).expect("valid infinite-loop WAT")
}

#[tokio::test]
async fn wasmtime_claim_injection_policy_denial_and_sandbox_limits() {
    let app = setup_app().await;

    // Seed Org, Project, User, and Confidential Client
    let (_, org) = admin_post(
        &app.router,
        "/api/v1/orgs",
        json!({ "name": "Acme Wasm", "slug": "acme-wasm" }),
    )
    .await;
    let org_id = org["id"].as_str().unwrap().to_string();

    let (_, project) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({ "name": "Hooks", "slug": "hooks" }),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();

    let (_, _user) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "eve@acme.test",
            "username": "eve",
            "password": "StrongPassword123!",
            "email_verified": true
        }),
    )
    .await;

    let (_, created_client) = admin_post(
        &app.router,
        &format!("/api/v1/projects/{project_id}/clients"),
        json!({
            "name": "M2M Hook Test Client",
            "client_type": "confidential",
            "allowed_scopes": ["api:read"],
            "grant_types": ["client_credentials"]
        }),
    )
    .await;
    let client_id = created_client["client"]["client_id"].as_str().unwrap();
    let client_secret = created_client["client_secret"].as_str().unwrap();

    // 1. Reject Wasm module that attempts to import host/filesystem capabilities
    let bad_import_wasm = wat::parse_str(
        r#"
        (module
          (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 1024)
          (func (export "handle") (param i32 i32) (result i64) i64.const 0)
        )
        "#,
    )
    .unwrap();
    let (status, _) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/hooks"),
        json!({
            "name": "bad-import",
            "hook_type": "pre_token_issue",
            "wasm_base64": STANDARD.encode(&bad_import_wasm)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 2. Upload valid pre_token_issue claim-injection hook (also tries to overwrite reserved `sub`)
    let claim_wasm = build_static_json_hook_wasm(
        r#"{"allow":true,"add_claims":{"tenant_tier":"enterprise","hook_source":"wasm-claim-hook","sub":"forged-sub"}}"#,
    );
    let (status, hook_rec) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/hooks"),
        json!({
            "name": "inject-tenant-tier",
            "hook_type": "pre_token_issue",
            "wasm_base64": STANDARD.encode(&claim_wasm),
            "fuel_limit": 500000,
            "timeout_ms": 50
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(hook_rec["hook_type"], "pre_token_issue");

    // Issue JWT and verify custom claims injected while reserved `sub` remains protected
    let body = serde_urlencoded::to_string([
        ("grant_type", "client_credentials"),
        ("scope", "api:read"),
    ])
    .unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::AUTHORIZATION, basic_auth(client_id, client_secret))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let token_json = body_json(resp).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let claims = app.core.oidc.verify_access_token(access_token).await.unwrap();
    assert_eq!(claims.sub, client_id, "reserved 'sub' claim must not be overwritten");
    assert_eq!(claims.extra.get("tenant_tier"), Some(&json!("enterprise")));
    assert_eq!(
        claims.extra.get("hook_source"),
        Some(&json!("wasm-claim-hook"))
    );

    // 3. Upload post_login hook denying login with risk policy
    let deny_wasm =
        build_static_json_hook_wasm(r#"{"allow":false,"deny_reason":"blocked_by_risk_policy"}"#);
    let (status, _) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/hooks"),
        json!({
            "name": "risk-deny",
            "hook_type": "post_login",
            "wasm_base64": STANDARD.encode(&deny_wasm)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "acme-wasm",
                        "identifier": "eve@acme.test",
                        "password": "StrongPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let deny_err = body_json(resp).await;
    assert_eq!(deny_err["error_description"], "blocked_by_risk_policy");

    // 4. Verify fuel limit enforcement on infinite loop
    let loop_wasm = build_infinite_loop_wasm();
    let fuel_err = app
        .core
        .wasm
        .execute_raw(loop_wasm.clone(), json!({}), 10_000, 500)
        .await
        .expect_err("infinite loop must hit fuel limit");
    assert!(
        fuel_err.to_string().contains("fuel limit"),
        "expected fuel limit error, got: {fuel_err}"
    );

    // 5. Verify wall-clock epoch timeout enforcement (huge fuel, 25ms timeout)
    let timeout_err = app
        .core
        .wasm
        .execute_raw(loop_wasm, json!({}), u64::MAX / 4, 25)
        .await
        .expect_err("infinite loop must hit execution timeout");
    assert!(
        timeout_err.to_string().contains("timeout"),
        "expected timeout error, got: {timeout_err}"
    );
}

#[tokio::test]
async fn headless_auth_flow_password_totp_consent_to_auth_code() {
    let app = setup_app().await;

    // Seed Org, Project, User, OAuth Client
    let (_, org) = admin_post(
        &app.router,
        "/api/v1/orgs",
        json!({ "name": "Headless Org", "slug": "headless" }),
    )
    .await;
    let org_id = org["id"].as_str().unwrap().to_string();

    let (_, project) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({ "name": "Native App", "slug": "native" }),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();

    let (_, user) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "carol@headless.test",
            "username": "carol",
            "display_name": "Carol Danvers",
            "password": "StrongPassword123!",
            "email_verified": true
        }),
    )
    .await;
    let user_id = user["id"].as_str().unwrap().to_string();

    let redirect_uri = "https://native.headless.test/cb";
    let (_, created_client) = admin_post(
        &app.router,
        &format!("/api/v1/projects/{project_id}/clients"),
        json!({
            "name": "Native Mobile",
            "client_type": "public",
            "redirect_uris": [redirect_uri],
            "allowed_scopes": ["openid", "profile", "email"],
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    let client_id = created_client["client"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Enroll & enable TOTP for Carol so the flow requires password -> totp -> consent -> complete
    let enroll = app
        .core
        .totp
        .enroll(
            user_id.parse().unwrap(),
            org_id.parse().unwrap(),
            keyward::core::auth::LoginContext {
                ip_address: None,
                user_agent: None,
            },
        )
        .await
        .unwrap();
    let totp = build_totp(&enroll.secret_base32, "Headless Org", "carol@headless.test").unwrap();
    let live_code = totp.generate_current().unwrap();
    app.core
        .totp
        .confirm_enrollment(
            user_id.parse().unwrap(),
            &live_code,
            keyward::core::auth::LoginContext {
                ip_address: None,
                user_agent: None,
            },
        )
        .await
        .unwrap();

    // 1. Start headless flow with PKCE S256
    let code_verifier = generate_random_token(48);
    let code_challenge = sha256_b64url(&code_verifier);
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/flows/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "headless",
                        "oauth": {
                            "response_type": "code",
                            "client_id": client_id,
                            "redirect_uri": redirect_uri,
                            "scope": "openid profile email",
                            "state": "flow-state-42",
                            "code_challenge": code_challenge,
                            "code_challenge_method": "S256"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let started = body_json(resp).await;
    let flow_id = started["flow_id"].as_str().unwrap().to_string();
    assert_eq!(started["step"], "password");
    assert!(started["available_actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a == "password"));

    // GET /api/v1/flows/{flow_id}
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/flows/{flow_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["step"], "password");

    // 2. Submit password -> transitions to `totp`
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/flows/{flow_id}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "action": "password",
                        "identifier": "carol@headless.test",
                        "password": "StrongPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let after_pwd = body_json(resp).await;
    assert_eq!(after_pwd["step"], "totp");
    assert_eq!(after_pwd["available_actions"], json!(["totp"]));
    assert_eq!(after_pwd["completed_factors"], json!(["password"]));

    // 3. Submit valid TOTP -> transitions to `consent`
    let code_now = totp.generate_current().unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/flows/{flow_id}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "action": "totp", "code": code_now }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let after_totp = body_json(resp).await;
    assert_eq!(after_totp["step"], "consent");
    assert_eq!(after_totp["available_actions"], json!(["consent"]));
    assert_eq!(after_totp["completed_factors"], json!(["password", "totp"]));

    // 4. Approve consent -> transitions to `complete` with auth code + session cookie
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/flows/{flow_id}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "action": "consent", "approve": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(header::SET_COOKIE).is_some());
    let done = body_json(resp).await;
    assert_eq!(done["step"], "complete");
    let auth_code = done["result"]["authorization_code"]
        .as_str()
        .expect("authorization_code in completed flow")
        .to_string();
    assert_eq!(done["result"]["state"], "flow-state-42");

    // 5. Exchange the headless-issued auth code + PKCE verifier at /oauth2/token
    let token_form = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("client_id", client_id.as_str()),
        ("code", auth_code.as_str()),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier.as_str()),
    ])
    .unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tokens = body_json(resp).await;
    let claims = app
        .core
        .oidc
        .verify_access_token(tokens["access_token"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(claims.sub, user_id);
}

#[tokio::test]
async fn rfc8693_ai_agent_delegation_scope_narrowing_and_audit_chain() {
    let app = setup_app().await;

    // Seed Org, Project, Human User, Web App Client, AI Agent Client, and Sub-Agent Client
    let (_, org) = admin_post(
        &app.router,
        "/api/v1/orgs",
        json!({ "name": "Agentic Corp", "slug": "agentic" }),
    )
    .await;
    let org_id = org["id"].as_str().unwrap().to_string();

    let (_, project) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({ "name": "AI Workspace", "slug": "ai" }),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();

    let (_, human) = admin_post(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "dave@agentic.test",
            "username": "dave",
            "password": "StrongPassword123!",
            "email_verified": true
        }),
    )
    .await;
    let human_id = human["id"].as_str().unwrap().to_string();

    let redirect_uri = "https://workspace.agentic.test/cb";
    let (_, web_client) = admin_post(
        &app.router,
        &format!("/api/v1/projects/{project_id}/clients"),
        json!({
            "name": "Workspace Web",
            "client_type": "public",
            "redirect_uris": [redirect_uri],
            "allowed_scopes": ["openid", "docs:read", "docs:write", "billing:admin"],
            "grant_types": ["authorization_code"]
        }),
    )
    .await;
    let web_client_id = web_client["client"]["client_id"].as_str().unwrap();

    // Primary AI Agent allowed only docs:read, docs:write, and secrets:read (human lacks secrets:read)
    let (_, agent_client) = admin_post(
        &app.router,
        &format!("/api/v1/projects/{project_id}/clients"),
        json!({
            "name": "Research Copilot Agent",
            "client_id": "agent-copilot",
            "client_type": "confidential",
            "allowed_scopes": ["docs:read", "docs:write", "secrets:read"],
            "grant_types": [GRANT_TYPE_TOKEN_EXCHANGE]
        }),
    )
    .await;
    let agent_secret = agent_client["client_secret"].as_str().unwrap();

    // Downstream Sub-Agent allowed only docs:read
    let (_, sub_agent_client) = admin_post(
        &app.router,
        &format!("/api/v1/projects/{project_id}/clients"),
        json!({
            "name": "Summarizer Sub-Agent",
            "client_id": "agent-summarizer",
            "client_type": "confidential",
            "allowed_scopes": ["docs:read"],
            "grant_types": [GRANT_TYPE_TOKEN_EXCHANGE]
        }),
    )
    .await;
    let sub_agent_secret = sub_agent_client["client_secret"].as_str().unwrap();

    // Obtain human user's subject_token via Headless Flow + PKCE
    let verifier = generate_random_token(48);
    let challenge = sha256_b64url(&verifier);
    let start_resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/flows/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "agentic",
                        "oauth": {
                            "response_type": "code",
                            "client_id": web_client_id,
                            "redirect_uri": redirect_uri,
                            "scope": "openid docs:read docs:write billing:admin",
                            "code_challenge": challenge,
                            "code_challenge_method": "S256"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let flow_id = body_json(start_resp).await["flow_id"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/flows/{flow_id}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "action": "password",
                        "identifier": "dave@agentic.test",
                        "password": "StrongPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let consent_resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/flows/{flow_id}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "action": "consent", "approve": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let auth_code = body_json(consent_resp).await["result"]["authorization_code"]
        .as_str()
        .unwrap()
        .to_string();

    let token_resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    serde_urlencoded::to_string([
                        ("grant_type", "authorization_code"),
                        ("client_id", web_client_id),
                        ("code", auth_code.as_str()),
                        ("redirect_uri", redirect_uri),
                        ("code_verifier", verifier.as_str()),
                    ])
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let subject_token = body_json(token_resp).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Escalation attempt #1: agent asks for human's `billing:admin` (not allowed for agent) -> REJECTED
    let esc1 = serde_urlencoded::to_string([
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
        ("scope", "docs:read billing:admin"),
    ])
    .unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::AUTHORIZATION,
                    basic_auth("agent-copilot", agent_secret),
                )
                .body(Body::from(esc1))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "invalid_scope");

    // 2. Escalation attempt #2: agent asks for `secrets:read` (agent allowed, human lacks it) -> REJECTED
    let esc2 = serde_urlencoded::to_string([
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
        ("scope", "secrets:read"),
    ])
    .unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::AUTHORIZATION,
                    basic_auth("agent-copilot", agent_secret),
                )
                .body(Body::from(esc2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "invalid_scope");

    // 3. Valid token exchange (omitting scope computes exact intersection: `docs:read docs:write`)
    let exchange_1 = serde_urlencoded::to_string([
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
        ("audience", "docs-api"),
    ])
    .unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::AUTHORIZATION,
                    basic_auth("agent-copilot", agent_secret),
                )
                .body(Body::from(exchange_1))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let delegated_1 = body_json(resp).await;
    assert_eq!(delegated_1["issued_token_type"], TOKEN_TYPE_ACCESS_TOKEN);
    assert_eq!(delegated_1["scope"], "docs:read docs:write");

    let agent_token = delegated_1["access_token"].as_str().unwrap();
    let claims_1 = app.core.oidc.verify_access_token(agent_token).await.unwrap();
    assert_eq!(claims_1.sub, human_id);
    assert_eq!(claims_1.aud, "docs-api");
    let act_1 = claims_1.act.expect("act claim present");
    assert_eq!(act_1.sub, "agent-copilot");
    assert_eq!(act_1.scope.as_deref(), Some("docs:read docs:write"));
    assert!(act_1.act.is_none());

    // 4. Chained delegation: copilot delegates further narrowed `docs:read` to `agent-summarizer`
    let exchange_2 = serde_urlencoded::to_string([
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token", agent_token),
        ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
        ("scope", "docs:read"),
    ])
    .unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::AUTHORIZATION,
                    basic_auth("agent-summarizer", sub_agent_secret),
                )
                .body(Body::from(exchange_2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let delegated_2 = body_json(resp).await;
    assert_eq!(delegated_2["scope"], "docs:read");

    let claims_2 = app
        .core
        .oidc
        .verify_access_token(delegated_2["access_token"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(claims_2.sub, human_id);
    let act_2 = claims_2.act.expect("nested act claim present");
    assert_eq!(act_2.sub, "agent-summarizer");
    assert_eq!(act_2.act.as_ref().unwrap().sub, "agent-copilot");

    // 5. Verify full delegation chain (`sub` + `act`) recorded in audit_logs
    let logs = app
        .core
        .storage
        .audit_logs
        .list(Some(org_id.parse().unwrap()), 50, 0)
        .await
        .unwrap();
    let exchange_logs: Vec<_> = logs
        .iter()
        .filter(|e| e.event_type == "oauth.token_exchanged")
        .collect();
    assert_eq!(exchange_logs.len(), 2);
    assert!(exchange_logs.iter().any(|l| {
        l.metadata["sub"] == human_id
            && l.metadata["act"]["sub"] == "agent-summarizer"
            && l.metadata["act"]["act"]["sub"] == "agent-copilot"
    }));
}
