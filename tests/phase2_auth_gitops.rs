#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::gitops::IdentityConfig;
use keyward::config::AppConfig;
use keyward::core::gitops::DiffAction;
use keyward::core::totp::build_totp;
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase2-admin-secret-key";

struct TestApp {
    router: Router,
    core: CoreServices,
    sqlite: Arc<SqliteStorage>,
}

async fn setup_app(issuer: &str) -> TestApp {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse(issuer).unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());

    let sqlite = Arc::new(
        SqliteStorage::connect_and_migrate(&cfg.database_url)
            .await
            .expect("sqlite init"),
    );
    let storage = Storage::from_backend(sqlite.clone());
    let core = CoreServices::initialize(cfg, storage)
        .await
        .expect("core init");
    let router = build_router(core.clone());

    TestApp {
        router,
        core,
        sqlite,
    }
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

async fn admin_get(app: &Router, path: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = body_json(resp).await;
    (status, body)
}

async fn seed_org_and_user(app: &Router) -> (String, String, String, String) {
    let (s, org) = admin_post(
        app,
        "/api/v1/orgs",
        json!({ "name": "Acme Corp", "slug": "acme" }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let org_id = org["id"].as_str().unwrap().to_string();

    let (s, user) = admin_post(
        app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "bob@acme.test",
            "username": "bob",
            "display_name": "Bob Jones",
            "password": "StrongPassword123!",
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let user_id = user["id"].as_str().unwrap().to_string();

    // Log in to get session cookie & CSRF token
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "acme",
                        "identifier": "bob@acme.test",
                        "password": "StrongPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let body = body_json(resp).await;
    let csrf = body["csrf_token"].as_str().unwrap().to_string();

    (org_id, user_id, cookie, csrf)
}

#[tokio::test]
async fn totp_enrollment_verification_and_argon2_backup_codes() {
    let app = setup_app("https://idp.acme.test").await;
    let (_org_id, user_id, cookie, csrf) = seed_org_and_user(&app.router).await;

    // 1. Enroll TOTP
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/totp/enroll")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let enrolled = body_json(resp).await;
    let otpauth_uri = enrolled["otpauth_uri"].as_str().unwrap();
    let secret = enrolled["secret_base32"].as_str().unwrap();
    let backup_codes: Vec<String> = enrolled["backup_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    assert!(otpauth_uri.starts_with("otpauth://totp/"));
    assert_eq!(backup_codes.len(), 8);

    // Verify stored backup codes in DB are Argon2id-hashed (never plaintext)
    let stored_codes = app
        .core
        .storage
        .totp
        .list_unused_backup_codes(user_id.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(stored_codes.len(), 8);
    assert!(stored_codes
        .iter()
        .all(|c| c.code_hash.starts_with("$argon2id$")));

    // 2. Reject invalid confirmation code
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/totp/confirm")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": "000000" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Generate valid RFC 6238 code and confirm enrollment
    let totp = build_totp(secret, "Acme Corp", "bob@acme.test").unwrap();
    let valid_code = totp.generate_current().unwrap();

    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/totp/confirm")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": valid_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // 4. Verify live TOTP code
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/totp/verify")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": valid_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let verify_body = body_json(resp).await;
    assert_eq!(verify_body["verified"], true);
    assert_eq!(verify_body["method"], "totp_code");

    // 5. Verify a single-use backup recovery code
    let recovery_code = &backup_codes[0];
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/totp/verify")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": recovery_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let verify_body = body_json(resp).await;
    assert_eq!(verify_body["verified"], true);
    assert_eq!(verify_body["method"], "backup_code");

    // 6. Replaying the same backup recovery code must fail
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/totp/verify")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": recovery_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 7. Status reports enabled with 7 remaining backup codes
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/mfa/totp/status")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let status = body_json(resp).await;
    assert_eq!(status["enrolled"], true);
    assert_eq!(status["enabled"], true);
    assert_eq!(status["remaining_backup_codes"], 7);
}

#[tokio::test]
async fn passkey_webauthn_registration_challenge_and_rp_scoping() {
    let app = setup_app("https://idp.acme.test").await;
    let (_org_id, _user_id, cookie, csrf) = seed_org_and_user(&app.router).await;

    // Start WebAuthn passkey registration
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/passkeys/register/start")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["rp_id"], "idp.acme.test");
    assert_eq!(body["public_key"]["publicKey"]["rp"]["id"], "idp.acme.test");
    assert_eq!(
        body["public_key"]["publicKey"]["rp"]["name"],
        "Keyward (Acme Corp)"
    );
    assert!(body["challenge_id"].as_str().is_some());

    // Listing passkeys initially returns empty array
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/passkeys")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await.as_array().unwrap().len(), 0);

    // Passwordless login start fails cleanly if user has no registered passkeys yet
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/passkeys/login/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "org_slug": "acme", "identifier": "bob@acme.test" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audit_log_pagination_filtering_and_immutability() {
    let app = setup_app("https://idp.acme.test").await;
    let (org_id, user_id, _cookie, _csrf) = seed_org_and_user(&app.router).await;

    // Trigger a failed login event to test filtering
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
                        "org_slug": "acme",
                        "identifier": "bob@acme.test",
                        "password": "WrongPassword!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Paginated query (limit=2, offset=0 and offset=2)
    let (s1, page1) = admin_get(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/audit-logs?limit=2&offset=0"),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let total = page1["total"].as_i64().unwrap();
    assert!(total >= 4); // org.created, user.created, auth.login_succeeded, auth.login_failed
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);

    let (s2, page2) = admin_get(
        &app.router,
        &format!("/api/v1/orgs/{org_id}/audit-logs?limit=2&offset=2"),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(page2["items"].as_array().unwrap().len(), 2);
    assert_ne!(page1["items"][0]["id"], page2["items"][0]["id"]);

    // Filter by event_type and actor_id
    let (sf, filtered) = admin_get(
        &app.router,
        &format!(
            "/api/v1/orgs/{org_id}/audit-logs?event_type=auth.login_failed&actor_id={user_id}"
        ),
    )
    .await;
    assert_eq!(sf, StatusCode::OK);
    let items = filtered["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["event_type"], "auth.login_failed");
    assert_eq!(items[0]["actor_id"], user_id);

    // Ensure no DELETE/PUT endpoints exist on audit-logs
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/orgs/{org_id}/audit-logs"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Ensure DB triggers block UPDATE and DELETE on audit_logs
    let upd = sqlx::query("UPDATE audit_logs SET event_type = 'tampered'")
        .execute(app.sqlite.pool())
        .await;
    assert!(upd.is_err(), "audit_logs UPDATE must fail");

    let del = sqlx::query("DELETE FROM audit_logs")
        .execute(app.sqlite.pool())
        .await;
    assert!(del.is_err(), "audit_logs DELETE must fail");
}

#[tokio::test]
async fn declarative_gitops_diff_apply_idempotency_and_cli() {
    let tmp = TempDir::new().unwrap();
    let yaml_path = tmp.path().join("identity.yaml");
    let db_path = tmp.path().join("gitops.db");

    let initial_yaml = r#"
version: 1
organizations:
  - slug: acme
    name: Acme Corp
    projects:
      - slug: core
        name: Core Platform
        roles:
          - name: admin
            description: Platform admin
          - name: viewer
            description: Read-only viewer
        clients:
          - client_id: acme-spa
            name: Acme SPA
            client_type: public
            redirect_uris:
              - https://app.acme.test/callback
            allowed_scopes:
              - openid
              - profile
            grant_types:
              - authorization_code
              - refresh_token
          - client_id: acme-worker
            name: Acme Worker
            client_type: confidential
            client_secret: initial-worker-secret-123
            allowed_scopes:
              - worker:run
            grant_types:
              - client_credentials
"#;
    std::fs::write(&yaml_path, initial_yaml).unwrap();

    // 1. In-process diff/apply test
    let app = setup_app("https://idp.acme.test").await;
    let spec = IdentityConfig::load_from_file(&yaml_path).unwrap();

    // Dry-run diff must report creates and NOT mutate DB
    let diff1 = app.core.gitops.diff(&spec).await.unwrap();
    assert_eq!(diff1.to_create(), 6); // 1 org + 1 project + 2 roles + 2 clients
    assert_eq!(diff1.to_update(), 0);
    assert!(app.core.storage.orgs.list().await.unwrap().is_empty());

    // Apply reconciles DB and writes config.applied audit log
    let apply1 = app.core.gitops.apply(&spec, "gitops-bot").await.unwrap();
    assert_eq!(apply1.applied_changes.len(), 6);

    // Second diff shows zero drift
    let diff2 = app.core.gitops.diff(&spec).await.unwrap();
    assert!(diff2.is_empty(), "expected zero drift, got: {diff2}");
    assert_eq!(diff2.unchanged, 6);

    // Second apply is strictly idempotent
    let apply2 = app.core.gitops.apply(&spec, "gitops-bot").await.unwrap();
    assert!(apply2.applied_changes.is_empty());
    assert_eq!(apply2.unchanged, 6);

    // Audit log captured config.applied
    let org = app.core.storage.orgs.get_by_slug("acme").await.unwrap().unwrap();
    let logs = app
        .core
        .storage
        .audit_logs
        .list(Some(org.id), 20, 0)
        .await
        .unwrap();
    assert!(logs.iter().any(|l| l.event_type == "config.applied"));

    // Update declarative config and confirm diff/apply detects only the changed resources
    let updated_yaml = initial_yaml
        .replace("name: Acme Corp", "name: Acme Corporation")
        .replace("description: Read-only viewer", "description: Audited viewer")
        .replace("https://app.acme.test/callback", "https://app.acme.test/cb");
    std::fs::write(&yaml_path, updated_yaml).unwrap();
    let updated_spec = IdentityConfig::load_from_file(&yaml_path).unwrap();

    let diff3 = app.core.gitops.diff(&updated_spec).await.unwrap();
    assert_eq!(diff3.to_create(), 0);
    assert_eq!(diff3.to_update(), 3); // org name, viewer role description, acme-spa redirect_uri
    assert!(diff3.changes.iter().all(|c| c.action == DiffAction::Update));

    let apply3 = app.core.gitops.apply(&updated_spec, "gitops-bot").await.unwrap();
    assert_eq!(apply3.applied_changes.len(), 3);

    let diff4 = app.core.gitops.diff(&updated_spec).await.unwrap();
    assert!(diff4.is_empty());

    // 2. End-to-end CLI subcommands: `keyward config diff` & `keyward config apply`
    let bin = env!("CARGO_BIN_EXE_keyward");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let out_diff = Command::new(bin)
        .env("KEYWARD_DATABASE_URL", &db_url)
        .args(["config", "diff", "--file", yaml_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run keyward config diff");
    assert!(
        out_diff.status.success(),
        "diff stderr: {}",
        String::from_utf8_lossy(&out_diff.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&out_diff.stdout).unwrap();
    assert_eq!(diff_json["changes"].as_array().unwrap().len(), 6);

    let out_apply = Command::new(bin)
        .env("KEYWARD_DATABASE_URL", &db_url)
        .args(["config", "apply", "--file", yaml_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run keyward config apply");
    assert!(
        out_apply.status.success(),
        "apply stderr: {}",
        String::from_utf8_lossy(&out_apply.stderr)
    );
    let apply_json: Value = serde_json::from_slice(&out_apply.stdout).unwrap();
    assert_eq!(apply_json["applied_changes"].as_array().unwrap().len(), 6);

    // Re-running CLI diff after apply reports zero changes
    let out_diff2 = Command::new(bin)
        .env("KEYWARD_DATABASE_URL", &db_url)
        .args(["config", "diff", "--file", yaml_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run second keyward config diff");
    assert!(out_diff2.status.success());
    let diff2_json: Value = serde_json::from_slice(&out_diff2.stdout).unwrap();
    assert_eq!(diff2_json["changes"].as_array().unwrap().len(), 0);
    assert_eq!(diff2_json["unchanged"], 6);
}
