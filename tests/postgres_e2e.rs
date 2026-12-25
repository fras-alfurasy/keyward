//! Live PostgreSQL 16 End-to-End Integration Test Suite.
//!
//! Runs automatically in CI against a `postgres:16-alpine` service container
//! when `KEYWARD_TEST_DATABASE_URL` is set (e.g. `postgres://keyward:keyward@127.0.0.1:5432/keyward_test`).
//! When unset locally, the test skips gracefully so `cargo test --all-features` remains fast offline.

#![cfg(feature = "postgres")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::AppConfig;
use keyward::core::crypto::sha256_b64url;
use keyward::core::CoreServices;
use keyward::storage::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

const PG_ADMIN_KEY: &str = "pg-e2e-admin-secret";
const PG_ENC_KEY: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let txt = String::from_utf8(bytes.to_vec()).unwrap();
    serde_json::from_str(&txt).unwrap_or_else(|e| panic!("invalid json ({e}): {txt}"))
}

#[tokio::test]
async fn postgres_end_to_end_migrations_oidc_encryption_audit_and_rbac() {
    let Ok(db_url) = std::env::var("KEYWARD_TEST_DATABASE_URL") else {
        eprintln!("Skipping postgres_e2e: KEYWARD_TEST_DATABASE_URL is not set");
        return;
    };

    let mut cfg = AppConfig::default();
    cfg.database_url = db_url.clone();
    cfg.issuer_url = Url::parse("https://pg.keyward.test").unwrap();
    cfg.admin_api_key = Some(PG_ADMIN_KEY.to_string());
    cfg.encryption_key = Some(PG_ENC_KEY.to_string());

    let storage = Storage::connect_and_migrate_with_max_connections(&db_url, 8)
        .await
        .expect("PostgreSQL migrations should succeed");
    let core = CoreServices::initialize(cfg, storage.clone())
        .await
        .expect("CoreServices should initialize on PostgreSQL");
    let app = build_router(core.clone());

    // 1. Readiness probe reports ok on PostgreSQL
    let ready = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);

    // 2. Verify AES-256-GCM envelope encryption at rest on PostgreSQL
    let raw_keys = storage.signing_keys.list_all().await.unwrap();
    assert!(!raw_keys.is_empty());
    assert!(raw_keys[0].private_key_pem.starts_with("enc:v1:"));

    // 3. Create isolated org, project, public client, role, and user
    let suffix = Uuid::now_v7().simple().to_string();
    let slug = format!("pg-org-{}", &suffix[..8]);
    let org = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/orgs")
                    .header(header::AUTHORIZATION, format!("Bearer {PG_ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "name": "PG Test Org", "slug": slug }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let org_id = org["id"].as_str().unwrap();

    let proj = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/orgs/{org_id}/projects"))
                    .header(header::AUTHORIZATION, format!("Bearer {PG_ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "name": "PG App", "slug": "app" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let proj_id = proj["id"].as_str().unwrap();

    let client_id = format!("pg-web-{}", &suffix[..8]);
    let redirect = "https://pg.keyward.test/callback";
    let c_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/projects/{proj_id}/clients"))
                .header(header::AUTHORIZATION, format!("Bearer {PG_ADMIN_KEY}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "PG Web",
                        "client_id": client_id,
                        "client_type": "public",
                        "redirect_uris": [redirect],
                        "allowed_scopes": ["openid", "profile", "email", "offline_access"],
                        "grant_types": ["authorization_code", "refresh_token"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(c_resp.status(), StatusCode::CREATED);

    let role = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/projects/{proj_id}/roles"))
                    .header(header::AUTHORIZATION, format!("Bearer {PG_ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "name": "org_admin" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;

    let email = format!("alice-{}@pg.test", &suffix[..8]);
    let user = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/orgs/{org_id}/users"))
                    .header(header::AUTHORIZATION, format!("Bearer {PG_ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "email": email,
                            "username": format!("alice_{}", &suffix[..6]),
                            "password": "PgPassword123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let user_id = user["id"].as_str().unwrap();

    // Assign org_admin role
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/users/{user_id}/roles/{}",
                        role["id"].as_str().unwrap()
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {PG_ADMIN_KEY}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );

    // 4. Full OAuth 2.1 + PKCE S256 login -> authorize -> token -> refresh rotation -> reuse revocation
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "org_slug": slug, "identifier": email, "password": "PgPassword123!" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = body_json(login_resp).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    let verifier = "pg_pkce_verifier_abcdefghijklmnopqrstuvwxyz_0123456789";
    let challenge = sha256_b64url(verifier);

    let auth_form = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect),
        ("scope", "openid profile email offline_access"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("csrf_token", csrf.as_str()),
    ])
    .unwrap();

    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/authorize")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(auth_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::SEE_OTHER);
    let loc = auth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = Url::parse(loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let tok1_form = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("client_id", client_id.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", redirect),
        ("code_verifier", verifier),
    ])
    .unwrap();
    let tok1 = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth2/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(tok1_form))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let access_token = tok1["access_token"].as_str().unwrap();
    let rt1 = tok1["refresh_token"].as_str().unwrap();

    // 5. Verify delegated org_admin OIDC access works on PostgreSQL
    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/me")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me = body_json(me_resp).await;
    assert_eq!(me["is_super_admin"], false);
    assert_eq!(me["scoped_org_id"], org_id);

    // 6. Verify rotating refresh token + reuse family revocation on PostgreSQL
    let rot_form = serde_urlencoded::to_string([
        ("grant_type", "refresh_token"),
        ("client_id", client_id.as_str()),
        ("refresh_token", rt1),
    ])
    .unwrap();
    let tok2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(rot_form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok2_resp.status(), StatusCode::OK);
    let rt2 = body_json(tok2_resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Replay rt1 -> must reject AND revoke entire family (including rt2)
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(rot_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);

    let rt2_form = serde_urlencoded::to_string([
        ("grant_type", "refresh_token"),
        ("client_id", client_id.as_str()),
        ("refresh_token", rt2.as_str()),
    ])
    .unwrap();
    let rt2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(rt2_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rt2_resp.status(), StatusCode::BAD_REQUEST);

    // 7. Verify PostgreSQL append-only audit_logs trigger blocks DELETE/UPDATE
    let pool = sqlx::PgPool::connect(&db_url).await.unwrap();
    let del_err = sqlx::query("DELETE FROM audit_logs")
        .execute(&pool)
        .await
        .expect_err("PostgreSQL trigger must reject DELETE on audit_logs");
    assert!(del_err.to_string().to_lowercase().contains("append-only"));

    // 8. Verify MaintenanceRepository::purge_expired runs cleanly on PostgreSQL
    let report = storage
        .maintenance
        .purge_expired(Utc::now() - Duration::days(3650))
        .await
        .unwrap();
    let _ = report.total();
}
