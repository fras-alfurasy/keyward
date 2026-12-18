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
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use url::Url;

const TEST_ADMIN_KEY: &str = "test-admin-super-secret-key";

struct TestApp {
    router: Router,
    core: CoreServices,
    sqlite: Arc<SqliteStorage>,
}

async fn setup_app(issuer: &str) -> TestApp {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse(issuer).unwrap();
    cfg.admin_api_key = Some(TEST_ADMIN_KEY.to_string());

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
        .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_KEY}"))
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
    let encoded = STANDARD.encode(format!("{client_id}:{client_secret}"));
    format!("Basic {encoded}")
}

fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string()
}

struct SeedFixture {
    org_id: String,
    org_slug: String,
    project_id: String,
    user_id: String,
    user_email: String,
    user_password: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

async fn seed_standard_fixture(app: &Router) -> SeedFixture {
    let (status, org) = admin_post(
        app,
        "/api/v1/orgs",
        json!({ "name": "Acme Corp", "slug": "acme" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let org_id = org["id"].as_str().unwrap().to_string();

    let (status, project) = admin_post(
        app,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({ "name": "Core Platform", "slug": "core" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let project_id = project["id"].as_str().unwrap().to_string();

    let user_password = "SuperSecurePassword123!".to_string();
    let (status, user) = admin_post(
        app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "alice@acme.test",
            "username": "alice",
            "display_name": "Alice Smith",
            "password": user_password,
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let user_id = user["id"].as_str().unwrap().to_string();

    let (status, role) = admin_post(
        app,
        &format!("/api/v1/projects/{project_id}/roles"),
        json!({ "name": "developer", "description": "Platform developer" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let role_id = role["id"].as_str().unwrap().to_string();

    let (status, _) = admin_post(
        app,
        &format!("/api/v1/users/{user_id}/roles/{role_id}"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let redirect_uri = "https://app.acme.test/callback".to_string();
    let (status, created_client) = admin_post(
        app,
        &format!("/api/v1/projects/{project_id}/clients"),
        json!({
            "name": "Acme Web App",
            "client_type": "confidential",
            "redirect_uris": [redirect_uri],
            "allowed_scopes": ["openid", "profile", "email", "offline_access"],
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let client_id = created_client["client"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let client_secret = created_client["client_secret"]
        .as_str()
        .unwrap()
        .to_string();

    SeedFixture {
        org_id,
        org_slug: "acme".to_string(),
        project_id,
        user_id,
        user_email: "alice@acme.test".to_string(),
        user_password,
        client_id,
        client_secret,
        redirect_uri,
    }
}

async fn login_user(app: &Router, org_slug: &str, identifier: &str, password: &str) -> (String, String, String) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "org_slug": org_slug,
                "identifier": identifier,
                "password": password
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let raw_set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header")
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = extract_cookie_pair(&raw_set_cookie);
    let body = body_json(resp).await;
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    (cookie_pair, csrf, raw_set_cookie)
}

#[tokio::test]
async fn discovery_jwks_and_key_rotation() {
    let app = setup_app("http://127.0.0.1:8080").await;

    // Discovery document
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let doc = body_json(resp).await;
    assert_eq!(doc["issuer"], "http://127.0.0.1:8080");
    assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));

    // JWKS contains auto-generated EdDSA key
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let jwks = body_json(resp).await;
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    let first_kid = keys[0]["kid"].as_str().unwrap().to_string();
    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[0]["crv"], "Ed25519");

    // Admin endpoint rejects missing auth
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/keys/rotate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Rotate signing key and confirm both keys remain published in JWKS
    let (status, rotated) = admin_post(&app.router, "/api/v1/keys/rotate", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let second_kid = rotated["active_kid"].as_str().unwrap().to_string();
    assert_ne!(first_kid, second_kid);

    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let jwks = body_json(resp).await;
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn full_authorization_code_pkce_flow_userinfo_introspect_revoke_and_logout() {
    let app = setup_app("https://idp.acme.test").await;
    let fix = seed_standard_fixture(&app.router).await;

    // 1. Login and verify strict cookie flags for HTTPS issuer
    let (cookie, csrf, raw_set_cookie) =
        login_user(&app.router, &fix.org_slug, &fix.user_email, &fix.user_password).await;
    assert!(raw_set_cookie.contains("HttpOnly"));
    assert!(raw_set_cookie.contains("SameSite=Lax"));
    assert!(raw_set_cookie.contains("Secure"));

    // 2. Reject authorization request without PKCE or with `plain`
    let missing_pkce = format!(
        "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid",
        fix.client_id,
        urlencoding_simple(&fix.redirect_uri)
    );
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(&missing_pkce)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err = body_json(resp).await;
    assert_eq!(err["error"], "invalid_request");

    // 3. Valid PKCE S256 authorize request (GET)
    let code_verifier = generate_random_token(48);
    let code_challenge = sha256_b64url(&code_verifier);
    let state = "csrf-state-123";
    let nonce = "oidc-nonce-999";

    let auth_url = format!(
        "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid%20profile%20email%20offline_access&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        fix.client_id,
        urlencoding_simple(&fix.redirect_uri),
        state,
        nonce,
        code_challenge
    );

    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_url)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_redirect = Url::parse(location).unwrap();
    let params: std::collections::HashMap<_, _> = parsed_redirect.query_pairs().into_owned().collect();
    assert_eq!(params.get("state").map(String::as_str), Some(state));
    let auth_code = params.get("code").expect("code in redirect").clone();

    // 4. Reject token exchange with wrong PKCE verifier
    let bad_token_body = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", auth_code.as_str()),
        ("redirect_uri", fix.redirect_uri.as_str()),
        (
            "code_verifier",
            "wrong-verifier-with-sufficient-length-0123456789abcdef",
        ),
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
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(bad_token_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err = body_json(resp).await;
    assert_eq!(err["error"], "invalid_grant");

    // 5. Exchange code with valid PKCE verifier
    let good_token_body = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", auth_code.as_str()),
        ("redirect_uri", fix.redirect_uri.as_str()),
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
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(good_token_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let tokens = body_json(resp).await;
    let access_token = tokens["access_token"].as_str().unwrap().to_string();
    let id_token = tokens["id_token"].as_str().unwrap().to_string();
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(tokens["token_type"], "Bearer");
    assert!(tokens["expires_in"].as_u64().unwrap() <= 900);

    // Verify ID token claims (nonce + roles + org_id)
    let id_claims: keyward::core::oidc::IdTokenClaims = app
        .core
        .keys
        .verify_jwt(&id_token, "https://idp.acme.test")
        .await
        .expect("valid id_token signature");
    assert_eq!(id_claims.sub, fix.user_id);
    assert_eq!(id_claims.org_id, fix.org_id);
    assert_eq!(id_claims.nonce.as_deref(), Some(nonce));
    assert_eq!(id_claims.roles, vec!["developer".to_string()]);

    // 6. Replay of the same authorization code must fail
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
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(good_token_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "invalid_grant");

    // 7. Call /oauth2/userinfo
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let info = body_json(resp).await;
    assert_eq!(info["sub"], fix.user_id);
    assert_eq!(info["email"], "alice@acme.test");
    assert_eq!(info["preferred_username"], "alice");
    assert_eq!(info["roles"], json!(["developer"]));

    // 8. Introspect access token & refresh token
    let introspect_body = serde_urlencoded::to_string([("token", access_token.as_str())]).unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/introspect")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(introspect_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let intro = body_json(resp).await;
    assert_eq!(intro["active"], true);
    assert_eq!(intro["sub"], fix.user_id);

    // 9. Revoke refresh token and confirm introspection reports active=false
    let revoke_body = serde_urlencoded::to_string([("token", refresh_token.as_str())]).unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/revoke")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(revoke_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/introspect")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(revoke_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["active"], false);

    // 10. Logout enforces CSRF token
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/logout")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/logout")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn client_credentials_flow() {
    let app = setup_app("http://127.0.0.1:8080").await;
    let fix = seed_standard_fixture(&app.router).await;

    let (status, created) = admin_post(
        &app.router,
        &format!("/api/v1/projects/{}/clients", fix.project_id),
        json!({
            "name": "Billing Worker",
            "client_type": "confidential",
            "allowed_scopes": ["billing:read", "billing:write"],
            "grant_types": ["client_credentials"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let client_id = created["client"]["client_id"].as_str().unwrap();
    let client_secret = created["client_secret"].as_str().unwrap();

    // Valid client_credentials grant
    let body = serde_urlencoded::to_string([
        ("grant_type", "client_credentials"),
        ("scope", "billing:read"),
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
    let token_resp = body_json(resp).await;
    assert_eq!(token_resp["token_type"], "Bearer");
    assert_eq!(token_resp["scope"], "billing:read");
    assert!(token_resp.get("refresh_token").is_none());

    let access_token = token_resp["access_token"].as_str().unwrap();
    let claims = app
        .core
        .oidc
        .verify_access_token(access_token)
        .await
        .expect("valid M2M token");
    assert_eq!(claims.sub, client_id);
    assert_eq!(claims.scope, "billing:read");

    // Disallowed scope rejected
    let bad_scope = serde_urlencoded::to_string([
        ("grant_type", "client_credentials"),
        ("scope", "admin:all"),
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
                .body(Body::from(bad_scope))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "invalid_scope");

    // Wrong client secret rejected with 401 invalid_client
    let bad_auth = serde_urlencoded::to_string([("grant_type", "client_credentials")]).unwrap();
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::AUTHORIZATION, basic_auth(client_id, "wrong-secret"))
                .body(Body::from(bad_auth))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"], "invalid_client");
}

#[tokio::test]
async fn refresh_token_rotation_and_reuse_attack_revokes_entire_family() {
    let app = setup_app("http://127.0.0.1:8080").await;
    let fix = seed_standard_fixture(&app.router).await;

    let (cookie, csrf, _) =
        login_user(&app.router, &fix.org_slug, &fix.user_email, &fix.user_password).await;

    // Issue authorization code via POST /oauth2/authorize with CSRF token
    let code_verifier = generate_random_token(48);
    let code_challenge = sha256_b64url(&code_verifier);
    let auth_form = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", fix.client_id.as_str()),
        ("redirect_uri", fix.redirect_uri.as_str()),
        ("scope", "openid profile offline_access"),
        ("code_challenge", code_challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("csrf_token", csrf.as_str()),
    ])
    .unwrap();

    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(auth_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let redirect = Url::parse(resp.headers().get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Exchange code -> RT1
    let exchange_body = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", fix.redirect_uri.as_str()),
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
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(exchange_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rt1 = body_json(resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Rotate RT1 -> RT2
    let refresh_1 = serde_urlencoded::to_string([
        ("grant_type", "refresh_token"),
        ("refresh_token", rt1.as_str()),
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
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(refresh_1.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rt2 = body_json(resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rt1, rt2);

    // Rotate RT2 -> RT3
    let refresh_2 = serde_urlencoded::to_string([
        ("grant_type", "refresh_token"),
        ("refresh_token", rt2.as_str()),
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
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(refresh_2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rt3 = body_json(resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rt2, rt3);

    // Attacker replays RT1 -> reuse detected, entire family revoked!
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
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(refresh_1))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let reuse_err = body_json(resp).await;
    assert_eq!(reuse_err["error"], "invalid_grant");
    assert!(reuse_err["error_description"]
        .as_str()
        .unwrap()
        .contains("reuse"));

    // Legitimate holder presenting RT3 must now ALSO be rejected because the whole family was revoked
    let refresh_3 = serde_urlencoded::to_string([
        ("grant_type", "refresh_token"),
        ("refresh_token", rt3.as_str()),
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
                    basic_auth(&fix.client_id, &fix.client_secret),
                )
                .body(Body::from(refresh_3))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "invalid_grant");

    // Verify reuse detection event was persisted in append-only audit_logs
    let logs = app
        .core
        .storage
        .audit_logs
        .list(Some(fix.org_id.parse().unwrap()), 50, 0)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|e| e.event_type == "oauth.refresh_token_reuse_detected"));

    // Verify database-level append-only immutability on audit_logs
    let delete_attempt = sqlx::query("DELETE FROM audit_logs")
        .execute(app.sqlite.pool())
        .await;
    assert!(
        delete_attempt.is_err(),
        "audit_logs DELETE must be blocked by DB trigger"
    );
}

fn urlencoding_simple(input: &str) -> String {
    serde_urlencoded::to_string([("u", input)])
        .unwrap()
        .trim_start_matches("u=")
        .to_string()
}
