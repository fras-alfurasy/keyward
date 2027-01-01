#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::AppConfig;
use keyward::core::crypto::sha256_b64url;
use keyward::core::CoreServices;
use keyward::domain::ids::{OrgId, SessionId, UserId};
use keyward::domain::oauth::SigningAlgorithm;
use keyward::domain::session::Session;
use keyward::storage::Storage;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase12-admin-secret";

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let txt = String::from_utf8(bytes.to_vec()).unwrap();
    serde_json::from_str(&txt).unwrap_or_else(|e| panic!("invalid json ({e}): {txt}"))
}

async fn setup_app(alg: SigningAlgorithm) -> (axum::Router, CoreServices, tempfile::NamedTempFile) {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let db_url = format!("sqlite://{}?mode=rwc", tmp.path().display());

    let mut cfg = AppConfig::default();
    cfg.database_url = db_url.clone();
    cfg.issuer_url = Url::parse("https://id.keyward.test").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());
    cfg.signing_algorithm = alg;

    let storage = Storage::connect_and_migrate(&db_url).await.unwrap();
    let core = CoreServices::initialize(cfg, storage).await.unwrap();
    let app = build_router(core.clone());
    (app, core, tmp)
}

async fn admin_post(app: &axum::Router, uri: &str, body: Value) -> axum::response::Response {
    app.clone()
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
        .unwrap()
}

fn fake_jwt(payload: Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(payload.to_string());
    format!("{h}.{p}.fakesig")
}

#[tokio::test]
async fn external_sso_github_private_email_nonce_guard_cancel_redirect_and_discovery() {
    let (app, _core, _tmp) = setup_app(SigningAlgorithm::EdDSA).await;

    // Spin up a local mock upstream server simulating GitHub + OIDC Discovery + bad-nonce IdP
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let base_for_disc = base.clone();

    let mock_upstream = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let b = base_for_disc.clone();
                async move {
                    Json(json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/oidc/authorize"),
                        "token_endpoint": format!("{b}/oidc/token"),
                        "userinfo_endpoint": format!("{b}/oidc/userinfo")
                    }))
                }
            }),
        )
        .route(
            "/github/token",
            post(|| async { Json(json!({ "access_token": "gho_test_token_123" })) }),
        )
        // GitHub `/user` returns email: null (private email) and NO email_verified
        .route(
            "/github/user",
            get(|| async {
                Json(json!({
                    "id": 987654,
                    "login": "octocat",
                    "name": "The Octocat",
                    "email": null
                }))
            }),
        )
        // GitHub `/user/emails` returns the primary verified email
        .route(
            "/github/user/emails",
            get(|| async {
                Json(json!([
                    { "email": "unverified@acme.test", "primary": false, "verified": false },
                    { "email": "octocat@acme.test", "primary": true, "verified": true }
                ]))
            }),
        )
        // Upstream OIDC provider that returns a mismatched nonce in id_token
        .route(
            "/oidc/token",
            post(|| async {
                Json(json!({
                    "access_token": "oidc_tok_123",
                    "id_token": fake_jwt(json!({ "sub": "ext-1", "nonce": "wrong-nonce-xyz" }))
                }))
            }),
        )
        .route(
            "/oidc/userinfo",
            get(|| async {
                Json(json!({
                    "sub": "ext-1",
                    "email": "ext@acme.test",
                    "email_verified": true
                }))
            }),
        );

    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_upstream).await;
    });

    // Create org and existing local user `octocat@acme.test`
    let org = body_json(
        admin_post(
            &app,
            "/api/v1/orgs",
            json!({ "name": "Acme SSO", "slug": "acme-sso" }),
        )
        .await,
    )
    .await;
    let org_id = org["id"].as_str().unwrap();

    let existing_user = body_json(
        admin_post(
            &app,
            &format!("/api/v1/orgs/{org_id}/users"),
            json!({
                "email": "octocat@acme.test",
                "username": "octocat",
                "password": "Password123!"
            }),
        )
        .await,
    )
    .await;
    let existing_user_id = existing_user["id"].as_str().unwrap();

    // 1. Register GitHub IdP pointing at our mock endpoints with auto_link_verified_email = true
    let gh_idp = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/identity-providers"),
        json!({
            "name": "GitHub",
            "slug": "github",
            "provider_type": "github",
            "client_id": "gh-client-1",
            "client_secret": "gh-secret-1",
            "authorization_url": format!("{base}/github/authorize"),
            "token_url": format!("{base}/github/token"),
            "userinfo_url": format!("{base}/github/user"),
            "auto_create_user": true,
            "auto_link_verified_email": true
        }),
    )
    .await;
    assert_eq!(gh_idp.status(), StatusCode::CREATED);

    // 2. Open-redirect guard blocks external URLs in redirect_after
    let evil_start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sso/github/start?org_slug=acme-sso&redirect_after=https://evil.example/phish")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evil_start.status(), StatusCode::BAD_REQUEST);

    let proto_rel_start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sso/github/start?org_slug=acme-sso&redirect_after=//evil.example/phish")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proto_rel_start.status(), StatusCode::BAD_REQUEST);

    // 3. Valid relative redirect_after works and GitHub /user/emails auto-links verified user!
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sso/github/start?org_slug=acme-sso&redirect_after=%2Foauth2%2Fauthorize%3Fclient_id%3Ddemo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let auth_url = Url::parse(
        start_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let state = auth_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/auth/sso/github/callback?code=gh_code_1&state={state}&format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::OK);
    let cb_json = body_json(cb_resp).await;
    assert_eq!(cb_json["user"]["id"], existing_user_id);
    assert_eq!(cb_json["linked_existing"], true);
    assert_eq!(cb_json["jit_created"], false);

    // 4. User cancelling at GitHub/Google redirects cleanly to /login with error params
    let cancel_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sso/github/callback?error=access_denied&error_description=User+cancelled")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::SEE_OTHER);
    let cancel_loc = cancel_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cancel_loc.starts_with("/login?"));
    assert!(cancel_loc.contains("error=access_denied"));

    // 5. Generic OIDC / Okta auto-discovers endpoints from issuer_url alone
    let disc_idp_resp = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/identity-providers"),
        json!({
            "name": "Corporate Okta",
            "slug": "okta",
            "provider_type": "okta",
            "client_id": "okta-client-1",
            "client_secret": "okta-secret-1",
            "issuer_url": base,
            "auto_create_user": true
        }),
    )
    .await;
    assert_eq!(disc_idp_resp.status(), StatusCode::CREATED);
    let disc_idp = body_json(disc_idp_resp).await;
    assert_eq!(disc_idp["authorization_url"], format!("{base}/oidc/authorize"));
    assert_eq!(disc_idp["token_url"], format!("{base}/oidc/token"));
    assert_eq!(disc_idp["userinfo_url"], format!("{base}/oidc/userinfo"));

    // 6. Upstream OIDC id_token with mismatched nonce is rejected (401)
    let okta_start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sso/okta/start?org_slug=acme-sso")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(okta_start.status(), StatusCode::TEMPORARY_REDIRECT);
    let okta_url = Url::parse(
        okta_start
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let okta_state = okta_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    let bad_nonce_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/auth/sso/okta/callback?code=c1&state={okta_state}&format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_nonce_cb.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oidc_core_compliance_prompt_none_max_age_auth_time_post_userinfo_and_rs256() {
    let (app, core, _tmp) = setup_app(SigningAlgorithm::RS256).await;

    // 1. Verify RS256 discovery & JWKS metadata completeness
    let disc = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(disc["id_token_signing_alg_values_supported"], json!(["RS256"]));
    assert_eq!(disc["response_modes_supported"], json!(["query"]));
    assert_eq!(disc["claims_parameter_supported"], json!(false));
    assert_eq!(disc["request_parameter_supported"], json!(false));
    assert!(disc["claims_supported"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "auth_time"));

    let jwks = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(jwks["keys"][0]["kty"], "RSA");
    assert_eq!(jwks["keys"][0]["alg"], "RS256");
    assert!(jwks["keys"][0]["n"].as_str().unwrap().len() > 100);
    assert!(jwks["keys"][0]["e"].as_str().is_some());

    // Create org, project, public OIDC client, and user
    let org = body_json(
        admin_post(
            &app,
            "/api/v1/orgs",
            json!({ "name": "OIDC Org", "slug": "oidc-org" }),
        )
        .await,
    )
    .await;
    let org_id: OrgId = org["id"].as_str().unwrap().parse().unwrap();

    let proj = body_json(
        admin_post(
            &app,
            &format!("/api/v1/orgs/{org_id}/projects"),
            json!({ "name": "OIDC App", "slug": "app" }),
        )
        .await,
    )
    .await;
    let proj_id = proj["id"].as_str().unwrap();

    let redirect_uri = "https://client.oidc.test/callback";
    let client_resp = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/clients"),
        json!({
            "name": "OIDC SPA",
            "client_id": "oidc-spa",
            "client_type": "public",
            "redirect_uris": [redirect_uri],
            "allowed_scopes": ["openid", "profile", "email"],
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    assert_eq!(client_resp.status(), StatusCode::CREATED);

    let user = body_json(
        admin_post(
            &app,
            &format!("/api/v1/orgs/{org_id}/users"),
            json!({
                "email": "alice@oidc.test",
                "username": "alice",
                "password": "Password123!"
            }),
        )
        .await,
    )
    .await;
    let user_id: UserId = user["id"].as_str().unwrap().parse().unwrap();

    let verifier = "oidc_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = sha256_b64url(verifier);

    // 2. OIDC Core §3.1.2.1: prompt=none without session MUST redirect with error=login_required (never /login)
    let qs_prompt_none = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "oidc-spa"),
        ("redirect_uri", redirect_uri),
        ("scope", "openid profile email"),
        ("state", "st-silent"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("prompt", "none"),
    ])
    .unwrap();

    let silent_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth2/authorize?{qs_prompt_none}"))
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(silent_unauth.status(), StatusCode::SEE_OTHER);
    let loc = silent_unauth
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with(redirect_uri));
    assert!(loc.contains("error=login_required"));
    assert!(loc.contains("state=st-silent"));

    // 3. RFC 6749 §4.1.2.1: valid client+redirect_uri with invalid_scope redirects error to client;
    //    unregistered redirect_uri MUST NOT redirect!
    let qs_bad_scope = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "oidc-spa"),
        ("redirect_uri", redirect_uri),
        ("scope", "openid admin:root"),
        ("state", "st-scope"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ])
    .unwrap();
    let bad_scope_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth2/authorize?{qs_bad_scope}"))
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_scope_resp.status(), StatusCode::SEE_OTHER);
    let bad_scope_loc = bad_scope_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(bad_scope_loc.starts_with(redirect_uri));
    assert!(bad_scope_loc.contains("error=invalid_scope"));

    let bad_redirect_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth2/authorize?response_type=code&client_id=oidc-spa&redirect_uri=https://evil.test/cb&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
                ))
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_redirect_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Create a session authenticated 120 seconds ago to verify real `auth_time` & `max_age`
    let auth_timestamp = Utc::now() - Duration::seconds(120);
    let raw_session_token = "backdated_oidc_session_token_1234567890";
    let session = Session {
        id: SessionId::new(),
        token_hash: sha256_b64url(raw_session_token),
        user_id,
        org_id,
        csrf_token: "csrf-123".to_string(),
        ip_address: None,
        user_agent: None,
        expires_at: Utc::now() + Duration::hours(1),
        revoked_at: None,
        created_at: auth_timestamp,
    };
    core.storage.sessions.create(&session).await.unwrap();
    let cookie = format!("keyward_session={raw_session_token}");

    // 4a. With max_age=30 & prompt=none -> session (120s old) exceeds max_age -> login_required redirect!
    let qs_max_age_fail = format!("{qs_prompt_none}&max_age=30");
    let max_age_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth2/authorize?{qs_max_age_fail}"))
                .header(header::COOKIE, &cookie)
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(max_age_resp.status(), StatusCode::SEE_OTHER);
    assert!(max_age_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("error=login_required"));

    // 4b. With prompt=none & max_age=600 -> silently issues authorization code with real auth_time!
    let qs_silent_ok = format!("{qs_prompt_none}&max_age=600&nonce=nonce-rs256-check");
    let silent_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth2/authorize?{qs_silent_ok}"))
                .header(header::COOKIE, &cookie)
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(silent_ok.status(), StatusCode::SEE_OTHER);
    let ok_url = Url::parse(
        silent_ok
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let code = ok_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // 5. Exchange code -> RS256 ID Token has exact backdated auth_time + echoed nonce
    let tok_form = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("client_id", "oidc-spa"),
        ("code", code.as_str()),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ])
    .unwrap();
    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tokens = body_json(tok_resp).await;
    let access_token = tokens["access_token"].as_str().unwrap();
    let id_token = tokens["id_token"].as_str().unwrap();

    // Verify RS256 JWT header & real auth_time claim
    let hdr = jsonwebtoken::decode_header(id_token).unwrap();
    assert_eq!(hdr.alg, jsonwebtoken::Algorithm::RS256);

    let id_claims: Value = core
        .keys
        .verify_jwt(id_token, "https://id.keyward.test")
        .await
        .unwrap();
    assert_eq!(id_claims["nonce"], "nonce-rs256-check");
    assert_eq!(id_claims["auth_time"], auth_timestamp.timestamp());

    // 6. OIDC Core §5.3.1: BOTH GET and POST /oauth2/userinfo must succeed
    for method in [Method::GET, Method::POST] {
        let ui_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/oauth2/userinfo")
                    .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_resp.status(), StatusCode::OK);
        let ui = body_json(ui_resp).await;
        assert_eq!(ui["sub"], user_id.to_string());
        assert_eq!(ui["email"], "alice@oidc.test");
    }
}
