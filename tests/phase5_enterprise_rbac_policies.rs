#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::SigningKey;
use pkcs8::LineEnding;
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::AppConfig;
use keyward::core::crypto::sha256_b64url;
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase5-admin-secret";

async fn setup_app() -> Router {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse("https://idp.acme.test").unwrap();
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

fn decode_jwt_payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("jwt payload part");
    let raw = URL_SAFE_NO_PAD.decode(part).expect("base64url decode");
    serde_json::from_slice(&raw).expect("valid jwt json")
}

#[tokio::test]
async fn fine_grained_permissions_groups_and_effective_jwt_claims() {
    let app = setup_app().await;

    let (st, org) = admin_post(&app, "/api/v1/orgs", json!({"name": "Acme", "slug": "acme"})).await;
    assert_eq!(st, StatusCode::CREATED);
    let org_id = org["id"].as_str().unwrap();

    let (st, proj) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({"name": "Core", "slug": "core"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let proj_id = proj["id"].as_str().unwrap();

    let (st, user) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "alice@acme.test",
            "username": "alice",
            "password": "Password123!",
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let user_id = user["id"].as_str().unwrap();

    // Create 3 first-class permissions
    let (_, p_bread) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/permissions"),
        json!({"name": "billing:read"}),
    )
    .await;
    let (_, p_bwrite) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/permissions"),
        json!({"name": "billing:write"}),
    )
    .await;
    let (_, p_audit) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/permissions"),
        json!({"name": "audit:read"}),
    )
    .await;

    // Create 2 roles with overlapping billing:read permission
    let (_, r_fin) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/roles"),
        json!({"name": "finance"}),
    )
    .await;
    let (_, r_aud) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/roles"),
        json!({"name": "auditor"}),
    )
    .await;

    let fin_id = r_fin["id"].as_str().unwrap();
    let aud_id = r_aud["id"].as_str().unwrap();

    assert_eq!(
        admin_post(
            &app,
            &format!("/api/v1/roles/{fin_id}/permissions/{}", p_bread["id"].as_str().unwrap()),
            json!({})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        admin_post(
            &app,
            &format!("/api/v1/roles/{fin_id}/permissions/{}", p_bwrite["id"].as_str().unwrap()),
            json!({})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        admin_post(
            &app,
            &format!("/api/v1/roles/{aud_id}/permissions/{}", p_bread["id"].as_str().unwrap()),
            json!({})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        admin_post(
            &app,
            &format!("/api/v1/roles/{aud_id}/permissions/{}", p_audit["id"].as_str().unwrap()),
            json!({})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );

    // Assign `auditor` directly to Alice, and `finance` via Group `Finance Team`
    assert_eq!(
        admin_post(&app, &format!("/api/v1/users/{user_id}/roles/{aud_id}"), json!({}))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (st, group) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/groups"),
        json!({"name": "Finance Team"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let group_id = group["id"].as_str().unwrap();
    assert_eq!(
        admin_post(&app, &format!("/api/v1/groups/{group_id}/members/{user_id}"), json!({}))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        admin_post(&app, &format!("/api/v1/groups/{group_id}/roles/{fin_id}"), json!({}))
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    // Register public PKCE client
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/clients"),
        json!({
            "name": "Web App",
            "client_id": "acme-web",
            "client_type": "public",
            "redirect_uris": ["https://app.acme.test/cb"],
            "allowed_scopes": ["openid", "profile", "email"],
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Login -> PKCE authorize -> token exchange
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"org_slug": "acme", "identifier": "alice@acme.test", "password": "Password123!"})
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

    let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let challenge = sha256_b64url(verifier);

    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth2/authorize?response_type=code&client_id=acme-web&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcb&scope=openid%20profile%20email&code_challenge={challenge}&code_challenge_method=S256"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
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
    let code = Url::parse(loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&client_id=acme-web&code={code}&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcb&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok = body_json(tok_resp).await;
    let access_jwt = tok["access_token"].as_str().unwrap();
    let claims = decode_jwt_payload(access_jwt);

    assert_eq!(claims["roles"], json!(["auditor", "finance"]));
    assert_eq!(
        claims["permissions"],
        json!(["audit:read", "billing:read", "billing:write"])
    );

    // /oauth2/userinfo also returns effective roles & permissions
    let ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui = body_json(ui_resp).await;
    assert_eq!(ui["roles"], json!(["auditor", "finance"]));
    assert_eq!(
        ui["permissions"],
        json!(["audit:read", "billing:read", "billing:write"])
    );
}

#[tokio::test]
async fn org_password_policy_lockout_unlock_and_mfa_enforcement() {
    let app = setup_app().await;

    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({"name": "SecOrg", "slug": "sec"})).await;
    let org_id = org["id"].as_str().unwrap();

    // Enforce strict password policy + brute-force lockout after 2 failed attempts
    let (st, pol) = admin_put(
        &app,
        &format!("/api/v1/orgs/{org_id}/policy"),
        json!({
            "min_password_length": 12,
            "require_uppercase": true,
            "require_lowercase": true,
            "require_number": true,
            "require_symbol": true,
            "lockout_max_attempts": 2,
            "lockout_duration_secs": 300
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pol["min_password_length"], 12);

    // Weak password rejected
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({"email": "bob@sec.test", "username": "bob", "password": "weakpassword"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Compliant password accepted
    let (st, user) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({"email": "bob@sec.test", "username": "bob", "password": "StrongPass#2026!"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let user_id = user["id"].as_str().unwrap();

    // Fail login twice -> account locks
    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"org_slug": "sec", "identifier": "bob@sec.test", "password": "WrongPassword#1"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Even with the CORRECT password, locked account returns 403 Forbidden
    let locked_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"org_slug": "sec", "identifier": "bob@sec.test", "password": "StrongPass#2026!"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(locked_resp.status(), StatusCode::FORBIDDEN);

    // Admin unlock restores login immediately
    let (st, unlocked) = admin_post(&app, &format!("/api/v1/users/{user_id}/unlock"), json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unlocked["failed_login_attempts"], 0);

    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"org_slug": "sec", "identifier": "bob@sec.test", "password": "StrongPass#2026!"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // Enable org MFA requirement -> headless password login without TOTP/Passkey denied (403)
    let (st, _) = admin_put(
        &app,
        &format!("/api/v1/orgs/{org_id}/policy"),
        json!({"require_mfa": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let flow_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/flows/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"org_slug": "sec"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let flow_id = body_json(flow_start).await["flow_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mfa_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/flows/{flow_id}/submit"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"action": "password", "identifier": "bob@sec.test", "password": "StrongPass#2026!"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_denied.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn verified_domains_branding_sessions_pats_and_private_key_jwt() {
    let app = setup_app().await;

    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({"name": "CloudCorp", "slug": "cloud"})).await;
    let org_id = org["id"].as_str().unwrap();
    let (_, proj) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({"name": "API", "slug": "api"}),
    )
    .await;
    let proj_id = proj["id"].as_str().unwrap();

    // Set custom login branding
    admin_put(
        &app,
        &format!("/api/v1/orgs/{org_id}/policy"),
        json!({
            "brand_title": "CloudCorp SSO",
            "brand_primary_color": "#10b981"
        }),
    )
    .await;

    // Add unverified domain -> discovery returns 404 until verified
    let (st, dom) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/domains"),
        json!({"domain": "cloudcorp.io"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let dom_id = dom["id"].as_str().unwrap();

    let unverified = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/discover?email=carol@cloudcorp.io")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unverified.status(), StatusCode::NOT_FOUND);

    // Verify domain -> discovery returns org slug + custom branding
    let (st, _) = admin_post(&app, &format!("/api/v1/domains/{dom_id}/verify"), json!({})).await;
    assert_eq!(st, StatusCode::OK);

    let disc = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/discover?email=carol@cloudcorp.io")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc.status(), StatusCode::OK);
    let disc_json = body_json(disc).await;
    assert_eq!(disc_json["org_slug"], "cloud");
    assert_eq!(disc_json["branding"]["brand_title"], "CloudCorp SSO");

    // Create user & login WITHOUT passing org_slug (auto-discovered via verified domain!)
    let (_, user) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({"email": "carol@cloudcorp.io", "username": "carol", "password": "Password123!"}),
    )
    .await;
    let user_id = user["id"].as_str().unwrap();

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"identifier": "carol@cloudcorp.io", "password": "Password123!"})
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

    // Active sessions list & bulk revoke
    let sess_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sessions")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), StatusCode::OK);
    assert_eq!(body_json(sess_resp).await.as_array().unwrap().len(), 1);

    let rev_all = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/auth/sessions")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_all.status(), StatusCode::OK);
    assert_eq!(body_json(rev_all).await["revoked_count"], 1);

    // Cookie is now revoked
    let after_revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sessions")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_revoke.status(), StatusCode::UNAUTHORIZED);

    // Personal Access Token (PAT) lifecycle
    let (st, pat_res) = admin_post(
        &app,
        &format!("/api/v1/users/{user_id}/pats"),
        json!({"name": "ci-pat", "scopes": ["openid", "profile", "email"], "expires_in_days": 30}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let raw_pat = pat_res["token"].as_str().unwrap();
    let pat_id = pat_res["pat"]["id"].as_str().unwrap();
    assert!(raw_pat.starts_with("kw_pat_"));

    let pat_ui = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {raw_pat}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pat_ui.status(), StatusCode::OK);
    assert_eq!(body_json(pat_ui).await["email"], "carol@cloudcorp.io");

    // Revoke PAT -> /oauth2/userinfo rejected
    let rev_pat = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/pats/{pat_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_pat.status(), StatusCode::NO_CONTENT);

    let pat_ui_after = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {raw_pat}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pat_ui_after.status(), StatusCode::UNAUTHORIZED);

    // RFC 7523 private_key_jwt client authentication (EdDSA)
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let priv_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
        .to_string();
    let pub_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();

    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/clients"),
        json!({
            "name": "M2M Key Client",
            "client_id": "m2m-jwt-client",
            "client_type": "confidential",
            "allowed_scopes": ["billing:read"],
            "grant_types": ["client_credentials"],
            "public_key_pem": pub_pem
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let now = chrono::Utc::now().timestamp();
    let assertion = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
        &json!({
            "iss": "m2m-jwt-client",
            "sub": "m2m-jwt-client",
            "aud": "https://idp.acme.test/oauth2/token",
            "iat": now,
            "exp": now + 120,
            "jti": uuid::Uuid::now_v7().to_string(),
        }),
        &jsonwebtoken::EncodingKey::from_ed_pem(priv_pem.as_bytes()).unwrap(),
    )
    .unwrap();

    let m2m_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=client_credentials&scope=billing%3Aread&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion={assertion}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m2m_resp.status(), StatusCode::OK);
    let m2m_tok = body_json(m2m_resp).await;
    assert_eq!(m2m_tok["scope"], "billing:read");
    assert!(m2m_tok["access_token"].as_str().is_some());
}
