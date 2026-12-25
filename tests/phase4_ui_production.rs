#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::{AppConfig, RateLimitConfig};
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase4-admin-secret-key";

async fn setup_app(rate_limit: RateLimitConfig) -> Router {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse("https://idp.acme.test").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());
    cfg.trust_proxy_headers = true;
    cfg.rate_limit = rate_limit;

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

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn body_json(resp: axum::response::Response) -> Value {
    let txt = body_text(resp).await;
    serde_json::from_str(&txt).unwrap_or_else(|e| panic!("invalid json ({e}): {txt}"))
}

#[tokio::test]
async fn embedded_ui_assets_and_health_readiness_probes() {
    let app = setup_app(RateLimitConfig::default()).await;

    // 1. /healthz liveness probe
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "ok");

    // 2. /readyz checks DB ping + active signing key
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ready = body_json(resp).await;
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["database"]["status"], "ok");
    assert_eq!(ready["signing_key"]["status"], "ok");
    assert!(ready["signing_key"]["active_kid"]
        .as_str()
        .unwrap()
        .starts_with("kw-"));

    // 3. Embedded Website, Docs Portal, Login UI & Admin Console (zero Node.js runtime)
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let landing_html = body_text(resp).await;
    assert!(landing_html.contains("vault-3d"));
    assert!(landing_html.contains("/assets/landing.js"));

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let docs_html = body_text(resp).await;
    assert!(docs_html.contains("Keyward Developer Documentation"));
    assert!(docs_html.contains("/assets/docs.js"));

    // Multi-page docs sub-routes serve the embedded docs shell cleanly
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/docs/rbac-roles")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sub_docs_html = body_text(resp).await;
    assert!(sub_docs_html.contains("/assets/docs.js"));

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    let login_html = body_text(resp).await;
    assert!(login_html.contains("Sign in"));
    assert!(login_html.contains("/assets/login.js"));

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/admin").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let admin_html = body_text(resp).await;
    assert!(admin_html.contains("Keyward Admin"));
    assert!(admin_html.contains("/assets/admin.js"));

    for asset in [
        ("/assets/logo.svg", "image/svg+xml"),
        ("/assets/styles.css", "text/css"),
        ("/assets/landing.css", "text/css"),
        ("/assets/admin.css", "text/css"),
        ("/assets/landing.js", "javascript"),
        ("/assets/docs.js", "javascript"),
        ("/assets/admin.js", "javascript"),
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(asset.0).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains(asset.1));
    }

    // Missing embedded asset returns 404
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/does-not-exist.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rate_limiting_per_account_and_per_ip_on_auth_token_and_flows() {
    // 1. Test per-account rate limit on /auth/login across rotating IPs
    let app_acct = setup_app(RateLimitConfig {
        ip_per_minute: 50,
        account_per_minute: 2,
    })
    .await;

    for ip in ["10.0.0.1", "10.0.0.2"] {
        let resp = app_acct
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-forwarded-for", ip)
                    .body(Body::from(
                        json!({
                            "org_slug": "acme",
                            "identifier": "victim@acme.test",
                            "password": "wrong-password"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 3rd attempt for same account from a 3rd IP must hit 429 per-account limit
    let resp = app_acct
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "10.0.0.3")
                .body(Body::from(
                    json!({
                        "org_slug": "acme",
                        "identifier": "victim@acme.test",
                        "password": "wrong-password"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().get(header::RETRY_AFTER).is_some());
    assert_eq!(body_json(resp).await["error"], "rate_limit_exceeded");

    // A different account from the same IP is not blocked by victim's account bucket
    let resp = app_acct
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "10.0.0.3")
                .body(Body::from(
                    json!({
                        "org_slug": "acme",
                        "identifier": "other@acme.test",
                        "password": "wrong-password"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Test per-IP rate limit on /oauth2/token and /api/v1/flows/start
    let app_ip = setup_app(RateLimitConfig {
        ip_per_minute: 2,
        account_per_minute: 50,
    })
    .await;

    for _ in 0..2 {
        let resp = app_ip
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth2/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("x-forwarded-for", "203.0.113.5")
                    .body(Body::from("grant_type=client_credentials"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 3rd request from same IP hits 429
    let resp = app_ip
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-forwarded-for", "203.0.113.5")
                .body(Body::from("grant_type=client_credentials"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().get(header::RETRY_AFTER).is_some());
    assert_eq!(body_json(resp).await["error"], "rate_limit_exceeded");

    // /api/v1/flows/start also enforces per-IP limit
    for _ in 0..2 {
        let resp = app_ip
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/flows/start")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-real-ip", "198.51.100.7")
                    .body(Body::from(json!({ "org_slug": "missing" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    let resp = app_ip
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/flows/start")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-real-ip", "198.51.100.7")
                .body(Body::from(json!({ "org_slug": "missing" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn docker_integration_root_modes_cors_and_browser_oauth_redirect() {
    use keyward::config::gitops::IdentityConfig;
    use keyward::config::RootMode;
    use std::path::Path;

    // 1. RootMode::Login redirects `/` -> `/login` + CORS allows configured frontend origin
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse("http://localhost:8080").unwrap();
    cfg.admin_api_key = Some("test-admin-secret".to_string());
    cfg.root_mode = RootMode::Login;
    cfg.cors_origins = vec!["http://localhost:3000".to_string()];

    let storage = Storage::connect_and_migrate(&cfg.database_url)
        .await
        .unwrap();
    let core = CoreServices::initialize(cfg, storage).await.unwrap();

    // 2. Apply the NovaShop declarative GitOps manifest idempotently
    let shop_yaml = Path::new("examples/ecommerce-shop/keyward-shop.yaml");
    let spec = IdentityConfig::load_from_file(shop_yaml).expect("valid novashop YAML");
    let first = core
        .gitops
        .apply(&spec, "test:bootstrap")
        .await
        .expect("gitops apply");
    assert!(!first.applied_changes.is_empty());
    let second = core
        .gitops
        .apply(&spec, "test:bootstrap_idempotent")
        .await
        .expect("idempotent re-apply");
    assert!(second.applied_changes.is_empty());

    let app = build_router(core);

    // `/` redirects to `/login` when KEYWARD_ROOT_MODE=login
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/login");

    // CORS header is emitted for configured origin
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .header(header::ORIGIN, "http://localhost:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "http://localhost:3000"
    );

    // 3. Browser GET /oauth2/authorize (Accept: text/html) redirects cleanly to /login?org_slug=novashop&...
    let auth_uri = "/oauth2/authorize?response_type=code&client_id=novashop-web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20email&state=xyz123&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";

    let browser_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(auth_uri)
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(browser_resp.status(), StatusCode::SEE_OTHER);
    let loc = browser_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with("/login?"));
    assert!(loc.contains("org_slug=novashop"));
    assert!(loc.contains("client_id=novashop-web"));
    assert!(loc.contains("state=xyz123"));

    // 4. Non-HTML API request to /oauth2/authorize still returns 401 login_required JSON
    let api_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(auth_uri)
                .header(header::ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(api_resp).await["error"], "login_required");
}
