#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::extract::Form;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::AppConfig;
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase7-admin-secret";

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

fn extract_cookie_pair(headers: &HeaderMap) -> String {
    let set_cookie = headers
        .get(header::SET_COOKIE)
        .expect("missing Set-Cookie")
        .to_str()
        .unwrap();
    set_cookie.split(';').next().unwrap().to_string()
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("jwt payload segment");
    let bytes = URL_SAFE_NO_PAD.decode(part).expect("base64url payload");
    serde_json::from_slice(&bytes).expect("valid jwt json")
}

#[tokio::test]
async fn test_external_sso_jit_and_verified_email_takeover_guard() {
    let next_profile: Arc<Mutex<Value>> = Arc::new(Mutex::new(json!({
        "sub": "ext-jit-1",
        "email": "jit@acme.test",
        "email_verified": true,
        "preferred_username": "jituser",
        "name": "JIT User"
    })));
    let profile_clone = next_profile.clone();

    let mock_idp = Router::new()
        .route(
            "/token",
            post(|| async {
                Json(json!({
                    "access_token": "mock-upstream-access-token",
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/userinfo",
            get(move || {
                let p = profile_clone.clone();
                async move { Json(p.lock().await.clone()) }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let idp_handle = tokio::spawn(async move {
        axum::serve(listener, mock_idp).await.unwrap();
    });

    let app = setup_app().await;
    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "Acme", "slug": "acme" })).await;
    let org_id = org["id"].as_str().unwrap();

    // Register external OIDC provider
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/identity-providers"),
        json!({
            "name": "Corporate SSO",
            "slug": "corp",
            "provider_type": "generic_oidc",
            "client_id": "corp-client",
            "client_secret": "corp-secret",
            "authorization_url": format!("http://{addr}/authorize"),
            "token_url": format!("http://{addr}/token"),
            "userinfo_url": format!("http://{addr}/userinfo"),
            "auto_create_user": true,
            "auto_link_verified_email": true,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Public discovery lists the provider
    let pub_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sso/providers?org_slug=acme")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::OK);
    let pub_list = body_json(pub_resp).await;
    assert_eq!(pub_list.as_array().unwrap().len(), 1);
    assert_eq!(pub_list[0]["slug"], "corp");

    // Helper to initiate SSO and extract state param from redirect Location
    let start_and_get_state = |app: Router| async move {
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/auth/sso/corp/start?org_slug=acme")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        let url = Url::parse(loc).unwrap();
        url.query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .to_string()
    };

    // 1. JIT Provisioning flow
    let state1 = start_and_get_state(app.clone()).await;
    let cb1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/auth/sso/corp/callback?code=abc&state={state1}&format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb1.status(), StatusCode::OK);
    assert!(cb1.headers().get(header::SET_COOKIE).is_some());
    let cb1_body = body_json(cb1).await;
    assert_eq!(cb1_body["jit_created"], true);
    assert_eq!(cb1_body["user"]["email"], "jit@acme.test");

    // 2. Takeover Guard: existing local user MUST NOT be linked when upstream email_verified=false
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "victim@acme.test",
            "username": "victim",
            "password": "VictimPassword123!",
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    *next_profile.lock().await = json!({
        "sub": "unverified-attacker-sub",
        "email": "victim@acme.test",
        "email_verified": false
    });
    let state2 = start_and_get_state(app.clone()).await;
    let cb2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/auth/sso/corp/callback?code=abc&state={state2}&format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb2.status(), StatusCode::FORBIDDEN);

    // 3. Verified email auto-link succeeds when upstream asserts email_verified=true
    *next_profile.lock().await = json!({
        "sub": "verified-victim-sub",
        "email": "victim@acme.test",
        "email_verified": true
    });
    let state3 = start_and_get_state(app.clone()).await;
    let cb3 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/auth/sso/corp/callback?code=abc&state={state3}&format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb3.status(), StatusCode::OK);
    let cb3_body = body_json(cb3).await;
    assert_eq!(cb3_body["linked_existing"], true);
    assert_eq!(cb3_body["user"]["email"], "victim@acme.test");

    idp_handle.abort();
}

#[tokio::test]
async fn test_oauth2_device_authorization_grant_rfc8628() {
    let app = setup_app().await;

    // Verify OIDC discovery advertises Phase 7 endpoints
    let disc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let disc = body_json(disc_resp).await;
    assert_eq!(
        disc["device_authorization_endpoint"],
        "http://127.0.0.1:8080/oauth2/device_authorization"
    );
    assert_eq!(
        disc["end_session_endpoint"],
        "http://127.0.0.1:8080/oauth2/logout"
    );
    assert_eq!(disc["backchannel_logout_supported"], true);

    // Verify /device UI serves 200 OK
    let dev_ui = app
        .clone()
        .oneshot(Request::builder().uri("/device").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(dev_ui.status(), StatusCode::OK);

    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "CliOrg", "slug": "cliorg" })).await;
    let org_id = org["id"].as_str().unwrap();
    let (_, proj) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({ "name": "CLI", "slug": "cli" }),
    )
    .await;
    let proj_id = proj["id"].as_str().unwrap();

    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/clients"),
        json!({
            "name": "Keyward CLI",
            "client_id": "kw-cli",
            "client_type": "public",
            "redirect_uris": [],
            "allowed_scopes": ["openid", "profile", "email", "offline_access"],
            "grant_types": ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "dev@cliorg.test",
            "username": "devuser",
            "password": "DevPassword123!",
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. CLI requests device_code & user_code
    let da_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/device_authorization")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("client_id=kw-cli&scope=openid+profile+email+offline_access"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(da_resp.status(), StatusCode::OK);
    let da = body_json(da_resp).await;
    let device_code = da["device_code"].as_str().unwrap().to_string();
    let user_code = da["user_code"].as_str().unwrap().to_string();
    assert_eq!(user_code.len(), 9); // XXXX-XXXX

    // 2. Polling before approval returns authorization_pending
    let poll1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=kw-cli&device_code={device_code}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll1.status(), StatusCode::BAD_REQUEST);
    let poll1_body = body_json(poll1).await;
    assert_eq!(poll1_body["error"], "authorization_pending");

    // 3. User signs in and approves device_code
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "cliorg",
                        "identifier": "dev@cliorg.test",
                        "password": "DevPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(login_resp.headers());
    let login_body = body_json(login_resp).await;
    let csrf = login_body["csrf_token"].as_str().unwrap();

    let approve_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/device/decision")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "user_code": user_code, "approve": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);

    // 4. Next CLI poll receives Access Token, ID Token, and Refresh Token!
    let poll2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=kw-cli&device_code={device_code}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll2.status(), StatusCode::OK);
    let tokens = body_json(poll2).await;
    assert!(tokens["access_token"].as_str().is_some());
    assert!(tokens["id_token"].as_str().is_some());
    assert!(tokens["refresh_token"].as_str().is_some());
}

#[tokio::test]
async fn test_scim2_users_and_groups_provisioning_lifecycle() {
    let app = setup_app().await;

    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "ScimOrg", "slug": "scimorg" })).await;
    let org_id = org["id"].as_str().unwrap();

    // Issue SCIM bearer token
    let (st, tok_res) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/scim-tokens"),
        json!({ "name": "Okta Provisioner" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let scim_token = tok_res["token"].as_str().unwrap().to_string();
    let scim_token_id = tok_res["scim_token"]["id"].as_str().unwrap().to_string();
    assert!(scim_token.starts_with("kw_scim_"));

    // 1. Provision user via SCIM 2.0 POST /scim/v2/Users
    let create_u = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header(header::AUTHORIZATION, format!("Bearer {scim_token}"))
                .header(header::CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    json!({
                        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                        "userName": "scim.alice",
                        "displayName": "SCIM Alice",
                        "active": true,
                        "emails": [{ "value": "alice@scimorg.test", "primary": true }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_u.status(), StatusCode::CREATED);
    assert_eq!(
        create_u.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/scim+json"
    );
    let scim_user = body_json(create_u).await;
    let user_id = scim_user["id"].as_str().unwrap().to_string();
    assert_eq!(scim_user["userName"], "scim.alice");

    // 2. Filter user by userName eq
    let list_u = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/scim/v2/Users?filter=userName%20eq%20%22scim.alice%22")
                .header(header::AUTHORIZATION, format!("Bearer {scim_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_u.status(), StatusCode::OK);
    let list_body = body_json(list_u).await;
    assert_eq!(list_body["totalResults"], 1);

    // 3. Provision SCIM Group with Alice, then PATCH remove Alice
    let create_g = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Groups")
                .header(header::AUTHORIZATION, format!("Bearer {scim_token}"))
                .header(header::CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    json!({
                        "displayName": "Engineering",
                        "members": [{ "value": user_id }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_g.status(), StatusCode::CREATED);
    let grp = body_json(create_g).await;
    let grp_id = grp["id"].as_str().unwrap();
    assert_eq!(grp["members"].as_array().unwrap().len(), 1);

    let patch_g = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/scim/v2/Groups/{grp_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {scim_token}"))
                .header(header::CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    json!({
                        "Operations": [{
                            "op": "remove",
                            "path": "members",
                            "value": [{ "value": user_id }]
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_g.status(), StatusCode::OK);
    assert_eq!(body_json(patch_g).await["members"].as_array().unwrap().len(), 0);

    // 4. Deprovision user via SCIM PATCH active=false
    let patch_u = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {scim_token}"))
                .header(header::CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    json!({
                        "Operations": [{ "op": "replace", "path": "active", "value": false }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_u.status(), StatusCode::OK);
    assert_eq!(body_json(patch_u).await["active"], false);

    // 5. Revoking SCIM token immediately blocks further SCIM calls
    let rev = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/scim-tokens/{scim_token_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::NO_CONTENT);

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/scim/v2/Users")
                .header(header::AUTHORIZATION, format!("Bearer {scim_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_oidc_rp_initiated_and_backchannel_logout() {
    let received_tokens: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rt_clone = received_tokens.clone();

    let mock_rp = Router::new().route(
        "/backchannel-logout",
        post(move |Form(form): Form<HashMap<String, String>>| {
            let store = rt_clone.clone();
            async move {
                if let Some(tok) = form.get("logout_token") {
                    store.lock().await.push(tok.clone());
                }
                StatusCode::OK
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rp_handle = tokio::spawn(async move {
        axum::serve(listener, mock_rp).await.unwrap();
    });

    let app = setup_app().await;
    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "LogoutOrg", "slug": "logoutorg" })).await;
    let org_id = org["id"].as_str().unwrap();
    let (_, proj) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({ "name": "Web", "slug": "web" }),
    )
    .await;
    let proj_id = proj["id"].as_str().unwrap();

    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/projects/{proj_id}/clients"),
        json!({
            "name": "RP Web App",
            "client_id": "rp-web",
            "client_type": "public",
            "redirect_uris": ["https://app.logoutorg.test/cb"],
            "post_logout_redirect_uris": ["https://app.logoutorg.test/goodbye"],
            "backchannel_logout_uri": format!("http://{addr}/backchannel-logout"),
            "allowed_scopes": ["openid", "profile", "email"],
            "grant_types": ["authorization_code"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, user) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/users"),
        json!({
            "email": "bob@logoutorg.test",
            "username": "bob",
            "password": "LogoutPass123!",
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let user_id = user["id"].as_str().unwrap();

    // Sign in to create an active session
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "logoutorg",
                        "identifier": "bob@logoutorg.test",
                        "password": "LogoutPass123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(login_resp.headers());

    // 1. Open redirect attempt MUST be rejected
    let bad_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/oauth2/logout?client_id=rp-web&post_logout_redirect_uri=https://evil.example/phish")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_logout.status(), StatusCode::BAD_REQUEST);

    // 2. Valid RP-Initiated Logout redirects, clears session, and triggers Back-Channel Logout JWT!
    let ok_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/oauth2/logout?client_id=rp-web&post_logout_redirect_uri=https://app.logoutorg.test/goodbye&state=bye123")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        ok_logout.headers().get(header::LOCATION).unwrap(),
        "https://app.logoutorg.test/goodbye?state=bye123"
    );

    // Verify RP received a valid RFC 8417 Back-Channel Logout Token JWT (with no nonce!)
    let tokens = received_tokens.lock().await;
    assert_eq!(tokens.len(), 1);
    let claims = decode_jwt_payload(&tokens[0]);
    assert_eq!(claims["sub"], user_id);
    assert_eq!(claims["aud"], "rp-web");
    assert!(claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
    assert!(claims.get("nonce").is_none());

    // Session is revoked
    let sess_check = app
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
    assert_eq!(sess_check.status(), StatusCode::UNAUTHORIZED);

    // Verify new docs route serves 200 OK
    let docs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/docs/sso-scim-device")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(docs_resp.status(), StatusCode::OK);

    rp_handle.abort();
}
