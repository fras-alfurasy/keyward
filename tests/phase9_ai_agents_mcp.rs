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
use keyward::storage::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase9-admin-secret";

async fn setup_app() -> (Router, CoreServices) {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse("http://localhost:8080").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());

    let storage = Storage::connect_and_migrate(&cfg.database_url)
        .await
        .expect("sqlite init");
    let core = CoreServices::initialize(cfg, storage)
        .await
        .expect("core init");
    let app = build_router(core.clone());
    (app, core)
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

fn basic_auth(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

#[tokio::test]
async fn mcp_discovery_rfc7591_dcr_rfc8707_kill_switch_and_user_revocation() {
    let (app, _core) = setup_app().await;

    // 1. RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata
    let prm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prm_resp.status(), StatusCode::OK);
    let prm = body_json(prm_resp).await;
    assert_eq!(prm["authorization_servers"][0], "http://localhost:8080");
    assert_eq!(
        prm["mcp_oauth_extensions"]["dynamic_client_registration"],
        "http://localhost:8080/oauth2/register"
    );

    let as_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(as_resp.status(), StatusCode::OK);
    let as_doc = body_json(as_resp).await;
    assert_eq!(
        as_doc["registration_endpoint"],
        "http://localhost:8080/oauth2/register"
    );
    assert_eq!(as_doc["resource_indicators_supported"], true);

    // 2. Bootstrap Org, Project, Web Client & User
    let org = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/orgs")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "name": "MCP Labs", "slug": "mcp-labs" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let org_id = org["id"].as_str().unwrap();

    let project = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/orgs/{org_id}/projects"))
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "name": "Workspace", "slug": "workspace" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let project_id = project["id"].as_str().unwrap();

    let web_client = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/projects/{project_id}/clients"))
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "Web App",
                            "client_id": "mcp-web",
                            "client_type": "confidential",
                            "redirect_uris": ["http://localhost:3000/callback"],
                            "allowed_scopes": ["openid", "profile", "email", "orders:read", "orders:create"],
                            "grant_types": ["authorization_code", "refresh_token"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let web_secret = web_client["client_secret"].as_str().unwrap().to_string();

    let _user = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/orgs/{org_id}/users"))
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "email": "ada@mcp.test",
                            "username": "ada",
                            "display_name": "Ada Lovelace",
                            "password": "Password123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;

    // 3. RFC 7591 Dynamic Client Registration for an AI Agent with RFC 8707 resource allowlist & 180s max TTL
    let dcr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_name": "MCP Autonomous Shopping Agent",
                        "org_slug": "mcp-labs",
                        "project_slug": "workspace",
                        "token_endpoint_auth_method": "client_secret_basic",
                        "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"],
                        "scope": "openid profile orders:read orders:create",
                        "is_agent": true,
                        "agent_max_ttl_secs": 180,
                        "agent_allowed_resources": ["https://mcp.novashop.test/api"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    let dcr = body_json(dcr_resp).await;
    let agent_client_id = dcr["client_id"].as_str().unwrap().to_string();
    let agent_secret = dcr["client_secret"].as_str().unwrap().to_string();
    assert_eq!(dcr["is_agent"], true);
    assert_eq!(dcr["agent_max_ttl_secs"], 180);

    // 4. Sign in as Ada & obtain a human user access token via PKCE S256
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "mcp-labs",
                        "identifier": "ada@mcp.test",
                        "password": "Password123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let session_cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_json = body_json(login_resp).await;
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

    let verifier = generate_random_token(32);
    let challenge = sha256_b64url(&verifier);
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth2/authorize?response_type=code&client_id=mcp-web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20orders%3Aread%20orders%3Acreate&code_challenge={challenge}&code_challenge_method=S256"
                ))
                .header(header::COOKIE, &session_cookie)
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
        .to_string();

    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::AUTHORIZATION, basic_auth("mcp-web", &web_secret))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let user_token = body_json(tok_resp).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 5. RFC 8707 Enforcement: disallowed resource is rejected with 403
    let bad_res_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&agent_client_id, &agent_secret),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=openid%20orders:read&resource=https://evil.example.com/api"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_res_resp.status(), StatusCode::FORBIDDEN);

    // 6. Allowed RFC 8707 resource succeeds with capped 180s TTL
    let ex_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&agent_client_id, &agent_secret),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=openid%20orders:read&resource=https://mcp.novashop.test/api"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ex_resp.status(), StatusCode::OK);
    let ex_json = body_json(ex_resp).await;
    assert_eq!(ex_json["expires_in"], 180);
    let delegated_jwt = ex_json["access_token"].as_str().unwrap().to_string();

    // Introspect confirms active: true & nested act claim
    let intro1 = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth2/introspect")
                    .header(header::AUTHORIZATION, basic_auth("mcp-web", &web_secret))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("token={delegated_jwt}")))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(intro1["active"], true);
    assert_eq!(intro1["act"]["sub"], agent_client_id);

    // 7. User Self-Service "Connected AI Agents" (/auth/agents) sees & revokes delegation
    let my_agents = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/auth/agents")
                    .header(header::COOKIE, &session_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(my_agents.as_array().unwrap().len(), 1);
    let del_id = my_agents[0]["id"].as_str().unwrap();
    assert_eq!(my_agents[0]["active"], true);

    let rev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/auth/agents/{del_id}"))
                .header(header::COOKIE, &session_cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::NO_CONTENT);

    // Revoked delegated JWT now fails live introspection!
    let intro2 = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth2/introspect")
                    .header(header::AUTHORIZATION, basic_auth("mcp-web", &web_secret))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("token={delegated_jwt}")))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(intro2["active"], false);

    // 8. Admin Per-Agent Kill Switch suspends agent, revokes active tokens & blocks new exchanges
    let ex2 = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth2/token")
                    .header(
                        header::AUTHORIZATION,
                        basic_auth(&agent_client_id, &agent_secret),
                    )
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=openid%20orders:read&resource=https://mcp.novashop.test/api"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let delegated_jwt2 = ex2["access_token"].as_str().unwrap().to_string();

    let agents_list = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/orgs/{org_id}/agents"))
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let agent_record_id = agents_list[0]["client"]["id"].as_str().unwrap();
    assert_eq!(agents_list[0]["active_delegations"], 1);

    let kill_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/orgs/{org_id}/agents/{agent_record_id}/suspend"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(kill_resp.status(), StatusCode::OK);
    let kill_json = body_json(kill_resp).await;
    assert_eq!(kill_json["agent_suspended"], true);
    assert_eq!(kill_json["revoked_delegations"], 1);

    // Existing token is immediately inactive
    let intro3 = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth2/introspect")
                    .header(header::AUTHORIZATION, basic_auth("mcp-web", &web_secret))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("token={delegated_jwt2}")))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(intro3["active"], false);

    // New token exchange while suspended is blocked (403)
    let blocked_ex = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&agent_client_id, &agent_secret),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=openid%20orders:read&resource=https://mcp.novashop.test/api"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_ex.status(), StatusCode::FORBIDDEN);

    // Resume agent -> token exchange works again!
    let resume_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/orgs/{org_id}/agents/{agent_record_id}/resume"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resume_resp.status(), StatusCode::OK);

    let resumed_ex = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(
                    header::AUTHORIZATION,
                    basic_auth(&agent_client_id, &agent_secret),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=openid%20orders:read&resource=https://mcp.novashop.test/api"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resumed_ex.status(), StatusCode::OK);
}
