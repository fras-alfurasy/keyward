#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::keycloak_import::{import_keycloak_realm_str, KeycloakImportOptions};
use keyward::config::AppConfig;
use keyward::core::crypto::sha256_b64url;
use keyward::core::CoreServices;
use keyward::storage::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase11-bootstrap-secret";

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let txt = String::from_utf8(bytes.to_vec()).unwrap();
    serde_json::from_str(&txt).unwrap_or_else(|e| panic!("invalid json ({e}): {txt}"))
}

async fn setup_app() -> (axum::Router, CoreServices, tempfile::NamedTempFile) {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let db_url = format!("sqlite://{}?mode=rwc", tmp.path().display());

    let mut cfg = AppConfig::default();
    cfg.database_url = db_url.clone();
    cfg.issuer_url = Url::parse("https://id.keyward.test").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());

    let storage = Storage::connect_and_migrate(&db_url).await.unwrap();
    let core = CoreServices::initialize(cfg, storage).await.unwrap();
    let app = build_router(core.clone());
    (app, core, tmp)
}

async fn admin_post(app: &axum::Router, token: &str, uri: &str, body: Value) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn admin_get(app: &axum::Router, token: &str, uri: &str) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn issue_user_pkce_token(
    app: &axum::Router,
    org_slug: &str,
    email: &str,
    password: &str,
    client_id: &str,
    redirect_uri: &str,
) -> String {
    // 1. Login to get session cookie + CSRF
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": org_slug,
                        "identifier": email,
                        "password": password,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_body = body_json(login_resp).await;
    let csrf = login_body["csrf_token"].as_str().unwrap().to_string();

    // 2. Authorize POST with PKCE S256 (RFC 6749 form-encoded -> 303 redirect with ?code=...)
    let verifier = "keyward_admin_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge = sha256_b64url(verifier);

    let auth_form = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "openid profile email"),
        ("state", "st-admin-1"),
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
                .header(header::COOKIE, &set_cookie)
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

    // 3. Exchange code for access token
    let form = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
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
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_json = body_json(tok_resp).await;
    tok_json["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn oidc_human_admin_login_and_per_org_delegated_rbac() {
    let (app, _core, _tmp) = setup_app().await;

    // Create Org A and Org B using bootstrap API key
    let org_a = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            "/api/v1/orgs",
            json!({ "name": "Acme Corp", "slug": "acme" }),
        )
        .await,
    )
    .await;
    let org_a_id = org_a["id"].as_str().unwrap();

    let org_b = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            "/api/v1/orgs",
            json!({ "name": "Beta Corp", "slug": "beta" }),
        )
        .await,
    )
    .await;
    let org_b_id = org_b["id"].as_str().unwrap();

    // Create projects in Org A and Org B
    let proj_a = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/orgs/{org_a_id}/projects"),
            json!({ "name": "Acme Console", "slug": "console" }),
        )
        .await,
    )
    .await;
    let proj_a_id = proj_a["id"].as_str().unwrap();

    let proj_b = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/orgs/{org_b_id}/projects"),
            json!({ "name": "Beta Core", "slug": "core" }),
        )
        .await,
    )
    .await;
    let proj_b_id = proj_b["id"].as_str().unwrap();

    // Register public PKCE client for /admin in Org A
    let redirect = "https://id.keyward.test/admin";
    let resp = admin_post(
        &app,
        ADMIN_KEY,
        &format!("/api/v1/projects/{proj_a_id}/clients"),
        json!({
            "name": "Keyward Admin UI",
            "client_id": "keyward-admin-ui",
            "client_type": "public",
            "redirect_uris": [redirect],
            "allowed_scopes": ["openid", "profile", "email"],
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Create roles: org_admin and super_admin
    let role_org_admin = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/projects/{proj_a_id}/roles"),
            json!({ "name": "org_admin", "description": "Delegated Org Admin" }),
        )
        .await,
    )
    .await;
    let role_super_admin = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/projects/{proj_a_id}/roles"),
            json!({ "name": "super_admin", "description": "Instance Super Admin" }),
        )
        .await,
    )
    .await;

    // Create 3 users in Org A (regular, org_admin, super_admin) and 1 user in Org B
    let regular_user = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/orgs/{org_a_id}/users"),
            json!({ "email": "viewer@acme.test", "username": "viewer", "password": "Password123!" }),
        )
        .await,
    )
    .await;
    let org_admin_user = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/orgs/{org_a_id}/users"),
            json!({ "email": "alice@acme.test", "username": "alice", "password": "Password123!" }),
        )
        .await,
    )
    .await;
    let super_admin_user = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/orgs/{org_a_id}/users"),
            json!({ "email": "root@acme.test", "username": "root", "password": "Password123!" }),
        )
        .await,
    )
    .await;
    let org_b_user = body_json(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!("/api/v1/orgs/{org_b_id}/users"),
            json!({ "email": "bob@beta.test", "username": "bob", "password": "Password123!" }),
        )
        .await,
    )
    .await;

    let _ = regular_user["id"].as_str().unwrap();
    let org_admin_id = org_admin_user["id"].as_str().unwrap();
    let super_admin_id = super_admin_user["id"].as_str().unwrap();
    let org_b_user_id = org_b_user["id"].as_str().unwrap();

    // Assign roles
    assert_eq!(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!(
                "/api/v1/users/{org_admin_id}/roles/{}",
                role_org_admin["id"].as_str().unwrap()
            ),
            json!({})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        admin_post(
            &app,
            ADMIN_KEY,
            &format!(
                "/api/v1/users/{super_admin_id}/roles/{}",
                role_super_admin["id"].as_str().unwrap()
            ),
            json!({})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );

    // Issue OIDC PKCE tokens for all three Org A users
    let regular_jwt = issue_user_pkce_token(
        &app,
        "acme",
        "viewer@acme.test",
        "Password123!",
        "keyward-admin-ui",
        redirect,
    )
    .await;
    let org_admin_jwt = issue_user_pkce_token(
        &app,
        "acme",
        "alice@acme.test",
        "Password123!",
        "keyward-admin-ui",
        redirect,
    )
    .await;
    let super_admin_jwt = issue_user_pkce_token(
        &app,
        "acme",
        "root@acme.test",
        "Password123!",
        "keyward-admin-ui",
        redirect,
    )
    .await;

    // 1. Regular user is denied admin API access (403)
    assert_eq!(
        admin_get(&app, &regular_jwt, "/api/v1/admin/me").await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        admin_get(&app, &regular_jwt, "/api/v1/orgs").await.status(),
        StatusCode::FORBIDDEN
    );

    // 2. Delegated Org Admin sees ONLY Org A and cannot touch Org B or super-admin operations
    let me_resp = admin_get(&app, &org_admin_jwt, "/api/v1/admin/me").await;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me = body_json(me_resp).await;
    assert_eq!(me["auth_method"], "oidc_jwt");
    assert_eq!(me["is_super_admin"], false);
    assert_eq!(me["scoped_org_id"], org_a_id);

    let orgs_visible = body_json(admin_get(&app, &org_admin_jwt, "/api/v1/orgs").await).await;
    assert_eq!(orgs_visible.as_array().unwrap().len(), 1);
    assert_eq!(orgs_visible[0]["id"], org_a_id);

    // Org Admin CAN manage Org A users
    assert_eq!(
        admin_get(&app, &org_admin_jwt, &format!("/api/v1/orgs/{org_a_id}/users"))
            .await
            .status(),
        StatusCode::OK
    );

    // Org Admin CANNOT read Org B org, Org B users, Org B user by ID, or Org B project by ID!
    assert_eq!(
        admin_get(&app, &org_admin_jwt, &format!("/api/v1/orgs/{org_b_id}"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        admin_get(&app, &org_admin_jwt, &format!("/api/v1/orgs/{org_b_id}/users"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        admin_get(&app, &org_admin_jwt, &format!("/api/v1/users/{org_b_user_id}"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        admin_get(&app, &org_admin_jwt, &format!("/api/v1/projects/{proj_b_id}"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    // Org Admin CANNOT create new orgs or rotate global signing keys!
    assert_eq!(
        admin_post(
            &app,
            &org_admin_jwt,
            "/api/v1/orgs",
            json!({ "name": "Rogue Org", "slug": "rogue" })
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        admin_post(&app, &org_admin_jwt, "/api/v1/keys/rotate", json!({}))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Human Super Admin via OIDC sees BOTH orgs and can rotate keys
    let super_me = body_json(admin_get(&app, &super_admin_jwt, "/api/v1/admin/me").await).await;
    assert_eq!(super_me["is_super_admin"], true);
    assert_eq!(super_me["auth_method"], "oidc_jwt");

    let all_orgs = body_json(admin_get(&app, &super_admin_jwt, "/api/v1/orgs").await).await;
    assert_eq!(all_orgs.as_array().unwrap().len(), 2);

    assert_eq!(
        admin_post(&app, &super_admin_jwt, "/api/v1/keys/rotate", json!({}))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn keycloak_realm_import_applies_idempotently_via_gitops() {
    let (_app, core, _tmp) = setup_app().await;

    let kc_json = r#"{
        "realm": "migrated-saas",
        "displayName": "Migrated SaaS Inc",
        "registrationAllowed": true,
        "verifyEmail": true,
        "bruteForceProtected": true,
        "failureFactor": 5,
        "waitIncrementSeconds": 300,
        "passwordPolicy": "length(10) and upperCase(1) and digits(1)",
        "roles": {
            "realm": [
                { "name": "org_admin", "description": "Org Administrator" },
                { "name": "member", "description": "Standard Member" }
            ]
        },
        "groups": [
            { "name": "Developers", "subGroups": [{ "name": "SRE" }] }
        ],
        "clients": [
            {
                "clientId": "saas-spa",
                "name": "SaaS SPA",
                "protocol": "openid-connect",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://app.migrated.test/callback"]
            },
            {
                "clientId": "saas-worker",
                "name": "SaaS Background Worker",
                "protocol": "openid-connect",
                "publicClient": false,
                "secret": "kc-worker-secret-123",
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false
            }
        ]
    }"#;

    let outcome = import_keycloak_realm_str(
        kc_json,
        &KeycloakImportOptions {
            include_secrets: true,
            ..Default::default()
        },
    )
    .unwrap();

    let first = core.gitops.apply(&outcome.config, "cli:import_keycloak").await.unwrap();
    assert!(!first.applied_changes.is_empty());

    let second = core.gitops.apply(&outcome.config, "cli:import_keycloak").await.unwrap();
    assert!(
        second.applied_changes.is_empty(),
        "second GitOps apply of imported Keycloak config must be idempotent"
    );

    let org = core
        .storage
        .orgs
        .get_by_slug("migrated-saas")
        .await
        .unwrap()
        .expect("imported org must exist");
    let clients = core
        .storage
        .clients
        .list_by_project(
            core.storage
                .projects
                .list_by_org(org.id)
                .await
                .unwrap()[0]
                .id,
        )
        .await
        .unwrap();
    assert_eq!(clients.len(), 2);
}
