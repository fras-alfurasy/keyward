#![cfg(all(feature = "sqlite", feature = "saml", feature = "ldap"))]

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::AppConfig;
use keyward::core::ldap::escape_ldap_filter;
use keyward::core::CoreServices;
use keyward::storage::sqlite::SqliteStorage;
use keyward::storage::Storage;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase8-admin-secret";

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

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn body_json(resp: axum::response::Response) -> Value {
    let txt = body_text(resp).await;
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

async fn admin_get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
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

#[tokio::test]
async fn test_saml2_idp_sp_roundtrip_xml_dsig_rotation_and_tamper_rejection() {
    let app = setup_app().await;

    // Create IdP org ("acme") and SP org ("beta")
    let (_, acme) = admin_post(&app, "/api/v1/orgs", json!({ "name": "Acme IdP", "slug": "acme" })).await;
    let acme_id = acme["id"].as_str().unwrap();
    let (_, beta) = admin_post(&app, "/api/v1/orgs", json!({ "name": "Beta SP", "slug": "beta" })).await;
    let beta_id = beta["id"].as_str().unwrap();

    // Create user in acme
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{acme_id}/users"),
        json!({
            "email": "alice@acme.test",
            "username": "alice",
            "display_name": "Alice Acme",
            "password": "SamlPassword123!",
            "email_verified": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. Initial IdP Metadata XML auto-generates first X.509 RSA-2048 cert; rotating publishes BOTH active & retired certs
    let init_meta = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/saml/idp/acme/metadata")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_meta.status(), StatusCode::OK);
    assert_eq!(body_text(init_meta).await.matches("<ds:X509Certificate>").count(), 1);

    let (st, rotated_key) = admin_post(&app, "/api/v1/saml/keys/rotate", json!({})).await;
    assert_eq!(st, StatusCode::OK);
    let active_cert_pem = rotated_key["cert_pem"].as_str().unwrap().to_string();
    assert!(active_cert_pem.contains("BEGIN CERTIFICATE"));

    let meta_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/saml/idp/acme/metadata")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(meta_resp.status(), StatusCode::OK);
    let meta_xml = body_text(meta_resp).await;
    assert!(meta_xml.contains("<md:IDPSSODescriptor"));
    assert_eq!(meta_xml.matches("<ds:X509Certificate>").count(), 2);

    // 2. Register Beta (Keyward SP) as a SAML SP on Acme (Keyward IdP)
    let beta_sp_entity = "http://127.0.0.1:8080/saml/sp/beta/metadata";
    let beta_acs_url = "http://127.0.0.1:8080/saml/sp/beta/acme-idp/acs";
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{acme_id}/saml/sps"),
        json!({
            "name": "Beta Workspace",
            "entity_id": beta_sp_entity,
            "acs_url": beta_acs_url,
            "sign_assertions": true,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 3. Register Acme (Keyward IdP) as an external SAML IdP on Beta (Keyward SP)
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{beta_id}/saml/idps"),
        json!({
            "name": "Acme Corporate SAML",
            "slug": "acme-idp",
            "entity_id": "http://127.0.0.1:8080/saml/idp/acme/metadata",
            "sso_url": "http://127.0.0.1:8080/saml/idp/acme/sso",
            "x509_cert_pem": active_cert_pem,
            "auto_create_user": true,
            "auto_link_verified_email": true,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Verify SP metadata XML serves cleanly
    let sp_meta = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/saml/sp/beta/acme-idp/metadata")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sp_meta.status(), StatusCode::OK);
    assert!(body_text(sp_meta).await.contains("<md:SPSSODescriptor"));

    // 4. SP-initiated HTTP-Redirect login generates deflated AuthnRequest
    let sp_login = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/saml/sp/beta/acme-idp/login?RelayState=dash")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sp_login.status(), StatusCode::TEMPORARY_REDIRECT);
    let redirect_loc = sp_login.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let parsed_loc = Url::parse(redirect_loc).unwrap();
    let saml_req = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "SAMLRequest")
        .unwrap()
        .1
        .to_string();

    // 5. Authenticate Alice in Acme and hit IdP SSO endpoint with deflated AuthnRequest
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "org_slug": "acme",
                        "identifier": "alice@acme.test",
                        "password": "SamlPassword123!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let acme_cookie = extract_cookie_pair(login_resp.headers());

    let idp_sso_url = Url::parse_with_params(
        "http://127.0.0.1:8080/saml/idp/acme/sso",
        &[("SAMLRequest", saml_req.as_str()), ("format", "json")],
    )
    .unwrap();
    let sso_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{}?{}", idp_sso_url.path(), idp_sso_url.query().unwrap()))
                .header(header::COOKIE, &acme_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sso_resp.status(), StatusCode::OK);
    let sso_json = body_json(sso_resp).await;
    let saml_response_b64 = sso_json["SAMLResponse"].as_str().unwrap().to_string();

    // 6. Tamper Test: mutating NameID invalidates RSA-SHA256 XML-DSig -> MUST fail with 401!
    let raw_xml = String::from_utf8(BASE64_STD.decode(&saml_response_b64).unwrap()).unwrap();
    let tampered_xml = raw_xml.replace("alice@acme.test", "admin@acme.test");
    let tampered_b64 = BASE64_STD.encode(tampered_xml.as_bytes());
    let tampered_form = serde_urlencoded::to_string([("SAMLResponse", tampered_b64.as_str())]).unwrap();

    let tampered_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/saml/sp/beta/acme-idp/acs")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT, "application/json")
                .body(Body::from(tampered_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tampered_resp.status(), StatusCode::UNAUTHORIZED);

    // 7. Valid SAMLResponse passes RSA-SHA256 verification and JIT-provisions Alice into Beta!
    let valid_form = serde_urlencoded::to_string([("SAMLResponse", saml_response_b64.as_str())]).unwrap();
    let acs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/saml/sp/beta/acme-idp/acs")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT, "application/json")
                .body(Body::from(valid_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acs_resp.status(), StatusCode::OK);
    assert!(acs_resp.headers().get(header::SET_COOKIE).is_some());
    let acs_body = body_json(acs_resp).await;
    assert_eq!(acs_body["jit_created"], true);
    assert_eq!(acs_body["user"]["email"], "alice@acme.test");
}

#[tokio::test]
async fn test_ldap_directory_management_rfc4515_and_docs_route() {
    assert_eq!(
        escape_ldap_filter("alice)(|(uid=*"),
        "alice\\29\\28|\\28uid=\\2a"
    );

    let app = setup_app().await;
    let (_, org) = admin_post(&app, "/api/v1/orgs", json!({ "name": "LdapOrg", "slug": "ldaporg" })).await;
    let org_id = org["id"].as_str().unwrap();

    // Invalid URL scheme rejected
    let (st, _) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/ldap-directories"),
        json!({
            "name": "Bad Scheme",
            "slug": "bad",
            "server_url": "https://ldap.example.com",
            "bind_dn": "cn=admin,dc=example,dc=com",
            "bind_password": "secret",
            "base_dn": "dc=example,dc=com"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid LDAP directory created
    let (st, dir) = admin_post(
        &app,
        &format!("/api/v1/orgs/{org_id}/ldap-directories"),
        json!({
            "name": "Corp OpenLDAP",
            "slug": "corp-ldap",
            "server_url": "ldap://127.0.0.1:1",
            "bind_dn": "cn=readonly,dc=acme,dc=test",
            "bind_password": "super-secret-bind-password",
            "base_dn": "ou=users,dc=acme,dc=test",
            "group_filter": "(objectClass=groupOfNames)",
            "sync_interval_secs": 300
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let dir_id = dir["id"].as_str().unwrap();
    // bind_password must NEVER be serialized in responses
    assert!(dir.get("bind_password").is_none());

    let (st, list) = admin_get(&app, &format!("/api/v1/orgs/{org_id}/ldap-directories")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert!(list[0].get("bind_password").is_none());

    // Connection test against unreachable port fails cleanly
    let (st, _) = admin_post(&app, &format!("/api/v1/ldap-directories/{dir_id}/test"), json!({})).await;
    assert!(st.is_server_error() || st == StatusCode::UNAUTHORIZED);

    // Delete LDAP directory
    let del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/ldap-directories/{dir_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    // Verify /docs/ldap-saml serves 200 OK
    let docs_resp = app
        .clone()
        .oneshot(Request::builder().uri("/docs/ldap-saml").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(docs_resp.status(), StatusCode::OK);
}
