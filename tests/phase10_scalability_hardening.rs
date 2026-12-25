#![cfg(feature = "sqlite")]

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use keyward::api::build_router;
use keyward::config::gitops::IdentityConfig;
use keyward::config::{AppConfig, RateLimitConfig};
use keyward::core::auth::LoginContext;
use keyward::core::totp::build_totp;
use keyward::core::CoreServices;
use keyward::domain::ids::{OrgId, SessionId, UserId};
use keyward::domain::oauth::{ClientType, OAuthClient};
use keyward::domain::org::{Organization, Project};
use keyward::domain::session::Session;
use keyward::domain::user::User;
use keyward::storage::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;

const ADMIN_KEY: &str = "phase10-admin-secret";
const ENC_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn body_json(resp: axum::response::Response) -> Value {
    let txt = body_text(resp).await;
    serde_json::from_str(&txt).unwrap_or_else(|e| panic!("invalid json ({e}): {txt}"))
}

#[tokio::test]
async fn envelope_encryption_at_rest_and_multi_replica_key_sync() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let db_url = format!("sqlite://{}?mode=rwc", tmp.path().display());

    let mut cfg = AppConfig::default();
    cfg.database_url = db_url.clone();
    cfg.issuer_url = Url::parse("https://idp.scale.test").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());
    cfg.encryption_key = Some(ENC_KEY_HEX.to_string());

    // Replica A boots and generates an encrypted EdDSA signing key
    let storage_a = Storage::connect_and_migrate_with_max_connections(&db_url, 8)
        .await
        .unwrap();
    let replica_a = CoreServices::initialize(cfg.clone(), storage_a.clone())
        .await
        .unwrap();

    // Verify raw DB row stores `enc:v1:...` ciphertext (never plaintext PEM!)
    let raw_keys = storage_a.signing_keys.list_all().await.unwrap();
    assert_eq!(raw_keys.len(), 1);
    assert!(
        raw_keys[0].private_key_pem.starts_with("enc:v1:"),
        "signing key private PEM must be encrypted at rest"
    );

    // Replica B boots against the SAME shared database
    let storage_b = Storage::connect_and_migrate_with_max_connections(&db_url, 8)
        .await
        .unwrap();
    let replica_b = CoreServices::initialize(cfg.clone(), storage_b)
        .await
        .unwrap();

    // Replica A rotates the active signing key; Replica B's in-memory KeyRing does NOT yet have the new kid
    let new_kid = replica_a.keys.rotate_key().await.unwrap();
    assert_ne!(replica_b.keys.active_kid().await, new_kid);

    // Replica A signs a JWT with the brand-new kid
    let jwt = replica_a
        .keys
        .sign_jwt(&json!({
            "iss": "https://idp.scale.test",
            "sub": "user-42",
            "exp": (Utc::now() + Duration::minutes(5)).timestamp(),
            "iat": Utc::now().timestamp()
        }))
        .await
        .unwrap();

    // Replica B automatically reloads the keyring from DB on unknown kid and verifies cleanly!
    let verified: Value = replica_b
        .keys
        .verify_jwt(&jwt, "https://idp.scale.test")
        .await
        .expect("Replica B should reload rotated key from shared DB");
    assert_eq!(verified["sub"], "user-42");

    // Verify TOTP secret is also encrypted at rest yet confirms valid RFC 6238 codes
    let now = Utc::now();
    let org = Organization {
        id: OrgId::new(),
        name: "Encrypted Org".to_string(),
        slug: "enc-org".to_string(),
        created_at: now,
        updated_at: now,
    };
    storage_a.orgs.create(&org).await.unwrap();
    let user = User {
        id: UserId::new(),
        org_id: org.id,
        email: "enc@scale.test".to_string(),
        username: "enc".to_string(),
        display_name: Some("Enc User".to_string()),
        active: true,
        email_verified: true,
        failed_login_attempts: 0,
        locked_until: None,
        created_at: now,
        updated_at: now,
    };
    storage_a
        .users
        .create_with_credential(&user, None)
        .await
        .unwrap();

    let enrollment = replica_a
        .totp
        .enroll(
            user.id,
            org.id,
            LoginContext {
                ip_address: None,
                user_agent: None,
            },
        )
        .await
        .unwrap();
    let stored_totp = storage_a.totp.get_totp(user.id).await.unwrap().unwrap();
    assert!(
        stored_totp.secret_base32.starts_with("enc:v1:"),
        "TOTP secret_base32 must be encrypted at rest"
    );
    let live_code = build_totp(&enrollment.secret_base32, &org.name, &user.email)
        .unwrap()
        .generate_current()
        .unwrap();
    replica_a
        .totp
        .confirm_enrollment(
            user.id,
            &live_code,
            LoginContext {
                ip_address: None,
                user_agent: None,
            },
        )
        .await
        .expect("TOTP confirm should decrypt secret transparently");
}

#[tokio::test]
async fn proxy_header_hardening_security_headers_prometheus_metrics_reaper_and_bugfixes() {
    let mut cfg = AppConfig::default();
    cfg.database_url = "sqlite::memory:".to_string();
    cfg.issuer_url = Url::parse("https://idp.secure.test").unwrap();
    cfg.admin_api_key = Some(ADMIN_KEY.to_string());
    // Secure default: untrusted X-Forwarded-For headers must be stripped!
    cfg.trust_proxy_headers = false;
    cfg.rate_limit = RateLimitConfig {
        ip_per_minute: 2,
        account_per_minute: 50,
    };

    let storage = Storage::connect_and_migrate(&cfg.database_url)
        .await
        .unwrap();
    let core = CoreServices::initialize(cfg, storage.clone()).await.unwrap();
    let app = build_router(core.clone());

    // 1. Spoofing X-Forwarded-For cannot bypass IP rate limit when trust_proxy_headers = false!
    for spoofed_ip in ["1.1.1.1", "2.2.2.2"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth2/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("x-forwarded-for", spoofed_ip)
                    .body(Body::from("grant_type=client_credentials"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        // Verify hardened security headers on HTTPS issuer
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert!(resp
            .headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .is_some());
    }

    // 3rd request with a DIFFERENT spoofed X-Forwarded-For STILL hits 429 because all fell into the direct bucket!
    let blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-forwarded-for", "3.3.3.3")
                .body(Body::from("grant_type=client_credentials"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Prometheus /metrics endpoint returns live counters including our rate limit rejection!
    let metrics_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_txt = body_text(metrics_resp).await;
    assert!(metrics_txt.contains("keyward_rate_limit_rejected_total{bucket=\"ip\"} 1"));
    assert!(metrics_txt.contains("keyward_tokens_issued_total{outcome=\"ok\"}"));

    // 3. Bug Fix #1: Suspended AI agent is also blocked on `client_credentials` grant!
    let now = Utc::now();
    let org = Organization {
        id: OrgId::new(),
        name: "Agent Org".to_string(),
        slug: "agent-org".to_string(),
        created_at: now,
        updated_at: now,
    };
    storage.orgs.create(&org).await.unwrap();
    let proj = Project {
        id: keyward::domain::ids::ProjectId::new(),
        org_id: org.id,
        name: "Proj".to_string(),
        slug: "proj".to_string(),
        created_at: now,
        updated_at: now,
    };
    storage.projects.create(&proj).await.unwrap();

    let agent = OAuthClient {
        id: keyward::domain::ids::OAuthClientRecordId::new(),
        org_id: org.id,
        project_id: proj.id,
        client_id: "suspended-m2m-agent".to_string(),
        client_secret_hash: Some(
            keyward::core::crypto::hash_secret_async("secret-123".to_string())
                .await
                .unwrap(),
        ),
        name: "Suspended M2M Agent".to_string(),
        client_type: ClientType::Confidential,
        redirect_uris: vec![],
        allowed_scopes: vec!["api:read".to_string()],
        grant_types: vec!["client_credentials".to_string()],
        public_key_pem: None,
        post_logout_redirect_uris: vec![],
        backchannel_logout_uri: None,
        is_agent: true,
        agent_suspended: true,
        agent_max_ttl_secs: Some(120),
        agent_allowed_resources: vec![],
        created_at: now,
        updated_at: now,
    };
    storage.clients.create(&agent).await.unwrap();

    // Fresh app with higher rate limit so we hit authenticate_client_full directly
    let mut cfg2 = AppConfig::default();
    cfg2.database_url = "sqlite::memory:".to_string();
    let core2 = CoreServices::initialize(cfg2, storage.clone()).await.unwrap();
    let app2 = build_router(core2);
    let cc_resp = app2
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth2/token")
                .header(
                    header::AUTHORIZATION,
                    format!("Basic {}", STANDARD.encode("suspended-m2m-agent:secret-123")),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=client_credentials&scope=api:read"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cc_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(cc_resp).await["error"], "access_denied");

    // 4. Bug Fix #2: GitOps `diff()` detects AI Agent field drift (`agent_max_ttl_secs`)
    let yaml = r#"
version: 1
organizations:
  - slug: agent-org
    name: Agent Org
    projects:
      - slug: proj
        name: Proj
        clients:
          - client_id: suspended-m2m-agent
            name: Suspended M2M Agent
            client_type: confidential
            allowed_scopes: ["api:read"]
            grant_types: ["client_credentials"]
            is_agent: true
            agent_max_ttl_secs: 240
            agent_allowed_resources: ["https://mcp.scale.test"]
"#;
    let spec: IdentityConfig = serde_yaml::from_str(yaml).unwrap();
    let diff = core.gitops.diff(&spec).await.unwrap();
    assert!(
        diff.changes
            .iter()
            .any(|c| c.resource_type == "oauth_client"
                && c.details.iter().any(|d| d.contains("agent_max_ttl_secs"))
                && c.details
                    .iter()
                    .any(|d| d.contains("agent_allowed_resources"))),
        "GitOps diff must report AI agent field changes: {:?}",
        diff.changes
    );

    // 5. Maintenance Reaper purges expired sessions while preserving immutable audit_logs
    let user = User {
        id: UserId::new(),
        org_id: org.id,
        email: "reaper@scale.test".to_string(),
        username: "reaper".to_string(),
        display_name: None,
        active: true,
        email_verified: true,
        failed_login_attempts: 0,
        locked_until: None,
        created_at: now,
        updated_at: now,
    };
    storage
        .users
        .create_with_credential(&user, None)
        .await
        .unwrap();

    let expired_session = Session {
        id: SessionId::new(),
        user_id: user.id,
        org_id: org.id,
        token_hash: "expired-hash-1".to_string(),
        csrf_token: "csrf-1".to_string(),
        ip_address: None,
        user_agent: None,
        expires_at: now - Duration::minutes(10),
        revoked_at: None,
        created_at: now - Duration::hours(1),
    };
    storage.sessions.create(&expired_session).await.unwrap();

    let audit_before = storage
        .audit_logs
        .query(&keyward::domain::audit::AuditLogFilter {
            org_id: None,
            event_type: None,
            actor_id: None,
            since: None,
            until: None,
            limit: 100,
            offset: 0,
        })
        .await
        .unwrap()
        .total;

    let report = storage.maintenance.purge_expired(Utc::now()).await.unwrap();
    assert_eq!(report.sessions, 1);

    let audit_after = storage
        .audit_logs
        .query(&keyward::domain::audit::AuditLogFilter {
            org_id: None,
            event_type: None,
            actor_id: None,
            since: None,
            until: None,
            limit: 100,
            offset: 0,
        })
        .await
        .unwrap()
        .total;
    assert_eq!(audit_before, audit_after, "audit_logs must remain untouched");
}
