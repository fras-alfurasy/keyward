pub mod admin;
pub mod agents;
pub mod auth;
pub mod enterprise;
pub mod error;
pub mod federation;
pub mod flows;
pub mod health;
pub mod lifecycle;
pub mod middleware;
pub mod oauth;
pub mod protocols;
pub mod ui;

use crate::core::CoreServices;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request};
use axum::http::{header, HeaderName, HeaderValue, Method};
use axum::middleware::{from_fn, Next};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::Router;
use std::net::SocketAddr;
use tower_http::cors::CorsLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

async fn sanitize_client_ip_headers(
    trust_proxy_headers: bool,
    mut req: Request,
    next: Next,
) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string());

    if !trust_proxy_headers {
        req.headers_mut().remove("x-forwarded-for");
        req.headers_mut().remove("x-real-ip");
        if let Some(ip) = peer_ip {
            if let Ok(hv) = HeaderValue::from_str(&ip) {
                req.headers_mut()
                    .insert(HeaderName::from_static("x-real-ip"), hv);
            }
        }
    } else if req.headers().get("x-forwarded-for").is_none()
        && req.headers().get("x-real-ip").is_none()
    {
        if let Some(ip) = peer_ip {
            if let Ok(hv) = HeaderValue::from_str(&ip) {
                req.headers_mut()
                    .insert(HeaderName::from_static("x-real-ip"), hv);
            }
        }
    }

    next.run(req).await
}

pub fn build_router(core: CoreServices) -> Router {
    let trust_proxy_headers = core.config.trust_proxy_headers;
    let max_body_bytes = core.config.max_request_body_bytes;
    let is_https = core.config.issuer_url.scheme() == "https";
    let cors_origins: Vec<HeaderValue> = core
        .config
        .cors_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();

    let app = Router::new()
        // Embedded Website, Docs Portal (multi-page), Login UI & Admin Console (single-binary rust-embed)
        .route("/", get(ui::landing_page))
        .route("/docs", get(ui::docs_page))
        .route("/docs/{*slug}", get(ui::docs_page))
        .route("/login", get(ui::login_page))
        .route("/device", get(ui::device_page))
        .route("/admin", get(ui::admin_page))
        .route("/assets/{*path}", get(ui::static_asset))
        // Health, Readiness & Prometheus Metrics
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .route("/metrics", get(health::metrics))
        // OIDC, OAuth 2.1 & MCP Discovery / JWKS (RFC 8414, RFC 9728)
        .route("/.well-known/openid-configuration", get(oauth::discovery))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::discovery),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(agents::protected_resource_metadata),
        )
        .route("/.well-known/jwks.json", get(oauth::jwks))
        // OAuth 2.1, OIDC & RFC 7591 Dynamic Client Registration
        .route("/oauth2/register", post(agents::dynamic_client_register))
        .route(
            "/oauth2/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/oauth2/token", post(oauth::token))
        .route("/oauth2/revoke", post(oauth::revoke))
        .route("/oauth2/introspect", post(oauth::introspect))
        .route("/oauth2/userinfo", get(oauth::userinfo).post(oauth::userinfo))
        .route(
            "/oauth2/device_authorization",
            post(oauth::device_authorization),
        )
        .route("/oauth2/device/decision", post(oauth::device_decision))
        .route(
            "/oauth2/logout",
            get(oauth::oidc_logout_get).post(oauth::oidc_logout_post),
        )
        // Phase 7: External SSO Brokering (Google, GitHub, Microsoft, Okta, Generic OIDC)
        .route("/auth/sso/providers", get(federation::list_public_providers))
        .route("/auth/saml/providers", get(protocols::list_public_saml_idps))
        .route(
            "/auth/sso/{provider_slug}/start",
            get(federation::sso_start),
        )
        .route(
            "/auth/sso/{provider_slug}/callback",
            get(federation::sso_callback),
        )
        // Phase 8: SAML 2.0 Identity Provider (IdP) & Service Provider (SP) Endpoints
        .route(
            "/saml/idp/{org_slug}/metadata",
            get(protocols::saml_idp_metadata),
        )
        .route(
            "/saml/idp/{org_slug}/sso",
            get(protocols::saml_idp_sso_get).post(protocols::saml_idp_sso_post),
        )
        .route(
            "/saml/sp/{org_slug}/{idp_slug}/metadata",
            get(protocols::saml_sp_metadata),
        )
        .route(
            "/saml/sp/{org_slug}/{idp_slug}/login",
            get(protocols::saml_sp_login),
        )
        .route(
            "/saml/sp/{org_slug}/{idp_slug}/acs",
            post(protocols::saml_sp_acs),
        )
        // Phase 7: SCIM 2.0 Directory Provisioning (RFC 7643 / 7644)
        .route(
            "/scim/v2/Users",
            get(federation::scim_list_users).post(federation::scim_create_user),
        )
        .route(
            "/scim/v2/Users/{user_id}",
            get(federation::scim_get_user)
                .put(federation::scim_replace_user)
                .patch(federation::scim_patch_user)
                .delete(federation::scim_delete_user),
        )
        .route(
            "/scim/v2/Groups",
            get(federation::scim_list_groups).post(federation::scim_create_group),
        )
        .route(
            "/scim/v2/Groups/{group_id}",
            get(federation::scim_get_group)
                .patch(federation::scim_patch_group)
                .delete(federation::scim_delete_group),
        )
        // Session authentication, Self-Service Lifecycle, Passkeys, TOTP MFA, Discovery, Sessions & PATs
        .route("/auth/discover", get(enterprise::discover_org))
        .route("/auth/register", post(lifecycle::register))
        .route("/auth/verify-email", post(lifecycle::verify_email))
        .route(
            "/auth/password-reset/request",
            post(lifecycle::request_password_reset),
        )
        .route(
            "/auth/password-reset/confirm",
            post(lifecycle::confirm_password_reset),
        )
        .route(
            "/auth/magic-link/request",
            post(lifecycle::request_magic_link),
        )
        .route("/auth/magic-link/verify", post(lifecycle::verify_magic_link))
        .route(
            "/auth/invitations/accept",
            post(lifecycle::accept_invitation),
        )
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route(
            "/auth/sessions",
            get(enterprise::list_my_sessions).delete(enterprise::revoke_all_my_sessions),
        )
        .route(
            "/auth/sessions/{session_id}",
            delete(enterprise::revoke_my_session),
        )
        .route(
            "/auth/pats",
            post(enterprise::create_my_pat).get(enterprise::list_my_pats),
        )
        .route("/auth/pats/{pat_id}", delete(enterprise::revoke_my_pat))
        // Phase 9: User Self-Service Connected AI Agents
        .route("/auth/agents", get(agents::list_my_agents))
        .route(
            "/auth/agents/{delegation_id}",
            delete(agents::revoke_my_agent_delegation),
        )
        .route(
            "/auth/passkeys/register/start",
            post(auth::passkey_register_start),
        )
        .route(
            "/auth/passkeys/register/finish",
            post(auth::passkey_register_finish),
        )
        .route("/auth/passkeys/login/start", post(auth::passkey_login_start))
        .route(
            "/auth/passkeys/login/finish",
            post(auth::passkey_login_finish),
        )
        .route("/auth/passkeys", get(auth::list_passkeys))
        .route("/auth/passkeys/{passkey_id}", delete(auth::delete_passkey))
        .route("/auth/mfa/totp/enroll", post(auth::totp_enroll))
        .route("/auth/mfa/totp/confirm", post(auth::totp_confirm))
        .route("/auth/mfa/totp/verify", post(auth::totp_verify))
        .route("/auth/mfa/totp/status", get(auth::totp_status))
        // Protected Identity & Admin CRUD API
        .route("/api/v1/admin/me", get(admin::admin_me))
        .route(
            "/api/v1/orgs",
            post(admin::create_org).get(admin::list_orgs),
        )
        .route(
            "/api/v1/orgs/{org_id}",
            get(admin::get_org)
                .put(admin::update_org)
                .delete(admin::delete_org),
        )
        .route(
            "/api/v1/orgs/{org_id}/audit-logs",
            get(admin::list_org_audit_logs),
        )
        .route(
            "/api/v1/orgs/{org_id}/hooks",
            post(admin::create_wasm_hook).get(admin::list_wasm_hooks),
        )
        .route("/api/v1/hooks/{hook_id}", delete(admin::delete_wasm_hook))
        // Phase 5: Fine-Grained Permissions, Groups, Policies, Verified Domains, Sessions & PATs
        .route(
            "/api/v1/projects/{project_id}/permissions",
            post(enterprise::create_permission).get(enterprise::list_permissions),
        )
        .route(
            "/api/v1/permissions/{permission_id}",
            delete(enterprise::delete_permission),
        )
        .route(
            "/api/v1/roles/{role_id}/permissions",
            get(enterprise::list_role_permissions),
        )
        .route(
            "/api/v1/roles/{role_id}/permissions/{permission_id}",
            post(enterprise::attach_permission_to_role)
                .delete(enterprise::detach_permission_from_role),
        )
        .route(
            "/api/v1/orgs/{org_id}/groups",
            post(enterprise::create_group).get(enterprise::list_groups),
        )
        .route(
            "/api/v1/groups/{group_id}",
            delete(enterprise::delete_group),
        )
        .route(
            "/api/v1/groups/{group_id}/members",
            get(enterprise::list_group_members),
        )
        .route(
            "/api/v1/groups/{group_id}/members/{user_id}",
            post(enterprise::add_group_member).delete(enterprise::remove_group_member),
        )
        .route(
            "/api/v1/groups/{group_id}/roles",
            get(enterprise::list_group_roles),
        )
        .route(
            "/api/v1/groups/{group_id}/roles/{role_id}",
            post(enterprise::assign_group_role).delete(enterprise::revoke_group_role),
        )
        .route(
            "/api/v1/orgs/{org_id}/policy",
            get(enterprise::get_org_policy).put(enterprise::upsert_org_policy),
        )
        .route(
            "/api/v1/orgs/{org_id}/domains",
            post(enterprise::create_org_domain).get(enterprise::list_org_domains),
        )
        .route(
            "/api/v1/domains/{domain_id}/verify",
            post(enterprise::verify_org_domain),
        )
        .route(
            "/api/v1/domains/{domain_id}",
            delete(enterprise::delete_org_domain),
        )
        .route(
            "/api/v1/users/{user_id}/sessions",
            get(enterprise::admin_list_user_sessions).delete(enterprise::admin_revoke_user_sessions),
        )
        .route(
            "/api/v1/users/{user_id}/unlock",
            post(enterprise::admin_unlock_user),
        )
        .route(
            "/api/v1/users/{user_id}/pats",
            post(enterprise::admin_create_user_pat).get(enterprise::admin_list_user_pats),
        )
        .route(
            "/api/v1/pats/{pat_id}",
            delete(enterprise::admin_revoke_pat),
        )
        // Phase 6: Org Invitations, Dev Outbox & HMAC-Signed Webhooks
        .route(
            "/api/v1/orgs/{org_id}/invitations",
            post(lifecycle::create_invitation),
        )
        .route(
            "/api/v1/orgs/{org_id}/outbox",
            get(lifecycle::list_outbox).delete(lifecycle::clear_outbox),
        )
        .route(
            "/api/v1/orgs/{org_id}/webhooks",
            post(lifecycle::create_webhook).get(lifecycle::list_webhooks),
        )
        .route(
            "/api/v1/webhooks/{webhook_id}",
            delete(lifecycle::delete_webhook),
        )
        .route(
            "/api/v1/webhooks/{webhook_id}/deliveries",
            get(lifecycle::list_webhook_deliveries),
        )
        .route(
            "/api/v1/webhooks/{webhook_id}/test",
            post(lifecycle::test_webhook),
        )
        // Phase 7: Admin External IdPs & SCIM 2.0 Bearer Tokens
        .route(
            "/api/v1/orgs/{org_id}/identity-providers",
            post(federation::create_idp).get(federation::list_idps),
        )
        .route(
            "/api/v1/identity-providers/{idp_id}",
            delete(federation::delete_idp),
        )
        .route(
            "/api/v1/orgs/{org_id}/scim-tokens",
            post(federation::create_scim_token).get(federation::list_scim_tokens),
        )
        .route(
            "/api/v1/scim-tokens/{token_id}",
            delete(federation::revoke_scim_token),
        )
        // Phase 8: Admin LDAP/AD Federation & SAML 2.0 SPs, IdPs, X.509 Key Rotation
        .route(
            "/api/v1/orgs/{org_id}/ldap-directories",
            post(protocols::create_ldap_directory).get(protocols::list_ldap_directories),
        )
        .route(
            "/api/v1/ldap-directories/{dir_id}",
            delete(protocols::delete_ldap_directory),
        )
        .route(
            "/api/v1/ldap-directories/{dir_id}/test",
            post(protocols::test_ldap_directory),
        )
        .route(
            "/api/v1/ldap-directories/{dir_id}/sync",
            post(protocols::sync_ldap_directory),
        )
        .route(
            "/api/v1/orgs/{org_id}/saml/sps",
            post(protocols::create_saml_sp).get(protocols::list_saml_sps),
        )
        .route(
            "/api/v1/saml/sps/{sp_id}",
            delete(protocols::delete_saml_sp),
        )
        .route(
            "/api/v1/orgs/{org_id}/saml/idps",
            post(protocols::create_saml_idp).get(protocols::list_saml_idps),
        )
        .route(
            "/api/v1/saml/idps/{idp_id}",
            delete(protocols::delete_saml_idp),
        )
        .route("/api/v1/saml/keys", get(protocols::list_saml_keys))
        .route("/api/v1/saml/keys/rotate", post(protocols::rotate_saml_key))
        // Phase 9: AI Agents, MCP & Live Delegation Control Plane
        .route("/api/v1/orgs/{org_id}/agents", get(agents::list_org_agents))
        .route(
            "/api/v1/orgs/{org_id}/agents/{client_record_id}/suspend",
            post(agents::suspend_agent),
        )
        .route(
            "/api/v1/orgs/{org_id}/agents/{client_record_id}/resume",
            post(agents::resume_agent),
        )
        .route(
            "/api/v1/orgs/{org_id}/delegations",
            get(agents::list_org_delegations),
        )
        .route(
            "/api/v1/delegations/{delegation_id}",
            delete(agents::admin_revoke_delegation),
        )
        // Headless-First Auth Flow State Machine API
        .route("/api/v1/flows/start", post(flows::start_flow))
        .route("/api/v1/flows/{flow_id}", get(flows::get_flow))
        .route("/api/v1/flows/{flow_id}/submit", post(flows::submit_flow))
        .route(
            "/api/v1/orgs/{org_id}/projects",
            post(admin::create_project).get(admin::list_projects),
        )
        .route(
            "/api/v1/projects/{project_id}",
            get(admin::get_project)
                .put(admin::update_project)
                .delete(admin::delete_project),
        )
        .route(
            "/api/v1/orgs/{org_id}/users",
            post(admin::create_user).get(admin::list_users),
        )
        .route(
            "/api/v1/users/{user_id}",
            get(admin::get_user)
                .put(admin::update_user)
                .delete(admin::delete_user),
        )
        .route(
            "/api/v1/projects/{project_id}/roles",
            post(admin::create_role).get(admin::list_roles),
        )
        .route("/api/v1/roles/{role_id}", delete(admin::delete_role))
        .route(
            "/api/v1/users/{user_id}/roles/{role_id}",
            post(admin::assign_role).delete(admin::revoke_role),
        )
        .route("/api/v1/users/{user_id}/roles", get(admin::list_user_roles))
        .route(
            "/api/v1/projects/{project_id}/clients",
            post(admin::create_client).get(admin::list_clients),
        )
        .route(
            "/api/v1/clients/{client_record_id}",
            get(admin::get_client)
                .put(admin::update_client)
                .delete(admin::delete_client),
        )
        .route("/api/v1/keys/rotate", post(admin::rotate_signing_key))
        .with_state(core)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(from_fn(move |req, next| {
            sanitize_client_ip_headers(trust_proxy_headers, req, next)
        }))
        .layer(SetResponseHeaderLayer::if_not_present(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            axum::http::header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            axum::http::header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(TraceLayer::new_for_http());

    let app = if is_https {
        app.layer(SetResponseHeaderLayer::if_not_present(
            axum::http::header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        ))
    } else {
        app
    };

    if cors_origins.is_empty() {
        app
    } else {
        let cors = CorsLayer::new()
            .allow_origin(cors_origins)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
                HeaderName::from_static("x-csrf-token"),
            ])
            .allow_credentials(true);
        app.layer(cors)
    }
}
