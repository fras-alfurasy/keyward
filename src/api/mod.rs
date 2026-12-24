pub mod admin;
pub mod auth;
pub mod error;
pub mod flows;
pub mod health;
pub mod middleware;
pub mod oauth;
pub mod ui;

use crate::core::CoreServices;
use axum::http::HeaderValue;
use axum::routing::{delete, get, post};
use axum::Router;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

pub fn build_router(core: CoreServices) -> Router {
    Router::new()
        // Embedded Website, Docs Portal (multi-page), Login UI & Admin Console (single-binary rust-embed)
        .route("/", get(ui::landing_page))
        .route("/docs", get(ui::docs_page))
        .route("/docs/{*slug}", get(ui::docs_page))
        .route("/login", get(ui::login_page))
        .route("/admin", get(ui::admin_page))
        .route("/assets/{*path}", get(ui::static_asset))
        // Health & Readiness probes
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        // OIDC & OAuth 2.1 Discovery / JWKS
        .route("/.well-known/openid-configuration", get(oauth::discovery))
        .route("/.well-known/jwks.json", get(oauth::jwks))
        // OAuth 2.1 & OIDC protocol endpoints
        .route(
            "/oauth2/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/oauth2/token", post(oauth::token))
        .route("/oauth2/revoke", post(oauth::revoke))
        .route("/oauth2/introspect", post(oauth::introspect))
        .route("/oauth2/userinfo", get(oauth::userinfo))
        // Session authentication, Passkeys (WebAuthn), and TOTP MFA endpoints
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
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
        .layer(SetResponseHeaderLayer::if_not_present(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            axum::http::header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(TraceLayer::new_for_http())
}
