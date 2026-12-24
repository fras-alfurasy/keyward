pub mod admin;
pub mod auth;
pub mod enterprise;
pub mod error;
pub mod flows;
pub mod health;
pub mod lifecycle;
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
