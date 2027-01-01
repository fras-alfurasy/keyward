# Changelog

All notable changes to **Keyward** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2027-01-01

OIDC Core 1.0 compliance, hardened External SSO brokering (Google, GitHub, Microsoft, Okta, Generic OIDC), and a unified 8-point grid design system across all embedded UIs.

### Added
- **OIDC Core 1.0 Compliance & `RS256` Interoperability**:
  - Full `RS256` 2048-bit key auto-generation and PKCS#8 / PKCS#1 RSA PEM loading (`KEYWARD_SIGNING_ALGORITHM=RS256`) across all feature builds, publishing RFC 7517 `kty: "RSA"` JWKs.
  - Silent authentication (`prompt=none`) returning `redirect_uri?error=login_required&state=...` without displaying login UI, plus `max_age` freshness validation.
  - Real session `auth_time` persistence (`0009_phase12_oidc_auth_time.sql` for SQLite & PostgreSQL) emitted in ID tokens.
  - `POST /oauth2/userinfo` support alongside `GET` (OIDC Core §5.3.1), routed through `verify_access_token()` so revoked/suspended AI agent tokens are blocked live.
  - RFC 6749 §4.1.2.1 browser authorize error redirects (strictly gated on pre-validated `client_id` + `redirect_uri`) and complete Discovery metadata (`auth_time`, `response_modes_supported`, `claims_parameter_supported`, `request_parameter_supported`).
- **External SSO Hardening (Google, GitHub, Microsoft, Okta, Generic OIDC)**:
  - GitHub `/user/emails` fallback resolving primary verified emails for private-email GitHub accounts and `auto_link_verified_email`.
  - Constant-time upstream `id_token` `nonce` verification (OIDC Core §3.1.3.7).
  - Open-redirect protection on `redirect_after` plus automatic `/oauth2/authorize` round-trip forwarding from `/login` SSO buttons.
  - Graceful `?error=access_denied` cancel redirects and automatic OIDC Discovery (`/.well-known/openid-configuration`) when creating Okta / Generic OIDC providers from `issuer_url` (exposed directly in the Admin Console SSO drawer).
- **Unified Frontend Design System ([ui/tokens.css](ui/tokens.css))**:
  - Consolidated Landing (`/`), Docs (`/docs`), Admin Console (`/admin`), Hosted Login (`/login`), and Device Activation (`/device`) onto one solid dark/light color system, strict 8-point spacing grid (`256px` sidebar, `64px` topbar, `40px` controls), modular typographic hierarchy with `tabular-nums`, 4-tier surface elevation, and consistent component styling.
- **Brand & Demo Polish**:
  - Added 1280×640 GitHub social preview banner (`docs/social-preview.png`) and formatted bold order summaries in the NovaShop AI Shopping Assistant chat UI.

## [0.1.0] - 2026-12-25

Initial public open-source release of **Keyward** — a single-binary, multi-tenant Identity Provider in Rust.

### Added
- **OAuth 2.1 & OIDC Core**: Discovery (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`), auto-generated `EdDSA`/`ES256` JWKS with rotation, mandatory PKCE (`S256`), `authorization_code`, `client_credentials`, `private_key_jwt` (RFC 7523), rotating `refresh_token` with reuse family revocation, `/oauth2/revoke`, `/oauth2/introspect`, `/oauth2/userinfo`, RP-Initiated & Back-Channel Logout.
- **AI Agents & MCP Identity**: RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`), RFC 7591 Dynamic Client Registration (`/oauth2/register`), RFC 8707 Resource Indicators + per-agent resource allowlists & TTL caps, RFC 8693 Token Exchange (`act` actor chains + strict scope intersection), live per-agent Kill Switch (`/suspend` / `/resume`), and user self-service **Connected AI Agents** revocation (`/auth/agents`).
- **Authentication & MFA**: WebAuthn Passkeys (`webauthn-rs` + browser `navigator.credentials` registration & sign-in UI), RFC 6238 TOTP with Argon2id backup codes, Magic Links & 6-digit email OTP, self-service registration, email verification, password reset, org invitations, and headless Auth Flow State Machine (`/api/v1/flows/*`).
- **Enterprise Multi-Tenancy & RBAC**: Hierarchical `Organization -> Project -> Roles / Permissions / Groups / Clients`, org security policies & account lockout, verified email domain auto-discovery & branding, active session management, Personal Access Tokens (PATs), and **OIDC Human Admin Login with Per-Org Delegated Admin RBAC** (`super_admin` vs `org_admin` + `GET /api/v1/admin/me`).
- **Enterprise Federation & Protocols**: External OIDC/Social SSO Brokering (Google, GitHub, Microsoft, Okta, Generic OIDC), RFC 8628 Device Authorization Grant + `/device` UI, SCIM 2.0 Provisioning (`/scim/v2/Users`, `/scim/v2/Groups`), Pure-Rust LDAP / Active Directory Federation (`ldap3`), SAML 2.0 IdP & SP (XML-DSig RSA-SHA256 + X.509 rotation), SMTP (`lettre`) + Dev Outbox, and HMAC-SHA256 signed Webhooks.
- **Sandboxed Wasmtime Hooks**: Zero-host-import `.wasm` lifecycle hooks (`pre_token_issue`, `post_login`, `on_user_created`) with compiled module caching, CPU fuel metering, 4 MiB memory cap, and 50ms timeout.
- **Declarative GitOps & Migration CLI**: `keyward config diff/apply`, `KEYWARD_BOOTSTRAP_CONFIG` auto-apply on boot, and `keyward import keycloak` realm JSON importer.
- **Production Hardening & Observability**: Dual SQLite & PostgreSQL storage, AES-256-GCM envelope encryption at rest (`KEYWARD_ENCRYPTION_KEY`), multi-replica signing key auto-reload, background expired-row GC, non-blocking CPU-bounded Argon2id pool, DB-trigger-enforced append-only `audit_logs`, Prometheus `GET /metrics`, OpenTelemetry OTLP metrics, `/healthz` & `/readyz`, and graceful `SIGINT`/`SIGTERM` shutdown.
- **Embedded Single-Binary UI & Live Demo**: Product landing page (`/`), multi-page docs (`/docs`), Hosted Login & Self-Service Portal (`/login`), Device UI (`/device`), Admin Control Plane (`/admin`), and full NovaShop e-commerce + AI Shopping Assistant demo (`examples/ecommerce-shop/`).
