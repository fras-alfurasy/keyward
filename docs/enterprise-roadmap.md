# Keyward — Enterprise Parity Roadmap (Phases 5–8)

This roadmap extends Keyward's single-binary Rust Identity Provider (OAuth 2.1, OIDC, Passkeys, TOTP, Wasmtime hooks, Headless Flows, RFC 8693 AI Agent Delegation, GitOps CLI) to full **Keycloak + Zitadel enterprise parity**, delivered in 4 full vertical-slice phases.

Every phase ships with:
- Dual SQLite + PostgreSQL migrations & repository implementations
- Strict security invariants (`AGENTS.md`: no custom crypto, constant-time checks, immutable `audit_logs`, PKCE S256)
- Declarative GitOps YAML/TOML support
- Embedded Admin Console, Hosted Login UI, and multi-page Docs (`/docs`) updates
- Comprehensive unit & integration tests verified with `RUSTFLAGS="-D warnings" cargo test`

---

## Phase 5 — Enterprise RBAC, Security Policies, Sessions, Domains & Machine Auth

- **First-Class Fine-Grained RBAC:**
  - Project-scoped `permissions` table (`billing:read`, `users:manage`, etc.) and `role_permissions` bindings
  - Organization-scoped `groups`, `group_members`, and `group_roles`
  - Effective RBAC resolution combining direct user roles + group-inherited roles, emitting both `"roles": [...]` and deduplicated `"permissions": [...]` in JWT access/ID tokens, `/oauth2/userinfo`, and Wasm hook inputs
- **Machine Authentication:**
  - **Personal Access Tokens (PATs):** User-scoped `kw_pat_...` tokens stored as Argon2id hashes (indexed by prefix), usable on `/oauth2/userinfo` and `/oauth2/introspect`, revocable at any time
  - **RFC 7523 `private_key_jwt`:** Confidential OAuth clients with registered `public_key_pem` authenticate at `/oauth2/token` using signed JWT client assertions (EdDSA/ES256/RS256)
- **Organization Security Policies & Brute-Force Protection:**
  - Configurable per-org password complexity (min length, uppercase, lowercase, digit, symbol)
  - Brute-force lockout (`lockout_max_attempts`, `lockout_duration_secs`) with failed-attempt tracking, automatic unlock window, and manual admin unlock (`POST /api/v1/users/{id}/unlock`)
  - Org-wide MFA enforcement policy (`require_mfa`)
- **Active Session Management:**
  - Self-service (`/auth/sessions`) and admin (`/api/v1/users/{id}/sessions`) inspection & single/bulk session revocation
- **Zitadel-Style Verified Domains & Login Branding:**
  - `org_domains` with DNS TXT verification tokens + admin verify override
  - Email-domain auto-discovery (`GET /auth/discover?email=...`) so `/login` routes directly to the user's organization with custom org branding (`brand_title`, `brand_logo_url`, `brand_primary_color`)

---

## Phase 6 — Self-Service User Lifecycle, Notifications & Outbound Webhooks

- **Pluggable `Notifier` Trait:**
  - In-Memory **Dev Mailbox / Outbox** (default for local dev & tests, viewable inside Admin Console)
  - Production **SMTP (`lettre`)** transport
  - **HMAC-SHA256 Signed Outbound Webhooks** with delivery tracking
- **Self-Service Identity Flows (Hosted UI + Headless Flows):**
  - Org-controlled Sign-Up (Registration), Email Verification, Forgot/Reset Password, Passwordless Magic Links / Email OTP, and Organization Invitations

---

## Phase 7 — External SSO Brokering, Device Flow, SCIM 2.0 & OIDC Logout

- **External OIDC & Social Identity Providers:**
  - Google, GitHub, Microsoft Entra ID, Okta, and Generic OIDC per org
  - Configurable `auto_create_user` (JIT provisioning) and `auto_link_verified_email` (`email_verified=true` takeover guard)
- **OAuth 2.0 Device Authorization Grant (RFC 8628):**
  - `POST /oauth2/device_authorization`, `/device` approval UI, and polling at `/oauth2/token`
- **SCIM 2.0 Directory Provisioning:**
  - `/scim/v2/Users` and `/scim/v2/Groups` with org-scoped SCIM bearer tokens
- **OIDC Logout:**
  - RP-Initiated Logout (`GET/POST /oauth2/logout`) and Back-Channel Logout

---

## Phase 8 — SAML 2.0 (IdP & SP) & Pure-Rust LDAP / Active Directory Federation

- **Pure-Rust LDAP / Active Directory (`ldap3`):**
  - Zero C `libldap` dependency; bind-auth pass-through plus on-demand & periodic user/group sync
- **SAML 2.0 IdP & SP:**
  - Metadata XML, HTTP-Redirect & HTTP-POST bindings, RSA-SHA256 XML-DSig signed assertions, X.509 certificate rotation behind default-enabled Cargo feature flags
