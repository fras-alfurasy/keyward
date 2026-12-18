# Keyward Architecture

> Status: Approved Architecture Plan (Phase 1 Active)

## 1. System Overview

**Keyward** (`keyward`) is a high-performance, single-binary, multi-tenant Identity Provider (IdP) written in Rust. It combines OAuth 2.1 / OIDC enterprise rigor with hierarchical B2B multi-tenancy (`Organization -> Project -> Users / Roles / OAuth Clients`), fast relational reads, and an append-only immutable audit trail (`audit_logs`) — without JVM overhead or full CQRS/event-sourcing read complexity.

Delivery is organized into four incremental phases:

1. **Phase 1 — Core Engine, Dual-DB & OAuth 2.1 / OIDC MVP**: Workspace, TOML/env config, Ed25519/ES256 key auto-generation and rotation (`kid`), dual SQLite/PostgreSQL SQLx migrations & repositories, OAuth 2.1 + OIDC endpoints (mandatory PKCE `S256`, rotating refresh tokens with reuse detection), basic session login/logout, and protected Identity/Admin CRUD APIs.
2. **Phase 2 — Passkeys, MFA, Audit Logs & Declarative GitOps**: WebAuthn Passkeys (`webauthn-rs`), RFC 6238 TOTP MFA with Argon2id backup codes, full audit log querying, and `keyward config diff` / `keyward config apply`.
3. **Phase 3 — Core Differentiators**: Sandboxed `wasmtime` lifecycle hooks (`pre_token_issue`, `post_login`, `on_user_created`), headless login flow state machine API (`/api/v1/flows/*`), and RFC 8693 AI Agent & Machine Delegation (`act` claim + scope narrowing).
4. **Phase 4 — Embedded UI, Observability & Production Readiness**: `rust-embed` minimal Admin Console & Login UI, `/healthz` & `/readyz`, OpenTelemetry metrics/tracing, rate limiting, and container packaging.

---

## 2. Cargo Folder Layout

Keyward is structured as a single root Rust crate with strict layered modules under `src/`, dialect-specific SQLx migrations under `migrations/`, and integration tests under `tests/`. (In Phase 3, `examples/wasm-claim-hook/` will live as an excluded standalone guest crate so host builds do not require `wasm32` targets.)

```text
keyward/
├── Cargo.toml
├── Cargo.lock
├── .gitignore
├── .env.example
├── AGENTS.md
├── docs/
│   └── architecture.md
├── config/
│   └── keyward.example.toml
├── migrations/
│   ├── sqlite/
│   │   └── 0001_initial.sql
│   └── postgres/
│       └── 0001_initial.sql
├── src/
│   ├── main.rs                 # Binary entrypoint: CLI dispatch, tracing, startup
│   ├── lib.rs                  # Library root exporting layered modules
│   ├── cli/
│   │   └── mod.rs              # clap CLI definitions (serve; Phase 2: config diff/apply)
│   ├── config/
│   │   └── mod.rs              # Runtime config (TOML + env overrides) & validation
│   ├── domain/
│   │   ├── mod.rs
│   │   ├── error.rs            # DomainError variants (mapped to RFC/HTTP in api/)
│   │   ├── ids.rs              # Strongly-typed newtype IDs
│   │   ├── org.rs              # Organization, Project
│   │   ├── user.rs             # User, UserCredential
│   │   ├── rbac.rs             # Role, UserRole
│   │   ├── oauth.rs            # OAuthClient, AuthorizationCode, RefreshToken, SigningKey, PKCE
│   │   ├── session.rs          # Session
│   │   └── audit.rs            # AuditLogEntry, AuditEventType (append-only)
│   ├── storage/
│   │   ├── mod.rs              # Pool initialization, dual-DB feature dispatch, migrations
│   │   ├── traits.rs           # Async repository traits (AuditLogRepository is insert+query only)
│   │   ├── sqlite/             # #[cfg(feature = "sqlite")] SQLx implementations
│   │   └── postgres/           # #[cfg(feature = "postgres")] SQLx implementations
│   ├── core/
│   │   ├── mod.rs              # CoreServices / AuthEngine container
│   │   ├── crypto.rs           # Argon2id, constant-time compare, PKCE S256, token hashing
│   │   ├── keys.rs             # Signing key auto-gen, kid rotation, JWKS, JWT sign/verify
│   │   ├── oidc.rs             # Discovery, authorize/token/revoke/introspect/userinfo, rotation/reuse
│   │   ├── auth.rs             # Password login, sessions
│   │   └── audit.rs            # Append-only audit writer
│   └── api/
│       ├── mod.rs              # Axum router & AppState
│       ├── error.rs            # RFC 6749 JSON errors & REST API error mapping
│       ├── middleware.rs       # Tracing, security headers, strict cookies, CSRF, admin auth
│       ├── oauth.rs            # /.well-known/*, /oauth2/{authorize,token,revoke,introspect,userinfo}
│       ├── auth.rs             # /auth/login, /auth/logout
│       └── admin.rs            # Protected /api/v1 CRUD endpoints
└── tests/
    └── phase1_oidc.rs          # End-to-end OAuth 2.1 / OIDC & security invariant tests
```

---

## 3. Dependencies & Feature Flags

### Feature Flags
- `default = ["sqlite"]`
- `sqlite = ["sqlx/sqlite"]`
- `postgres = ["sqlx/postgres"]`

### Phase 1 Dependencies
- **HTTP & Async:** `axum`, `tokio`, `tower`, `tower-http`, `http`
- **Database:** `sqlx` (`runtime-tokio`, `tls-rustls`, `macros`, `migrate`, `uuid`, `chrono`, `json`, plus optional `sqlite`/`postgres`)
- **Crypto & Auth:** `argon2`, `jsonwebtoken`, `ed25519-dalek`, `p256`, `pkcs8`, `sha2`, `rand`, `base64`, `subtle`, `zeroize`
- **Config, Serialization & CLI:** `clap`, `serde`, `serde_json`, `toml`, `uuid`, `chrono`, `url`, `thiserror`, `anyhow`, `async-trait`
- **Observability:** `tracing`, `tracing-subscriber`

### Deferred Dependencies (Added in Later Phases)
- **Phase 2:** `webauthn-rs`, `totp-rs`, `serde_yaml`
- **Phase 3:** `wasmtime`
- **Phase 4:** `rust-embed`, `mime_guess`, `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp`, `tracing-opentelemetry`, `tower_governor`

---

## 4. Module Boundaries & Dependency Flow

Strict one-way layering:

```text
  cli ──► api ──► core ──► storage ──► domain
           │        ▲         ▲          ▲
           └────────┴─────────┴──────────┴── config
```

- **`domain/`**: Pure entities, strongly-typed IDs, value objects, and `DomainError`. Zero coupling to `axum`, `sqlx`, or external I/O.
- **`storage/`**: Depends only on `domain/`. Exposes async repository traits and provides feature-gated SQLite and PostgreSQL implementations. `AuditLogRepository` only supports `insert` and read-only queries (`list`); no update or delete methods exist.
- **`config/`**: Loads runtime settings from optional TOML file + environment variables (`KEYWARD_*`). Validates listen address, database URL, issuer URL, token TTLs, admin API key / bootstrap settings, and signing key config.
- **`core/`**: Pure business & security logic depending on `domain/`, `config/`, and `storage/` traits. Never imports `axum` or HTTP request/response types. Owns password hashing, PKCE verification, signing key generation/rotation, JWT issuance/verification, refresh token rotation and family reuse revocation, and audit recording.
- **`api/`**: Axum transport layer translating HTTP/cookies/headers into `core/` calls and mapping errors to RFC 6749 JSON error payloads (OAuth 2.1 endpoints) or structured REST JSON errors (`/api/v1/*`). Never issues SQL queries directly.
- **`cli/` & `main.rs`**: Composition root wiring config, tracing, migrations, storage backend, core services, and HTTP server.

---

## 5. Relational Data Model (Phase 1)

12 relational tables across `migrations/sqlite/0001_initial.sql` and `migrations/postgres/0001_initial.sql`:

- **`organizations`**: Top-level tenant (`id`, `name`, `slug`, `created_at`, `updated_at`)
- **`projects`**: Application grouping within an organization (`id`, `org_id`, `name`, `slug`, `created_at`, `updated_at`)
- **`users`**: End-user identity scoped to an organization (`id`, `org_id`, `email`, `username`, `display_name`, `email_verified`, `active`, `created_at`, `updated_at`)
- **`user_credentials`**: Argon2id password hashes (`id`, `user_id`, `password_hash`, `created_at`, `updated_at`)
- **`roles`**: Project-scoped roles (`id`, `org_id`, `project_id`, `name`, `description`, `created_at`)
- **`user_roles`**: User-to-role assignments (`user_id`, `role_id`, `assigned_at`)
- **`oauth_clients`**: Public or confidential OAuth 2.1 clients (`id`, `org_id`, `project_id`, `client_id`, `client_secret_hash`, `name`, `client_type`, `redirect_uris`, `allowed_scopes`, `grant_types`, `created_at`, `updated_at`)
- **`authorization_codes`**: Short-lived one-time codes (`code_hash`, `client_id`, `user_id`, `org_id`, `redirect_uri`, `scope`, `code_challenge`, `code_challenge_method`, `nonce`, `expires_at`, `used_at`, `created_at`)
- **`refresh_tokens`**: Hashed rotating refresh tokens (`id`, `token_hash`, `family_id`, `client_id`, `user_id`, `org_id`, `scope`, `expires_at`, `revoked_at`, `replaced_by_id`, `created_at`)
- **`sessions`**: Server-side browser sessions (`id`, `token_hash`, `user_id`, `org_id`, `csrf_token`, `ip_address`, `user_agent`, `expires_at`, `revoked_at`, `created_at`)
- **`signing_keys`**: Asymmetric signing keys with `kid` rotation metadata (`kid`, `algorithm`, `public_jwk`, `private_key_pem`, `active`, `created_at`, `retired_at`)
- **`audit_logs`**: Append-only immutable audit log (`id`, `org_id`, `actor_id`, `event_type`, `ip_address`, `user_agent`, `metadata`, `created_at`)

---

## 6. Security Invariants

- **No custom cryptography**: Uses audited RustCrypto (`argon2`, `ed25519-dalek`, `p256`, `sha2`), `jsonwebtoken`, `rand`, and `subtle`.
- **Mandatory PKCE (`S256`)**: Every Authorization Code request requires `code_challenge_method=S256` and a valid `code_challenge`; `plain` or missing challenges are rejected with `invalid_request`.
- **Short-lived access tokens + rotating refresh tokens**: Access tokens default to 10 minutes (bounded 5–15 min). Every refresh token use rotates to a new token in the same `family_id`. Re-presenting a previously used/rotated refresh token triggers immediate revocation of the entire `family_id` and writes an audit event.
- **Constant-time comparisons**: All secret hashes, client secrets, PKCE verifiers, and CSRF tokens are compared using `subtle::ConstantTimeEq`.
- **Strict cookies & CSRF**: Session cookies set `HttpOnly`, `SameSite=Lax`, and `Secure` whenever `issuer_url` is not localhost HTTP; state-changing session endpoints enforce CSRF verification.
- **RFC-compliant errors**: OAuth 2.1 endpoints return RFC 6749 JSON payloads (`{"error": "...", "error_description": "..."}`) with `Cache-Control: no-store`.
- **Immutable audit logs**: No repository method or API endpoint updates or deletes rows in `audit_logs`.
