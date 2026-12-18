---
name: phase-1-core-oidc
description: "Implement Phase 1 of Keyward: workspace setup, dual SQLite/Postgres SQLx migrations, OAuth 2.1 / OIDC endpoints, and integration tests."
---

# Phase 1: Core Engine, Dual-DB & OAuth 2.1 / OIDC MVP

Implement Phase 1 of Keyward.

## Goals

1. **Workspace & Configuration:**

   - Set up the Rust project layout and `Cargo.toml` with feature flags for `sqlite` (default) and `postgres`.
   - Load runtime config from env vars and an optional TOML config file (listen address, database URL, issuer URL, signing key paths, token TTLs).
   - Auto-generate an Ed25519 or ES256 signing key pair on first boot if none is provided, storing it securely with `kid` support for key rotation.

2. **Database Migrations (`sqlx`):**

   - Create migrations for: `organizations`, `projects`, `users`, `user_credentials` (Argon2id hashes), `roles`, `user_roles`, `oauth_clients` (public/confidential, redirect URIs, allowed scopes, grant types), `authorization_codes` (`code_challenge`, `code_challenge_method`, expiry), `refresh_tokens` (hashed, family ID for reuse detection), `sessions`, `signing_keys`, and `audit_logs` (append-only).
   - Implement repository traits in `storage/` with working SQLite and PostgreSQL backends.

3. **OAuth 2.1 & OIDC Endpoints:**

   - `GET /.well-known/openid-configuration` (Discovery document)
   - `GET /.well-known/jwks.json` (Public JWKS)
   - `GET /oauth2/authorize` & `POST /oauth2/authorize` (Authorization Code + mandatory PKCE `S256`)
   - `POST /oauth2/token` (`authorization_code`, `client_credentials`, and `refresh_token` with rotation and reuse revocation)
   - `POST /oauth2/revoke` & `POST /oauth2/introspect`
   - `GET /oauth2/userinfo`

4. **Identity & Admin API (protected):**

   - CRUD endpoints to create an Organization, Project, User (Argon2id hashing), Role, and OAuth Client.
   - Basic `POST /auth/login` and `POST /auth/logout` session endpoints.

5. **Verification:**
   - Write integration tests covering: full Authorization Code + PKCE flow, Client Credentials flow, Refresh Token rotation, and Refresh Token reuse attack revocation.
   - Run `cargo test` and verify zero compiler warnings.
