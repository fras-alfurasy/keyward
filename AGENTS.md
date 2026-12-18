# Keyward — Project Context & Engineering Rules

We are building **Keyward** (`keyward`), a high-performance, single-binary, multi-tenant Identity Provider (IdP) in Rust that blends the best of Keycloak (full OIDC/OAuth 2.1, enterprise rigor) and Zitadel (hierarchical B2B multi-tenancy, clean self-service UX, strong auditability) without JVM overhead, heavy full event-sourcing complexity on reads, or brittle Java SPIs.

## Tech Stack

- **HTTP & Async:** `axum` + `tokio`
- **Database:** `sqlx` with compile-time checked queries, supporting both `sqlite` (default for local dev/edge) and `postgres` behind Cargo feature flags (`--features sqlite` / `--features postgres`)
- **Crypto & Auth:** `argon2` (Argon2id), `jsonwebtoken` or `josekit` (RS256/ES256/EdDSA), `webauthn-rs` (Passkeys/FIDO2), `rand` + `sha2` (PKCE S256)
- **Extensibility:** `wasmtime` for sandboxed WebAssembly auth and token hooks
- **Config & CLI:** `clap`, `serde`, `toml`, `serde_yaml`
- **Observability:** `tracing`, `tracing-subscriber`, `opentelemetry`

## Architecture Rules

1. Use a standard relational database schema for fast reads plus an append-only `audit_logs` table for immutable audit trails. Do NOT implement full CQRS or event sourcing.
2. Keep a clean layered layout:
   - `domain/` — core types, errors, traits
   - `storage/` — SQLx repository traits + SQLite and PostgreSQL implementations
   - `core/` — auth engine, token issuance, flow state machine, Wasm runner
   - `api/` — Axum handlers, middleware, DTOs
   - `config/` — runtime config and declarative GitOps loader
3. When starting a new phase, do not jump ahead into later phases. Write `docs/architecture.md` first when asked to plan.

## Security Invariants

- Never roll custom cryptography.
- Always enforce PKCE (`S256`) on Authorization Code flows.
- Use short-lived access tokens (5–15 min) with rotating refresh tokens and reuse detection (revoke the entire token family on reuse).
- Use constant-time comparisons for secrets and hashes.
- Apply strict cookie flags (`HttpOnly`, `Secure` when not localhost HTTP, `SameSite=Lax`) and CSRF protections.
- Return RFC-compliant JSON error payloads (e.g., RFC 6749 for OAuth 2.1 endpoints).
- Never expose an endpoint or repository method that updates or deletes rows in `audit_logs`.

## Verification Rules

- Write unit and integration tests for every feature before marking a phase complete.
- Run `cargo test` and fix all compiler warnings before finishing a task.
