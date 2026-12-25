# Contributing to Keyward

Thank you for your interest in contributing to **Keyward**!

## Development Prerequisites

- **Rust** stable toolchain (`rustup` 1.82+ recommended)
- **Node.js** 20+ (only for syntax-checking embedded UI scripts and running the optional NovaShop demo)
- **PostgreSQL 16** or **Docker** (optional, for running the live PostgreSQL test suite)

## Architecture Overview

Keyward follows a strict layered architecture:

| Directory | Responsibility |
| --- | --- |
| `src/domain/` | Pure domain models, strongly typed UUIDv7 IDs, and `DomainError` |
| `src/storage/` | Async repository traits + dual SQLite & PostgreSQL SQLx implementations |
| `src/core/` | Auth engine, OAuth 2.1/OIDC, WebAuthn, TOTP, SAML 2.0, LDAP, SCIM, AI Agents, Wasmtime runner, GitOps |
| `src/api/` | Axum HTTP handlers, `AdminPrincipal` RBAC extractor, RFC-compliant error mapping |
| `src/config/` | Runtime TOML/env config, declarative GitOps specs, and Keycloak realm importer |
| `ui/` | Zero-build-step embedded Landing, Multi-Page Docs, Login/Passkey UI, and Admin Console (`rust-embed`) |

Please preserve these boundaries:
- Keep SQL out of `src/core/` and `src/api/`.
- Every schema change must ship matching migrations in both `migrations/sqlite/` and `migrations/postgres/`.
- Never add update or delete methods/endpoints for `audit_logs`.

## Running Checks Locally

Before opening a pull request, run:

```bash
# Full SQLite unit & integration test suite (warnings are errors)
RUSTFLAGS="-D warnings" cargo test

# Feature matrix compilation checks
RUSTFLAGS="-D warnings" cargo check --no-default-features --features sqlite
RUSTFLAGS="-D warnings" cargo check --no-default-features --features postgres,ldap,saml
RUSTFLAGS="-D warnings" cargo check --all-features --tests

# Clippy lints
cargo clippy --lib --bins -- -D warnings
cargo clippy --all-targets -- -A clippy::field_reassign_with_default -D warnings

# Embedded UI & example JS syntax checks
node --check ui/admin.js ui/login.js ui/docs.js ui/landing.js \
  examples/ecommerce-shop/server.js examples/ecommerce-shop/public/app.js
```

To run the live PostgreSQL 16 integration test locally:

```bash
KEYWARD_TEST_DATABASE_URL="postgres://keyward:keyward@127.0.0.1:5432/keyward_test" \
cargo test --no-default-features --features postgres,ldap,saml --test postgres_e2e -- --nocapture
```

## Commit Style

We use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat(oidc): add pushed authorization requests`
- `fix(saml): handle deflated redirect binding padding`
- `docs(readme): add helm deployment guide`
- `chore(ci): cache cargo target in github actions`

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Add unit and/or integration tests covering your change.
3. Ensure all CI checks pass with zero warnings.
4. Open a PR with a clear description of the motivation and security implications (if any).
