<p align="center">
  <img src="ui/logo.svg" alt="Keyward Logo" width="84" height="84" />
</p>

# Keyward

**Keyward** (`keyward`) is a high-performance, single-binary, multi-tenant Identity Provider (IdP) written in Rust. It combines OAuth 2.1 / OIDC enterprise rigor, hierarchical B2B multi-tenancy (`Organization -> Project -> Users / Roles / Clients`), immutable append-only audit trails, WebAuthn Passkeys, TOTP MFA, declarative GitOps, sandboxed WebAssembly lifecycle hooks, headless login flows, and RFC 8693 AI Agent Delegation — with zero JVM overhead and no Node.js runtime in production.

## Key Capabilities

- **OAuth 2.1 & OIDC Core**: Discovery (`/.well-known/openid-configuration`), JWKS (`/.well-known/jwks.json`) with auto-generated `EdDSA`/`ES256` keys and `kid` rotation, mandatory PKCE (`S256`), `authorization_code`, `client_credentials`, rotating `refresh_token` with full-family reuse revocation, `/oauth2/revoke`, `/oauth2/introspect`, and `/oauth2/userinfo`.
- **Passkeys & TOTP MFA**: `webauthn-rs` Passkey registration/authentication scoped to organization & RP ID, plus RFC 6238 TOTP (`otpauth://` URI + Argon2id-hashed single-use backup recovery codes).
- **Immutable Audit Logging**: Append-only `audit_logs` enforced at both the repository trait and database trigger level, with paginated/filterable queries (`GET /api/v1/orgs/{org_id}/audit-logs`).
- **Declarative GitOps (Zero Drift)**: `keyward config diff --file identity.yaml` and `keyward config apply --file identity.yaml` for idempotent YAML/TOML reconciliation.
- **Sandboxed Wasmtime Hooks**: Run user-uploaded `.wasm` plugins (`pre_token_issue`, `post_login`, `on_user_created`) with CPU fuel metering, 4 MiB linear memory cap, 50ms epoch timeout, and zero filesystem/network imports. See [examples/wasm-claim-hook](examples/wasm-claim-hook/README.md).
- **Headless-First Auth Flow API**: State-machine authentication (`POST /api/v1/flows/start`, `GET /api/v1/flows/{flow_id}`, `POST /api/v1/flows/{flow_id}/submit`) across `password`, `passkey`, `totp`, `consent`, and `complete`.
- **AI Agent & Machine Delegation (RFC 8693)**: `urn:ietf:params:oauth:grant-type:token-exchange` preserving human `sub`, embedding nested `act` actor chains, enforcing strict scope intersection, and auditing full delegation chains.
- **Embedded Single-Binary UI**: Default Login UI (`/login`) and Admin Console (`/admin`) compiled directly into the binary via `rust-embed`.
- **Production Hardening**: Per-IP & per-account rate limiting on `/auth/login`, `/oauth2/token`, and `/api/v1/flows/*`, `/healthz` & `/readyz` probes, `tracing` spans, and OpenTelemetry OTLP metrics export.

---

## Quickstart: SQLite Edge Mode (Single Binary)

> Looking for a ready-to-run local workflow with demo seeders and live smoke tests? See the **[Running & Seeding Guide](docs/testing-guide.md)** (`make run-release`, `make seed`, `make smoke`).

SQLite is enabled by default for instant zero-dependency local dev or edge deployments.

```bash
# 1. Build the release binary
cargo build --release

# 2. Start Keyward with an auto-created SQLite database and bootstrap admin key
KEYWARD_ADMIN_API_KEY="dev-admin-secret" \
KEYWARD_DATABASE_URL="sqlite://keyward.db?mode=rwc" \
KEYWARD_ISSUER_URL="http://127.0.0.1:8080" \
./target/release/keyward serve
```

Keyward automatically runs SQLite migrations and generates an `EdDSA` signing key on first boot.

- **Default Login UI:** `http://127.0.0.1:8080/login`
- **Admin Console:** `http://127.0.0.1:8080/admin`
- **OIDC Discovery:** `http://127.0.0.1:8080/.well-known/openid-configuration`
- **Readiness Probe:** `http://127.0.0.1:8080/readyz`

### Apply Declarative GitOps Config

```bash
# Dry-run diff (never mutates DB)
KEYWARD_DATABASE_URL="sqlite://keyward.db?mode=rwc" \
./target/release/keyward config diff --file config/identity.example.yaml

# Idempotently reconcile DB and log changes to audit_logs
KEYWARD_DATABASE_URL="sqlite://keyward.db?mode=rwc" \
./target/release/keyward config apply --file config/identity.example.yaml
```

---

## Quickstart: PostgreSQL Production Mode

### Option A: Docker Compose

```bash
docker compose up --build
```

This launches PostgreSQL 16 and Keyward (compiled with `--no-default-features --features postgres`), runs PostgreSQL migrations automatically, and exposes Keyward on `http://localhost:8080`.

### Option B: Native Binary

```bash
cargo build --release --no-default-features --features postgres

KEYWARD_LISTEN_ADDR="0.0.0.0:8080" \
KEYWARD_DATABASE_URL="postgres://keyward:secret@db.internal:5432/keyward" \
KEYWARD_ISSUER_URL="https://id.example.com" \
KEYWARD_ADMIN_API_KEY="replace-with-high-entropy-secret" \
KEYWARD_OTLP_ENDPOINT="http://otel-collector:4318/v1/metrics" \
./target/release/keyward serve
```

> **Tip:** To ship one binary that supports both SQLite and PostgreSQL backends dynamically based on `KEYWARD_DATABASE_URL`, build with `--all-features`.

---

## Configuration Reference

Runtime configuration can be supplied via a TOML file (`--config keyward.toml`) and overridden by environment variables (see [config/keyward.example.toml](config/keyward.example.toml) and [.env.example](.env.example)):

| Environment Variable | Default | Description |
| --- | --- | --- |
| `KEYWARD_LISTEN_ADDR` | `127.0.0.1:8080` | Bind address |
| `KEYWARD_DATABASE_URL` | `sqlite://keyward.db?mode=rwc` | SQLite or PostgreSQL connection string |
| `KEYWARD_ISSUER_URL` | `http://127.0.0.1:8080` | Canonical OIDC issuer URL (controls `Secure` cookie flag) |
| `KEYWARD_ADMIN_API_KEY` | *(none)* | Bootstrap Bearer token for `/api/v1/*` |
| `KEYWARD_SIGNING_ALGORITHM` | `EdDSA` | Auto-generated signing algorithm (`EdDSA` or `ES256`) |
| `KEYWARD_SIGNING_KEY_PATH` | *(auto-generated)* | Optional PKCS#8 PEM private key path |
| `KEYWARD_ACCESS_TOKEN_TTL_SECS` | `600` | Access token TTL (`300..=900` seconds) |
| `KEYWARD_RATE_LIMIT_IP_PER_MINUTE` | `120` | Per-IP rate limit on auth/token/flow endpoints |
| `KEYWARD_RATE_LIMIT_ACCOUNT_PER_MINUTE` | `30` | Per-account/client rate limit on auth/token/flow endpoints |
| `KEYWARD_OTLP_ENDPOINT` | *(disabled)* | Optional OTLP/HTTP metrics endpoint (`OTEL_EXPORTER_OTLP_ENDPOINT` also supported) |

---

## Running Tests

```bash
# Run full unit + integration test suite (SQLite)
cargo test

# Verify PostgreSQL feature compilation
cargo check --no-default-features --features postgres

# Verify dual-DB compilation
cargo check --all-features --tests
```
