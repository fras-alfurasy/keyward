<p align="center">
  <img src="ui/logo.svg" alt="Keyward Logo" width="88" height="88" />
</p>

<h1 align="center">Keyward</h1>

<p align="center">
  <strong>High-performance, single-binary, multi-tenant Identity Provider (IdP) in Rust.</strong><br/>
  OAuth 2.1 · OIDC · Passkeys · SAML 2.0 · LDAP · SCIM 2.0 · Wasmtime Hooks · AI Agents &amp; MCP Identity
</p>

<p align="center">
  <a href="https://github.com/fras-alfurasy/keyward/actions/workflows/ci.yml"><img src="https://github.com/fras-alfurasy/keyward/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/rust-1.82%2B-orange.svg" alt="Rust 1.82+" />
  <img src="https://img.shields.io/badge/database-SQLite%20%7C%20PostgreSQL%2016-336791.svg" alt="SQLite and PostgreSQL" />
</p>

---

**Keyward** blends enterprise OAuth 2.1 / OIDC / SAML / LDAP rigor (like Keycloak) and hierarchical B2B multi-tenancy & auditability (like Zitadel) into a **single ~24 MB Rust binary** with **zero JVM overhead**, **no Node.js runtime**, **dual SQLite / PostgreSQL storage**, **sandboxed WebAssembly hooks**, and **first-class AI Agent & MCP Identity governance**.

## Why Keyward?

| Capability | Keyward | Keycloak | Zitadel |
| --- | --- | --- | --- |
| **Runtime & Footprint** | Single Rust binary (~24 MB, <50ms boot, ~35 MB RAM) | JVM (512 MB–2 GB+ RAM, slow cold start) | Go binary + event-sourced projections |
| **Database** | SQLite (edge/dev) **or** PostgreSQL 16 (prod) | PostgreSQL / MySQL / Oracle | PostgreSQL / CockroachDB |
| **OAuth 2.1 + OIDC** | Mandatory PKCE `S256`, EdDSA/ES256 JWKS, rotating refresh + family reuse detection | Full OIDC / OAuth 2.0 | Full OIDC / OAuth 2.0 |
| **AI Agents & MCP Identity** | **Built-in**: RFC 9728, RFC 7591 DCR, RFC 8707, RFC 8693 `act` delegation, live Kill Switch, User Connected Agents | Custom plugins required | Not built-in |
| **Extensibility** | **Sandboxed Wasmtime hooks** (zero host imports, fuel & 4 MiB RAM caps) | Java SPI JARs (JVM restarts, unsafe memory) | External HTTP Actions (network latency) |
| **Multi-Tenancy & Admin RBAC** | `Org -> Project -> Roles/Permissions/Groups` + OIDC Super Admin & Per-Org Delegated Admins | Realms + Admin Console | Organizations + Projects |
| **Enterprise Protocols** | Passkeys, TOTP, Magic Links, Social SSO, Device Flow, SCIM 2.0, LDAP/AD, SAML 2.0 IdP/SP | Full enterprise suite | OIDC + SAML + LDAP |
| **GitOps & Migration** | `keyward config diff/apply` + `keyward import keycloak` + `KEYWARD_BOOTSTRAP_CONFIG` | Terraform / Realm JSON | Terraform / API |

---

## Core Features

### 1. OAuth 2.1, OIDC & Security Defaults
- Discovery (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`), auto-generated `EdDSA` / `ES256` JWKS (`/.well-known/jwks.json`) with live multi-replica key rotation.
- Mandatory PKCE (`S256`), `authorization_code`, `client_credentials`, `private_key_jwt` (RFC 7523), rotating `refresh_token` with automatic **full-family reuse revocation**, `/oauth2/revoke`, `/oauth2/introspect`, `/oauth2/userinfo`, and RP-Initiated + Back-Channel Logout.
- **AES-256-GCM envelope encryption at rest** (`KEYWARD_ENCRYPTION_KEY`) for signing keys, SAML private keys, TOTP secrets, external IdP secrets, and LDAP bind passwords.
- **Append-only `audit_logs`** enforced at both the Rust repository trait and SQLite/PostgreSQL database trigger level (`UPDATE` and `DELETE` are rejected by the DB).

### 2. AI Agents & MCP Identity (First-Class)
- **RFC 9728** Protected Resource Metadata (`/.well-known/oauth-protected-resource`) & **RFC 8414** Authorization Server Metadata.
- **RFC 7591** Dynamic Client Registration (`POST /oauth2/register`) for MCP clients and autonomous agents.
- **RFC 8707** Resource Indicators with per-agent resource allowlists and max TTL caps.
- **RFC 8693** Token Exchange (`urn:ietf:params:oauth:grant-type:token-exchange`) preserving human `sub`, embedding nested `act` actor chains, and enforcing strict scope intersection (`requested ⊆ subject`).
- **Instant Per-Agent Kill Switch** (`/api/v1/orgs/{org}/agents/{id}/suspend`) + **User Self-Service Connected AI Agents** (`/auth/agents`) enforced live on every token verification and introspection.

### 3. Authentication, Passkeys & Enterprise Federation
- **WebAuthn Passkeys (FIDO2)** with full browser `navigator.credentials` registration & sign-in UI, **RFC 6238 TOTP** with Argon2id backup codes, **Magic Links & 6-digit email OTP**, self-service registration, email verification, password reset, org invitations, and a **Headless Auth Flow State Machine** (`/api/v1/flows/*`).
- **OIDC Human Admin Console Login + Per-Org Delegated Admin RBAC**: Sign into `/admin` with OIDC + MFA (`super_admin` across all orgs vs. `org_admin` strictly isolated to one organization).
- **External OIDC / Social SSO** (Google, GitHub, Microsoft, Okta, Generic OIDC), **RFC 8628 Device Flow** (`/device`), **SCIM 2.0 Provisioning** (`/scim/v2/Users`, `/scim/v2/Groups`), **Pure-Rust LDAP / Active Directory** bind-auth & sync, **SAML 2.0 IdP & SP** (RSA-SHA256 XML-DSig + X.509 rotation), SMTP (`lettre`) + Dev Outbox, and HMAC-SHA256 Webhooks.
- **Sandboxed Wasmtime Hooks**: Execute `.wasm` plugins (`pre_token_issue`, `post_login`, `on_user_created`) with compiled module caching, CPU fuel limits, 4 MiB memory cap, 50ms timeout, and zero host imports. See [examples/wasm-claim-hook](examples/wasm-claim-hook/README.md).

---

## Quickstart (60 Seconds)

### Option 1: Docker (GHCR or Local Build)

```bash
# Run immediately with SQLite (zero external dependencies)
docker run --rm -p 8080:8080 \
  -e KEYWARD_ADMIN_API_KEY="dev-admin-secret" \
  -e KEYWARD_ISSUER_URL="http://localhost:8080" \
  -e KEYWARD_DATABASE_URL="sqlite:///tmp/keyward.db?mode=rwc" \
  ghcr.io/fras-alfurasy/keyward:latest
```

Or launch with **PostgreSQL 16** via Docker Compose:

```bash
docker compose up --build
```

- **Landing Page:** `http://localhost:8080/` (set `KEYWARD_ROOT_MODE=login` or `admin` when embedding for your app)
- **Interactive Docs:** `http://localhost:8080/docs`
- **Hosted Login & Passkey Portal:** `http://localhost:8080/login`
- **Admin Control Plane:** `http://localhost:8080/admin`
- **Prometheus Metrics & Health:** `http://localhost:8080/metrics`, `/healthz`, `/readyz`

### Option 2: Single Native Binary (SQLite Edge Mode)

```bash
cargo build --release

KEYWARD_ADMIN_API_KEY="dev-admin-secret" \
KEYWARD_DATABASE_URL="sqlite://keyward.db?mode=rwc" \
KEYWARD_ISSUER_URL="http://127.0.0.1:8080" \
./target/release/keyward serve
```

---

## Live End-to-End Demo: NovaShop + AI Shopping Assistant

Experience the complete user, RBAC, and AI Agent Delegation flow out of the box with our zero-dependency e-commerce demo in [examples/ecommerce-shop](examples/ecommerce-shop/README.md):

```bash
make docker-demo
```

Open **http://localhost:3000** to test:
1. OAuth 2.1 + PKCE sign-in via Keyward with EdDSA JWKS verification.
2. Live RBAC permission checks (`shop:checkout` vs. `403` for read-only accounts).
3. **AI Shopping Assistant** performing RFC 8693 Token Exchange with strict scope narrowing (`shop:read` vs `shop:checkout`), AI-attributed orders (`act` claim), and live **Kill Switch** revocation from `/admin` or `/login`.

---

## Migrate from Keycloak in 60 Seconds

Export your Keycloak realm JSON (`realm-export.json`) and convert it directly into declarative Keyward GitOps YAML:

```bash
# 1. Convert Keycloak realm export -> validated Keyward GitOps YAML
keyward import keycloak --file realm-export.json --output identity.yaml

# 2. Preview exact database diff (read-only dry run)
keyward config diff --file identity.yaml

# 3. Apply idempotently (or mount via KEYWARD_BOOTSTRAP_CONFIG on Docker boot)
keyward config apply --file identity.yaml
```

Maps realm password & brute-force lockout policies, nested groups, realm & client roles, public & confidential OIDC clients (using safe `client_secret_env` placeholders), redirect URIs, and logout URIs — while flagging OAuth 2.1 security cleanups (wildcard URIs, deprecated ROPC).

---

## Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    Single Binary: keyward (~24 MB)                      │
├─────────────────────────────────────────────────────────────────────────┤
│  Embedded UI (rust-embed)      │  HTTP / Protocol Layer (Axum + Tower)  │
│  / · /docs · /login · /admin   │  OAuth 2.1 · OIDC · MCP · SAML · SCIM  │
├────────────────────────────────┴────────────────────────────────────────┤
│  Core Engine: OIDC · Passkeys · TOTP · Flows · AI Agents · LDAP · SAML  │
│  Wasmtime Sandbox (cached, zero host imports) · AES-256-GCM · OTel      │
├─────────────────────────────────────────────────────────────────────────┤
│  Storage Traits (SQLx)  ──►  SQLite (dev/edge)  |  PostgreSQL 16 (prod) │
│  Relational Tables + DB-Trigger-Enforced Append-Only audit_logs         │
└─────────────────────────────────────────────────────────────────────────┘
```

See [docs/architecture.md](docs/architecture.md) for full module boundaries and schema design.

---

## Configuration Reference

Runtime config can be supplied via `--config keyward.toml` and overridden by environment variables (see [config/keyward.example.toml](config/keyward.example.toml) and [.env.example](.env.example)):

| Environment Variable | Default | Description |
| --- | --- | --- |
| `KEYWARD_LISTEN_ADDR` | `127.0.0.1:8080` | HTTP bind address |
| `KEYWARD_DATABASE_URL` | `sqlite://keyward.db?mode=rwc` | SQLite or PostgreSQL connection URL |
| `KEYWARD_DB_MAX_CONNECTIONS` | `16` | Database connection pool size |
| `KEYWARD_ISSUER_URL` | `http://127.0.0.1:8080` | Canonical OIDC issuer URL (`https://` enables `Secure` cookies & HSTS) |
| `KEYWARD_ADMIN_API_KEY` | *(none)* | Bootstrap super-admin Bearer token (use OIDC Admin Login for humans) |
| `KEYWARD_ENCRYPTION_KEY` | *(none)* | 32-byte hex/base64 key enabling AES-256-GCM encryption at rest |
| `KEYWARD_ROOT_MODE` | `landing` | Behavior of `/`: `landing`, `login`, or `admin` |
| `KEYWARD_BOOTSTRAP_CONFIG` | *(none)* | Declarative YAML/TOML identity file auto-applied on startup |
| `KEYWARD_CORS_ORIGINS` | *(none)* | Comma-separated allowed browser CORS origins |
| `KEYWARD_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-For` / `X-Real-IP` only behind a trusted reverse proxy |
| `KEYWARD_SIGNING_ALGORITHM` | `EdDSA` | Auto-generated JWT signing algorithm (`EdDSA` or `ES256`) |
| `KEYWARD_ACCESS_TOKEN_TTL_SECS` | `600` | Access token lifetime (`300..=900` seconds) |
| `KEYWARD_KEY_SYNC_INTERVAL_SECS` | `60` | Multi-replica signing key ring reload interval |
| `KEYWARD_OTLP_ENDPOINT` | *(disabled)* | Optional OpenTelemetry OTLP/HTTP metrics endpoint |

---

## Reproducible Benchmarks & Testing

Run the local benchmark script to verify binary size, cold start, idle RSS, JWKS latency, and EdDSA token issuance throughput on your own hardware:

```bash
./scripts/bench.sh
```

Run the full test suite and checks:

```bash
# Unit + 11 integration test suites (SQLite)
RUSTFLAGS="-D warnings" cargo test

# Live PostgreSQL 16 end-to-end suite
KEYWARD_TEST_DATABASE_URL="postgres://keyward:keyward@127.0.0.1:5432/keyward_test" \
cargo test --no-default-features --features postgres,ldap,saml --test postgres_e2e

# Clippy + feature matrix
cargo clippy --lib --bins -- -D warnings
cargo check --all-features --tests
```

---

## Security & Contributing

- **Security disclosures & invariants:** See [SECURITY.md](SECURITY.md)
- **Contributing guide:** See [CONTRIBUTING.md](CONTRIBUTING.md)
- **Changelog:** See [CHANGELOG.md](CHANGELOG.md)
- **License:** [Apache-2.0](LICENSE)
