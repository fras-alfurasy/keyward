# Keyward Running & Seeding Guide

This guide walks you through running **Keyward**, seeding demo multi-tenant data (organizations, projects, roles, OAuth 2.1 clients, and users), and testing every major flow locally.

---

## 1. Start Keyward Locally (SQLite Edge Mode)

In **Terminal 1**, start Keyward with one command:

```bash
# Fast optimized binary (uses target/release/keyward if built, or builds it):
make run-release

# Or debug mode:
make run
```

By default, the `Makefile` sets:
- `KEYWARD_LISTEN_ADDR=127.0.0.1:8080`
- `KEYWARD_DATABASE_URL=sqlite://keyward.db?mode=rwc`
- `KEYWARD_ISSUER_URL=http://127.0.0.1:8080`
- `KEYWARD_ADMIN_API_KEY=dev-admin-secret`

You can override any variable inline, e.g. `KEYWARD_ADMIN_API_KEY=my-secret make run-release`.

---

## 2. Run the Seeders

In **Terminal 2**, seed the database idempotently:

```bash
make seed
```

`make seed` performs two steps:
1. Applies the declarative GitOps manifest [`config/seed-identity.yaml`](../config/seed-identity.yaml) via `keyward config apply` (idempotently creates Organization, Project, Roles, and OAuth Clients and writes a `config.applied` audit log).
2. Calls [`scripts/seed.sh`](../scripts/seed.sh) to create demo users (Argon2id-hashed passwords) and assign their project roles.

Re-running `make seed` is completely safe and idempotent. You can inspect drift anytime without mutating the database:

```bash
make diff
```

### Seeded Resources & Credentials

| Category | Identifier / Email | Secret / Password | Notes |
| --- | --- | --- | --- |
| **Admin API** | Bearer Token | `dev-admin-secret` | Protects `/api/v1/*` and `/admin` |
| **Organization** | `acme` | — | *Acme Corporation* (`core` project) |
| **User (Admin)** | `alice@acme.test` (`alice`) | `Password123!` | Assigned role `admin` |
| **User (Dev)** | `bob@acme.test` (`bob`) | `Password123!` | Assigned role `developer` |
| **OAuth Public Client** | `acme-web` | *(none — PKCE `S256`)* | `authorization_code`, `refresh_token`; scopes `openid profile email offline_access docs:read docs:write billing:admin` |
| **OAuth M2M Client** | `acme-m2m` | `dev-m2m-secret` | `client_credentials`; scopes `billing:read billing:write` |
| **AI Agent Client** | `acme-ai-agent` | `dev-agent-secret` | `urn:ietf:params:oauth:grant-type:token-exchange`; scopes `docs:read docs:write` |

---

## 3. Run the Live Smoke Test Suite

With Keyward running and seeded, verify every live endpoint end-to-end:

```bash
make smoke
```

This runs [`scripts/smoke-test.sh`](../scripts/smoke-test.sh), which tests:
1. `/healthz` and `/readyz` (DB ping + active `EdDSA` signing key)
2. `/.well-known/openid-configuration` and `/.well-known/jwks.json`
3. Client Credentials flow (`acme-m2m`)
4. Headless Auth Flow (`alice@acme.test`) -> consent -> PKCE `S256` code exchange -> JWTs
5. `/oauth2/userinfo`
6. RFC 8693 AI Agent Delegation (`acme-ai-agent` exchanging Alice's token with scope narrowing to `docs:read docs:write` and embedded `act` claim)
7. Embedded `/login` and `/admin` HTML delivery
8. Paginated append-only `/api/v1/orgs/{org_id}/audit-logs`

---

## 4. Test in Your Browser

- **Embedded Admin Console:** Open `http://127.0.0.1:8080/admin`
  - Paste `dev-admin-secret` into **Admin Bearer Token** and click **Connect**.
  - Browse **Organizations**, **Users**, **OAuth Clients**, **Audit Logs**, **Wasm Hooks**, or click **Rotate Signing Key** on the Overview tab.
- **Embedded Default Login UI:** Open `http://127.0.0.1:8080/login?org_slug=acme`
  - Sign in with `alice@acme.test` / `Password123!` (drives the Headless Auth Flow API).

---

## 5. Manual `curl` Examples

### Client Credentials (`acme-m2m`)

```bash
curl -sS -X POST http://127.0.0.1:8080/oauth2/token \
  -u "acme-m2m:dev-m2m-secret" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&scope=billing:read" | jq
```

### Login & Enroll TOTP MFA (`bob@acme.test`)

```bash
# 1. Log in (saves session cookie to /tmp/cookies.txt and prints csrf_token)
CSRF=$(curl -sS -c /tmp/cookies.txt -X POST http://127.0.0.1:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"org_slug":"acme","identifier":"bob@acme.test","password":"Password123!"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')

# 2. Enroll TOTP (returns otpauth:// URI + 8 Argon2id-hashed backup codes)
curl -sS -b /tmp/cookies.txt -X POST http://127.0.0.1:8080/auth/mfa/totp/enroll \
  -H "X-CSRF-Token: ${CSRF}" | jq
```

---

## 6. Reset Local State or Run with PostgreSQL

### Reset local SQLite DB

```bash
make clean-db
```

### Run with PostgreSQL via Docker Compose

```bash
make docker-up
```

Then seed against the Docker Compose instance (wait for `/readyz` to be healthy):

```bash
KEYWARD_ADMIN_API_KEY=change-me-in-production \
KEYWARD_DATABASE_URL=postgres://keyward:keyward_dev_password@127.0.0.1:5432/keyward \
make seed
```

### Automated Rust Test Suite

```bash
make test       # SQLite unit + integration tests (-D warnings)
make test-all   # SQLite tests + Postgres & dual-DB feature checks
```
