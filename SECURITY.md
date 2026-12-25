# Security Policy

Security is the primary design goal of **Keyward**. We appreciate responsible disclosure from the security community.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please use GitHub's private vulnerability reporting feature (**Security → Advisories → Report a vulnerability**) on the repository:

- <https://github.com/fras-alfurasy/keyward/security/advisories/new>

Include as much detail as possible:
- Affected endpoint, feature, or Rust module
- Minimal reproduction steps or proof-of-concept request
- Impact assessment and any suggested remediation

We aim to acknowledge reports within **48 hours** and provide an initial remediation timeline within **5 business days**.

## Security Architecture & Invariants

Keyward enforces the following cryptographic and protocol invariants by construction:

1. **No Custom Cryptography**: Uses audited primitives (`argon2` Argon2id, `ring::aead::AES_256_GCM`, `ed25519-dalek`, `p256`, `rsa`, `sha2`, `hmac`, `subtle`, `webauthn-rs`, `totp-rs`).
2. **Mandatory PKCE (`S256`)**: All OAuth 2.1 `authorization_code` grants strictly require PKCE `S256`. Implicit and ROPC grants are not implemented.
3. **Short-Lived Access Tokens & Rotating Refresh Tokens**: Access tokens default to 600s (bounded `300..=900s`). Refresh tokens rotate on every use; replay of an already-rotated token immediately revokes the entire token family.
4. **Envelope Encryption at Rest (`KEYWARD_ENCRYPTION_KEY`)**: When configured with a 32-byte key (64 hex chars or base64), signing private keys, SAML private keys, TOTP secrets, external IdP client secrets, and LDAP bind passwords are encrypted with `AES-256-GCM` (`enc:v1:...`) before persistence.
5. **Non-Blocking Constant-Time Secret Verification**: Passwords, client secrets, PATs, and SCIM tokens are hashed with Argon2id on a CPU-bounded `spawn_blocking` pool and compared in constant time.
6. **Sandboxed Wasmtime Hooks**: Custom `.wasm` lifecycle hooks execute with **zero host imports** (no filesystem, network, or env access), strict CPU fuel metering, 4 MiB linear memory caps, and epoch deadlines.
7. **Append-Only Audit Logs**: `audit_logs` has no update/delete repository methods and is protected at the database level by SQLite and PostgreSQL triggers rejecting `UPDATE` and `DELETE`.
8. **AI Agent Governance**: RFC 8693 delegated tokens strictly intersect scopes (`requested ⊆ subject`), enforce per-agent resource allowlists and max TTL caps, and check live agent suspension & delegation revocation on every token verification and introspection.
9. **Defense-in-Depth HTTP Defaults**: `HttpOnly`, `SameSite=Lax`, and `Secure` (on `https://` issuers) session cookies; CSRF header enforcement; `X-Frame-Options: DENY`; `X-Content-Type-Options: nosniff`; `Referrer-Policy: no-referrer`; HSTS on HTTPS; untrusted proxy headers stripped unless `KEYWARD_TRUST_PROXY_HEADERS=true`.

## Production Deployment Checklist

- Always serve Keyward behind TLS (`KEYWARD_ISSUER_URL=https://...`).
- Set a strong 32-byte `KEYWARD_ENCRYPTION_KEY` (`openssl rand -hex 32`) before first boot.
- Use `KEYWARD_ADMIN_API_KEY` only for initial bootstrap/automation; use **OIDC Human Admin Login** with `super_admin` / `org_admin` roles + MFA for human operators.
- Only set `KEYWARD_TRUST_PROXY_HEADERS=true` when Keyward is exclusively reachable through a trusted reverse proxy that overwrites `X-Forwarded-For` / `X-Real-IP`.
- Restrict `KEYWARD_CORS_ORIGINS` to explicit trusted origins.
