---
name: phase-2-auth-gitops
description: "Implement Phase 2 of Keyward: WebAuthn Passkeys, TOTP MFA, immutable audit logs, and declarative GitOps CLI (diff/apply)."
---

# Phase 2: Passkeys, MFA, Audit Logs & Declarative GitOps

Implement Phase 2 of Keyward.

## Goals

1. **Passkeys / WebAuthn:**

   - Integrate `webauthn-rs` for passwordless Passkey registration and authentication scoped to the user's organization / RP ID.
   - Store credential records in a `user_passkeys` table.

2. **TOTP MFA:**

   - Implement RFC 6238 TOTP enrollment (returning an `otpauth://` URI and Argon2id-hashed backup recovery codes) and verification.

3. **Append-Only Audit Logging:**

   - Log every security-sensitive event (login success/failure, passkey added, TOTP enrolled, token issued, refresh reuse detected, client created, role assigned, config applied) into `audit_logs` with `org_id`, `actor_id`, `event_type`, `ip_address`, `user_agent`, `metadata` (JSON), and `created_at`.
   - Ensure no API endpoint or repository method allows updating or deleting rows in `audit_logs`.
   - Add a paginated, filterable `GET /api/v1/orgs/{org_id}/audit-logs` endpoint.

4. **Declarative GitOps Config (Zero Drift):**

   - Define a YAML/TOML schema describing Organizations, Projects, Roles, and OAuth Clients.
   - Add CLI subcommands:
     - `keyward config diff --file identity.yaml` (dry-run diff without mutating the DB)
     - `keyward config apply --file identity.yaml` (idempotently reconciles DB state and records changes in `audit_logs`)

5. **Verification:**
   - Add integration tests for TOTP verification, audit log immutability/filtering, and idempotent `config diff` / `config apply`.
   - Run `cargo test` and confirm clean builds.
