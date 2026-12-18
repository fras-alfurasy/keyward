---
name: phase-3-differentiators
description: "Implement Phase 3 of Keyward: sandboxed Wasmtime auth hooks, headless login flow state machine API, and RFC 8693 AI agent delegation."
---

# Phase 3: Core Differentiators (Wasmtime, Headless Flows & AI Agent Delegation)

Implement Phase 3 of Keyward.

## Goals

1. **Sandboxed WebAssembly (`wasmtime`) Actions:**

   - Embed `wasmtime` to run user-uploaded `.wasm` modules at lifecycle hooks: `pre_token_issue` (add/modify custom JWT claims), `post_login` (allow/deny/risk checks), and `on_user_created`.
   - Enforce strict sandboxing: fuel/CPU instruction limits, memory caps, execution timeout (e.g., 50ms), and no arbitrary filesystem or network access.
   - Define a clean JSON-in / JSON-out host-guest ABI.
   - Include a small example guest plugin in `examples/wasm-claim-hook/` and a test proving it injects a custom claim into an issued JWT.

2. **Headless-First Auth Flow API:**

   - Expose login, MFA, and passkey authentication as a state machine API: `POST /api/v1/flows/start`, `GET /api/v1/flows/{flow_id}`, and `POST /api/v1/flows/{flow_id}/submit`.
   - Return structured JSON showing the current step (`password`, `passkey`, `totp`, `consent`, `complete`) and available actions so custom frontends can render native UIs.

3. **First-Class AI Agent & Machine Delegation (RFC 8693):**

   - Support `urn:ietf:params:oauth:grant-type:token-exchange` on `POST /oauth2/token`.
   - Include an `act` (actor) claim in issued JWTs so downstream APIs see both `sub` (the human user) and `act` (the agent/service acting on their behalf + delegated scopes).
   - Prevent privilege escalation: delegated token scopes must be the intersection of the subject token's scopes and the agent's allowed scopes.
   - Record the full delegation chain (`sub` + `act`) in `audit_logs`.

4. **Verification:**
   - Add tests for: Wasmtime claim injection + fuel timeout enforcement, a multi-step headless flow (`password` -> `totp` -> auth code), and RFC 8693 token exchange with scope narrowing.
   - Run `cargo test`.
