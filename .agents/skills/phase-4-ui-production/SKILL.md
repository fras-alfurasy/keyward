---
name: phase-4-ui-production
description: "Implement Phase 4 of Keyward: embedded minimal Admin Console and login UI, health/OTel observability, rate limiting, and Docker packaging."
---

# Phase 4: Embedded Admin UI, Observability & Production Readiness

Implement Phase 4 of Keyward.

## Goals

1. **Embedded Minimal Admin Console & Default Login UI:**

   - Build a clean, lightweight default login UI (wired to the Headless Auth Flow API) and a minimal Admin Console (Orgs, Users, Clients, Audit Logs, Wasm Hooks).
   - Embed static assets directly into the Rust binary with `rust-embed` so Keyward ships as a single binary with no Node.js runtime needed in production.

2. **Observability & Health Checks:**

   - Add `GET /healthz` (liveness) and `GET /readyz` (DB connectivity + signing key check).
   - Instrument token issuance, login attempts, DB queries, and Wasm hook execution times with `tracing` spans and OpenTelemetry metrics export support.

3. **Hardening & Deployment:**

   - Add per-IP and per-account rate limiting on `/auth/login`, `/oauth2/token`, and `/api/v1/flows/*`.
   - Add a multi-stage `Dockerfile` (distroless or Alpine final image) and a `docker-compose.yml` with PostgreSQL.
   - Write a `README.md` with quickstart instructions for SQLite edge mode and PostgreSQL production mode.

4. **Verification:**
   - Confirm `cargo build --release` succeeds cleanly and all tests pass.
