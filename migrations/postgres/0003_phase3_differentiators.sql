-- Keyward Phase 3 schema: Sandboxed Wasm Hooks & Headless Auth Flows (PostgreSQL)

CREATE TABLE IF NOT EXISTS wasm_hooks (
    id UUID PRIMARY KEY NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    hook_type TEXT NOT NULL CHECK (hook_type IN ('pre_token_issue', 'post_login', 'on_user_created')),
    wasm_bytes BYTEA NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    fuel_limit BIGINT NOT NULL DEFAULT 1000000,
    timeout_ms INTEGER NOT NULL DEFAULT 50,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wasm_hooks_org_type ON wasm_hooks(org_id, hook_type);

CREATE TABLE IF NOT EXISTS auth_flows (
    id UUID PRIMARY KEY NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    current_step TEXT NOT NULL CHECK (current_step IN ('password', 'passkey', 'totp', 'consent', 'complete')),
    oauth_params_json JSONB,
    state_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_flows_org_id ON auth_flows(org_id);
