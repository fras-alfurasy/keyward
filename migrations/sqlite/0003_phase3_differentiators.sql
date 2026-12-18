-- Keyward Phase 3 schema: Sandboxed Wasm Hooks & Headless Auth Flows (SQLite)

CREATE TABLE IF NOT EXISTS wasm_hooks (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    hook_type TEXT NOT NULL CHECK (hook_type IN ('pre_token_issue', 'post_login', 'on_user_created')),
    wasm_bytes BLOB NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    fuel_limit INTEGER NOT NULL DEFAULT 1000000,
    timeout_ms INTEGER NOT NULL DEFAULT 50,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wasm_hooks_org_type ON wasm_hooks(org_id, hook_type);

CREATE TABLE IF NOT EXISTS auth_flows (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    current_step TEXT NOT NULL CHECK (current_step IN ('password', 'passkey', 'totp', 'consent', 'complete')),
    oauth_params_json TEXT,
    state_json TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_flows_org_id ON auth_flows(org_id);
