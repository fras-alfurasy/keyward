-- Phase 9: AI Agent & MCP Identity (RFC 7591, RFC 8707, RFC 9728, Per-Agent Kill Switch & Live Delegations)

ALTER TABLE oauth_clients ADD COLUMN is_agent INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oauth_clients ADD COLUMN agent_suspended INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oauth_clients ADD COLUMN agent_max_ttl_secs INTEGER;
ALTER TABLE oauth_clients ADD COLUMN agent_allowed_resources TEXT NOT NULL DEFAULT '[]';

ALTER TABLE authorization_codes ADD COLUMN resource TEXT;

CREATE TABLE agent_delegations (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    agent_client_id TEXT NOT NULL,
    token_jti TEXT NOT NULL UNIQUE,
    scope TEXT NOT NULL,
    resource TEXT,
    actor_chain_json TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_by TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_agent_delegations_org ON agent_delegations(org_id, created_at DESC);
CREATE INDEX idx_agent_delegations_user ON agent_delegations(user_id, created_at DESC);
CREATE INDEX idx_agent_delegations_agent ON agent_delegations(org_id, agent_client_id);
CREATE INDEX idx_agent_delegations_jti ON agent_delegations(token_jti);
