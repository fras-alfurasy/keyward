-- Phase 9: AI Agent & MCP Identity (RFC 7591, RFC 8707, RFC 9728, Per-Agent Kill Switch & Live Delegations)

ALTER TABLE oauth_clients ADD COLUMN is_agent BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE oauth_clients ADD COLUMN agent_suspended BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE oauth_clients ADD COLUMN agent_max_ttl_secs BIGINT;
ALTER TABLE oauth_clients ADD COLUMN agent_allowed_resources JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE authorization_codes ADD COLUMN resource TEXT;

CREATE TABLE agent_delegations (
    id UUID PRIMARY KEY NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    agent_client_id TEXT NOT NULL,
    token_jti TEXT NOT NULL UNIQUE,
    scope TEXT NOT NULL,
    resource TEXT,
    actor_chain_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_agent_delegations_org ON agent_delegations(org_id, created_at DESC);
CREATE INDEX idx_agent_delegations_user ON agent_delegations(user_id, created_at DESC);
CREATE INDEX idx_agent_delegations_agent ON agent_delegations(org_id, agent_client_id);
CREATE INDEX idx_agent_delegations_jti ON agent_delegations(token_jti);
