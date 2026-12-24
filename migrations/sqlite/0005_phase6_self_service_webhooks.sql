-- Phase 6: Self-Service User Lifecycle, Dev Outbox, SMTP & Signed Outbound Webhooks (SQLite)

ALTER TABLE org_policies ADD COLUMN allow_self_signup INTEGER NOT NULL DEFAULT 1;
ALTER TABLE org_policies ADD COLUMN require_email_verification INTEGER NOT NULL DEFAULT 0;

CREATE TABLE verification_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('email_verify', 'password_reset', 'magic_link', 'org_invite')),
    token_hash TEXT NOT NULL UNIQUE,
    code_hash TEXT,
    role_id TEXT REFERENCES roles(id) ON DELETE SET NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_verification_tokens_lookup ON verification_tokens(org_id, email, purpose);
CREATE INDEX idx_verification_tokens_expires ON verification_tokens(expires_at);

CREATE TABLE webhooks (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    events TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_webhooks_org ON webhooks(org_id);

CREATE TABLE webhook_deliveries (
    id TEXT PRIMARY KEY NOT NULL,
    webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    response_status INTEGER,
    error TEXT,
    delivered_at TEXT NOT NULL
);

CREATE INDEX idx_webhook_deliveries_webhook ON webhook_deliveries(webhook_id, delivered_at DESC);

CREATE TABLE dev_outbox (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    to_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    action_url TEXT,
    otp_code TEXT,
    purpose TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_dev_outbox_org ON dev_outbox(org_id, created_at DESC);
