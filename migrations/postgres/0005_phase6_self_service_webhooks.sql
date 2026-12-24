-- Phase 6: Self-Service User Lifecycle, Dev Outbox, SMTP & Signed Outbound Webhooks (PostgreSQL)

ALTER TABLE org_policies ADD COLUMN allow_self_signup BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE org_policies ADD COLUMN require_email_verification BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE verification_tokens (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('email_verify', 'password_reset', 'magic_link', 'org_invite')),
    token_hash TEXT NOT NULL UNIQUE,
    code_hash TEXT,
    role_id UUID REFERENCES roles(id) ON DELETE SET NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_verification_tokens_lookup ON verification_tokens(org_id, email, purpose);
CREATE INDEX idx_verification_tokens_expires ON verification_tokens(expires_at);

CREATE TABLE webhooks (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    events JSONB NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_webhooks_org ON webhooks(org_id);

CREATE TABLE webhook_deliveries (
    id UUID PRIMARY KEY,
    webhook_id UUID NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    response_status INTEGER,
    error TEXT,
    delivered_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_webhook_deliveries_webhook ON webhook_deliveries(webhook_id, delivered_at DESC);

CREATE TABLE dev_outbox (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    to_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    action_url TEXT,
    otp_code TEXT,
    purpose TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_dev_outbox_org ON dev_outbox(org_id, created_at DESC);
