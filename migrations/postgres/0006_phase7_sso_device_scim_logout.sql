-- Phase 7: External SSO Brokering, Device Flow (RFC 8628), SCIM 2.0 & OIDC Logout (PostgreSQL)

ALTER TABLE oauth_clients ADD COLUMN post_logout_redirect_uris JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE oauth_clients ADD COLUMN backchannel_logout_uri TEXT;

CREATE TABLE identity_providers (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    provider_type TEXT NOT NULL CHECK (provider_type IN ('google', 'github', 'microsoft', 'okta', 'generic_oidc')),
    client_id TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    issuer_url TEXT,
    authorization_url TEXT NOT NULL,
    token_url TEXT NOT NULL,
    userinfo_url TEXT NOT NULL,
    scopes JSONB NOT NULL,
    auto_create_user BOOLEAN NOT NULL DEFAULT TRUE,
    auto_link_verified_email BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(org_id, slug)
);

CREATE INDEX idx_identity_providers_org ON identity_providers(org_id);

CREATE TABLE external_identities (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    provider_subject TEXT NOT NULL,
    provider_email TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(provider_id, provider_subject)
);

CREATE INDEX idx_external_identities_user ON external_identities(user_id);

CREATE TABLE sso_auth_states (
    state_hash TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider_id UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    pkce_verifier TEXT NOT NULL,
    nonce TEXT NOT NULL,
    redirect_after TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE device_codes (
    id UUID PRIMARY KEY,
    device_code_hash TEXT NOT NULL UNIQUE,
    user_code TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    interval_secs INTEGER NOT NULL DEFAULT 5,
    last_polled_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_device_codes_user_code ON device_codes(user_code);

CREATE TABLE scim_tokens (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_scim_tokens_prefix ON scim_tokens(token_prefix);
CREATE INDEX idx_scim_tokens_org ON scim_tokens(org_id);
