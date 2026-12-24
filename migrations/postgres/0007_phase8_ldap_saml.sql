-- Phase 8: Pure-Rust LDAP / Active Directory Federation & SAML 2.0 IdP/SP (PostgreSQL)

CREATE TABLE ldap_directories (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    server_url TEXT NOT NULL,
    start_tls BOOLEAN NOT NULL DEFAULT FALSE,
    bind_dn TEXT NOT NULL,
    bind_password TEXT NOT NULL,
    base_dn TEXT NOT NULL,
    user_filter TEXT NOT NULL DEFAULT '(&(objectClass=inetOrgPerson)(|(uid={username})(mail={username})))',
    group_filter TEXT,
    email_attr TEXT NOT NULL DEFAULT 'mail',
    username_attr TEXT NOT NULL DEFAULT 'uid',
    display_name_attr TEXT NOT NULL DEFAULT 'cn',
    group_name_attr TEXT NOT NULL DEFAULT 'cn',
    group_member_attr TEXT NOT NULL DEFAULT 'member',
    sync_interval_secs INTEGER NOT NULL DEFAULT 0,
    last_synced_at TIMESTAMPTZ,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(org_id, slug)
);

CREATE INDEX idx_ldap_directories_org ON ldap_directories(org_id);

CREATE TABLE saml_signing_keys (
    id UUID PRIMARY KEY,
    kid TEXT NOT NULL UNIQUE,
    cert_pem TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ
);

CREATE TABLE saml_service_providers (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    acs_url TEXT NOT NULL,
    slo_url TEXT,
    name_id_format TEXT NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    sign_assertions BOOLEAN NOT NULL DEFAULT TRUE,
    attribute_mapping JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(org_id, entity_id)
);

CREATE INDEX idx_saml_sps_org ON saml_service_providers(org_id);

CREATE TABLE saml_identity_providers (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    sso_url TEXT NOT NULL,
    slo_url TEXT,
    x509_cert_pem TEXT NOT NULL,
    auto_create_user BOOLEAN NOT NULL DEFAULT TRUE,
    auto_link_verified_email BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(org_id, slug)
);

CREATE INDEX idx_saml_idps_org ON saml_identity_providers(org_id);
