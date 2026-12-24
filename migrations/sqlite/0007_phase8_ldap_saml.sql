-- Phase 8: Pure-Rust LDAP / Active Directory Federation & SAML 2.0 IdP/SP (SQLite)

CREATE TABLE ldap_directories (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    server_url TEXT NOT NULL,
    start_tls INTEGER NOT NULL DEFAULT 0,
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
    last_synced_at TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, slug)
);

CREATE INDEX idx_ldap_directories_org ON ldap_directories(org_id);

CREATE TABLE saml_signing_keys (
    id TEXT PRIMARY KEY NOT NULL,
    kid TEXT NOT NULL UNIQUE,
    cert_pem TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    retired_at TEXT
);

CREATE TABLE saml_service_providers (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    acs_url TEXT NOT NULL,
    slo_url TEXT,
    name_id_format TEXT NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    sign_assertions INTEGER NOT NULL DEFAULT 1,
    attribute_mapping TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, entity_id)
);

CREATE INDEX idx_saml_sps_org ON saml_service_providers(org_id);

CREATE TABLE saml_identity_providers (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    sso_url TEXT NOT NULL,
    slo_url TEXT,
    x509_cert_pem TEXT NOT NULL,
    auto_create_user INTEGER NOT NULL DEFAULT 1,
    auto_link_verified_email INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, slug)
);

CREATE INDEX idx_saml_idps_org ON saml_identity_providers(org_id);
