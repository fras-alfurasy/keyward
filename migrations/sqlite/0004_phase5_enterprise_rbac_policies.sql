-- Keyward Phase 5: First-Class RBAC Permissions & Groups, Org Policies,
-- Verified Domains, Login Branding, Brute-Force Lockout, PATs, and private_key_jwt (SQLite)

-- 1. Brute-force lockout columns on users
ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TEXT;

-- 2. RFC 7523 private_key_jwt public key PEM on oauth_clients
ALTER TABLE oauth_clients ADD COLUMN public_key_pem TEXT;

-- 3. First-class project-scoped Permissions & Role-Permission bindings
CREATE TABLE IF NOT EXISTS permissions (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(project_id, name)
);

CREATE INDEX IF NOT EXISTS idx_permissions_project_id ON permissions(project_id);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    assigned_at TEXT NOT NULL,
    PRIMARY KEY (role_id, permission_id)
);

-- 4. Organization-scoped User Groups, Memberships & Group-Role bindings
CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, name)
);

CREATE INDEX IF NOT EXISTS idx_groups_org_id ON groups(org_id);

CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_at TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_group_members_user_id ON group_members(user_id);

CREATE TABLE IF NOT EXISTS group_roles (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TEXT NOT NULL,
    PRIMARY KEY (group_id, role_id)
);

CREATE INDEX IF NOT EXISTS idx_group_roles_role_id ON group_roles(role_id);

-- 5. Per-Organization Security Policies & Custom Login Branding
CREATE TABLE IF NOT EXISTS org_policies (
    org_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    min_password_length INTEGER NOT NULL DEFAULT 8,
    require_uppercase INTEGER NOT NULL DEFAULT 0,
    require_lowercase INTEGER NOT NULL DEFAULT 0,
    require_number INTEGER NOT NULL DEFAULT 0,
    require_symbol INTEGER NOT NULL DEFAULT 0,
    lockout_max_attempts INTEGER NOT NULL DEFAULT 0,
    lockout_duration_secs INTEGER NOT NULL DEFAULT 900,
    require_mfa INTEGER NOT NULL DEFAULT 0,
    brand_title TEXT,
    brand_logo_url TEXT,
    brand_primary_color TEXT,
    updated_at TEXT NOT NULL
);

-- 6. Verified Organization Domains (Zitadel-style email domain auto-discovery)
CREATE TABLE IF NOT EXISTS org_domains (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE,
    verification_token TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    verified_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_org_domains_org_id ON org_domains(org_id);

-- 7. Personal Access Tokens (PATs) for Machine & Developer Access
CREATE TABLE IF NOT EXISTS personal_access_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires_at TEXT,
    last_used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pats_user_id ON personal_access_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_pats_prefix ON personal_access_tokens(token_prefix);
