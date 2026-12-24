-- Keyward Phase 5: First-Class RBAC Permissions & Groups, Org Policies,
-- Verified Domains, Login Branding, Brute-Force Lockout, PATs, and private_key_jwt (PostgreSQL)

-- 1. Brute-force lockout columns on users
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;

-- 2. RFC 7523 private_key_jwt public key PEM on oauth_clients
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS public_key_pem TEXT;

-- 3. First-class project-scoped Permissions & Role-Permission bindings
CREATE TABLE IF NOT EXISTS permissions (
    id UUID PRIMARY KEY NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(project_id, name)
);

CREATE INDEX IF NOT EXISTS idx_permissions_project_id ON permissions(project_id);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (role_id, permission_id)
);

-- 4. Organization-scoped User Groups, Memberships & Group-Role bindings
CREATE TABLE IF NOT EXISTS groups (
    id UUID PRIMARY KEY NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(org_id, name)
);

CREATE INDEX IF NOT EXISTS idx_groups_org_id ON groups(org_id);

CREATE TABLE IF NOT EXISTS group_members (
    group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_group_members_user_id ON group_members(user_id);

CREATE TABLE IF NOT EXISTS group_roles (
    group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (group_id, role_id)
);

CREATE INDEX IF NOT EXISTS idx_group_roles_role_id ON group_roles(role_id);

-- 5. Per-Organization Security Policies & Custom Login Branding
CREATE TABLE IF NOT EXISTS org_policies (
    org_id UUID PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    min_password_length INTEGER NOT NULL DEFAULT 8,
    require_uppercase BOOLEAN NOT NULL DEFAULT FALSE,
    require_lowercase BOOLEAN NOT NULL DEFAULT FALSE,
    require_number BOOLEAN NOT NULL DEFAULT FALSE,
    require_symbol BOOLEAN NOT NULL DEFAULT FALSE,
    lockout_max_attempts INTEGER NOT NULL DEFAULT 0,
    lockout_duration_secs INTEGER NOT NULL DEFAULT 900,
    require_mfa BOOLEAN NOT NULL DEFAULT FALSE,
    brand_title TEXT,
    brand_logo_url TEXT,
    brand_primary_color TEXT,
    updated_at TIMESTAMPTZ NOT NULL
);

-- 6. Verified Organization Domains (Zitadel-style email domain auto-discovery)
CREATE TABLE IF NOT EXISTS org_domains (
    id UUID PRIMARY KEY NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE,
    verification_token TEXT NOT NULL,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_org_domains_org_id ON org_domains(org_id);

-- 7. Personal Access Tokens (PATs) for Machine & Developer Access
CREATE TABLE IF NOT EXISTS personal_access_tokens (
    id UUID PRIMARY KEY NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    scopes JSONB NOT NULL,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pats_user_id ON personal_access_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_pats_prefix ON personal_access_tokens(token_prefix);
