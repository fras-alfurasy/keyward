use super::{fmt_dt, parse_dt, parse_id, RoleRow, SqliteStorage, UserRow};
use crate::domain::error::DomainError;
use crate::domain::ids::{GroupId, OrgDomainId, OrgId, PatId, PermissionId, ProjectId, RoleId, UserId};
use crate::domain::policy::{OrgDomain, OrgPolicy, PersonalAccessToken};
use crate::domain::rbac::{
    EffectiveAccess, Group, GroupMember, GroupRole, Permission, Role, RolePermission,
};
use crate::domain::user::User;
use crate::storage::map_sqlx_error;
use crate::storage::traits::{
    GroupRepository, OrgDomainRepository, OrgPolicyRepository, PatRepository, PermissionRepository,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::FromRow;

#[derive(FromRow)]
struct PermissionRow {
    id: String,
    org_id: String,
    project_id: String,
    name: String,
    description: Option<String>,
    created_at: String,
}

impl TryFrom<PermissionRow> for Permission {
    type Error = DomainError;

    fn try_from(r: PermissionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            project_id: parse_id(&r.project_id)?,
            name: r.name,
            description: r.description,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl PermissionRepository for SqliteStorage {
    async fn create(&self, perm: &Permission) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO permissions (id, org_id, project_id, name, description, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(perm.id.to_string())
        .bind(perm.org_id.to_string())
        .bind(perm.project_id.to_string())
        .bind(&perm.name)
        .bind(&perm.description)
        .bind(fmt_dt(perm.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: PermissionId) -> Result<Option<Permission>, DomainError> {
        let row = sqlx::query_as::<_, PermissionRow>(
            "SELECT id, org_id, project_id, name, description, created_at
             FROM permissions WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_name(
        &self,
        project_id: ProjectId,
        name: &str,
    ) -> Result<Option<Permission>, DomainError> {
        let row = sqlx::query_as::<_, PermissionRow>(
            "SELECT id, org_id, project_id, name, description, created_at
             FROM permissions WHERE project_id = ? AND name = ?",
        )
        .bind(project_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<Permission>, DomainError> {
        let rows = sqlx::query_as::<_, PermissionRow>(
            "SELECT id, org_id, project_id, name, description, created_at
             FROM permissions WHERE project_id = ? ORDER BY name ASC",
        )
        .bind(project_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete(&self, id: PermissionId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM permissions WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn attach_to_role(&self, binding: &RolePermission) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT OR IGNORE INTO role_permissions (role_id, permission_id, assigned_at)
             VALUES (?, ?, ?)",
        )
        .bind(binding.role_id.to_string())
        .bind(binding.permission_id.to_string())
        .bind(fmt_dt(binding.assigned_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn detach_from_role(
        &self,
        role_id: RoleId,
        permission_id: PermissionId,
    ) -> Result<bool, DomainError> {
        let res =
            sqlx::query("DELETE FROM role_permissions WHERE role_id = ? AND permission_id = ?")
                .bind(role_id.to_string())
                .bind(permission_id.to_string())
                .execute(&self.pool)
                .await
                .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_role_permissions(&self, role_id: RoleId) -> Result<Vec<Permission>, DomainError> {
        let rows = sqlx::query_as::<_, PermissionRow>(
            "SELECT p.id, p.org_id, p.project_id, p.name, p.description, p.created_at
             FROM permissions p
             INNER JOIN role_permissions rp ON rp.permission_id = p.id
             WHERE rp.role_id = ?
             ORDER BY p.name ASC",
        )
        .bind(role_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn resolve_effective_access(
        &self,
        user_id: UserId,
        project_id: ProjectId,
    ) -> Result<EffectiveAccess, DomainError> {
        let uid = user_id.to_string();
        let pid = project_id.to_string();

        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT name FROM (
                SELECT r.name
                FROM roles r
                INNER JOIN user_roles ur ON ur.role_id = r.id
                WHERE ur.user_id = ? AND r.project_id = ?
                UNION
                SELECT r.name
                FROM roles r
                INNER JOIN group_roles gr ON gr.role_id = r.id
                INNER JOIN group_members gm ON gm.group_id = gr.group_id
                WHERE gm.user_id = ? AND r.project_id = ?
             )
             ORDER BY name ASC",
        )
        .bind(&uid)
        .bind(&pid)
        .bind(&uid)
        .bind(&pid)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        let permissions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.name
             FROM permissions p
             INNER JOIN role_permissions rp ON rp.permission_id = p.id
             WHERE p.project_id = ? AND rp.role_id IN (
                SELECT r.id
                FROM roles r
                INNER JOIN user_roles ur ON ur.role_id = r.id
                WHERE ur.user_id = ? AND r.project_id = ?
                UNION
                SELECT r.id
                FROM roles r
                INNER JOIN group_roles gr ON gr.role_id = r.id
                INNER JOIN group_members gm ON gm.group_id = gr.group_id
                WHERE gm.user_id = ? AND r.project_id = ?
             )
             ORDER BY p.name ASC",
        )
        .bind(&pid)
        .bind(&uid)
        .bind(&pid)
        .bind(&uid)
        .bind(&pid)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(EffectiveAccess { roles, permissions })
    }
}

#[derive(FromRow)]
struct GroupRow {
    id: String,
    org_id: String,
    name: String,
    description: Option<String>,
    created_at: String,
    updated_at: String,
}

impl TryFrom<GroupRow> for Group {
    type Error = DomainError;

    fn try_from(r: GroupRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            description: r.description,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl GroupRepository for SqliteStorage {
    async fn create(&self, group: &Group) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO groups (id, org_id, name, description, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(group.id.to_string())
        .bind(group.org_id.to_string())
        .bind(&group.name)
        .bind(&group.description)
        .bind(fmt_dt(group.created_at))
        .bind(fmt_dt(group.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: GroupId) -> Result<Option<Group>, DomainError> {
        let row = sqlx::query_as::<_, GroupRow>(
            "SELECT id, org_id, name, description, created_at, updated_at FROM groups WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_name(&self, org_id: OrgId, name: &str) -> Result<Option<Group>, DomainError> {
        let row = sqlx::query_as::<_, GroupRow>(
            "SELECT id, org_id, name, description, created_at, updated_at
             FROM groups WHERE org_id = ? AND name = ?",
        )
        .bind(org_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<Group>, DomainError> {
        let rows = sqlx::query_as::<_, GroupRow>(
            "SELECT id, org_id, name, description, created_at, updated_at
             FROM groups WHERE org_id = ? ORDER BY name ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete(&self, id: GroupId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM groups WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn add_member(&self, member: &GroupMember) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT OR IGNORE INTO group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
        )
        .bind(member.group_id.to_string())
        .bind(member.user_id.to_string())
        .bind(fmt_dt(member.added_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn remove_member(&self, group_id: GroupId, user_id: UserId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM group_members WHERE group_id = ? AND user_id = ?")
            .bind(group_id.to_string())
            .bind(user_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_members(&self, group_id: GroupId) -> Result<Vec<User>, DomainError> {
        let rows = sqlx::query_as::<_, UserRow>(
            "SELECT u.id, u.org_id, u.email, u.username, u.display_name, u.email_verified, u.active,
                    u.failed_login_attempts, u.locked_until, u.created_at, u.updated_at
             FROM users u
             INNER JOIN group_members gm ON gm.user_id = u.id
             WHERE gm.group_id = ?
             ORDER BY u.email ASC",
        )
        .bind(group_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_user_groups(&self, user_id: UserId) -> Result<Vec<Group>, DomainError> {
        let rows = sqlx::query_as::<_, GroupRow>(
            "SELECT g.id, g.org_id, g.name, g.description, g.created_at, g.updated_at
             FROM groups g
             INNER JOIN group_members gm ON gm.group_id = g.id
             WHERE gm.user_id = ?
             ORDER BY g.name ASC",
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn assign_role(&self, binding: &GroupRole) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT OR IGNORE INTO group_roles (group_id, role_id, assigned_at) VALUES (?, ?, ?)",
        )
        .bind(binding.group_id.to_string())
        .bind(binding.role_id.to_string())
        .bind(fmt_dt(binding.assigned_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke_role(&self, group_id: GroupId, role_id: RoleId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM group_roles WHERE group_id = ? AND role_id = ?")
            .bind(group_id.to_string())
            .bind(role_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_group_roles(&self, group_id: GroupId) -> Result<Vec<Role>, DomainError> {
        let rows = sqlx::query_as::<_, RoleRow>(
            "SELECT r.id, r.org_id, r.project_id, r.name, r.description, r.created_at
             FROM roles r
             INNER JOIN group_roles gr ON gr.role_id = r.id
             WHERE gr.group_id = ?
             ORDER BY r.name ASC",
        )
        .bind(group_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }
}

#[derive(FromRow)]
struct OrgPolicyRow {
    org_id: String,
    min_password_length: i64,
    require_uppercase: i64,
    require_lowercase: i64,
    require_number: i64,
    require_symbol: i64,
    lockout_max_attempts: i64,
    lockout_duration_secs: i64,
    require_mfa: i64,
    allow_self_signup: i64,
    require_email_verification: i64,
    brand_title: Option<String>,
    brand_logo_url: Option<String>,
    brand_primary_color: Option<String>,
    updated_at: String,
}

impl TryFrom<OrgPolicyRow> for OrgPolicy {
    type Error = DomainError;

    fn try_from(r: OrgPolicyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            org_id: parse_id(&r.org_id)?,
            min_password_length: r.min_password_length as i32,
            require_uppercase: r.require_uppercase != 0,
            require_lowercase: r.require_lowercase != 0,
            require_number: r.require_number != 0,
            require_symbol: r.require_symbol != 0,
            lockout_max_attempts: r.lockout_max_attempts as i32,
            lockout_duration_secs: r.lockout_duration_secs as i32,
            require_mfa: r.require_mfa != 0,
            allow_self_signup: r.allow_self_signup != 0,
            require_email_verification: r.require_email_verification != 0,
            brand_title: r.brand_title,
            brand_logo_url: r.brand_logo_url,
            brand_primary_color: r.brand_primary_color,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl OrgPolicyRepository for SqliteStorage {
    async fn get_by_org(&self, org_id: OrgId) -> Result<Option<OrgPolicy>, DomainError> {
        let row = sqlx::query_as::<_, OrgPolicyRow>(
            "SELECT org_id, min_password_length, require_uppercase, require_lowercase, require_number,
                    require_symbol, lockout_max_attempts, lockout_duration_secs, require_mfa,
                    allow_self_signup, require_email_verification,
                    brand_title, brand_logo_url, brand_primary_color, updated_at
             FROM org_policies WHERE org_id = ?",
        )
        .bind(org_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn upsert(&self, p: &OrgPolicy) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO org_policies (
                org_id, min_password_length, require_uppercase, require_lowercase, require_number,
                require_symbol, lockout_max_attempts, lockout_duration_secs, require_mfa,
                allow_self_signup, require_email_verification,
                brand_title, brand_logo_url, brand_primary_color, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(org_id) DO UPDATE SET
                min_password_length = excluded.min_password_length,
                require_uppercase = excluded.require_uppercase,
                require_lowercase = excluded.require_lowercase,
                require_number = excluded.require_number,
                require_symbol = excluded.require_symbol,
                lockout_max_attempts = excluded.lockout_max_attempts,
                lockout_duration_secs = excluded.lockout_duration_secs,
                require_mfa = excluded.require_mfa,
                allow_self_signup = excluded.allow_self_signup,
                require_email_verification = excluded.require_email_verification,
                brand_title = excluded.brand_title,
                brand_logo_url = excluded.brand_logo_url,
                brand_primary_color = excluded.brand_primary_color,
                updated_at = excluded.updated_at",
        )
        .bind(p.org_id.to_string())
        .bind(p.min_password_length as i64)
        .bind(if p.require_uppercase { 1_i64 } else { 0_i64 })
        .bind(if p.require_lowercase { 1_i64 } else { 0_i64 })
        .bind(if p.require_number { 1_i64 } else { 0_i64 })
        .bind(if p.require_symbol { 1_i64 } else { 0_i64 })
        .bind(p.lockout_max_attempts as i64)
        .bind(p.lockout_duration_secs as i64)
        .bind(if p.require_mfa { 1_i64 } else { 0_i64 })
        .bind(if p.allow_self_signup { 1_i64 } else { 0_i64 })
        .bind(if p.require_email_verification { 1_i64 } else { 0_i64 })
        .bind(&p.brand_title)
        .bind(&p.brand_logo_url)
        .bind(&p.brand_primary_color)
        .bind(fmt_dt(p.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }
}

#[derive(FromRow)]
struct OrgDomainRow {
    id: String,
    org_id: String,
    domain: String,
    verification_token: String,
    verified: i64,
    verified_at: Option<String>,
    created_at: String,
}

impl TryFrom<OrgDomainRow> for OrgDomain {
    type Error = DomainError;

    fn try_from(r: OrgDomainRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            domain: r.domain,
            verification_token: r.verification_token,
            verified: r.verified != 0,
            verified_at: r.verified_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl OrgDomainRepository for SqliteStorage {
    async fn create(&self, domain: &OrgDomain) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO org_domains (id, org_id, domain, verification_token, verified, verified_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(domain.id.to_string())
        .bind(domain.org_id.to_string())
        .bind(&domain.domain)
        .bind(&domain.verification_token)
        .bind(if domain.verified { 1_i64 } else { 0_i64 })
        .bind(domain.verified_at.map(fmt_dt))
        .bind(fmt_dt(domain.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: OrgDomainId) -> Result<Option<OrgDomain>, DomainError> {
        let row = sqlx::query_as::<_, OrgDomainRow>(
            "SELECT id, org_id, domain, verification_token, verified, verified_at, created_at
             FROM org_domains WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_verified_by_domain(&self, domain: &str) -> Result<Option<OrgDomain>, DomainError> {
        let row = sqlx::query_as::<_, OrgDomainRow>(
            "SELECT id, org_id, domain, verification_token, verified, verified_at, created_at
             FROM org_domains WHERE domain = ? AND verified = 1",
        )
        .bind(domain)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<OrgDomain>, DomainError> {
        let rows = sqlx::query_as::<_, OrgDomainRow>(
            "SELECT id, org_id, domain, verification_token, verified, verified_at, created_at
             FROM org_domains WHERE org_id = ? ORDER BY domain ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn mark_verified(
        &self,
        id: OrgDomainId,
        verified_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE org_domains SET verified = 1, verified_at = ? WHERE id = ?",
        )
        .bind(fmt_dt(verified_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn delete(&self, id: OrgDomainId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM org_domains WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct PatRow {
    id: String,
    org_id: String,
    user_id: String,
    name: String,
    token_prefix: String,
    token_hash: String,
    scopes: String,
    expires_at: Option<String>,
    last_used_at: Option<String>,
    revoked_at: Option<String>,
    created_at: String,
}

impl TryFrom<PatRow> for PersonalAccessToken {
    type Error = DomainError;

    fn try_from(r: PatRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            user_id: parse_id(&r.user_id)?,
            name: r.name,
            token_prefix: r.token_prefix,
            token_hash: r.token_hash,
            scopes: serde_json::from_str(&r.scopes)
                .map_err(|e| DomainError::Storage(format!("invalid pat scopes json: {e}")))?,
            expires_at: r.expires_at.as_deref().map(parse_dt).transpose()?,
            last_used_at: r.last_used_at.as_deref().map(parse_dt).transpose()?,
            revoked_at: r.revoked_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl PatRepository for SqliteStorage {
    async fn create(&self, pat: &PersonalAccessToken) -> Result<(), DomainError> {
        let scopes = serde_json::to_string(&pat.scopes)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO personal_access_tokens
             (id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(pat.id.to_string())
        .bind(pat.org_id.to_string())
        .bind(pat.user_id.to_string())
        .bind(&pat.name)
        .bind(&pat.token_prefix)
        .bind(&pat.token_hash)
        .bind(scopes)
        .bind(pat.expires_at.map(fmt_dt))
        .bind(pat.last_used_at.map(fmt_dt))
        .bind(pat.revoked_at.map(fmt_dt))
        .bind(fmt_dt(pat.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: PatId) -> Result<Option<PersonalAccessToken>, DomainError> {
        let row = sqlx::query_as::<_, PatRow>(
            "SELECT id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
             FROM personal_access_tokens WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_prefix(
        &self,
        token_prefix: &str,
    ) -> Result<Vec<PersonalAccessToken>, DomainError> {
        let rows = sqlx::query_as::<_, PatRow>(
            "SELECT id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
             FROM personal_access_tokens WHERE token_prefix = ? AND revoked_at IS NULL",
        )
        .bind(token_prefix)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_by_user(&self, user_id: UserId) -> Result<Vec<PersonalAccessToken>, DomainError> {
        let rows = sqlx::query_as::<_, PatRow>(
            "SELECT id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
             FROM personal_access_tokens WHERE user_id = ? ORDER BY created_at DESC",
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn touch_last_used(
        &self,
        id: PatId,
        used_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE personal_access_tokens SET last_used_at = ? WHERE id = ?")
            .bind(fmt_dt(used_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke(&self, id: PatId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE personal_access_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}
