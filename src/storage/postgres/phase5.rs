use super::{PostgresStorage, RoleRow, UserRow};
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
use uuid::Uuid;

#[derive(FromRow)]
struct PermissionRow {
    id: Uuid,
    org_id: Uuid,
    project_id: Uuid,
    name: String,
    description: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<PermissionRow> for Permission {
    fn from(r: PermissionRow) -> Self {
        Self {
            id: PermissionId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            project_id: ProjectId::from_uuid(r.project_id),
            name: r.name,
            description: r.description,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl PermissionRepository for PostgresStorage {
    async fn create(&self, perm: &Permission) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO permissions (id, org_id, project_id, name, description, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(perm.id.as_uuid())
        .bind(perm.org_id.as_uuid())
        .bind(perm.project_id.as_uuid())
        .bind(&perm.name)
        .bind(&perm.description)
        .bind(perm.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: PermissionId) -> Result<Option<Permission>, DomainError> {
        let row = sqlx::query_as::<_, PermissionRow>(
            "SELECT id, org_id, project_id, name, description, created_at
             FROM permissions WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_name(
        &self,
        project_id: ProjectId,
        name: &str,
    ) -> Result<Option<Permission>, DomainError> {
        let row = sqlx::query_as::<_, PermissionRow>(
            "SELECT id, org_id, project_id, name, description, created_at
             FROM permissions WHERE project_id = $1 AND name = $2",
        )
        .bind(project_id.as_uuid())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<Permission>, DomainError> {
        let rows = sqlx::query_as::<_, PermissionRow>(
            "SELECT id, org_id, project_id, name, description, created_at
             FROM permissions WHERE project_id = $1 ORDER BY name ASC",
        )
        .bind(project_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete(&self, id: PermissionId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM permissions WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn attach_to_role(&self, binding: &RolePermission) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id, assigned_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (role_id, permission_id) DO NOTHING",
        )
        .bind(binding.role_id.as_uuid())
        .bind(binding.permission_id.as_uuid())
        .bind(binding.assigned_at)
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
            sqlx::query("DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2")
                .bind(role_id.as_uuid())
                .bind(permission_id.as_uuid())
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
             WHERE rp.role_id = $1
             ORDER BY p.name ASC",
        )
        .bind(role_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn resolve_effective_access(
        &self,
        user_id: UserId,
        project_id: ProjectId,
    ) -> Result<EffectiveAccess, DomainError> {
        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT name FROM (
                SELECT r.name
                FROM roles r
                INNER JOIN user_roles ur ON ur.role_id = r.id
                WHERE ur.user_id = $1 AND r.project_id = $2
                UNION
                SELECT r.name
                FROM roles r
                INNER JOIN group_roles gr ON gr.role_id = r.id
                INNER JOIN group_members gm ON gm.group_id = gr.group_id
                WHERE gm.user_id = $1 AND r.project_id = $2
             ) effective_roles
             ORDER BY name ASC",
        )
        .bind(user_id.as_uuid())
        .bind(project_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        let permissions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.name
             FROM permissions p
             INNER JOIN role_permissions rp ON rp.permission_id = p.id
             WHERE p.project_id = $2 AND rp.role_id IN (
                SELECT r.id
                FROM roles r
                INNER JOIN user_roles ur ON ur.role_id = r.id
                WHERE ur.user_id = $1 AND r.project_id = $2
                UNION
                SELECT r.id
                FROM roles r
                INNER JOIN group_roles gr ON gr.role_id = r.id
                INNER JOIN group_members gm ON gm.group_id = gr.group_id
                WHERE gm.user_id = $1 AND r.project_id = $2
             )
             ORDER BY p.name ASC",
        )
        .bind(user_id.as_uuid())
        .bind(project_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(EffectiveAccess { roles, permissions })
    }
}

#[derive(FromRow)]
struct GroupRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    description: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<GroupRow> for Group {
    fn from(r: GroupRow) -> Self {
        Self {
            id: GroupId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            description: r.description,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[async_trait]
impl GroupRepository for PostgresStorage {
    async fn create(&self, group: &Group) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO groups (id, org_id, name, description, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(group.id.as_uuid())
        .bind(group.org_id.as_uuid())
        .bind(&group.name)
        .bind(&group.description)
        .bind(group.created_at)
        .bind(group.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: GroupId) -> Result<Option<Group>, DomainError> {
        let row = sqlx::query_as::<_, GroupRow>(
            "SELECT id, org_id, name, description, created_at, updated_at FROM groups WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_name(&self, org_id: OrgId, name: &str) -> Result<Option<Group>, DomainError> {
        let row = sqlx::query_as::<_, GroupRow>(
            "SELECT id, org_id, name, description, created_at, updated_at
             FROM groups WHERE org_id = $1 AND name = $2",
        )
        .bind(org_id.as_uuid())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<Group>, DomainError> {
        let rows = sqlx::query_as::<_, GroupRow>(
            "SELECT id, org_id, name, description, created_at, updated_at
             FROM groups WHERE org_id = $1 ORDER BY name ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete(&self, id: GroupId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn add_member(&self, member: &GroupMember) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO group_members (group_id, user_id, added_at) VALUES ($1, $2, $3)
             ON CONFLICT (group_id, user_id) DO NOTHING",
        )
        .bind(member.group_id.as_uuid())
        .bind(member.user_id.as_uuid())
        .bind(member.added_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn remove_member(&self, group_id: GroupId, user_id: UserId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM group_members WHERE group_id = $1 AND user_id = $2")
            .bind(group_id.as_uuid())
            .bind(user_id.as_uuid())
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
             WHERE gm.group_id = $1
             ORDER BY u.email ASC",
        )
        .bind(group_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_user_groups(&self, user_id: UserId) -> Result<Vec<Group>, DomainError> {
        let rows = sqlx::query_as::<_, GroupRow>(
            "SELECT g.id, g.org_id, g.name, g.description, g.created_at, g.updated_at
             FROM groups g
             INNER JOIN group_members gm ON gm.group_id = g.id
             WHERE gm.user_id = $1
             ORDER BY g.name ASC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn assign_role(&self, binding: &GroupRole) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO group_roles (group_id, role_id, assigned_at) VALUES ($1, $2, $3)
             ON CONFLICT (group_id, role_id) DO NOTHING",
        )
        .bind(binding.group_id.as_uuid())
        .bind(binding.role_id.as_uuid())
        .bind(binding.assigned_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke_role(&self, group_id: GroupId, role_id: RoleId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM group_roles WHERE group_id = $1 AND role_id = $2")
            .bind(group_id.as_uuid())
            .bind(role_id.as_uuid())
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
             WHERE gr.group_id = $1
             ORDER BY r.name ASC",
        )
        .bind(group_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}

#[derive(FromRow)]
struct OrgPolicyRow {
    org_id: Uuid,
    min_password_length: i32,
    require_uppercase: bool,
    require_lowercase: bool,
    require_number: bool,
    require_symbol: bool,
    lockout_max_attempts: i32,
    lockout_duration_secs: i32,
    require_mfa: bool,
    allow_self_signup: bool,
    require_email_verification: bool,
    brand_title: Option<String>,
    brand_logo_url: Option<String>,
    brand_primary_color: Option<String>,
    updated_at: DateTime<Utc>,
}

impl From<OrgPolicyRow> for OrgPolicy {
    fn from(r: OrgPolicyRow) -> Self {
        Self {
            org_id: OrgId::from_uuid(r.org_id),
            min_password_length: r.min_password_length,
            require_uppercase: r.require_uppercase,
            require_lowercase: r.require_lowercase,
            require_number: r.require_number,
            require_symbol: r.require_symbol,
            lockout_max_attempts: r.lockout_max_attempts,
            lockout_duration_secs: r.lockout_duration_secs,
            require_mfa: r.require_mfa,
            allow_self_signup: r.allow_self_signup,
            require_email_verification: r.require_email_verification,
            brand_title: r.brand_title,
            brand_logo_url: r.brand_logo_url,
            brand_primary_color: r.brand_primary_color,
            updated_at: r.updated_at,
        }
    }
}

#[async_trait]
impl OrgPolicyRepository for PostgresStorage {
    async fn get_by_org(&self, org_id: OrgId) -> Result<Option<OrgPolicy>, DomainError> {
        let row = sqlx::query_as::<_, OrgPolicyRow>(
            "SELECT org_id, min_password_length, require_uppercase, require_lowercase, require_number,
                    require_symbol, lockout_max_attempts, lockout_duration_secs, require_mfa,
                    allow_self_signup, require_email_verification,
                    brand_title, brand_logo_url, brand_primary_color, updated_at
             FROM org_policies WHERE org_id = $1",
        )
        .bind(org_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn upsert(&self, p: &OrgPolicy) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO org_policies (
                org_id, min_password_length, require_uppercase, require_lowercase, require_number,
                require_symbol, lockout_max_attempts, lockout_duration_secs, require_mfa,
                allow_self_signup, require_email_verification,
                brand_title, brand_logo_url, brand_primary_color, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (org_id) DO UPDATE SET
                min_password_length = EXCLUDED.min_password_length,
                require_uppercase = EXCLUDED.require_uppercase,
                require_lowercase = EXCLUDED.require_lowercase,
                require_number = EXCLUDED.require_number,
                require_symbol = EXCLUDED.require_symbol,
                lockout_max_attempts = EXCLUDED.lockout_max_attempts,
                lockout_duration_secs = EXCLUDED.lockout_duration_secs,
                require_mfa = EXCLUDED.require_mfa,
                allow_self_signup = EXCLUDED.allow_self_signup,
                require_email_verification = EXCLUDED.require_email_verification,
                brand_title = EXCLUDED.brand_title,
                brand_logo_url = EXCLUDED.brand_logo_url,
                brand_primary_color = EXCLUDED.brand_primary_color,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(p.org_id.as_uuid())
        .bind(p.min_password_length)
        .bind(p.require_uppercase)
        .bind(p.require_lowercase)
        .bind(p.require_number)
        .bind(p.require_symbol)
        .bind(p.lockout_max_attempts)
        .bind(p.lockout_duration_secs)
        .bind(p.require_mfa)
        .bind(p.allow_self_signup)
        .bind(p.require_email_verification)
        .bind(&p.brand_title)
        .bind(&p.brand_logo_url)
        .bind(&p.brand_primary_color)
        .bind(p.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }
}

#[derive(FromRow)]
struct OrgDomainRow {
    id: Uuid,
    org_id: Uuid,
    domain: String,
    verification_token: String,
    verified: bool,
    verified_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<OrgDomainRow> for OrgDomain {
    fn from(r: OrgDomainRow) -> Self {
        Self {
            id: OrgDomainId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            domain: r.domain,
            verification_token: r.verification_token,
            verified: r.verified,
            verified_at: r.verified_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl OrgDomainRepository for PostgresStorage {
    async fn create(&self, domain: &OrgDomain) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO org_domains (id, org_id, domain, verification_token, verified, verified_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(domain.id.as_uuid())
        .bind(domain.org_id.as_uuid())
        .bind(&domain.domain)
        .bind(&domain.verification_token)
        .bind(domain.verified)
        .bind(domain.verified_at)
        .bind(domain.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: OrgDomainId) -> Result<Option<OrgDomain>, DomainError> {
        let row = sqlx::query_as::<_, OrgDomainRow>(
            "SELECT id, org_id, domain, verification_token, verified, verified_at, created_at
             FROM org_domains WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_verified_by_domain(&self, domain: &str) -> Result<Option<OrgDomain>, DomainError> {
        let row = sqlx::query_as::<_, OrgDomainRow>(
            "SELECT id, org_id, domain, verification_token, verified, verified_at, created_at
             FROM org_domains WHERE domain = $1 AND verified = TRUE",
        )
        .bind(domain)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<OrgDomain>, DomainError> {
        let rows = sqlx::query_as::<_, OrgDomainRow>(
            "SELECT id, org_id, domain, verification_token, verified, verified_at, created_at
             FROM org_domains WHERE org_id = $1 ORDER BY domain ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn mark_verified(
        &self,
        id: OrgDomainId,
        verified_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE org_domains SET verified = TRUE, verified_at = $1 WHERE id = $2",
        )
        .bind(verified_at)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn delete(&self, id: OrgDomainId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM org_domains WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct PatRow {
    id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    name: String,
    token_prefix: String,
    token_hash: String,
    scopes: sqlx::types::Json<Vec<String>>,
    expires_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<PatRow> for PersonalAccessToken {
    fn from(r: PatRow) -> Self {
        Self {
            id: PatId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            user_id: UserId::from_uuid(r.user_id),
            name: r.name,
            token_prefix: r.token_prefix,
            token_hash: r.token_hash,
            scopes: r.scopes.0,
            expires_at: r.expires_at,
            last_used_at: r.last_used_at,
            revoked_at: r.revoked_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl PatRepository for PostgresStorage {
    async fn create(&self, pat: &PersonalAccessToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO personal_access_tokens
             (id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(pat.id.as_uuid())
        .bind(pat.org_id.as_uuid())
        .bind(pat.user_id.as_uuid())
        .bind(&pat.name)
        .bind(&pat.token_prefix)
        .bind(&pat.token_hash)
        .bind(sqlx::types::Json(&pat.scopes))
        .bind(pat.expires_at)
        .bind(pat.last_used_at)
        .bind(pat.revoked_at)
        .bind(pat.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: PatId) -> Result<Option<PersonalAccessToken>, DomainError> {
        let row = sqlx::query_as::<_, PatRow>(
            "SELECT id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
             FROM personal_access_tokens WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_prefix(
        &self,
        token_prefix: &str,
    ) -> Result<Vec<PersonalAccessToken>, DomainError> {
        let rows = sqlx::query_as::<_, PatRow>(
            "SELECT id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
             FROM personal_access_tokens WHERE token_prefix = $1 AND revoked_at IS NULL",
        )
        .bind(token_prefix)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_by_user(&self, user_id: UserId) -> Result<Vec<PersonalAccessToken>, DomainError> {
        let rows = sqlx::query_as::<_, PatRow>(
            "SELECT id, org_id, user_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
             FROM personal_access_tokens WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn touch_last_used(
        &self,
        id: PatId,
        used_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE personal_access_tokens SET last_used_at = $1 WHERE id = $2")
            .bind(used_at)
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke(&self, id: PatId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE personal_access_tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}
