use crate::domain::audit::{AuditLogEntry, AuditLogFilter, AuditLogPage};
use crate::domain::error::DomainError;
use crate::domain::hook::{HookType, WasmHook};
use crate::domain::ids::{
    AuditLogId, BackupCodeId, FlowId, OAuthClientRecordId, OrgId, PasskeyRecordId, ProjectId,
    RefreshTokenId, RoleId, SessionId, TokenFamilyId, UserId, WasmHookId, WebAuthnChallengeId,
};
use crate::domain::oauth::{
    AuthorizationCode, ClientType, OAuthClient, RefreshToken, SigningAlgorithm, SigningKeyRecord,
};
use crate::domain::org::{Organization, Project};
use crate::domain::rbac::{Role, UserRole};
use crate::domain::session::{AuthFlowRecord, FlowStep, Session};
use crate::domain::user::{
    User, UserBackupCode, UserCredential, UserPasskey, UserTotp, WebAuthnChallenge,
    WebAuthnFlowType,
};
use crate::storage::map_sqlx_error;
use crate::storage::traits::{
    AuditLogRepository, AuthCodeRepository, AuthFlowRepository, ClientRepository, HealthRepository,
    OrgRepository, PasskeyRepository, ProjectRepository, RefreshTokenRepository, RoleRepository,
    SessionRepository, SigningKeyRepository, TotpRepository, UserRepository, WasmHookRepository,
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{FromRow, QueryBuilder, Sqlite, SqlitePool};
use std::str::FromStr;

mod phase5;
mod phase6;
mod phase7;
mod phase8;
mod phase9;

static SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

#[derive(Clone)]
pub struct SqliteStorage {
    pool: SqlitePool,
}

impl SqliteStorage {
    pub async fn connect_and_migrate(database_url: &str) -> Result<Self> {
        Self::connect_and_migrate_with_max_connections(database_url, 16).await
    }

    pub async fn connect_and_migrate_with_max_connections(
        database_url: &str,
        max_connections: u32,
    ) -> Result<Self> {
        let mut opts = SqliteConnectOptions::from_str(database_url)
            .with_context(|| format!("invalid sqlite database URL '{database_url}'"))?
            .foreign_keys(true)
            .create_if_missing(true)
            .busy_timeout(std::time::Duration::from_secs(5));

        let is_memory = database_url.contains(":memory:");
        if !is_memory {
            opts = opts.journal_mode(SqliteJournalMode::Wal);
        }

        let max_conns = if is_memory { 1 } else { max_connections.clamp(1, 256) };
        let pool = SqlitePoolOptions::new()
            .max_connections(max_conns)
            .connect_with(opts)
            .await
            .context("failed to connect to SQLite database")?;

        SQLITE_MIGRATOR
            .run(&pool)
            .await
            .context("failed to run SQLite migrations")?;

        Ok(Self { pool })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

fn fmt_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339()
}

fn parse_dt(raw: &str) -> Result<DateTime<Utc>, DomainError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| DomainError::Storage(format!("invalid timestamp '{raw}': {e}")))
}

fn parse_id<T: FromStr>(raw: &str) -> Result<T, DomainError>
where
    T::Err: std::fmt::Display,
{
    raw.parse::<T>()
        .map_err(|e| DomainError::Storage(format!("invalid id '{raw}': {e}")))
}

#[derive(FromRow)]
struct OrgRow {
    id: String,
    name: String,
    slug: String,
    created_at: String,
    updated_at: String,
}

impl TryFrom<OrgRow> for Organization {
    type Error = DomainError;

    fn try_from(r: OrgRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            name: r.name,
            slug: r.slug,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl OrgRepository for SqliteStorage {
    async fn create(&self, org: &Organization) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(org.id.to_string())
        .bind(&org.name)
        .bind(&org.slug)
        .bind(fmt_dt(org.created_at))
        .bind(fmt_dt(org.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: OrgId) -> Result<Option<Organization>, DomainError> {
        let row = sqlx::query_as::<_, OrgRow>(
            "SELECT id, name, slug, created_at, updated_at FROM organizations WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_slug(&self, slug: &str) -> Result<Option<Organization>, DomainError> {
        let row = sqlx::query_as::<_, OrgRow>(
            "SELECT id, name, slug, created_at, updated_at FROM organizations WHERE slug = ?",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list(&self) -> Result<Vec<Organization>, DomainError> {
        let rows = sqlx::query_as::<_, OrgRow>(
            "SELECT id, name, slug, created_at, updated_at FROM organizations ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn update(&self, org: &Organization) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE organizations SET name = ?, slug = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&org.name)
        .bind(&org.slug)
        .bind(fmt_dt(org.updated_at))
        .bind(org.id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("organization '{}' not found", org.id)));
        }
        Ok(())
    }

    async fn delete(&self, id: OrgId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM organizations WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct ProjectRow {
    id: String,
    org_id: String,
    name: String,
    slug: String,
    created_at: String,
    updated_at: String,
}

impl TryFrom<ProjectRow> for Project {
    type Error = DomainError;

    fn try_from(r: ProjectRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            slug: r.slug,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl ProjectRepository for SqliteStorage {
    async fn create(&self, project: &Project) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO projects (id, org_id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(project.id.to_string())
        .bind(project.org_id.to_string())
        .bind(&project.name)
        .bind(&project.slug)
        .bind(fmt_dt(project.created_at))
        .bind(fmt_dt(project.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: ProjectId) -> Result<Option<Project>, DomainError> {
        let row = sqlx::query_as::<_, ProjectRow>(
            "SELECT id, org_id, name, slug, created_at, updated_at FROM projects WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_slug(&self, org_id: OrgId, slug: &str) -> Result<Option<Project>, DomainError> {
        let row = sqlx::query_as::<_, ProjectRow>(
            "SELECT id, org_id, name, slug, created_at, updated_at FROM projects WHERE org_id = ? AND slug = ?",
        )
        .bind(org_id.to_string())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<Project>, DomainError> {
        let rows = sqlx::query_as::<_, ProjectRow>(
            "SELECT id, org_id, name, slug, created_at, updated_at FROM projects WHERE org_id = ? ORDER BY created_at DESC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn update(&self, project: &Project) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE projects SET name = ?, slug = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&project.name)
        .bind(&project.slug)
        .bind(fmt_dt(project.updated_at))
        .bind(project.id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("project '{}' not found", project.id)));
        }
        Ok(())
    }

    async fn delete(&self, id: ProjectId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM projects WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct UserRow {
    id: String,
    org_id: String,
    email: String,
    username: String,
    display_name: Option<String>,
    email_verified: i64,
    active: i64,
    failed_login_attempts: i64,
    locked_until: Option<String>,
    created_at: String,
    updated_at: String,
}

impl TryFrom<UserRow> for User {
    type Error = DomainError;

    fn try_from(r: UserRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            email: r.email,
            username: r.username,
            display_name: r.display_name,
            email_verified: r.email_verified != 0,
            active: r.active != 0,
            failed_login_attempts: r.failed_login_attempts as i32,
            locked_until: r.locked_until.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct CredentialRow {
    user_id: String,
    password_hash: String,
    created_at: String,
    updated_at: String,
}

impl TryFrom<CredentialRow> for UserCredential {
    type Error = DomainError;

    fn try_from(r: CredentialRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: parse_id(&r.user_id)?,
            password_hash: r.password_hash,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl UserRepository for SqliteStorage {
    async fn create_with_credential(
        &self,
        user: &User,
        credential: Option<&UserCredential>,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_error)?;

        sqlx::query(
            "INSERT INTO users (id, org_id, email, username, display_name, email_verified, active, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(user.id.to_string())
        .bind(user.org_id.to_string())
        .bind(&user.email)
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(if user.email_verified { 1_i64 } else { 0_i64 })
        .bind(if user.active { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(user.created_at))
        .bind(fmt_dt(user.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if let Some(cred) = credential {
            sqlx::query(
                "INSERT INTO user_credentials (user_id, password_hash, created_at, updated_at)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(cred.user_id.to_string())
            .bind(&cred.password_hash)
            .bind(fmt_dt(cred.created_at))
            .bind(fmt_dt(cred.updated_at))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;
        }

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: UserId) -> Result<Option<User>, DomainError> {
        let row = sqlx::query_as::<_, UserRow>(
            "SELECT id, org_id, email, username, display_name, email_verified, active, failed_login_attempts, locked_until, created_at, updated_at
             FROM users WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_email(
        &self,
        org_id: OrgId,
        email: &str,
    ) -> Result<Option<User>, DomainError> {
        let row = sqlx::query_as::<_, UserRow>(
            "SELECT id, org_id, email, username, display_name, email_verified, active, failed_login_attempts, locked_until, created_at, updated_at
             FROM users WHERE org_id = ? AND email = ?",
        )
        .bind(org_id.to_string())
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_username(
        &self,
        org_id: OrgId,
        username: &str,
    ) -> Result<Option<User>, DomainError> {
        let row = sqlx::query_as::<_, UserRow>(
            "SELECT id, org_id, email, username, display_name, email_verified, active, failed_login_attempts, locked_until, created_at, updated_at
             FROM users WHERE org_id = ? AND username = ?",
        )
        .bind(org_id.to_string())
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<User>, DomainError> {
        let rows = sqlx::query_as::<_, UserRow>(
            "SELECT id, org_id, email, username, display_name, email_verified, active, failed_login_attempts, locked_until, created_at, updated_at
             FROM users WHERE org_id = ? ORDER BY created_at DESC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn update(&self, user: &User) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE users SET email = ?, username = ?, display_name = ?, email_verified = ?, active = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&user.email)
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(if user.email_verified { 1_i64 } else { 0_i64 })
        .bind(if user.active { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(user.updated_at))
        .bind(user.id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("user '{}' not found", user.id)));
        }
        Ok(())
    }

    async fn delete(&self, id: UserId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_credential(&self, user_id: UserId) -> Result<Option<UserCredential>, DomainError> {
        let row = sqlx::query_as::<_, CredentialRow>(
            "SELECT user_id, password_hash, created_at, updated_at FROM user_credentials WHERE user_id = ?",
        )
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn upsert_credential(&self, credential: &UserCredential) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO user_credentials (user_id, password_hash, created_at, updated_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at",
        )
        .bind(credential.user_id.to_string())
        .bind(&credential.password_hash)
        .bind(fmt_dt(credential.created_at))
        .bind(fmt_dt(credential.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn set_lockout_state(
        &self,
        user_id: UserId,
        failed_attempts: i32,
        locked_until: Option<DateTime<Utc>>,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?",
        )
        .bind(failed_attempts as i64)
        .bind(locked_until.map(fmt_dt))
        .bind(fmt_dt(Utc::now()))
        .bind(user_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }
}

#[derive(FromRow)]
struct RoleRow {
    id: String,
    org_id: String,
    project_id: String,
    name: String,
    description: Option<String>,
    created_at: String,
}

impl TryFrom<RoleRow> for Role {
    type Error = DomainError;

    fn try_from(r: RoleRow) -> Result<Self, Self::Error> {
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
impl RoleRepository for SqliteStorage {
    async fn create(&self, role: &Role) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO roles (id, org_id, project_id, name, description, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(role.id.to_string())
        .bind(role.org_id.to_string())
        .bind(role.project_id.to_string())
        .bind(&role.name)
        .bind(&role.description)
        .bind(fmt_dt(role.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: RoleId) -> Result<Option<Role>, DomainError> {
        let row = sqlx::query_as::<_, RoleRow>(
            "SELECT id, org_id, project_id, name, description, created_at FROM roles WHERE id = ?",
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
    ) -> Result<Option<Role>, DomainError> {
        let row = sqlx::query_as::<_, RoleRow>(
            "SELECT id, org_id, project_id, name, description, created_at FROM roles WHERE project_id = ? AND name = ?",
        )
        .bind(project_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<Role>, DomainError> {
        let rows = sqlx::query_as::<_, RoleRow>(
            "SELECT id, org_id, project_id, name, description, created_at FROM roles WHERE project_id = ? ORDER BY name ASC",
        )
        .bind(project_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn update_description(
        &self,
        id: RoleId,
        description: Option<&str>,
    ) -> Result<(), DomainError> {
        let res = sqlx::query("UPDATE roles SET description = ? WHERE id = ?")
            .bind(description)
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("role '{id}' not found")));
        }
        Ok(())
    }

    async fn delete(&self, id: RoleId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM roles WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn assign_user(&self, user_role: &UserRole) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_at) VALUES (?, ?, ?)",
        )
        .bind(user_role.user_id.to_string())
        .bind(user_role.role_id.to_string())
        .bind(fmt_dt(user_role.assigned_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke_user(&self, user_id: UserId, role_id: RoleId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM user_roles WHERE user_id = ? AND role_id = ?")
            .bind(user_id.to_string())
            .bind(role_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_user_roles(
        &self,
        user_id: UserId,
        project_id: Option<ProjectId>,
    ) -> Result<Vec<Role>, DomainError> {
        let rows = if let Some(pid) = project_id {
            sqlx::query_as::<_, RoleRow>(
                "SELECT r.id, r.org_id, r.project_id, r.name, r.description, r.created_at
                 FROM roles r
                 INNER JOIN user_roles ur ON ur.role_id = r.id
                 WHERE ur.user_id = ? AND r.project_id = ?
                 ORDER BY r.name ASC",
            )
            .bind(user_id.to_string())
            .bind(pid.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        } else {
            sqlx::query_as::<_, RoleRow>(
                "SELECT r.id, r.org_id, r.project_id, r.name, r.description, r.created_at
                 FROM roles r
                 INNER JOIN user_roles ur ON ur.role_id = r.id
                 WHERE ur.user_id = ?
                 ORDER BY r.name ASC",
            )
            .bind(user_id.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        };
        rows.into_iter().map(TryInto::try_into).collect()
    }
}

#[derive(FromRow)]
struct ClientRow {
    id: String,
    org_id: String,
    project_id: String,
    client_id: String,
    client_secret_hash: Option<String>,
    name: String,
    client_type: String,
    redirect_uris: String,
    allowed_scopes: String,
    grant_types: String,
    public_key_pem: Option<String>,
    post_logout_redirect_uris: String,
    backchannel_logout_uri: Option<String>,
    is_agent: i64,
    agent_suspended: i64,
    agent_max_ttl_secs: Option<i64>,
    agent_allowed_resources: String,
    created_at: String,
    updated_at: String,
}

impl TryFrom<ClientRow> for OAuthClient {
    type Error = DomainError;

    fn try_from(r: ClientRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            project_id: parse_id(&r.project_id)?,
            client_id: r.client_id,
            client_secret_hash: r.client_secret_hash,
            name: r.name,
            client_type: ClientType::from_str(&r.client_type)?,
            redirect_uris: serde_json::from_str(&r.redirect_uris)
                .map_err(|e| DomainError::Storage(format!("invalid redirect_uris json: {e}")))?,
            allowed_scopes: serde_json::from_str(&r.allowed_scopes)
                .map_err(|e| DomainError::Storage(format!("invalid allowed_scopes json: {e}")))?,
            grant_types: serde_json::from_str(&r.grant_types)
                .map_err(|e| DomainError::Storage(format!("invalid grant_types json: {e}")))?,
            public_key_pem: r.public_key_pem,
            post_logout_redirect_uris: serde_json::from_str(&r.post_logout_redirect_uris)
                .map_err(|e| {
                    DomainError::Storage(format!("invalid post_logout_redirect_uris json: {e}"))
                })?,
            backchannel_logout_uri: r.backchannel_logout_uri,
            is_agent: r.is_agent != 0,
            agent_suspended: r.agent_suspended != 0,
            agent_max_ttl_secs: r.agent_max_ttl_secs,
            agent_allowed_resources: serde_json::from_str(&r.agent_allowed_resources)
                .map_err(|e| {
                    DomainError::Storage(format!("invalid agent_allowed_resources json: {e}"))
                })?,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl ClientRepository for SqliteStorage {
    async fn create(&self, client: &OAuthClient) -> Result<(), DomainError> {
        let redirect_uris = serde_json::to_string(&client.redirect_uris)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let allowed_scopes = serde_json::to_string(&client.allowed_scopes)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let grant_types = serde_json::to_string(&client.grant_types)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let post_logout_redirect_uris = serde_json::to_string(&client.post_logout_redirect_uris)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let agent_allowed_resources = serde_json::to_string(&client.agent_allowed_resources)
            .map_err(|e| DomainError::Internal(e.to_string()))?;

        sqlx::query(
            "INSERT INTO oauth_clients
             (id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(client.id.to_string())
        .bind(client.org_id.to_string())
        .bind(client.project_id.to_string())
        .bind(&client.client_id)
        .bind(&client.client_secret_hash)
        .bind(&client.name)
        .bind(client.client_type.as_str())
        .bind(redirect_uris)
        .bind(allowed_scopes)
        .bind(grant_types)
        .bind(&client.public_key_pem)
        .bind(post_logout_redirect_uris)
        .bind(&client.backchannel_logout_uri)
        .bind(if client.is_agent { 1_i64 } else { 0_i64 })
        .bind(if client.agent_suspended { 1_i64 } else { 0_i64 })
        .bind(client.agent_max_ttl_secs)
        .bind(agent_allowed_resources)
        .bind(fmt_dt(client.created_at))
        .bind(fmt_dt(client.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: OAuthClientRecordId) -> Result<Option<OAuthClient>, DomainError> {
        let row = sqlx::query_as::<_, ClientRow>(
            "SELECT id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at
             FROM oauth_clients WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_client_id(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        let row = sqlx::query_as::<_, ClientRow>(
            "SELECT id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at
             FROM oauth_clients WHERE client_id = ?",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<OAuthClient>, DomainError> {
        let rows = sqlx::query_as::<_, ClientRow>(
            "SELECT id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at
             FROM oauth_clients WHERE project_id = ? ORDER BY created_at DESC",
        )
        .bind(project_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<OAuthClient>, DomainError> {
        let rows = sqlx::query_as::<_, ClientRow>(
            "SELECT id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at
             FROM oauth_clients WHERE org_id = ? ORDER BY created_at DESC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn update(&self, client: &OAuthClient) -> Result<(), DomainError> {
        let redirect_uris = serde_json::to_string(&client.redirect_uris)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let allowed_scopes = serde_json::to_string(&client.allowed_scopes)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let grant_types = serde_json::to_string(&client.grant_types)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let post_logout_redirect_uris = serde_json::to_string(&client.post_logout_redirect_uris)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let agent_allowed_resources = serde_json::to_string(&client.agent_allowed_resources)
            .map_err(|e| DomainError::Internal(e.to_string()))?;

        let res = sqlx::query(
            "UPDATE oauth_clients
             SET name = ?, client_secret_hash = ?, redirect_uris = ?, allowed_scopes = ?, grant_types = ?, public_key_pem = ?, post_logout_redirect_uris = ?, backchannel_logout_uri = ?, is_agent = ?, agent_suspended = ?, agent_max_ttl_secs = ?, agent_allowed_resources = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&client.name)
        .bind(&client.client_secret_hash)
        .bind(redirect_uris)
        .bind(allowed_scopes)
        .bind(grant_types)
        .bind(&client.public_key_pem)
        .bind(post_logout_redirect_uris)
        .bind(&client.backchannel_logout_uri)
        .bind(if client.is_agent { 1_i64 } else { 0_i64 })
        .bind(if client.agent_suspended { 1_i64 } else { 0_i64 })
        .bind(client.agent_max_ttl_secs)
        .bind(agent_allowed_resources)
        .bind(fmt_dt(client.updated_at))
        .bind(client.id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!(
                "oauth client '{}' not found",
                client.id
            )));
        }
        Ok(())
    }

    async fn delete(&self, id: OAuthClientRecordId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM oauth_clients WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct AuthCodeRow {
    code_hash: String,
    client_id: String,
    user_id: String,
    org_id: String,
    redirect_uri: String,
    scope: String,
    code_challenge: String,
    code_challenge_method: String,
    nonce: Option<String>,
    resource: Option<String>,
    auth_time: Option<String>,
    expires_at: String,
    used_at: Option<String>,
    created_at: String,
}

impl TryFrom<AuthCodeRow> for AuthorizationCode {
    type Error = DomainError;

    fn try_from(r: AuthCodeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            code_hash: r.code_hash,
            client_id: r.client_id,
            user_id: parse_id(&r.user_id)?,
            org_id: parse_id(&r.org_id)?,
            redirect_uri: r.redirect_uri,
            scope: r.scope,
            code_challenge: r.code_challenge,
            code_challenge_method: r.code_challenge_method,
            nonce: r.nonce,
            resource: r.resource,
            auth_time: r.auth_time.as_deref().map(parse_dt).transpose()?,
            expires_at: parse_dt(&r.expires_at)?,
            used_at: r.used_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl AuthCodeRepository for SqliteStorage {
    async fn create(&self, code: &AuthorizationCode) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO authorization_codes
             (code_hash, client_id, user_id, org_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, resource, auth_time, expires_at, used_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&code.code_hash)
        .bind(&code.client_id)
        .bind(code.user_id.to_string())
        .bind(code.org_id.to_string())
        .bind(&code.redirect_uri)
        .bind(&code.scope)
        .bind(&code.code_challenge)
        .bind(&code.code_challenge_method)
        .bind(&code.nonce)
        .bind(&code.resource)
        .bind(code.auth_time.map(fmt_dt))
        .bind(fmt_dt(code.expires_at))
        .bind(code.used_at.map(fmt_dt))
        .bind(fmt_dt(code.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_hash(&self, code_hash: &str) -> Result<Option<AuthorizationCode>, DomainError> {
        let row = sqlx::query_as::<_, AuthCodeRow>(
            "SELECT code_hash, client_id, user_id, org_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, resource, auth_time, expires_at, used_at, created_at
             FROM authorization_codes WHERE code_hash = ?",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn mark_used(
        &self,
        code_hash: &str,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE authorization_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
        )
        .bind(fmt_dt(used_at))
        .bind(code_hash)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct RefreshTokenRow {
    id: String,
    token_hash: String,
    family_id: String,
    client_id: String,
    user_id: String,
    org_id: String,
    scope: String,
    expires_at: String,
    revoked_at: Option<String>,
    replaced_by_id: Option<String>,
    created_at: String,
}

impl TryFrom<RefreshTokenRow> for RefreshToken {
    type Error = DomainError;

    fn try_from(r: RefreshTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            token_hash: r.token_hash,
            family_id: parse_id(&r.family_id)?,
            client_id: r.client_id,
            user_id: parse_id(&r.user_id)?,
            org_id: parse_id(&r.org_id)?,
            scope: r.scope,
            expires_at: parse_dt(&r.expires_at)?,
            revoked_at: r.revoked_at.as_deref().map(parse_dt).transpose()?,
            replaced_by_id: r
                .replaced_by_id
                .as_deref()
                .map(parse_id)
                .transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl RefreshTokenRepository for SqliteStorage {
    async fn create(&self, token: &RefreshToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO refresh_tokens
             (id, token_hash, family_id, client_id, user_id, org_id, scope, expires_at, revoked_at, replaced_by_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(token.id.to_string())
        .bind(&token.token_hash)
        .bind(token.family_id.to_string())
        .bind(&token.client_id)
        .bind(token.user_id.to_string())
        .bind(token.org_id.to_string())
        .bind(&token.scope)
        .bind(fmt_dt(token.expires_at))
        .bind(token.revoked_at.map(fmt_dt))
        .bind(token.replaced_by_id.map(|id| id.to_string()))
        .bind(fmt_dt(token.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_hash(&self, token_hash: &str) -> Result<Option<RefreshToken>, DomainError> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            "SELECT id, token_hash, family_id, client_id, user_id, org_id, scope, expires_at, revoked_at, replaced_by_id, created_at
             FROM refresh_tokens WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn rotate(
        &self,
        old_id: RefreshTokenId,
        new_token: &RefreshToken,
        rotated_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_error)?;

        let updated = sqlx::query(
            "UPDATE refresh_tokens
             SET revoked_at = ?, replaced_by_id = ?
             WHERE id = ? AND revoked_at IS NULL AND replaced_by_id IS NULL",
        )
        .bind(fmt_dt(rotated_at))
        .bind(new_token.id.to_string())
        .bind(old_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if updated.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlx_error)?;
            return Ok(false);
        }

        sqlx::query(
            "INSERT INTO refresh_tokens
             (id, token_hash, family_id, client_id, user_id, org_id, scope, expires_at, revoked_at, replaced_by_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_token.id.to_string())
        .bind(&new_token.token_hash)
        .bind(new_token.family_id.to_string())
        .bind(&new_token.client_id)
        .bind(new_token.user_id.to_string())
        .bind(new_token.org_id.to_string())
        .bind(&new_token.scope)
        .bind(fmt_dt(new_token.expires_at))
        .bind(new_token.revoked_at.map(fmt_dt))
        .bind(new_token.replaced_by_id.map(|id| id.to_string()))
        .bind(fmt_dt(new_token.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(true)
    }

    async fn revoke_by_id(
        &self,
        id: RefreshTokenId,
        revoked_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_family(
        &self,
        family_id: TokenFamilyId,
        revoked_at: DateTime<Utc>,
    ) -> Result<u64, DomainError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(family_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}

#[derive(FromRow)]
struct SessionRow {
    id: String,
    token_hash: String,
    user_id: String,
    org_id: String,
    csrf_token: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    expires_at: String,
    revoked_at: Option<String>,
    created_at: String,
}

impl TryFrom<SessionRow> for Session {
    type Error = DomainError;

    fn try_from(r: SessionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            token_hash: r.token_hash,
            user_id: parse_id(&r.user_id)?,
            org_id: parse_id(&r.org_id)?,
            csrf_token: r.csrf_token,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            expires_at: parse_dt(&r.expires_at)?,
            revoked_at: r.revoked_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl SessionRepository for SqliteStorage {
    async fn create(&self, session: &Session) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO sessions
             (id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(session.id.to_string())
        .bind(&session.token_hash)
        .bind(session.user_id.to_string())
        .bind(session.org_id.to_string())
        .bind(&session.csrf_token)
        .bind(&session.ip_address)
        .bind(&session.user_agent)
        .bind(fmt_dt(session.expires_at))
        .bind(session.revoked_at.map(fmt_dt))
        .bind(fmt_dt(session.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: SessionId) -> Result<Option<Session>, DomainError> {
        let row = sqlx::query_as::<_, SessionRow>(
            "SELECT id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at
             FROM sessions WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, DomainError> {
        let row = sqlx::query_as::<_, SessionRow>(
            "SELECT id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at
             FROM sessions WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_active_by_user(
        &self,
        user_id: UserId,
        now: DateTime<Utc>,
    ) -> Result<Vec<Session>, DomainError> {
        let rows = sqlx::query_as::<_, SessionRow>(
            "SELECT id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at
             FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
             ORDER BY created_at DESC",
        )
        .bind(user_id.to_string())
        .bind(fmt_dt(now))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn revoke(&self, id: SessionId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_all_for_user(
        &self,
        user_id: UserId,
        revoked_at: DateTime<Utc>,
    ) -> Result<u64, DomainError> {
        let res = sqlx::query(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(user_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}

#[derive(FromRow)]
struct SigningKeyRow {
    kid: String,
    algorithm: String,
    public_jwk: String,
    private_key_pem: String,
    active: i64,
    created_at: String,
    retired_at: Option<String>,
}

impl TryFrom<SigningKeyRow> for SigningKeyRecord {
    type Error = DomainError;

    fn try_from(r: SigningKeyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            kid: r.kid,
            algorithm: SigningAlgorithm::from_str(&r.algorithm)?,
            public_jwk: serde_json::from_str(&r.public_jwk)
                .map_err(|e| DomainError::Storage(format!("invalid public_jwk json: {e}")))?,
            private_key_pem: r.private_key_pem,
            active: r.active != 0,
            created_at: parse_dt(&r.created_at)?,
            retired_at: r.retired_at.as_deref().map(parse_dt).transpose()?,
        })
    }
}

#[async_trait]
impl SigningKeyRepository for SqliteStorage {
    async fn create(&self, key: &SigningKeyRecord) -> Result<(), DomainError> {
        let jwk = serde_json::to_string(&key.public_jwk)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO signing_keys (kid, algorithm, public_jwk, private_key_pem, active, created_at, retired_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&key.kid)
        .bind(key.algorithm.as_str())
        .bind(jwk)
        .bind(&key.private_key_pem)
        .bind(if key.active { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(key.created_at))
        .bind(key.retired_at.map(fmt_dt))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_active(&self) -> Result<Option<SigningKeyRecord>, DomainError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            "SELECT kid, algorithm, public_jwk, private_key_pem, active, created_at, retired_at
             FROM signing_keys WHERE active = 1 ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_all(&self) -> Result<Vec<SigningKeyRecord>, DomainError> {
        let rows = sqlx::query_as::<_, SigningKeyRow>(
            "SELECT kid, algorithm, public_jwk, private_key_pem, active, created_at, retired_at
             FROM signing_keys ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn retire_all_active(&self, retired_at: DateTime<Utc>) -> Result<u64, DomainError> {
        let res = sqlx::query(
            "UPDATE signing_keys SET active = 0, retired_at = ? WHERE active = 1",
        )
        .bind(fmt_dt(retired_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}

#[derive(FromRow)]
struct AuditLogRow {
    id: String,
    org_id: Option<String>,
    actor_id: Option<String>,
    event_type: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    metadata: String,
    created_at: String,
}

impl TryFrom<AuditLogRow> for AuditLogEntry {
    type Error = DomainError;

    fn try_from(r: AuditLogRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id::<AuditLogId>(&r.id)?,
            org_id: r.org_id.as_deref().map(parse_id::<OrgId>).transpose()?,
            actor_id: r.actor_id,
            event_type: r.event_type,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            metadata: serde_json::from_str(&r.metadata)
                .map_err(|e| DomainError::Storage(format!("invalid audit metadata json: {e}")))?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl AuditLogRepository for SqliteStorage {
    async fn insert(&self, entry: &AuditLogEntry) -> Result<(), DomainError> {
        let meta = serde_json::to_string(&entry.metadata)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO audit_logs (id, org_id, actor_id, event_type, ip_address, user_agent, metadata, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(entry.id.to_string())
        .bind(entry.org_id.map(|id| id.to_string()))
        .bind(&entry.actor_id)
        .bind(&entry.event_type)
        .bind(&entry.ip_address)
        .bind(&entry.user_agent)
        .bind(meta)
        .bind(fmt_dt(entry.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list(
        &self,
        org_id: Option<OrgId>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let rows = if let Some(oid) = org_id {
            sqlx::query_as::<_, AuditLogRow>(
                "SELECT id, org_id, actor_id, event_type, ip_address, user_agent, metadata, created_at
                 FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
            )
            .bind(oid.to_string())
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        } else {
            sqlx::query_as::<_, AuditLogRow>(
                "SELECT id, org_id, actor_id, event_type, ip_address, user_agent, metadata, created_at
                 FROM audit_logs ORDER BY created_at DESC LIMIT ? OFFSET ?",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        };
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn query(&self, filter: &AuditLogFilter) -> Result<AuditLogPage, DomainError> {
        let limit = filter.limit.clamp(1, 200);
        let offset = filter.offset.max(0);

        let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM audit_logs WHERE 1=1");
        apply_sqlite_audit_filters(&mut count_qb, filter);
        let total: i64 = count_qb
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_error)?;

        let mut list_qb = QueryBuilder::<Sqlite>::new(
            "SELECT id, org_id, actor_id, event_type, ip_address, user_agent, metadata, created_at FROM audit_logs WHERE 1=1",
        );
        apply_sqlite_audit_filters(&mut list_qb, filter);
        list_qb
            .push(" ORDER BY created_at DESC LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);

        let rows = list_qb
            .build_query_as::<AuditLogRow>()
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?;

        let items = rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(AuditLogPage {
            items,
            total,
            limit,
            offset,
        })
    }
}

fn apply_sqlite_audit_filters(qb: &mut QueryBuilder<'_, Sqlite>, filter: &AuditLogFilter) {
    if let Some(org_id) = filter.org_id {
        qb.push(" AND org_id = ").push_bind(org_id.to_string());
    }
    if let Some(event_type) = &filter.event_type {
        qb.push(" AND event_type = ").push_bind(event_type.clone());
    }
    if let Some(actor_id) = &filter.actor_id {
        qb.push(" AND actor_id = ").push_bind(actor_id.clone());
    }
    if let Some(since) = filter.since {
        qb.push(" AND created_at >= ").push_bind(fmt_dt(since));
    }
    if let Some(until) = filter.until {
        qb.push(" AND created_at <= ").push_bind(fmt_dt(until));
    }
}

#[derive(FromRow)]
struct PasskeyRow {
    id: String,
    user_id: String,
    org_id: String,
    credential_id: String,
    name: Option<String>,
    passkey_json: String,
    created_at: String,
    last_used_at: Option<String>,
}

impl TryFrom<PasskeyRow> for UserPasskey {
    type Error = DomainError;

    fn try_from(r: PasskeyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            user_id: parse_id(&r.user_id)?,
            org_id: parse_id(&r.org_id)?,
            credential_id: r.credential_id,
            name: r.name,
            passkey_json: serde_json::from_str(&r.passkey_json)
                .map_err(|e| DomainError::Storage(format!("invalid passkey_json: {e}")))?,
            created_at: parse_dt(&r.created_at)?,
            last_used_at: r.last_used_at.as_deref().map(parse_dt).transpose()?,
        })
    }
}

#[derive(FromRow)]
struct WebAuthnChallengeRow {
    id: String,
    org_id: String,
    user_id: Option<String>,
    flow_type: String,
    state_json: String,
    expires_at: String,
    used_at: Option<String>,
    created_at: String,
}

impl TryFrom<WebAuthnChallengeRow> for WebAuthnChallenge {
    type Error = DomainError;

    fn try_from(r: WebAuthnChallengeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            user_id: r.user_id.as_deref().map(parse_id).transpose()?,
            flow_type: WebAuthnFlowType::from_str(&r.flow_type)?,
            state_json: serde_json::from_str(&r.state_json)
                .map_err(|e| DomainError::Storage(format!("invalid state_json: {e}")))?,
            expires_at: parse_dt(&r.expires_at)?,
            used_at: r.used_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl PasskeyRepository for SqliteStorage {
    async fn create_passkey(&self, passkey: &UserPasskey) -> Result<(), DomainError> {
        let json_str = serde_json::to_string(&passkey.passkey_json)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO user_passkeys (id, user_id, org_id, credential_id, name, passkey_json, created_at, last_used_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(passkey.id.to_string())
        .bind(passkey.user_id.to_string())
        .bind(passkey.org_id.to_string())
        .bind(&passkey.credential_id)
        .bind(&passkey.name)
        .bind(json_str)
        .bind(fmt_dt(passkey.created_at))
        .bind(passkey.last_used_at.map(fmt_dt))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list_user_passkeys(&self, user_id: UserId) -> Result<Vec<UserPasskey>, DomainError> {
        let rows = sqlx::query_as::<_, PasskeyRow>(
            "SELECT id, user_id, org_id, credential_id, name, passkey_json, created_at, last_used_at
             FROM user_passkeys WHERE user_id = ? ORDER BY created_at DESC",
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn update_passkey_state(
        &self,
        id: PasskeyRecordId,
        passkey_json: &serde_json::Value,
        last_used_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        let json_str = serde_json::to_string(passkey_json)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query("UPDATE user_passkeys SET passkey_json = ?, last_used_at = ? WHERE id = ?")
            .bind(json_str)
            .bind(fmt_dt(last_used_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn delete_passkey(
        &self,
        id: PasskeyRecordId,
        user_id: UserId,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM user_passkeys WHERE id = ? AND user_id = ?")
            .bind(id.to_string())
            .bind(user_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_challenge(&self, challenge: &WebAuthnChallenge) -> Result<(), DomainError> {
        let state_str = serde_json::to_string(&challenge.state_json)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO webauthn_challenges (id, org_id, user_id, flow_type, state_json, expires_at, used_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(challenge.id.to_string())
        .bind(challenge.org_id.to_string())
        .bind(challenge.user_id.map(|id| id.to_string()))
        .bind(challenge.flow_type.as_str())
        .bind(state_str)
        .bind(fmt_dt(challenge.expires_at))
        .bind(challenge.used_at.map(fmt_dt))
        .bind(fmt_dt(challenge.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_challenge(
        &self,
        id: WebAuthnChallengeId,
    ) -> Result<Option<WebAuthnChallenge>, DomainError> {
        let row = sqlx::query_as::<_, WebAuthnChallengeRow>(
            "SELECT id, org_id, user_id, flow_type, state_json, expires_at, used_at, created_at
             FROM webauthn_challenges WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn mark_challenge_used(
        &self,
        id: WebAuthnChallengeId,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL",
        )
        .bind(fmt_dt(used_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct TotpRow {
    user_id: String,
    org_id: String,
    secret_base32: String,
    enabled: i64,
    created_at: String,
    verified_at: Option<String>,
}

impl TryFrom<TotpRow> for UserTotp {
    type Error = DomainError;

    fn try_from(r: TotpRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: parse_id(&r.user_id)?,
            org_id: parse_id(&r.org_id)?,
            secret_base32: r.secret_base32,
            enabled: r.enabled != 0,
            created_at: parse_dt(&r.created_at)?,
            verified_at: r.verified_at.as_deref().map(parse_dt).transpose()?,
        })
    }
}

#[derive(FromRow)]
struct BackupCodeRow {
    id: String,
    user_id: String,
    code_hash: String,
    used_at: Option<String>,
    created_at: String,
}

impl TryFrom<BackupCodeRow> for UserBackupCode {
    type Error = DomainError;

    fn try_from(r: BackupCodeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            user_id: parse_id(&r.user_id)?,
            code_hash: r.code_hash,
            used_at: r.used_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl TotpRepository for SqliteStorage {
    async fn upsert_totp_and_replace_backup_codes(
        &self,
        totp: &UserTotp,
        backup_codes: &[UserBackupCode],
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_error)?;

        sqlx::query(
            "INSERT INTO user_totp (user_id, org_id, secret_base32, enabled, created_at, verified_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET secret_base32 = excluded.secret_base32, enabled = excluded.enabled, created_at = excluded.created_at, verified_at = excluded.verified_at",
        )
        .bind(totp.user_id.to_string())
        .bind(totp.org_id.to_string())
        .bind(&totp.secret_base32)
        .bind(if totp.enabled { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(totp.created_at))
        .bind(totp.verified_at.map(fmt_dt))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        sqlx::query("DELETE FROM user_backup_codes WHERE user_id = ?")
            .bind(totp.user_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        for code in backup_codes {
            sqlx::query(
                "INSERT INTO user_backup_codes (id, user_id, code_hash, used_at, created_at)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(code.id.to_string())
            .bind(code.user_id.to_string())
            .bind(&code.code_hash)
            .bind(code.used_at.map(fmt_dt))
            .bind(fmt_dt(code.created_at))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;
        }

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_totp(&self, user_id: UserId) -> Result<Option<UserTotp>, DomainError> {
        let row = sqlx::query_as::<_, TotpRow>(
            "SELECT user_id, org_id, secret_base32, enabled, created_at, verified_at
             FROM user_totp WHERE user_id = ?",
        )
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn enable_totp(
        &self,
        user_id: UserId,
        verified_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE user_totp SET enabled = 1, verified_at = ? WHERE user_id = ?",
        )
        .bind(fmt_dt(verified_at))
        .bind(user_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_unused_backup_codes(
        &self,
        user_id: UserId,
    ) -> Result<Vec<UserBackupCode>, DomainError> {
        let rows = sqlx::query_as::<_, BackupCodeRow>(
            "SELECT id, user_id, code_hash, used_at, created_at
             FROM user_backup_codes WHERE user_id = ? AND used_at IS NULL ORDER BY created_at ASC",
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn mark_backup_code_used(
        &self,
        id: BackupCodeId,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE user_backup_codes SET used_at = ? WHERE id = ? AND used_at IS NULL",
        )
        .bind(fmt_dt(used_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct WasmHookRow {
    id: String,
    org_id: String,
    name: String,
    hook_type: String,
    wasm_bytes: Vec<u8>,
    enabled: i64,
    fuel_limit: i64,
    timeout_ms: i64,
    created_at: String,
    updated_at: String,
}

impl TryFrom<WasmHookRow> for WasmHook {
    type Error = DomainError;

    fn try_from(r: WasmHookRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            hook_type: HookType::from_str(&r.hook_type)?,
            wasm_bytes: r.wasm_bytes,
            enabled: r.enabled != 0,
            fuel_limit: r.fuel_limit.max(1) as u64,
            timeout_ms: r.timeout_ms.clamp(1, 5_000) as u32,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl WasmHookRepository for SqliteStorage {
    async fn create(&self, hook: &WasmHook) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO wasm_hooks (id, org_id, name, hook_type, wasm_bytes, enabled, fuel_limit, timeout_ms, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(hook.id.to_string())
        .bind(hook.org_id.to_string())
        .bind(&hook.name)
        .bind(hook.hook_type.as_str())
        .bind(&hook.wasm_bytes)
        .bind(if hook.enabled { 1_i64 } else { 0_i64 })
        .bind(hook.fuel_limit as i64)
        .bind(hook.timeout_ms as i64)
        .bind(fmt_dt(hook.created_at))
        .bind(fmt_dt(hook.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: WasmHookId) -> Result<Option<WasmHook>, DomainError> {
        let row = sqlx::query_as::<_, WasmHookRow>(
            "SELECT id, org_id, name, hook_type, wasm_bytes, enabled, fuel_limit, timeout_ms, created_at, updated_at
             FROM wasm_hooks WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<WasmHook>, DomainError> {
        let rows = sqlx::query_as::<_, WasmHookRow>(
            "SELECT id, org_id, name, hook_type, wasm_bytes, enabled, fuel_limit, timeout_ms, created_at, updated_at
             FROM wasm_hooks WHERE org_id = ? ORDER BY created_at ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_enabled_by_org_and_type(
        &self,
        org_id: OrgId,
        hook_type: HookType,
    ) -> Result<Vec<WasmHook>, DomainError> {
        let rows = sqlx::query_as::<_, WasmHookRow>(
            "SELECT id, org_id, name, hook_type, wasm_bytes, enabled, fuel_limit, timeout_ms, created_at, updated_at
             FROM wasm_hooks WHERE org_id = ? AND hook_type = ? AND enabled = 1 ORDER BY created_at ASC",
        )
        .bind(org_id.to_string())
        .bind(hook_type.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete(&self, id: WasmHookId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM wasm_hooks WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct AuthFlowRow {
    id: String,
    org_id: String,
    user_id: Option<String>,
    current_step: String,
    oauth_params_json: Option<String>,
    state_json: String,
    expires_at: String,
    completed_at: Option<String>,
    created_at: String,
    updated_at: String,
}

impl TryFrom<AuthFlowRow> for AuthFlowRecord {
    type Error = DomainError;

    fn try_from(r: AuthFlowRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            user_id: r.user_id.as_deref().map(parse_id).transpose()?,
            current_step: FlowStep::from_str(&r.current_step)?,
            oauth_params_json: r
                .oauth_params_json
                .as_deref()
                .map(|s| {
                    serde_json::from_str(s)
                        .map_err(|e| DomainError::Storage(format!("invalid oauth_params_json: {e}")))
                })
                .transpose()?,
            state_json: serde_json::from_str(&r.state_json)
                .map_err(|e| DomainError::Storage(format!("invalid flow state_json: {e}")))?,
            expires_at: parse_dt(&r.expires_at)?,
            completed_at: r.completed_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl AuthFlowRepository for SqliteStorage {
    async fn create(&self, flow: &AuthFlowRecord) -> Result<(), DomainError> {
        let oauth_str = flow
            .oauth_params_json
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let state_str = serde_json::to_string(&flow.state_json)
            .map_err(|e| DomainError::Internal(e.to_string()))?;

        sqlx::query(
            "INSERT INTO auth_flows (id, org_id, user_id, current_step, oauth_params_json, state_json, expires_at, completed_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(flow.id.to_string())
        .bind(flow.org_id.to_string())
        .bind(flow.user_id.map(|id| id.to_string()))
        .bind(flow.current_step.as_str())
        .bind(oauth_str)
        .bind(state_str)
        .bind(fmt_dt(flow.expires_at))
        .bind(flow.completed_at.map(fmt_dt))
        .bind(fmt_dt(flow.created_at))
        .bind(fmt_dt(flow.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: FlowId) -> Result<Option<AuthFlowRecord>, DomainError> {
        let row = sqlx::query_as::<_, AuthFlowRow>(
            "SELECT id, org_id, user_id, current_step, oauth_params_json, state_json, expires_at, completed_at, created_at, updated_at
             FROM auth_flows WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn update(&self, flow: &AuthFlowRecord) -> Result<(), DomainError> {
        let oauth_str = flow
            .oauth_params_json
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        let state_str = serde_json::to_string(&flow.state_json)
            .map_err(|e| DomainError::Internal(e.to_string()))?;

        let res = sqlx::query(
            "UPDATE auth_flows
             SET user_id = ?, current_step = ?, oauth_params_json = ?, state_json = ?, completed_at = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(flow.user_id.map(|id| id.to_string()))
        .bind(flow.current_step.as_str())
        .bind(oauth_str)
        .bind(state_str)
        .bind(flow.completed_at.map(fmt_dt))
        .bind(fmt_dt(flow.updated_at))
        .bind(flow.id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("flow '{}' not found", flow.id)));
        }
        Ok(())
    }
}

#[async_trait]
impl HealthRepository for SqliteStorage {
    #[tracing::instrument(name = "db.sqlite.ping", skip(self))]
    async fn ping(&self) -> Result<(), DomainError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }
}
