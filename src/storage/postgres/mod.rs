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
use sqlx::postgres::PgPoolOptions;
use sqlx::{FromRow, PgPool, Postgres, QueryBuilder};
use std::str::FromStr;
use uuid::Uuid;

mod phase5;
mod phase6;
mod phase7;
mod phase8;
mod phase9;

static POSTGRES_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");

#[derive(Clone)]
pub struct PostgresStorage {
    pool: PgPool,
}

impl PostgresStorage {
    pub async fn connect_and_migrate(database_url: &str) -> Result<Self> {
        Self::connect_and_migrate_with_max_connections(database_url, 16).await
    }

    pub async fn connect_and_migrate_with_max_connections(
        database_url: &str,
        max_connections: u32,
    ) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections.clamp(1, 256))
            .connect(database_url)
            .await
            .context("failed to connect to PostgreSQL database")?;

        POSTGRES_MIGRATOR
            .run(&pool)
            .await
            .context("failed to run PostgreSQL migrations")?;

        Ok(Self { pool })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

#[derive(FromRow)]
struct OrgRow {
    id: Uuid,
    name: String,
    slug: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<OrgRow> for Organization {
    fn from(r: OrgRow) -> Self {
        Self {
            id: OrgId::from_uuid(r.id),
            name: r.name,
            slug: r.slug,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[async_trait]
impl OrgRepository for PostgresStorage {
    async fn create(&self, org: &Organization) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(org.id.as_uuid())
        .bind(&org.name)
        .bind(&org.slug)
        .bind(org.created_at)
        .bind(org.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: OrgId) -> Result<Option<Organization>, DomainError> {
        let row = sqlx::query_as::<_, OrgRow>(
            "SELECT id, name, slug, created_at, updated_at FROM organizations WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_slug(&self, slug: &str) -> Result<Option<Organization>, DomainError> {
        let row = sqlx::query_as::<_, OrgRow>(
            "SELECT id, name, slug, created_at, updated_at FROM organizations WHERE slug = $1",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list(&self) -> Result<Vec<Organization>, DomainError> {
        let rows = sqlx::query_as::<_, OrgRow>(
            "SELECT id, name, slug, created_at, updated_at FROM organizations ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn update(&self, org: &Organization) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE organizations SET name = $1, slug = $2, updated_at = $3 WHERE id = $4",
        )
        .bind(&org.name)
        .bind(&org.slug)
        .bind(org.updated_at)
        .bind(org.id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("organization '{}' not found", org.id)));
        }
        Ok(())
    }

    async fn delete(&self, id: OrgId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct ProjectRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    slug: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<ProjectRow> for Project {
    fn from(r: ProjectRow) -> Self {
        Self {
            id: ProjectId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            slug: r.slug,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[async_trait]
impl ProjectRepository for PostgresStorage {
    async fn create(&self, project: &Project) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO projects (id, org_id, name, slug, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(project.id.as_uuid())
        .bind(project.org_id.as_uuid())
        .bind(&project.name)
        .bind(&project.slug)
        .bind(project.created_at)
        .bind(project.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: ProjectId) -> Result<Option<Project>, DomainError> {
        let row = sqlx::query_as::<_, ProjectRow>(
            "SELECT id, org_id, name, slug, created_at, updated_at FROM projects WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_slug(&self, org_id: OrgId, slug: &str) -> Result<Option<Project>, DomainError> {
        let row = sqlx::query_as::<_, ProjectRow>(
            "SELECT id, org_id, name, slug, created_at, updated_at FROM projects WHERE org_id = $1 AND slug = $2",
        )
        .bind(org_id.as_uuid())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<Project>, DomainError> {
        let rows = sqlx::query_as::<_, ProjectRow>(
            "SELECT id, org_id, name, slug, created_at, updated_at FROM projects WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn update(&self, project: &Project) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE projects SET name = $1, slug = $2, updated_at = $3 WHERE id = $4",
        )
        .bind(&project.name)
        .bind(&project.slug)
        .bind(project.updated_at)
        .bind(project.id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("project '{}' not found", project.id)));
        }
        Ok(())
    }

    async fn delete(&self, id: ProjectId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct UserRow {
    id: Uuid,
    org_id: Uuid,
    email: String,
    username: String,
    display_name: Option<String>,
    email_verified: bool,
    active: bool,
    failed_login_attempts: i32,
    locked_until: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<UserRow> for User {
    fn from(r: UserRow) -> Self {
        Self {
            id: UserId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            email: r.email,
            username: r.username,
            display_name: r.display_name,
            email_verified: r.email_verified,
            active: r.active,
            failed_login_attempts: r.failed_login_attempts,
            locked_until: r.locked_until,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(FromRow)]
struct CredentialRow {
    user_id: Uuid,
    password_hash: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<CredentialRow> for UserCredential {
    fn from(r: CredentialRow) -> Self {
        Self {
            user_id: UserId::from_uuid(r.user_id),
            password_hash: r.password_hash,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[async_trait]
impl UserRepository for PostgresStorage {
    async fn create_with_credential(
        &self,
        user: &User,
        credential: Option<&UserCredential>,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_error)?;

        sqlx::query(
            "INSERT INTO users (id, org_id, email, username, display_name, email_verified, active, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(user.id.as_uuid())
        .bind(user.org_id.as_uuid())
        .bind(&user.email)
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(user.email_verified)
        .bind(user.active)
        .bind(user.created_at)
        .bind(user.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if let Some(cred) = credential {
            sqlx::query(
                "INSERT INTO user_credentials (user_id, password_hash, created_at, updated_at)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(cred.user_id.as_uuid())
            .bind(&cred.password_hash)
            .bind(cred.created_at)
            .bind(cred.updated_at)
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
             FROM users WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_email(
        &self,
        org_id: OrgId,
        email: &str,
    ) -> Result<Option<User>, DomainError> {
        let row = sqlx::query_as::<_, UserRow>(
            "SELECT id, org_id, email, username, display_name, email_verified, active, failed_login_attempts, locked_until, created_at, updated_at
             FROM users WHERE org_id = $1 AND email = $2",
        )
        .bind(org_id.as_uuid())
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_username(
        &self,
        org_id: OrgId,
        username: &str,
    ) -> Result<Option<User>, DomainError> {
        let row = sqlx::query_as::<_, UserRow>(
            "SELECT id, org_id, email, username, display_name, email_verified, active, failed_login_attempts, locked_until, created_at, updated_at
             FROM users WHERE org_id = $1 AND username = $2",
        )
        .bind(org_id.as_uuid())
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<User>, DomainError> {
        let rows = sqlx::query_as::<_, UserRow>(
            "SELECT id, org_id, email, username, display_name, email_verified, active, failed_login_attempts, locked_until, created_at, updated_at
             FROM users WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn update(&self, user: &User) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE users SET email = $1, username = $2, display_name = $3, email_verified = $4, active = $5, updated_at = $6 WHERE id = $7",
        )
        .bind(&user.email)
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(user.email_verified)
        .bind(user.active)
        .bind(user.updated_at)
        .bind(user.id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("user '{}' not found", user.id)));
        }
        Ok(())
    }

    async fn delete(&self, id: UserId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_credential(&self, user_id: UserId) -> Result<Option<UserCredential>, DomainError> {
        let row = sqlx::query_as::<_, CredentialRow>(
            "SELECT user_id, password_hash, created_at, updated_at FROM user_credentials WHERE user_id = $1",
        )
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn upsert_credential(&self, credential: &UserCredential) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO user_credentials (user_id, password_hash, created_at, updated_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = EXCLUDED.updated_at",
        )
        .bind(credential.user_id.as_uuid())
        .bind(&credential.password_hash)
        .bind(credential.created_at)
        .bind(credential.updated_at)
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
            "UPDATE users SET failed_login_attempts = $1, locked_until = $2, updated_at = $3 WHERE id = $4",
        )
        .bind(failed_attempts)
        .bind(locked_until)
        .bind(Utc::now())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }
}

#[derive(FromRow)]
struct RoleRow {
    id: Uuid,
    org_id: Uuid,
    project_id: Uuid,
    name: String,
    description: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<RoleRow> for Role {
    fn from(r: RoleRow) -> Self {
        Self {
            id: RoleId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            project_id: ProjectId::from_uuid(r.project_id),
            name: r.name,
            description: r.description,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl RoleRepository for PostgresStorage {
    async fn create(&self, role: &Role) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO roles (id, org_id, project_id, name, description, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(role.id.as_uuid())
        .bind(role.org_id.as_uuid())
        .bind(role.project_id.as_uuid())
        .bind(&role.name)
        .bind(&role.description)
        .bind(role.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: RoleId) -> Result<Option<Role>, DomainError> {
        let row = sqlx::query_as::<_, RoleRow>(
            "SELECT id, org_id, project_id, name, description, created_at FROM roles WHERE id = $1",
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
    ) -> Result<Option<Role>, DomainError> {
        let row = sqlx::query_as::<_, RoleRow>(
            "SELECT id, org_id, project_id, name, description, created_at FROM roles WHERE project_id = $1 AND name = $2",
        )
        .bind(project_id.as_uuid())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<Role>, DomainError> {
        let rows = sqlx::query_as::<_, RoleRow>(
            "SELECT id, org_id, project_id, name, description, created_at FROM roles WHERE project_id = $1 ORDER BY name ASC",
        )
        .bind(project_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn update_description(
        &self,
        id: RoleId,
        description: Option<&str>,
    ) -> Result<(), DomainError> {
        let res = sqlx::query("UPDATE roles SET description = $1 WHERE id = $2")
            .bind(description)
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("role '{id}' not found")));
        }
        Ok(())
    }

    async fn delete(&self, id: RoleId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn assign_user(&self, user_role: &UserRole) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(user_role.user_id.as_uuid())
        .bind(user_role.role_id.as_uuid())
        .bind(user_role.assigned_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke_user(&self, user_id: UserId, role_id: RoleId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2")
            .bind(user_id.as_uuid())
            .bind(role_id.as_uuid())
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
                 WHERE ur.user_id = $1 AND r.project_id = $2
                 ORDER BY r.name ASC",
            )
            .bind(user_id.as_uuid())
            .bind(pid.as_uuid())
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        } else {
            sqlx::query_as::<_, RoleRow>(
                "SELECT r.id, r.org_id, r.project_id, r.name, r.description, r.created_at
                 FROM roles r
                 INNER JOIN user_roles ur ON ur.role_id = r.id
                 WHERE ur.user_id = $1
                 ORDER BY r.name ASC",
            )
            .bind(user_id.as_uuid())
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }
}

#[derive(FromRow)]
struct ClientRow {
    id: Uuid,
    org_id: Uuid,
    project_id: Uuid,
    client_id: String,
    client_secret_hash: Option<String>,
    name: String,
    client_type: String,
    redirect_uris: sqlx::types::Json<Vec<String>>,
    allowed_scopes: sqlx::types::Json<Vec<String>>,
    grant_types: sqlx::types::Json<Vec<String>>,
    public_key_pem: Option<String>,
    post_logout_redirect_uris: sqlx::types::Json<Vec<String>>,
    backchannel_logout_uri: Option<String>,
    is_agent: bool,
    agent_suspended: bool,
    agent_max_ttl_secs: Option<i64>,
    agent_allowed_resources: sqlx::types::Json<Vec<String>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<ClientRow> for OAuthClient {
    type Error = DomainError;

    fn try_from(r: ClientRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: OAuthClientRecordId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            project_id: ProjectId::from_uuid(r.project_id),
            client_id: r.client_id,
            client_secret_hash: r.client_secret_hash,
            name: r.name,
            client_type: ClientType::from_str(&r.client_type)?,
            redirect_uris: r.redirect_uris.0,
            allowed_scopes: r.allowed_scopes.0,
            grant_types: r.grant_types.0,
            public_key_pem: r.public_key_pem,
            post_logout_redirect_uris: r.post_logout_redirect_uris.0,
            backchannel_logout_uri: r.backchannel_logout_uri,
            is_agent: r.is_agent,
            agent_suspended: r.agent_suspended,
            agent_max_ttl_secs: r.agent_max_ttl_secs,
            agent_allowed_resources: r.agent_allowed_resources.0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

#[async_trait]
impl ClientRepository for PostgresStorage {
    async fn create(&self, client: &OAuthClient) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO oauth_clients
             (id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)",
        )
        .bind(client.id.as_uuid())
        .bind(client.org_id.as_uuid())
        .bind(client.project_id.as_uuid())
        .bind(&client.client_id)
        .bind(&client.client_secret_hash)
        .bind(&client.name)
        .bind(client.client_type.as_str())
        .bind(sqlx::types::Json(&client.redirect_uris))
        .bind(sqlx::types::Json(&client.allowed_scopes))
        .bind(sqlx::types::Json(&client.grant_types))
        .bind(&client.public_key_pem)
        .bind(sqlx::types::Json(&client.post_logout_redirect_uris))
        .bind(&client.backchannel_logout_uri)
        .bind(client.is_agent)
        .bind(client.agent_suspended)
        .bind(client.agent_max_ttl_secs)
        .bind(sqlx::types::Json(&client.agent_allowed_resources))
        .bind(client.created_at)
        .bind(client.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: OAuthClientRecordId) -> Result<Option<OAuthClient>, DomainError> {
        let row = sqlx::query_as::<_, ClientRow>(
            "SELECT id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at
             FROM oauth_clients WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_client_id(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        let row = sqlx::query_as::<_, ClientRow>(
            "SELECT id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at
             FROM oauth_clients WHERE client_id = $1",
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
             FROM oauth_clients WHERE project_id = $1 ORDER BY created_at DESC",
        )
        .bind(project_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<OAuthClient>, DomainError> {
        let rows = sqlx::query_as::<_, ClientRow>(
            "SELECT id, org_id, project_id, client_id, client_secret_hash, name, client_type, redirect_uris, allowed_scopes, grant_types, public_key_pem, post_logout_redirect_uris, backchannel_logout_uri, is_agent, agent_suspended, agent_max_ttl_secs, agent_allowed_resources, created_at, updated_at
             FROM oauth_clients WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn update(&self, client: &OAuthClient) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE oauth_clients
             SET name = $1, client_secret_hash = $2, redirect_uris = $3, allowed_scopes = $4, grant_types = $5, public_key_pem = $6, post_logout_redirect_uris = $7, backchannel_logout_uri = $8, is_agent = $9, agent_suspended = $10, agent_max_ttl_secs = $11, agent_allowed_resources = $12, updated_at = $13
             WHERE id = $14",
        )
        .bind(&client.name)
        .bind(&client.client_secret_hash)
        .bind(sqlx::types::Json(&client.redirect_uris))
        .bind(sqlx::types::Json(&client.allowed_scopes))
        .bind(sqlx::types::Json(&client.grant_types))
        .bind(&client.public_key_pem)
        .bind(sqlx::types::Json(&client.post_logout_redirect_uris))
        .bind(&client.backchannel_logout_uri)
        .bind(client.is_agent)
        .bind(client.agent_suspended)
        .bind(client.agent_max_ttl_secs)
        .bind(sqlx::types::Json(&client.agent_allowed_resources))
        .bind(client.updated_at)
        .bind(client.id.as_uuid())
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
        let res = sqlx::query("DELETE FROM oauth_clients WHERE id = $1")
            .bind(id.as_uuid())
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
    user_id: Uuid,
    org_id: Uuid,
    redirect_uri: String,
    scope: String,
    code_challenge: String,
    code_challenge_method: String,
    nonce: Option<String>,
    resource: Option<String>,
    auth_time: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<AuthCodeRow> for AuthorizationCode {
    fn from(r: AuthCodeRow) -> Self {
        Self {
            code_hash: r.code_hash,
            client_id: r.client_id,
            user_id: UserId::from_uuid(r.user_id),
            org_id: OrgId::from_uuid(r.org_id),
            redirect_uri: r.redirect_uri,
            scope: r.scope,
            code_challenge: r.code_challenge,
            code_challenge_method: r.code_challenge_method,
            nonce: r.nonce,
            resource: r.resource,
            auth_time: r.auth_time,
            expires_at: r.expires_at,
            used_at: r.used_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl AuthCodeRepository for PostgresStorage {
    async fn create(&self, code: &AuthorizationCode) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO authorization_codes
             (code_hash, client_id, user_id, org_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, resource, auth_time, expires_at, used_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(&code.code_hash)
        .bind(&code.client_id)
        .bind(code.user_id.as_uuid())
        .bind(code.org_id.as_uuid())
        .bind(&code.redirect_uri)
        .bind(&code.scope)
        .bind(&code.code_challenge)
        .bind(&code.code_challenge_method)
        .bind(&code.nonce)
        .bind(&code.resource)
        .bind(code.auth_time)
        .bind(code.expires_at)
        .bind(code.used_at)
        .bind(code.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_hash(&self, code_hash: &str) -> Result<Option<AuthorizationCode>, DomainError> {
        let row = sqlx::query_as::<_, AuthCodeRow>(
            "SELECT code_hash, client_id, user_id, org_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, resource, auth_time, expires_at, used_at, created_at
             FROM authorization_codes WHERE code_hash = $1",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn mark_used(
        &self,
        code_hash: &str,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE authorization_codes SET used_at = $1 WHERE code_hash = $2 AND used_at IS NULL",
        )
        .bind(used_at)
        .bind(code_hash)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct RefreshTokenRow {
    id: Uuid,
    token_hash: String,
    family_id: Uuid,
    client_id: String,
    user_id: Uuid,
    org_id: Uuid,
    scope: String,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    replaced_by_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

impl From<RefreshTokenRow> for RefreshToken {
    fn from(r: RefreshTokenRow) -> Self {
        Self {
            id: RefreshTokenId::from_uuid(r.id),
            token_hash: r.token_hash,
            family_id: TokenFamilyId::from_uuid(r.family_id),
            client_id: r.client_id,
            user_id: UserId::from_uuid(r.user_id),
            org_id: OrgId::from_uuid(r.org_id),
            scope: r.scope,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
            replaced_by_id: r.replaced_by_id.map(RefreshTokenId::from_uuid),
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl RefreshTokenRepository for PostgresStorage {
    async fn create(&self, token: &RefreshToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO refresh_tokens
             (id, token_hash, family_id, client_id, user_id, org_id, scope, expires_at, revoked_at, replaced_by_id, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(token.id.as_uuid())
        .bind(&token.token_hash)
        .bind(token.family_id.as_uuid())
        .bind(&token.client_id)
        .bind(token.user_id.as_uuid())
        .bind(token.org_id.as_uuid())
        .bind(&token.scope)
        .bind(token.expires_at)
        .bind(token.revoked_at)
        .bind(token.replaced_by_id.map(|id| id.as_uuid()))
        .bind(token.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_hash(&self, token_hash: &str) -> Result<Option<RefreshToken>, DomainError> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            "SELECT id, token_hash, family_id, client_id, user_id, org_id, scope, expires_at, revoked_at, replaced_by_id, created_at
             FROM refresh_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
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
             SET revoked_at = $1, replaced_by_id = $2
             WHERE id = $3 AND revoked_at IS NULL AND replaced_by_id IS NULL",
        )
        .bind(rotated_at)
        .bind(new_token.id.as_uuid())
        .bind(old_id.as_uuid())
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
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(new_token.id.as_uuid())
        .bind(&new_token.token_hash)
        .bind(new_token.family_id.as_uuid())
        .bind(&new_token.client_id)
        .bind(new_token.user_id.as_uuid())
        .bind(new_token.org_id.as_uuid())
        .bind(&new_token.scope)
        .bind(new_token.expires_at)
        .bind(new_token.revoked_at)
        .bind(new_token.replaced_by_id.map(|id| id.as_uuid()))
        .bind(new_token.created_at)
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
            "UPDATE refresh_tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(id.as_uuid())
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
            "UPDATE refresh_tokens SET revoked_at = $1 WHERE family_id = $2 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(family_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}

#[derive(FromRow)]
struct SessionRow {
    id: Uuid,
    token_hash: String,
    user_id: Uuid,
    org_id: Uuid,
    csrf_token: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<SessionRow> for Session {
    fn from(r: SessionRow) -> Self {
        Self {
            id: SessionId::from_uuid(r.id),
            token_hash: r.token_hash,
            user_id: UserId::from_uuid(r.user_id),
            org_id: OrgId::from_uuid(r.org_id),
            csrf_token: r.csrf_token,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl SessionRepository for PostgresStorage {
    async fn create(&self, session: &Session) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO sessions
             (id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(session.id.as_uuid())
        .bind(&session.token_hash)
        .bind(session.user_id.as_uuid())
        .bind(session.org_id.as_uuid())
        .bind(&session.csrf_token)
        .bind(&session.ip_address)
        .bind(&session.user_agent)
        .bind(session.expires_at)
        .bind(session.revoked_at)
        .bind(session.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: SessionId) -> Result<Option<Session>, DomainError> {
        let row = sqlx::query_as::<_, SessionRow>(
            "SELECT id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at
             FROM sessions WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, DomainError> {
        let row = sqlx::query_as::<_, SessionRow>(
            "SELECT id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at
             FROM sessions WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_active_by_user(
        &self,
        user_id: UserId,
        now: DateTime<Utc>,
    ) -> Result<Vec<Session>, DomainError> {
        let rows = sqlx::query_as::<_, SessionRow>(
            "SELECT id, token_hash, user_id, org_id, csrf_token, ip_address, user_agent, expires_at, revoked_at, created_at
             FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
             ORDER BY created_at DESC",
        )
        .bind(user_id.as_uuid())
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn revoke(&self, id: SessionId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE sessions SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(id.as_uuid())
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
            "UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(user_id.as_uuid())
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
    public_jwk: sqlx::types::Json<serde_json::Value>,
    private_key_pem: String,
    active: bool,
    created_at: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
}

impl TryFrom<SigningKeyRow> for SigningKeyRecord {
    type Error = DomainError;

    fn try_from(r: SigningKeyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            kid: r.kid,
            algorithm: SigningAlgorithm::from_str(&r.algorithm)?,
            public_jwk: r.public_jwk.0,
            private_key_pem: r.private_key_pem,
            active: r.active,
            created_at: r.created_at,
            retired_at: r.retired_at,
        })
    }
}

#[async_trait]
impl SigningKeyRepository for PostgresStorage {
    async fn create(&self, key: &SigningKeyRecord) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO signing_keys (kid, algorithm, public_jwk, private_key_pem, active, created_at, retired_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&key.kid)
        .bind(key.algorithm.as_str())
        .bind(sqlx::types::Json(&key.public_jwk))
        .bind(&key.private_key_pem)
        .bind(key.active)
        .bind(key.created_at)
        .bind(key.retired_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_active(&self) -> Result<Option<SigningKeyRecord>, DomainError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            "SELECT kid, algorithm, public_jwk, private_key_pem, active, created_at, retired_at
             FROM signing_keys WHERE active = TRUE ORDER BY created_at DESC LIMIT 1",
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
            "UPDATE signing_keys SET active = FALSE, retired_at = $1 WHERE active = TRUE",
        )
        .bind(retired_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}

#[derive(FromRow)]
struct AuditLogRow {
    id: Uuid,
    org_id: Option<Uuid>,
    actor_id: Option<String>,
    event_type: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    metadata: sqlx::types::Json<serde_json::Value>,
    created_at: DateTime<Utc>,
}

impl From<AuditLogRow> for AuditLogEntry {
    fn from(r: AuditLogRow) -> Self {
        Self {
            id: AuditLogId::from_uuid(r.id),
            org_id: r.org_id.map(OrgId::from_uuid),
            actor_id: r.actor_id,
            event_type: r.event_type,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            metadata: r.metadata.0,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl AuditLogRepository for PostgresStorage {
    async fn insert(&self, entry: &AuditLogEntry) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO audit_logs (id, org_id, actor_id, event_type, ip_address, user_agent, metadata, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(entry.id.as_uuid())
        .bind(entry.org_id.map(|id| id.as_uuid()))
        .bind(&entry.actor_id)
        .bind(&entry.event_type)
        .bind(&entry.ip_address)
        .bind(&entry.user_agent)
        .bind(sqlx::types::Json(&entry.metadata))
        .bind(entry.created_at)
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
                 FROM audit_logs WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
            )
            .bind(oid.as_uuid())
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        } else {
            sqlx::query_as::<_, AuditLogRow>(
                "SELECT id, org_id, actor_id, event_type, ip_address, user_agent, metadata, created_at
                 FROM audit_logs ORDER BY created_at DESC LIMIT $1 OFFSET $2",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_error)?
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn query(&self, filter: &AuditLogFilter) -> Result<AuditLogPage, DomainError> {
        let limit = filter.limit.clamp(1, 200);
        let offset = filter.offset.max(0);

        let mut count_qb =
            QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM audit_logs WHERE 1=1");
        apply_pg_audit_filters(&mut count_qb, filter);
        let total: i64 = count_qb
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_error)?;

        let mut list_qb = QueryBuilder::<Postgres>::new(
            "SELECT id, org_id, actor_id, event_type, ip_address, user_agent, metadata, created_at FROM audit_logs WHERE 1=1",
        );
        apply_pg_audit_filters(&mut list_qb, filter);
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

        Ok(AuditLogPage {
            items: rows.into_iter().map(Into::into).collect(),
            total,
            limit,
            offset,
        })
    }
}

fn apply_pg_audit_filters(qb: &mut QueryBuilder<'_, Postgres>, filter: &AuditLogFilter) {
    if let Some(org_id) = filter.org_id {
        qb.push(" AND org_id = ").push_bind(org_id.as_uuid());
    }
    if let Some(event_type) = &filter.event_type {
        qb.push(" AND event_type = ").push_bind(event_type.clone());
    }
    if let Some(actor_id) = &filter.actor_id {
        qb.push(" AND actor_id = ").push_bind(actor_id.clone());
    }
    if let Some(since) = filter.since {
        qb.push(" AND created_at >= ").push_bind(since);
    }
    if let Some(until) = filter.until {
        qb.push(" AND created_at <= ").push_bind(until);
    }
}

#[derive(FromRow)]
struct PasskeyRow {
    id: Uuid,
    user_id: Uuid,
    org_id: Uuid,
    credential_id: String,
    name: Option<String>,
    passkey_json: sqlx::types::Json<serde_json::Value>,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
}

impl From<PasskeyRow> for UserPasskey {
    fn from(r: PasskeyRow) -> Self {
        Self {
            id: PasskeyRecordId::from_uuid(r.id),
            user_id: UserId::from_uuid(r.user_id),
            org_id: OrgId::from_uuid(r.org_id),
            credential_id: r.credential_id,
            name: r.name,
            passkey_json: r.passkey_json.0,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
        }
    }
}

#[derive(FromRow)]
struct WebAuthnChallengeRow {
    id: Uuid,
    org_id: Uuid,
    user_id: Option<Uuid>,
    flow_type: String,
    state_json: sqlx::types::Json<serde_json::Value>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<WebAuthnChallengeRow> for WebAuthnChallenge {
    type Error = DomainError;

    fn try_from(r: WebAuthnChallengeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: WebAuthnChallengeId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            user_id: r.user_id.map(UserId::from_uuid),
            flow_type: WebAuthnFlowType::from_str(&r.flow_type)?,
            state_json: r.state_json.0,
            expires_at: r.expires_at,
            used_at: r.used_at,
            created_at: r.created_at,
        })
    }
}

#[async_trait]
impl PasskeyRepository for PostgresStorage {
    async fn create_passkey(&self, passkey: &UserPasskey) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO user_passkeys (id, user_id, org_id, credential_id, name, passkey_json, created_at, last_used_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(passkey.id.as_uuid())
        .bind(passkey.user_id.as_uuid())
        .bind(passkey.org_id.as_uuid())
        .bind(&passkey.credential_id)
        .bind(&passkey.name)
        .bind(sqlx::types::Json(&passkey.passkey_json))
        .bind(passkey.created_at)
        .bind(passkey.last_used_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list_user_passkeys(&self, user_id: UserId) -> Result<Vec<UserPasskey>, DomainError> {
        let rows = sqlx::query_as::<_, PasskeyRow>(
            "SELECT id, user_id, org_id, credential_id, name, passkey_json, created_at, last_used_at
             FROM user_passkeys WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn update_passkey_state(
        &self,
        id: PasskeyRecordId,
        passkey_json: &serde_json::Value,
        last_used_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE user_passkeys SET passkey_json = $1, last_used_at = $2 WHERE id = $3")
            .bind(sqlx::types::Json(passkey_json))
            .bind(last_used_at)
            .bind(id.as_uuid())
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
        let res = sqlx::query("DELETE FROM user_passkeys WHERE id = $1 AND user_id = $2")
            .bind(id.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_challenge(&self, challenge: &WebAuthnChallenge) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO webauthn_challenges (id, org_id, user_id, flow_type, state_json, expires_at, used_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(challenge.id.as_uuid())
        .bind(challenge.org_id.as_uuid())
        .bind(challenge.user_id.map(|id| id.as_uuid()))
        .bind(challenge.flow_type.as_str())
        .bind(sqlx::types::Json(&challenge.state_json))
        .bind(challenge.expires_at)
        .bind(challenge.used_at)
        .bind(challenge.created_at)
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
             FROM webauthn_challenges WHERE id = $1",
        )
        .bind(id.as_uuid())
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
            "UPDATE webauthn_challenges SET used_at = $1 WHERE id = $2 AND used_at IS NULL",
        )
        .bind(used_at)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct TotpRow {
    user_id: Uuid,
    org_id: Uuid,
    secret_base32: String,
    enabled: bool,
    created_at: DateTime<Utc>,
    verified_at: Option<DateTime<Utc>>,
}

impl From<TotpRow> for UserTotp {
    fn from(r: TotpRow) -> Self {
        Self {
            user_id: UserId::from_uuid(r.user_id),
            org_id: OrgId::from_uuid(r.org_id),
            secret_base32: r.secret_base32,
            enabled: r.enabled,
            created_at: r.created_at,
            verified_at: r.verified_at,
        }
    }
}

#[derive(FromRow)]
struct BackupCodeRow {
    id: Uuid,
    user_id: Uuid,
    code_hash: String,
    used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<BackupCodeRow> for UserBackupCode {
    fn from(r: BackupCodeRow) -> Self {
        Self {
            id: BackupCodeId::from_uuid(r.id),
            user_id: UserId::from_uuid(r.user_id),
            code_hash: r.code_hash,
            used_at: r.used_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl TotpRepository for PostgresStorage {
    async fn upsert_totp_and_replace_backup_codes(
        &self,
        totp: &UserTotp,
        backup_codes: &[UserBackupCode],
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_error)?;

        sqlx::query(
            "INSERT INTO user_totp (user_id, org_id, secret_base32, enabled, created_at, verified_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (user_id) DO UPDATE SET secret_base32 = EXCLUDED.secret_base32, enabled = EXCLUDED.enabled, created_at = EXCLUDED.created_at, verified_at = EXCLUDED.verified_at",
        )
        .bind(totp.user_id.as_uuid())
        .bind(totp.org_id.as_uuid())
        .bind(&totp.secret_base32)
        .bind(totp.enabled)
        .bind(totp.created_at)
        .bind(totp.verified_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        sqlx::query("DELETE FROM user_backup_codes WHERE user_id = $1")
            .bind(totp.user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        for code in backup_codes {
            sqlx::query(
                "INSERT INTO user_backup_codes (id, user_id, code_hash, used_at, created_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(code.id.as_uuid())
            .bind(code.user_id.as_uuid())
            .bind(&code.code_hash)
            .bind(code.used_at)
            .bind(code.created_at)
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
             FROM user_totp WHERE user_id = $1",
        )
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn enable_totp(
        &self,
        user_id: UserId,
        verified_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE user_totp SET enabled = TRUE, verified_at = $1 WHERE user_id = $2",
        )
        .bind(verified_at)
        .bind(user_id.as_uuid())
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
             FROM user_backup_codes WHERE user_id = $1 AND used_at IS NULL ORDER BY created_at ASC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn mark_backup_code_used(
        &self,
        id: BackupCodeId,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE user_backup_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL",
        )
        .bind(used_at)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct WasmHookRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    hook_type: String,
    wasm_bytes: Vec<u8>,
    enabled: bool,
    fuel_limit: i64,
    timeout_ms: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<WasmHookRow> for WasmHook {
    type Error = DomainError;

    fn try_from(r: WasmHookRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: WasmHookId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            hook_type: HookType::from_str(&r.hook_type)?,
            wasm_bytes: r.wasm_bytes,
            enabled: r.enabled,
            fuel_limit: r.fuel_limit.max(1) as u64,
            timeout_ms: r.timeout_ms.clamp(1, 5_000) as u32,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

#[async_trait]
impl WasmHookRepository for PostgresStorage {
    async fn create(&self, hook: &WasmHook) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO wasm_hooks (id, org_id, name, hook_type, wasm_bytes, enabled, fuel_limit, timeout_ms, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(hook.id.as_uuid())
        .bind(hook.org_id.as_uuid())
        .bind(&hook.name)
        .bind(hook.hook_type.as_str())
        .bind(&hook.wasm_bytes)
        .bind(hook.enabled)
        .bind(hook.fuel_limit as i64)
        .bind(hook.timeout_ms as i32)
        .bind(hook.created_at)
        .bind(hook.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: WasmHookId) -> Result<Option<WasmHook>, DomainError> {
        let row = sqlx::query_as::<_, WasmHookRow>(
            "SELECT id, org_id, name, hook_type, wasm_bytes, enabled, fuel_limit, timeout_ms, created_at, updated_at
             FROM wasm_hooks WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<WasmHook>, DomainError> {
        let rows = sqlx::query_as::<_, WasmHookRow>(
            "SELECT id, org_id, name, hook_type, wasm_bytes, enabled, fuel_limit, timeout_ms, created_at, updated_at
             FROM wasm_hooks WHERE org_id = $1 ORDER BY created_at ASC",
        )
        .bind(org_id.as_uuid())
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
             FROM wasm_hooks WHERE org_id = $1 AND hook_type = $2 AND enabled = TRUE ORDER BY created_at ASC",
        )
        .bind(org_id.as_uuid())
        .bind(hook_type.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete(&self, id: WasmHookId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM wasm_hooks WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct AuthFlowRow {
    id: Uuid,
    org_id: Uuid,
    user_id: Option<Uuid>,
    current_step: String,
    oauth_params_json: Option<sqlx::types::Json<serde_json::Value>>,
    state_json: sqlx::types::Json<serde_json::Value>,
    expires_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<AuthFlowRow> for AuthFlowRecord {
    type Error = DomainError;

    fn try_from(r: AuthFlowRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: FlowId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            user_id: r.user_id.map(UserId::from_uuid),
            current_step: FlowStep::from_str(&r.current_step)?,
            oauth_params_json: r.oauth_params_json.map(|j| j.0),
            state_json: r.state_json.0,
            expires_at: r.expires_at,
            completed_at: r.completed_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

#[async_trait]
impl AuthFlowRepository for PostgresStorage {
    async fn create(&self, flow: &AuthFlowRecord) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO auth_flows (id, org_id, user_id, current_step, oauth_params_json, state_json, expires_at, completed_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(flow.id.as_uuid())
        .bind(flow.org_id.as_uuid())
        .bind(flow.user_id.map(|id| id.as_uuid()))
        .bind(flow.current_step.as_str())
        .bind(flow.oauth_params_json.as_ref().map(sqlx::types::Json))
        .bind(sqlx::types::Json(&flow.state_json))
        .bind(flow.expires_at)
        .bind(flow.completed_at)
        .bind(flow.created_at)
        .bind(flow.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: FlowId) -> Result<Option<AuthFlowRecord>, DomainError> {
        let row = sqlx::query_as::<_, AuthFlowRow>(
            "SELECT id, org_id, user_id, current_step, oauth_params_json, state_json, expires_at, completed_at, created_at, updated_at
             FROM auth_flows WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn update(&self, flow: &AuthFlowRecord) -> Result<(), DomainError> {
        let res = sqlx::query(
            "UPDATE auth_flows
             SET user_id = $1, current_step = $2, oauth_params_json = $3, state_json = $4, completed_at = $5, updated_at = $6
             WHERE id = $7",
        )
        .bind(flow.user_id.map(|id| id.as_uuid()))
        .bind(flow.current_step.as_str())
        .bind(flow.oauth_params_json.as_ref().map(sqlx::types::Json))
        .bind(sqlx::types::Json(&flow.state_json))
        .bind(flow.completed_at)
        .bind(flow.updated_at)
        .bind(flow.id.as_uuid())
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
impl HealthRepository for PostgresStorage {
    #[tracing::instrument(name = "db.postgres.ping", skip(self))]
    async fn ping(&self) -> Result<(), DomainError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }
}
