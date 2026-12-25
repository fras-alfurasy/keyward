use super::PostgresStorage;
use crate::domain::error::DomainError;
use crate::domain::ids::{AgentDelegationId, OrgId, UserId};
use crate::domain::oauth::AgentDelegation;
use crate::storage::map_sqlx_error;
use crate::storage::traits::{AgentDelegationRepository, MaintenanceRepository, PurgeReport};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(FromRow)]
struct AgentDelegationRow {
    id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    agent_client_id: String,
    token_jti: String,
    scope: String,
    resource: Option<String>,
    actor_chain_json: sqlx::types::Json<serde_json::Value>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    revoked_by: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<AgentDelegationRow> for AgentDelegation {
    fn from(r: AgentDelegationRow) -> Self {
        Self {
            id: AgentDelegationId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            user_id: UserId::from_uuid(r.user_id),
            agent_client_id: r.agent_client_id,
            token_jti: r.token_jti,
            scope: r.scope,
            resource: r.resource,
            actor_chain: r.actor_chain_json.0,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
            revoked_by: r.revoked_by,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl AgentDelegationRepository for PostgresStorage {
    async fn create(&self, d: &AgentDelegation) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO agent_delegations
             (id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(d.id.as_uuid())
        .bind(d.org_id.as_uuid())
        .bind(d.user_id.as_uuid())
        .bind(&d.agent_client_id)
        .bind(&d.token_jti)
        .bind(&d.scope)
        .bind(&d.resource)
        .bind(sqlx::types::Json(&d.actor_chain))
        .bind(d.expires_at)
        .bind(d.revoked_at)
        .bind(&d.revoked_by)
        .bind(d.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(
        &self,
        id: AgentDelegationId,
    ) -> Result<Option<AgentDelegation>, DomainError> {
        let row = sqlx::query_as::<_, AgentDelegationRow>(
            "SELECT id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at
             FROM agent_delegations WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_by_jti(&self, token_jti: &str) -> Result<Option<AgentDelegation>, DomainError> {
        let row = sqlx::query_as::<_, AgentDelegationRow>(
            "SELECT id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at
             FROM agent_delegations WHERE token_jti = $1",
        )
        .bind(token_jti)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_org(
        &self,
        org_id: OrgId,
        limit: i64,
    ) -> Result<Vec<AgentDelegation>, DomainError> {
        let rows = sqlx::query_as::<_, AgentDelegationRow>(
            "SELECT id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at
             FROM agent_delegations WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(org_id.as_uuid())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_by_user(
        &self,
        user_id: UserId,
        limit: i64,
    ) -> Result<Vec<AgentDelegation>, DomainError> {
        let rows = sqlx::query_as::<_, AgentDelegationRow>(
            "SELECT id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at
             FROM agent_delegations WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(user_id.as_uuid())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn revoke(
        &self,
        id: AgentDelegationId,
        revoked_at: DateTime<Utc>,
        revoked_by: &str,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE agent_delegations SET revoked_at = $1, revoked_by = $2 WHERE id = $3 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(revoked_by)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_by_user_and_id(
        &self,
        user_id: UserId,
        id: AgentDelegationId,
        revoked_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE agent_delegations SET revoked_at = $1, revoked_by = 'user' WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_all_for_agent(
        &self,
        org_id: OrgId,
        agent_client_id: &str,
        revoked_at: DateTime<Utc>,
        revoked_by: &str,
    ) -> Result<u64, DomainError> {
        let res = sqlx::query(
            "UPDATE agent_delegations SET revoked_at = $1, revoked_by = $2 WHERE org_id = $3 AND agent_client_id = $4 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(revoked_by)
        .bind(org_id.as_uuid())
        .bind(agent_client_id)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}

#[async_trait]
impl MaintenanceRepository for PostgresStorage {
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<PurgeReport, DomainError> {
        let outbox_cutoff = now - Duration::hours(24);

        let sessions = sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let authorization_codes =
            sqlx::query("DELETE FROM authorization_codes WHERE expires_at <= $1")
                .bind(now)
                .execute(&self.pool)
                .await
                .map_err(map_sqlx_error)?
                .rows_affected();
        let refresh_tokens = sqlx::query("DELETE FROM refresh_tokens WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let auth_flows = sqlx::query("DELETE FROM auth_flows WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let verification_tokens =
            sqlx::query("DELETE FROM verification_tokens WHERE expires_at <= $1")
                .bind(now)
                .execute(&self.pool)
                .await
                .map_err(map_sqlx_error)?
                .rows_affected();
        let sso_auth_states = sqlx::query("DELETE FROM sso_auth_states WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let device_codes = sqlx::query("DELETE FROM device_codes WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let agent_delegations =
            sqlx::query("DELETE FROM agent_delegations WHERE expires_at <= $1")
                .bind(now)
                .execute(&self.pool)
                .await
                .map_err(map_sqlx_error)?
                .rows_affected();
        let outbox_messages = sqlx::query("DELETE FROM dev_outbox WHERE created_at <= $1")
            .bind(outbox_cutoff)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();

        Ok(PurgeReport {
            sessions,
            authorization_codes,
            refresh_tokens,
            auth_flows,
            verification_tokens,
            sso_auth_states,
            device_codes,
            agent_delegations,
            outbox_messages,
        })
    }
}
