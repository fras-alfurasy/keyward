use super::{fmt_dt, parse_dt, parse_id, SqliteStorage};
use crate::domain::error::DomainError;
use crate::domain::ids::{AgentDelegationId, OrgId, UserId};
use crate::domain::oauth::AgentDelegation;
use crate::storage::map_sqlx_error;
use crate::storage::traits::{AgentDelegationRepository, MaintenanceRepository, PurgeReport};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::FromRow;

#[derive(FromRow)]
struct AgentDelegationRow {
    id: String,
    org_id: String,
    user_id: String,
    agent_client_id: String,
    token_jti: String,
    scope: String,
    resource: Option<String>,
    actor_chain_json: String,
    expires_at: String,
    revoked_at: Option<String>,
    revoked_by: Option<String>,
    created_at: String,
}

impl TryFrom<AgentDelegationRow> for AgentDelegation {
    type Error = DomainError;

    fn try_from(r: AgentDelegationRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            user_id: parse_id(&r.user_id)?,
            agent_client_id: r.agent_client_id,
            token_jti: r.token_jti,
            scope: r.scope,
            resource: r.resource,
            actor_chain: serde_json::from_str(&r.actor_chain_json)
                .map_err(|e| DomainError::Storage(format!("invalid actor_chain_json: {e}")))?,
            expires_at: parse_dt(&r.expires_at)?,
            revoked_at: r.revoked_at.as_deref().map(parse_dt).transpose()?,
            revoked_by: r.revoked_by,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl AgentDelegationRepository for SqliteStorage {
    async fn create(&self, d: &AgentDelegation) -> Result<(), DomainError> {
        let actor_chain_json = serde_json::to_string(&d.actor_chain)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO agent_delegations
             (id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(d.id.to_string())
        .bind(d.org_id.to_string())
        .bind(d.user_id.to_string())
        .bind(&d.agent_client_id)
        .bind(&d.token_jti)
        .bind(&d.scope)
        .bind(&d.resource)
        .bind(actor_chain_json)
        .bind(fmt_dt(d.expires_at))
        .bind(d.revoked_at.map(fmt_dt))
        .bind(&d.revoked_by)
        .bind(fmt_dt(d.created_at))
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
             FROM agent_delegations WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_jti(&self, token_jti: &str) -> Result<Option<AgentDelegation>, DomainError> {
        let row = sqlx::query_as::<_, AgentDelegationRow>(
            "SELECT id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at
             FROM agent_delegations WHERE token_jti = ?",
        )
        .bind(token_jti)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(
        &self,
        org_id: OrgId,
        limit: i64,
    ) -> Result<Vec<AgentDelegation>, DomainError> {
        let rows = sqlx::query_as::<_, AgentDelegationRow>(
            "SELECT id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at
             FROM agent_delegations WHERE org_id = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(org_id.to_string())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_by_user(
        &self,
        user_id: UserId,
        limit: i64,
    ) -> Result<Vec<AgentDelegation>, DomainError> {
        let rows = sqlx::query_as::<_, AgentDelegationRow>(
            "SELECT id, org_id, user_id, agent_client_id, token_jti, scope, resource, actor_chain_json, expires_at, revoked_at, revoked_by, created_at
             FROM agent_delegations WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(user_id.to_string())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn revoke(
        &self,
        id: AgentDelegationId,
        revoked_at: DateTime<Utc>,
        revoked_by: &str,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE agent_delegations SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(revoked_by)
        .bind(id.to_string())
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
            "UPDATE agent_delegations SET revoked_at = ?, revoked_by = 'user' WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(id.to_string())
        .bind(user_id.to_string())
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
            "UPDATE agent_delegations SET revoked_at = ?, revoked_by = ? WHERE org_id = ? AND agent_client_id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(revoked_by)
        .bind(org_id.to_string())
        .bind(agent_client_id)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}

#[async_trait]
impl MaintenanceRepository for SqliteStorage {
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<PurgeReport, DomainError> {
        let now_s = fmt_dt(now);
        let outbox_cutoff = fmt_dt(now - Duration::hours(24));

        let sessions = sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let authorization_codes = sqlx::query("DELETE FROM authorization_codes WHERE expires_at <= ?")
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let refresh_tokens = sqlx::query("DELETE FROM refresh_tokens WHERE expires_at <= ?")
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let auth_flows = sqlx::query("DELETE FROM auth_flows WHERE expires_at <= ?")
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let verification_tokens =
            sqlx::query("DELETE FROM verification_tokens WHERE expires_at <= ?")
                .bind(&now_s)
                .execute(&self.pool)
                .await
                .map_err(map_sqlx_error)?
                .rows_affected();
        let sso_auth_states = sqlx::query("DELETE FROM sso_auth_states WHERE expires_at <= ?")
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let device_codes = sqlx::query("DELETE FROM device_codes WHERE expires_at <= ?")
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let agent_delegations = sqlx::query("DELETE FROM agent_delegations WHERE expires_at <= ?")
            .bind(&now_s)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?
            .rows_affected();
        let outbox_messages = sqlx::query("DELETE FROM dev_outbox WHERE created_at <= ?")
            .bind(&outbox_cutoff)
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
