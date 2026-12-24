use super::PostgresStorage;
use crate::domain::error::DomainError;
use crate::domain::ids::{
    OrgId, OutboxMessageId, RoleId, UserId, VerificationTokenId, WebhookDeliveryId, WebhookId,
};
use crate::domain::lifecycle::{
    OutboxMessage, TokenPurpose, VerificationToken, WebhookDelivery, WebhookEndpoint,
};
use crate::storage::map_sqlx_error;
use crate::storage::traits::{
    OutboxRepository, VerificationTokenRepository, WebhookRepository,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use std::str::FromStr;
use uuid::Uuid;

#[derive(FromRow)]
struct VerificationTokenRow {
    id: Uuid,
    org_id: Uuid,
    user_id: Option<Uuid>,
    email: String,
    purpose: String,
    token_hash: String,
    code_hash: Option<String>,
    role_id: Option<Uuid>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<VerificationTokenRow> for VerificationToken {
    type Error = DomainError;

    fn try_from(r: VerificationTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: VerificationTokenId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            user_id: r.user_id.map(UserId::from_uuid),
            email: r.email,
            purpose: TokenPurpose::from_str(&r.purpose)?,
            token_hash: r.token_hash,
            code_hash: r.code_hash,
            role_id: r.role_id.map(RoleId::from_uuid),
            expires_at: r.expires_at,
            used_at: r.used_at,
            created_at: r.created_at,
        })
    }
}

#[async_trait]
impl VerificationTokenRepository for PostgresStorage {
    async fn create(&self, token: &VerificationToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO verification_tokens
             (id, org_id, user_id, email, purpose, token_hash, code_hash, role_id, expires_at, used_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(token.id.as_uuid())
        .bind(token.org_id.as_uuid())
        .bind(token.user_id.map(|v| v.as_uuid()))
        .bind(&token.email)
        .bind(token.purpose.as_str())
        .bind(&token.token_hash)
        .bind(&token.code_hash)
        .bind(token.role_id.map(|v| v.as_uuid()))
        .bind(token.expires_at)
        .bind(token.used_at)
        .bind(token.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<VerificationToken>, DomainError> {
        let row = sqlx::query_as::<_, VerificationTokenRow>(
            "SELECT id, org_id, user_id, email, purpose, token_hash, code_hash, role_id, expires_at, used_at, created_at
             FROM verification_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_latest_by_email_and_purpose(
        &self,
        org_id: OrgId,
        email: &str,
        purpose: TokenPurpose,
    ) -> Result<Option<VerificationToken>, DomainError> {
        let row = sqlx::query_as::<_, VerificationTokenRow>(
            "SELECT id, org_id, user_id, email, purpose, token_hash, code_hash, role_id, expires_at, used_at, created_at
             FROM verification_tokens
             WHERE org_id = $1 AND email = $2 AND purpose = $3 AND used_at IS NULL
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(org_id.as_uuid())
        .bind(email)
        .bind(purpose.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn mark_used(
        &self,
        id: VerificationTokenId,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE verification_tokens SET used_at = $1 WHERE id = $2 AND used_at IS NULL",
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
struct WebhookRow {
    id: Uuid,
    org_id: Uuid,
    url: String,
    secret: String,
    events: sqlx::types::Json<Vec<String>>,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<WebhookRow> for WebhookEndpoint {
    fn from(r: WebhookRow) -> Self {
        Self {
            id: WebhookId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            url: r.url,
            secret: r.secret,
            events: r.events.0,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(FromRow)]
struct WebhookDeliveryRow {
    id: Uuid,
    webhook_id: Uuid,
    org_id: Uuid,
    event_type: String,
    payload: sqlx::types::Json<serde_json::Value>,
    response_status: Option<i32>,
    error: Option<String>,
    delivered_at: DateTime<Utc>,
}

impl From<WebhookDeliveryRow> for WebhookDelivery {
    fn from(r: WebhookDeliveryRow) -> Self {
        Self {
            id: WebhookDeliveryId::from_uuid(r.id),
            webhook_id: WebhookId::from_uuid(r.webhook_id),
            org_id: OrgId::from_uuid(r.org_id),
            event_type: r.event_type,
            payload: r.payload.0,
            response_status: r.response_status,
            error: r.error,
            delivered_at: r.delivered_at,
        }
    }
}

#[async_trait]
impl WebhookRepository for PostgresStorage {
    async fn create(&self, webhook: &WebhookEndpoint) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO webhooks (id, org_id, url, secret, events, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(webhook.id.as_uuid())
        .bind(webhook.org_id.as_uuid())
        .bind(&webhook.url)
        .bind(&webhook.secret)
        .bind(sqlx::types::Json(&webhook.events))
        .bind(webhook.enabled)
        .bind(webhook.created_at)
        .bind(webhook.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: WebhookId) -> Result<Option<WebhookEndpoint>, DomainError> {
        let row = sqlx::query_as::<_, WebhookRow>(
            "SELECT id, org_id, url, secret, events, enabled, created_at, updated_at
             FROM webhooks WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<WebhookEndpoint>, DomainError> {
        let rows = sqlx::query_as::<_, WebhookRow>(
            "SELECT id, org_id, url, secret, events, enabled, created_at, updated_at
             FROM webhooks WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_enabled_by_org(&self, org_id: OrgId) -> Result<Vec<WebhookEndpoint>, DomainError> {
        let rows = sqlx::query_as::<_, WebhookRow>(
            "SELECT id, org_id, url, secret, events, enabled, created_at, updated_at
             FROM webhooks WHERE org_id = $1 AND enabled = TRUE ORDER BY created_at ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete(&self, id: WebhookId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM webhooks WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn record_delivery(&self, delivery: &WebhookDelivery) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO webhook_deliveries
             (id, webhook_id, org_id, event_type, payload, response_status, error, delivered_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(delivery.id.as_uuid())
        .bind(delivery.webhook_id.as_uuid())
        .bind(delivery.org_id.as_uuid())
        .bind(&delivery.event_type)
        .bind(sqlx::types::Json(&delivery.payload))
        .bind(delivery.response_status)
        .bind(&delivery.error)
        .bind(delivery.delivered_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list_deliveries(
        &self,
        webhook_id: WebhookId,
        limit: i64,
    ) -> Result<Vec<WebhookDelivery>, DomainError> {
        let rows = sqlx::query_as::<_, WebhookDeliveryRow>(
            "SELECT id, webhook_id, org_id, event_type, payload, response_status, error, delivered_at
             FROM webhook_deliveries
             WHERE webhook_id = $1
             ORDER BY delivered_at DESC
             LIMIT $2",
        )
        .bind(webhook_id.as_uuid())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}

#[derive(FromRow)]
struct OutboxRow {
    id: Uuid,
    org_id: Uuid,
    to_email: String,
    subject: String,
    body_text: String,
    action_url: Option<String>,
    otp_code: Option<String>,
    purpose: String,
    created_at: DateTime<Utc>,
}

impl From<OutboxRow> for OutboxMessage {
    fn from(r: OutboxRow) -> Self {
        Self {
            id: OutboxMessageId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            to_email: r.to_email,
            subject: r.subject,
            body_text: r.body_text,
            action_url: r.action_url,
            otp_code: r.otp_code,
            purpose: r.purpose,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl OutboxRepository for PostgresStorage {
    async fn insert(&self, msg: &OutboxMessage) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO dev_outbox
             (id, org_id, to_email, subject, body_text, action_url, otp_code, purpose, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(msg.id.as_uuid())
        .bind(msg.org_id.as_uuid())
        .bind(&msg.to_email)
        .bind(&msg.subject)
        .bind(&msg.body_text)
        .bind(&msg.action_url)
        .bind(&msg.otp_code)
        .bind(&msg.purpose)
        .bind(msg.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list_by_org(&self, org_id: OrgId, limit: i64) -> Result<Vec<OutboxMessage>, DomainError> {
        let rows = sqlx::query_as::<_, OutboxRow>(
            "SELECT id, org_id, to_email, subject, body_text, action_url, otp_code, purpose, created_at
             FROM dev_outbox WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(org_id.as_uuid())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn clear_by_org(&self, org_id: OrgId) -> Result<u64, DomainError> {
        let res = sqlx::query("DELETE FROM dev_outbox WHERE org_id = $1")
            .bind(org_id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}
