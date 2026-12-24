use super::{fmt_dt, parse_dt, parse_id, SqliteStorage};
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, VerificationTokenId, WebhookId};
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

#[derive(FromRow)]
struct VerificationTokenRow {
    id: String,
    org_id: String,
    user_id: Option<String>,
    email: String,
    purpose: String,
    token_hash: String,
    code_hash: Option<String>,
    role_id: Option<String>,
    expires_at: String,
    used_at: Option<String>,
    created_at: String,
}

impl TryFrom<VerificationTokenRow> for VerificationToken {
    type Error = DomainError;

    fn try_from(r: VerificationTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            user_id: r.user_id.as_deref().map(parse_id).transpose()?,
            email: r.email,
            purpose: TokenPurpose::from_str(&r.purpose)?,
            token_hash: r.token_hash,
            code_hash: r.code_hash,
            role_id: r.role_id.as_deref().map(parse_id).transpose()?,
            expires_at: parse_dt(&r.expires_at)?,
            used_at: r.used_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl VerificationTokenRepository for SqliteStorage {
    async fn create(&self, token: &VerificationToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO verification_tokens
             (id, org_id, user_id, email, purpose, token_hash, code_hash, role_id, expires_at, used_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(token.id.to_string())
        .bind(token.org_id.to_string())
        .bind(token.user_id.map(|v| v.to_string()))
        .bind(&token.email)
        .bind(token.purpose.as_str())
        .bind(&token.token_hash)
        .bind(&token.code_hash)
        .bind(token.role_id.map(|v| v.to_string()))
        .bind(fmt_dt(token.expires_at))
        .bind(token.used_at.map(fmt_dt))
        .bind(fmt_dt(token.created_at))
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
             FROM verification_tokens WHERE token_hash = ?",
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
             WHERE org_id = ? AND email = ? AND purpose = ? AND used_at IS NULL
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(org_id.to_string())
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
            "UPDATE verification_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL",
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
struct WebhookRow {
    id: String,
    org_id: String,
    url: String,
    secret: String,
    events: String,
    enabled: i64,
    created_at: String,
    updated_at: String,
}

impl TryFrom<WebhookRow> for WebhookEndpoint {
    type Error = DomainError;

    fn try_from(r: WebhookRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            url: r.url,
            secret: r.secret,
            events: serde_json::from_str(&r.events)
                .map_err(|e| DomainError::Storage(format!("invalid webhook events json: {e}")))?,
            enabled: r.enabled != 0,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct WebhookDeliveryRow {
    id: String,
    webhook_id: String,
    org_id: String,
    event_type: String,
    payload: String,
    response_status: Option<i64>,
    error: Option<String>,
    delivered_at: String,
}

impl TryFrom<WebhookDeliveryRow> for WebhookDelivery {
    type Error = DomainError;

    fn try_from(r: WebhookDeliveryRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            webhook_id: parse_id(&r.webhook_id)?,
            org_id: parse_id(&r.org_id)?,
            event_type: r.event_type,
            payload: serde_json::from_str(&r.payload)
                .map_err(|e| DomainError::Storage(format!("invalid delivery payload json: {e}")))?,
            response_status: r.response_status.map(|s| s as i32),
            error: r.error,
            delivered_at: parse_dt(&r.delivered_at)?,
        })
    }
}

#[async_trait]
impl WebhookRepository for SqliteStorage {
    async fn create(&self, webhook: &WebhookEndpoint) -> Result<(), DomainError> {
        let events_json = serde_json::to_string(&webhook.events)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO webhooks (id, org_id, url, secret, events, enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(webhook.id.to_string())
        .bind(webhook.org_id.to_string())
        .bind(&webhook.url)
        .bind(&webhook.secret)
        .bind(events_json)
        .bind(if webhook.enabled { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(webhook.created_at))
        .bind(fmt_dt(webhook.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: WebhookId) -> Result<Option<WebhookEndpoint>, DomainError> {
        let row = sqlx::query_as::<_, WebhookRow>(
            "SELECT id, org_id, url, secret, events, enabled, created_at, updated_at
             FROM webhooks WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<WebhookEndpoint>, DomainError> {
        let rows = sqlx::query_as::<_, WebhookRow>(
            "SELECT id, org_id, url, secret, events, enabled, created_at, updated_at
             FROM webhooks WHERE org_id = ? ORDER BY created_at DESC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_enabled_by_org(&self, org_id: OrgId) -> Result<Vec<WebhookEndpoint>, DomainError> {
        let rows = sqlx::query_as::<_, WebhookRow>(
            "SELECT id, org_id, url, secret, events, enabled, created_at, updated_at
             FROM webhooks WHERE org_id = ? AND enabled = 1 ORDER BY created_at ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete(&self, id: WebhookId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM webhooks WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn record_delivery(&self, delivery: &WebhookDelivery) -> Result<(), DomainError> {
        let payload_json = serde_json::to_string(&delivery.payload)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO webhook_deliveries
             (id, webhook_id, org_id, event_type, payload, response_status, error, delivered_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(delivery.id.to_string())
        .bind(delivery.webhook_id.to_string())
        .bind(delivery.org_id.to_string())
        .bind(&delivery.event_type)
        .bind(payload_json)
        .bind(delivery.response_status.map(|s| s as i64))
        .bind(&delivery.error)
        .bind(fmt_dt(delivery.delivered_at))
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
             WHERE webhook_id = ?
             ORDER BY delivered_at DESC
             LIMIT ?",
        )
        .bind(webhook_id.to_string())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }
}

#[derive(FromRow)]
struct OutboxRow {
    id: String,
    org_id: String,
    to_email: String,
    subject: String,
    body_text: String,
    action_url: Option<String>,
    otp_code: Option<String>,
    purpose: String,
    created_at: String,
}

impl TryFrom<OutboxRow> for OutboxMessage {
    type Error = DomainError;

    fn try_from(r: OutboxRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            to_email: r.to_email,
            subject: r.subject,
            body_text: r.body_text,
            action_url: r.action_url,
            otp_code: r.otp_code,
            purpose: r.purpose,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl OutboxRepository for SqliteStorage {
    async fn insert(&self, msg: &OutboxMessage) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO dev_outbox
             (id, org_id, to_email, subject, body_text, action_url, otp_code, purpose, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(msg.id.to_string())
        .bind(msg.org_id.to_string())
        .bind(&msg.to_email)
        .bind(&msg.subject)
        .bind(&msg.body_text)
        .bind(&msg.action_url)
        .bind(&msg.otp_code)
        .bind(&msg.purpose)
        .bind(fmt_dt(msg.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list_by_org(&self, org_id: OrgId, limit: i64) -> Result<Vec<OutboxMessage>, DomainError> {
        let rows = sqlx::query_as::<_, OutboxRow>(
            "SELECT id, org_id, to_email, subject, body_text, action_url, otp_code, purpose, created_at
             FROM dev_outbox WHERE org_id = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(org_id.to_string())
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn clear_by_org(&self, org_id: OrgId) -> Result<u64, DomainError> {
        let res = sqlx::query("DELETE FROM dev_outbox WHERE org_id = ?")
            .bind(org_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }
}
