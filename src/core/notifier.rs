use crate::config::AppConfig;
use crate::core::crypto::constant_time_eq;
use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, OutboxMessageId, WebhookDeliveryId, WebhookId};
use crate::domain::lifecycle::{OutboxMessage, WebhookDelivery, WebhookEndpoint};
use crate::storage::Storage;
use chrono::Utc;
use hmac::{Hmac, Mac};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde_json::json;
use sha2::Sha256;
use std::sync::Arc;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct NotifierService {
    config: Arc<AppConfig>,
    storage: Storage,
    http: reqwest::Client,
}

impl NotifierService {
    pub fn new(config: Arc<AppConfig>, storage: Storage) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .user_agent("Keyward-Webhook/1.0")
            .build()
            .expect("valid reqwest client");
        Self {
            config,
            storage,
            http,
        }
    }

    /// Computes canonical `sha256=<hex>` HMAC-SHA256 webhook signature header value.
    pub fn sign_payload(secret: &str, body: &[u8]) -> String {
        let mut mac =
            HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    /// Constant-time verification helper for `X-Keyward-Signature`.
    pub fn verify_signature(secret: &str, body: &[u8], signature_header: &str) -> bool {
        let expected = Self::sign_payload(secret, body);
        constant_time_eq(expected.as_bytes(), signature_header.as_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_email(
        &self,
        org_id: OrgId,
        to_email: &str,
        subject: &str,
        body_text: &str,
        action_url: Option<String>,
        otp_code: Option<String>,
        purpose: &str,
    ) -> Result<(), DomainError> {
        tracing::info!(
            org_id = %org_id,
            to_email = %to_email,
            purpose = %purpose,
            subject = %subject,
            "dispatching transactional email"
        );

        if self.config.smtp.dev_outbox_enabled {
            let msg = OutboxMessage {
                id: OutboxMessageId::new(),
                org_id,
                to_email: to_email.to_string(),
                subject: subject.to_string(),
                body_text: body_text.to_string(),
                action_url,
                otp_code,
                purpose: purpose.to_string(),
                created_at: Utc::now(),
            };
            self.storage.outbox.insert(&msg).await?;
        }

        if let Some(host) = &self.config.smtp.host {
            let from_mailbox: Mailbox = self
                .config
                .smtp
                .from_email
                .parse()
                .map_err(|e| DomainError::Internal(format!("invalid smtp from_email: {e}")))?;
            let to_mailbox: Mailbox = to_email
                .parse()
                .map_err(|e| DomainError::InvalidRequest(format!("invalid recipient email: {e}")))?;

            let email = Message::builder()
                .from(from_mailbox)
                .to(to_mailbox)
                .subject(subject)
                .body(body_text.to_string())
                .map_err(|e| DomainError::Internal(format!("failed to build email: {e}")))?;

            let mut builder = if matches!(self.config.smtp.port, 25 | 1025 | 2525) {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
                    .port(self.config.smtp.port)
            } else {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
                    .map_err(|e| DomainError::Internal(format!("invalid smtp relay host: {e}")))?
                    .port(self.config.smtp.port)
            };

            if let (Some(u), Some(p)) = (&self.config.smtp.username, &self.config.smtp.password) {
                builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
            }

            let mailer = builder.build();
            if let Err(err) = mailer.send(email).await {
                tracing::warn!(
                    org_id = %org_id,
                    to_email = %to_email,
                    smtp_host = %host,
                    error = %err,
                    "SMTP delivery failed"
                );
                if !self.config.smtp.dev_outbox_enabled {
                    return Err(DomainError::Internal(format!(
                        "SMTP email delivery failed: {err}"
                    )));
                }
            }
        }

        Ok(())
    }

    pub async fn dispatch_webhook_event(
        &self,
        org_id: OrgId,
        event_type: &str,
        data: serde_json::Value,
    ) {
        let webhooks = match self.storage.webhooks.list_enabled_by_org(org_id).await {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(org_id = %org_id, error = %err, "failed to load webhooks");
                return;
            }
        };

        for wh in webhooks {
            if !wh.subscribes_to(event_type) {
                continue;
            }
            if let Err(err) = self.deliver_single(&wh, event_type, data.clone()).await {
                tracing::warn!(
                    webhook_id = %wh.id,
                    event_type = %event_type,
                    error = %err,
                    "failed to record webhook delivery"
                );
            }
        }
    }

    pub async fn send_test_webhook(
        &self,
        webhook_id: WebhookId,
    ) -> Result<WebhookDelivery, DomainError> {
        let webhook = self
            .storage
            .webhooks
            .get_by_id(webhook_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("webhook '{webhook_id}' not found")))?;

        self.deliver_single(
            &webhook,
            "webhook.test",
            json!({
                "message": "Keyward webhook connectivity & HMAC signature test",
                "webhook_id": webhook.id,
            }),
        )
        .await
    }

    pub async fn deliver_single(
        &self,
        webhook: &WebhookEndpoint,
        event_type: &str,
        data: serde_json::Value,
    ) -> Result<WebhookDelivery, DomainError> {
        let delivery_id = WebhookDeliveryId::new();
        let now = Utc::now();
        let envelope = json!({
            "id": delivery_id,
            "event": event_type,
            "org_id": webhook.org_id,
            "timestamp": now.to_rfc3339(),
            "data": data,
        });

        let body_bytes = serde_json::to_vec(&envelope)
            .map_err(|e| DomainError::Internal(format!("webhook serialization error: {e}")))?;
        let signature = Self::sign_payload(&webhook.secret, &body_bytes);

        let (response_status, error) = match self
            .http
            .post(&webhook.url)
            .header("Content-Type", "application/json")
            .header("X-Keyward-Event", event_type)
            .header("X-Keyward-Delivery", delivery_id.to_string())
            .header("X-Keyward-Timestamp", now.timestamp().to_string())
            .header("X-Keyward-Signature", signature)
            .body(body_bytes)
            .send()
            .await
        {
            Ok(resp) => {
                let code = resp.status().as_u16() as i32;
                let err_msg = if resp.status().is_success() {
                    None
                } else {
                    Some(format!("remote endpoint returned HTTP {code}"))
                };
                (Some(code), err_msg)
            }
            Err(err) => (None, Some(err.to_string())),
        };

        let delivery = WebhookDelivery {
            id: delivery_id,
            webhook_id: webhook.id,
            org_id: webhook.org_id,
            event_type: event_type.to_string(),
            payload: envelope,
            response_status,
            error,
            delivered_at: now,
        };

        self.storage.webhooks.record_delivery(&delivery).await?;
        Ok(delivery)
    }
}
