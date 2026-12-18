use crate::domain::ids::{AuditLogId, OrgId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Append-only audit log entry. Keyward never updates or deletes rows in `audit_logs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: AuditLogId,
    pub org_id: Option<OrgId>,
    pub actor_id: Option<String>,
    pub event_type: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

impl AuditLogEntry {
    pub fn new(
        org_id: Option<OrgId>,
        actor_id: Option<String>,
        event_type: impl Into<String>,
        metadata: serde_json::Value,
    ) -> Self {
        Self {
            id: AuditLogId::new(),
            org_id,
            actor_id,
            event_type: event_type.into(),
            ip_address: None,
            user_agent: None,
            metadata,
            created_at: Utc::now(),
        }
    }

    pub fn with_request_context(
        mut self,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> Self {
        self.ip_address = ip_address;
        self.user_agent = user_agent;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditLogFilter {
    pub org_id: Option<OrgId>,
    pub event_type: Option<String>,
    pub actor_id: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogPage {
    pub items: Vec<AuditLogEntry>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}
