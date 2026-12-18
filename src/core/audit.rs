use crate::domain::audit::AuditLogEntry;
use crate::storage::traits::AuditLogRepository;
use std::sync::Arc;
use tracing::warn;

#[derive(Clone)]
pub struct AuditService {
    repo: Arc<dyn AuditLogRepository>,
}

impl AuditService {
    pub fn new(repo: Arc<dyn AuditLogRepository>) -> Self {
        Self { repo }
    }

    /// Best-effort append of an immutable audit log record.
    pub async fn record(&self, entry: AuditLogEntry) {
        if let Err(err) = self.repo.insert(&entry).await {
            warn!(
                event_type = %entry.event_type,
                error = %err,
                "failed to persist audit log entry"
            );
        }
    }
}
