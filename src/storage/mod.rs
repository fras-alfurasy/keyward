pub mod traits;

#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

use crate::domain::error::DomainError;
use crate::storage::traits::{
    AgentDelegationRepository, AuditLogRepository, AuthCodeRepository, AuthFlowRepository,
    ClientRepository, DeviceCodeRepository, GroupRepository, HealthRepository, IdpRepository,
    LdapDirectoryRepository, MaintenanceRepository, OrgDomainRepository, OrgPolicyRepository,
    OrgRepository, OutboxRepository, PasskeyRepository, PatRepository, PermissionRepository,
    ProjectRepository, RefreshTokenRepository, RoleRepository, SamlRepository, ScimTokenRepository,
    SessionRepository, SigningKeyRepository, TotpRepository, UserRepository,
    VerificationTokenRepository, WasmHookRepository, WebhookRepository,
};
use anyhow::{bail, Result};
use std::sync::Arc;

#[derive(Clone)]
pub struct Storage {
    pub orgs: Arc<dyn OrgRepository>,
    pub projects: Arc<dyn ProjectRepository>,
    pub users: Arc<dyn UserRepository>,
    pub roles: Arc<dyn RoleRepository>,
    pub clients: Arc<dyn ClientRepository>,
    pub auth_codes: Arc<dyn AuthCodeRepository>,
    pub refresh_tokens: Arc<dyn RefreshTokenRepository>,
    pub sessions: Arc<dyn SessionRepository>,
    pub signing_keys: Arc<dyn SigningKeyRepository>,
    pub audit_logs: Arc<dyn AuditLogRepository>,
    pub passkeys: Arc<dyn PasskeyRepository>,
    pub totp: Arc<dyn TotpRepository>,
    pub wasm_hooks: Arc<dyn WasmHookRepository>,
    pub auth_flows: Arc<dyn AuthFlowRepository>,
    pub health: Arc<dyn HealthRepository>,
    pub permissions: Arc<dyn PermissionRepository>,
    pub groups: Arc<dyn GroupRepository>,
    pub org_policies: Arc<dyn OrgPolicyRepository>,
    pub org_domains: Arc<dyn OrgDomainRepository>,
    pub pats: Arc<dyn PatRepository>,
    pub verification_tokens: Arc<dyn VerificationTokenRepository>,
    pub webhooks: Arc<dyn WebhookRepository>,
    pub outbox: Arc<dyn OutboxRepository>,
    pub idps: Arc<dyn IdpRepository>,
    pub device_codes: Arc<dyn DeviceCodeRepository>,
    pub scim_tokens: Arc<dyn ScimTokenRepository>,
    pub ldap_directories: Arc<dyn LdapDirectoryRepository>,
    pub saml: Arc<dyn SamlRepository>,
    pub agent_delegations: Arc<dyn AgentDelegationRepository>,
    pub maintenance: Arc<dyn MaintenanceRepository>,
}

impl Storage {
    pub async fn connect_and_migrate(database_url: &str) -> Result<Self> {
        Self::connect_and_migrate_with_max_connections(database_url, 16).await
    }

    pub async fn connect_and_migrate_with_max_connections(
        database_url: &str,
        max_connections: u32,
    ) -> Result<Self> {
        let lower = database_url.to_ascii_lowercase();

        #[cfg(feature = "sqlite")]
        if lower.starts_with("sqlite:") {
            let backend = Arc::new(
                sqlite::SqliteStorage::connect_and_migrate_with_max_connections(
                    database_url,
                    max_connections,
                )
                .await?,
            );
            return Ok(Self::from_backend(backend));
        }

        #[cfg(feature = "postgres")]
        if lower.starts_with("postgres:") || lower.starts_with("postgresql:") {
            let backend = Arc::new(
                postgres::PostgresStorage::connect_and_migrate_with_max_connections(
                    database_url,
                    max_connections,
                )
                .await?,
            );
            return Ok(Self::from_backend(backend));
        }

        bail!(
            "unsupported or feature-disabled database_url '{}'; check enabled Cargo features (`sqlite` / `postgres`)",
            database_url
        )
    }

    pub fn from_backend<T>(backend: Arc<T>) -> Self
    where
        T: OrgRepository
            + ProjectRepository
            + UserRepository
            + RoleRepository
            + ClientRepository
            + AuthCodeRepository
            + RefreshTokenRepository
            + SessionRepository
            + SigningKeyRepository
            + AuditLogRepository
            + PasskeyRepository
            + TotpRepository
            + WasmHookRepository
            + AuthFlowRepository
            + HealthRepository
            + PermissionRepository
            + GroupRepository
            + OrgPolicyRepository
            + OrgDomainRepository
            + PatRepository
            + VerificationTokenRepository
            + WebhookRepository
            + OutboxRepository
            + IdpRepository
            + DeviceCodeRepository
            + ScimTokenRepository
            + LdapDirectoryRepository
            + SamlRepository
            + AgentDelegationRepository
            + MaintenanceRepository
            + 'static,
    {
        Self {
            orgs: backend.clone(),
            projects: backend.clone(),
            users: backend.clone(),
            roles: backend.clone(),
            clients: backend.clone(),
            auth_codes: backend.clone(),
            refresh_tokens: backend.clone(),
            sessions: backend.clone(),
            signing_keys: backend.clone(),
            audit_logs: backend.clone(),
            passkeys: backend.clone(),
            totp: backend.clone(),
            wasm_hooks: backend.clone(),
            auth_flows: backend.clone(),
            health: backend.clone(),
            permissions: backend.clone(),
            groups: backend.clone(),
            org_policies: backend.clone(),
            org_domains: backend.clone(),
            pats: backend.clone(),
            verification_tokens: backend.clone(),
            webhooks: backend.clone(),
            outbox: backend.clone(),
            idps: backend.clone(),
            device_codes: backend.clone(),
            scim_tokens: backend.clone(),
            ldap_directories: backend.clone(),
            saml: backend.clone(),
            agent_delegations: backend.clone(),
            maintenance: backend,
        }
    }
}

pub(crate) fn map_sqlx_error(err: sqlx::Error) -> DomainError {
    match &err {
        sqlx::Error::Database(db_err) => {
            if db_err.is_unique_violation() {
                return DomainError::Conflict(db_err.message().to_string());
            }
            if db_err.is_foreign_key_violation() {
                return DomainError::InvalidRequest(format!(
                    "referenced entity does not exist: {}",
                    db_err.message()
                ));
            }
            DomainError::Storage(db_err.message().to_string())
        }
        sqlx::Error::RowNotFound => DomainError::NotFound("record not found".to_string()),
        _ => DomainError::Storage(err.to_string()),
    }
}
