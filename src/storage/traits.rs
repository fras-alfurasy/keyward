use crate::domain::audit::{AuditLogEntry, AuditLogFilter, AuditLogPage};
use crate::domain::enterprise_protocols::{
    LdapDirectory, SamlIdentityProvider, SamlServiceProvider, SamlSigningKey,
};
use crate::domain::error::DomainError;
use crate::domain::federation::{
    DeviceCodeRecord, DeviceCodeStatus, ExternalIdentity, IdentityProvider, ScimToken, SsoAuthState,
};
use crate::domain::hook::{HookType, WasmHook};
use crate::domain::ids::{
    AgentDelegationId, BackupCodeId, DeviceCodeId, FlowId, GroupId, IdpId, LdapDirectoryId,
    OAuthClientRecordId, OrgDomainId, OrgId, PasskeyRecordId, PatId, PermissionId, ProjectId,
    RefreshTokenId, RoleId, SamlIdpId, SamlSpId, ScimTokenId, SessionId, TokenFamilyId, UserId,
    VerificationTokenId, WasmHookId, WebAuthnChallengeId, WebhookId,
};
use crate::domain::lifecycle::{
    OutboxMessage, TokenPurpose, VerificationToken, WebhookDelivery, WebhookEndpoint,
};
use crate::domain::oauth::{
    AgentDelegation, AuthorizationCode, OAuthClient, RefreshToken, SigningKeyRecord,
};
use crate::domain::org::{Organization, Project};
use crate::domain::policy::{OrgDomain, OrgPolicy, PersonalAccessToken};
use crate::domain::rbac::{
    EffectiveAccess, Group, GroupMember, GroupRole, Permission, Role, RolePermission, UserRole,
};
use crate::domain::session::{AuthFlowRecord, Session};
use crate::domain::user::{
    User, UserBackupCode, UserCredential, UserPasskey, UserTotp, WebAuthnChallenge,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

#[async_trait]
pub trait OrgRepository: Send + Sync {
    async fn create(&self, org: &Organization) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: OrgId) -> Result<Option<Organization>, DomainError>;
    async fn get_by_slug(&self, slug: &str) -> Result<Option<Organization>, DomainError>;
    async fn list(&self) -> Result<Vec<Organization>, DomainError>;
    async fn update(&self, org: &Organization) -> Result<(), DomainError>;
    async fn delete(&self, id: OrgId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait ProjectRepository: Send + Sync {
    async fn create(&self, project: &Project) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: ProjectId) -> Result<Option<Project>, DomainError>;
    async fn get_by_slug(&self, org_id: OrgId, slug: &str) -> Result<Option<Project>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<Project>, DomainError>;
    async fn update(&self, project: &Project) -> Result<(), DomainError>;
    async fn delete(&self, id: ProjectId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn create_with_credential(
        &self,
        user: &User,
        credential: Option<&UserCredential>,
    ) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: UserId) -> Result<Option<User>, DomainError>;
    async fn get_by_email(
        &self,
        org_id: OrgId,
        email: &str,
    ) -> Result<Option<User>, DomainError>;
    async fn get_by_username(
        &self,
        org_id: OrgId,
        username: &str,
    ) -> Result<Option<User>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<User>, DomainError>;
    async fn update(&self, user: &User) -> Result<(), DomainError>;
    async fn delete(&self, id: UserId) -> Result<bool, DomainError>;
    async fn get_credential(&self, user_id: UserId) -> Result<Option<UserCredential>, DomainError>;
    async fn upsert_credential(&self, credential: &UserCredential) -> Result<(), DomainError>;
    async fn set_lockout_state(
        &self,
        user_id: UserId,
        failed_attempts: i32,
        locked_until: Option<DateTime<Utc>>,
    ) -> Result<(), DomainError>;
}

#[async_trait]
pub trait RoleRepository: Send + Sync {
    async fn create(&self, role: &Role) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: RoleId) -> Result<Option<Role>, DomainError>;
    async fn get_by_name(
        &self,
        project_id: ProjectId,
        name: &str,
    ) -> Result<Option<Role>, DomainError>;
    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<Role>, DomainError>;
    async fn update_description(
        &self,
        id: RoleId,
        description: Option<&str>,
    ) -> Result<(), DomainError>;
    async fn delete(&self, id: RoleId) -> Result<bool, DomainError>;
    async fn assign_user(&self, user_role: &UserRole) -> Result<(), DomainError>;
    async fn revoke_user(&self, user_id: UserId, role_id: RoleId) -> Result<bool, DomainError>;
    async fn list_user_roles(
        &self,
        user_id: UserId,
        project_id: Option<ProjectId>,
    ) -> Result<Vec<Role>, DomainError>;
}

#[async_trait]
pub trait ClientRepository: Send + Sync {
    async fn create(&self, client: &OAuthClient) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: OAuthClientRecordId) -> Result<Option<OAuthClient>, DomainError>;
    async fn get_by_client_id(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError>;
    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<OAuthClient>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<OAuthClient>, DomainError>;
    async fn update(&self, client: &OAuthClient) -> Result<(), DomainError>;
    async fn delete(&self, id: OAuthClientRecordId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait AuthCodeRepository: Send + Sync {
    async fn create(&self, code: &AuthorizationCode) -> Result<(), DomainError>;
    async fn get_by_hash(&self, code_hash: &str) -> Result<Option<AuthorizationCode>, DomainError>;
    /// Atomically marks an unused authorization code as used. Returns `true` if marked, `false` if already used or missing.
    async fn mark_used(&self, code_hash: &str, used_at: DateTime<Utc>)
        -> Result<bool, DomainError>;
}

#[async_trait]
pub trait RefreshTokenRepository: Send + Sync {
    async fn create(&self, token: &RefreshToken) -> Result<(), DomainError>;
    async fn get_by_hash(&self, token_hash: &str) -> Result<Option<RefreshToken>, DomainError>;
    /// Atomically rotates an active refresh token by marking it replaced & revoked and inserting the successor.
    /// Returns `true` if rotation succeeded, `false` if the old token was already rotated/revoked (indicating reuse!).
    async fn rotate(
        &self,
        old_id: RefreshTokenId,
        new_token: &RefreshToken,
        rotated_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
    async fn revoke_by_id(
        &self,
        id: RefreshTokenId,
        revoked_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
    async fn revoke_family(
        &self,
        family_id: TokenFamilyId,
        revoked_at: DateTime<Utc>,
    ) -> Result<u64, DomainError>;
}

#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn create(&self, session: &Session) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: SessionId) -> Result<Option<Session>, DomainError>;
    async fn get_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, DomainError>;
    async fn list_active_by_user(
        &self,
        user_id: UserId,
        now: DateTime<Utc>,
    ) -> Result<Vec<Session>, DomainError>;
    async fn revoke(&self, id: SessionId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError>;
    async fn revoke_all_for_user(
        &self,
        user_id: UserId,
        revoked_at: DateTime<Utc>,
    ) -> Result<u64, DomainError>;
}

#[async_trait]
pub trait SigningKeyRepository: Send + Sync {
    async fn create(&self, key: &SigningKeyRecord) -> Result<(), DomainError>;
    async fn get_active(&self) -> Result<Option<SigningKeyRecord>, DomainError>;
    async fn list_all(&self) -> Result<Vec<SigningKeyRecord>, DomainError>;
    async fn retire_all_active(&self, retired_at: DateTime<Utc>) -> Result<u64, DomainError>;
}

/// Strictly append-only audit log repository. No update or delete methods are permitted.
#[async_trait]
pub trait AuditLogRepository: Send + Sync {
    async fn insert(&self, entry: &AuditLogEntry) -> Result<(), DomainError>;
    async fn list(
        &self,
        org_id: Option<OrgId>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditLogEntry>, DomainError>;
    async fn query(&self, filter: &AuditLogFilter) -> Result<AuditLogPage, DomainError>;
}

#[async_trait]
pub trait PasskeyRepository: Send + Sync {
    async fn create_passkey(&self, passkey: &UserPasskey) -> Result<(), DomainError>;
    async fn list_user_passkeys(&self, user_id: UserId) -> Result<Vec<UserPasskey>, DomainError>;
    async fn update_passkey_state(
        &self,
        id: PasskeyRecordId,
        passkey_json: &serde_json::Value,
        last_used_at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    async fn delete_passkey(
        &self,
        id: PasskeyRecordId,
        user_id: UserId,
    ) -> Result<bool, DomainError>;
    async fn create_challenge(&self, challenge: &WebAuthnChallenge) -> Result<(), DomainError>;
    async fn get_challenge(
        &self,
        id: WebAuthnChallengeId,
    ) -> Result<Option<WebAuthnChallenge>, DomainError>;
    async fn mark_challenge_used(
        &self,
        id: WebAuthnChallengeId,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait TotpRepository: Send + Sync {
    async fn upsert_totp_and_replace_backup_codes(
        &self,
        totp: &UserTotp,
        backup_codes: &[UserBackupCode],
    ) -> Result<(), DomainError>;
    async fn get_totp(&self, user_id: UserId) -> Result<Option<UserTotp>, DomainError>;
    async fn enable_totp(
        &self,
        user_id: UserId,
        verified_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
    async fn list_unused_backup_codes(
        &self,
        user_id: UserId,
    ) -> Result<Vec<UserBackupCode>, DomainError>;
    async fn mark_backup_code_used(
        &self,
        id: BackupCodeId,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait WasmHookRepository: Send + Sync {
    async fn create(&self, hook: &WasmHook) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: WasmHookId) -> Result<Option<WasmHook>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<WasmHook>, DomainError>;
    async fn list_enabled_by_org_and_type(
        &self,
        org_id: OrgId,
        hook_type: HookType,
    ) -> Result<Vec<WasmHook>, DomainError>;
    async fn delete(&self, id: WasmHookId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait AuthFlowRepository: Send + Sync {
    async fn create(&self, flow: &AuthFlowRecord) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: FlowId) -> Result<Option<AuthFlowRecord>, DomainError>;
    async fn update(&self, flow: &AuthFlowRecord) -> Result<(), DomainError>;
}

#[async_trait]
pub trait HealthRepository: Send + Sync {
    async fn ping(&self) -> Result<(), DomainError>;
}

#[async_trait]
pub trait PermissionRepository: Send + Sync {
    async fn create(&self, perm: &Permission) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: PermissionId) -> Result<Option<Permission>, DomainError>;
    async fn get_by_name(
        &self,
        project_id: ProjectId,
        name: &str,
    ) -> Result<Option<Permission>, DomainError>;
    async fn list_by_project(&self, project_id: ProjectId) -> Result<Vec<Permission>, DomainError>;
    async fn delete(&self, id: PermissionId) -> Result<bool, DomainError>;
    async fn attach_to_role(&self, binding: &RolePermission) -> Result<(), DomainError>;
    async fn detach_from_role(
        &self,
        role_id: RoleId,
        permission_id: PermissionId,
    ) -> Result<bool, DomainError>;
    async fn list_role_permissions(&self, role_id: RoleId) -> Result<Vec<Permission>, DomainError>;
    /// Resolves effective roles (direct user roles + group-inherited roles) and deduplicated permissions for a user in a project.
    async fn resolve_effective_access(
        &self,
        user_id: UserId,
        project_id: ProjectId,
    ) -> Result<EffectiveAccess, DomainError>;
}

#[async_trait]
pub trait GroupRepository: Send + Sync {
    async fn create(&self, group: &Group) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: GroupId) -> Result<Option<Group>, DomainError>;
    async fn get_by_name(&self, org_id: OrgId, name: &str) -> Result<Option<Group>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<Group>, DomainError>;
    async fn delete(&self, id: GroupId) -> Result<bool, DomainError>;
    async fn add_member(&self, member: &GroupMember) -> Result<(), DomainError>;
    async fn remove_member(&self, group_id: GroupId, user_id: UserId) -> Result<bool, DomainError>;
    async fn list_members(&self, group_id: GroupId) -> Result<Vec<User>, DomainError>;
    async fn list_user_groups(&self, user_id: UserId) -> Result<Vec<Group>, DomainError>;
    async fn assign_role(&self, binding: &GroupRole) -> Result<(), DomainError>;
    async fn revoke_role(&self, group_id: GroupId, role_id: RoleId) -> Result<bool, DomainError>;
    async fn list_group_roles(&self, group_id: GroupId) -> Result<Vec<Role>, DomainError>;
}

#[async_trait]
pub trait OrgPolicyRepository: Send + Sync {
    async fn get_by_org(&self, org_id: OrgId) -> Result<Option<OrgPolicy>, DomainError>;
    async fn upsert(&self, policy: &OrgPolicy) -> Result<(), DomainError>;
}

#[async_trait]
pub trait OrgDomainRepository: Send + Sync {
    async fn create(&self, domain: &OrgDomain) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: OrgDomainId) -> Result<Option<OrgDomain>, DomainError>;
    async fn get_verified_by_domain(&self, domain: &str) -> Result<Option<OrgDomain>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<OrgDomain>, DomainError>;
    async fn mark_verified(
        &self,
        id: OrgDomainId,
        verified_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
    async fn delete(&self, id: OrgDomainId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait PatRepository: Send + Sync {
    async fn create(&self, pat: &PersonalAccessToken) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: PatId) -> Result<Option<PersonalAccessToken>, DomainError>;
    async fn list_by_prefix(
        &self,
        token_prefix: &str,
    ) -> Result<Vec<PersonalAccessToken>, DomainError>;
    async fn list_by_user(&self, user_id: UserId) -> Result<Vec<PersonalAccessToken>, DomainError>;
    async fn touch_last_used(
        &self,
        id: PatId,
        used_at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    async fn revoke(&self, id: PatId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait VerificationTokenRepository: Send + Sync {
    async fn create(&self, token: &VerificationToken) -> Result<(), DomainError>;
    async fn get_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<VerificationToken>, DomainError>;
    async fn get_latest_by_email_and_purpose(
        &self,
        org_id: OrgId,
        email: &str,
        purpose: TokenPurpose,
    ) -> Result<Option<VerificationToken>, DomainError>;
    async fn mark_used(
        &self,
        id: VerificationTokenId,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait WebhookRepository: Send + Sync {
    async fn create(&self, webhook: &WebhookEndpoint) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: WebhookId) -> Result<Option<WebhookEndpoint>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<WebhookEndpoint>, DomainError>;
    async fn list_enabled_by_org(&self, org_id: OrgId) -> Result<Vec<WebhookEndpoint>, DomainError>;
    async fn delete(&self, id: WebhookId) -> Result<bool, DomainError>;
    async fn record_delivery(&self, delivery: &WebhookDelivery) -> Result<(), DomainError>;
    async fn list_deliveries(
        &self,
        webhook_id: WebhookId,
        limit: i64,
    ) -> Result<Vec<WebhookDelivery>, DomainError>;
}

#[async_trait]
pub trait OutboxRepository: Send + Sync {
    async fn insert(&self, msg: &OutboxMessage) -> Result<(), DomainError>;
    async fn list_by_org(&self, org_id: OrgId, limit: i64) -> Result<Vec<OutboxMessage>, DomainError>;
    async fn clear_by_org(&self, org_id: OrgId) -> Result<u64, DomainError>;
}

#[async_trait]
pub trait IdpRepository: Send + Sync {
    async fn create(&self, idp: &IdentityProvider) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: IdpId) -> Result<Option<IdentityProvider>, DomainError>;
    async fn get_by_org_and_slug(
        &self,
        org_id: OrgId,
        slug: &str,
    ) -> Result<Option<IdentityProvider>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<IdentityProvider>, DomainError>;
    async fn delete(&self, id: IdpId) -> Result<bool, DomainError>;
    async fn create_external_identity(&self, link: &ExternalIdentity) -> Result<(), DomainError>;
    async fn get_external_identity(
        &self,
        provider_id: IdpId,
        provider_subject: &str,
    ) -> Result<Option<ExternalIdentity>, DomainError>;
    async fn list_user_external_identities(
        &self,
        user_id: UserId,
    ) -> Result<Vec<ExternalIdentity>, DomainError>;
    async fn create_sso_state(&self, state: &SsoAuthState) -> Result<(), DomainError>;
    async fn consume_sso_state(
        &self,
        state_hash: &str,
        used_at: DateTime<Utc>,
    ) -> Result<Option<SsoAuthState>, DomainError>;
}

#[async_trait]
pub trait DeviceCodeRepository: Send + Sync {
    async fn create(&self, record: &DeviceCodeRecord) -> Result<(), DomainError>;
    async fn get_by_device_code_hash(
        &self,
        hash: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError>;
    async fn get_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError>;
    async fn update_decision(
        &self,
        id: DeviceCodeId,
        status: DeviceCodeStatus,
        user_id: Option<UserId>,
    ) -> Result<bool, DomainError>;
    async fn touch_polled(
        &self,
        id: DeviceCodeId,
        polled_at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    async fn mark_consumed(&self, id: DeviceCodeId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait ScimTokenRepository: Send + Sync {
    async fn create(&self, token: &ScimToken) -> Result<(), DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<ScimToken>, DomainError>;
    async fn list_by_prefix(&self, prefix: &str) -> Result<Vec<ScimToken>, DomainError>;
    async fn touch_last_used(
        &self,
        id: ScimTokenId,
        used_at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    async fn revoke(&self, id: ScimTokenId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait LdapDirectoryRepository: Send + Sync {
    async fn create(&self, dir: &LdapDirectory) -> Result<(), DomainError>;
    async fn get_by_id(&self, id: LdapDirectoryId) -> Result<Option<LdapDirectory>, DomainError>;
    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<LdapDirectory>, DomainError>;
    async fn list_enabled_by_org(&self, org_id: OrgId) -> Result<Vec<LdapDirectory>, DomainError>;
    async fn list_all_periodic(&self) -> Result<Vec<LdapDirectory>, DomainError>;
    async fn mark_synced(
        &self,
        id: LdapDirectoryId,
        synced_at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    async fn delete(&self, id: LdapDirectoryId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait SamlRepository: Send + Sync {
    async fn create_key(&self, key: &SamlSigningKey) -> Result<(), DomainError>;
    async fn get_active_key(&self) -> Result<Option<SamlSigningKey>, DomainError>;
    async fn list_keys(&self) -> Result<Vec<SamlSigningKey>, DomainError>;
    async fn retire_all_active_keys(&self, retired_at: DateTime<Utc>) -> Result<u64, DomainError>;

    async fn create_sp(&self, sp: &SamlServiceProvider) -> Result<(), DomainError>;
    async fn get_sp_by_id(&self, id: SamlSpId) -> Result<Option<SamlServiceProvider>, DomainError>;
    async fn get_sp_by_entity_id(
        &self,
        org_id: OrgId,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>, DomainError>;
    async fn list_sps_by_org(&self, org_id: OrgId) -> Result<Vec<SamlServiceProvider>, DomainError>;
    async fn delete_sp(&self, id: SamlSpId) -> Result<bool, DomainError>;

    async fn create_idp(&self, idp: &SamlIdentityProvider) -> Result<(), DomainError>;
    async fn get_idp_by_id(
        &self,
        id: SamlIdpId,
    ) -> Result<Option<SamlIdentityProvider>, DomainError>;
    async fn get_idp_by_org_and_slug(
        &self,
        org_id: OrgId,
        slug: &str,
    ) -> Result<Option<SamlIdentityProvider>, DomainError>;
    async fn list_idps_by_org(
        &self,
        org_id: OrgId,
    ) -> Result<Vec<SamlIdentityProvider>, DomainError>;
    async fn delete_idp(&self, id: SamlIdpId) -> Result<bool, DomainError>;
}

#[async_trait]
pub trait AgentDelegationRepository: Send + Sync {
    async fn create(&self, delegation: &AgentDelegation) -> Result<(), DomainError>;
    async fn get_by_id(
        &self,
        id: AgentDelegationId,
    ) -> Result<Option<AgentDelegation>, DomainError>;
    async fn get_by_jti(&self, token_jti: &str) -> Result<Option<AgentDelegation>, DomainError>;
    async fn list_by_org(
        &self,
        org_id: OrgId,
        limit: i64,
    ) -> Result<Vec<AgentDelegation>, DomainError>;
    async fn list_by_user(
        &self,
        user_id: UserId,
        limit: i64,
    ) -> Result<Vec<AgentDelegation>, DomainError>;
    async fn revoke(
        &self,
        id: AgentDelegationId,
        revoked_at: DateTime<Utc>,
        revoked_by: &str,
    ) -> Result<bool, DomainError>;
    async fn revoke_by_user_and_id(
        &self,
        user_id: UserId,
        id: AgentDelegationId,
        revoked_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
    async fn revoke_all_for_agent(
        &self,
        org_id: OrgId,
        agent_client_id: &str,
        revoked_at: DateTime<Utc>,
        revoked_by: &str,
    ) -> Result<u64, DomainError>;
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct PurgeReport {
    pub sessions: u64,
    pub authorization_codes: u64,
    pub refresh_tokens: u64,
    pub auth_flows: u64,
    pub verification_tokens: u64,
    pub sso_auth_states: u64,
    pub device_codes: u64,
    pub agent_delegations: u64,
    pub outbox_messages: u64,
}

impl PurgeReport {
    pub fn total(&self) -> u64 {
        self.sessions
            + self.authorization_codes
            + self.refresh_tokens
            + self.auth_flows
            + self.verification_tokens
            + self.sso_auth_states
            + self.device_codes
            + self.agent_delegations
            + self.outbox_messages
    }
}

/// Background maintenance repository that purges expired ephemeral records
/// without ever touching append-only `audit_logs`.
#[async_trait]
pub trait MaintenanceRepository: Send + Sync {
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<PurgeReport, DomainError>;
}
