use super::PostgresStorage;
use crate::domain::error::DomainError;
use crate::domain::federation::{
    DeviceCodeRecord, DeviceCodeStatus, ExternalIdentity, IdentityProvider, ProviderType, ScimToken,
    SsoAuthState,
};
use crate::domain::ids::{
    DeviceCodeId, ExternalIdentityId, IdpId, OrgId, ScimTokenId, UserId,
};
use crate::storage::map_sqlx_error;
use crate::storage::traits::{DeviceCodeRepository, IdpRepository, ScimTokenRepository};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use std::str::FromStr;
use uuid::Uuid;

#[derive(FromRow)]
struct IdpRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    slug: String,
    provider_type: String,
    client_id: String,
    client_secret: String,
    issuer_url: Option<String>,
    authorization_url: String,
    token_url: String,
    userinfo_url: String,
    scopes: sqlx::types::Json<Vec<String>>,
    auto_create_user: bool,
    auto_link_verified_email: bool,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<IdpRow> for IdentityProvider {
    type Error = DomainError;

    fn try_from(r: IdpRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: IdpId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            slug: r.slug,
            provider_type: ProviderType::from_str(&r.provider_type)?,
            client_id: r.client_id,
            client_secret: r.client_secret,
            issuer_url: r.issuer_url,
            authorization_url: r.authorization_url,
            token_url: r.token_url,
            userinfo_url: r.userinfo_url,
            scopes: r.scopes.0,
            auto_create_user: r.auto_create_user,
            auto_link_verified_email: r.auto_link_verified_email,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

#[derive(FromRow)]
struct ExternalIdentityRow {
    id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    provider_id: Uuid,
    provider_subject: String,
    provider_email: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<ExternalIdentityRow> for ExternalIdentity {
    fn from(r: ExternalIdentityRow) -> Self {
        Self {
            id: ExternalIdentityId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            user_id: UserId::from_uuid(r.user_id),
            provider_id: IdpId::from_uuid(r.provider_id),
            provider_subject: r.provider_subject,
            provider_email: r.provider_email,
            created_at: r.created_at,
        }
    }
}

#[derive(FromRow)]
struct SsoStateRow {
    state_hash: String,
    org_id: Uuid,
    provider_id: Uuid,
    pkce_verifier: String,
    nonce: String,
    redirect_after: Option<String>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<SsoStateRow> for SsoAuthState {
    fn from(r: SsoStateRow) -> Self {
        Self {
            state_hash: r.state_hash,
            org_id: OrgId::from_uuid(r.org_id),
            provider_id: IdpId::from_uuid(r.provider_id),
            pkce_verifier: r.pkce_verifier,
            nonce: r.nonce,
            redirect_after: r.redirect_after,
            expires_at: r.expires_at,
            used_at: r.used_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl IdpRepository for PostgresStorage {
    async fn create(&self, idp: &IdentityProvider) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO identity_providers
             (id, org_id, name, slug, provider_type, client_id, client_secret, issuer_url, authorization_url, token_url, userinfo_url, scopes, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(idp.id.as_uuid())
        .bind(idp.org_id.as_uuid())
        .bind(&idp.name)
        .bind(&idp.slug)
        .bind(idp.provider_type.as_str())
        .bind(&idp.client_id)
        .bind(&idp.client_secret)
        .bind(&idp.issuer_url)
        .bind(&idp.authorization_url)
        .bind(&idp.token_url)
        .bind(&idp.userinfo_url)
        .bind(sqlx::types::Json(&idp.scopes))
        .bind(idp.auto_create_user)
        .bind(idp.auto_link_verified_email)
        .bind(idp.enabled)
        .bind(idp.created_at)
        .bind(idp.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: IdpId) -> Result<Option<IdentityProvider>, DomainError> {
        let row = sqlx::query_as::<_, IdpRow>(
            "SELECT id, org_id, name, slug, provider_type, client_id, client_secret, issuer_url, authorization_url, token_url, userinfo_url, scopes, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM identity_providers WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_org_and_slug(
        &self,
        org_id: OrgId,
        slug: &str,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        let row = sqlx::query_as::<_, IdpRow>(
            "SELECT id, org_id, name, slug, provider_type, client_id, client_secret, issuer_url, authorization_url, token_url, userinfo_url, scopes, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM identity_providers WHERE org_id = $1 AND slug = $2",
        )
        .bind(org_id.as_uuid())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<IdentityProvider>, DomainError> {
        let rows = sqlx::query_as::<_, IdpRow>(
            "SELECT id, org_id, name, slug, provider_type, client_id, client_secret, issuer_url, authorization_url, token_url, userinfo_url, scopes, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM identity_providers WHERE org_id = $1 ORDER BY name ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete(&self, id: IdpId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM identity_providers WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_external_identity(&self, link: &ExternalIdentity) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO external_identities (id, org_id, user_id, provider_id, provider_subject, provider_email, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(link.id.as_uuid())
        .bind(link.org_id.as_uuid())
        .bind(link.user_id.as_uuid())
        .bind(link.provider_id.as_uuid())
        .bind(&link.provider_subject)
        .bind(&link.provider_email)
        .bind(link.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_external_identity(
        &self,
        provider_id: IdpId,
        provider_subject: &str,
    ) -> Result<Option<ExternalIdentity>, DomainError> {
        let row = sqlx::query_as::<_, ExternalIdentityRow>(
            "SELECT id, org_id, user_id, provider_id, provider_subject, provider_email, created_at
             FROM external_identities WHERE provider_id = $1 AND provider_subject = $2",
        )
        .bind(provider_id.as_uuid())
        .bind(provider_subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_user_external_identities(
        &self,
        user_id: UserId,
    ) -> Result<Vec<ExternalIdentity>, DomainError> {
        let rows = sqlx::query_as::<_, ExternalIdentityRow>(
            "SELECT id, org_id, user_id, provider_id, provider_subject, provider_email, created_at
             FROM external_identities WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn create_sso_state(&self, st: &SsoAuthState) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO sso_auth_states (state_hash, org_id, provider_id, pkce_verifier, nonce, redirect_after, expires_at, used_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&st.state_hash)
        .bind(st.org_id.as_uuid())
        .bind(st.provider_id.as_uuid())
        .bind(&st.pkce_verifier)
        .bind(&st.nonce)
        .bind(&st.redirect_after)
        .bind(st.expires_at)
        .bind(st.used_at)
        .bind(st.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn consume_sso_state(
        &self,
        state_hash: &str,
        used_at: DateTime<Utc>,
    ) -> Result<Option<SsoAuthState>, DomainError> {
        let row = sqlx::query_as::<_, SsoStateRow>(
            "UPDATE sso_auth_states
             SET used_at = $1
             WHERE state_hash = $2 AND used_at IS NULL
             RETURNING state_hash, org_id, provider_id, pkce_verifier, nonce, redirect_after, expires_at, used_at, created_at",
        )
        .bind(used_at)
        .bind(state_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }
}

#[derive(FromRow)]
struct DeviceCodeRow {
    id: Uuid,
    device_code_hash: String,
    user_code: String,
    client_id: String,
    org_id: Uuid,
    scope: String,
    status: String,
    user_id: Option<Uuid>,
    interval_secs: i32,
    last_polled_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl TryFrom<DeviceCodeRow> for DeviceCodeRecord {
    type Error = DomainError;

    fn try_from(r: DeviceCodeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: DeviceCodeId::from_uuid(r.id),
            device_code_hash: r.device_code_hash,
            user_code: r.user_code,
            client_id: r.client_id,
            org_id: OrgId::from_uuid(r.org_id),
            scope: r.scope,
            status: DeviceCodeStatus::from_str(&r.status)?,
            user_id: r.user_id.map(UserId::from_uuid),
            interval_secs: r.interval_secs,
            last_polled_at: r.last_polled_at,
            expires_at: r.expires_at,
            created_at: r.created_at,
        })
    }
}

#[async_trait]
impl DeviceCodeRepository for PostgresStorage {
    async fn create(&self, record: &DeviceCodeRecord) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO device_codes
             (id, device_code_hash, user_code, client_id, org_id, scope, status, user_id, interval_secs, last_polled_at, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(record.id.as_uuid())
        .bind(&record.device_code_hash)
        .bind(&record.user_code)
        .bind(&record.client_id)
        .bind(record.org_id.as_uuid())
        .bind(&record.scope)
        .bind(record.status.as_str())
        .bind(record.user_id.map(|u| u.as_uuid()))
        .bind(record.interval_secs)
        .bind(record.last_polled_at)
        .bind(record.expires_at)
        .bind(record.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_device_code_hash(
        &self,
        hash: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError> {
        let row = sqlx::query_as::<_, DeviceCodeRow>(
            "SELECT id, device_code_hash, user_code, client_id, org_id, scope, status, user_id, interval_secs, last_polled_at, expires_at, created_at
             FROM device_codes WHERE device_code_hash = $1",
        )
        .bind(hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError> {
        let row = sqlx::query_as::<_, DeviceCodeRow>(
            "SELECT id, device_code_hash, user_code, client_id, org_id, scope, status, user_id, interval_secs, last_polled_at, expires_at, created_at
             FROM device_codes WHERE user_code = $1",
        )
        .bind(user_code)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn update_decision(
        &self,
        id: DeviceCodeId,
        status: DeviceCodeStatus,
        user_id: Option<UserId>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE device_codes SET status = $1, user_id = $2 WHERE id = $3 AND status = 'pending'",
        )
        .bind(status.as_str())
        .bind(user_id.map(|u| u.as_uuid()))
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn touch_polled(
        &self,
        id: DeviceCodeId,
        polled_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE device_codes SET last_polled_at = $1 WHERE id = $2")
            .bind(polled_at)
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn mark_consumed(&self, id: DeviceCodeId) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE device_codes SET status = 'consumed' WHERE id = $1 AND status = 'approved'",
        )
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct ScimTokenRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    token_prefix: String,
    token_hash: String,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<ScimTokenRow> for ScimToken {
    fn from(r: ScimTokenRow) -> Self {
        Self {
            id: ScimTokenId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            token_prefix: r.token_prefix,
            token_hash: r.token_hash,
            last_used_at: r.last_used_at,
            revoked_at: r.revoked_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl ScimTokenRepository for PostgresStorage {
    async fn create(&self, token: &ScimToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO scim_tokens (id, org_id, name, token_prefix, token_hash, last_used_at, revoked_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(token.id.as_uuid())
        .bind(token.org_id.as_uuid())
        .bind(&token.name)
        .bind(&token.token_prefix)
        .bind(&token.token_hash)
        .bind(token.last_used_at)
        .bind(token.revoked_at)
        .bind(token.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<ScimToken>, DomainError> {
        let rows = sqlx::query_as::<_, ScimTokenRow>(
            "SELECT id, org_id, name, token_prefix, token_hash, last_used_at, revoked_at, created_at
             FROM scim_tokens WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_by_prefix(&self, prefix: &str) -> Result<Vec<ScimToken>, DomainError> {
        let rows = sqlx::query_as::<_, ScimTokenRow>(
            "SELECT id, org_id, name, token_prefix, token_hash, last_used_at, revoked_at, created_at
             FROM scim_tokens WHERE token_prefix = $1 AND revoked_at IS NULL",
        )
        .bind(prefix)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn touch_last_used(
        &self,
        id: ScimTokenId,
        used_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE scim_tokens SET last_used_at = $1 WHERE id = $2")
            .bind(used_at)
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke(&self, id: ScimTokenId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE scim_tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}
