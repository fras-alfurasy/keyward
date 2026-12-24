use super::{fmt_dt, parse_dt, parse_id, SqliteStorage};
use crate::domain::error::DomainError;
use crate::domain::federation::{
    DeviceCodeRecord, DeviceCodeStatus, ExternalIdentity, IdentityProvider, ProviderType, ScimToken,
    SsoAuthState,
};
use crate::domain::ids::{DeviceCodeId, IdpId, OrgId, ScimTokenId, UserId};
use crate::storage::map_sqlx_error;
use crate::storage::traits::{DeviceCodeRepository, IdpRepository, ScimTokenRepository};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use std::str::FromStr;

#[derive(FromRow)]
struct IdpRow {
    id: String,
    org_id: String,
    name: String,
    slug: String,
    provider_type: String,
    client_id: String,
    client_secret: String,
    issuer_url: Option<String>,
    authorization_url: String,
    token_url: String,
    userinfo_url: String,
    scopes: String,
    auto_create_user: i64,
    auto_link_verified_email: i64,
    enabled: i64,
    created_at: String,
    updated_at: String,
}

impl TryFrom<IdpRow> for IdentityProvider {
    type Error = DomainError;

    fn try_from(r: IdpRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            slug: r.slug,
            provider_type: ProviderType::from_str(&r.provider_type)?,
            client_id: r.client_id,
            client_secret: r.client_secret,
            issuer_url: r.issuer_url,
            authorization_url: r.authorization_url,
            token_url: r.token_url,
            userinfo_url: r.userinfo_url,
            scopes: serde_json::from_str(&r.scopes)
                .map_err(|e| DomainError::Storage(format!("invalid idp scopes json: {e}")))?,
            auto_create_user: r.auto_create_user != 0,
            auto_link_verified_email: r.auto_link_verified_email != 0,
            enabled: r.enabled != 0,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct ExternalIdentityRow {
    id: String,
    org_id: String,
    user_id: String,
    provider_id: String,
    provider_subject: String,
    provider_email: Option<String>,
    created_at: String,
}

impl TryFrom<ExternalIdentityRow> for ExternalIdentity {
    type Error = DomainError;

    fn try_from(r: ExternalIdentityRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            user_id: parse_id(&r.user_id)?,
            provider_id: parse_id(&r.provider_id)?,
            provider_subject: r.provider_subject,
            provider_email: r.provider_email,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[derive(FromRow)]
struct SsoStateRow {
    state_hash: String,
    org_id: String,
    provider_id: String,
    pkce_verifier: String,
    nonce: String,
    redirect_after: Option<String>,
    expires_at: String,
    used_at: Option<String>,
    created_at: String,
}

impl TryFrom<SsoStateRow> for SsoAuthState {
    type Error = DomainError;

    fn try_from(r: SsoStateRow) -> Result<Self, Self::Error> {
        Ok(Self {
            state_hash: r.state_hash,
            org_id: parse_id(&r.org_id)?,
            provider_id: parse_id(&r.provider_id)?,
            pkce_verifier: r.pkce_verifier,
            nonce: r.nonce,
            redirect_after: r.redirect_after,
            expires_at: parse_dt(&r.expires_at)?,
            used_at: r.used_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl IdpRepository for SqliteStorage {
    async fn create(&self, idp: &IdentityProvider) -> Result<(), DomainError> {
        let scopes = serde_json::to_string(&idp.scopes)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO identity_providers
             (id, org_id, name, slug, provider_type, client_id, client_secret, issuer_url, authorization_url, token_url, userinfo_url, scopes, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(idp.id.to_string())
        .bind(idp.org_id.to_string())
        .bind(&idp.name)
        .bind(&idp.slug)
        .bind(idp.provider_type.as_str())
        .bind(&idp.client_id)
        .bind(&idp.client_secret)
        .bind(&idp.issuer_url)
        .bind(&idp.authorization_url)
        .bind(&idp.token_url)
        .bind(&idp.userinfo_url)
        .bind(scopes)
        .bind(if idp.auto_create_user { 1_i64 } else { 0_i64 })
        .bind(if idp.auto_link_verified_email { 1_i64 } else { 0_i64 })
        .bind(if idp.enabled { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(idp.created_at))
        .bind(fmt_dt(idp.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: IdpId) -> Result<Option<IdentityProvider>, DomainError> {
        let row = sqlx::query_as::<_, IdpRow>(
            "SELECT id, org_id, name, slug, provider_type, client_id, client_secret, issuer_url, authorization_url, token_url, userinfo_url, scopes, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM identity_providers WHERE id = ?",
        )
        .bind(id.to_string())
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
             FROM identity_providers WHERE org_id = ? AND slug = ?",
        )
        .bind(org_id.to_string())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<IdentityProvider>, DomainError> {
        let rows = sqlx::query_as::<_, IdpRow>(
            "SELECT id, org_id, name, slug, provider_type, client_id, client_secret, issuer_url, authorization_url, token_url, userinfo_url, scopes, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM identity_providers WHERE org_id = ? ORDER BY name ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete(&self, id: IdpId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM identity_providers WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_external_identity(&self, link: &ExternalIdentity) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO external_identities (id, org_id, user_id, provider_id, provider_subject, provider_email, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(link.id.to_string())
        .bind(link.org_id.to_string())
        .bind(link.user_id.to_string())
        .bind(link.provider_id.to_string())
        .bind(&link.provider_subject)
        .bind(&link.provider_email)
        .bind(fmt_dt(link.created_at))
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
             FROM external_identities WHERE provider_id = ? AND provider_subject = ?",
        )
        .bind(provider_id.to_string())
        .bind(provider_subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_user_external_identities(
        &self,
        user_id: UserId,
    ) -> Result<Vec<ExternalIdentity>, DomainError> {
        let rows = sqlx::query_as::<_, ExternalIdentityRow>(
            "SELECT id, org_id, user_id, provider_id, provider_subject, provider_email, created_at
             FROM external_identities WHERE user_id = ? ORDER BY created_at DESC",
        )
        .bind(user_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn create_sso_state(&self, st: &SsoAuthState) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO sso_auth_states (state_hash, org_id, provider_id, pkce_verifier, nonce, redirect_after, expires_at, used_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&st.state_hash)
        .bind(st.org_id.to_string())
        .bind(st.provider_id.to_string())
        .bind(&st.pkce_verifier)
        .bind(&st.nonce)
        .bind(&st.redirect_after)
        .bind(fmt_dt(st.expires_at))
        .bind(st.used_at.map(fmt_dt))
        .bind(fmt_dt(st.created_at))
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
        let res = sqlx::query(
            "UPDATE sso_auth_states SET used_at = ? WHERE state_hash = ? AND used_at IS NULL",
        )
        .bind(fmt_dt(used_at))
        .bind(state_hash)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        let row = sqlx::query_as::<_, SsoStateRow>(
            "SELECT state_hash, org_id, provider_id, pkce_verifier, nonce, redirect_after, expires_at, used_at, created_at
             FROM sso_auth_states WHERE state_hash = ?",
        )
        .bind(state_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }
}

#[derive(FromRow)]
struct DeviceCodeRow {
    id: String,
    device_code_hash: String,
    user_code: String,
    client_id: String,
    org_id: String,
    scope: String,
    status: String,
    user_id: Option<String>,
    interval_secs: i64,
    last_polled_at: Option<String>,
    expires_at: String,
    created_at: String,
}

impl TryFrom<DeviceCodeRow> for DeviceCodeRecord {
    type Error = DomainError;

    fn try_from(r: DeviceCodeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            device_code_hash: r.device_code_hash,
            user_code: r.user_code,
            client_id: r.client_id,
            org_id: parse_id(&r.org_id)?,
            scope: r.scope,
            status: DeviceCodeStatus::from_str(&r.status)?,
            user_id: r.user_id.as_deref().map(parse_id).transpose()?,
            interval_secs: r.interval_secs as i32,
            last_polled_at: r.last_polled_at.as_deref().map(parse_dt).transpose()?,
            expires_at: parse_dt(&r.expires_at)?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl DeviceCodeRepository for SqliteStorage {
    async fn create(&self, record: &DeviceCodeRecord) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO device_codes
             (id, device_code_hash, user_code, client_id, org_id, scope, status, user_id, interval_secs, last_polled_at, expires_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(record.id.to_string())
        .bind(&record.device_code_hash)
        .bind(&record.user_code)
        .bind(&record.client_id)
        .bind(record.org_id.to_string())
        .bind(&record.scope)
        .bind(record.status.as_str())
        .bind(record.user_id.map(|u| u.to_string()))
        .bind(record.interval_secs as i64)
        .bind(record.last_polled_at.map(fmt_dt))
        .bind(fmt_dt(record.expires_at))
        .bind(fmt_dt(record.created_at))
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
             FROM device_codes WHERE device_code_hash = ?",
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
             FROM device_codes WHERE user_code = ?",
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
            "UPDATE device_codes SET status = ?, user_id = ? WHERE id = ? AND status = 'pending'",
        )
        .bind(status.as_str())
        .bind(user_id.map(|u| u.to_string()))
        .bind(id.to_string())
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
        sqlx::query("UPDATE device_codes SET last_polled_at = ? WHERE id = ?")
            .bind(fmt_dt(polled_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn mark_consumed(&self, id: DeviceCodeId) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE device_codes SET status = 'consumed' WHERE id = ? AND status = 'approved'",
        )
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct ScimTokenRow {
    id: String,
    org_id: String,
    name: String,
    token_prefix: String,
    token_hash: String,
    last_used_at: Option<String>,
    revoked_at: Option<String>,
    created_at: String,
}

impl TryFrom<ScimTokenRow> for ScimToken {
    type Error = DomainError;

    fn try_from(r: ScimTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            token_prefix: r.token_prefix,
            token_hash: r.token_hash,
            last_used_at: r.last_used_at.as_deref().map(parse_dt).transpose()?,
            revoked_at: r.revoked_at.as_deref().map(parse_dt).transpose()?,
            created_at: parse_dt(&r.created_at)?,
        })
    }
}

#[async_trait]
impl ScimTokenRepository for SqliteStorage {
    async fn create(&self, token: &ScimToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO scim_tokens (id, org_id, name, token_prefix, token_hash, last_used_at, revoked_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(token.id.to_string())
        .bind(token.org_id.to_string())
        .bind(&token.name)
        .bind(&token.token_prefix)
        .bind(&token.token_hash)
        .bind(token.last_used_at.map(fmt_dt))
        .bind(token.revoked_at.map(fmt_dt))
        .bind(fmt_dt(token.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<ScimToken>, DomainError> {
        let rows = sqlx::query_as::<_, ScimTokenRow>(
            "SELECT id, org_id, name, token_prefix, token_hash, last_used_at, revoked_at, created_at
             FROM scim_tokens WHERE org_id = ? ORDER BY created_at DESC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_by_prefix(&self, prefix: &str) -> Result<Vec<ScimToken>, DomainError> {
        let rows = sqlx::query_as::<_, ScimTokenRow>(
            "SELECT id, org_id, name, token_prefix, token_hash, last_used_at, revoked_at, created_at
             FROM scim_tokens WHERE token_prefix = ? AND revoked_at IS NULL",
        )
        .bind(prefix)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn touch_last_used(
        &self,
        id: ScimTokenId,
        used_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE scim_tokens SET last_used_at = ? WHERE id = ?")
            .bind(fmt_dt(used_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn revoke(&self, id: ScimTokenId, revoked_at: DateTime<Utc>) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE scim_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(fmt_dt(revoked_at))
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}
