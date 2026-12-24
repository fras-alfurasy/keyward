use super::PostgresStorage;
use crate::domain::enterprise_protocols::{
    LdapDirectory, SamlIdentityProvider, SamlServiceProvider, SamlSigningKey,
};
use crate::domain::error::DomainError;
use crate::domain::ids::{LdapDirectoryId, OrgId, SamlIdpId, SamlKeyId, SamlSpId};
use crate::storage::map_sqlx_error;
use crate::storage::traits::{LdapDirectoryRepository, SamlRepository};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use std::collections::HashMap;
use uuid::Uuid;

#[derive(FromRow)]
struct LdapDirRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    slug: String,
    server_url: String,
    start_tls: bool,
    bind_dn: String,
    bind_password: String,
    base_dn: String,
    user_filter: String,
    group_filter: Option<String>,
    email_attr: String,
    username_attr: String,
    display_name_attr: String,
    group_name_attr: String,
    group_member_attr: String,
    sync_interval_secs: i32,
    last_synced_at: Option<DateTime<Utc>>,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<LdapDirRow> for LdapDirectory {
    fn from(r: LdapDirRow) -> Self {
        Self {
            id: LdapDirectoryId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            slug: r.slug,
            server_url: r.server_url,
            start_tls: r.start_tls,
            bind_dn: r.bind_dn,
            bind_password: r.bind_password,
            base_dn: r.base_dn,
            user_filter: r.user_filter,
            group_filter: r.group_filter,
            email_attr: r.email_attr,
            username_attr: r.username_attr,
            display_name_attr: r.display_name_attr,
            group_name_attr: r.group_name_attr,
            group_member_attr: r.group_member_attr,
            sync_interval_secs: r.sync_interval_secs,
            last_synced_at: r.last_synced_at,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[async_trait]
impl LdapDirectoryRepository for PostgresStorage {
    async fn create(&self, d: &LdapDirectory) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO ldap_directories
             (id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)",
        )
        .bind(d.id.as_uuid())
        .bind(d.org_id.as_uuid())
        .bind(&d.name)
        .bind(&d.slug)
        .bind(&d.server_url)
        .bind(d.start_tls)
        .bind(&d.bind_dn)
        .bind(&d.bind_password)
        .bind(&d.base_dn)
        .bind(&d.user_filter)
        .bind(&d.group_filter)
        .bind(&d.email_attr)
        .bind(&d.username_attr)
        .bind(&d.display_name_attr)
        .bind(&d.group_name_attr)
        .bind(&d.group_member_attr)
        .bind(d.sync_interval_secs)
        .bind(d.last_synced_at)
        .bind(d.enabled)
        .bind(d.created_at)
        .bind(d.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: LdapDirectoryId) -> Result<Option<LdapDirectory>, DomainError> {
        let row = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<LdapDirectory>, DomainError> {
        let rows = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE org_id = $1 ORDER BY name ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_enabled_by_org(&self, org_id: OrgId) -> Result<Vec<LdapDirectory>, DomainError> {
        let rows = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE org_id = $1 AND enabled = TRUE ORDER BY created_at ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_all_periodic(&self) -> Result<Vec<LdapDirectory>, DomainError> {
        let rows = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE enabled = TRUE AND sync_interval_secs > 0",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn mark_synced(
        &self,
        id: LdapDirectoryId,
        synced_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE ldap_directories SET last_synced_at = $1, updated_at = $1 WHERE id = $2")
            .bind(synced_at)
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn delete(&self, id: LdapDirectoryId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM ldap_directories WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct SamlKeyRow {
    id: Uuid,
    kid: String,
    cert_pem: String,
    private_key_pem: String,
    active: bool,
    created_at: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
}

impl From<SamlKeyRow> for SamlSigningKey {
    fn from(r: SamlKeyRow) -> Self {
        Self {
            id: SamlKeyId::from_uuid(r.id),
            kid: r.kid,
            cert_pem: r.cert_pem,
            private_key_pem: r.private_key_pem,
            active: r.active,
            created_at: r.created_at,
            retired_at: r.retired_at,
        }
    }
}

#[derive(FromRow)]
struct SamlSpRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    entity_id: String,
    acs_url: String,
    slo_url: Option<String>,
    name_id_format: String,
    sign_assertions: bool,
    attribute_mapping: sqlx::types::Json<HashMap<String, String>>,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<SamlSpRow> for SamlServiceProvider {
    fn from(r: SamlSpRow) -> Self {
        Self {
            id: SamlSpId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            entity_id: r.entity_id,
            acs_url: r.acs_url,
            slo_url: r.slo_url,
            name_id_format: r.name_id_format,
            sign_assertions: r.sign_assertions,
            attribute_mapping: r.attribute_mapping.0,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(FromRow)]
struct SamlIdpRow {
    id: Uuid,
    org_id: Uuid,
    name: String,
    slug: String,
    entity_id: String,
    sso_url: String,
    slo_url: Option<String>,
    x509_cert_pem: String,
    auto_create_user: bool,
    auto_link_verified_email: bool,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<SamlIdpRow> for SamlIdentityProvider {
    fn from(r: SamlIdpRow) -> Self {
        Self {
            id: SamlIdpId::from_uuid(r.id),
            org_id: OrgId::from_uuid(r.org_id),
            name: r.name,
            slug: r.slug,
            entity_id: r.entity_id,
            sso_url: r.sso_url,
            slo_url: r.slo_url,
            x509_cert_pem: r.x509_cert_pem,
            auto_create_user: r.auto_create_user,
            auto_link_verified_email: r.auto_link_verified_email,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[async_trait]
impl SamlRepository for PostgresStorage {
    async fn create_key(&self, key: &SamlSigningKey) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO saml_signing_keys (id, kid, cert_pem, private_key_pem, active, created_at, retired_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(key.id.as_uuid())
        .bind(&key.kid)
        .bind(&key.cert_pem)
        .bind(&key.private_key_pem)
        .bind(key.active)
        .bind(key.created_at)
        .bind(key.retired_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_active_key(&self) -> Result<Option<SamlSigningKey>, DomainError> {
        let row = sqlx::query_as::<_, SamlKeyRow>(
            "SELECT id, kid, cert_pem, private_key_pem, active, created_at, retired_at
             FROM saml_signing_keys WHERE active = TRUE ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_keys(&self) -> Result<Vec<SamlSigningKey>, DomainError> {
        let rows = sqlx::query_as::<_, SamlKeyRow>(
            "SELECT id, kid, cert_pem, private_key_pem, active, created_at, retired_at
             FROM saml_signing_keys ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn retire_all_active_keys(&self, retired_at: DateTime<Utc>) -> Result<u64, DomainError> {
        let res = sqlx::query(
            "UPDATE saml_signing_keys SET active = FALSE, retired_at = $1 WHERE active = TRUE",
        )
        .bind(retired_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }

    async fn create_sp(&self, sp: &SamlServiceProvider) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO saml_service_providers
             (id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(sp.id.as_uuid())
        .bind(sp.org_id.as_uuid())
        .bind(&sp.name)
        .bind(&sp.entity_id)
        .bind(&sp.acs_url)
        .bind(&sp.slo_url)
        .bind(&sp.name_id_format)
        .bind(sp.sign_assertions)
        .bind(sqlx::types::Json(&sp.attribute_mapping))
        .bind(sp.enabled)
        .bind(sp.created_at)
        .bind(sp.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_sp_by_id(&self, id: SamlSpId) -> Result<Option<SamlServiceProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlSpRow>(
            "SELECT id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at
             FROM saml_service_providers WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_sp_by_entity_id(
        &self,
        org_id: OrgId,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlSpRow>(
            "SELECT id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at
             FROM saml_service_providers WHERE org_id = $1 AND entity_id = $2",
        )
        .bind(org_id.as_uuid())
        .bind(entity_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_sps_by_org(&self, org_id: OrgId) -> Result<Vec<SamlServiceProvider>, DomainError> {
        let rows = sqlx::query_as::<_, SamlSpRow>(
            "SELECT id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at
             FROM saml_service_providers WHERE org_id = $1 ORDER BY name ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_sp(&self, id: SamlSpId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM saml_service_providers WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_idp(&self, idp: &SamlIdentityProvider) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO saml_identity_providers
             (id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(idp.id.as_uuid())
        .bind(idp.org_id.as_uuid())
        .bind(&idp.name)
        .bind(&idp.slug)
        .bind(&idp.entity_id)
        .bind(&idp.sso_url)
        .bind(&idp.slo_url)
        .bind(&idp.x509_cert_pem)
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

    async fn get_idp_by_id(
        &self,
        id: SamlIdpId,
    ) -> Result<Option<SamlIdentityProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlIdpRow>(
            "SELECT id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM saml_identity_providers WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_idp_by_org_and_slug(
        &self,
        org_id: OrgId,
        slug: &str,
    ) -> Result<Option<SamlIdentityProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlIdpRow>(
            "SELECT id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM saml_identity_providers WHERE org_id = $1 AND slug = $2",
        )
        .bind(org_id.as_uuid())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_idps_by_org(
        &self,
        org_id: OrgId,
    ) -> Result<Vec<SamlIdentityProvider>, DomainError> {
        let rows = sqlx::query_as::<_, SamlIdpRow>(
            "SELECT id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM saml_identity_providers WHERE org_id = $1 ORDER BY name ASC",
        )
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_idp(&self, id: SamlIdpId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM saml_identity_providers WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}
