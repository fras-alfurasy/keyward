use super::{fmt_dt, parse_dt, parse_id, SqliteStorage};
use crate::domain::enterprise_protocols::{
    LdapDirectory, SamlIdentityProvider, SamlServiceProvider, SamlSigningKey,
};
use crate::domain::error::DomainError;
use crate::domain::ids::{LdapDirectoryId, OrgId, SamlIdpId, SamlSpId};
use crate::storage::map_sqlx_error;
use crate::storage::traits::{LdapDirectoryRepository, SamlRepository};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::FromRow;

#[derive(FromRow)]
struct LdapDirRow {
    id: String,
    org_id: String,
    name: String,
    slug: String,
    server_url: String,
    start_tls: i64,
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
    sync_interval_secs: i64,
    last_synced_at: Option<String>,
    enabled: i64,
    created_at: String,
    updated_at: String,
}

impl TryFrom<LdapDirRow> for LdapDirectory {
    type Error = DomainError;

    fn try_from(r: LdapDirRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            slug: r.slug,
            server_url: r.server_url,
            start_tls: r.start_tls != 0,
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
            sync_interval_secs: r.sync_interval_secs as i32,
            last_synced_at: r.last_synced_at.as_deref().map(parse_dt).transpose()?,
            enabled: r.enabled != 0,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl LdapDirectoryRepository for SqliteStorage {
    async fn create(&self, d: &LdapDirectory) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO ldap_directories
             (id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(d.id.to_string())
        .bind(d.org_id.to_string())
        .bind(&d.name)
        .bind(&d.slug)
        .bind(&d.server_url)
        .bind(if d.start_tls { 1_i64 } else { 0_i64 })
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
        .bind(d.sync_interval_secs as i64)
        .bind(d.last_synced_at.map(fmt_dt))
        .bind(if d.enabled { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(d.created_at))
        .bind(fmt_dt(d.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_by_id(&self, id: LdapDirectoryId) -> Result<Option<LdapDirectory>, DomainError> {
        let row = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_by_org(&self, org_id: OrgId) -> Result<Vec<LdapDirectory>, DomainError> {
        let rows = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE org_id = ? ORDER BY name ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_enabled_by_org(&self, org_id: OrgId) -> Result<Vec<LdapDirectory>, DomainError> {
        let rows = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE org_id = ? AND enabled = 1 ORDER BY created_at ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_all_periodic(&self) -> Result<Vec<LdapDirectory>, DomainError> {
        let rows = sqlx::query_as::<_, LdapDirRow>(
            "SELECT id, org_id, name, slug, server_url, start_tls, bind_dn, bind_password, base_dn, user_filter, group_filter, email_attr, username_attr, display_name_attr, group_name_attr, group_member_attr, sync_interval_secs, last_synced_at, enabled, created_at, updated_at
             FROM ldap_directories WHERE enabled = 1 AND sync_interval_secs > 0",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn mark_synced(
        &self,
        id: LdapDirectoryId,
        synced_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE ldap_directories SET last_synced_at = ?, updated_at = ? WHERE id = ?")
            .bind(fmt_dt(synced_at))
            .bind(fmt_dt(synced_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn delete(&self, id: LdapDirectoryId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM ldap_directories WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}

#[derive(FromRow)]
struct SamlKeyRow {
    id: String,
    kid: String,
    cert_pem: String,
    private_key_pem: String,
    active: i64,
    created_at: String,
    retired_at: Option<String>,
}

impl TryFrom<SamlKeyRow> for SamlSigningKey {
    type Error = DomainError;

    fn try_from(r: SamlKeyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            kid: r.kid,
            cert_pem: r.cert_pem,
            private_key_pem: r.private_key_pem,
            active: r.active != 0,
            created_at: parse_dt(&r.created_at)?,
            retired_at: r.retired_at.as_deref().map(parse_dt).transpose()?,
        })
    }
}

#[derive(FromRow)]
struct SamlSpRow {
    id: String,
    org_id: String,
    name: String,
    entity_id: String,
    acs_url: String,
    slo_url: Option<String>,
    name_id_format: String,
    sign_assertions: i64,
    attribute_mapping: String,
    enabled: i64,
    created_at: String,
    updated_at: String,
}

impl TryFrom<SamlSpRow> for SamlServiceProvider {
    type Error = DomainError;

    fn try_from(r: SamlSpRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            entity_id: r.entity_id,
            acs_url: r.acs_url,
            slo_url: r.slo_url,
            name_id_format: r.name_id_format,
            sign_assertions: r.sign_assertions != 0,
            attribute_mapping: serde_json::from_str(&r.attribute_mapping).unwrap_or_default(),
            enabled: r.enabled != 0,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct SamlIdpRow {
    id: String,
    org_id: String,
    name: String,
    slug: String,
    entity_id: String,
    sso_url: String,
    slo_url: Option<String>,
    x509_cert_pem: String,
    auto_create_user: i64,
    auto_link_verified_email: i64,
    enabled: i64,
    created_at: String,
    updated_at: String,
}

impl TryFrom<SamlIdpRow> for SamlIdentityProvider {
    type Error = DomainError;

    fn try_from(r: SamlIdpRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: parse_id(&r.id)?,
            org_id: parse_id(&r.org_id)?,
            name: r.name,
            slug: r.slug,
            entity_id: r.entity_id,
            sso_url: r.sso_url,
            slo_url: r.slo_url,
            x509_cert_pem: r.x509_cert_pem,
            auto_create_user: r.auto_create_user != 0,
            auto_link_verified_email: r.auto_link_verified_email != 0,
            enabled: r.enabled != 0,
            created_at: parse_dt(&r.created_at)?,
            updated_at: parse_dt(&r.updated_at)?,
        })
    }
}

#[async_trait]
impl SamlRepository for SqliteStorage {
    async fn create_key(&self, key: &SamlSigningKey) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO saml_signing_keys (id, kid, cert_pem, private_key_pem, active, created_at, retired_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(key.id.to_string())
        .bind(&key.kid)
        .bind(&key.cert_pem)
        .bind(&key.private_key_pem)
        .bind(if key.active { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(key.created_at))
        .bind(key.retired_at.map(fmt_dt))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_active_key(&self) -> Result<Option<SamlSigningKey>, DomainError> {
        let row = sqlx::query_as::<_, SamlKeyRow>(
            "SELECT id, kid, cert_pem, private_key_pem, active, created_at, retired_at
             FROM saml_signing_keys WHERE active = 1 ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_keys(&self) -> Result<Vec<SamlSigningKey>, DomainError> {
        let rows = sqlx::query_as::<_, SamlKeyRow>(
            "SELECT id, kid, cert_pem, private_key_pem, active, created_at, retired_at
             FROM saml_signing_keys ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn retire_all_active_keys(&self, retired_at: DateTime<Utc>) -> Result<u64, DomainError> {
        let res = sqlx::query(
            "UPDATE saml_signing_keys SET active = 0, retired_at = ? WHERE active = 1",
        )
        .bind(fmt_dt(retired_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(res.rows_affected())
    }

    async fn create_sp(&self, sp: &SamlServiceProvider) -> Result<(), DomainError> {
        let mapping = serde_json::to_string(&sp.attribute_mapping)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        sqlx::query(
            "INSERT INTO saml_service_providers
             (id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(sp.id.to_string())
        .bind(sp.org_id.to_string())
        .bind(&sp.name)
        .bind(&sp.entity_id)
        .bind(&sp.acs_url)
        .bind(&sp.slo_url)
        .bind(&sp.name_id_format)
        .bind(if sp.sign_assertions { 1_i64 } else { 0_i64 })
        .bind(mapping)
        .bind(if sp.enabled { 1_i64 } else { 0_i64 })
        .bind(fmt_dt(sp.created_at))
        .bind(fmt_dt(sp.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        Ok(())
    }

    async fn get_sp_by_id(&self, id: SamlSpId) -> Result<Option<SamlServiceProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlSpRow>(
            "SELECT id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at
             FROM saml_service_providers WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_sp_by_entity_id(
        &self,
        org_id: OrgId,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlSpRow>(
            "SELECT id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at
             FROM saml_service_providers WHERE org_id = ? AND entity_id = ?",
        )
        .bind(org_id.to_string())
        .bind(entity_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_sps_by_org(&self, org_id: OrgId) -> Result<Vec<SamlServiceProvider>, DomainError> {
        let rows = sqlx::query_as::<_, SamlSpRow>(
            "SELECT id, org_id, name, entity_id, acs_url, slo_url, name_id_format, sign_assertions, attribute_mapping, enabled, created_at, updated_at
             FROM saml_service_providers WHERE org_id = ? ORDER BY name ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete_sp(&self, id: SamlSpId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM saml_service_providers WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_idp(&self, idp: &SamlIdentityProvider) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO saml_identity_providers
             (id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(idp.id.to_string())
        .bind(idp.org_id.to_string())
        .bind(&idp.name)
        .bind(&idp.slug)
        .bind(&idp.entity_id)
        .bind(&idp.sso_url)
        .bind(&idp.slo_url)
        .bind(&idp.x509_cert_pem)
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

    async fn get_idp_by_id(
        &self,
        id: SamlIdpId,
    ) -> Result<Option<SamlIdentityProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlIdpRow>(
            "SELECT id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM saml_identity_providers WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn get_idp_by_org_and_slug(
        &self,
        org_id: OrgId,
        slug: &str,
    ) -> Result<Option<SamlIdentityProvider>, DomainError> {
        let row = sqlx::query_as::<_, SamlIdpRow>(
            "SELECT id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM saml_identity_providers WHERE org_id = ? AND slug = ?",
        )
        .bind(org_id.to_string())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        row.map(TryInto::try_into).transpose()
    }

    async fn list_idps_by_org(
        &self,
        org_id: OrgId,
    ) -> Result<Vec<SamlIdentityProvider>, DomainError> {
        let rows = sqlx::query_as::<_, SamlIdpRow>(
            "SELECT id, org_id, name, slug, entity_id, sso_url, slo_url, x509_cert_pem, auto_create_user, auto_link_verified_email, enabled, created_at, updated_at
             FROM saml_identity_providers WHERE org_id = ? ORDER BY name ASC",
        )
        .bind(org_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn delete_idp(&self, id: SamlIdpId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM saml_identity_providers WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }
}
