use crate::core::audit::AuditService;
use crate::core::crypto::SecretCipher;
use crate::domain::error::DomainError;
use crate::domain::ids::{LdapDirectoryId, OrgId};
use crate::domain::user::User;
use crate::storage::Storage;
use serde::Serialize;

#[cfg(feature = "ldap")]
use crate::domain::audit::AuditLogEntry;
#[cfg(feature = "ldap")]
use crate::domain::enterprise_protocols::LdapDirectory;
#[cfg(feature = "ldap")]
use crate::domain::ids::{GroupId, UserId};
#[cfg(feature = "ldap")]
use crate::domain::rbac::{Group, GroupMember};
#[cfg(feature = "ldap")]
use chrono::Utc;
#[cfg(feature = "ldap")]
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
#[cfg(feature = "ldap")]
use serde_json::json;
#[cfg(feature = "ldap")]
use std::collections::HashMap;

#[derive(Clone)]
pub struct LdapService {
    #[cfg_attr(not(feature = "ldap"), allow(dead_code))]
    storage: Storage,
    #[cfg_attr(not(feature = "ldap"), allow(dead_code))]
    audit: AuditService,
    #[cfg_attr(not(feature = "ldap"), allow(dead_code))]
    cipher: SecretCipher,
}

#[derive(Debug, Clone, Serialize)]
pub struct LdapSyncReport {
    pub directory_id: LdapDirectoryId,
    pub users_created: usize,
    pub users_updated: usize,
    pub groups_synced: usize,
    pub memberships_synced: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LdapTestResult {
    pub connected: bool,
    pub server_url: String,
    pub base_dn: String,
    pub message: String,
}

/// RFC 4515 LDAP search filter value escaping to prevent LDAP filter injection.
pub fn escape_ldap_filter(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

impl LdapService {
    pub fn new(storage: Storage, audit: AuditService, cipher: SecretCipher) -> Self {
        Self {
            storage,
            audit,
            cipher,
        }
    }

    pub fn is_enabled_in_build() -> bool {
        cfg!(feature = "ldap")
    }

    #[cfg(feature = "ldap")]
    async fn connect(dir: &LdapDirectory) -> Result<ldap3::Ldap, DomainError> {
        let settings = LdapConnSettings::new()
            .set_starttls(dir.start_tls)
            .set_conn_timeout(std::time::Duration::from_secs(5));
        let (conn, ldap) = LdapConnAsync::with_settings(settings, &dir.server_url)
            .await
            .map_err(|e| DomainError::Internal(format!("LDAP connection failed: {e}")))?;
        ldap3::drive!(conn);
        Ok(ldap)
    }

    #[cfg(feature = "ldap")]
    pub async fn test_connection(
        &self,
        dir_id: LdapDirectoryId,
    ) -> Result<LdapTestResult, DomainError> {
        let dir = self
            .storage
            .ldap_directories
            .get_by_id(dir_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("LDAP directory '{dir_id}' not found")))?;

        let mut ldap = Self::connect(&dir).await?;
        let bind_password = self.cipher.decrypt(&dir.bind_password)?;
        let res = ldap
            .simple_bind(&dir.bind_dn, &bind_password)
            .await
            .map_err(|e| DomainError::Unauthorized(format!("LDAP service bind failed: {e}")))?;
        if res.rc != 0 {
            return Err(DomainError::Unauthorized(format!(
                "LDAP service bind rejected (rc={}): {}",
                res.rc, res.text
            )));
        }
        let _ = ldap.unbind().await;

        Ok(LdapTestResult {
            connected: true,
            server_url: dir.server_url,
            base_dn: dir.base_dn,
            message: "LDAP service bind succeeded".to_string(),
        })
    }

    #[cfg(not(feature = "ldap"))]
    pub async fn test_connection(
        &self,
        _dir_id: LdapDirectoryId,
    ) -> Result<LdapTestResult, DomainError> {
        Err(DomainError::InvalidRequest(
            "LDAP feature is disabled in this build (compile with --features ldap)".to_string(),
        ))
    }

    /// Attempts bind-auth pass-through against all enabled LDAP directories for `org_id`.
    /// On success, JIT-provisions or updates the local Keyward user and returns `Ok(Some(user))`.
    #[cfg(feature = "ldap")]
    pub async fn try_bind_auth(
        &self,
        org_id: OrgId,
        identifier: &str,
        password: &str,
    ) -> Result<Option<User>, DomainError> {
        if password.is_empty() {
            return Ok(None);
        }
        let dirs = self
            .storage
            .ldap_directories
            .list_enabled_by_org(org_id)
            .await?;
        if dirs.is_empty() {
            return Ok(None);
        }

        let escaped = escape_ldap_filter(identifier.trim());
        for dir in dirs {
            let Ok(mut ldap) = Self::connect(&dir).await else {
                tracing::warn!(directory_id = %dir.id, server = %dir.server_url, "failed to reach LDAP server during bind-auth");
                continue;
            };
            let Ok(bind_password) = self.cipher.decrypt(&dir.bind_password) else {
                continue;
            };
            let Ok(bind_res) = ldap.simple_bind(&dir.bind_dn, &bind_password).await else {
                continue;
            };
            if bind_res.rc != 0 {
                continue;
            }

            let filter = dir.user_filter.replace("{username}", &escaped);
            let attrs = vec![
                dir.email_attr.as_str(),
                dir.username_attr.as_str(),
                dir.display_name_attr.as_str(),
            ];
            let Ok(search_res) = ldap
                .search(&dir.base_dn, Scope::Subtree, &filter, attrs)
                .await
            else {
                continue;
            };
            let Ok((entries, _)) = search_res.success() else {
                continue;
            };
            let Some(first) = entries.into_iter().next() else {
                let _ = ldap.unbind().await;
                continue;
            };

            let entry = SearchEntry::construct(first);
            let user_dn = entry.dn.clone();
            let _ = ldap.unbind().await;

            // Verify end-user credentials via direct LDAP simple_bind with user's DN
            let Ok(mut user_ldap) = Self::connect(&dir).await else {
                continue;
            };
            let Ok(user_bind) = user_ldap.simple_bind(&user_dn, password).await else {
                continue;
            };
            let _ = user_ldap.unbind().await;
            if user_bind.rc != 0 {
                continue;
            }

            // Bind succeeded — upsert local user in Keyward
            let username = entry
                .attrs
                .get(&dir.username_attr)
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_else(|| identifier.trim().to_string());
            let email = entry
                .attrs
                .get(&dir.email_attr)
                .and_then(|v| v.first())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| {
                    if identifier.contains('@') {
                        identifier.trim().to_ascii_lowercase()
                    } else {
                        format!("{username}@{}.ldap.local", dir.slug)
                    }
                });
            let display_name = entry
                .attrs
                .get(&dir.display_name_attr)
                .and_then(|v| v.first())
                .cloned();

            let user = self
                .upsert_ldap_user(org_id, &email, &username, display_name)
                .await?;

            self.audit
                .record(AuditLogEntry::new(
                    Some(org_id),
                    Some(user.id.to_string()),
                    "ldap.bind_auth_succeeded",
                    json!({
                        "directory_id": dir.id,
                        "directory_slug": dir.slug,
                        "user_dn": user_dn,
                    }),
                ))
                .await;

            return Ok(Some(user));
        }

        Ok(None)
    }

    #[cfg(not(feature = "ldap"))]
    pub async fn try_bind_auth(
        &self,
        _org_id: OrgId,
        _identifier: &str,
        _password: &str,
    ) -> Result<Option<User>, DomainError> {
        Ok(None)
    }

    #[cfg(feature = "ldap")]
    async fn upsert_ldap_user(
        &self,
        org_id: OrgId,
        email: &str,
        username: &str,
        display_name: Option<String>,
    ) -> Result<User, DomainError> {
        let now = Utc::now();
        if let Some(mut existing) = self.storage.users.get_by_email(org_id, email).await? {
            if existing.display_name != display_name || existing.username != username {
                existing.display_name = display_name;
                existing.username = username.to_string();
                existing.updated_at = now;
                self.storage.users.update(&existing).await?;
            }
            return Ok(existing);
        }
        let user = User {
            id: UserId::new(),
            org_id,
            email: email.to_string(),
            username: username.to_string(),
            display_name,
            email_verified: true,
            active: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        self.storage.users.create_with_credential(&user, None).await?;
        Ok(user)
    }

    /// On-demand or periodic directory sync: pulls users and optional groups/memberships from LDAP/AD.
    #[cfg(feature = "ldap")]
    pub async fn sync_directory(
        &self,
        dir_id: LdapDirectoryId,
        actor_id: &str,
    ) -> Result<LdapSyncReport, DomainError> {
        let dir = self
            .storage
            .ldap_directories
            .get_by_id(dir_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("LDAP directory '{dir_id}' not found")))?;

        let mut ldap = Self::connect(&dir).await?;
        let bind_password = self.cipher.decrypt(&dir.bind_password)?;
        let bind = ldap
            .simple_bind(&dir.bind_dn, &bind_password)
            .await
            .map_err(|e| DomainError::Unauthorized(format!("LDAP bind failed: {e}")))?;
        if bind.rc != 0 {
            return Err(DomainError::Unauthorized(format!(
                "LDAP bind rejected (rc={}): {}",
                bind.rc, bind.text
            )));
        }

        let user_search_filter = dir.user_filter.replace("{username}", "*");
        let user_attrs = vec![
            dir.email_attr.as_str(),
            dir.username_attr.as_str(),
            dir.display_name_attr.as_str(),
        ];
        let (user_entries, _) = ldap
            .search(&dir.base_dn, Scope::Subtree, &user_search_filter, user_attrs)
            .await
            .map_err(|e| DomainError::Internal(format!("LDAP user search failed: {e}")))?
            .success()
            .map_err(|e| DomainError::Internal(format!("LDAP user search error: {e}")))?;

        let mut dn_to_user_id: HashMap<String, UserId> = HashMap::new();
        let mut users_created = 0usize;
        let mut users_updated = 0usize;

        for raw in user_entries {
            let entry = SearchEntry::construct(raw);
            let Some(username) = entry.attrs.get(&dir.username_attr).and_then(|v| v.first()) else {
                continue;
            };
            let email = entry
                .attrs
                .get(&dir.email_attr)
                .and_then(|v| v.first())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| format!("{username}@{}.ldap.local", dir.slug));
            let display_name = entry
                .attrs
                .get(&dir.display_name_attr)
                .and_then(|v| v.first())
                .cloned();

            let existed = self
                .storage
                .users
                .get_by_email(dir.org_id, &email)
                .await?
                .is_some();
            let user = self
                .upsert_ldap_user(dir.org_id, &email, username, display_name)
                .await?;
            if existed {
                users_updated += 1;
            } else {
                users_created += 1;
            }
            dn_to_user_id.insert(entry.dn.to_ascii_lowercase(), user.id);
        }

        let mut groups_synced = 0usize;
        let mut memberships_synced = 0usize;

        if let Some(gfilter) = dir.group_filter.as_deref().filter(|s| !s.trim().is_empty()) {
            let g_attrs = vec![dir.group_name_attr.as_str(), dir.group_member_attr.as_str()];
            if let Ok(res) = ldap
                .search(&dir.base_dn, Scope::Subtree, gfilter, g_attrs)
                .await
            {
                if let Ok((group_entries, _)) = res.success() {
                    let now = Utc::now();
                    for raw in group_entries {
                        let entry = SearchEntry::construct(raw);
                        let Some(gname) =
                            entry.attrs.get(&dir.group_name_attr).and_then(|v| v.first())
                        else {
                            continue;
                        };
                        let group = match self
                            .storage
                            .groups
                            .get_by_name(dir.org_id, gname)
                            .await?
                        {
                            Some(existing) => existing,
                            None => {
                                let g = Group {
                                    id: GroupId::new(),
                                    org_id: dir.org_id,
                                    name: gname.clone(),
                                    description: Some(format!("Synced from LDAP ({})", dir.name)),
                                    created_at: now,
                                    updated_at: now,
                                };
                                self.storage.groups.create(&g).await?;
                                g
                            }
                        };
                        groups_synced += 1;

                        if let Some(members) = entry.attrs.get(&dir.group_member_attr) {
                            for member_dn in members {
                                if let Some(&uid) = dn_to_user_id.get(&member_dn.to_ascii_lowercase())
                                {
                                    self.storage
                                        .groups
                                        .add_member(&GroupMember {
                                            group_id: group.id,
                                            user_id: uid,
                                            added_at: now,
                                        })
                                        .await?;
                                    memberships_synced += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        let _ = ldap.unbind().await;
        let now = Utc::now();
        self.storage.ldap_directories.mark_synced(dir.id, now).await?;

        self.audit
            .record(AuditLogEntry::new(
                Some(dir.org_id),
                Some(actor_id.to_string()),
                "ldap.directory_synced",
                json!({
                    "directory_id": dir.id,
                    "users_created": users_created,
                    "users_updated": users_updated,
                    "groups_synced": groups_synced,
                    "memberships_synced": memberships_synced,
                }),
            ))
            .await;

        Ok(LdapSyncReport {
            directory_id: dir.id,
            users_created,
            users_updated,
            groups_synced,
            memberships_synced,
        })
    }

    #[cfg(not(feature = "ldap"))]
    pub async fn sync_directory(
        &self,
        _dir_id: LdapDirectoryId,
        _actor_id: &str,
    ) -> Result<LdapSyncReport, DomainError> {
        Err(DomainError::InvalidRequest(
            "LDAP feature is disabled in this build (compile with --features ldap)".to_string(),
        ))
    }

    /// Spawns a lightweight background loop for periodic LDAP directory synchronization.
    pub fn spawn_periodic_sync_loop(&self) {
        #[cfg(feature = "ldap")]
        {
            let svc = self.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                interval.tick().await; // skip immediate tick at boot
                loop {
                    interval.tick().await;
                    let Ok(dirs) = svc.storage.ldap_directories.list_all_periodic().await else {
                        continue;
                    };
                    let now = Utc::now();
                    for dir in dirs {
                        let due = match dir.last_synced_at {
                            None => true,
                            Some(last) => {
                                (now - last).num_seconds() >= dir.sync_interval_secs as i64
                            }
                        };
                        if due {
                            if let Err(err) = svc.sync_directory(dir.id, "ldap-periodic-sync").await
                            {
                                tracing::warn!(
                                    directory_id = %dir.id,
                                    error = %err,
                                    "periodic LDAP sync failed"
                                );
                            }
                        }
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::escape_ldap_filter;

    #[test]
    fn rfc4515_ldap_filter_escaping() {
        assert_eq!(escape_ldap_filter("alice"), "alice");
        assert_eq!(
            escape_ldap_filter("admin)(|(uid=*"),
            "admin\\29\\28|\\28uid=\\2a"
        );
        assert_eq!(escape_ldap_filter("a\\b\0c"), "a\\5cb\\00c");
    }
}
