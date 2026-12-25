use crate::core::audit::AuditService;
use crate::core::crypto::{generate_random_token, hash_secret_async, verify_secret_async};
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::federation::ScimToken;
use crate::domain::ids::{GroupId, OrgId, ScimTokenId, UserId};
use crate::domain::rbac::{Group, GroupMember};
use crate::domain::user::User;
use crate::storage::Storage;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SCIM_SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const SCIM_SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const SCIM_SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

#[derive(Clone)]
pub struct ScimService {
    storage: Storage,
    audit: AuditService,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimEmail {
    pub value: String,
    #[serde(default)]
    pub primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUser {
    pub schemas: Vec<String>,
    pub id: String,
    pub user_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub active: bool,
    pub emails: Vec<ScimEmail>,
    pub meta: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupMember {
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroup {
    pub schemas: Vec<String>,
    pub id: String,
    pub display_name: String,
    pub members: Vec<ScimGroupMember>,
    pub meta: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUserPayload {
    pub user_name: String,
    pub display_name: Option<String>,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default)]
    pub emails: Vec<ScimEmail>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupPayload {
    pub display_name: String,
    #[serde(default)]
    pub members: Vec<ScimGroupMember>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimPatchRequest {
    #[serde(rename = "Operations", alias = "operations", default)]
    pub operations: Vec<ScimPatchOp>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScimPatchOp {
    pub op: String,
    pub path: Option<String>,
    pub value: Option<Value>,
}

fn default_true() -> bool {
    true
}

impl ScimService {
    pub fn new(storage: Storage, audit: AuditService) -> Self {
        Self { storage, audit }
    }

    pub async fn create_token(
        &self,
        org_id: OrgId,
        name: &str,
        actor_id: &str,
    ) -> Result<(ScimToken, String), DomainError> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(DomainError::InvalidRequest(
                "SCIM token name is required".to_string(),
            ));
        }
        let raw_token = format!(
            "kw_scim_{}_{}",
            &generate_random_token(8)[..8],
            generate_random_token(28)
        );
        let token_prefix = raw_token[..16].to_string();
        let token_hash = hash_secret_async(raw_token.clone()).await?;
        let token = ScimToken {
            id: ScimTokenId::new(),
            org_id,
            name: clean_name.to_string(),
            token_prefix,
            token_hash,
            last_used_at: None,
            revoked_at: None,
            created_at: Utc::now(),
        };
        self.storage.scim_tokens.create(&token).await?;

        self.audit
            .record(AuditLogEntry::new(
                Some(org_id),
                Some(actor_id.to_string()),
                "scim.token_created",
                json!({ "scim_token_id": token.id, "name": token.name }),
            ))
            .await;

        Ok((token, raw_token))
    }

    pub async fn verify_token(&self, raw_token: &str) -> Result<(ScimToken, OrgId), DomainError> {
        if !raw_token.starts_with("kw_scim_") || raw_token.len() < 20 {
            return Err(DomainError::Unauthorized(
                "invalid SCIM bearer token".to_string(),
            ));
        }
        let prefix = &raw_token[..16];
        let candidates = self.storage.scim_tokens.list_by_prefix(prefix).await?;
        let now = Utc::now();
        for tok in candidates {
            if tok.revoked_at.is_some() {
                continue;
            }
            if verify_secret_async(raw_token.to_string(), tok.token_hash.clone()).await? {
                let _ = self.storage.scim_tokens.touch_last_used(tok.id, now).await;
                let org_id = tok.org_id;
                return Ok((tok, org_id));
            }
        }
        Err(DomainError::Unauthorized(
            "invalid or revoked SCIM bearer token".to_string(),
        ))
    }

    fn to_scim_user(user: &User) -> ScimUser {
        ScimUser {
            schemas: vec![SCIM_SCHEMA_USER.to_string()],
            id: user.id.to_string(),
            user_name: user.username.clone(),
            display_name: user.display_name.clone(),
            active: user.active,
            emails: vec![ScimEmail {
                value: user.email.clone(),
                primary: true,
            }],
            meta: json!({
                "resourceType": "User",
                "created": user.created_at.to_rfc3339(),
                "lastModified": user.updated_at.to_rfc3339(),
                "location": format!("/scim/v2/Users/{}", user.id),
            }),
        }
    }

    fn to_scim_group(group: &Group, members: &[User]) -> ScimGroup {
        ScimGroup {
            schemas: vec![SCIM_SCHEMA_GROUP.to_string()],
            id: group.id.to_string(),
            display_name: group.name.clone(),
            members: members
                .iter()
                .map(|u| ScimGroupMember {
                    value: u.id.to_string(),
                    display: Some(u.email.clone()),
                })
                .collect(),
            meta: json!({
                "resourceType": "Group",
                "created": group.created_at.to_rfc3339(),
                "lastModified": group.updated_at.to_rfc3339(),
                "location": format!("/scim/v2/Groups/{}", group.id),
            }),
        }
    }

    fn parse_eq_filter(filter: &str) -> Option<(String, String)> {
        let trimmed = filter.trim();
        let lower = trimmed.to_ascii_lowercase();
        let idx = lower.find(" eq ")?;
        let attr = trimmed[..idx].trim().to_ascii_lowercase();
        let val = trimmed[idx + 4..].trim().trim_matches('"').trim_matches('\'').to_string();
        Some((attr, val))
    }

    pub async fn list_users(
        &self,
        org_id: OrgId,
        filter: Option<&str>,
        start_index: usize,
        count: usize,
    ) -> Result<Value, DomainError> {
        let mut users = self.storage.users.list_by_org(org_id).await?;
        if let Some((attr, val)) = filter.and_then(Self::parse_eq_filter) {
            let needle = val.to_ascii_lowercase();
            users.retain(|u| match attr.as_str() {
                "username" => u.username.to_ascii_lowercase() == needle,
                "emails.value" | "email" => u.email.to_ascii_lowercase() == needle,
                "displayname" => u
                    .display_name
                    .as_deref()
                    .map(|d| d.to_ascii_lowercase() == needle)
                    .unwrap_or(false),
                _ => true,
            });
        }

        let total = users.len();
        let start = start_index.saturating_sub(1);
        let limit = count.clamp(1, 200);
        let page: Vec<ScimUser> = users
            .into_iter()
            .skip(start)
            .take(limit)
            .map(|u| Self::to_scim_user(&u))
            .collect();

        Ok(json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": total,
            "startIndex": start_index.max(1),
            "itemsPerPage": page.len(),
            "Resources": page,
        }))
    }

    pub async fn create_user(
        &self,
        org_id: OrgId,
        payload: ScimUserPayload,
    ) -> Result<ScimUser, DomainError> {
        let email = payload
            .emails
            .iter()
            .find(|e| e.primary)
            .or_else(|| payload.emails.first())
            .map(|e| e.value.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| {
                if payload.user_name.contains('@') {
                    payload.user_name.trim().to_ascii_lowercase()
                } else {
                    format!("{}@scim.local", payload.user_name.trim())
                }
            });

        let username = payload.user_name.trim().to_string();
        if username.is_empty() {
            return Err(DomainError::InvalidRequest(
                "userName is required".to_string(),
            ));
        }

        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            org_id,
            email,
            username,
            display_name: payload.display_name,
            email_verified: true,
            active: payload.active,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        self.storage.users.create_with_credential(&user, None).await?;

        self.audit
            .record(AuditLogEntry::new(
                Some(org_id),
                Some("scim".to_string()),
                "scim.user_provisioned",
                json!({ "user_id": user.id, "email": user.email, "active": user.active }),
            ))
            .await;

        Ok(Self::to_scim_user(&user))
    }

    pub async fn get_user(&self, org_id: OrgId, user_id: UserId) -> Result<ScimUser, DomainError> {
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .filter(|u| u.org_id == org_id)
            .ok_or_else(|| DomainError::NotFound(format!("SCIM user '{user_id}' not found")))?;
        Ok(Self::to_scim_user(&user))
    }

    pub async fn replace_user(
        &self,
        org_id: OrgId,
        user_id: UserId,
        payload: ScimUserPayload,
    ) -> Result<ScimUser, DomainError> {
        let mut user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .filter(|u| u.org_id == org_id)
            .ok_or_else(|| DomainError::NotFound(format!("SCIM user '{user_id}' not found")))?;

        user.username = payload.user_name.trim().to_string();
        if let Some(em) = payload
            .emails
            .iter()
            .find(|e| e.primary)
            .or_else(|| payload.emails.first())
        {
            user.email = em.value.trim().to_ascii_lowercase();
        }
        user.display_name = payload.display_name;
        user.active = payload.active;
        user.updated_at = Utc::now();
        self.storage.users.update(&user).await?;
        if !user.active {
            let _ = self.storage.sessions.revoke_all_for_user(user.id, Utc::now()).await;
        }
        Ok(Self::to_scim_user(&user))
    }

    pub async fn patch_user(
        &self,
        org_id: OrgId,
        user_id: UserId,
        patch: ScimPatchRequest,
    ) -> Result<ScimUser, DomainError> {
        let mut user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .filter(|u| u.org_id == org_id)
            .ok_or_else(|| DomainError::NotFound(format!("SCIM user '{user_id}' not found")))?;

        let was_active = user.active;
        for op in patch.operations {
            let path = op.path.as_deref().unwrap_or("").to_ascii_lowercase();
            let val = op.value.unwrap_or(Value::Null);
            match path.as_str() {
                "active" => {
                    if let Some(b) = val.as_bool() {
                        user.active = b;
                    }
                }
                "displayname" => {
                    user.display_name = val.as_str().map(|s| s.to_string());
                }
                "username" => {
                    if let Some(s) = val.as_str() {
                        user.username = s.trim().to_string();
                    }
                }
                "" => {
                    if let Some(obj) = val.as_object() {
                        if let Some(b) = obj.get("active").and_then(|v| v.as_bool()) {
                            user.active = b;
                        }
                        if let Some(d) = obj.get("displayName").and_then(|v| v.as_str()) {
                            user.display_name = Some(d.to_string());
                        }
                        if let Some(u) = obj.get("userName").and_then(|v| v.as_str()) {
                            user.username = u.trim().to_string();
                        }
                    }
                }
                _ => {}
            }
        }

        user.updated_at = Utc::now();
        self.storage.users.update(&user).await?;

        if was_active && !user.active {
            let _ = self.storage.sessions.revoke_all_for_user(user.id, Utc::now()).await;
            self.audit
                .record(AuditLogEntry::new(
                    Some(org_id),
                    Some("scim".to_string()),
                    "scim.user_deprovisioned",
                    json!({ "user_id": user.id, "email": user.email }),
                ))
                .await;
        }

        Ok(Self::to_scim_user(&user))
    }

    pub async fn delete_user(&self, org_id: OrgId, user_id: UserId) -> Result<(), DomainError> {
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .filter(|u| u.org_id == org_id)
            .ok_or_else(|| DomainError::NotFound(format!("SCIM user '{user_id}' not found")))?;
        self.storage.users.delete(user.id).await?;
        self.audit
            .record(AuditLogEntry::new(
                Some(org_id),
                Some("scim".to_string()),
                "scim.user_deleted",
                json!({ "user_id": user.id, "email": user.email }),
            ))
            .await;
        Ok(())
    }

    pub async fn list_groups(
        &self,
        org_id: OrgId,
        filter: Option<&str>,
        start_index: usize,
        count: usize,
    ) -> Result<Value, DomainError> {
        let mut groups = self.storage.groups.list_by_org(org_id).await?;
        if let Some((attr, val)) = filter.and_then(Self::parse_eq_filter) {
            if attr == "displayname" {
                let needle = val.to_ascii_lowercase();
                groups.retain(|g| g.name.to_ascii_lowercase() == needle);
            }
        }
        let total = groups.len();
        let start = start_index.saturating_sub(1);
        let limit = count.clamp(1, 200);
        let mut resources = Vec::new();
        for g in groups.into_iter().skip(start).take(limit) {
            let members = self.storage.groups.list_members(g.id).await?;
            resources.push(Self::to_scim_group(&g, &members));
        }

        Ok(json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": total,
            "startIndex": start_index.max(1),
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }))
    }

    pub async fn create_group(
        &self,
        org_id: OrgId,
        payload: ScimGroupPayload,
    ) -> Result<ScimGroup, DomainError> {
        let name = payload.display_name.trim().to_string();
        if name.is_empty() {
            return Err(DomainError::InvalidRequest(
                "displayName is required".to_string(),
            ));
        }
        let now = Utc::now();
        let group = Group {
            id: GroupId::new(),
            org_id,
            name,
            description: Some("Provisioned via SCIM 2.0".to_string()),
            created_at: now,
            updated_at: now,
        };
        self.storage.groups.create(&group).await?;

        for m in &payload.members {
            if let Ok(uid) = m.value.parse::<UserId>() {
                if let Some(u) = self.storage.users.get_by_id(uid).await? {
                    if u.org_id == org_id {
                        self.storage
                            .groups
                            .add_member(&GroupMember {
                                group_id: group.id,
                                user_id: uid,
                                added_at: now,
                            })
                            .await?;
                    }
                }
            }
        }

        let members = self.storage.groups.list_members(group.id).await?;
        self.audit
            .record(AuditLogEntry::new(
                Some(org_id),
                Some("scim".to_string()),
                "scim.group_provisioned",
                json!({ "group_id": group.id, "name": group.name, "members": members.len() }),
            ))
            .await;

        Ok(Self::to_scim_group(&group, &members))
    }

    pub async fn get_group(&self, org_id: OrgId, group_id: GroupId) -> Result<ScimGroup, DomainError> {
        let group = self
            .storage
            .groups
            .get_by_id(group_id)
            .await?
            .filter(|g| g.org_id == org_id)
            .ok_or_else(|| DomainError::NotFound(format!("SCIM group '{group_id}' not found")))?;
        let members = self.storage.groups.list_members(group.id).await?;
        Ok(Self::to_scim_group(&group, &members))
    }

    pub async fn patch_group(
        &self,
        org_id: OrgId,
        group_id: GroupId,
        patch: ScimPatchRequest,
    ) -> Result<ScimGroup, DomainError> {
        let group = self
            .storage
            .groups
            .get_by_id(group_id)
            .await?
            .filter(|g| g.org_id == org_id)
            .ok_or_else(|| DomainError::NotFound(format!("SCIM group '{group_id}' not found")))?;

        let now = Utc::now();
        for op in patch.operations {
            let op_kind = op.op.to_ascii_lowercase();
            let path = op.path.as_deref().unwrap_or("").to_ascii_lowercase();
            let val = op.value.unwrap_or(Value::Null);

            if path == "members" || path.starts_with("members[") {
                if op_kind == "add" || op_kind == "replace" {
                    if op_kind == "replace" {
                        let current = self.storage.groups.list_members(group.id).await?;
                        for u in current {
                            let _ = self.storage.groups.remove_member(group.id, u.id).await;
                        }
                    }
                    if let Some(arr) = val.as_array() {
                        for item in arr {
                            if let Some(uid_str) = item.get("value").and_then(|v| v.as_str()) {
                                if let Ok(uid) = uid_str.parse::<UserId>() {
                                    let _ = self
                                        .storage
                                        .groups
                                        .add_member(&GroupMember {
                                            group_id: group.id,
                                            user_id: uid,
                                            added_at: now,
                                        })
                                        .await;
                                }
                            }
                        }
                    }
                } else if op_kind == "remove" {
                    // Support either value: [{"value": "<id>"}] OR path: members[value eq "<id>"]
                    if let Some(arr) = val.as_array() {
                        for item in arr {
                            if let Some(uid_str) = item.get("value").and_then(|v| v.as_str()) {
                                if let Ok(uid) = uid_str.parse::<UserId>() {
                                    let _ = self.storage.groups.remove_member(group.id, uid).await;
                                }
                            }
                        }
                    } else if let Some(start) = path.find('"') {
                        if let Some(end) = path[start + 1..].find('"') {
                            let uid_str = &path[start + 1..start + 1 + end];
                            if let Ok(uid) = uid_str.parse::<UserId>() {
                                let _ = self.storage.groups.remove_member(group.id, uid).await;
                            }
                        }
                    }
                }
            }
        }

        let members = self.storage.groups.list_members(group.id).await?;
        Ok(Self::to_scim_group(&group, &members))
    }

    pub async fn delete_group(&self, org_id: OrgId, group_id: GroupId) -> Result<(), DomainError> {
        let group = self
            .storage
            .groups
            .get_by_id(group_id)
            .await?
            .filter(|g| g.org_id == org_id)
            .ok_or_else(|| DomainError::NotFound(format!("SCIM group '{group_id}' not found")))?;
        self.storage.groups.delete(group.id).await?;
        Ok(())
    }
}
