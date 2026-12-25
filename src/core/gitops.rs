use crate::config::gitops::IdentityConfig;
use crate::core::audit::AuditService;
use crate::core::crypto::{generate_random_token, hash_secret, verify_secret};
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{GroupId, OAuthClientRecordId, OrgId, PermissionId, ProjectId, RoleId};
use crate::domain::oauth::{ClientType, OAuthClient};
use crate::domain::org::{Organization, Project};
use crate::domain::policy::OrgPolicy;
use crate::domain::rbac::{Group, Permission, Role, RolePermission};
use crate::storage::Storage;
use chrono::Utc;
use serde::Serialize;
use serde_json::json;
use std::fmt;

#[derive(Clone)]
pub struct GitOpsService {
    storage: Storage,
    audit: AuditService,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffAction {
    Create,
    Update,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffChange {
    pub action: DiffAction,
    pub resource_type: String,
    pub resource_key: String,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigDiff {
    pub changes: Vec<DiffChange>,
    pub unchanged: usize,
}

impl ConfigDiff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn to_create(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.action == DiffAction::Create)
            .count()
    }

    pub fn to_update(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.action == DiffAction::Update)
            .count()
    }
}

impl fmt::Display for ConfigDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.changes.is_empty() {
            return writeln!(
                f,
                "No changes detected ({} resources unchanged).",
                self.unchanged
            );
        }
        for change in &self.changes {
            let symbol = match change.action {
                DiffAction::Create => "+",
                DiffAction::Update => "~",
            };
            writeln!(
                f,
                "{symbol} [{}] {}",
                change.resource_type, change.resource_key
            )?;
            for detail in &change.details {
                writeln!(f, "    {detail}")?;
            }
        }
        writeln!(
            f,
            "Plan: {} to create, {} to update, {} unchanged.",
            self.to_create(),
            self.to_update(),
            self.unchanged
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyResult {
    pub applied_changes: Vec<DiffChange>,
    pub unchanged: usize,
}

impl GitOpsService {
    pub fn new(storage: Storage, audit: AuditService) -> Self {
        Self { storage, audit }
    }

    /// Pure dry-run comparison between desired declarative config and live DB state.
    /// Does not mutate any database rows.
    pub async fn diff(&self, spec: &IdentityConfig) -> Result<ConfigDiff, DomainError> {
        spec.validate()
            .map_err(|e| DomainError::InvalidRequest(e.to_string()))?;

        let mut changes = Vec::new();
        let mut unchanged = 0usize;

        for org_spec in &spec.organizations {
            let org_slug = org_spec.slug.trim().to_ascii_lowercase();
            let org_name = org_spec.name.trim();
            let existing_org = self.storage.orgs.get_by_slug(&org_slug).await?;

            match &existing_org {
                None => {
                    changes.push(DiffChange {
                        action: DiffAction::Create,
                        resource_type: "organization".to_string(),
                        resource_key: org_slug.clone(),
                        details: vec![format!("name = \"{org_name}\"")],
                    });
                }
                Some(org) => {
                    if org.name != org_name {
                        changes.push(DiffChange {
                            action: DiffAction::Update,
                            resource_type: "organization".to_string(),
                            resource_key: org_slug.clone(),
                            details: vec![format!("name: \"{}\" -> \"{org_name}\"", org.name)],
                        });
                    } else {
                        unchanged += 1;
                    }
                }
            }

            for group_spec in &org_spec.groups {
                let gname = group_spec.name.trim();
                let gkey = format!("{org_slug}/group/{gname}");
                let existing_group = match &existing_org {
                    Some(org) => self.storage.groups.get_by_name(org.id, gname).await?,
                    None => None,
                };
                if existing_group.is_none() {
                    changes.push(DiffChange {
                        action: DiffAction::Create,
                        resource_type: "group".to_string(),
                        resource_key: gkey,
                        details: vec![format!("description = {:?}", group_spec.description)],
                    });
                } else {
                    unchanged += 1;
                }
            }

            if let Some(ps) = &org_spec.policy {
                let existing_policy = match &existing_org {
                    Some(org) => self.storage.org_policies.get_by_org(org.id).await?,
                    None => None,
                };
                let desired = apply_policy_spec(
                    existing_policy
                        .clone()
                        .unwrap_or_else(|| OrgPolicy::default_for_org(OrgId::new())),
                    ps,
                );
                let changed = match &existing_policy {
                    None => true,
                    Some(cur) => !policy_fields_eq(cur, &desired),
                };
                if changed {
                    changes.push(DiffChange {
                        action: DiffAction::Update,
                        resource_type: "org_policy".to_string(),
                        resource_key: format!("{org_slug}/policy"),
                        details: vec!["sync organization security & branding policy".to_string()],
                    });
                } else {
                    unchanged += 1;
                }
            }

            for proj_spec in &org_spec.projects {
                let proj_slug = proj_spec.slug.trim().to_ascii_lowercase();
                let proj_name = proj_spec.name.trim();
                let proj_key = format!("{org_slug}/{proj_slug}");

                let existing_proj = match &existing_org {
                    Some(org) => self.storage.projects.get_by_slug(org.id, &proj_slug).await?,
                    None => None,
                };

                match &existing_proj {
                    None => {
                        changes.push(DiffChange {
                            action: DiffAction::Create,
                            resource_type: "project".to_string(),
                            resource_key: proj_key.clone(),
                            details: vec![format!("name = \"{proj_name}\"")],
                        });
                    }
                    Some(proj) => {
                        if proj.name != proj_name {
                            changes.push(DiffChange {
                                action: DiffAction::Update,
                                resource_type: "project".to_string(),
                                resource_key: proj_key.clone(),
                                details: vec![format!("name: \"{}\" -> \"{proj_name}\"", proj.name)],
                            });
                        } else {
                            unchanged += 1;
                        }
                    }
                }

                for perm_spec in &proj_spec.permissions {
                    let pname = perm_spec.name.trim();
                    let pkey = format!("{proj_key}/perm/{pname}");
                    let existing_perm = match &existing_proj {
                        Some(proj) => self.storage.permissions.get_by_name(proj.id, pname).await?,
                        None => None,
                    };
                    if existing_perm.is_none() {
                        changes.push(DiffChange {
                            action: DiffAction::Create,
                            resource_type: "permission".to_string(),
                            resource_key: pkey,
                            details: vec![format!("description = {:?}", perm_spec.description)],
                        });
                    } else {
                        unchanged += 1;
                    }
                }

                for role_spec in &proj_spec.roles {
                    let role_name = role_spec.name.trim();
                    let role_key = format!("{proj_key}/{role_name}");
                    let existing_role = match &existing_proj {
                        Some(proj) => self.storage.roles.get_by_name(proj.id, role_name).await?,
                        None => None,
                    };

                    match existing_role {
                        None => {
                            changes.push(DiffChange {
                                action: DiffAction::Create,
                                resource_type: "role".to_string(),
                                resource_key: role_key,
                                details: vec![format!("description = {:?}", role_spec.description)],
                            });
                        }
                        Some(role) => {
                            if role.description != role_spec.description {
                                changes.push(DiffChange {
                                    action: DiffAction::Update,
                                    resource_type: "role".to_string(),
                                    resource_key: role_key,
                                    details: vec![format!(
                                        "description: {:?} -> {:?}",
                                        role.description, role_spec.description
                                    )],
                                });
                            } else {
                                unchanged += 1;
                            }
                        }
                    }
                }

                for client_spec in &proj_spec.clients {
                    let cid = client_spec.client_id.trim();
                    let client_key = format!("{proj_key}/{cid}");
                    let desired_secret = client_spec
                        .resolve_secret()
                        .map_err(|e| DomainError::InvalidRequest(e.to_string()))?;

                    let existing_client = self.storage.clients.get_by_client_id(cid).await?;

                    match existing_client {
                        None => {
                            changes.push(DiffChange {
                                action: DiffAction::Create,
                                resource_type: "oauth_client".to_string(),
                                resource_key: client_key,
                                details: vec![
                                    format!("name = \"{}\"", client_spec.name.trim()),
                                    format!("client_type = \"{}\"", client_spec.client_type),
                                    format!("redirect_uris = {:?}", client_spec.redirect_uris),
                                    format!("allowed_scopes = {:?}", client_spec.allowed_scopes),
                                    format!("grant_types = {:?}", client_spec.grant_types),
                                ],
                            });
                        }
                        Some(client) => {
                            let mut diffs = Vec::new();
                            let desired_name = client_spec.name.trim();
                            if client.name != desired_name {
                                diffs.push(format!("name: \"{}\" -> \"{desired_name}\"", client.name));
                            }
                            if client.client_type != client_spec.client_type {
                                return Err(DomainError::InvalidRequest(format!(
                                    "cannot change client_type of existing client '{cid}' in place"
                                )));
                            }
                            if client.redirect_uris != client_spec.redirect_uris {
                                diffs.push(format!(
                                    "redirect_uris: {:?} -> {:?}",
                                    client.redirect_uris, client_spec.redirect_uris
                                ));
                            }
                            if client.allowed_scopes != client_spec.allowed_scopes {
                                diffs.push(format!(
                                    "allowed_scopes: {:?} -> {:?}",
                                    client.allowed_scopes, client_spec.allowed_scopes
                                ));
                            }
                            if client.grant_types != client_spec.grant_types {
                                diffs.push(format!(
                                    "grant_types: {:?} -> {:?}",
                                    client.grant_types, client_spec.grant_types
                                ));
                            }
                            if client.is_agent != client_spec.is_agent {
                                diffs.push(format!(
                                    "is_agent: {} -> {}",
                                    client.is_agent, client_spec.is_agent
                                ));
                            }
                            if client.agent_max_ttl_secs != client_spec.agent_max_ttl_secs {
                                diffs.push(format!(
                                    "agent_max_ttl_secs: {:?} -> {:?}",
                                    client.agent_max_ttl_secs, client_spec.agent_max_ttl_secs
                                ));
                            }
                            if client.agent_allowed_resources != client_spec.agent_allowed_resources
                            {
                                diffs.push(format!(
                                    "agent_allowed_resources: {:?} -> {:?}",
                                    client.agent_allowed_resources,
                                    client_spec.agent_allowed_resources
                                ));
                            }
                            if let Some(secret) = &desired_secret {
                                let matches = match &client.client_secret_hash {
                                    Some(hash) => verify_secret(secret, hash)?,
                                    None => false,
                                };
                                if !matches {
                                    diffs.push("client_secret: [rotated]".to_string());
                                }
                            }

                            if diffs.is_empty() {
                                unchanged += 1;
                            } else {
                                changes.push(DiffChange {
                                    action: DiffAction::Update,
                                    resource_type: "oauth_client".to_string(),
                                    resource_key: client_key,
                                    details: diffs,
                                });
                            }
                        }
                    }
                }
            }
        }

        Ok(ConfigDiff { changes, unchanged })
    }

    /// Idempotently reconciles the database state to match `spec` and records
    /// `config.applied` audit log entries for every organization with changes.
    pub async fn apply(
        &self,
        spec: &IdentityConfig,
        actor_id: &str,
    ) -> Result<ApplyResult, DomainError> {
        spec.validate()
            .map_err(|e| DomainError::InvalidRequest(e.to_string()))?;

        let mut applied_changes = Vec::new();
        let mut unchanged = 0usize;

        for org_spec in &spec.organizations {
            let org_slug = org_spec.slug.trim().to_ascii_lowercase();
            let org_name = org_spec.name.trim().to_string();
            let mut org_changes: Vec<DiffChange> = Vec::new();

            let org = match self.storage.orgs.get_by_slug(&org_slug).await? {
                None => {
                    let now = Utc::now();
                    let created = Organization {
                        id: OrgId::new(),
                        name: org_name.clone(),
                        slug: org_slug.clone(),
                        created_at: now,
                        updated_at: now,
                    };
                    self.storage.orgs.create(&created).await?;
                    org_changes.push(DiffChange {
                        action: DiffAction::Create,
                        resource_type: "organization".to_string(),
                        resource_key: org_slug.clone(),
                        details: vec![format!("name = \"{org_name}\"")],
                    });
                    created
                }
                Some(mut existing) => {
                    if existing.name != org_name {
                        let prev = existing.name.clone();
                        existing.name = org_name.clone();
                        existing.updated_at = Utc::now();
                        self.storage.orgs.update(&existing).await?;
                        org_changes.push(DiffChange {
                            action: DiffAction::Update,
                            resource_type: "organization".to_string(),
                            resource_key: org_slug.clone(),
                            details: vec![format!("name: \"{prev}\" -> \"{org_name}\"")],
                        });
                    } else {
                        unchanged += 1;
                    }
                    existing
                }
            };

            for proj_spec in &org_spec.projects {
                let proj_slug = proj_spec.slug.trim().to_ascii_lowercase();
                let proj_name = proj_spec.name.trim().to_string();
                let proj_key = format!("{org_slug}/{proj_slug}");

                let proj = match self.storage.projects.get_by_slug(org.id, &proj_slug).await? {
                    None => {
                        let now = Utc::now();
                        let created = Project {
                            id: ProjectId::new(),
                            org_id: org.id,
                            name: proj_name.clone(),
                            slug: proj_slug.clone(),
                            created_at: now,
                            updated_at: now,
                        };
                        self.storage.projects.create(&created).await?;
                        org_changes.push(DiffChange {
                            action: DiffAction::Create,
                            resource_type: "project".to_string(),
                            resource_key: proj_key.clone(),
                            details: vec![format!("name = \"{proj_name}\"")],
                        });
                        created
                    }
                    Some(mut existing) => {
                        if existing.name != proj_name {
                            let prev = existing.name.clone();
                            existing.name = proj_name.clone();
                            existing.updated_at = Utc::now();
                            self.storage.projects.update(&existing).await?;
                            org_changes.push(DiffChange {
                                action: DiffAction::Update,
                                resource_type: "project".to_string(),
                                resource_key: proj_key.clone(),
                                details: vec![format!("name: \"{prev}\" -> \"{proj_name}\"")],
                            });
                        } else {
                            unchanged += 1;
                        }
                        existing
                    }
                };

                for perm_spec in &proj_spec.permissions {
                    let pname = perm_spec.name.trim();
                    let pkey = format!("{proj_key}/perm/{pname}");
                    if self
                        .storage
                        .permissions
                        .get_by_name(proj.id, pname)
                        .await?
                        .is_none()
                    {
                        let perm = Permission {
                            id: PermissionId::new(),
                            org_id: org.id,
                            project_id: proj.id,
                            name: pname.to_string(),
                            description: perm_spec.description.clone(),
                            created_at: Utc::now(),
                        };
                        self.storage.permissions.create(&perm).await?;
                        org_changes.push(DiffChange {
                            action: DiffAction::Create,
                            resource_type: "permission".to_string(),
                            resource_key: pkey,
                            details: vec![format!("description = {:?}", perm.description)],
                        });
                    } else {
                        unchanged += 1;
                    }
                }

                for role_spec in &proj_spec.roles {
                    let role_name = role_spec.name.trim().to_string();
                    let role_key = format!("{proj_key}/{role_name}");

                    match self.storage.roles.get_by_name(proj.id, &role_name).await? {
                        None => {
                            let role = Role {
                                id: RoleId::new(),
                                org_id: org.id,
                                project_id: proj.id,
                                name: role_name.clone(),
                                description: role_spec.description.clone(),
                                created_at: Utc::now(),
                            };
                            self.storage.roles.create(&role).await?;
                            org_changes.push(DiffChange {
                                action: DiffAction::Create,
                                resource_type: "role".to_string(),
                                resource_key: role_key,
                                details: vec![format!("description = {:?}", role_spec.description)],
                            });
                        }
                        Some(existing) => {
                            if existing.description != role_spec.description {
                                self.storage
                                    .roles
                                    .update_description(
                                        existing.id,
                                        role_spec.description.as_deref(),
                                    )
                                    .await?;
                                org_changes.push(DiffChange {
                                    action: DiffAction::Update,
                                    resource_type: "role".to_string(),
                                    resource_key: role_key,
                                    details: vec![format!(
                                        "description: {:?} -> {:?}",
                                        existing.description, role_spec.description
                                    )],
                                });
                            } else {
                                unchanged += 1;
                            }
                        }
                    }

                    if !role_spec.permissions.is_empty() {
                        if let Some(role) = self.storage.roles.get_by_name(proj.id, &role_name).await? {
                            for perm_name in &role_spec.permissions {
                                let pname = perm_name.trim();
                                let perm = match self
                                    .storage
                                    .permissions
                                    .get_by_name(proj.id, pname)
                                    .await?
                                {
                                    Some(existing) => existing,
                                    None => {
                                        let created = Permission {
                                            id: PermissionId::new(),
                                            org_id: org.id,
                                            project_id: proj.id,
                                            name: pname.to_string(),
                                            description: None,
                                            created_at: Utc::now(),
                                        };
                                        self.storage.permissions.create(&created).await?;
                                        created
                                    }
                                };
                                self.storage
                                    .permissions
                                    .attach_to_role(&RolePermission {
                                        role_id: role.id,
                                        permission_id: perm.id,
                                        assigned_at: Utc::now(),
                                    })
                                    .await?;
                            }
                        }
                    }
                }

                for client_spec in &proj_spec.clients {
                    let cid = client_spec.client_id.trim().to_string();
                    let client_key = format!("{proj_key}/{cid}");
                    let desired_secret = client_spec
                        .resolve_secret()
                        .map_err(|e| DomainError::InvalidRequest(e.to_string()))?;

                    match self.storage.clients.get_by_client_id(&cid).await? {
                        None => {
                            let secret_hash = match client_spec.client_type {
                                ClientType::Confidential => {
                                    let raw = desired_secret.unwrap_or_else(|| {
                                        format!("kw_secret_{}", generate_random_token(32))
                                    });
                                    Some(hash_secret(&raw)?)
                                }
                                ClientType::Public => None,
                            };
                            let now = Utc::now();
                            let client = OAuthClient {
                                id: OAuthClientRecordId::new(),
                                org_id: org.id,
                                project_id: proj.id,
                                client_id: cid,
                                client_secret_hash: secret_hash,
                                name: client_spec.name.trim().to_string(),
                                client_type: client_spec.client_type,
                                redirect_uris: client_spec.redirect_uris.clone(),
                                allowed_scopes: client_spec.allowed_scopes.clone(),
                                grant_types: client_spec.grant_types.clone(),
                                public_key_pem: client_spec.public_key_pem.clone(),
                                post_logout_redirect_uris: client_spec
                                    .post_logout_redirect_uris
                                    .clone(),
                                backchannel_logout_uri: client_spec.backchannel_logout_uri.clone(),
                                is_agent: client_spec.is_agent,
                                agent_suspended: false,
                                agent_max_ttl_secs: client_spec.agent_max_ttl_secs,
                                agent_allowed_resources: client_spec.agent_allowed_resources.clone(),
                                created_at: now,
                                updated_at: now,
                            };
                            self.storage.clients.create(&client).await?;
                            org_changes.push(DiffChange {
                                action: DiffAction::Create,
                                resource_type: "oauth_client".to_string(),
                                resource_key: client_key,
                                details: vec![
                                    format!("name = \"{}\"", client.name),
                                    format!("client_type = \"{}\"", client.client_type),
                                ],
                            });
                        }
                        Some(mut existing) => {
                            if existing.client_type != client_spec.client_type {
                                return Err(DomainError::InvalidRequest(format!(
                                    "cannot change client_type of existing client '{cid}' in place"
                                )));
                            }

                            let mut diffs = Vec::new();
                            let desired_name = client_spec.name.trim();
                            if existing.name != desired_name {
                                diffs.push(format!(
                                    "name: \"{}\" -> \"{desired_name}\"",
                                    existing.name
                                ));
                                existing.name = desired_name.to_string();
                            }
                            if existing.redirect_uris != client_spec.redirect_uris {
                                diffs.push(format!(
                                    "redirect_uris: {:?} -> {:?}",
                                    existing.redirect_uris, client_spec.redirect_uris
                                ));
                                existing.redirect_uris = client_spec.redirect_uris.clone();
                            }
                            if existing.allowed_scopes != client_spec.allowed_scopes {
                                diffs.push(format!(
                                    "allowed_scopes: {:?} -> {:?}",
                                    existing.allowed_scopes, client_spec.allowed_scopes
                                ));
                                existing.allowed_scopes = client_spec.allowed_scopes.clone();
                            }
                            if existing.grant_types != client_spec.grant_types {
                                diffs.push(format!(
                                    "grant_types: {:?} -> {:?}",
                                    existing.grant_types, client_spec.grant_types
                                ));
                                existing.grant_types = client_spec.grant_types.clone();
                            }
                            if existing.is_agent != client_spec.is_agent {
                                diffs.push(format!(
                                    "is_agent: {} -> {}",
                                    existing.is_agent, client_spec.is_agent
                                ));
                                existing.is_agent = client_spec.is_agent;
                            }
                            if existing.agent_max_ttl_secs != client_spec.agent_max_ttl_secs {
                                diffs.push(format!(
                                    "agent_max_ttl_secs: {:?} -> {:?}",
                                    existing.agent_max_ttl_secs, client_spec.agent_max_ttl_secs
                                ));
                                existing.agent_max_ttl_secs = client_spec.agent_max_ttl_secs;
                            }
                            if existing.agent_allowed_resources != client_spec.agent_allowed_resources
                            {
                                diffs.push(format!(
                                    "agent_allowed_resources: {:?} -> {:?}",
                                    existing.agent_allowed_resources,
                                    client_spec.agent_allowed_resources
                                ));
                                existing.agent_allowed_resources =
                                    client_spec.agent_allowed_resources.clone();
                            }
                            if let Some(secret) = &desired_secret {
                                let matches = match &existing.client_secret_hash {
                                    Some(hash) => verify_secret(secret, hash)?,
                                    None => false,
                                };
                                if !matches {
                                    existing.client_secret_hash = Some(hash_secret(secret)?);
                                    diffs.push("client_secret: [rotated]".to_string());
                                }
                            }

                            if diffs.is_empty() {
                                unchanged += 1;
                            } else {
                                existing.updated_at = Utc::now();
                                self.storage.clients.update(&existing).await?;
                                org_changes.push(DiffChange {
                                    action: DiffAction::Update,
                                    resource_type: "oauth_client".to_string(),
                                    resource_key: client_key,
                                    details: diffs,
                                });
                            }
                        }
                    }
                }
            }

            for group_spec in &org_spec.groups {
                let gname = group_spec.name.trim();
                if self.storage.groups.get_by_name(org.id, gname).await?.is_none() {
                    let now = Utc::now();
                    let group = Group {
                        id: GroupId::new(),
                        org_id: org.id,
                        name: gname.to_string(),
                        description: group_spec.description.clone(),
                        created_at: now,
                        updated_at: now,
                    };
                    self.storage.groups.create(&group).await?;
                    org_changes.push(DiffChange {
                        action: DiffAction::Create,
                        resource_type: "group".to_string(),
                        resource_key: format!("{org_slug}/group/{gname}"),
                        details: vec![format!("description = {:?}", group.description)],
                    });
                } else {
                    unchanged += 1;
                }
            }

            if let Some(ps) = &org_spec.policy {
                let existing_policy = self.storage.org_policies.get_by_org(org.id).await?;
                let mut desired = apply_policy_spec(
                    existing_policy
                        .clone()
                        .unwrap_or_else(|| OrgPolicy::default_for_org(org.id)),
                    ps,
                );
                let changed = match &existing_policy {
                    None => true,
                    Some(cur) => !policy_fields_eq(cur, &desired),
                };
                if changed {
                    desired.updated_at = Utc::now();
                    self.storage.org_policies.upsert(&desired).await?;
                    org_changes.push(DiffChange {
                        action: DiffAction::Update,
                        resource_type: "org_policy".to_string(),
                        resource_key: format!("{org_slug}/policy"),
                        details: vec!["applied security & branding policy".to_string()],
                    });
                } else {
                    unchanged += 1;
                }
            }

            if !org_changes.is_empty() {
                self.audit
                    .record(AuditLogEntry::new(
                        Some(org.id),
                        Some(actor_id.to_string()),
                        "config.applied",
                        json!({
                            "org_slug": org.slug,
                            "changes_count": org_changes.len(),
                            "changes": org_changes,
                        }),
                    ))
                    .await;
                applied_changes.extend(org_changes);
            }
        }

        Ok(ApplyResult {
            applied_changes,
            unchanged,
        })
    }
}

fn apply_policy_spec(
    mut policy: OrgPolicy,
    ps: &crate::config::gitops::OrgPolicySpec,
) -> OrgPolicy {
    if let Some(v) = ps.min_password_length {
        policy.min_password_length = v.clamp(8, 128);
    }
    if let Some(v) = ps.require_uppercase {
        policy.require_uppercase = v;
    }
    if let Some(v) = ps.require_lowercase {
        policy.require_lowercase = v;
    }
    if let Some(v) = ps.require_number {
        policy.require_number = v;
    }
    if let Some(v) = ps.require_symbol {
        policy.require_symbol = v;
    }
    if let Some(v) = ps.lockout_max_attempts {
        policy.lockout_max_attempts = v.clamp(0, 100);
    }
    if let Some(v) = ps.lockout_duration_secs {
        policy.lockout_duration_secs = v.clamp(30, 86_400);
    }
    if let Some(v) = ps.require_mfa {
        policy.require_mfa = v;
    }
    if let Some(v) = ps.allow_self_signup {
        policy.allow_self_signup = v;
    }
    if let Some(v) = ps.require_email_verification {
        policy.require_email_verification = v;
    }
    if ps.brand_title.is_some() {
        policy.brand_title = ps.brand_title.clone();
    }
    if ps.brand_logo_url.is_some() {
        policy.brand_logo_url = ps.brand_logo_url.clone();
    }
    if ps.brand_primary_color.is_some() {
        policy.brand_primary_color = ps.brand_primary_color.clone();
    }
    policy
}

fn policy_fields_eq(a: &OrgPolicy, b: &OrgPolicy) -> bool {
    a.min_password_length == b.min_password_length
        && a.require_uppercase == b.require_uppercase
        && a.require_lowercase == b.require_lowercase
        && a.require_number == b.require_number
        && a.require_symbol == b.require_symbol
        && a.lockout_max_attempts == b.lockout_max_attempts
        && a.lockout_duration_secs == b.lockout_duration_secs
        && a.require_mfa == b.require_mfa
        && a.allow_self_signup == b.allow_self_signup
        && a.require_email_verification == b.require_email_verification
        && a.brand_title == b.brand_title
        && a.brand_logo_url == b.brand_logo_url
        && a.brand_primary_color == b.brand_primary_color
}
