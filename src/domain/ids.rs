use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

macro_rules! define_id {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            pub fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self(Uuid::parse_str(s)?))
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

define_id!(OrgId);
define_id!(ProjectId);
define_id!(UserId);
define_id!(RoleId);
define_id!(OAuthClientRecordId);
define_id!(RefreshTokenId);
define_id!(TokenFamilyId);
define_id!(SessionId);
define_id!(AuditLogId);
define_id!(PasskeyRecordId);
define_id!(WebAuthnChallengeId);
define_id!(BackupCodeId);
define_id!(WasmHookId);
define_id!(FlowId);
define_id!(PermissionId);
define_id!(GroupId);
define_id!(OrgDomainId);
define_id!(PatId);
define_id!(VerificationTokenId);
define_id!(WebhookId);
define_id!(WebhookDeliveryId);
define_id!(OutboxMessageId);
define_id!(IdpId);
define_id!(ExternalIdentityId);
define_id!(DeviceCodeId);
define_id!(ScimTokenId);
define_id!(LdapDirectoryId);
define_id!(SamlKeyId);
define_id!(SamlSpId);
define_id!(SamlIdpId);
define_id!(AgentDelegationId);
