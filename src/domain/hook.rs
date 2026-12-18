use crate::domain::error::DomainError;
use crate::domain::ids::{OrgId, WasmHookId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookType {
    PreTokenIssue,
    PostLogin,
    OnUserCreated,
}

impl HookType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PreTokenIssue => "pre_token_issue",
            Self::PostLogin => "post_login",
            Self::OnUserCreated => "on_user_created",
        }
    }
}

impl fmt::Display for HookType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HookType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pre_token_issue" => Ok(Self::PreTokenIssue),
            "post_login" => Ok(Self::PostLogin),
            "on_user_created" => Ok(Self::OnUserCreated),
            other => Err(DomainError::InvalidRequest(format!(
                "unsupported hook_type '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmHook {
    pub id: WasmHookId,
    pub org_id: OrgId,
    pub name: String,
    pub hook_type: HookType,
    #[serde(skip_serializing)]
    pub wasm_bytes: Vec<u8>,
    pub enabled: bool,
    pub fuel_limit: u64,
    pub timeout_ms: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
