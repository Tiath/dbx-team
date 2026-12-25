// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::future::Future;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamRole {
    Admin,
    Auditor,
    Member,
}

impl TeamRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Auditor => "auditor",
            Self::Member => "member",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "auditor" => Some(Self::Auditor),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    pub fn is_admin(self) -> bool {
        self == Self::Admin
    }

    pub fn can_view_all_audit(self) -> bool {
        matches!(self, Self::Admin | Self::Auditor)
    }

    pub fn can_access_databases(self) -> bool {
        matches!(self, Self::Admin | Self::Member)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamMcpMode {
    #[default]
    Disabled,
    ReadOnly,
    Inherit,
}

impl TeamMcpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ReadOnly => "read_only",
            Self::Inherit => "inherit",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" => Some(Self::Disabled),
            "read_only" | "readonly" | "read" => Some(Self::ReadOnly),
            "inherit" | "follow" | "full" => Some(Self::Inherit),
            _ => None,
        }
    }

    pub fn is_enabled(self) -> bool {
        self != Self::Disabled
    }

    pub fn is_read_only(self) -> bool {
        self == Self::ReadOnly
    }

    pub fn merge(self, other: Self) -> Self {
        self.max(other)
    }
}

/// Data classification & plaintext clearance level:
/// - `L1` (Public / Default): sees all L2/L3/L4 columns dynamically masked.
/// - `L2` (Internal): sees L2 in plaintext; L3/L4 remain masked.
/// - `L3` (Sensitive, e.g. phone/email/name): sees L2/L3 in plaintext; L4 remains masked.
/// - `L4` (Restricted/Secret, e.g. national ID/bank card/secret): sees L2/L3/L4 in plaintext.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SensitivityLevel {
    #[default]
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
}

impl SensitivityLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
        }
    }

    pub const fn as_i64(self) -> i64 {
        match self {
            Self::L1 => 1,
            Self::L2 => 2,
            Self::L3 => 3,
            Self::L4 => 4,
        }
    }

    pub const fn from_i64(raw: i64) -> Self {
        match raw {
            2 => Self::L2,
            3 => Self::L3,
            4.. => Self::L4,
            _ => Self::L1,
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "L1" | "1" | "PUBLIC" | "MASKED" => Some(Self::L1),
            "L2" | "2" | "INTERNAL" => Some(Self::L2),
            "L3" | "3" | "SENSITIVE" => Some(Self::L3),
            "L4" | "4" | "SECRET" | "RESTRICTED" | "CONFIDENTIAL" => Some(Self::L4),
            _ => None,
        }
    }

    pub fn merge(self, other: Self) -> Self {
        self.max(other)
    }

    pub fn allows_plaintext(self, column_level: Self) -> bool {
        self >= column_level
    }
}

impl Serialize for SensitivityLevel {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SensitivityLevel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawLevel {
            Text(String),
            Num(i64),
        }
        match Option::<RawLevel>::deserialize(deserializer)? {
            None => Ok(Self::L1),
            Some(RawLevel::Num(n)) => Ok(Self::from_i64(n)),
            Some(RawLevel::Text(s)) if s.trim().is_empty() => Ok(Self::L1),
            Some(RawLevel::Text(s)) => Self::from_str_name(&s)
                .ok_or_else(|| serde::de::Error::custom(format!("Invalid sensitivity level '{s}' (expected L1..L4)"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPerm {
    Query,
    Dml,
    Ddl,
    Export,
    Admin,
}

impl OperationPerm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Dml => "dml",
            Self::Ddl => "ddl",
            Self::Export => "export",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermSet {
    pub can_query: bool,
    pub can_dml: bool,
    pub can_ddl: bool,
    pub can_export: bool,
    pub can_admin: bool,
}

impl PermSet {
    pub const fn full() -> Self {
        Self { can_query: true, can_dml: true, can_ddl: true, can_export: true, can_admin: true }
    }

    pub const fn none() -> Self {
        Self { can_query: false, can_dml: false, can_ddl: false, can_export: false, can_admin: false }
    }

    pub fn any(self) -> bool {
        self.can_query || self.can_dml || self.can_ddl || self.can_export || self.can_admin
    }

    pub fn allows(self, perm: OperationPerm) -> bool {
        match perm {
            OperationPerm::Query => self.can_query || self.can_dml || self.can_ddl || self.can_admin,
            OperationPerm::Dml => self.can_dml || self.can_admin,
            OperationPerm::Ddl => self.can_ddl || self.can_admin,
            OperationPerm::Export => self.can_export || self.can_admin,
            OperationPerm::Admin => self.can_admin,
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.can_query |= other.can_query;
        self.can_dml |= other.can_dml;
        self.can_ddl |= other.can_ddl;
        self.can_export |= other.can_export;
        self.can_admin |= other.can_admin;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Principal {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub role: TeamRole,
    pub session_id: String,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_mode: Option<TeamMcpMode>,
}

impl Principal {
    pub fn system(component: &str) -> Self {
        Self {
            user_id: format!("system:{component}"),
            username: format!("system:{component}"),
            display_name: format!("System ({component})"),
            role: TeamRole::Admin,
            session_id: format!("system:{component}"),
            client_ip: None,
            user_agent: None,
            is_system: true,
            mcp_mode: None,
        }
    }

    pub fn is_mcp(&self) -> bool {
        self.mcp_mode.is_some()
    }

    pub fn is_mcp_read_only(&self) -> bool {
        self.mcp_mode == Some(TeamMcpMode::ReadOnly)
    }
}

tokio::task_local! {
    static CURRENT_PRINCIPAL: Arc<Principal>;
    static SQL_AUDIT_ACTIVE: bool;
    static MCP_AUDIT_CAPTURE: Arc<std::sync::atomic::AtomicBool>;
    static AI_MASKING_CHANNEL_ACTIVE: bool;
}

pub async fn with_principal<F>(principal: Arc<Principal>, future: F) -> F::Output
where
    F: Future,
{
    CURRENT_PRINCIPAL.scope(principal, future).await
}

pub async fn with_system_principal<F>(component: &str, future: F) -> F::Output
where
    F: Future,
{
    CURRENT_PRINCIPAL.scope(Arc::new(Principal::system(component)), future).await
}

pub fn current_principal() -> Option<Arc<Principal>> {
    CURRENT_PRINCIPAL.try_with(Arc::clone).ok()
}

pub async fn with_mcp_audit_capture<F>(flag: Arc<std::sync::atomic::AtomicBool>, future: F) -> F::Output
where
    F: Future,
{
    MCP_AUDIT_CAPTURE.scope(flag, future).await
}

pub fn mark_mcp_audit_recorded() {
    let _ = MCP_AUDIT_CAPTURE.try_with(|flag| {
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
    });
}

pub async fn with_ai_masking_channel_active<F>(future: F) -> F::Output
where
    F: Future,
{
    AI_MASKING_CHANNEL_ACTIVE.scope(true, future).await
}

pub fn is_ai_masking_channel_active() -> bool {
    AI_MASKING_CHANNEL_ACTIVE.try_with(|active| *active).unwrap_or(false)
}

pub fn inherit_current_principal<F>(future: F) -> impl Future<Output = F::Output>
where
    F: Future,
{
    let captured = current_principal();
    let captured_audit = MCP_AUDIT_CAPTURE.try_with(Arc::clone).ok();
    let captured_ai = is_ai_masking_channel_active();
    async move {
        let base_fut = async move {
            if let Some(principal) = captured {
                with_principal(principal, future).await
            } else {
                future.await
            }
        };
        let ai_fut = async move {
            if captured_ai {
                with_ai_masking_channel_active(base_fut).await
            } else {
                base_fut.await
            }
        };
        if let Some(flag) = captured_audit {
            with_mcp_audit_capture(flag, ai_fut).await
        } else {
            ai_fut.await
        }
    }
}

pub async fn with_sql_audit_active<F>(future: F) -> F::Output
where
    F: Future,
{
    SQL_AUDIT_ACTIVE.scope(true, future).await
}

pub fn is_sql_audit_active() -> bool {
    SQL_AUDIT_ACTIVE.try_with(|active| *active).unwrap_or(false)
}
