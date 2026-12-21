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
        }
    }
}

tokio::task_local! {
    static CURRENT_PRINCIPAL: Arc<Principal>;
    static SQL_AUDIT_ACTIVE: bool;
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

pub fn inherit_current_principal<F>(future: F) -> impl Future<Output = F::Output>
where
    F: Future,
{
    let captured = current_principal();
    async move {
        if let Some(principal) = captured {
            with_principal(principal, future).await
        } else {
            future.await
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
