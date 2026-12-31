// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::db::sqlite::{connect_path_create_if_missing, SqliteHandle};

use super::principal::{OperationPerm, PermSet, SensitivityLevel, TeamMcpMode, TeamRole};

pub(crate) const DEFAULT_TENANT_ID: &str = "default";
pub(crate) const MAX_LOGIN_ATTEMPTS: i64 = 5;
pub(crate) const LOGIN_LOCKOUT_SECS: i64 = 60;
pub(crate) const MAX_MCP_TOKENS_PER_USER: i64 = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamUser {
    pub id: String,
    pub tenant_id: String,
    pub username: String,
    pub display_name: String,
    pub role: TeamRole,
    pub enabled: bool,
    pub must_change_password: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub mcp_mode: TeamMcpMode,
    #[serde(default)]
    pub effective_mcp_mode: TeamMcpMode,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTeamUserInput {
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub password: String,
    pub role: TeamRole,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub must_change_password: bool,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub mcp_mode: Option<TeamMcpMode>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateTeamUserInput {
    pub display_name: Option<String>,
    pub role: Option<TeamRole>,
    pub enabled: Option<bool>,
    pub must_change_password: Option<bool>,
    pub group_ids: Option<Vec<String>>,
    #[serde(default)]
    pub mcp_mode: Option<TeamMcpMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamGroup {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub description: String,
    pub member_user_ids: Vec<String>,
    #[serde(default)]
    pub mcp_mode: TeamMcpMode,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveTeamGroupInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub member_user_ids: Vec<String>,
    #[serde(default)]
    pub mcp_mode: TeamMcpMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMcpTokenInfo {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub name: String,
    pub token_prefix: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedTeamMcpToken {
    pub token: TeamMcpTokenInfo,
    pub raw_token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantSubjectType {
    User,
    Group,
}

impl GrantSubjectType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user" => Some(Self::User),
            "group" => Some(Self::Group),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskingAlgorithm {
    #[default]
    Partial,
    Redact,
    Hmac,
}

impl MaskingAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Partial => "partial",
            Self::Redact => "redact",
            Self::Hmac => "hmac",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "partial" | "mask" | "partial_mask" => Some(Self::Partial),
            "redact" | "redacted" | "full" | "hide" => Some(Self::Redact),
            "hmac" | "hash" | "pseudonym" => Some(Self::Hmac),
            _ => None,
        }
    }

    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::Partial => 1,
            Self::Hmac => 2,
            Self::Redact => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedQueryMode {
    #[default]
    Reject,
    MaskAll,
}

impl UnresolvedQueryMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::MaskAll => "mask_all",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reject" | "block" | "deny" => Some(Self::Reject),
            "mask_all" | "maskall" | "mask" => Some(Self::MaskAll),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMaskingPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub enforce_on_mcp_and_ai: bool,
    #[serde(default)]
    pub apply_to_admins: bool,
    #[serde(default = "default_true")]
    pub block_where_on_sensitive: bool,
    #[serde(default)]
    pub unresolved_query_mode: UnresolvedQueryMode,
}

impl Default for TeamMaskingPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            enforce_on_mcp_and_ai: true,
            apply_to_admins: false,
            block_where_on_sensitive: true,
            unresolved_query_mode: UnresolvedQueryMode::Reject,
        }
    }
}

fn default_rule_sensitivity_level() -> SensitivityLevel {
    SensitivityLevel::L3
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataMaskingRule {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub connection_id: String,
    pub database_pattern: String,
    pub schema_pattern: String,
    pub table_pattern: String,
    pub column_patterns: Vec<String>,
    #[serde(default)]
    pub target_user_ids: Vec<String>,
    pub sensitivity_level: SensitivityLevel,
    pub algorithm: MaskingAlgorithm,
    pub enabled: bool,
    pub created_by: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveDataMaskingRuleInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub connection_id: String,
    #[serde(default)]
    pub database_pattern: String,
    #[serde(default)]
    pub schema_pattern: String,
    #[serde(default)]
    pub table_pattern: String,
    #[serde(default)]
    pub column_patterns: Vec<String>,
    #[serde(default)]
    pub target_user_ids: Vec<String>,
    #[serde(default = "default_rule_sensitivity_level")]
    pub sensitivity_level: SensitivityLevel,
    #[serde(default)]
    pub algorithm: MaskingAlgorithm,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub(crate) struct NormalizedMaskingRuleInput {
    pub id: Option<String>,
    pub name: String,
    pub connection_id: String,
    pub database_pattern: String,
    pub schema_pattern: String,
    pub table_pattern: String,
    pub column_patterns: Vec<String>,
    pub column_expr: String,
    pub target_user_ids: Vec<String>,
    pub target_users_json: String,
    pub sensitivity_level: SensitivityLevel,
    pub algorithm: MaskingAlgorithm,
    pub enabled: bool,
}

pub(crate) fn decode_target_users_json(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "[]" || trimmed == "*" || trimmed == "\"*\"" {
        return Vec::new();
    }
    let parsed: Vec<String> = serde_json::from_str(trimmed).unwrap_or_default();
    let mut out = Vec::new();
    for uid in parsed {
        let u = uid.trim();
        if !u.is_empty() && u != "*" && !out.iter().any(|e: &String| e == u) {
            out.push(u.to_string());
        }
    }
    out
}

pub(crate) fn split_column_patterns(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for piece in raw.split([';', ',', '\n']) {
        let tok = piece.trim();
        if !tok.is_empty() && !out.iter().any(|e| e.eq_ignore_ascii_case(tok)) {
            out.push(tok.to_string());
        }
    }
    out
}

pub(crate) fn normalize_masking_rule_input(
    input: SaveDataMaskingRuleInput,
) -> Result<NormalizedMaskingRuleInput, String> {
    let normalize_scope = |raw: &str| -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "*" {
            "*".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let connection_id = normalize_scope(&input.connection_id);
    let database_pattern = normalize_scope(&input.database_pattern);
    let schema_pattern = normalize_scope(&input.schema_pattern);
    let table_pattern = normalize_scope(&input.table_pattern);

    let mut column_patterns: Vec<String> = Vec::new();
    for entry in &input.column_patterns {
        for piece in entry.split([';', ',', '\n']) {
            let tok = piece.trim();
            if tok.is_empty() {
                continue;
            }
            if tok.len() > 128 {
                return Err("Column pattern must be at most 128 characters".to_string());
            }
            if !column_patterns.iter().any(|existing: &String| existing.eq_ignore_ascii_case(tok)) {
                column_patterns.push(tok.to_string());
            }
        }
    }
    if column_patterns.is_empty() {
        return Err("At least one column name or wildcard pattern is required".to_string());
    }
    if connection_id == "*"
        && database_pattern == "*"
        && schema_pattern == "*"
        && table_pattern == "*"
        && column_patterns.iter().any(|p| p == "*")
    {
        return Err("Global rule (*.*.*) must specify explicit column names or patterns instead of '*'".to_string());
    }
    let column_expr = column_patterns.join(", ");
    let target_user_ids: Vec<String> = if input.target_user_ids.iter().any(|u| u.trim() == "*") {
        Vec::new()
    } else {
        input
            .target_user_ids
            .iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let target_users_json = serde_json::to_string(&target_user_ids).unwrap_or_else(|_| "[]".to_string());
    let sensitivity_level = input.sensitivity_level.max(SensitivityLevel::L2);
    let trimmed_name = input.name.trim();
    let name: String = if trimmed_name.is_empty() {
        column_expr.chars().take(160).collect()
    } else {
        trimmed_name.chars().take(160).collect()
    };
    let id = input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

    Ok(NormalizedMaskingRuleInput {
        id,
        name,
        connection_id,
        database_pattern,
        schema_pattern,
        table_pattern,
        column_patterns,
        column_expr,
        target_user_ids,
        target_users_json,
        sensitivity_level,
        algorithm: input.algorithm,
        enabled: input.enabled,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionGrant {
    pub id: String,
    pub tenant_id: String,
    pub connection_id: String,
    pub subject_type: GrantSubjectType,
    pub subject_id: String,
    pub all_databases: bool,
    pub databases: Vec<String>,
    #[serde(default = "default_true")]
    pub all_schemas: bool,
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default = "default_true")]
    pub all_tables: bool,
    #[serde(default)]
    pub tables: Vec<String>,
    pub perms: PermSet,
    #[serde(default)]
    pub clearance_level: SensitivityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub created_by: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ConnectionGrant {
    pub fn is_expired_at(&self, now_secs: i64) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now_secs)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveConnectionGrantInput {
    #[serde(default)]
    pub id: Option<String>,
    pub connection_id: String,
    pub subject_type: GrantSubjectType,
    pub subject_id: String,
    #[serde(default)]
    pub all_databases: bool,
    #[serde(default)]
    pub databases: Vec<String>,
    #[serde(default = "default_true")]
    pub all_schemas: bool,
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default = "default_true")]
    pub all_tables: bool,
    #[serde(default)]
    pub tables: Vec<String>,
    pub perms: PermSet,
    #[serde(default)]
    pub clearance_level: SensitivityLevel,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

fn default_watermark_density() -> String {
    "subtle".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamWatermarkSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub show_ip: bool,
    #[serde(default = "default_true")]
    pub show_time: bool,
    #[serde(default)]
    pub custom_text: String,
    #[serde(default = "default_watermark_density")]
    pub density: String,
}

impl Default for TeamWatermarkSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            show_ip: true,
            show_time: true,
            custom_text: String::new(),
            density: default_watermark_density(),
        }
    }
}

impl TeamWatermarkSettings {
    pub fn normalized(&self) -> Self {
        let custom_text: String = self.custom_text.trim().chars().take(64).collect();
        let density = match self.density.trim().to_ascii_lowercase().as_str() {
            "medium" => "medium",
            "strong" => "strong",
            _ => "subtle",
        }
        .to_string();
        Self { enabled: self.enabled, show_ip: self.show_ip, show_time: self.show_time, custom_text, density }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseScopedPerm {
    pub database: String,
    pub perms: PermSet,
    #[serde(default)]
    pub clearance_level: SensitivityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedObjectPermRule {
    pub all_databases: bool,
    #[serde(default)]
    pub databases: Vec<String>,
    #[serde(default = "default_true")]
    pub all_schemas: bool,
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default = "default_true")]
    pub all_tables: bool,
    #[serde(default)]
    pub tables: Vec<String>,
    pub perms: PermSet,
    #[serde(default)]
    pub clearance_level: SensitivityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl ScopedObjectPermRule {
    pub fn matches_database(&self, database: Option<&str>) -> bool {
        if self.all_databases {
            return true;
        }
        let Some(db) = database.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        self.databases.iter().any(|allowed| wildcard_pattern_matches(allowed, db))
    }

    pub fn matches_schema_in_database(&self, database: &str, schema: &str) -> bool {
        if !self.matches_database(Some(database)) {
            return false;
        }
        let sch = schema.trim();
        if sch.is_empty() {
            return false;
        }
        if !self.all_schemas && !self.schemas.iter().any(|pat| wildcard_pattern_matches(pat, sch)) {
            return false;
        }
        if self.all_tables {
            return true;
        }
        // If all table patterns are dot-qualified (`schema_pat.table_pat`), require at least one schema prefix to match.
        let mut has_unqualified = false;
        for raw_pat in &self.tables {
            let pat = raw_pat.trim();
            if pat.is_empty() {
                continue;
            }
            if let Some((s_pat, _)) = pat.split_once('.') {
                if wildcard_pattern_matches(s_pat, sch) {
                    return true;
                }
            } else {
                has_unqualified = true;
            }
        }
        has_unqualified
    }

    pub fn matches_object(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        table: &str,
        is_three_tier: bool,
    ) -> bool {
        if !self.matches_database(database) {
            return false;
        }
        let tbl = table.trim();
        if tbl.is_empty() {
            return false;
        }
        let clean_schema = schema.map(str::trim).filter(|s| !s.is_empty());
        if is_three_tier {
            if !self.all_schemas {
                let Some(sch) = clean_schema else {
                    return false;
                };
                if !self.schemas.iter().any(|pat| wildcard_pattern_matches(pat, sch)) {
                    return false;
                }
            }
        } else if !self.all_schemas {
            let effective = clean_schema.or_else(|| database.map(str::trim).filter(|s| !s.is_empty()));
            if let Some(eff) = effective {
                if !self.schemas.iter().any(|pat| wildcard_pattern_matches(pat, eff)) {
                    return false;
                }
            }
        }

        if self.all_tables {
            return true;
        }
        for raw_pat in &self.tables {
            let pat = raw_pat.trim();
            if pat.is_empty() {
                continue;
            }
            if let Some((prefix_pat, tbl_pat)) = pat.split_once('.') {
                if is_three_tier {
                    if let Some(sch) = clean_schema {
                        if wildcard_pattern_matches(prefix_pat, sch) && wildcard_pattern_matches(tbl_pat, tbl) {
                            return true;
                        }
                    }
                } else if let Some(db) = database.map(str::trim).filter(|s| !s.is_empty()) {
                    if wildcard_pattern_matches(prefix_pat, db) && wildcard_pattern_matches(tbl_pat, tbl) {
                        return true;
                    }
                }
            } else if wildcard_pattern_matches(pat, tbl) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveConnectionAccess {
    pub connection_id: String,
    pub allowed: bool,
    pub all_databases: bool,
    pub databases: Vec<String>,
    pub perms: PermSet,
    #[serde(default)]
    pub all_databases_perms: PermSet,
    #[serde(default)]
    pub clearance_level: SensitivityLevel,
    #[serde(default)]
    pub all_databases_clearance: SensitivityLevel,
    #[serde(default)]
    pub database_perms: Vec<DatabaseScopedPerm>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_rules: Vec<ScopedObjectPermRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_databases_expires_at: Option<i64>,
}

impl EffectiveConnectionAccess {
    pub fn denied(connection_id: &str) -> Self {
        Self {
            connection_id: connection_id.to_string(),
            allowed: false,
            all_databases: false,
            databases: Vec::new(),
            perms: PermSet::none(),
            all_databases_perms: PermSet::none(),
            clearance_level: SensitivityLevel::L1,
            all_databases_clearance: SensitivityLevel::L1,
            database_perms: Vec::new(),
            object_rules: Vec::new(),
            earliest_expires_at: None,
            all_databases_expires_at: None,
        }
    }

    pub fn full_admin(connection_id: &str) -> Self {
        Self {
            connection_id: connection_id.to_string(),
            allowed: true,
            all_databases: true,
            databases: Vec::new(),
            perms: PermSet::full(),
            all_databases_perms: PermSet::full(),
            clearance_level: SensitivityLevel::L4,
            all_databases_clearance: SensitivityLevel::L4,
            database_perms: Vec::new(),
            object_rules: Vec::new(),
            earliest_expires_at: None,
            all_databases_expires_at: None,
        }
    }

    pub fn allows_database(&self, database: Option<&str>) -> bool {
        if !self.allowed {
            return false;
        }
        if self.all_databases {
            return true;
        }
        let Some(db) = database.map(str::trim).filter(|s| !s.is_empty()) else {
            // Connection-level handshake without a target database yet is permitted if at least one DB is granted.
            return !self.databases.is_empty();
        };
        // Metadata system catalogs needed by drivers to inspect the granted databases
        if matches!(db.to_ascii_lowercase().as_str(), "information_schema" | "pg_catalog") {
            return true;
        }
        self.databases.iter().any(|allowed| wildcard_pattern_matches(allowed, db))
    }

    /// Resolve effective whole-database (`*.*` all schemas and all tables) action permissions for `database`,
    /// combining any connection-wide (`*.*.*`) grant with unrestricted database grants targeting `database`.
    pub fn perms_for_database(&self, database: Option<&str>) -> PermSet {
        if !self.allowed {
            return PermSet::none();
        }
        let Some(db) = database.map(str::trim).filter(|s| !s.is_empty()) else {
            if !self.object_rules.is_empty() && !self.all_databases_perms.any() && self.database_perms.is_empty() {
                return PermSet::none();
            }
            return self.perms;
        };
        if matches!(db.to_ascii_lowercase().as_str(), "information_schema" | "pg_catalog") {
            let mut catalog_perms = if self.all_databases { self.all_databases_perms } else { PermSet::none() };
            catalog_perms.can_query |= self.perms.allows(OperationPerm::Query);
            return catalog_perms;
        }
        let mut effective = if self.all_databases { self.all_databases_perms } else { PermSet::none() };
        for item in &self.database_perms {
            if item.database.eq_ignore_ascii_case(db) {
                effective.merge(item.perms);
            }
        }
        // Backward compatibility if an EffectiveConnectionAccess was constructed without populating database_perms or object_rules
        if !effective.any()
            && self.database_perms.is_empty()
            && self.object_rules.is_empty()
            && !self.all_databases_perms.any()
            && self.allows_database(Some(db))
        {
            return self.perms;
        }
        effective
    }

    /// Resolve the union of action permissions across BOTH whole-database grants AND any schema/table-scoped
    /// rules matching `database` (used for coarse read-only capability flags and zero-table scalar queries).
    pub fn any_object_perms_for_database(&self, database: Option<&str>) -> PermSet {
        if !self.allowed {
            return PermSet::none();
        }
        let Some(db) = database.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.perms;
        };
        let mut effective = self.perms_for_database(Some(db));
        for rule in &self.object_rules {
            if rule.matches_database(Some(db)) {
                effective.merge(rule.perms);
            }
        }
        effective
    }

    pub fn allows_operation(&self, database: Option<&str>, perm: OperationPerm) -> bool {
        self.allows_database(database) && self.perms_for_database(database).allows(perm)
    }

    pub fn allows_any_object_operation(&self, database: Option<&str>, perm: OperationPerm) -> bool {
        self.allows_database(database) && self.any_object_perms_for_database(database).allows(perm)
    }

    /// Returns true if the user does NOT hold unrestricted whole-database (`*.*`) `perm` on `database`
    /// (meaning access on `database` is gated by fine-grained schema/table whitelist rules or denied).
    pub fn has_object_restrictions_for_perm(&self, database: Option<&str>, perm: OperationPerm) -> bool {
        !self.allows_operation(database, perm)
    }

    /// Check whether `perm` is granted on a specific `(database, schema, table)` object.
    pub fn allows_object_operation(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        table: &str,
        is_three_tier: bool,
        perm: OperationPerm,
    ) -> bool {
        if !self.allows_database(database) {
            return false;
        }
        if self.perms_for_database(database).allows(perm) {
            return true;
        }
        self.object_rules
            .iter()
            .any(|rule| rule.perms.allows(perm) && rule.matches_object(database, schema, table, is_three_tier))
    }

    /// Check whether a schema should be visible when enumerating schemas in `database` on a 3-tier engine.
    pub fn allows_listed_schema(&self, database: &str, schema: &str) -> bool {
        if !self.allows_database(Some(database)) {
            return false;
        }
        if self.perms_for_database(Some(database)).any() {
            return true;
        }
        self.object_rules.iter().any(|rule| rule.perms.any() && rule.matches_schema_in_database(database, schema))
    }

    /// Returns true when every table/view inside `(database, schema)` is visible without per-table filtering.
    pub fn allows_all_objects_in_schema(&self, database: &str, schema: Option<&str>, is_three_tier: bool) -> bool {
        if !self.allows_database(Some(database)) {
            return false;
        }
        if self.perms_for_database(Some(database)).any() {
            return true;
        }
        let clean_schema = schema.map(str::trim).filter(|s| !s.is_empty());
        self.object_rules.iter().any(|rule| {
            if !rule.perms.any() || !rule.all_tables || !rule.matches_database(Some(database)) {
                return false;
            }
            if !is_three_tier || rule.all_schemas {
                return true;
            }
            clean_schema.is_some_and(|sch| rule.schemas.iter().any(|pat| wildcard_pattern_matches(pat, sch)))
        })
    }

    /// Check whether a specific table/view/collection should be visible in metadata browsers, completion, or MCP.
    pub fn allows_listed_object(
        &self,
        database: &str,
        schema: Option<&str>,
        object_name: &str,
        is_three_tier: bool,
    ) -> bool {
        if !self.allows_database(Some(database)) {
            return false;
        }
        if self.perms_for_database(Some(database)).any() {
            return true;
        }
        self.object_rules
            .iter()
            .any(|rule| rule.perms.any() && rule.matches_object(Some(database), schema, object_name, is_three_tier))
    }

    /// Resolve effective plaintext sensitivity clearance (`L1..=L4`) for a specific database,
    /// combining any connection-wide (`*.*.*`) clearance with whole-database grants targeting `database`.
    pub fn clearance_for_database(&self, database: Option<&str>) -> SensitivityLevel {
        if !self.allowed {
            return SensitivityLevel::L1;
        }
        let Some(db) = database.map(str::trim).filter(|s| !s.is_empty()) else {
            return if self.all_databases { self.all_databases_clearance } else { self.clearance_level };
        };
        let mut effective = if self.all_databases { self.all_databases_clearance } else { SensitivityLevel::L1 };
        for item in &self.database_perms {
            if item.database.eq_ignore_ascii_case(db) {
                effective = effective.merge(item.clearance_level);
            }
        }
        // When no whole-database Query rule applies to `db`, if every active Query object rule on `db`
        // grants at least clearance `min_obj`, safely elevate `effective` up to `min_obj` without leaking
        // a single-table L3 grant across sibling L1 tables on the same database.
        if !self.perms_for_database(Some(db)).allows(OperationPerm::Query) {
            let mut min_obj_clearance: Option<SensitivityLevel> = None;
            for rule in &self.object_rules {
                if rule.perms.allows(OperationPerm::Query) && rule.matches_database(Some(db)) {
                    min_obj_clearance = Some(match min_obj_clearance {
                        None => rule.clearance_level,
                        Some(cur) => cur.min(rule.clearance_level),
                    });
                }
            }
            if let Some(min_clr) = min_obj_clearance {
                effective = effective.merge(min_clr);
            }
        }
        if effective == SensitivityLevel::L1
            && self.database_perms.is_empty()
            && self.object_rules.is_empty()
            && !self.all_databases
            && self.allows_database(Some(db))
        {
            return self.clearance_level;
        }
        effective
    }

    /// Resolve effective plaintext sensitivity clearance (`L1..=L4`) for a specific `(database, schema, table)` object,
    /// merging whole-database clearance with any matching fine-grained schema/table rule clearance.
    pub fn clearance_for_object(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        table: &str,
        is_three_tier: bool,
    ) -> SensitivityLevel {
        let mut effective = self.clearance_for_database(database);
        for rule in &self.object_rules {
            if rule.perms.allows(OperationPerm::Query) && rule.matches_object(database, schema, table, is_three_tier) {
                effective = effective.merge(rule.clearance_level);
            }
        }
        effective
    }

    pub fn allows_listed_database(&self, database: &str) -> bool {
        if !self.allowed {
            return false;
        }
        if self.all_databases {
            return true;
        }
        let db = database.trim();
        self.databases.iter().any(|allowed| wildcard_pattern_matches(allowed, db))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamSessionInfo {
    pub session_id: String,
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub role: TeamRole,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailure {
    SetupRequired,
    InvalidCredentials,
    Disabled,
    Locked { retry_after_secs: i64 },
    Internal(String),
}

fn default_true() -> bool {
    true
}

fn now_unix_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn hash_session_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hash_password(password: &str) -> Result<String, String> {
    if password.is_empty() {
        return Err("Password must not be empty".to_string());
    }
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Failed to hash password: {e}"))
}

pub fn verify_password_hash(password: &str, hash_str: &str) -> Result<bool, String> {
    let parsed = PasswordHash::new(hash_str).map_err(|e| format!("Invalid password hash: {e}"))?;
    Ok(Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
}

pub(crate) fn validate_username(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 64 {
        return Err("Username must be between 2 and 64 characters".to_string());
    }
    if !trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@')) {
        return Err("Username may only contain letters, digits, '_', '-', '.', or '@'".to_string());
    }
    Ok(trimmed.to_string())
}

pub(crate) fn encode_db_scope(all_databases: bool, databases: &[String]) -> String {
    if all_databases || databases.iter().any(|d| d.trim() == "*") {
        return "\"*\"".to_string();
    }
    let cleaned: Vec<String> = databases
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    serde_json::to_string(&cleaned).unwrap_or_else(|_| "[]".to_string())
}

pub(crate) fn encode_object_scope(all_items: bool, items: &[String]) -> String {
    if all_items {
        return "\"*\"".to_string();
    }
    let mut cleaned: Vec<String> = Vec::new();
    for raw in items {
        for piece in raw.split([',', ';', '\n']) {
            let tok = piece.trim();
            if tok.is_empty() {
                continue;
            }
            if tok == "*" {
                return "\"*\"".to_string();
            }
            if !cleaned.iter().any(|existing| existing.eq_ignore_ascii_case(tok)) {
                cleaned.push(tok.to_string());
            }
        }
    }
    cleaned.sort_by_key(|a| a.to_ascii_lowercase());
    serde_json::to_string(&cleaned).unwrap_or_else(|_| "[]".to_string())
}

pub(crate) fn decode_object_scope(raw: &str) -> (bool, Vec<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "\"*\"" {
        return (true, Vec::new());
    }
    decode_db_scope(trimmed)
}

/// Case-insensitive glob matcher supporting `*` (0+ chars) and `?` (single char).
pub fn wildcard_pattern_matches(pattern: &str, candidate: &str) -> bool {
    let pat_str = pattern.trim();
    let cand_str = candidate.trim();
    if pat_str.is_empty() || cand_str.is_empty() {
        return false;
    }
    if pat_str == "*" {
        return true;
    }
    if !pat_str.contains('*') && !pat_str.contains('?') {
        return pat_str.eq_ignore_ascii_case(cand_str);
    }
    let pat: Vec<char> = pat_str.chars().map(|c| c.to_ascii_lowercase()).collect();
    let cand: Vec<char> = cand_str.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut p_idx, mut c_idx) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while c_idx < cand.len() {
        if p_idx < pat.len() && (pat[p_idx] == '?' || pat[p_idx] == cand[c_idx]) {
            p_idx += 1;
            c_idx += 1;
        } else if p_idx < pat.len() && pat[p_idx] == '*' {
            star_idx = Some(p_idx);
            match_idx = c_idx;
            p_idx += 1;
        } else if let Some(s_idx) = star_idx {
            p_idx = s_idx + 1;
            match_idx += 1;
            c_idx = match_idx;
        } else {
            return false;
        }
    }
    while p_idx < pat.len() && pat[p_idx] == '*' {
        p_idx += 1;
    }
    p_idx == pat.len()
}

pub(crate) fn decode_db_scope(raw: &str) -> (bool, Vec<String>) {
    let trimmed = raw.trim();
    if trimmed == "*" || trimmed == "\"*\"" {
        return (true, Vec::new());
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::String(s)) if s.trim() == "*" => (true, Vec::new()),
        Ok(serde_json::Value::Array(items)) => {
            let mut dbs = Vec::new();
            for item in items {
                if let Some(s) = item.as_str() {
                    let s = s.trim();
                    if s == "*" {
                        return (true, Vec::new());
                    }
                    if !s.is_empty() {
                        dbs.push(s.to_string());
                    }
                }
            }
            (false, dbs)
        }
        _ => (false, Vec::new()),
    }
}

#[derive(Clone)]
enum TeamIamBackend {
    Sqlite(SqliteHandle),
    Postgres(super::iam_pg::PgTeamIamStore),
}

#[derive(Clone)]
pub struct TeamIamStore {
    backend: TeamIamBackend,
}

impl TeamIamStore {
    pub async fn open_postgres(pg: super::cluster::ClusterPgBridge) -> Result<Self, String> {
        let store = super::iam_pg::PgTeamIamStore::open(pg).await?;
        Ok(Self { backend: TeamIamBackend::Postgres(store) })
    }

    pub async fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create IAM directory: {e}"))?;
        }
        let path_str = path.to_str().ok_or_else(|| "Invalid IAM database path".to_string())?;
        let db = connect_path_create_if_missing(path_str).await?;
        db.with_connection(|conn| {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA foreign_keys = ON;
                 PRAGMA busy_timeout = 5000;

                 CREATE TABLE IF NOT EXISTS team_users (
                     id TEXT PRIMARY KEY,
                     tenant_id TEXT NOT NULL DEFAULT 'default',
                     username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                     display_name TEXT NOT NULL,
                     password_hash TEXT NOT NULL,
                     role TEXT NOT NULL,
                     enabled INTEGER NOT NULL DEFAULT 1,
                     must_change_password INTEGER NOT NULL DEFAULT 0,
                     mcp_mode TEXT NOT NULL DEFAULT 'disabled',
                     failed_attempts INTEGER NOT NULL DEFAULT 0,
                     locked_until INTEGER,
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS team_groups (
                     id TEXT PRIMARY KEY,
                     tenant_id TEXT NOT NULL DEFAULT 'default',
                     name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                     description TEXT NOT NULL DEFAULT '',
                     mcp_mode TEXT NOT NULL DEFAULT 'disabled',
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS team_group_members (
                     group_id TEXT NOT NULL REFERENCES team_groups(id) ON DELETE CASCADE,
                     user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                     added_at INTEGER NOT NULL,
                     PRIMARY KEY (group_id, user_id)
                 );

                 CREATE TABLE IF NOT EXISTS team_connection_grants (
                     id TEXT PRIMARY KEY,
                     tenant_id TEXT NOT NULL DEFAULT 'default',
                     connection_id TEXT NOT NULL,
                     subject_type TEXT NOT NULL,
                     subject_id TEXT NOT NULL,
                     db_scope_json TEXT NOT NULL,
                     schema_scope_json TEXT NOT NULL DEFAULT '"
                    * "',
                     table_scope_json TEXT NOT NULL DEFAULT '"
                    * "',
                     can_query INTEGER NOT NULL DEFAULT 1,
                     can_dml INTEGER NOT NULL DEFAULT 0,
                     can_ddl INTEGER NOT NULL DEFAULT 0,
                     can_export INTEGER NOT NULL DEFAULT 0,
                     can_admin INTEGER NOT NULL DEFAULT 0,
                     clearance_level INTEGER NOT NULL DEFAULT 1,
                     expires_at INTEGER,
                     created_by TEXT NOT NULL DEFAULT '',
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL
                 );

                 CREATE INDEX IF NOT EXISTS idx_team_grants_subject
                     ON team_connection_grants(subject_type, subject_id);
                 CREATE INDEX IF NOT EXISTS idx_team_grants_conn
                     ON team_connection_grants(connection_id);

                 CREATE TABLE IF NOT EXISTS team_user_saved_sql (
                     id TEXT PRIMARY KEY,
                     user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                     name TEXT NOT NULL,
                     sql_text TEXT NOT NULL,
                     connection_id TEXT,
                     database_name TEXT,
                     updated_at INTEGER NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS team_sessions (
                     token_hash TEXT PRIMARY KEY,
                     session_id TEXT NOT NULL UNIQUE,
                     user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                     client_ip TEXT,
                     user_agent TEXT,
                     created_at INTEGER NOT NULL,
                     last_seen_at INTEGER NOT NULL,
                     expires_at INTEGER NOT NULL
                 );

                 CREATE INDEX IF NOT EXISTS idx_team_sessions_user
                     ON team_sessions(user_id);

                 CREATE TABLE IF NOT EXISTS team_mcp_tokens (
                     id TEXT PRIMARY KEY,
                     token_hash TEXT NOT NULL UNIQUE,
                     token_prefix TEXT NOT NULL,
                     user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                     name TEXT NOT NULL DEFAULT 'Default',
                     created_at INTEGER NOT NULL,
                     last_used_at INTEGER,
                     expires_at INTEGER
                 );

                 CREATE INDEX IF NOT EXISTS idx_team_mcp_tokens_user
                     ON team_mcp_tokens(user_id);

                 CREATE TABLE IF NOT EXISTS team_masking_rules (
                     id TEXT PRIMARY KEY,
                     tenant_id TEXT NOT NULL DEFAULT 'default',
                     connection_id TEXT NOT NULL DEFAULT '*',
                     database_name TEXT NOT NULL DEFAULT '*',
                     schema_name TEXT NOT NULL DEFAULT '*',
                     table_name TEXT NOT NULL DEFAULT '*',
                     column_expr TEXT NOT NULL,
                     target_users_json TEXT NOT NULL DEFAULT '[]',
                     sensitivity_level INTEGER NOT NULL DEFAULT 3,
                     algorithm TEXT NOT NULL DEFAULT 'partial',
                     enabled INTEGER NOT NULL DEFAULT 1,
                     description TEXT NOT NULL DEFAULT '',
                     created_by TEXT NOT NULL DEFAULT '',
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL
                 );

                 CREATE INDEX IF NOT EXISTS idx_team_masking_rules_conn
                     ON team_masking_rules(connection_id);

                 CREATE TABLE IF NOT EXISTS team_kv_settings (
                     key TEXT PRIMARY KEY,
                     value_text TEXT NOT NULL,
                     updated_at INTEGER NOT NULL
                 );",
            )
            .map_err(|e| format!("Failed to initialize IAM schema: {e}"))?;
            migrate_legacy_grants_unique_constraint(conn)?;
            migrate_grants_expires_at(conn)?;
            migrate_grants_clearance_level(conn)?;
            migrate_grants_object_scope(conn)?;
            migrate_masking_rules_target_users(conn)?;
            migrate_mcp_schema(conn)
        })?;
        Ok(Self { backend: TeamIamBackend::Sqlite(db) })
    }

    pub fn has_any_users(&self) -> Result<bool, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.has_any_users(),
        };
        db.with_connection(|conn| {
            let count: i64 =
                conn.query_row("SELECT COUNT(1) FROM team_users", [], |row| row.get(0)).map_err(|e| e.to_string())?;
            Ok(count > 0)
        })
    }

    pub fn bootstrap_admin(&self, username: &str, password: &str) -> Result<TeamUser, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.bootstrap_admin(username, password),
        };
        let username = validate_username(username)?;
        let password_hash = hash_password(password)?;
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            let existing: i64 = tx
                .query_row("SELECT COUNT(1) FROM team_users", [], |row| row.get(0))
                .map_err(|e| e.to_string())?;
            if existing > 0 {
                return Err("Admin bootstrap denied: users already exist".to_string());
            }
            let id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO team_users (id, tenant_id, username, display_name, password_hash, role, enabled, must_change_password, mcp_mode, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'admin', 1, 0, 'inherit', ?6, ?6)",
                params![id, DEFAULT_TENANT_ID, username, username, password_hash, now],
            )
            .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
            Ok(TeamUser {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                username: username.clone(),
                display_name: username,
                role: TeamRole::Admin,
                enabled: true,
                must_change_password: false,
                created_at: now,
                updated_at: now,
                group_ids: Vec::new(),
                mcp_mode: TeamMcpMode::Inherit,
                effective_mcp_mode: TeamMcpMode::Inherit,
            })
        })
    }

    /// Ensure an initial admin exists from environment startup config if the database is empty.
    pub fn ensure_bootstrap_admin(&self, username: &str, password: &str) -> Result<Option<TeamUser>, String> {
        if self.has_any_users()? {
            return Ok(None);
        }
        match self.bootstrap_admin(username, password) {
            Ok(user) => Ok(Some(user)),
            Err(err) if err.contains("users already exist") => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        client_ip: Option<&str>,
        user_agent: Option<&str>,
        session_ttl_secs: i64,
    ) -> Result<(TeamUser, String, String), AuthFailure> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => {
                return pg.authenticate(username, password, client_ip, user_agent, session_ttl_secs);
            }
        };
        let trimmed_user = username.trim();
        let now = now_unix_secs();
        db
            .with_connection(|conn| {
                let total_users: i64 = conn
                    .query_row("SELECT COUNT(1) FROM team_users", [], |row| row.get(0))
                    .map_err(|e| e.to_string())?;
                if total_users == 0 {
                    return Ok(Err(AuthFailure::SetupRequired));
                }
                if trimmed_user.is_empty() {
                    return Ok(Err(AuthFailure::InvalidCredentials));
                }

                let row = conn
                    .query_row(
                        "SELECT id, tenant_id, username, display_name, password_hash, role, enabled, must_change_password,
                                failed_attempts, locked_until, created_at, updated_at, mcp_mode
                         FROM team_users WHERE username = ?1",
                        params![trimmed_user],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, String>(3)?,
                                row.get::<_, String>(4)?,
                                row.get::<_, String>(5)?,
                                row.get::<_, i64>(6)? != 0,
                                row.get::<_, i64>(7)? != 0,
                                row.get::<_, i64>(8)?,
                                row.get::<_, Option<i64>>(9)?,
                                row.get::<_, i64>(10)?,
                                row.get::<_, i64>(11)?,
                                row.get::<_, String>(12)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;

                let Some((
                    id,
                    tenant_id,
                    uname,
                    display_name,
                    pwd_hash,
                    role_str,
                    enabled,
                    must_change_pwd,
                    failed_attempts,
                    locked_until,
                    created_at,
                    updated_at,
                    mcp_mode_str,
                )) = row
                else {
                    return Ok(Err(AuthFailure::InvalidCredentials));
                };

                if !enabled {
                    return Ok(Err(AuthFailure::Disabled));
                }
                if let Some(until) = locked_until {
                    if until > now {
                        return Ok(Err(AuthFailure::Locked { retry_after_secs: until - now }));
                    }
                }

                let valid = verify_password_hash(password, &pwd_hash)?;
                if !valid {
                    let next_fails = failed_attempts + 1;
                    if next_fails >= MAX_LOGIN_ATTEMPTS {
                        let lock_until = now + LOGIN_LOCKOUT_SECS;
                        conn.execute(
                            "UPDATE team_users SET failed_attempts = 0, locked_until = ?1 WHERE id = ?2",
                            params![lock_until, id],
                        )
                        .map_err(|e| e.to_string())?;
                    } else {
                        conn.execute(
                            "UPDATE team_users SET failed_attempts = ?1 WHERE id = ?2",
                            params![next_fails, id],
                        )
                        .map_err(|e| e.to_string())?;
                    }
                    return Ok(Err(AuthFailure::InvalidCredentials));
                }

                conn.execute(
                    "UPDATE team_users SET failed_attempts = 0, locked_until = NULL WHERE id = ?1",
                    params![id],
                )
                .map_err(|e| e.to_string())?;

                // Clean up expired sessions opportunistically
                let _ = conn.execute("DELETE FROM team_sessions WHERE expires_at <= ?1", params![now]);

                let raw_token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
                let token_hash = hash_session_token(&raw_token);
                let session_id = Uuid::new_v4().to_string();
                let expires_at = now + session_ttl_secs.max(300);

                conn.execute(
                    "INSERT INTO team_sessions (token_hash, session_id, user_id, client_ip, user_agent, created_at, last_seen_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
                    params![token_hash, session_id, id, client_ip, user_agent, now, expires_at],
                )
                .map_err(|e| e.to_string())?;

                let (group_ids, group_mcp) = load_user_groups_and_mcp_on_conn(conn, &id)?;
                let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
                let mcp_mode = TeamMcpMode::from_str_name(&mcp_mode_str).unwrap_or(TeamMcpMode::Disabled);
                let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
                let user = TeamUser {
                    id,
                    tenant_id,
                    username: uname,
                    display_name,
                    role,
                    enabled,
                    must_change_password: must_change_pwd,
                    created_at,
                    updated_at,
                    group_ids,
                    mcp_mode,
                    effective_mcp_mode,
                };
                Ok(Ok((user, raw_token, session_id)))
            })
            .unwrap_or_else(|e| Err(AuthFailure::Internal(e)))
    }

    pub fn create_session_for_user(
        &self,
        user_id: &str,
        client_ip: Option<&str>,
        user_agent: Option<&str>,
        session_ttl_secs: i64,
    ) -> Result<(String, String), String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => {
                return pg.create_session_for_user(user_id, client_ip, user_agent, session_ttl_secs);
            }
        };
        let now = now_unix_secs();
        let raw_token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let token_hash = hash_session_token(&raw_token);
        let session_id = Uuid::new_v4().to_string();
        let expires_at = now + session_ttl_secs.max(300);
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO team_sessions (token_hash, session_id, user_id, client_ip, user_agent, created_at, last_seen_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
                params![token_hash, session_id, user_id, client_ip, user_agent, now, expires_at],
            )
            .map_err(|e| e.to_string())?;
            Ok((raw_token, session_id))
        })
    }

    pub fn resolve_session(
        &self,
        raw_token: &str,
        idle_timeout_secs: i64,
    ) -> Result<Option<(TeamUser, TeamSessionInfo)>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.resolve_session(raw_token, idle_timeout_secs),
        };
        if raw_token.trim().is_empty() {
            return Ok(None);
        }
        let token_hash = hash_session_token(raw_token);
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let row = conn
                .query_row(
                    "SELECT s.session_id, s.user_id, s.client_ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at,
                            u.tenant_id, u.username, u.display_name, u.role, u.enabled, u.must_change_password, u.created_at, u.updated_at, u.mcp_mode
                     FROM team_sessions s
                     JOIN team_users u ON u.id = s.user_id
                     WHERE s.token_hash = ?1",
                    params![token_hash],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, i64>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, String>(8)?,
                            row.get::<_, String>(9)?,
                            row.get::<_, String>(10)?,
                            row.get::<_, i64>(11)? != 0,
                            row.get::<_, i64>(12)? != 0,
                            row.get::<_, i64>(13)?,
                            row.get::<_, i64>(14)?,
                            row.get::<_, String>(15)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| e.to_string())?;

            let Some((
                session_id,
                user_id,
                client_ip,
                user_agent,
                s_created,
                last_seen,
                expires_at,
                tenant_id,
                username,
                display_name,
                role_str,
                enabled,
                must_change_password,
                u_created,
                u_updated,
                mcp_mode_str,
            )) = row
            else {
                return Ok(None);
            };

            let idle_expired = idle_timeout_secs > 0 && now.saturating_sub(last_seen) > idle_timeout_secs;
            if !enabled || expires_at <= now || idle_expired {
                let _ = conn.execute("DELETE FROM team_sessions WHERE token_hash = ?1", params![token_hash]);
                return Ok(None);
            }

            // Throttle write amplification: update last_seen_at if >= 30s elapsed
            let effective_last_seen = if now.saturating_sub(last_seen) >= 30 {
                let _ = conn.execute(
                    "UPDATE team_sessions SET last_seen_at = ?1 WHERE token_hash = ?2",
                    params![now, token_hash],
                );
                now
            } else {
                last_seen
            };

            let (group_ids, group_mcp) = load_user_groups_and_mcp_on_conn(conn, &user_id)?;
            let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
            let mcp_mode = TeamMcpMode::from_str_name(&mcp_mode_str).unwrap_or(TeamMcpMode::Disabled);
            let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
            let user = TeamUser {
                id: user_id.clone(),
                tenant_id,
                username: username.clone(),
                display_name: display_name.clone(),
                role,
                enabled,
                must_change_password,
                created_at: u_created,
                updated_at: u_updated,
                group_ids,
                mcp_mode,
                effective_mcp_mode,
            };
            let session = TeamSessionInfo {
                session_id,
                user_id,
                username,
                display_name,
                role,
                client_ip,
                user_agent,
                created_at: s_created,
                last_seen_at: effective_last_seen,
                expires_at,
            };
            Ok(Some((user, session)))
        })
    }

    pub fn revoke_session_by_token(&self, raw_token: &str) -> Result<Option<String>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.revoke_session_by_token(raw_token),
        };
        let token_hash = hash_session_token(raw_token);
        db.with_connection(|conn| {
            let sid: Option<String> = conn
                .query_row("SELECT session_id FROM team_sessions WHERE token_hash = ?1", params![token_hash], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|e| e.to_string())?;
            conn.execute("DELETE FROM team_sessions WHERE token_hash = ?1", params![token_hash])
                .map_err(|e| e.to_string())?;
            Ok(sid)
        })
    }

    pub fn revoke_session_by_id(&self, session_id: &str) -> Result<bool, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.revoke_session_by_id(session_id),
        };
        db.with_connection(|conn| {
            let changed = conn
                .execute("DELETE FROM team_sessions WHERE session_id = ?1", params![session_id])
                .map_err(|e| e.to_string())?;
            Ok(changed > 0)
        })
    }

    pub fn list_active_sessions(&self) -> Result<Vec<TeamSessionInfo>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.list_active_sessions(),
        };
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let _ = conn.execute("DELETE FROM team_sessions WHERE expires_at <= ?1", params![now]);
            let mut stmt = conn
                .prepare(
                    "SELECT s.session_id, s.user_id, u.username, u.display_name, u.role,
                            s.client_ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at
                     FROM team_sessions s
                     JOIN team_users u ON u.id = s.user_id
                     ORDER BY s.last_seen_at DESC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let role_str: String = row.get(4)?;
                    Ok(TeamSessionInfo {
                        session_id: row.get(0)?,
                        user_id: row.get(1)?,
                        username: row.get(2)?,
                        display_name: row.get(3)?,
                        role: TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member),
                        client_ip: row.get(5)?,
                        user_agent: row.get(6)?,
                        created_at: row.get(7)?,
                        last_seen_at: row.get(8)?,
                        expires_at: row.get(9)?,
                    })
                })
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })
    }

    pub fn change_own_password(
        &self,
        user_id: &str,
        old_password: &str,
        new_password: &str,
        keep_session_id: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => {
                return pg.change_own_password(user_id, old_password, new_password, keep_session_id);
            }
        };
        let new_hash = hash_password(new_password)?;
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let current_hash: Option<String> = conn
                .query_row("SELECT password_hash FROM team_users WHERE id = ?1", params![user_id], |r| r.get(0))
                .optional()
                .map_err(|e| e.to_string())?;
            let Some(current_hash) = current_hash else {
                return Err("User not found".to_string());
            };
            if !verify_password_hash(old_password, &current_hash)? {
                return Err("Incorrect current password".to_string());
            }
            conn.execute(
                "UPDATE team_users SET password_hash = ?1, must_change_password = 0, updated_at = ?2 WHERE id = ?3",
                params![new_hash, now, user_id],
            )
            .map_err(|e| e.to_string())?;
            revoke_user_sessions_on_conn(conn, user_id, keep_session_id)
        })
    }

    pub fn admin_reset_password(
        &self,
        user_id: &str,
        new_password: &str,
        must_change_password: bool,
    ) -> Result<Vec<String>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => {
                return pg.admin_reset_password(user_id, new_password, must_change_password);
            }
        };
        let new_hash = hash_password(new_password)?;
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let updated = conn
                .execute(
                    "UPDATE team_users
                     SET password_hash = ?1, must_change_password = ?2, failed_attempts = 0, locked_until = NULL, updated_at = ?3
                     WHERE id = ?4",
                    params![new_hash, i64::from(must_change_password), now, user_id],
                )
                .map_err(|e| e.to_string())?;
            if updated == 0 {
                return Err("User not found".to_string());
            }
            revoke_user_sessions_on_conn(conn, user_id, None)
        })
    }

    pub fn list_users(&self) -> Result<Vec<TeamUser>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.list_users(),
        };
        db.with_connection(|conn| {
            let mut memberships: HashMap<String, (Vec<String>, TeamMcpMode)> = HashMap::new();
            {
                let mut m_stmt = conn
                    .prepare(
                        "SELECT m.user_id, m.group_id, g.mcp_mode
                         FROM team_group_members m
                         JOIN team_groups g ON g.id = m.group_id
                         ORDER BY m.group_id",
                    )
                    .map_err(|e| e.to_string())?;
                let m_rows = m_stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?;
                for triple in m_rows {
                    let (uid, gid, g_mcp_raw) = triple.map_err(|e| e.to_string())?;
                    let g_mcp = TeamMcpMode::from_str_name(&g_mcp_raw).unwrap_or(TeamMcpMode::Disabled);
                    let entry = memberships.entry(uid).or_insert_with(|| (Vec::new(), TeamMcpMode::Disabled));
                    entry.0.push(gid);
                    entry.1 = entry.1.merge(g_mcp);
                }
            }

            let mut stmt = conn
                .prepare(
                    "SELECT id, tenant_id, username, display_name, role, enabled, must_change_password, created_at, updated_at, mcp_mode
                     FROM team_users ORDER BY created_at ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let id: String = row.get(0)?;
                    let role_str: String = row.get(4)?;
                    let enabled = row.get::<_, i64>(5)? != 0;
                    let mcp_raw: String = row.get(9)?;
                    let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
                    let mcp_mode = TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled);
                    let (group_ids, group_mcp) = memberships.remove(&id).unwrap_or_default();
                    let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
                    Ok(TeamUser {
                        group_ids,
                        id,
                        tenant_id: row.get(1)?,
                        username: row.get(2)?,
                        display_name: row.get(3)?,
                        role,
                        enabled,
                        must_change_password: row.get::<_, i64>(6)? != 0,
                        created_at: row.get(7)?,
                        updated_at: row.get(8)?,
                        mcp_mode,
                        effective_mcp_mode,
                    })
                })
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })
    }

    pub fn get_user_by_id(&self, user_id: &str) -> Result<Option<TeamUser>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.get_user_by_id(user_id),
        };
        db.with_connection(|conn| load_user_by_id_on_conn(conn, user_id))
    }

    pub fn effective_mcp_mode(&self, user_id: &str) -> Result<TeamMcpMode, String> {
        Ok(self.get_user_by_id(user_id)?.map(|u| u.effective_mcp_mode).unwrap_or(TeamMcpMode::Disabled))
    }

    pub fn create_user(&self, input: CreateTeamUserInput) -> Result<TeamUser, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.create_user(input),
        };
        let username = validate_username(&input.username)?;
        let display_name =
            input.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&username).to_string();
        let password_hash = hash_password(&input.password)?;
        let mcp_mode = if input.role.can_access_databases() {
            input.mcp_mode.unwrap_or(TeamMcpMode::Disabled)
        } else {
            TeamMcpMode::Disabled
        };
        let now = now_unix_secs();
        let id = Uuid::new_v4().to_string();
        db.with_connection(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            let exists: Option<String> = tx
                .query_row("SELECT id FROM team_users WHERE username = ?1", params![username], |r| r.get(0))
                .optional()
                .map_err(|e| e.to_string())?;
            if exists.is_some() {
                return Err(format!("Username '{username}' already exists"));
            }
            tx.execute(
                "INSERT INTO team_users (id, tenant_id, username, display_name, password_hash, role, enabled, must_change_password, mcp_mode, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    id,
                    DEFAULT_TENANT_ID,
                    username,
                    display_name,
                    password_hash,
                    input.role.as_str(),
                    i64::from(input.enabled),
                    i64::from(input.must_change_password),
                    mcp_mode.as_str(),
                    now
                ],
            )
            .map_err(|e| e.to_string())?;

            for gid in &input.group_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO team_group_members (group_id, user_id, added_at) VALUES (?1, ?2, ?3)",
                    params![gid, id, now],
                )
                .map_err(|e| format!("Invalid group '{gid}': {e}"))?;
            }
            tx.commit().map_err(|e| e.to_string())?;
            let (group_ids, group_mcp) = load_user_groups_and_mcp_on_conn(conn, &id)?;
            let effective_mcp_mode = resolve_effective_mcp_mode(input.role, input.enabled, mcp_mode, group_mcp);
            Ok(TeamUser {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                username,
                display_name,
                role: input.role,
                enabled: input.enabled,
                must_change_password: input.must_change_password,
                created_at: now,
                updated_at: now,
                group_ids,
                mcp_mode,
                effective_mcp_mode,
            })
        })
    }

    pub fn update_user(&self, user_id: &str, input: UpdateTeamUserInput) -> Result<(TeamUser, Vec<String>), String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.update_user(user_id, input),
        };
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            let current = tx
                .query_row(
                    "SELECT tenant_id, username, display_name, role, enabled, must_change_password, created_at, mcp_mode
                     FROM team_users WHERE id = ?1",
                    params![user_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, i64>(4)? != 0,
                            row.get::<_, i64>(5)? != 0,
                            row.get::<_, i64>(6)?,
                            row.get::<_, String>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User not found".to_string())?;

            let cur_role = TeamRole::from_str_name(&current.3).unwrap_or(TeamRole::Member);
            let cur_mcp = TeamMcpMode::from_str_name(&current.7).unwrap_or(TeamMcpMode::Disabled);
            let next_role = input.role.unwrap_or(cur_role);
            let next_enabled = input.enabled.unwrap_or(current.4);
            let next_display = input
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&current.2)
                .to_string();
            let next_must_change = input.must_change_password.unwrap_or(current.5);
            let next_mcp = if next_role.can_access_databases() {
                input.mcp_mode.unwrap_or(cur_mcp)
            } else {
                TeamMcpMode::Disabled
            };

            // Prevent locking out the last active administrator
            if cur_role == TeamRole::Admin && current.4 && (next_role != TeamRole::Admin || !next_enabled) {
                let other_admins: i64 = tx
                    .query_row(
                        "SELECT COUNT(1) FROM team_users WHERE role = 'admin' AND enabled = 1 AND id != ?1",
                        params![user_id],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;
                if other_admins == 0 {
                    return Err("Cannot disable or demote the last active administrator".to_string());
                }
            }

            tx.execute(
                "UPDATE team_users
                 SET display_name = ?1, role = ?2, enabled = ?3, must_change_password = ?4, mcp_mode = ?5, updated_at = ?6
                 WHERE id = ?7",
                params![
                    next_display,
                    next_role.as_str(),
                    i64::from(next_enabled),
                    i64::from(next_must_change),
                    next_mcp.as_str(),
                    now,
                    user_id
                ],
            )
            .map_err(|e| e.to_string())?;

            if let Some(ref group_ids) = input.group_ids {
                tx.execute("DELETE FROM team_group_members WHERE user_id = ?1", params![user_id])
                    .map_err(|e| e.to_string())?;
                for gid in group_ids {
                    tx.execute(
                        "INSERT OR IGNORE INTO team_group_members (group_id, user_id, added_at) VALUES (?1, ?2, ?3)",
                        params![gid, user_id, now],
                    )
                    .map_err(|e| format!("Invalid group '{gid}': {e}"))?;
                }
            }

            let revoked = if !next_enabled || next_role != cur_role {
                revoke_user_sessions_on_tx(&tx, user_id, None)?
            } else {
                Vec::new()
            };

            tx.commit().map_err(|e| e.to_string())?;
            let (group_ids, group_mcp) = load_user_groups_and_mcp_on_conn(conn, user_id)?;
            let effective_mcp_mode = resolve_effective_mcp_mode(next_role, next_enabled, next_mcp, group_mcp);
            Ok((
                TeamUser {
                    id: user_id.to_string(),
                    tenant_id: current.0,
                    username: current.1,
                    display_name: next_display,
                    role: next_role,
                    enabled: next_enabled,
                    must_change_password: next_must_change,
                    created_at: current.6,
                    updated_at: now,
                    group_ids,
                    mcp_mode: next_mcp,
                    effective_mcp_mode,
                },
                revoked,
            ))
        })
    }

    pub fn delete_user(&self, user_id: &str) -> Result<Vec<String>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.delete_user(user_id),
        };
        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            let row = tx
                .query_row("SELECT role, enabled FROM team_users WHERE id = ?1", params![user_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
                })
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User not found".to_string())?;
            if row.0 == "admin" && row.1 {
                let other_admins: i64 = tx
                    .query_row(
                        "SELECT COUNT(1) FROM team_users WHERE role = 'admin' AND enabled = 1 AND id != ?1",
                        params![user_id],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;
                if other_admins == 0 {
                    return Err("Cannot delete the last active administrator".to_string());
                }
            }
            let revoked = revoke_user_sessions_on_tx(&tx, user_id, None)?;
            tx.execute(
                "DELETE FROM team_connection_grants WHERE subject_type = 'user' AND subject_id = ?1",
                params![user_id],
            )
            .map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM team_users WHERE id = ?1", params![user_id]).map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
            Ok(revoked)
        })
    }

    pub fn list_groups(&self) -> Result<Vec<TeamGroup>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.list_groups(),
        };
        db.with_connection(|conn| {
            let mut members_map: HashMap<String, Vec<String>> = HashMap::new();
            {
                let mut m_stmt = conn
                    .prepare("SELECT group_id, user_id FROM team_group_members ORDER BY added_at ASC")
                    .map_err(|e| e.to_string())?;
                let rows = m_stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| e.to_string())?;
                for pair in rows {
                    let (gid, uid) = pair.map_err(|e| e.to_string())?;
                    members_map.entry(gid).or_default().push(uid);
                }
            }
            let mut stmt = conn
                .prepare("SELECT id, tenant_id, name, description, created_at, updated_at, mcp_mode FROM team_groups ORDER BY name ASC")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let id: String = row.get(0)?;
                    let mcp_raw: String = row.get(6)?;
                    Ok(TeamGroup {
                        member_user_ids: members_map.remove(&id).unwrap_or_default(),
                        id,
                        tenant_id: row.get(1)?,
                        name: row.get(2)?,
                        description: row.get(3)?,
                        mcp_mode: TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled),
                        created_at: row.get(4)?,
                        updated_at: row.get(5)?,
                    })
                })
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })
    }

    pub fn create_group(&self, input: SaveTeamGroupInput) -> Result<TeamGroup, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.create_group(input),
        };
        let name = input.name.trim().to_string();
        if name.is_empty() || name.len() > 64 {
            return Err("Group name must be between 1 and 64 characters".to_string());
        }
        let now = now_unix_secs();
        let id = Uuid::new_v4().to_string();
        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO team_groups (id, tenant_id, name, description, mcp_mode, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![id, DEFAULT_TENANT_ID, name, input.description.trim(), input.mcp_mode.as_str(), now],
            )
            .map_err(|e| format!("Failed to create group: {e}"))?;
            let mut dedup_members = Vec::new();
            for uid in &input.member_user_ids {
                if !dedup_members.contains(uid) {
                    tx.execute(
                        "INSERT INTO team_group_members (group_id, user_id, added_at) VALUES (?1, ?2, ?3)",
                        params![id, uid, now],
                    )
                    .map_err(|e| format!("Invalid user '{uid}': {e}"))?;
                    dedup_members.push(uid.clone());
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
            Ok(TeamGroup {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                name,
                description: input.description.trim().to_string(),
                member_user_ids: dedup_members,
                mcp_mode: input.mcp_mode,
                created_at: now,
                updated_at: now,
            })
        })
    }

    pub fn update_group(&self, group_id: &str, input: SaveTeamGroupInput) -> Result<TeamGroup, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.update_group(group_id, input),
        };
        let name = input.name.trim().to_string();
        if name.is_empty() || name.len() > 64 {
            return Err("Group name must be between 1 and 64 characters".to_string());
        }
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            let created_at: i64 = tx
                .query_row("SELECT created_at FROM team_groups WHERE id = ?1", params![group_id], |r| r.get(0))
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Group not found".to_string())?;
            tx.execute(
                "UPDATE team_groups SET name = ?1, description = ?2, mcp_mode = ?3, updated_at = ?4 WHERE id = ?5",
                params![name, input.description.trim(), input.mcp_mode.as_str(), now, group_id],
            )
            .map_err(|e| format!("Failed to update group: {e}"))?;
            tx.execute("DELETE FROM team_group_members WHERE group_id = ?1", params![group_id])
                .map_err(|e| e.to_string())?;
            let mut dedup_members = Vec::new();
            for uid in &input.member_user_ids {
                if !dedup_members.contains(uid) {
                    tx.execute(
                        "INSERT INTO team_group_members (group_id, user_id, added_at) VALUES (?1, ?2, ?3)",
                        params![group_id, uid, now],
                    )
                    .map_err(|e| format!("Invalid user '{uid}': {e}"))?;
                    dedup_members.push(uid.clone());
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
            Ok(TeamGroup {
                id: group_id.to_string(),
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                name,
                description: input.description.trim().to_string(),
                member_user_ids: dedup_members,
                mcp_mode: input.mcp_mode,
                created_at,
                updated_at: now,
            })
        })
    }

    pub fn delete_group(&self, group_id: &str) -> Result<(), String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.delete_group(group_id),
        };
        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM team_connection_grants WHERE subject_type = 'group' AND subject_id = ?1",
                params![group_id],
            )
            .map_err(|e| e.to_string())?;
            let deleted =
                tx.execute("DELETE FROM team_groups WHERE id = ?1", params![group_id]).map_err(|e| e.to_string())?;
            if deleted == 0 {
                return Err("Group not found".to_string());
            }
            tx.commit().map_err(|e| e.to_string())
        })
    }

    pub fn list_grants(&self, connection_id: Option<&str>) -> Result<Vec<ConnectionGrant>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.list_grants(connection_id),
        };
        db.with_connection(|conn| {
            let sql = if connection_id.is_some() {
                "SELECT id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                        can_query, can_dml, can_ddl, can_export, can_admin, created_by, created_at, updated_at, expires_at,
                        COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                 FROM team_connection_grants WHERE connection_id = ?1 ORDER BY updated_at DESC"
            } else {
                "SELECT id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                        can_query, can_dml, can_ddl, can_export, can_admin, created_by, created_at, updated_at, expires_at,
                        COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                 FROM team_connection_grants ORDER BY updated_at DESC"
            };
            let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
            let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<ConnectionGrant> {
                let st_raw: String = row.get(3)?;
                let scope_raw: String = row.get(5)?;
                let schema_raw: String = row.get(16)?;
                let table_raw: String = row.get(17)?;
                let (all_databases, databases) = decode_db_scope(&scope_raw);
                let (all_schemas, schemas) = decode_object_scope(&schema_raw);
                let (all_tables, tables) = decode_object_scope(&table_raw);
                Ok(ConnectionGrant {
                    id: row.get(0)?,
                    tenant_id: row.get(1)?,
                    connection_id: row.get(2)?,
                    subject_type: GrantSubjectType::from_str_name(&st_raw).unwrap_or(GrantSubjectType::User),
                    subject_id: row.get(4)?,
                    all_databases,
                    databases,
                    all_schemas,
                    schemas,
                    all_tables,
                    tables,
                    perms: PermSet {
                        can_query: row.get::<_, i64>(6)? != 0,
                        can_dml: row.get::<_, i64>(7)? != 0,
                        can_ddl: row.get::<_, i64>(8)? != 0,
                        can_export: row.get::<_, i64>(9)? != 0,
                        can_admin: row.get::<_, i64>(10)? != 0,
                    },
                    clearance_level: SensitivityLevel::from_i64(row.get::<_, i64>(15)?),
                    expires_at: row.get(14)?,
                    created_by: row.get(11)?,
                    created_at: row.get(12)?,
                    updated_at: row.get(13)?,
                })
            };
            let mut out = Vec::new();
            if let Some(cid) = connection_id {
                let rows = stmt.query_map(params![cid], map_row).map_err(|e| e.to_string())?;
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            } else {
                let rows = stmt.query_map([], map_row).map_err(|e| e.to_string())?;
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            }
            Ok(out)
        })
    }

    pub fn upsert_grant(
        &self,
        input: SaveConnectionGrantInput,
        actor_username: &str,
    ) -> Result<ConnectionGrant, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.upsert_grant(input, actor_username),
        };
        let cid = input.connection_id.trim();
        let sid = input.subject_id.trim();
        if cid.is_empty() || sid.is_empty() {
            return Err("connection_id and subject_id are required".to_string());
        }
        if !input.perms.any() {
            return Err("At least one operation permission must be granted".to_string());
        }
        let scope_json = encode_db_scope(input.all_databases, &input.databases);
        let (all_databases, databases) = decode_db_scope(&scope_json);
        if !all_databases && databases.is_empty() {
            return Err("Select either all databases ('*') or at least one database name".to_string());
        }
        let schema_scope_json = encode_object_scope(input.all_schemas, &input.schemas);
        let (all_schemas, schemas) = decode_object_scope(&schema_scope_json);
        if !all_schemas && schemas.is_empty() {
            return Err("Select either all schemas ('*') or at least one schema name".to_string());
        }
        let table_scope_json = encode_object_scope(input.all_tables, &input.tables);
        let (all_tables, tables) = decode_object_scope(&table_scope_json);
        if !all_tables && tables.is_empty() {
            return Err("Select either all tables ('*') or at least one table name or pattern".to_string());
        }
        let explicit_id = input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        let now = now_unix_secs();
        let expires_at = input.expires_at;
        if let Some(exp) = expires_at {
            if exp <= now {
                return Err("Grant expiration time must be in the future".to_string());
            }
        }
        let expires_key: i64 = expires_at.unwrap_or(-1);
        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;

            let existing_by_id: Option<(String, i64)> = if let Some(ref edit_id) = explicit_id {
                tx.query_row("SELECT id, created_at FROM team_connection_grants WHERE id = ?1", params![edit_id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()
                .map_err(|e| e.to_string())?
            } else {
                None
            };

            let target_row = if let Some(found) = existing_by_id {
                Some(found)
            } else {
                tx.query_row(
                    "SELECT id, created_at FROM team_connection_grants
                     WHERE connection_id = ?1 AND subject_type = ?2 AND subject_id = ?3
                       AND db_scope_json = ?4 AND COALESCE(schema_scope_json, '\"*\"') = ?5
                       AND COALESCE(table_scope_json, '\"*\"') = ?6 AND COALESCE(expires_at, -1) = ?7",
                    params![
                        cid,
                        input.subject_type.as_str(),
                        sid,
                        scope_json,
                        schema_scope_json,
                        table_scope_json,
                        expires_key
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?
            };

            let clearance_i64 = input.clearance_level.as_i64();
            let (id, created_at) = match target_row {
                Some((existing_id, created)) => {
                    tx.execute(
                        "UPDATE team_connection_grants
                         SET connection_id = ?1, subject_type = ?2, subject_id = ?3, db_scope_json = ?4,
                             schema_scope_json = ?5, table_scope_json = ?6,
                             can_query = ?7, can_dml = ?8, can_ddl = ?9, can_export = ?10, can_admin = ?11,
                             expires_at = ?12, clearance_level = ?13, updated_at = ?14
                         WHERE id = ?15",
                        params![
                            cid,
                            input.subject_type.as_str(),
                            sid,
                            scope_json,
                            schema_scope_json,
                            table_scope_json,
                            i64::from(input.perms.can_query),
                            i64::from(input.perms.can_dml),
                            i64::from(input.perms.can_ddl),
                            i64::from(input.perms.can_export),
                            i64::from(input.perms.can_admin),
                            expires_at,
                            clearance_i64,
                            now,
                            existing_id
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                    // Remove any duplicate row that collided on the exact same scope and expiration after an in-place edit
                    tx.execute(
                        "DELETE FROM team_connection_grants
                         WHERE connection_id = ?1 AND subject_type = ?2 AND subject_id = ?3
                           AND db_scope_json = ?4 AND COALESCE(schema_scope_json, '\"*\"') = ?5
                           AND COALESCE(table_scope_json, '\"*\"') = ?6 AND COALESCE(expires_at, -1) = ?7 AND id != ?8",
                        params![
                            cid,
                            input.subject_type.as_str(),
                            sid,
                            scope_json,
                            schema_scope_json,
                            table_scope_json,
                            expires_key,
                            existing_id
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                    (existing_id, created)
                }
                None => {
                    let new_id = explicit_id.unwrap_or_else(|| Uuid::new_v4().to_string());
                    tx.execute(
                        "INSERT INTO team_connection_grants
                         (id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                          schema_scope_json, table_scope_json,
                          can_query, can_dml, can_ddl, can_export, can_admin, expires_at, clearance_level,
                          created_by, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17)",
                        params![
                            new_id,
                            DEFAULT_TENANT_ID,
                            cid,
                            input.subject_type.as_str(),
                            sid,
                            scope_json,
                            schema_scope_json,
                            table_scope_json,
                            i64::from(input.perms.can_query),
                            i64::from(input.perms.can_dml),
                            i64::from(input.perms.can_ddl),
                            i64::from(input.perms.can_export),
                            i64::from(input.perms.can_admin),
                            expires_at,
                            clearance_i64,
                            actor_username,
                            now
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                    (new_id, now)
                }
            };

            tx.commit().map_err(|e| e.to_string())?;

            Ok(ConnectionGrant {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                connection_id: cid.to_string(),
                subject_type: input.subject_type,
                subject_id: sid.to_string(),
                all_databases,
                databases,
                all_schemas,
                schemas,
                all_tables,
                tables,
                perms: input.perms,
                clearance_level: input.clearance_level,
                expires_at,
                created_by: actor_username.to_string(),
                created_at,
                updated_at: now,
            })
        })
    }

    pub fn delete_grant(&self, grant_id: &str) -> Result<bool, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.delete_grant(grant_id),
        };
        db.with_connection(|conn| {
            let deleted = conn
                .execute("DELETE FROM team_connection_grants WHERE id = ?1", params![grant_id])
                .map_err(|e| e.to_string())?;
            Ok(deleted > 0)
        })
    }

    pub fn delete_expired_grants(&self) -> Result<usize, String> {
        self.delete_expired_grants_at(now_unix_secs())
    }

    pub fn delete_expired_grants_at(&self, now_secs: i64) -> Result<usize, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.delete_expired_grants_at(now_secs),
        };
        db.with_connection(|conn| {
            conn.execute(
                "DELETE FROM team_connection_grants WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| e.to_string())
        })
    }

    /// Resolve effective permissions for `(user_id, role)` on one connection by unioning direct user grants
    /// and all grants assigned to groups the user belongs to, preserving per-database action permissions
    /// and immediately excluding any grant whose `expires_at <= now`.
    pub fn effective_access(
        &self,
        user_id: &str,
        role: TeamRole,
        connection_id: &str,
    ) -> Result<EffectiveConnectionAccess, String> {
        self.effective_access_at(user_id, role, connection_id, now_unix_secs())
    }

    pub fn effective_access_at(
        &self,
        user_id: &str,
        role: TeamRole,
        connection_id: &str,
        now_secs: i64,
    ) -> Result<EffectiveConnectionAccess, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.effective_access_at(user_id, role, connection_id, now_secs),
        };
        if role == TeamRole::Admin {
            return Ok(EffectiveConnectionAccess::full_admin(connection_id));
        }
        if !role.can_access_databases() {
            return Ok(EffectiveConnectionAccess::denied(connection_id));
        }
        db.with_connection(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT db_scope_json, can_query, can_dml, can_ddl, can_export, can_admin, expires_at,
                            COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                     FROM team_connection_grants
                     WHERE connection_id = ?1
                       AND (expires_at IS NULL OR expires_at > ?3)
                       AND ((subject_type = 'user' AND subject_id = ?2)
                            OR (subject_type = 'group' AND subject_id IN (
                                SELECT group_id FROM team_group_members WHERE user_id = ?2
                            )))",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![connection_id, user_id, now_secs], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        PermSet {
                            can_query: row.get::<_, i64>(1)? != 0,
                            can_dml: row.get::<_, i64>(2)? != 0,
                            can_ddl: row.get::<_, i64>(3)? != 0,
                            can_export: row.get::<_, i64>(4)? != 0,
                            can_admin: row.get::<_, i64>(5)? != 0,
                        },
                        row.get::<_, Option<i64>>(6)?,
                        SensitivityLevel::from_i64(row.get::<_, i64>(7)?),
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                    ))
                })
                .map_err(|e| e.to_string())?;

            let mut agg = ScopedAccessAccumulator::default();
            for row in rows {
                let (scope_raw, p, exp, clearance, schema_raw, table_raw) = row.map_err(|e| e.to_string())?;
                agg.ingest(&scope_raw, &schema_raw, &table_raw, p, clearance, exp);
            }
            Ok(agg.build(connection_id))
        })
    }

    /// Resolve explicit grant-based sensitivity clearance (`L1..=L4`) for `user_id` (and their groups)
    /// on `(connection_id, database)` regardless of `TeamRole` (used both for ordinary members and
    /// for admins when Separation-of-Duties `apply_to_admins` masking policy is active).
    pub fn effective_grant_clearance_at(
        &self,
        user_id: &str,
        connection_id: &str,
        database: Option<&str>,
        now_secs: i64,
    ) -> Result<SensitivityLevel, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => {
                return pg.effective_grant_clearance_at(user_id, connection_id, database, now_secs);
            }
        };
        db.with_connection(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT db_scope_json, can_query, can_dml, can_ddl, can_export, can_admin, expires_at,
                            COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                     FROM team_connection_grants
                     WHERE connection_id = ?1
                       AND (expires_at IS NULL OR expires_at > ?3)
                       AND ((subject_type = 'user' AND subject_id = ?2)
                            OR (subject_type = 'group' AND subject_id IN (
                                SELECT group_id FROM team_group_members WHERE user_id = ?2
                            )))",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![connection_id, user_id, now_secs], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        PermSet {
                            can_query: row.get::<_, i64>(1)? != 0,
                            can_dml: row.get::<_, i64>(2)? != 0,
                            can_ddl: row.get::<_, i64>(3)? != 0,
                            can_export: row.get::<_, i64>(4)? != 0,
                            can_admin: row.get::<_, i64>(5)? != 0,
                        },
                        row.get::<_, Option<i64>>(6)?,
                        SensitivityLevel::from_i64(row.get::<_, i64>(7)?),
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut agg = ScopedAccessAccumulator::default();
            for row in rows {
                let (scope_raw, p, exp, clearance, schema_raw, table_raw) = row.map_err(|e| e.to_string())?;
                agg.ingest(&scope_raw, &schema_raw, &table_raw, p, clearance, exp);
            }
            Ok(agg.build(connection_id).clearance_for_database(database))
        })
    }

    pub fn effective_grant_clearance(
        &self,
        user_id: &str,
        connection_id: &str,
        database: Option<&str>,
    ) -> Result<SensitivityLevel, String> {
        self.effective_grant_clearance_at(user_id, connection_id, database, now_unix_secs())
    }

    /// Resolve effective access map for all granted connections of a non-admin user.
    pub fn effective_access_map(
        &self,
        user_id: &str,
        role: TeamRole,
    ) -> Result<HashMap<String, EffectiveConnectionAccess>, String> {
        self.effective_access_map_at(user_id, role, now_unix_secs())
    }

    pub fn effective_access_map_at(
        &self,
        user_id: &str,
        role: TeamRole,
        now_secs: i64,
    ) -> Result<HashMap<String, EffectiveConnectionAccess>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.effective_access_map_at(user_id, role, now_secs),
        };
        if !role.can_access_databases() || role == TeamRole::Admin {
            return Ok(HashMap::new());
        }
        db.with_connection(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT connection_id, db_scope_json, can_query, can_dml, can_ddl, can_export, can_admin, expires_at,
                            COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                     FROM team_connection_grants
                     WHERE (expires_at IS NULL OR expires_at > ?2)
                       AND ((subject_type = 'user' AND subject_id = ?1)
                            OR (subject_type = 'group' AND subject_id IN (
                                SELECT group_id FROM team_group_members WHERE user_id = ?1
                            )))",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![user_id, now_secs], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        PermSet {
                            can_query: row.get::<_, i64>(2)? != 0,
                            can_dml: row.get::<_, i64>(3)? != 0,
                            can_ddl: row.get::<_, i64>(4)? != 0,
                            can_export: row.get::<_, i64>(5)? != 0,
                            can_admin: row.get::<_, i64>(6)? != 0,
                        },
                        row.get::<_, Option<i64>>(7)?,
                        SensitivityLevel::from_i64(row.get::<_, i64>(8)?),
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                    ))
                })
                .map_err(|e| e.to_string())?;

            let mut acc: HashMap<String, ScopedAccessAccumulator> = HashMap::new();
            for row in rows {
                let (cid, scope_raw, p, exp, clearance, schema_raw, table_raw) = row.map_err(|e| e.to_string())?;
                acc.entry(cid).or_default().ingest(&scope_raw, &schema_raw, &table_raw, p, clearance, exp);
            }

            let mut result = HashMap::new();
            for (cid, agg) in acc {
                let built = agg.build(&cid);
                if built.allowed {
                    result.insert(cid, built);
                }
            }
            Ok(result)
        })
    }

    pub fn issue_mcp_token(
        &self,
        user_id: &str,
        name: Option<&str>,
        ttl_secs: Option<i64>,
    ) -> Result<IssuedTeamMcpToken, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.issue_mcp_token(user_id, name, ttl_secs),
        };
        let token_name = name.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Default").to_string();
        if token_name.len() > 64 {
            return Err("Token name must be at most 64 characters".to_string());
        }
        let now = now_unix_secs();
        let expires_at = ttl_secs.filter(|&s| s > 0).map(|s| now.saturating_add(s));
        let raw_token = format!("dbx_mcp_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let token_prefix: String = raw_token.chars().take(16).collect();
        let token_hash = hash_session_token(&raw_token);
        let id = Uuid::new_v4().to_string();

        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            let _ = tx.execute("DELETE FROM team_mcp_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?1", params![now]);

            let user = load_user_by_id_on_conn(&tx, user_id)?
                .ok_or_else(|| "User not found".to_string())?;
            if !user.enabled {
                return Err("Account is disabled".to_string());
            }
            if !user.effective_mcp_mode.is_enabled() {
                return Err("MCP permission is not granted for this user".to_string());
            }

            let count: i64 = tx
                .query_row("SELECT COUNT(1) FROM team_mcp_tokens WHERE user_id = ?1", params![user_id], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            if count >= MAX_MCP_TOKENS_PER_USER {
                return Err(format!(
                    "Maximum of {MAX_MCP_TOKENS_PER_USER} active MCP tokens reached; revoke an unused token first"
                ));
            }

            tx.execute(
                "INSERT INTO team_mcp_tokens (id, token_hash, token_prefix, user_id, name, created_at, last_used_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
                params![id, token_hash, token_prefix, user_id, token_name, now, expires_at],
            )
            .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;

            Ok(IssuedTeamMcpToken {
                token: TeamMcpTokenInfo {
                    id,
                    user_id: user.id,
                    username: user.username,
                    display_name: user.display_name,
                    name: token_name,
                    token_prefix,
                    created_at: now,
                    last_used_at: None,
                    expires_at,
                },
                raw_token,
            })
        })
    }

    pub fn list_mcp_tokens(&self, user_id: Option<&str>) -> Result<Vec<TeamMcpTokenInfo>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.list_mcp_tokens(user_id),
        };
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let _ = conn.execute(
                "DELETE FROM team_mcp_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                params![now],
            );
            let sql = if user_id.is_some() {
                "SELECT t.id, t.user_id, u.username, u.display_name, t.name, t.token_prefix, t.created_at, t.last_used_at, t.expires_at
                 FROM team_mcp_tokens t
                 JOIN team_users u ON u.id = t.user_id
                 WHERE t.user_id = ?1
                 ORDER BY t.created_at DESC"
            } else {
                "SELECT t.id, t.user_id, u.username, u.display_name, t.name, t.token_prefix, t.created_at, t.last_used_at, t.expires_at
                 FROM team_mcp_tokens t
                 JOIN team_users u ON u.id = t.user_id
                 ORDER BY t.created_at DESC"
            };
            let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
            let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<TeamMcpTokenInfo> {
                Ok(TeamMcpTokenInfo {
                    id: row.get(0)?,
                    user_id: row.get(1)?,
                    username: row.get(2)?,
                    display_name: row.get(3)?,
                    name: row.get(4)?,
                    token_prefix: row.get(5)?,
                    created_at: row.get(6)?,
                    last_used_at: row.get(7)?,
                    expires_at: row.get(8)?,
                })
            };
            let mut out = Vec::new();
            if let Some(uid) = user_id {
                let rows = stmt.query_map(params![uid], map_row).map_err(|e| e.to_string())?;
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            } else {
                let rows = stmt.query_map([], map_row).map_err(|e| e.to_string())?;
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            }
            Ok(out)
        })
    }

    pub fn revoke_mcp_token(&self, token_id: &str, restrict_to_user_id: Option<&str>) -> Result<bool, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.revoke_mcp_token(token_id, restrict_to_user_id),
        };
        db.with_connection(|conn| {
            let deleted = if let Some(uid) = restrict_to_user_id {
                conn.execute("DELETE FROM team_mcp_tokens WHERE id = ?1 AND user_id = ?2", params![token_id, uid])
                    .map_err(|e| e.to_string())?
            } else {
                conn.execute("DELETE FROM team_mcp_tokens WHERE id = ?1", params![token_id])
                    .map_err(|e| e.to_string())?
            };
            Ok(deleted > 0)
        })
    }

    pub fn resolve_mcp_token(&self, raw_token: &str) -> Result<Option<(TeamUser, TeamMcpTokenInfo)>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.resolve_mcp_token(raw_token),
        };
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let token_hash = hash_session_token(trimmed);
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let row = conn
                .query_row(
                    "SELECT t.id, t.user_id, t.name, t.token_prefix, t.created_at, t.last_used_at, t.expires_at
                     FROM team_mcp_tokens t
                     WHERE t.token_hash = ?1",
                    params![token_hash],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, Option<i64>>(5)?,
                            row.get::<_, Option<i64>>(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| e.to_string())?;

            let Some((token_id, user_id, name, token_prefix, created_at, last_used_at, expires_at)) = row else {
                return Ok(None);
            };

            if expires_at.is_some_and(|exp| exp <= now) {
                let _ = conn.execute("DELETE FROM team_mcp_tokens WHERE id = ?1", params![token_id]);
                return Ok(None);
            }

            let Some(user) = load_user_by_id_on_conn(conn, &user_id)? else {
                let _ = conn.execute("DELETE FROM team_mcp_tokens WHERE id = ?1", params![token_id]);
                return Ok(None);
            };

            if !user.enabled || !user.effective_mcp_mode.is_enabled() {
                return Ok(None);
            }

            let effective_last_used = if last_used_at.is_none_or(|prev| now.saturating_sub(prev) >= 30) {
                let _ =
                    conn.execute("UPDATE team_mcp_tokens SET last_used_at = ?1 WHERE id = ?2", params![now, token_id]);
                Some(now)
            } else {
                last_used_at
            };

            let info = TeamMcpTokenInfo {
                id: token_id,
                user_id: user.id.clone(),
                username: user.username.clone(),
                display_name: user.display_name.clone(),
                name,
                token_prefix,
                created_at,
                last_used_at: effective_last_used,
                expires_at,
            };
            Ok(Some((user, info)))
        })
    }

    pub fn get_or_init_kv_setting(&self, key: &str, candidate_value: &str) -> Result<String, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.get_or_init_kv_setting(key, candidate_value),
        };
        let now = now_unix_secs();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO team_kv_settings (key, value_text, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO NOTHING",
                params![key, candidate_value, now],
            )
            .map_err(|e| e.to_string())?;
            conn.query_row("SELECT value_text FROM team_kv_settings WHERE key = ?1", params![key], |r| r.get(0))
                .map_err(|e| e.to_string())
        })
    }

    pub fn get_masking_policy(&self) -> Result<TeamMaskingPolicy, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.get_masking_policy(),
        };
        db.with_connection(|conn| {
            let raw: Option<String> = conn
                .query_row("SELECT value_text FROM team_kv_settings WHERE key = 'masking_policy'", [], |r| r.get(0))
                .optional()
                .map_err(|e| e.to_string())?;
            match raw {
                Some(text) => serde_json::from_str(&text).map_err(|e| format!("Corrupted masking policy JSON: {e}")),
                None => Ok(TeamMaskingPolicy::default()),
            }
        })
    }

    pub fn save_masking_policy(&self, policy: &TeamMaskingPolicy) -> Result<TeamMaskingPolicy, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.save_masking_policy(policy),
        };
        let json = serde_json::to_string(policy).map_err(|e| e.to_string())?;
        let now = now_unix_secs();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO team_kv_settings (key, value_text, updated_at)
                 VALUES ('masking_policy', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_text = excluded.value_text, updated_at = excluded.updated_at",
                params![json, now],
            )
            .map_err(|e| e.to_string())?;
            Ok(policy.clone())
        })
    }

    pub fn list_masking_rules(&self, connection_id: Option<&str>) -> Result<Vec<DataMaskingRule>, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.list_masking_rules(connection_id),
        };
        let filter_cid = connection_id.map(str::trim).filter(|s| !s.is_empty());
        db.with_connection(|conn| {
            let sql = if filter_cid.is_some() {
                "SELECT id, tenant_id, connection_id, database_name, schema_name, table_name, column_expr,
                        sensitivity_level, algorithm, enabled, description, created_by, created_at, updated_at,
                        COALESCE(target_users_json, '[]')
                 FROM team_masking_rules
                 WHERE connection_id = ?1
                 ORDER BY updated_at DESC, id ASC"
            } else {
                "SELECT id, tenant_id, connection_id, database_name, schema_name, table_name, column_expr,
                        sensitivity_level, algorithm, enabled, description, created_by, created_at, updated_at,
                        COALESCE(target_users_json, '[]')
                 FROM team_masking_rules
                 ORDER BY CASE WHEN connection_id = '*' THEN 0 ELSE 1 END, updated_at DESC, id ASC"
            };
            let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
            let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<DataMaskingRule> {
                let col_expr_raw: String = row.get(6)?;
                let alg_raw: String = row.get(8)?;
                let desc_raw: String = row.get(10)?;
                let target_users_raw: String = row.get(14)?;
                let name = if desc_raw.trim().is_empty() { col_expr_raw.clone() } else { desc_raw };
                Ok(DataMaskingRule {
                    id: row.get(0)?,
                    tenant_id: row.get(1)?,
                    name,
                    connection_id: row.get(2)?,
                    database_pattern: row.get(3)?,
                    schema_pattern: row.get(4)?,
                    table_pattern: row.get(5)?,
                    column_patterns: split_column_patterns(&col_expr_raw),
                    target_user_ids: decode_target_users_json(&target_users_raw),
                    sensitivity_level: SensitivityLevel::from_i64(row.get::<_, i64>(7)?).max(SensitivityLevel::L2),
                    algorithm: MaskingAlgorithm::from_str_name(&alg_raw).unwrap_or(MaskingAlgorithm::Partial),
                    enabled: row.get::<_, i64>(9)? != 0,
                    created_by: row.get(11)?,
                    created_at: row.get(12)?,
                    updated_at: row.get(13)?,
                })
            };
            let mut out = Vec::new();
            if let Some(cid) = filter_cid {
                let rows = stmt.query_map(params![cid], map_row).map_err(|e| e.to_string())?;
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            } else {
                let rows = stmt.query_map([], map_row).map_err(|e| e.to_string())?;
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
            }
            Ok(out)
        })
    }

    pub fn upsert_masking_rule(
        &self,
        input: SaveDataMaskingRuleInput,
        actor_username: &str,
    ) -> Result<DataMaskingRule, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.upsert_masking_rule(input, actor_username),
        };
        let norm = normalize_masking_rule_input(input)?;
        let now = now_unix_secs();
        db.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            let existing: Option<(String, String, i64)> = if let Some(ref edit_id) = norm.id {
                tx.query_row(
                    "SELECT id, created_by, created_at FROM team_masking_rules WHERE id = ?1",
                    params![edit_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?
            } else {
                tx.query_row(
                    "SELECT id, created_by, created_at FROM team_masking_rules
                     WHERE connection_id = ?1
                       AND LOWER(database_name) = LOWER(?2)
                       AND LOWER(schema_name) = LOWER(?3)
                       AND LOWER(table_name) = LOWER(?4)
                       AND LOWER(column_expr) = LOWER(?5)
                       AND COALESCE(target_users_json, '[]') = ?6",
                    params![
                        norm.connection_id,
                        norm.database_pattern,
                        norm.schema_pattern,
                        norm.table_pattern,
                        norm.column_expr,
                        norm.target_users_json
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?
            };

            let (id, created_by, created_at) = match existing {
                Some((existing_id, orig_creator, orig_created_at)) => {
                    tx.execute(
                        "UPDATE team_masking_rules
                         SET connection_id = ?1, database_name = ?2, schema_name = ?3, table_name = ?4,
                             column_expr = ?5, target_users_json = ?6, sensitivity_level = ?7, algorithm = ?8,
                             enabled = ?9, description = ?10, updated_at = ?11
                         WHERE id = ?12",
                        params![
                            norm.connection_id,
                            norm.database_pattern,
                            norm.schema_pattern,
                            norm.table_pattern,
                            norm.column_expr,
                            norm.target_users_json,
                            norm.sensitivity_level.as_i64(),
                            norm.algorithm.as_str(),
                            i64::from(norm.enabled),
                            norm.name,
                            now,
                            existing_id,
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                    (existing_id, orig_creator, orig_created_at)
                }
                None => {
                    let new_id = norm.id.unwrap_or_else(|| Uuid::new_v4().to_string());
                    tx.execute(
                        "INSERT INTO team_masking_rules
                         (id, tenant_id, connection_id, database_name, schema_name, table_name, column_expr,
                          target_users_json, sensitivity_level, algorithm, enabled, description, created_by, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
                        params![
                            new_id,
                            DEFAULT_TENANT_ID,
                            norm.connection_id,
                            norm.database_pattern,
                            norm.schema_pattern,
                            norm.table_pattern,
                            norm.column_expr,
                            norm.target_users_json,
                            norm.sensitivity_level.as_i64(),
                            norm.algorithm.as_str(),
                            i64::from(norm.enabled),
                            norm.name,
                            actor_username,
                            now,
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                    (new_id, actor_username.to_string(), now)
                }
            };
            tx.commit().map_err(|e| e.to_string())?;
            Ok(DataMaskingRule {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                name: norm.name,
                connection_id: norm.connection_id,
                database_pattern: norm.database_pattern,
                schema_pattern: norm.schema_pattern,
                table_pattern: norm.table_pattern,
                column_patterns: norm.column_patterns,
                target_user_ids: norm.target_user_ids,
                sensitivity_level: norm.sensitivity_level,
                algorithm: norm.algorithm,
                enabled: norm.enabled,
                created_by,
                created_at,
                updated_at: now,
            })
        })
    }

    pub fn delete_masking_rule(&self, rule_id: &str) -> Result<bool, String> {
        let db = match &self.backend {
            TeamIamBackend::Sqlite(db) => db,
            TeamIamBackend::Postgres(pg) => return pg.delete_masking_rule(rule_id),
        };
        db.with_connection(|conn| {
            let deleted = conn
                .execute("DELETE FROM team_masking_rules WHERE id = ?1", params![rule_id])
                .map_err(|e| e.to_string())?;
            Ok(deleted > 0)
        })
    }
}

/// Tracks per-action expiration state across unioned grants:
/// - `None` => action not granted
/// - `Some(None)` => action granted permanently
/// - `Some(Some(exp))` => action granted temporarily until `exp`
#[derive(Clone, Copy, Default)]
struct ActionExpirySet {
    slots: [Option<Option<i64>>; 5],
}

impl ActionExpirySet {
    fn merge_perm(&mut self, p: PermSet, expires_at: Option<i64>) {
        let flags = [p.can_query, p.can_dml, p.can_ddl, p.can_export, p.can_admin];
        for (slot, enabled) in self.slots.iter_mut().zip(flags) {
            if !enabled {
                continue;
            }
            *slot = Some(match (*slot, expires_at) {
                (Some(None), _) | (_, None) => None,
                (Some(Some(existing)), Some(incoming)) => Some(existing.max(incoming)),
                (None, Some(incoming)) => Some(incoming),
            });
        }
    }

    fn merge_other(&mut self, other: &Self) {
        for (slot, incoming_slot) in self.slots.iter_mut().zip(other.slots) {
            let Some(incoming) = incoming_slot else {
                continue;
            };
            *slot = Some(match (*slot, incoming) {
                (Some(None), _) | (_, None) => None,
                (Some(Some(a)), Some(b)) => Some(a.max(b)),
                (None, Some(b)) => Some(b),
            });
        }
    }

    fn earliest_expiry(&self) -> Option<i64> {
        self.slots.iter().filter_map(|s| (*s).flatten()).min()
    }
}

struct ObjectRuleBucket {
    all_databases: bool,
    databases: Vec<String>,
    all_schemas: bool,
    schemas: Vec<String>,
    all_tables: bool,
    tables: Vec<String>,
    perms: PermSet,
    expiry: ActionExpirySet,
    clearance: SensitivityLevel,
}

#[derive(Default)]
pub(crate) struct ScopedAccessAccumulator {
    any_row: bool,
    all_databases: bool,
    all_databases_perms: PermSet,
    all_databases_clearance: SensitivityLevel,
    all_databases_expiry: ActionExpirySet,
    union_perms: PermSet,
    union_clearance: SensitivityLevel,
    listed_dbs: BTreeMap<String, String>,
    per_db: BTreeMap<String, (String, PermSet, ActionExpirySet, SensitivityLevel)>,
    per_object: BTreeMap<String, ObjectRuleBucket>,
}

impl ScopedAccessAccumulator {
    pub(crate) fn ingest(
        &mut self,
        scope_raw: &str,
        schema_raw: &str,
        table_raw: &str,
        p: PermSet,
        clearance: SensitivityLevel,
        expires_at: Option<i64>,
    ) {
        if !p.any() {
            return;
        }
        let (is_all_db, dbs) = decode_db_scope(scope_raw);
        if !is_all_db && dbs.is_empty() {
            return;
        }
        let (is_all_schemas, schemas) = decode_object_scope(schema_raw);
        if !is_all_schemas && schemas.is_empty() {
            return;
        }
        let (is_all_tables, tables) = decode_object_scope(table_raw);
        if !is_all_tables && tables.is_empty() {
            return;
        }
        let is_whole_db = is_all_schemas && is_all_tables;
        let effective_clearance = if p.allows(OperationPerm::Query) { clearance } else { SensitivityLevel::L1 };
        self.any_row = true;
        self.union_perms.merge(p);
        self.union_clearance = self.union_clearance.merge(effective_clearance);

        let schema_key = if is_all_schemas {
            "*".to_string()
        } else {
            schemas.iter().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join(",")
        };
        let table_key = if is_all_tables {
            "*".to_string()
        } else {
            tables.iter().map(|t| t.to_ascii_lowercase()).collect::<Vec<_>>().join(",")
        };

        if is_all_db {
            self.all_databases = true;
            if is_whole_db {
                self.all_databases_perms.merge(p);
                self.all_databases_clearance = self.all_databases_clearance.merge(effective_clearance);
                self.all_databases_expiry.merge_perm(p, expires_at);
            } else {
                let obj_key = format!("*|{schema_key}|{table_key}");
                let entry = self.per_object.entry(obj_key).or_insert_with(|| ObjectRuleBucket {
                    all_databases: true,
                    databases: Vec::new(),
                    all_schemas: is_all_schemas,
                    schemas,
                    all_tables: is_all_tables,
                    tables,
                    perms: PermSet::none(),
                    expiry: ActionExpirySet::default(),
                    clearance: SensitivityLevel::L1,
                });
                entry.perms.merge(p);
                entry.expiry.merge_perm(p, expires_at);
                entry.clearance = entry.clearance.merge(effective_clearance);
            }
        } else {
            for db in &dbs {
                self.listed_dbs.entry(db.to_ascii_lowercase()).or_insert_with(|| db.clone());
            }
            if is_whole_db {
                for db in dbs {
                    let key = db.to_ascii_lowercase();
                    let entry = self
                        .per_db
                        .entry(key)
                        .or_insert_with(|| (db, PermSet::none(), ActionExpirySet::default(), SensitivityLevel::L1));
                    entry.1.merge(p);
                    entry.2.merge_perm(p, expires_at);
                    entry.3 = entry.3.merge(effective_clearance);
                }
            } else {
                for db in dbs {
                    let db_lower = db.to_ascii_lowercase();
                    let canonical_db = self.listed_dbs.get(&db_lower).cloned().unwrap_or(db);
                    let obj_key = format!("db:{db_lower}|{schema_key}|{table_key}");
                    let entry = self.per_object.entry(obj_key).or_insert_with(|| ObjectRuleBucket {
                        all_databases: false,
                        databases: vec![canonical_db],
                        all_schemas: is_all_schemas,
                        schemas: schemas.clone(),
                        all_tables: is_all_tables,
                        tables: tables.clone(),
                        perms: PermSet::none(),
                        expiry: ActionExpirySet::default(),
                        clearance: SensitivityLevel::L1,
                    });
                    entry.perms.merge(p);
                    entry.expiry.merge_perm(p, expires_at);
                    entry.clearance = entry.clearance.merge(effective_clearance);
                }
            }
        }
    }

    pub(crate) fn build(self, connection_id: &str) -> EffectiveConnectionAccess {
        if !self.any_row || (!self.all_databases && self.listed_dbs.is_empty()) {
            return EffectiveConnectionAccess::denied(connection_id);
        }
        let all_databases_expires_at =
            if self.all_databases { self.all_databases_expiry.earliest_expiry() } else { None };
        let mut earliest_overall: Option<i64> = all_databases_expires_at;
        let mut record_earliest = |candidate: Option<i64>| {
            if let Some(ts) = candidate {
                earliest_overall = Some(earliest_overall.map_or(ts, |cur| cur.min(ts)));
            }
        };

        let databases: Vec<String> =
            if self.all_databases { Vec::new() } else { self.listed_dbs.into_values().collect() };

        let mut database_perms = Vec::with_capacity(self.per_db.len());
        for (_, (display_name, mut db_perm, mut db_expiry, mut db_clearance)) in self.per_db {
            if self.all_databases && self.all_databases_perms.any() {
                db_perm.merge(self.all_databases_perms);
                db_expiry.merge_other(&self.all_databases_expiry);
                db_clearance = db_clearance.merge(self.all_databases_clearance);
            }
            let db_expires_at = db_expiry.earliest_expiry();
            record_earliest(db_expires_at);
            database_perms.push(DatabaseScopedPerm {
                database: display_name,
                perms: db_perm,
                clearance_level: db_clearance,
                expires_at: db_expires_at,
            });
        }

        let mut object_rules = Vec::with_capacity(self.per_object.len());
        for (_, bucket) in self.per_object {
            let obj_expires_at = bucket.expiry.earliest_expiry();
            record_earliest(obj_expires_at);
            object_rules.push(ScopedObjectPermRule {
                all_databases: bucket.all_databases,
                databases: bucket.databases,
                all_schemas: bucket.all_schemas,
                schemas: bucket.schemas,
                all_tables: bucket.all_tables,
                tables: bucket.tables,
                perms: bucket.perms,
                clearance_level: bucket.clearance,
                expires_at: obj_expires_at,
            });
        }

        EffectiveConnectionAccess {
            connection_id: connection_id.to_string(),
            allowed: true,
            all_databases: self.all_databases,
            databases,
            perms: self.union_perms,
            all_databases_perms: self.all_databases_perms,
            clearance_level: self.union_clearance,
            all_databases_clearance: self.all_databases_clearance,
            database_perms,
            object_rules,
            earliest_expires_at: earliest_overall,
            all_databases_expires_at,
        }
    }
}

fn migrate_legacy_grants_unique_constraint(conn: &rusqlite::Connection) -> Result<(), String> {
    let table_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'team_connection_grants'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("Failed to inspect team_connection_grants schema: {e}"))?;

    let Some(sql) = table_sql else {
        return Ok(());
    };
    if !sql.to_ascii_uppercase().contains("UNIQUE") {
        return Ok(());
    }

    let has_expires_at = table_has_column(conn, "team_connection_grants", "expires_at")?;
    let has_clearance_level = table_has_column(conn, "team_connection_grants", "clearance_level")?;
    let has_schema_scope = table_has_column(conn, "team_connection_grants", "schema_scope_json")?;
    let has_table_scope = table_has_column(conn, "team_connection_grants", "table_scope_json")?;
    let expires_expr = if has_expires_at { "expires_at" } else { "NULL" };
    let clearance_expr = if has_clearance_level { "COALESCE(clearance_level, 1)" } else { "1" };
    let schema_scope_expr = if has_schema_scope { "COALESCE(schema_scope_json, '\"*\"')" } else { "'\"*\"'" };
    let table_scope_expr = if has_table_scope { "COALESCE(table_scope_json, '\"*\"')" } else { "'\"*\"'" };

    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("Failed to begin team_connection_grants migration transaction: {e}"))?;
    tx.execute_batch(&format!(
        "CREATE TABLE team_connection_grants_v2 (
             id TEXT PRIMARY KEY,
             tenant_id TEXT NOT NULL DEFAULT 'default',
             connection_id TEXT NOT NULL,
             subject_type TEXT NOT NULL,
             subject_id TEXT NOT NULL,
             db_scope_json TEXT NOT NULL,
             schema_scope_json TEXT NOT NULL DEFAULT '\"*\"',
             table_scope_json TEXT NOT NULL DEFAULT '\"*\"',
             can_query INTEGER NOT NULL DEFAULT 1,
             can_dml INTEGER NOT NULL DEFAULT 0,
             can_ddl INTEGER NOT NULL DEFAULT 0,
             can_export INTEGER NOT NULL DEFAULT 0,
             can_admin INTEGER NOT NULL DEFAULT 0,
             clearance_level INTEGER NOT NULL DEFAULT 1,
             expires_at INTEGER,
             created_by TEXT NOT NULL DEFAULT '',
             created_at INTEGER NOT NULL,
             updated_at INTEGER NOT NULL
         );
         INSERT INTO team_connection_grants_v2 (
             id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
             schema_scope_json, table_scope_json,
             can_query, can_dml, can_ddl, can_export, can_admin, clearance_level, expires_at,
             created_by, created_at, updated_at
         )
         SELECT
             id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
             {schema_scope_expr}, {table_scope_expr},
             can_query, can_dml, can_ddl, can_export, can_admin, {clearance_expr}, {expires_expr},
             created_by, created_at, updated_at
         FROM team_connection_grants;
         DROP TABLE team_connection_grants;
         ALTER TABLE team_connection_grants_v2 RENAME TO team_connection_grants;
         CREATE INDEX IF NOT EXISTS idx_team_grants_subject
             ON team_connection_grants(subject_type, subject_id);
         CREATE INDEX IF NOT EXISTS idx_team_grants_conn
             ON team_connection_grants(connection_id);"
    ))
    .map_err(|e| format!("Failed to migrate team_connection_grants schema: {e}"))?;
    tx.commit().map_err(|e| format!("Failed to commit team_connection_grants migration: {e}"))
}

pub(crate) fn resolve_effective_mcp_mode(
    role: TeamRole,
    enabled: bool,
    direct_mode: TeamMcpMode,
    group_mode: TeamMcpMode,
) -> TeamMcpMode {
    if !enabled || !role.can_access_databases() {
        return TeamMcpMode::Disabled;
    }
    direct_mode.merge(group_mode)
}

fn table_has_column(conn: &rusqlite::Connection, table_name: &str, column_name: &str) -> Result<bool, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table_name})"))
        .map_err(|e| format!("Failed to inspect {table_name} columns: {e}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("Failed to read {table_name} columns: {e}"))?;
    for row in rows {
        if row.map_err(|e| e.to_string())?.eq_ignore_ascii_case(column_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn migrate_grants_expires_at(conn: &rusqlite::Connection) -> Result<(), String> {
    if !table_has_column(conn, "team_connection_grants", "expires_at")? {
        conn.execute("ALTER TABLE team_connection_grants ADD COLUMN expires_at INTEGER", [])
            .map_err(|e| format!("Failed to migrate team_connection_grants.expires_at: {e}"))?;
    }
    conn.execute("CREATE INDEX IF NOT EXISTS idx_team_grants_expires_at ON team_connection_grants(expires_at)", [])
        .map_err(|e| format!("Failed to create idx_team_grants_expires_at: {e}"))?;
    Ok(())
}

fn migrate_grants_clearance_level(conn: &rusqlite::Connection) -> Result<(), String> {
    if !table_has_column(conn, "team_connection_grants", "clearance_level")? {
        conn.execute("ALTER TABLE team_connection_grants ADD COLUMN clearance_level INTEGER NOT NULL DEFAULT 1", [])
            .map_err(|e| format!("Failed to migrate team_connection_grants.clearance_level: {e}"))?;
    }
    Ok(())
}

fn migrate_grants_object_scope(conn: &rusqlite::Connection) -> Result<(), String> {
    if !table_has_column(conn, "team_connection_grants", "schema_scope_json")? {
        conn.execute(
            "ALTER TABLE team_connection_grants ADD COLUMN schema_scope_json TEXT NOT NULL DEFAULT '\"*\"'",
            [],
        )
        .map_err(|e| format!("Failed to migrate team_connection_grants.schema_scope_json: {e}"))?;
    }
    if !table_has_column(conn, "team_connection_grants", "table_scope_json")? {
        conn.execute(
            "ALTER TABLE team_connection_grants ADD COLUMN table_scope_json TEXT NOT NULL DEFAULT '\"*\"'",
            [],
        )
        .map_err(|e| format!("Failed to migrate team_connection_grants.table_scope_json: {e}"))?;
    }
    Ok(())
}

fn migrate_masking_rules_target_users(conn: &rusqlite::Connection) -> Result<(), String> {
    if !table_has_column(conn, "team_masking_rules", "target_users_json")? {
        conn.execute("ALTER TABLE team_masking_rules ADD COLUMN target_users_json TEXT NOT NULL DEFAULT '[]'", [])
            .map_err(|e| format!("Failed to migrate team_masking_rules.target_users_json: {e}"))?;
    }
    Ok(())
}

fn migrate_mcp_schema(conn: &rusqlite::Connection) -> Result<(), String> {
    if !table_has_column(conn, "team_users", "mcp_mode")? {
        conn.execute_batch(
            "ALTER TABLE team_users ADD COLUMN mcp_mode TEXT NOT NULL DEFAULT 'disabled';
             UPDATE team_users SET mcp_mode = 'inherit' WHERE role = 'admin';",
        )
        .map_err(|e| format!("Failed to migrate team_users.mcp_mode: {e}"))?;
    }
    if !table_has_column(conn, "team_groups", "mcp_mode")? {
        conn.execute("ALTER TABLE team_groups ADD COLUMN mcp_mode TEXT NOT NULL DEFAULT 'disabled'", [])
            .map_err(|e| format!("Failed to migrate team_groups.mcp_mode: {e}"))?;
    }
    Ok(())
}

fn load_user_groups_and_mcp_on_conn(
    conn: &rusqlite::Connection,
    user_id: &str,
) -> Result<(Vec<String>, TeamMcpMode), String> {
    let mut stmt = conn
        .prepare(
            "SELECT m.group_id, g.mcp_mode
             FROM team_group_members m
             JOIN team_groups g ON g.id = m.group_id
             WHERE m.user_id = ?1
             ORDER BY m.group_id",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![user_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut max_mcp = TeamMcpMode::Disabled;
    for r in rows {
        let (gid, mcp_raw) = r.map_err(|e| e.to_string())?;
        out.push(gid);
        max_mcp = max_mcp.merge(TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled));
    }
    Ok((out, max_mcp))
}

fn load_user_by_id_on_conn(conn: &rusqlite::Connection, user_id: &str) -> Result<Option<TeamUser>, String> {
    let row = conn
        .query_row(
            "SELECT id, tenant_id, username, display_name, role, enabled, must_change_password, created_at, updated_at, mcp_mode
             FROM team_users WHERE id = ?1",
            params![user_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)? != 0,
                    row.get::<_, i64>(6)? != 0,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, String>(9)?,
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;

    let Some((
        id,
        tenant_id,
        username,
        display_name,
        role_str,
        enabled,
        must_change_password,
        created_at,
        updated_at,
        mcp_raw,
    )) = row
    else {
        return Ok(None);
    };
    let (group_ids, group_mcp) = load_user_groups_and_mcp_on_conn(conn, &id)?;
    let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
    let mcp_mode = TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled);
    let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
    Ok(Some(TeamUser {
        id,
        tenant_id,
        username,
        display_name,
        role,
        enabled,
        must_change_password,
        created_at,
        updated_at,
        group_ids,
        mcp_mode,
        effective_mcp_mode,
    }))
}

fn revoke_user_sessions_on_conn(
    conn: &rusqlite::Connection,
    user_id: &str,
    keep_session_id: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut revoked = Vec::new();
    {
        let mut stmt =
            conn.prepare("SELECT session_id FROM team_sessions WHERE user_id = ?1").map_err(|e| e.to_string())?;
        let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        for r in rows {
            let sid = r.map_err(|e| e.to_string())?;
            if keep_session_id != Some(sid.as_str()) {
                revoked.push(sid);
            }
        }
    }
    if let Some(keep) = keep_session_id {
        conn.execute("DELETE FROM team_sessions WHERE user_id = ?1 AND session_id != ?2", params![user_id, keep])
            .map_err(|e| e.to_string())?;
    } else {
        conn.execute("DELETE FROM team_sessions WHERE user_id = ?1", params![user_id]).map_err(|e| e.to_string())?;
    }
    Ok(revoked)
}

fn revoke_user_sessions_on_tx(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    keep_session_id: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut revoked = Vec::new();
    {
        let mut stmt =
            tx.prepare("SELECT session_id FROM team_sessions WHERE user_id = ?1").map_err(|e| e.to_string())?;
        let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        for r in rows {
            let sid = r.map_err(|e| e.to_string())?;
            if keep_session_id != Some(sid.as_str()) {
                revoked.push(sid);
            }
        }
    }
    if let Some(keep) = keep_session_id {
        tx.execute("DELETE FROM team_sessions WHERE user_id = ?1 AND session_id != ?2", params![user_id, keep])
            .map_err(|e| e.to_string())?;
    } else {
        tx.execute("DELETE FROM team_sessions WHERE user_id = ?1", params![user_id]).map_err(|e| e.to_string())?;
    }
    Ok(revoked)
}
