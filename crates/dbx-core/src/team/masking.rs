// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! Dynamic Data Masking Engine, SQL AST Column Lineage Analyzer & Write-Path Laundering Guard.
//!
//! Security invariants:
//! 1. **Result-Set Post-Processing (No SQL Rewrite)**: Preserves dialect semantics across 100+
//!    engines while applying deterministic HMAC pseudonymization, smart partial masking, or full
//!    redaction in `dbx-core`.
//! 2. **Write-Path Plaintext Laundering Prevention**: Blocks `INSERT ... SELECT`, `CREATE TABLE AS`,
//!    `CREATE VIEW AS`, `SELECT ... INTO`, `UPDATE ... SET col = sensitive_col`, `MERGE`, and
//!    opaque procedural blocks (`CALL` / `DO` / `EXEC`) whenever a statement derives from a
//!    sensitive table or column above the caller's effective `SensitivityLevel` clearance.
//! 3. **Fail-Closed Unresolved Query Handling**: Queries referencing table-scoped sensitive rules
//!    whose projection lineage cannot be safely proven are rejected in `Reject` mode (default) or
//!    fully masked in `MaskAll` mode, and expressions wrapping sensitive columns (`SUBSTR(phone, 4)`)
//!    are automatically downgraded to `[MASKED]`.
//! 4. **Error-Oracle Sanitization**: Database execution errors on databases with active sensitive
//!    rules redact quoted literal values and PII patterns so `CAST(phone AS INT)` or duplicate-key
//!    errors cannot leak raw values.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::{Arc, LazyLock};

use dbx_types::types::{MaskedColumnMeta, QueryResult};
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::Value;
use sha2::Sha256;
use sqlparser::ast::{
    Assignment, Cte, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, Ident, ObjectName, Query, Select,
    SelectItem, SetExpr, Statement, TableFactor, TableObject, TableWithJoins, Visit, Visitor,
    WildcardAdditionalOptions,
};
use sqlparser::dialect::{
    ClickHouseDialect, Dialect, DuckDbDialect, GenericDialect, MsSqlDialect, MySqlDialect, OracleDialect,
    PostgreSqlDialect, SQLiteDialect,
};
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};

use crate::models::connection::DatabaseType;
use crate::query_execution_sql::strip_sql_comments_and_literals;

use super::classifier::ClassifiedOperation;
use super::iam::{DataMaskingRule, MaskingAlgorithm, TeamMaskingPolicy, UnresolvedQueryMode};
use super::principal::{OperationPerm, Principal, SensitivityLevel, TeamRole};

type HmacSha256 = Hmac<Sha256>;

const MAX_AST_TOKENS: usize = 16_384;
const MAX_AST_PAREN_DEPTH: usize = 96;

static EMAIL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b").expect("valid email regex"));
static CN_PHONE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\+?86[-\s]?)?1[3-9]\d{9}\b").expect("valid phone regex"));
static CN_ID_CARD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d{17}[\dXx]\b").expect("valid id card regex"));
static LONG_DIGITS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{13,19}\b").expect("valid card digits regex"));
static SINGLE_QUOTED_ERR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"'([^'\\]|\\.){1,256}'").expect("valid single quoted error regex"));
static COLON_DOUBLE_QUOTED_ERR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#":\s*"([^"\\]|\\.){1,256}""#).expect("valid colon double quoted error regex"));
static LEXICAL_TABLE_AFTER_KW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)\b(?:FROM|JOIN|UPDATE|INTO|TABLE|TRUNCATE|MERGE\s+INTO|USING|DESCRIBE|DESC)\s+([`"\[\]\w.$#-]+)"#,
    )
    .expect("valid lexical table regex")
});

#[derive(Debug, Clone)]
enum ColumnPattern {
    Any,
    Exact(String),
    Wildcard(Regex),
}

impl ColumnPattern {
    fn compile(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed == "*" {
            return Some(Self::Any);
        }
        if trimmed.contains('*') || trimmed.contains('?') {
            let mut pattern = String::with_capacity(trimmed.len() + 8);
            pattern.push_str("(?i)^");
            for ch in trimmed.chars() {
                match ch {
                    '*' => pattern.push_str(".*"),
                    '?' => pattern.push('.'),
                    other => pattern.push_str(&regex::escape(&other.to_string())),
                }
            }
            pattern.push('$');
            Regex::new(&pattern).ok().map(Self::Wildcard)
        } else {
            Some(Self::Exact(trimmed.to_ascii_lowercase()))
        }
    }

    fn matches(&self, column_name: &str) -> Option<u8> {
        let trimmed = column_name.trim();
        if trimmed.is_empty() {
            return None;
        }
        match self {
            Self::Exact(expected) => trimmed.eq_ignore_ascii_case(expected).then_some(2),
            Self::Wildcard(re) => re.is_match(trimmed).then_some(1),
            Self::Any => Some(0),
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    connection_lower: Option<String>,
    database_lower: Option<String>,
    schema_lower: Option<String>,
    table_lower: Option<String>,
    target_user_ids: Option<HashSet<String>>,
    patterns: Vec<ColumnPattern>,
    sensitivity_level: SensitivityLevel,
    algorithm: MaskingAlgorithm,
}

impl CompiledRule {
    fn from_rule(rule: &DataMaskingRule) -> Option<Self> {
        if !rule.enabled {
            return None;
        }
        let norm_opt = |s: &str| -> Option<String> {
            let t = s.trim();
            if t.is_empty() || t == "*" {
                None
            } else {
                Some(t.to_ascii_lowercase())
            }
        };
        let mut patterns = Vec::new();
        for entry in &rule.column_patterns {
            for piece in entry.split([';', ',', '\n']) {
                if let Some(pat) = ColumnPattern::compile(piece) {
                    patterns.push(pat);
                }
            }
        }
        if patterns.is_empty() {
            return None;
        }
        let target_user_ids = if rule.target_user_ids.is_empty() || rule.target_user_ids.iter().any(|u| u.trim() == "*")
        {
            None
        } else {
            let set: HashSet<String> =
                rule.target_user_ids.iter().map(|u| u.trim().to_ascii_lowercase()).filter(|u| !u.is_empty()).collect();
            if set.is_empty() {
                None
            } else {
                Some(set)
            }
        };
        Some(Self {
            connection_lower: norm_opt(&rule.connection_id),
            database_lower: norm_opt(&rule.database_pattern),
            schema_lower: norm_opt(&rule.schema_pattern),
            table_lower: norm_opt(&rule.table_pattern),
            target_user_ids,
            patterns,
            sensitivity_level: rule.sensitivity_level.max(SensitivityLevel::L2),
            algorithm: rule.algorithm,
        })
    }

    fn matches_user(&self, user_id: &str) -> bool {
        match &self.target_user_ids {
            None => true,
            Some(set) => {
                let uid = user_id.trim();
                !uid.is_empty() && set.contains(&uid.to_ascii_lowercase())
            }
        }
    }

    fn explicitly_targets_user(&self, user_id: &str) -> bool {
        let uid = user_id.trim();
        !uid.is_empty() && self.target_user_ids.as_ref().is_some_and(|set| set.contains(&uid.to_ascii_lowercase()))
    }

    fn matches_connection(&self, base_conn_id: &str) -> bool {
        match &self.connection_lower {
            None => true,
            Some(c) => c.eq_ignore_ascii_case(base_conn_id.trim()),
        }
    }

    fn matches_database(&self, database: &str) -> bool {
        match &self.database_lower {
            None => true,
            Some(d) => !database.trim().is_empty() && d.eq_ignore_ascii_case(database.trim()),
        }
    }

    fn matches_schema(&self, schema: Option<&str>) -> bool {
        match &self.schema_lower {
            None => true,
            Some(s) => schema.map(str::trim).filter(|v| !v.is_empty()).is_some_and(|v| s.eq_ignore_ascii_case(v)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedColumnRule {
    pub sensitivity_level: SensitivityLevel,
    pub algorithm: MaskingAlgorithm,
    specificity: u8,
}

impl ResolvedColumnRule {
    fn outranks(&self, other: &Self) -> bool {
        (self.specificity, self.sensitivity_level.as_i64(), self.algorithm.strictness_rank())
            > (other.specificity, other.sensitivity_level.as_i64(), other.algorithm.strictness_rank())
    }

    fn strict_merge(self, other: Self) -> Self {
        let level = self.sensitivity_level.max(other.sensitivity_level);
        let algorithm = if self.algorithm.strictness_rank() >= other.algorithm.strictness_rank() {
            self.algorithm
        } else {
            other.algorithm
        };
        Self { sensitivity_level: level, algorithm, specificity: self.specificity.max(other.specificity) }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledMaskingEngine {
    pub policy: TeamMaskingPolicy,
    pub generation: u64,
    rules: Vec<CompiledRule>,
    has_global_conn_rule: bool,
    has_user_scoped_rules: bool,
    scoped_connections: HashSet<String>,
    hmac_key: [u8; 32],
}

impl CompiledMaskingEngine {
    pub fn new(policy: TeamMaskingPolicy, raw_rules: &[DataMaskingRule], hmac_key: [u8; 32], generation: u64) -> Self {
        let mut rules = Vec::new();
        for r in raw_rules {
            if let Some(compiled) = CompiledRule::from_rule(r) {
                rules.push(compiled);
            }
        }
        Self::from_compiled_rules(policy, rules, hmac_key, generation)
    }

    fn from_compiled_rules(
        policy: TeamMaskingPolicy,
        rules: Vec<CompiledRule>,
        hmac_key: [u8; 32],
        generation: u64,
    ) -> Self {
        let mut has_global_conn_rule = false;
        let mut has_user_scoped_rules = false;
        let mut scoped_connections = HashSet::new();
        for compiled in &rules {
            if compiled.target_user_ids.is_some() {
                has_user_scoped_rules = true;
            }
            match &compiled.connection_lower {
                None => has_global_conn_rule = true,
                Some(cid) => {
                    scoped_connections.insert(cid.clone());
                }
            }
        }
        Self { policy, generation, rules, has_global_conn_rule, has_user_scoped_rules, scoped_connections, hmac_key }
    }

    pub fn empty() -> Self {
        Self::new(TeamMaskingPolicy::default(), &[], [0u8; 32], 0)
    }

    /// Return a view of this engine containing ONLY the rules effective for `principal`.
    /// - Zero-allocation fast path (`Arc::clone`) whenever no user-specific rules exist and `principal`
    ///   is a regular subject.
    /// - When `rule.target_user_ids` is non-empty, the rule applies ONLY to the listed users (including
    ///   an `admin` user if explicitly selected in `target_user_ids`, even when `policy.apply_to_admins`
    ///   is `false`).
    pub fn scoped_for_principal(self: &Arc<Self>, principal: &Principal, is_ai_channel: bool) -> Arc<Self> {
        if principal.is_system || !self.policy.enabled || self.rules.is_empty() {
            if principal.is_system && self.has_any_active_rules() {
                return Arc::new(Self::from_compiled_rules(
                    self.policy.clone(),
                    Vec::new(),
                    self.hmac_key,
                    self.generation,
                ));
            }
            return Arc::clone(self);
        }
        let forced_mcp_or_ai = self.policy.enforce_on_mcp_and_ai && (principal.is_mcp() || is_ai_channel);
        let admin_default_exempt =
            principal.role == TeamRole::Admin && !self.policy.apply_to_admins && !forced_mcp_or_ai;

        if !self.has_user_scoped_rules {
            if admin_default_exempt {
                return Arc::new(Self::from_compiled_rules(
                    self.policy.clone(),
                    Vec::new(),
                    self.hmac_key,
                    self.generation,
                ));
            }
            return Arc::clone(self);
        }

        let filtered: Vec<CompiledRule> = self
            .rules
            .iter()
            .filter(|r| {
                if admin_default_exempt {
                    r.explicitly_targets_user(&principal.user_id)
                } else {
                    r.matches_user(&principal.user_id)
                }
            })
            .cloned()
            .collect();
        Arc::new(Self::from_compiled_rules(self.policy.clone(), filtered, self.hmac_key, self.generation))
    }

    pub fn is_active_for_connection(&self, base_conn_id: &str) -> bool {
        self.policy.enabled
            && !self.rules.is_empty()
            && (self.has_global_conn_rule
                || self.scoped_connections.contains(&base_conn_id.trim().to_ascii_lowercase()))
    }

    pub fn has_any_active_rules(&self) -> bool {
        self.policy.enabled && !self.rules.is_empty()
    }

    /// Match a column against active rules.
    /// When `table` is `Some(tbl)`, both table-specific rules for `tbl` and table-wildcard (`*`) rules match.
    /// When `table` is `None`, only table-wildcard (`*`) rules match.
    pub fn match_column(
        &self,
        base_conn_id: &str,
        database: &str,
        schema: Option<&str>,
        table: Option<&str>,
        column: &str,
    ) -> Option<ResolvedColumnRule> {
        if !self.is_active_for_connection(base_conn_id) {
            return None;
        }
        let table_clean = table.map(str::trim).filter(|t| !t.is_empty());
        let mut best: Option<ResolvedColumnRule> = None;

        for rule in &self.rules {
            if !rule.matches_connection(base_conn_id)
                || !rule.matches_database(database)
                || !rule.matches_schema(schema)
            {
                continue;
            }
            let table_spec = match (&rule.table_lower, table_clean) {
                (None, _) => 0u8,
                (Some(expected_tbl), Some(actual_tbl)) if expected_tbl.eq_ignore_ascii_case(actual_tbl) => 4u8,
                (Some(_), _) => continue,
            };
            let mut max_col_spec: Option<u8> = None;
            for pat in &rule.patterns {
                if let Some(cs) = pat.matches(column) {
                    max_col_spec = Some(max_col_spec.map_or(cs, |cur| cur.max(cs)));
                }
            }
            let Some(col_spec) = max_col_spec else {
                continue;
            };
            let specificity = (u8::from(rule.target_user_ids.is_some()) * 64)
                + (u8::from(rule.connection_lower.is_some()) * 32)
                + (u8::from(rule.database_lower.is_some()) * 16)
                + (u8::from(rule.schema_lower.is_some()) * 8)
                + table_spec
                + col_spec;
            let candidate = ResolvedColumnRule {
                sensitivity_level: rule.sensitivity_level,
                algorithm: rule.algorithm,
                specificity,
            };
            if best.is_none_or(|cur| candidate.outranks(&cur)) {
                best = Some(candidate);
            }
        }
        best
    }

    /// Returns the highest required `SensitivityLevel` above `user_clearance` among
    /// table-specific rules targeting `(base_conn_id, database, schema, table)`.
    pub fn table_restricted_level(
        &self,
        base_conn_id: &str,
        database: &str,
        schema: Option<&str>,
        table: &str,
        user_clearance: SensitivityLevel,
    ) -> Option<SensitivityLevel> {
        if !self.is_active_for_connection(base_conn_id) {
            return None;
        }
        let tbl = table.trim();
        if tbl.is_empty() {
            return None;
        }
        let mut max_req: Option<SensitivityLevel> = None;
        for rule in &self.rules {
            if !rule.matches_connection(base_conn_id)
                || !rule.matches_database(database)
                || !rule.matches_schema(schema)
            {
                continue;
            }
            let Some(ref rule_tbl) = rule.table_lower else {
                continue;
            };
            if rule_tbl.eq_ignore_ascii_case(tbl) && !user_clearance.allows_plaintext(rule.sensitivity_level) {
                max_req = Some(max_req.map_or(rule.sensitivity_level, |cur| cur.max(rule.sensitivity_level)));
            }
        }
        max_req
    }

    /// Returns the highest required `SensitivityLevel` above `user_clearance` among ALL rules
    /// (both table-specific and wildcard) applicable to `(base_conn_id, database)`.
    /// Note: when `database` is empty, matches connection-wide rules as well.
    pub fn database_restricted_level(
        &self,
        base_conn_id: &str,
        database: &str,
        user_clearance: SensitivityLevel,
    ) -> Option<SensitivityLevel> {
        if !self.is_active_for_connection(base_conn_id) {
            return None;
        }
        let db_trimmed = database.trim();
        let mut max_req: Option<SensitivityLevel> = None;
        for rule in &self.rules {
            if !rule.matches_connection(base_conn_id) {
                continue;
            }
            let db_ok = match &rule.database_lower {
                None => true,
                Some(d) => db_trimmed.is_empty() || d.eq_ignore_ascii_case(db_trimmed),
            };
            if db_ok && !user_clearance.allows_plaintext(rule.sensitivity_level) {
                max_req = Some(max_req.map_or(rule.sensitivity_level, |cur| cur.max(rule.sensitivity_level)));
            }
        }
        max_req
    }

    /// Returns the highest required `SensitivityLevel` above `user_clearance` for a named table
    /// considering BOTH table-specific rules on `table` and database/global wildcard rules if
    /// `include_wildcard_rules` is true.
    pub fn table_or_wildcard_restricted_level(
        &self,
        base_conn_id: &str,
        database: &str,
        schema: Option<&str>,
        table: &str,
        user_clearance: SensitivityLevel,
    ) -> Option<SensitivityLevel> {
        if !self.is_active_for_connection(base_conn_id) {
            return None;
        }
        let mut max_req = self.table_restricted_level(base_conn_id, database, schema, table, user_clearance);
        for rule in &self.rules {
            if rule.table_lower.is_none()
                && rule.matches_connection(base_conn_id)
                && rule.matches_database(database)
                && rule.matches_schema(schema)
                && !user_clearance.allows_plaintext(rule.sensitivity_level)
            {
                max_req = Some(max_req.map_or(rule.sensitivity_level, |cur| cur.max(rule.sensitivity_level)));
            }
        }
        max_req
    }

    pub fn mask_value(&self, value: &Value, algorithm: MaskingAlgorithm) -> Value {
        if value.is_null() {
            return Value::Null;
        }
        match algorithm {
            MaskingAlgorithm::Redact => Value::String("[REDACTED]".to_string()),
            MaskingAlgorithm::Hmac => {
                let raw = scalar_value_to_string(value);
                Value::String(self.compute_hmac_pseudonym(&raw))
            }
            MaskingAlgorithm::Partial => {
                let raw = scalar_value_to_string(value);
                Value::String(apply_partial_mask(&raw))
            }
        }
    }

    pub fn compute_hmac_pseudonym(&self, raw: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC accepts 32-byte key");
        mac.update(raw.as_bytes());
        let digest = mac.finalize().into_bytes();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(17);
        out.push_str("hmac_");
        for &b in &digest[..6] {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Recursively mask fields in a JSON / BSON document (MongoDB / DocumentStore) for `collection`.
    pub fn mask_json_document(
        &self,
        base_conn_id: &str,
        database: &str,
        collection: Option<&str>,
        user_clearance: SensitivityLevel,
        doc: &mut Value,
    ) -> MaskingOutcomeSummary {
        let mut summary = MaskingOutcomeSummary::default();
        if !self.is_active_for_connection(base_conn_id) {
            return summary;
        }
        self.mask_json_node_inner(base_conn_id, database, collection, user_clearance, doc, &mut summary);
        summary
    }

    fn mask_json_node_inner(
        &self,
        base_conn_id: &str,
        database: &str,
        collection: Option<&str>,
        user_clearance: SensitivityLevel,
        node: &mut Value,
        summary: &mut MaskingOutcomeSummary,
    ) {
        match node {
            Value::Object(map) => {
                for (key, val) in map.iter_mut() {
                    if let Some(rule) = self.match_column(base_conn_id, database, None, collection, key) {
                        if user_clearance.allows_plaintext(rule.sensitivity_level) {
                            summary.record_plaintext(rule.sensitivity_level);
                        } else {
                            *val = self.mask_value(val, rule.algorithm);
                            summary.record_masked(rule.sensitivity_level);
                            continue;
                        }
                    }
                    self.mask_json_node_inner(base_conn_id, database, collection, user_clearance, val, summary);
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    self.mask_json_node_inner(base_conn_id, database, collection, user_clearance, item, summary);
                }
            }
            _ => {}
        }
    }

    /// Redact literal values and PII patterns from database execution error messages whenever
    /// `(base_conn_id, database)` has active sensitive rules above `user_clearance`.
    pub fn sanitize_error_if_needed(
        &self,
        base_conn_id: &str,
        database: &str,
        user_clearance: SensitivityLevel,
        err_msg: &str,
    ) -> String {
        if self.database_restricted_level(base_conn_id, database, user_clearance).is_none() {
            return err_msg.to_string();
        }
        sanitize_sensitive_error_text(err_msg)
    }

    /// Build a direct table row masker for streaming single-table exports (`table_export.rs`).
    pub fn resolve_table_columns(
        &self,
        base_conn_id: &str,
        database: &str,
        schema: Option<&str>,
        table: &str,
        columns: &[String],
        user_clearance: SensitivityLevel,
    ) -> ResolvedRowMasker {
        let mut actions = Vec::with_capacity(columns.len());
        let mut summary = MaskingOutcomeSummary::default();
        for (index, col_name) in columns.iter().enumerate() {
            if let Some(rule) = self.match_column(base_conn_id, database, schema, Some(table), col_name) {
                if user_clearance.allows_plaintext(rule.sensitivity_level) {
                    summary.record_plaintext(rule.sensitivity_level);
                    actions.push(ColumnMaskAction::Pass);
                } else {
                    summary.record_masked(rule.sensitivity_level);
                    actions.push(ColumnMaskAction::Mask {
                        index,
                        name: col_name.clone(),
                        level: rule.sensitivity_level,
                        algorithm: rule.algorithm,
                    });
                }
            } else {
                actions.push(ColumnMaskAction::Pass);
            }
        }
        ResolvedRowMasker {
            hmac_key: self.hmac_key,
            actions,
            strip_raw_body: self.database_restricted_level(base_conn_id, database, user_clearance).is_some(),
            summary,
        }
    }

    /// Analyze a SQL statement before execution:
    /// - Blocks write-path plaintext laundering (`INSERT ... SELECT`, `CTAS`, `UPDATE SET a = phone`, etc.)
    /// - Blocks value-probing `WHERE`/`HAVING`/`ORDER BY` predicates on sensitive columns when configured
    /// - Blocks or downgrades unresolved queries referencing sensitive tables
    /// - Produces a `SqlMaskingPlan` that masks output `QueryResult` / streamed export rows and computes
    ///   the tamper-evident `masking_tag` (`"masked:N:L3"` or `"plaintext:N:L4"`).
    #[allow(clippy::too_many_arguments)]
    pub fn analyze_and_plan_sql<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        db_type: DatabaseType,
        sql: &str,
        classified: ClassifiedOperation,
        origin: &str,
        clearance_for_db: F,
    ) -> Result<SqlMaskingPlan, String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        if !self.is_active_for_connection(base_conn_id) || origin == "system_metadata" {
            return Ok(SqlMaskingPlan::passthrough());
        }

        let trimmed_sql = strip_sql_comments_and_literals(sql);
        if trimmed_sql.trim().is_empty() {
            return Ok(SqlMaskingPlan::passthrough());
        }

        let default_clearance = clearance_for_db(default_database);

        // Guard MySQL 8 histogram metadata side-channel (`information_schema.column_statistics`)
        let lower_stripped = trimmed_sql.to_ascii_lowercase();
        if lower_stripped.contains("column_statistics")
            && self.database_restricted_level(base_conn_id, default_database, default_clearance).is_some()
        {
            return Err(
                "Data masking protection: querying information_schema.column_statistics is blocked when sensitive column rules apply"
                    .to_string(),
            );
        }

        // Session / transaction control no-ops carry no business data
        if classified.perm == OperationPerm::Query
            && matches!(
                classified.statement_type,
                "EMPTY" | "BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "USE" | "SET"
            )
        {
            return Ok(SqlMaskingPlan::passthrough());
        }

        let parsed = parse_sql_with_fallback(sql, db_type);

        match parsed {
            Some(statements) if !statements.is_empty() => self.plan_parsed_statements(
                base_conn_id,
                default_database,
                default_schema,
                &statements,
                sql,
                classified,
                &clearance_for_db,
            ),
            _ => self.plan_unparsed_sql(
                base_conn_id,
                default_database,
                default_schema,
                sql,
                classified,
                &clearance_for_db,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_parsed_statements<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        statements: &[Statement],
        raw_sql: &str,
        classified: ClassifiedOperation,
        clearance_for_db: &F,
    ) -> Result<SqlMaskingPlan, String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        // Multi-statement string handed to single planner: validate every statement; use the last
        // query's projection plan (or strictest merged plan across statements).
        let mut last_plan = SqlMaskingPlan::passthrough();
        for stmt in statements {
            let plan = self.plan_single_statement(
                base_conn_id,
                default_database,
                default_schema,
                stmt,
                raw_sql,
                classified,
                clearance_for_db,
            )?;
            last_plan = last_plan.merge_sequential(plan);
        }
        Ok(last_plan)
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_single_statement<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        stmt: &Statement,
        _raw_sql: &str,
        classified: ClassifiedOperation,
        clearance_for_db: &F,
    ) -> Result<SqlMaskingPlan, String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        // Collect all physical tables referenced anywhere in the statement (excluding CTE names).
        let mut collector = TableAndIdentVisitor::default();
        let _ = stmt.visit(&mut collector);
        let physical_tables = collector.resolved_physical_tables(default_database, default_schema);

        // Highest restricted table-specific rule touched by this statement
        let mut touched_restricted_table: Option<(TableLoc, SensitivityLevel, SensitivityLevel)> = None;
        for tbl in &physical_tables {
            let user_clr = clearance_for_db(&tbl.database);
            if let Some(req_lvl) =
                self.table_restricted_level(base_conn_id, &tbl.database, tbl.schema.as_deref(), &tbl.table, user_clr)
            {
                let replace = touched_restricted_table.as_ref().is_none_or(|(_, prev_req, _)| req_lvl > *prev_req);
                if replace {
                    touched_restricted_table = Some((tbl.clone(), req_lvl, user_clr));
                }
            }
        }

        // Check if any identifier anywhere in the AST hits a restricted rule (table-specific or wildcard)
        let find_restricted_ident_in_expr =
            |expr: &Expr, scope: &QueryScope| -> Option<(String, SensitivityLevel, SensitivityLevel)> {
                let refs = extract_expr_column_refs(expr);
                for col_ref in refs {
                    if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                        base_conn_id,
                        default_database,
                        default_schema,
                        &col_ref,
                        scope,
                        &physical_tables,
                    ) {
                        let clr = clearance_for_db(&db_used);
                        if !clr.allows_plaintext(rule.sensitivity_level) {
                            return Some((col_ref.column, rule.sensitivity_level, clr));
                        }
                    }
                }
                None
            };

        match stmt {
            Statement::Query(query) => {
                // `SELECT ... INTO new_table` is a write-path laundering vector!
                if query_has_select_into(query) {
                    if let Some((tbl, req, clr)) = &touched_restricted_table {
                        return Err(format!(
                            "Data masking protection: SELECT ... INTO from sensitive table '{}' is blocked (requires {} plaintext clearance, current {})",
                            tbl.table,
                            req.as_str(),
                            clr.as_str()
                        ));
                    }
                    let empty_scope = QueryScope::default();
                    for ident in &collector.all_column_idents {
                        let col_ref = ExprColRef { qualifier: None, column: ident.clone() };
                        if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                            base_conn_id,
                            default_database,
                            default_schema,
                            &col_ref,
                            &empty_scope,
                            &physical_tables,
                        ) {
                            let clr = clearance_for_db(&db_used);
                            if !clr.allows_plaintext(rule.sensitivity_level) {
                                return Err(format!(
                                    "Data masking protection: SELECT ... INTO referencing sensitive column '{}' is blocked (requires {} plaintext clearance, current {})",
                                    ident,
                                    rule.sensitivity_level.as_str(),
                                    clr.as_str()
                                ));
                            }
                        }
                    }
                }

                // Data-modifying CTE inside WITH (`WITH moved AS (DELETE ... RETURNING *) SELECT ...`)
                if collector.has_nested_dml && touched_restricted_table.is_some() {
                    let (tbl, req, clr) = touched_restricted_table.unwrap();
                    return Err(format!(
                        "Data masking protection: data-modifying CTE touching sensitive table '{}' requires {} plaintext clearance (current {})",
                        tbl.table,
                        req.as_str(),
                        clr.as_str()
                    ));
                }

                self.plan_select_query(
                    base_conn_id,
                    default_database,
                    default_schema,
                    query,
                    &physical_tables,
                    touched_restricted_table.as_ref(),
                    clearance_for_db,
                )
            }

            Statement::Explain { statement, .. } => self.plan_single_statement(
                base_conn_id,
                default_database,
                default_schema,
                statement,
                _raw_sql,
                classified,
                clearance_for_db,
            ),

            Statement::Insert(insert) => {
                // `INSERT INTO target VALUES (...)` with no `SELECT` source and no table-referencing subquery:
                // Only dangerous if `insert.source` contains a `Select` / `SetOperation` / `Table` reading from a sensitive source!
                if let Some(source_query) = insert.source.as_deref() {
                    let is_pure_values = source_query.with.is_none()
                        && matches!(source_query.body.as_ref(), SetExpr::Values(_))
                        && !query_contains_subquery_select(source_query);
                    if !is_pure_values {
                        // Collect source tables & idents strictly inside `insert.source`
                        let mut src_collector = TableAndIdentVisitor::default();
                        let _ = source_query.visit(&mut src_collector);
                        let src_tables = src_collector.resolved_physical_tables(default_database, default_schema);
                        for st in &src_tables {
                            let clr = clearance_for_db(&st.database);
                            if let Some(req) = self.table_restricted_level(
                                base_conn_id,
                                &st.database,
                                st.schema.as_deref(),
                                &st.table,
                                clr,
                            ) {
                                return Err(format!(
                                    "Data masking protection: INSERT ... SELECT from sensitive table '{}' is blocked to prevent plaintext laundering (requires {} clearance, current {})",
                                    st.table,
                                    req.as_str(),
                                    clr.as_str()
                                ));
                            }
                        }
                        let empty_scope = QueryScope::default();
                        for ident in &src_collector.all_column_idents {
                            let col_ref = ExprColRef { qualifier: None, column: ident.clone() };
                            if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                                base_conn_id,
                                default_database,
                                default_schema,
                                &col_ref,
                                &empty_scope,
                                &src_tables,
                            ) {
                                let clr = clearance_for_db(&db_used);
                                if !clr.allows_plaintext(rule.sensitivity_level) {
                                    return Err(format!(
                                        "Data masking protection: INSERT ... SELECT referencing sensitive column '{}' is blocked (requires {} clearance, current {})",
                                        ident,
                                        rule.sensitivity_level.as_str(),
                                        clr.as_str()
                                    ));
                                }
                            }
                        }
                    }
                }
                // If `INSERT ... RETURNING ...` is used (PostgreSQL / SQLite), mask returned columns on the target table!
                if insert.returning.is_some() {
                    let target_tables = match &insert.table {
                        TableObject::TableName(name) => {
                            vec![object_name_to_table_loc(name, default_database, default_schema)]
                        }
                        _ => physical_tables,
                    };
                    return Ok(self.build_wildcard_table_plan(base_conn_id, target_tables, clearance_for_db));
                }
                Ok(SqlMaskingPlan::passthrough())
            }

            Statement::Update(update) => {
                // Multi-table UPDATE (`UPDATE a JOIN b ...` or `UPDATE a SET ... FROM b`) touching any sensitive table
                let mut target_scope = QueryScope::default();
                register_table_with_joins(
                    &update.table,
                    default_database,
                    default_schema,
                    &HashMap::new(),
                    &mut target_scope,
                );
                if let Some(extra) = &update.from {
                    register_update_from_tables(
                        extra,
                        default_database,
                        default_schema,
                        &HashMap::new(),
                        &mut target_scope,
                    );
                }

                if (!update.table.joins.is_empty() || update.from.is_some()) && touched_restricted_table.is_some() {
                    let (tbl, req, clr) = touched_restricted_table.unwrap();
                    return Err(format!(
                        "Data masking protection: multi-table UPDATE involving sensitive table '{}' requires {} plaintext clearance (current {})",
                        tbl.table,
                        req.as_str(),
                        clr.as_str()
                    ));
                }

                // Check every assignment RHS (`SET nickname = phone` or `SET note = SUBSTR(id_card, 1, 6)`)!
                for Assignment { value, .. } in &update.assignments {
                    if expr_contains_subquery(value) && touched_restricted_table.is_some() {
                        let (tbl, req, clr) = touched_restricted_table.unwrap();
                        return Err(format!(
                            "Data masking protection: UPDATE assignment subquery touching sensitive table '{}' requires {} plaintext clearance (current {})",
                            tbl.table,
                            req.as_str(),
                            clr.as_str()
                        ));
                    }
                    if let Some((col, req, clr)) = find_restricted_ident_in_expr(value, &target_scope) {
                        return Err(format!(
                            "Data masking protection: UPDATE assignment reading sensitive column '{}' is blocked to prevent plaintext laundering (requires {} clearance, current {})",
                            col,
                            req.as_str(),
                            clr.as_str()
                        ));
                    }
                }

                if self.policy.block_where_on_sensitive {
                    if let Some(ref where_expr) = update.selection {
                        self.check_predicate_expr(
                            base_conn_id,
                            default_database,
                            default_schema,
                            where_expr,
                            &target_scope,
                            &physical_tables,
                            clearance_for_db,
                        )?;
                    }
                }

                if update.returning.is_some() {
                    return Ok(self.build_wildcard_table_plan(base_conn_id, physical_tables, clearance_for_db));
                }
                Ok(SqlMaskingPlan::passthrough())
            }

            Statement::Delete(delete) => {
                if self.policy.block_where_on_sensitive {
                    let scope = QueryScope::from_table_locs(&physical_tables);
                    if let Some(ref where_expr) = delete.selection {
                        self.check_predicate_expr(
                            base_conn_id,
                            default_database,
                            default_schema,
                            where_expr,
                            &scope,
                            &physical_tables,
                            clearance_for_db,
                        )?;
                    }
                }
                if delete.returning.is_some() {
                    return Ok(self.build_wildcard_table_plan(base_conn_id, physical_tables, clearance_for_db));
                }
                Ok(SqlMaskingPlan::passthrough())
            }

            _ => {
                // DDL (`CREATE TABLE AS SELECT`, `CREATE VIEW AS`, `ALTER TABLE users RENAME COLUMN phone ...`),
                // `MERGE`, `COPY`, `CALL`, etc.
                if let Some((tbl, req, clr)) = touched_restricted_table {
                    return Err(format!(
                        "Data masking protection: {} statement touching sensitive table '{}' requires {} plaintext clearance (current {})",
                        classified.statement_type,
                        tbl.table,
                        req.as_str(),
                        clr.as_str()
                    ));
                }
                // Check if a CTAS / CREATE VIEW / MERGE / DDL references any wildcard sensitive column identifier
                if matches!(classified.perm, OperationPerm::Dml | OperationPerm::Ddl | OperationPerm::Export) {
                    let scope = QueryScope::from_table_locs(&physical_tables);
                    for ident in &collector.all_column_idents {
                        let col_ref = ExprColRef { qualifier: None, column: ident.clone() };
                        if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                            base_conn_id,
                            default_database,
                            default_schema,
                            &col_ref,
                            &scope,
                            &physical_tables,
                        ) {
                            // Pure `CREATE TABLE new_tbl (phone VARCHAR(20))` defines a new table's schema without
                            // copying existing data (`physical_tables` has <=1 table and no `SELECT` query in AST).
                            if classified.perm == OperationPerm::Ddl && !collector.has_any_query {
                                continue;
                            }
                            let clr = clearance_for_db(&db_used);
                            if !clr.allows_plaintext(rule.sensitivity_level) {
                                return Err(format!(
                                    "Data masking protection: {} statement referencing sensitive column '{}' requires {} plaintext clearance (current {})",
                                    classified.statement_type,
                                    ident,
                                    rule.sensitivity_level.as_str(),
                                    clr.as_str()
                                ));
                            }
                        }
                    }
                }
                // Fallback for `SHOW` / `DESCRIBE` / other read statements parsed by sqlparser:
                // match returned column names against wildcard rules if any.
                Ok(self.build_wildcard_table_plan(base_conn_id, physical_tables, clearance_for_db))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_select_query<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        query: &Query,
        all_physical_tables: &[TableLoc],
        touched_restricted_table: Option<&(TableLoc, SensitivityLevel, SensitivityLevel)>,
        clearance_for_db: &F,
    ) -> Result<SqlMaskingPlan, String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        // Build CTE lineage map for `WITH cte AS (SELECT ...)`
        let mut cte_map: HashMap<String, DerivedScope> = HashMap::new();
        if let Some(ref with) = query.with {
            if with.recursive && touched_restricted_table.is_some() {
                return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted_table);
            }
            for Cte { alias, query: cte_query, .. } in &with.cte_tables {
                if let Some(derived) =
                    self.extract_derived_scope(base_conn_id, default_database, default_schema, cte_query, &cte_map)
                {
                    cte_map.insert(alias.name.value.to_ascii_lowercase(), derived);
                }
            }
        }

        let SetExpr::Select(select) = query.body.as_ref() else {
            // `UNION` / `INTERSECT` / `EXCEPT` / `VALUES` / `Table`
            if let SetExpr::Table(tbl) = query.body.as_ref() {
                let loc = TableLoc {
                    database: tbl.schema_name.as_deref().filter(|_| false).unwrap_or(default_database).to_string(),
                    schema: tbl.schema_name.clone().or_else(|| default_schema.map(str::to_string)),
                    table: tbl.table_name.clone().unwrap_or_default(),
                };
                return Ok(self.build_wildcard_table_plan(base_conn_id, vec![loc], clearance_for_db));
            }
            if matches!(query.body.as_ref(), SetExpr::Values(_)) && touched_restricted_table.is_none() {
                return Ok(SqlMaskingPlan::passthrough());
            }
            if touched_restricted_table.is_some() {
                return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted_table);
            }
            return Ok(self.build_wildcard_table_plan(base_conn_id, all_physical_tables.to_vec(), clearance_for_db));
        };

        // Build FROM / JOIN scope for this SELECT
        let mut scope = QueryScope::default();
        for twj in &select.from {
            if !register_table_with_joins(twj, default_database, default_schema, &cte_map, &mut scope)
                && touched_restricted_table.is_some()
            {
                return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted_table);
            }
        }

        // Predicate & ORDER BY / GROUP BY blind-inference checks
        if self.policy.block_where_on_sensitive {
            if let Some(ref where_expr) = select.selection {
                self.check_predicate_expr(
                    base_conn_id,
                    default_database,
                    default_schema,
                    where_expr,
                    &scope,
                    all_physical_tables,
                    clearance_for_db,
                )?;
            }
            if let Some(ref having_expr) = select.having {
                self.check_predicate_expr(
                    base_conn_id,
                    default_database,
                    default_schema,
                    having_expr,
                    &scope,
                    all_physical_tables,
                    clearance_for_db,
                )?;
            }
            for join_expr in &scope.join_on_exprs {
                self.check_predicate_expr(
                    base_conn_id,
                    default_database,
                    default_schema,
                    join_expr,
                    &scope,
                    all_physical_tables,
                    clearance_for_db,
                )?;
            }
            if let sqlparser::ast::GroupByExpr::Expressions(exprs, _) = &select.group_by {
                for g_expr in exprs {
                    self.check_non_null_sensitive_ref(
                        base_conn_id,
                        default_database,
                        default_schema,
                        g_expr,
                        &scope,
                        all_physical_tables,
                        "GROUP BY",
                        clearance_for_db,
                    )?;
                }
            }
            if let Some(ref order_by) = query.order_by {
                if let sqlparser::ast::OrderByKind::Expressions(order_exprs) = &order_by.kind {
                    for oe in order_exprs {
                        self.check_non_null_sensitive_ref(
                            base_conn_id,
                            default_database,
                            default_schema,
                            &oe.expr,
                            &scope,
                            all_physical_tables,
                            "ORDER BY",
                            clearance_for_db,
                        )?;
                    }
                }
            }
        }

        // Inspect projection items
        let has_wildcard = select
            .projection
            .iter()
            .any(|item| matches!(item, SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _)));

        if !has_wildcard {
            // Exact 1-to-1 positional mapping from `select.projection[idx]` -> `QueryResult.columns[idx]`!
            let mut positional = Vec::with_capacity(select.projection.len());
            for item in &select.projection {
                match item {
                    SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => {
                        let planned = self.plan_projection_expr(
                            base_conn_id,
                            default_database,
                            default_schema,
                            expr,
                            &scope,
                            all_physical_tables,
                            touched_restricted_table,
                            clearance_for_db,
                        )?;
                        positional.push(planned);
                    }
                    SelectItem::ExprWithAliases { .. } => {
                        if touched_restricted_table.is_some() {
                            return self.handle_unresolved_query(
                                base_conn_id,
                                default_database,
                                touched_restricted_table,
                            );
                        }
                        positional.push(PlannedProjectionCol::ByColumnName);
                    }
                    SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _) => unreachable!(),
                }
            }
            return Ok(SqlMaskingPlan {
                hmac_key: self.hmac_key,
                mode: PlanMode::Positional {
                    items: positional,
                    fallback_tables: all_physical_tables.to_vec(),
                    conn_id: base_conn_id.to_string(),
                    default_db: default_database.to_string(),
                    default_schema: default_schema.map(str::to_string),
                    engine: self.clone(),
                    default_clearance: clearance_for_db(default_database),
                },
            });
        }

        // Wildcard projection (`SELECT * FROM users` or `SELECT u.*, expr AS alias FROM users u`)
        // Ensure no `EXCLUDE` / `REPLACE` / `RENAME` wildcard modifiers evade column matching on restricted tables!
        for item in &select.projection {
            match item {
                SelectItem::Wildcard(opts) | SelectItem::QualifiedWildcard(_, opts) => {
                    if wildcard_opts_modify_columns(opts) && touched_restricted_table.is_some() {
                        return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted_table);
                    }
                }
                SelectItem::ExprWithAlias { expr, alias } => {
                    let planned = self.plan_projection_expr(
                        base_conn_id,
                        default_database,
                        default_schema,
                        expr,
                        &scope,
                        all_physical_tables,
                        touched_restricted_table,
                        clearance_for_db,
                    )?;
                    if matches!(
                        planned,
                        PlannedProjectionCol::Mask { .. } | PlannedProjectionCol::DowngradeFullMask { .. }
                    ) {
                        scope.aliased_overrides.insert(alias.value.to_ascii_lowercase(), planned);
                    }
                }
                SelectItem::UnnamedExpr(expr) => {
                    let planned = self.plan_projection_expr(
                        base_conn_id,
                        default_database,
                        default_schema,
                        expr,
                        &scope,
                        all_physical_tables,
                        touched_restricted_table,
                        clearance_for_db,
                    )?;
                    // Unnamed sensitive expression mixed with `*` cannot be pinned by position or alias -> fail closed!
                    if matches!(
                        planned,
                        PlannedProjectionCol::Mask { .. } | PlannedProjectionCol::DowngradeFullMask { .. }
                    ) {
                        return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted_table);
                    }
                }
                SelectItem::ExprWithAliases { .. } => {
                    if touched_restricted_table.is_some() {
                        return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted_table);
                    }
                }
            }
        }

        // If any wildcard comes from a derived subquery/CTE whose inner columns renamed a sensitive column
        // (e.g. `WITH c AS (SELECT phone AS x FROM users) SELECT * FROM c`), `scope.derived_wildcard_overrides`
        // carries `"x" -> PlannedProjectionCol::Mask` so `SELECT * FROM c` STILL masks `x`!
        let mut alias_overrides = scope.derived_wildcard_overrides;
        for (k, v) in scope.aliased_overrides {
            alias_overrides.insert(k, v);
        }
        // If any derived subquery in `FROM` was marked unresolvable while touching a restricted table -> handle unresolved!
        if scope.has_unresolved_derived && touched_restricted_table.is_some() {
            return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted_table);
        }

        Ok(self.build_wildcard_table_plan_with_overrides(
            base_conn_id,
            all_physical_tables.to_vec(),
            alias_overrides,
            clearance_for_db,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_projection_expr<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        expr: &Expr,
        scope: &QueryScope,
        all_physical_tables: &[TableLoc],
        touched_restricted_table: Option<&(TableLoc, SensitivityLevel, SensitivityLevel)>,
        clearance_for_db: &F,
    ) -> Result<PlannedProjectionCol, String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        // 1. Direct column reference (`phone` or `u.phone` or `db.users.phone`)
        if let Some(col_ref) = as_direct_column_ref(expr) {
            // Check derived/CTE alias mapping first (`cte.x` -> `PlannedProjectionCol`)
            if let Some(mapped) = scope.lookup_derived_col(&col_ref) {
                return Ok(mapped);
            }
            // Beware whole-row record projection in PostgreSQL (`SELECT u FROM users u` where `u` is a table alias!)
            if col_ref.qualifier.is_none() {
                if let Some(whole_tbl) = scope.lookup_table_alias(&col_ref.column) {
                    let clr = clearance_for_db(&whole_tbl.database);
                    if let Some(req) = self.table_restricted_level(
                        base_conn_id,
                        &whole_tbl.database,
                        whole_tbl.schema.as_deref(),
                        &whole_tbl.table,
                        clr,
                    ) {
                        return Ok(PlannedProjectionCol::DowngradeFullMask { level: req });
                    }
                }
            }
            if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                base_conn_id,
                default_database,
                default_schema,
                &col_ref,
                scope,
                all_physical_tables,
            ) {
                let clr = clearance_for_db(&db_used);
                if clr.allows_plaintext(rule.sensitivity_level) {
                    return Ok(PlannedProjectionCol::PlaintextAudited { level: rule.sensitivity_level });
                }
                return Ok(PlannedProjectionCol::Mask { level: rule.sensitivity_level, algorithm: rule.algorithm });
            }
            return Ok(PlannedProjectionCol::ByColumnName);
        }

        // 2. Non-trivial expression (`SUBSTR(phone, 4)`, `CONCAT(phone, '')`, `row_to_json(u)`, scalar subquery, etc.)
        if expr_contains_subquery(expr) {
            let mut sub_vis = TableAndIdentVisitor::default();
            let _ = expr.visit(&mut sub_vis);
            let sub_tables = sub_vis.resolved_physical_tables(default_database, default_schema);
            for st in &sub_tables {
                let clr = clearance_for_db(&st.database);
                if let Some(req) =
                    self.table_restricted_level(base_conn_id, &st.database, st.schema.as_deref(), &st.table, clr)
                {
                    return match self.policy.unresolved_query_mode {
                        UnresolvedQueryMode::Reject => Err(format!(
                            "Data masking policy blocked scalar subquery touching sensitive table '{}' (requires {} clearance)",
                            st.table,
                            req.as_str()
                        )),
                        UnresolvedQueryMode::MaskAll => Ok(PlannedProjectionCol::DowngradeFullMask { level: req }),
                    };
                }
            }
            for ident in &sub_vis.all_column_idents {
                let cr = ExprColRef { qualifier: None, column: ident.clone() };
                if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                    base_conn_id,
                    default_database,
                    default_schema,
                    &cr,
                    scope,
                    &sub_tables,
                ) {
                    let clr = clearance_for_db(&db_used);
                    if !clr.allows_plaintext(rule.sensitivity_level) {
                        return Ok(PlannedProjectionCol::DowngradeFullMask { level: rule.sensitivity_level });
                    }
                }
            }
        }

        // Check whole-row wildcard inside function (`to_jsonb(u.*)` / `json_build_array(*)`), EXCEPT safe `COUNT(*)`!
        if expr_has_non_count_wildcard(expr) {
            if let Some((_, req, _)) = touched_restricted_table {
                return Ok(PlannedProjectionCol::DowngradeFullMask { level: *req });
            }
        }

        let refs = extract_expr_column_refs(expr);
        let mut max_masked_level: Option<SensitivityLevel> = None;
        let mut max_plaintext_level: Option<SensitivityLevel> = None;

        for col_ref in refs {
            // Whole-row alias inside expression (`row_to_json(u)`, `u::text`)
            if col_ref.qualifier.is_none() {
                if let Some(whole_tbl) = scope.lookup_table_alias(&col_ref.column) {
                    let clr = clearance_for_db(&whole_tbl.database);
                    if let Some(req) = self.table_restricted_level(
                        base_conn_id,
                        &whole_tbl.database,
                        whole_tbl.schema.as_deref(),
                        &whole_tbl.table,
                        clr,
                    ) {
                        max_masked_level = Some(max_masked_level.map_or(req, |cur| cur.max(req)));
                        continue;
                    }
                }
            }
            if let Some(mapped) = scope.lookup_derived_col(&col_ref) {
                match mapped {
                    PlannedProjectionCol::Mask { level, .. } | PlannedProjectionCol::DowngradeFullMask { level } => {
                        max_masked_level = Some(max_masked_level.map_or(level, |cur| cur.max(level)));
                    }
                    PlannedProjectionCol::PlaintextAudited { level } => {
                        max_plaintext_level = Some(max_plaintext_level.map_or(level, |cur| cur.max(level)));
                    }
                    PlannedProjectionCol::ByColumnName => {}
                }
                continue;
            }
            if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                base_conn_id,
                default_database,
                default_schema,
                &col_ref,
                scope,
                all_physical_tables,
            ) {
                let clr = clearance_for_db(&db_used);
                if clr.allows_plaintext(rule.sensitivity_level) {
                    max_plaintext_level =
                        Some(max_plaintext_level.map_or(rule.sensitivity_level, |cur| cur.max(rule.sensitivity_level)));
                } else {
                    max_masked_level =
                        Some(max_masked_level.map_or(rule.sensitivity_level, |cur| cur.max(rule.sensitivity_level)));
                }
            }
        }

        if let Some(level) = max_masked_level {
            // Expression wrapping a sensitive column (`SUBSTR(phone, 4)`, `HEX(id_card)`, `phone || ''`)
            // is ALWAYS downgraded to full redaction `[MASKED]` so partial slicing cannot leak digits!
            return Ok(PlannedProjectionCol::DowngradeFullMask { level });
        }
        if let Some(level) = max_plaintext_level {
            return Ok(PlannedProjectionCol::PlaintextAudited { level });
        }
        Ok(PlannedProjectionCol::ByColumnName)
    }

    fn extract_derived_scope(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        subquery: &Query,
        outer_ctes: &HashMap<String, DerivedScope>,
    ) -> Option<DerivedScope> {
        let SetExpr::Select(select) = subquery.body.as_ref() else {
            return None;
        };
        let mut inner_scope = QueryScope::default();
        for twj in &select.from {
            if !register_table_with_joins(twj, default_database, default_schema, outer_ctes, &mut inner_scope) {
                return None;
            }
        }
        if inner_scope.has_unresolved_derived {
            return None;
        }
        let inner_tables = inner_scope.all_tables();
        let mut cols = HashMap::new();
        let mut has_wildcard = false;
        for item in &select.projection {
            match item {
                SelectItem::UnnamedExpr(expr) => {
                    let out_name = match as_direct_column_ref(expr) {
                        Some(cr) => cr.column,
                        None => return None,
                    };
                    let planned = self
                        .plan_projection_expr(
                            base_conn_id,
                            default_database,
                            default_schema,
                            expr,
                            &inner_scope,
                            &inner_tables,
                            None,
                            &|_| SensitivityLevel::L1,
                        )
                        .ok()?;
                    cols.insert(out_name.to_ascii_lowercase(), planned);
                }
                SelectItem::ExprWithAlias { expr, alias } => {
                    let planned = self
                        .plan_projection_expr(
                            base_conn_id,
                            default_database,
                            default_schema,
                            expr,
                            &inner_scope,
                            &inner_tables,
                            None,
                            &|_| SensitivityLevel::L1,
                        )
                        .ok()?;
                    cols.insert(alias.value.to_ascii_lowercase(), planned);
                }
                SelectItem::Wildcard(opts) | SelectItem::QualifiedWildcard(_, opts) => {
                    if wildcard_opts_modify_columns(opts) {
                        return None;
                    }
                    has_wildcard = true;
                }
                SelectItem::ExprWithAliases { .. } => return None,
            }
        }
        for (k, v) in inner_scope.derived_wildcard_overrides {
            cols.entry(k).or_insert(v);
        }
        Some(DerivedScope { columns: cols, underlying_tables: inner_tables, has_wildcard })
    }

    #[allow(clippy::too_many_arguments)]
    fn check_predicate_expr<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        expr: &Expr,
        scope: &QueryScope,
        all_physical_tables: &[TableLoc],
        clearance_for_db: &F,
    ) -> Result<(), String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        match expr {
            Expr::Nested(inner) => self.check_predicate_expr(
                base_conn_id,
                default_database,
                default_schema,
                inner,
                scope,
                all_physical_tables,
                clearance_for_db,
            ),
            Expr::BinaryOp { left, op, right }
                if matches!(op, sqlparser::ast::BinaryOperator::And | sqlparser::ast::BinaryOperator::Or) =>
            {
                self.check_predicate_expr(
                    base_conn_id,
                    default_database,
                    default_schema,
                    left,
                    scope,
                    all_physical_tables,
                    clearance_for_db,
                )?;
                self.check_predicate_expr(
                    base_conn_id,
                    default_database,
                    default_schema,
                    right,
                    scope,
                    all_physical_tables,
                    clearance_for_db,
                )
            }
            // Allow pure `col IS NULL` / `col IS NOT NULL` checks (does not binary-search sensitive values)
            Expr::IsNull(inner) | Expr::IsNotNull(inner) if as_direct_column_ref(inner).is_some() => Ok(()),
            other => self.check_non_null_sensitive_ref(
                base_conn_id,
                default_database,
                default_schema,
                other,
                scope,
                all_physical_tables,
                "WHERE/HAVING/JOIN",
                clearance_for_db,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_non_null_sensitive_ref<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        expr: &Expr,
        scope: &QueryScope,
        all_physical_tables: &[TableLoc],
        clause_label: &str,
        clearance_for_db: &F,
    ) -> Result<(), String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        for col_ref in extract_expr_column_refs(expr) {
            if let Some(mapped) = scope.lookup_derived_col(&col_ref) {
                if let PlannedProjectionCol::Mask { level, .. } | PlannedProjectionCol::DowngradeFullMask { level } =
                    mapped
                {
                    let clr = clearance_for_db(default_database);
                    if !clr.allows_plaintext(level) {
                        return Err(format!(
                            "Data masking protection: {clause_label} condition on sensitive column '{}' is blocked to prevent blind inference (requires {} plaintext clearance, current {})",
                            col_ref.column,
                            level.as_str(),
                            clr.as_str()
                        ));
                    }
                }
            }
            if let Some((rule, db_used)) = self.resolve_col_ref_in_scope(
                base_conn_id,
                default_database,
                default_schema,
                &col_ref,
                scope,
                all_physical_tables,
            ) {
                let clr = clearance_for_db(&db_used);
                if !clr.allows_plaintext(rule.sensitivity_level) {
                    return Err(format!(
                        "Data masking protection: {clause_label} condition on sensitive column '{}' is blocked to prevent blind inference (requires {} plaintext clearance, current {})",
                        col_ref.column,
                        rule.sensitivity_level.as_str(),
                        clr.as_str()
                    ));
                }
            }
        }
        Ok(())
    }

    fn resolve_col_ref_in_scope(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        col_ref: &ExprColRef,
        scope: &QueryScope,
        fallback_tables: &[TableLoc],
    ) -> Option<(ResolvedColumnRule, String)> {
        if let Some(ref qual) = col_ref.qualifier {
            if let Some(tbl) = scope.lookup_table_alias(qual) {
                if let Some(rule) = self.match_column(
                    base_conn_id,
                    &tbl.database,
                    tbl.schema.as_deref(),
                    Some(&tbl.table),
                    &col_ref.column,
                ) {
                    return Some((rule, tbl.database.clone()));
                }
                return None;
            }
            // Explicit `db.table.col` qualifier
            if let Some((db_part, tbl_part)) = qual.split_once('.') {
                if let Some(rule) =
                    self.match_column(base_conn_id, db_part, default_schema, Some(tbl_part), &col_ref.column)
                {
                    return Some((rule, db_part.to_string()));
                }
            }
        }

        // Check across all tables in scope (or fallback physical tables), taking the strictest match!
        let candidate_tables: Vec<&TableLoc> = if !scope.tables_in_order.is_empty() {
            scope.tables_in_order.iter().collect()
        } else {
            fallback_tables.iter().collect()
        };

        let mut best: Option<(ResolvedColumnRule, String)> = None;
        for tbl in candidate_tables {
            if let Some(rule) =
                self.match_column(base_conn_id, &tbl.database, tbl.schema.as_deref(), Some(&tbl.table), &col_ref.column)
            {
                best = Some(match best {
                    None => (rule, tbl.database.clone()),
                    Some((prev_rule, prev_db)) => {
                        let merged = prev_rule.strict_merge(rule);
                        let db_chosen = if rule.sensitivity_level > prev_rule.sensitivity_level {
                            tbl.database.clone()
                        } else {
                            prev_db
                        };
                        (merged, db_chosen)
                    }
                });
            }
        }
        if best.is_some() {
            return best;
        }

        // Finally check table-wildcard rules (`table_name == "*"`)
        self.match_column(base_conn_id, default_database, default_schema, None, &col_ref.column)
            .map(|r| (r, default_database.to_string()))
    }

    fn handle_unresolved_query(
        &self,
        _base_conn_id: &str,
        _default_database: &str,
        touched_restricted_table: Option<&(TableLoc, SensitivityLevel, SensitivityLevel)>,
    ) -> Result<SqlMaskingPlan, String> {
        let (tbl_name, req_lvl, cur_clr) = touched_restricted_table
            .map(|(t, req, clr)| (t.table.as_str(), *req, *clr))
            .unwrap_or(("*", SensitivityLevel::L4, SensitivityLevel::L1));

        match self.policy.unresolved_query_mode {
            UnresolvedQueryMode::Reject => Err(format!(
                "Data masking policy blocked unresolved complex query referencing sensitive table '{tbl_name}': simplify SELECT projection to explicit columns or request {} plaintext clearance (current {})",
                req_lvl.as_str(),
                cur_clr.as_str()
            )),
            UnresolvedQueryMode::MaskAll => Ok(SqlMaskingPlan {
                hmac_key: self.hmac_key,
                mode: PlanMode::MaskAllColumns { level: req_lvl },
            }),
        }
    }

    fn plan_unparsed_sql<F>(
        &self,
        base_conn_id: &str,
        default_database: &str,
        default_schema: Option<&str>,
        sql: &str,
        classified: ClassifiedOperation,
        clearance_for_db: &F,
    ) -> Result<SqlMaskingPlan, String>
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        let lex_tables = extract_lexical_tables(sql, default_database, default_schema);
        let mut touched_restricted: Option<(TableLoc, SensitivityLevel, SensitivityLevel)> = None;
        for tbl in &lex_tables {
            let clr = clearance_for_db(&tbl.database);
            if let Some(req) =
                self.table_restricted_level(base_conn_id, &tbl.database, tbl.schema.as_deref(), &tbl.table, clr)
            {
                if touched_restricted.as_ref().is_none_or(|(_, prev, _)| req > *prev) {
                    touched_restricted = Some((tbl.clone(), req, clr));
                }
            }
        }

        // Opaque procedural calls (`CALL`, `DO`, `EXEC`) or unparseable writes on databases with active
        // sensitive rules MUST fail closed so stored procedures cannot launder sensitive rows!
        if classified.perm != OperationPerm::Query {
            if let Some((tbl, req, clr)) = touched_restricted {
                return Err(format!(
                    "Data masking protection: {} statement touching sensitive table '{}' requires {} plaintext clearance (current {})",
                    classified.statement_type,
                    tbl.table,
                    req.as_str(),
                    clr.as_str()
                ));
            }
            let def_clr = clearance_for_db(default_database);
            if matches!(classified.statement_type, "CALL" | "DO" | "EXEC" | "EXECUTE" | "SUBMIT") {
                if let Some(req) = self.database_restricted_level(base_conn_id, default_database, def_clr) {
                    return Err(format!(
                        "Data masking protection: procedural {} execution is blocked on databases with active sensitive rules (requires {} plaintext clearance, current {})",
                        classified.statement_type,
                        req.as_str(),
                        def_clr.as_str()
                    ));
                }
            }
            // Unparseable write containing `SELECT` on a database with active wildcard rules -> fail closed!
            let stripped_upper = strip_sql_comments_and_literals(sql).to_ascii_uppercase();
            if stripped_upper.contains("SELECT") {
                if let Some(req) = self.database_restricted_level(base_conn_id, default_database, def_clr) {
                    return Err(format!(
                        "Data masking protection: unparsed write query containing SELECT is blocked when sensitive rules apply (requires {} clearance, current {})",
                        req.as_str(),
                        def_clr.as_str()
                    ));
                }
            }
            return Ok(self.build_wildcard_table_plan(base_conn_id, lex_tables, clearance_for_db));
        }

        // Unparseable read query touching a table-specific restricted table
        if touched_restricted.is_some() {
            return self.handle_unresolved_query(base_conn_id, default_database, touched_restricted.as_ref());
        }

        Ok(self.build_wildcard_table_plan(base_conn_id, lex_tables, clearance_for_db))
    }

    fn build_wildcard_table_plan<F>(
        &self,
        base_conn_id: &str,
        tables: Vec<TableLoc>,
        clearance_for_db: &F,
    ) -> SqlMaskingPlan
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        self.build_wildcard_table_plan_with_overrides(base_conn_id, tables, HashMap::new(), clearance_for_db)
    }

    fn build_wildcard_table_plan_with_overrides<F>(
        &self,
        base_conn_id: &str,
        tables: Vec<TableLoc>,
        alias_overrides: HashMap<String, PlannedProjectionCol>,
        clearance_for_db: &F,
    ) -> SqlMaskingPlan
    where
        F: Fn(&str) -> SensitivityLevel,
    {
        let mut table_clearances = Vec::with_capacity(tables.len());
        for t in tables {
            let clr = clearance_for_db(&t.database);
            table_clearances.push((t, clr));
        }
        SqlMaskingPlan {
            hmac_key: self.hmac_key,
            mode: PlanMode::ByResultColumnNames {
                conn_id: base_conn_id.to_string(),
                tables: table_clearances,
                alias_overrides,
                engine: self.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaskingOutcomeSummary {
    pub masked_count: usize,
    pub max_masked_level: Option<SensitivityLevel>,
    pub plaintext_count: usize,
    pub max_plaintext_level: Option<SensitivityLevel>,
}

impl MaskingOutcomeSummary {
    pub fn record_masked(&mut self, level: SensitivityLevel) {
        self.masked_count += 1;
        self.max_masked_level = Some(self.max_masked_level.map_or(level, |cur| cur.max(level)));
    }

    pub fn record_plaintext(&mut self, level: SensitivityLevel) {
        self.plaintext_count += 1;
        self.max_plaintext_level = Some(self.max_plaintext_level.map_or(level, |cur| cur.max(level)));
    }

    pub fn merge(&mut self, other: &Self) {
        self.masked_count += other.masked_count;
        if let Some(lvl) = other.max_masked_level {
            self.max_masked_level = Some(self.max_masked_level.map_or(lvl, |cur| cur.max(lvl)));
        }
        self.plaintext_count += other.plaintext_count;
        if let Some(lvl) = other.max_plaintext_level {
            self.max_plaintext_level = Some(self.max_plaintext_level.map_or(lvl, |cur| cur.max(lvl)));
        }
    }

    /// Canonical tamper-evident tag recorded in `audit_events.masking_tag`.
    /// Prioritizes recording plaintext views (`plaintext:N:L4`) when any sensitive column was
    /// viewed unmasked, and appends `,masked:M:L4` if mixed in the same query!
    pub fn to_audit_tag(&self) -> Option<String> {
        match ((self.plaintext_count, self.max_plaintext_level), (self.masked_count, self.max_masked_level)) {
            ((p, Some(pl)), (m, Some(ml))) if p > 0 && m > 0 => {
                Some(format!("plaintext:{p}:{},masked:{m}:{}", pl.as_str(), ml.as_str()))
            }
            ((p, Some(pl)), _) if p > 0 => Some(format!("plaintext:{p}:{}", pl.as_str())),
            (_, (m, Some(ml))) if m > 0 => Some(format!("masked:{m}:{}", ml.as_str())),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
enum PlannedProjectionCol {
    ByColumnName,
    Mask { level: SensitivityLevel, algorithm: MaskingAlgorithm },
    DowngradeFullMask { level: SensitivityLevel },
    PlaintextAudited { level: SensitivityLevel },
}

#[derive(Debug, Clone)]
enum PlanMode {
    Passthrough,
    MaskAllColumns {
        level: SensitivityLevel,
    },
    Positional {
        items: Vec<PlannedProjectionCol>,
        fallback_tables: Vec<TableLoc>,
        conn_id: String,
        default_db: String,
        default_schema: Option<String>,
        engine: CompiledMaskingEngine,
        default_clearance: SensitivityLevel,
    },
    ByResultColumnNames {
        conn_id: String,
        tables: Vec<(TableLoc, SensitivityLevel)>,
        alias_overrides: HashMap<String, PlannedProjectionCol>,
        engine: CompiledMaskingEngine,
    },
}

#[derive(Debug, Clone)]
pub struct SqlMaskingPlan {
    hmac_key: [u8; 32],
    mode: PlanMode,
}

impl SqlMaskingPlan {
    pub fn passthrough() -> Self {
        Self { hmac_key: [0u8; 32], mode: PlanMode::Passthrough }
    }

    pub fn is_passthrough(&self) -> bool {
        matches!(self.mode, PlanMode::Passthrough)
    }

    pub fn merge_sequential(self, next: Self) -> Self {
        if matches!(next.mode, PlanMode::Passthrough) {
            self
        } else {
            next
        }
    }

    pub fn resolve_for_columns(&self, default_database: &str, columns: &[String]) -> ResolvedRowMasker {
        match &self.mode {
            PlanMode::Passthrough => ResolvedRowMasker::passthrough(),
            PlanMode::MaskAllColumns { level } => {
                let mut summary = MaskingOutcomeSummary::default();
                let mut actions = Vec::with_capacity(columns.len());
                for (index, name) in columns.iter().enumerate() {
                    summary.record_masked(*level);
                    actions.push(ColumnMaskAction::DowngradeFullMask { index, name: name.clone(), level: *level });
                }
                ResolvedRowMasker { hmac_key: self.hmac_key, actions, strip_raw_body: true, summary }
            }
            PlanMode::Positional {
                items,
                fallback_tables,
                conn_id,
                default_db,
                default_schema,
                engine,
                default_clearance,
            } => {
                let db_to_use = if default_db.is_empty() { default_database } else { default_db.as_str() };
                let mut actions = Vec::with_capacity(columns.len());
                let mut summary = MaskingOutcomeSummary::default();

                for (index, col_name) in columns.iter().enumerate() {
                    // DBX hidden primary-key rewrites may append trailing columns beyond user SELECT items;
                    // fallback to name matching across `fallback_tables` for any extra columns!
                    match items.get(index) {
                        Some(PlannedProjectionCol::Mask { level, algorithm }) => {
                            summary.record_masked(*level);
                            actions.push(ColumnMaskAction::Mask {
                                index,
                                name: col_name.clone(),
                                level: *level,
                                algorithm: *algorithm,
                            });
                        }
                        Some(PlannedProjectionCol::DowngradeFullMask { level }) => {
                            summary.record_masked(*level);
                            actions.push(ColumnMaskAction::DowngradeFullMask {
                                index,
                                name: col_name.clone(),
                                level: *level,
                            });
                        }
                        Some(PlannedProjectionCol::PlaintextAudited { level }) => {
                            summary.record_plaintext(*level);
                            actions.push(ColumnMaskAction::Pass);
                        }
                        Some(PlannedProjectionCol::ByColumnName) | None => {
                            let resolved = match_name_across_tables(
                                engine,
                                conn_id,
                                db_to_use,
                                default_schema.as_deref(),
                                fallback_tables,
                                col_name,
                            );
                            match resolved {
                                Some(rule) if default_clearance.allows_plaintext(rule.sensitivity_level) => {
                                    summary.record_plaintext(rule.sensitivity_level);
                                    actions.push(ColumnMaskAction::Pass);
                                }
                                Some(rule) => {
                                    summary.record_masked(rule.sensitivity_level);
                                    actions.push(ColumnMaskAction::Mask {
                                        index,
                                        name: col_name.clone(),
                                        level: rule.sensitivity_level,
                                        algorithm: rule.algorithm,
                                    });
                                }
                                None => actions.push(ColumnMaskAction::Pass),
                            }
                        }
                    }
                }
                let strip_raw_body = engine.database_restricted_level(conn_id, db_to_use, *default_clearance).is_some();
                ResolvedRowMasker { hmac_key: self.hmac_key, actions, strip_raw_body, summary }
            }
            PlanMode::ByResultColumnNames { conn_id, tables, alias_overrides, engine } => {
                let mut actions = Vec::with_capacity(columns.len());
                let mut summary = MaskingOutcomeSummary::default();
                let mut strip_raw_body = false;

                for (index, col_name) in columns.iter().enumerate() {
                    if let Some(ov) = alias_overrides.get(&col_name.to_ascii_lowercase()) {
                        match ov {
                            PlannedProjectionCol::Mask { level, algorithm } => {
                                let effective_clr = tables.first().map(|(_, c)| *c).unwrap_or(SensitivityLevel::L1);
                                if effective_clr.allows_plaintext(*level) {
                                    summary.record_plaintext(*level);
                                    actions.push(ColumnMaskAction::Pass);
                                } else {
                                    summary.record_masked(*level);
                                    strip_raw_body = true;
                                    actions.push(ColumnMaskAction::Mask {
                                        index,
                                        name: col_name.clone(),
                                        level: *level,
                                        algorithm: *algorithm,
                                    });
                                }
                                continue;
                            }
                            PlannedProjectionCol::DowngradeFullMask { level } => {
                                let effective_clr = tables.first().map(|(_, c)| *c).unwrap_or(SensitivityLevel::L1);
                                if effective_clr.allows_plaintext(*level) {
                                    summary.record_plaintext(*level);
                                    actions.push(ColumnMaskAction::Pass);
                                } else {
                                    summary.record_masked(*level);
                                    strip_raw_body = true;
                                    actions.push(ColumnMaskAction::DowngradeFullMask {
                                        index,
                                        name: col_name.clone(),
                                        level: *level,
                                    });
                                }
                                continue;
                            }
                            PlannedProjectionCol::PlaintextAudited { level } => {
                                summary.record_plaintext(*level);
                                actions.push(ColumnMaskAction::Pass);
                                continue;
                            }
                            PlannedProjectionCol::ByColumnName => {}
                        }
                    }

                    // Match across all referenced tables + wildcard rules
                    let mut strictest_masked: Option<ResolvedColumnRule> = None;
                    let mut max_plaintext: Option<SensitivityLevel> = None;

                    if tables.is_empty() {
                        if let Some(rule) = engine.match_column(conn_id, default_database, None, None, col_name) {
                            strictest_masked = Some(rule);
                        }
                    } else {
                        for (tbl, clr) in tables {
                            if engine.database_restricted_level(conn_id, &tbl.database, *clr).is_some() {
                                strip_raw_body = true;
                            }
                            if let Some(rule) = engine.match_column(
                                conn_id,
                                &tbl.database,
                                tbl.schema.as_deref(),
                                Some(&tbl.table),
                                col_name,
                            ) {
                                if clr.allows_plaintext(rule.sensitivity_level) {
                                    max_plaintext = Some(
                                        max_plaintext
                                            .map_or(rule.sensitivity_level, |cur| cur.max(rule.sensitivity_level)),
                                    );
                                } else {
                                    strictest_masked = Some(match strictest_masked {
                                        None => rule,
                                        Some(prev) => prev.strict_merge(rule),
                                    });
                                }
                            }
                        }
                    }

                    if let Some(rule) = strictest_masked {
                        summary.record_masked(rule.sensitivity_level);
                        strip_raw_body = true;
                        actions.push(ColumnMaskAction::Mask {
                            index,
                            name: col_name.clone(),
                            level: rule.sensitivity_level,
                            algorithm: rule.algorithm,
                        });
                    } else if let Some(lvl) = max_plaintext {
                        summary.record_plaintext(lvl);
                        actions.push(ColumnMaskAction::Pass);
                    } else {
                        actions.push(ColumnMaskAction::Pass);
                    }
                }

                ResolvedRowMasker { hmac_key: self.hmac_key, actions, strip_raw_body, summary }
            }
        }
    }

    /// Apply this plan to a `QueryResult` in place, returning `(summary, stripped_lob_value_refs)`.
    pub fn apply_to_query_result(
        &self,
        default_database: &str,
        result: &mut QueryResult,
    ) -> (MaskingOutcomeSummary, Vec<String>) {
        if self.is_passthrough() {
            return (MaskingOutcomeSummary::default(), Vec::new());
        }
        let masker = self.resolve_for_columns(default_database, &result.columns);
        let stripped_refs = masker.apply_to_query_result(result);
        (masker.summary, stripped_refs)
    }
}

#[derive(Debug, Clone)]
enum ColumnMaskAction {
    Pass,
    Mask { index: usize, name: String, level: SensitivityLevel, algorithm: MaskingAlgorithm },
    DowngradeFullMask { index: usize, name: String, level: SensitivityLevel },
}

#[derive(Debug, Clone)]
pub struct ResolvedRowMasker {
    hmac_key: [u8; 32],
    actions: Vec<ColumnMaskAction>,
    strip_raw_body: bool,
    pub summary: MaskingOutcomeSummary,
}

impl ResolvedRowMasker {
    pub fn passthrough() -> Self {
        Self {
            hmac_key: [0u8; 32],
            actions: Vec::new(),
            strip_raw_body: false,
            summary: MaskingOutcomeSummary::default(),
        }
    }

    pub fn has_masked_columns(&self) -> bool {
        self.actions.iter().any(|a| !matches!(a, ColumnMaskAction::Pass))
    }

    pub fn masked_column_metas(&self) -> Vec<MaskedColumnMeta> {
        let mut out = Vec::new();
        for action in &self.actions {
            match action {
                ColumnMaskAction::Pass => {}
                ColumnMaskAction::Mask { index, name, level, algorithm } => out.push(MaskedColumnMeta {
                    index: *index,
                    name: name.clone(),
                    sensitivity_level: level.as_str().to_string(),
                    algorithm: algorithm.as_str().to_string(),
                }),
                ColumnMaskAction::DowngradeFullMask { index, name, level } => out.push(MaskedColumnMeta {
                    index: *index,
                    name: name.clone(),
                    sensitivity_level: level.as_str().to_string(),
                    algorithm: "expr_masked".to_string(),
                }),
            }
        }
        out
    }

    pub fn mask_row_in_place(&self, row: &mut [Value]) {
        if !self.has_masked_columns() {
            return;
        }
        for action in &self.actions {
            match action {
                ColumnMaskAction::Pass => {}
                ColumnMaskAction::Mask { index, algorithm, .. } => {
                    if let Some(cell) = row.get_mut(*index) {
                        if !cell.is_null() {
                            *cell = match algorithm {
                                MaskingAlgorithm::Redact => Value::String("[REDACTED]".to_string()),
                                MaskingAlgorithm::Partial => {
                                    Value::String(apply_partial_mask(&scalar_value_to_string(cell)))
                                }
                                MaskingAlgorithm::Hmac => {
                                    let raw = scalar_value_to_string(cell);
                                    Value::String(compute_hmac_hex(&self.hmac_key, &raw))
                                }
                            };
                        }
                    }
                }
                ColumnMaskAction::DowngradeFullMask { index, .. } => {
                    if let Some(cell) = row.get_mut(*index) {
                        if !cell.is_null() {
                            *cell = Value::String("[MASKED]".to_string());
                        }
                    }
                }
            }
        }
    }

    /// Mask all rows, strip `raw_key_cells`, strip `deferred_large_value_cells` on masked columns
    /// (returning stripped `value_ref`s so `request_large_value` can block direct handle reads!),
    /// strip `elasticsearch_raw_body`, and attach `masked_columns` metadata for the UI DataGrid.
    pub fn apply_to_query_result(&self, result: &mut QueryResult) -> Vec<String> {
        if self.strip_raw_body {
            result.elasticsearch_raw_body = None;
        }
        let metas = self.masked_column_metas();
        if metas.is_empty() {
            return Vec::new();
        }
        let masked_indices: HashSet<usize> = metas.iter().map(|m| m.index).collect();
        for row in &mut result.rows {
            self.mask_row_in_place(row);
        }

        // Prevent inline editing / primary-key locator / raw BLOB hex leakage
        result.raw_key_cells.clear();
        result.raw_blob_cells = None;

        // Strip deferred LOB cells for masked columns and collect their value_refs
        let mut stripped_refs = Vec::new();
        result.deferred_large_value_cells.retain(|cell| {
            if masked_indices.contains(&cell.column_index) {
                if let Some(ref vref) = cell.value_ref {
                    stripped_refs.push(vref.clone());
                }
                // Ensure the preview cell itself is overwritten with deterministic redaction
                if let Some(row) = result.rows.get_mut(cell.row_index) {
                    if let Some(val) = row.get_mut(cell.column_index) {
                        *val = Value::String("[REDACTED]".to_string());
                    }
                }
                false
            } else {
                true
            }
        });

        result.set_masked_columns(metas);
        stripped_refs
    }
}

fn match_name_across_tables(
    engine: &CompiledMaskingEngine,
    conn_id: &str,
    default_db: &str,
    default_schema: Option<&str>,
    tables: &[TableLoc],
    col_name: &str,
) -> Option<ResolvedColumnRule> {
    let mut best: Option<ResolvedColumnRule> = None;
    for tbl in tables {
        if let Some(rule) =
            engine.match_column(conn_id, &tbl.database, tbl.schema.as_deref(), Some(&tbl.table), col_name)
        {
            best = Some(match best {
                None => rule,
                Some(prev) => prev.strict_merge(rule),
            });
        }
    }
    if best.is_some() {
        return best;
    }
    engine.match_column(conn_id, default_db, default_schema, None, col_name)
}

fn compute_hmac_hex(hmac_key: &[u8; 32], raw: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(hmac_key).expect("HMAC accepts 32-byte key");
    mac.update(raw.as_bytes());
    let digest = mac.finalize().into_bytes();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(17);
    out.push_str("hmac_");
    for &b in &digest[..6] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn scalar_value_to_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

/// Format-aware partial masking for phones, emails, national IDs, bank cards, names, and tokens.
pub fn apply_partial_mask(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // 1. Email (`alice@example.com` -> `a***@example.com`)
    if let Some((local, domain)) = trimmed.split_once('@') {
        if !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') {
            let mut local_chars = local.chars();
            let first = local_chars.next().unwrap_or('*');
            if local.chars().count() <= 1 {
                return format!("*@{domain}");
            }
            return format!("{first}***@{domain}");
        }
    }

    // 2. Mainland / international phone (`13812345678` -> `138****5678`, `+86-13812345678` -> `+86-138****5678`)
    let digits_only: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits_only.len() == 11
        && digits_only.starts_with('1')
        && trimmed.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' '))
    {
        return format!("{}****{}", &digits_only[..3], &digits_only[7..]);
    }
    if digits_only.len() == 13 && digits_only.starts_with("861") && trimmed.starts_with("+86") {
        let sep = if trimmed.contains('-') { "-" } else { "" };
        return format!("+86{sep}{}****{}", &digits_only[2..5], &digits_only[9..]);
    }

    // 3. Long ASCII ID / Bank Card (15..=22 ASCII alphanumeric chars -> keep 4 + **** + 4)
    if (15..=22).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        let mid_stars = "*".repeat((trimmed.len() - 8).min(10));
        return format!("{}{mid_stars}{}", &trimmed[..4], &trimmed[trimmed.len() - 4..]);
    }

    // 4. Unicode / CJK character-aware fallback (names, addresses, generic tokens)
    let chars: Vec<char> = trimmed.chars().collect();
    match chars.len() {
        0 => String::new(),
        1 => "*".to_string(),
        2 => format!("{}*", chars[0]),
        3 => format!("{}*{}", chars[0], chars[2]),
        4 => format!("{}**{}", chars[0], chars[3]),
        5..=8 => format!("{}****{}", chars[0], chars[chars.len() - 1]),
        n => {
            let prefix: String = chars[..2].iter().collect();
            let suffix: String = chars[n - 2..].iter().collect();
            format!("{prefix}****{suffix}")
        }
    }
}

pub fn sanitize_sensitive_error_text(err_msg: &str) -> String {
    let step1 = SINGLE_QUOTED_ERR_RE.replace_all(err_msg, "'[REDACTED]'");
    let step2 = COLON_DOUBLE_QUOTED_ERR_RE.replace_all(&step1, ": \"[REDACTED]\"");
    let step3 = EMAIL_RE.replace_all(&step2, "[REDACTED_EMAIL]");
    let step4 = CN_ID_CARD_RE.replace_all(&step3, "[REDACTED_ID]");
    let step5 = CN_PHONE_RE.replace_all(&step4, "[REDACTED_PHONE]");
    LONG_DIGITS_RE.replace_all(&step5, "[REDACTED_NUM]").into_owned()
}

// --- SQL AST Helpers ---

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TableLoc {
    database: String,
    schema: Option<String>,
    table: String,
}

#[derive(Debug, Clone)]
struct ExprColRef {
    qualifier: Option<String>,
    column: String,
}

#[derive(Debug, Clone)]
struct DerivedScope {
    columns: HashMap<String, PlannedProjectionCol>,
    underlying_tables: Vec<TableLoc>,
    has_wildcard: bool,
}

#[derive(Debug, Clone, Default)]
struct QueryScope {
    alias_to_table: HashMap<String, TableLoc>,
    alias_to_derived: HashMap<String, DerivedScope>,
    tables_in_order: Vec<TableLoc>,
    derived_wildcard_overrides: HashMap<String, PlannedProjectionCol>,
    aliased_overrides: HashMap<String, PlannedProjectionCol>,
    join_on_exprs: Vec<Expr>,
    has_unresolved_derived: bool,
}

impl QueryScope {
    fn from_table_locs(locs: &[TableLoc]) -> Self {
        let mut s = Self::default();
        for loc in locs {
            s.alias_to_table.insert(loc.table.to_ascii_lowercase(), loc.clone());
            s.tables_in_order.push(loc.clone());
        }
        s
    }

    fn lookup_table_alias(&self, alias: &str) -> Option<&TableLoc> {
        self.alias_to_table.get(&alias.to_ascii_lowercase())
    }

    fn lookup_derived_col(&self, col_ref: &ExprColRef) -> Option<PlannedProjectionCol> {
        if let Some(ref q) = col_ref.qualifier {
            if let Some(derived) = self.alias_to_derived.get(&q.to_ascii_lowercase()) {
                if let Some(found) = derived.columns.get(&col_ref.column.to_ascii_lowercase()) {
                    return Some(found.clone());
                }
            }
        } else if self.alias_to_derived.len() == 1 && self.alias_to_table.is_empty() {
            let derived = self.alias_to_derived.values().next()?;
            if let Some(found) = derived.columns.get(&col_ref.column.to_ascii_lowercase()) {
                return Some(found.clone());
            }
        }
        None
    }

    fn all_tables(&self) -> Vec<TableLoc> {
        self.tables_in_order.clone()
    }
}

fn select_dialect(db_type: DatabaseType) -> Box<dyn Dialect> {
    match db_type {
        DatabaseType::Mysql | DatabaseType::StarRocks | DatabaseType::Doris => Box::new(MySqlDialect {}),
        DatabaseType::Postgres | DatabaseType::OpenGauss | DatabaseType::Kingbase => Box::new(PostgreSqlDialect {}),
        DatabaseType::Sqlite => Box::new(SQLiteDialect {}),
        DatabaseType::SqlServer => Box::new(MsSqlDialect {}),
        DatabaseType::Oracle | DatabaseType::OceanbaseOracle => Box::new(OracleDialect {}),
        DatabaseType::ClickHouse => Box::new(ClickHouseDialect {}),
        DatabaseType::DuckDb => Box::new(DuckDbDialect {}),
        _ => Box::new(GenericDialect {}),
    }
}

fn parse_sql_with_fallback(sql: &str, db_type: DatabaseType) -> Option<Vec<Statement>> {
    let primary = select_dialect(db_type);
    if !tokens_within_safety_budget(primary.as_ref(), sql) {
        return None;
    }
    if let Ok(stmts) = Parser::parse_sql(primary.as_ref(), sql) {
        return Some(stmts);
    }
    let generic = GenericDialect {};
    if !tokens_within_safety_budget(&generic, sql) {
        return None;
    }
    Parser::parse_sql(&generic, sql).ok()
}

fn tokens_within_safety_budget(dialect: &dyn Dialect, sql: &str) -> bool {
    let Ok(tokens) = Tokenizer::new(dialect, sql).tokenize() else {
        return false;
    };
    if tokens.len() > MAX_AST_TOKENS {
        return false;
    }
    let mut depth = 0usize;
    for tok in &tokens {
        match tok {
            Token::LParen => {
                depth += 1;
                if depth > MAX_AST_PAREN_DEPTH {
                    return false;
                }
            }
            Token::RParen => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

#[derive(Default)]
struct TableAndIdentVisitor {
    cte_names_lower: HashSet<String>,
    raw_table_names: Vec<ObjectName>,
    all_column_idents: Vec<String>,
    has_nested_dml: bool,
    query_count: usize,
    has_any_query: bool,
}

impl TableAndIdentVisitor {
    fn resolved_physical_tables(&self, default_database: &str, default_schema: Option<&str>) -> Vec<TableLoc> {
        let mut out = Vec::new();
        for name in &self.raw_table_names {
            let parts: Vec<String> = name.0.iter().filter_map(|p| p.as_ident().map(|i| i.value.clone())).collect();
            if parts.len() == 1 && self.cte_names_lower.contains(&parts[0].to_ascii_lowercase()) {
                continue;
            }
            let loc = parts_to_table_loc(&parts, default_database, default_schema);
            if !loc.table.is_empty() && !out.contains(&loc) {
                out.push(loc);
            }
        }
        out
    }
}

impl Visitor for TableAndIdentVisitor {
    type Break = ();

    fn pre_visit_statement(&mut self, stmt: &Statement) -> ControlFlow<Self::Break> {
        match stmt {
            Statement::Insert(_) | Statement::Update(_) | Statement::Delete(_) | Statement::Merge { .. } => {
                if self.query_count > 0 {
                    self.has_nested_dml = true;
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        self.raw_table_names.push(relation.clone());
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.query_count += 1;
        self.has_any_query = true;
        if let Some(ref with) = query.with {
            for cte in &with.cte_tables {
                self.cte_names_lower.insert(cte.alias.name.value.to_ascii_lowercase());
            }
        }
        if let SetExpr::Table(tbl) = query.body.as_ref() {
            if let Some(ref tname) = tbl.table_name {
                self.raw_table_names.push(ObjectName::from(vec![Ident::new(tname.clone())]));
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, .. } = factor {
            self.raw_table_names.push(name.clone());
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Identifier(ident) => {
                self.all_column_idents.push(ident.value.clone());
            }
            Expr::CompoundIdentifier(parts) => {
                if let Some(last) = parts.last() {
                    self.all_column_idents.push(last.value.clone());
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

fn object_name_to_table_loc(name: &ObjectName, default_database: &str, default_schema: Option<&str>) -> TableLoc {
    let parts: Vec<String> = name.0.iter().filter_map(|p| p.as_ident().map(|i| i.value.clone())).collect();
    parts_to_table_loc(&parts, default_database, default_schema)
}

fn parts_to_table_loc(parts: &[String], default_database: &str, default_schema: Option<&str>) -> TableLoc {
    match parts {
        [table] => TableLoc {
            database: default_database.to_string(),
            schema: default_schema.map(str::to_string),
            table: table.clone(),
        },
        [first, table] => {
            // In PostgreSQL (`default_schema` is Some, e.g. "public"), `schema.table` qualifies schema within
            // `default_database`. In MySQL/StarRocks (`default_schema` is None), `db.table` qualifies database!
            if default_schema.is_some() {
                TableLoc { database: default_database.to_string(), schema: Some(first.clone()), table: table.clone() }
            } else {
                TableLoc { database: first.clone(), schema: None, table: table.clone() }
            }
        }
        [db, schema, table] | [.., db, schema, table] => {
            TableLoc { database: db.clone(), schema: Some(schema.clone()), table: table.clone() }
        }
        [] => TableLoc {
            database: default_database.to_string(),
            schema: default_schema.map(str::to_string),
            table: String::new(),
        },
    }
}

fn register_table_with_joins(
    twj: &TableWithJoins,
    default_database: &str,
    default_schema: Option<&str>,
    cte_map: &HashMap<String, DerivedScope>,
    scope: &mut QueryScope,
) -> bool {
    if !register_table_factor(&twj.relation, default_database, default_schema, cte_map, scope) {
        return false;
    }
    for join in &twj.joins {
        if !register_table_factor(&join.relation, default_database, default_schema, cte_map, scope) {
            return false;
        }
        match &join.join_operator {
            sqlparser::ast::JoinOperator::Join(constraint)
            | sqlparser::ast::JoinOperator::Inner(constraint)
            | sqlparser::ast::JoinOperator::Left(constraint)
            | sqlparser::ast::JoinOperator::LeftOuter(constraint)
            | sqlparser::ast::JoinOperator::Right(constraint)
            | sqlparser::ast::JoinOperator::RightOuter(constraint)
            | sqlparser::ast::JoinOperator::FullOuter(constraint)
            | sqlparser::ast::JoinOperator::Semi(constraint)
            | sqlparser::ast::JoinOperator::LeftSemi(constraint)
            | sqlparser::ast::JoinOperator::RightSemi(constraint)
            | sqlparser::ast::JoinOperator::Anti(constraint)
            | sqlparser::ast::JoinOperator::LeftAnti(constraint)
            | sqlparser::ast::JoinOperator::RightAnti(constraint) => {
                if let sqlparser::ast::JoinConstraint::On(expr) = constraint {
                    scope.join_on_exprs.push(expr.clone());
                }
            }
            _ => {}
        }
    }
    true
}

fn register_update_from_tables(
    update_from: &sqlparser::ast::UpdateTableFromKind,
    default_database: &str,
    default_schema: Option<&str>,
    cte_map: &HashMap<String, DerivedScope>,
    scope: &mut QueryScope,
) {
    let tables = match update_from {
        sqlparser::ast::UpdateTableFromKind::BeforeSet(list) | sqlparser::ast::UpdateTableFromKind::AfterSet(list) => {
            list
        }
    };
    for twj in tables {
        let _ = register_table_with_joins(twj, default_database, default_schema, cte_map, scope);
    }
}

fn register_table_factor(
    factor: &TableFactor,
    default_database: &str,
    default_schema: Option<&str>,
    cte_map: &HashMap<String, DerivedScope>,
    scope: &mut QueryScope,
) -> bool {
    match factor {
        TableFactor::Table { name, alias, args, .. } => {
            if args.is_some() {
                // Table-valued function (`unnest(...)`, `pg_read_file(...)`, etc.)
                return false;
            }
            let parts: Vec<String> = name.0.iter().filter_map(|p| p.as_ident().map(|i| i.value.clone())).collect();
            if parts.len() == 1 {
                let key = parts[0].to_ascii_lowercase();
                if let Some(cte_derived) = cte_map.get(&key) {
                    let alias_key = alias.as_ref().map(|a| a.name.value.to_ascii_lowercase()).unwrap_or(key);
                    for (col_k, col_v) in &cte_derived.columns {
                        scope.derived_wildcard_overrides.insert(col_k.clone(), col_v.clone());
                    }
                    for ut in &cte_derived.underlying_tables {
                        if !scope.tables_in_order.contains(ut) {
                            scope.tables_in_order.push(ut.clone());
                        }
                        if cte_derived.has_wildcard {
                            scope.alias_to_table.entry(alias_key.clone()).or_insert_with(|| ut.clone());
                        }
                    }
                    scope.alias_to_derived.insert(alias_key, cte_derived.clone());
                    return true;
                }
            }
            let loc = parts_to_table_loc(&parts, default_database, default_schema);
            scope.alias_to_table.insert(loc.table.to_ascii_lowercase(), loc.clone());
            if let Some(ref al) = alias {
                scope.alias_to_table.insert(al.name.value.to_ascii_lowercase(), loc.clone());
            }
            if !scope.tables_in_order.contains(&loc) {
                scope.tables_in_order.push(loc);
            }
            true
        }
        TableFactor::NestedJoin { table_with_joins, .. } => {
            register_table_with_joins(table_with_joins, default_database, default_schema, cte_map, scope)
        }
        TableFactor::Derived { subquery, alias, .. } => {
            // Inspect inner derived subquery (`FROM (SELECT id, phone AS p FROM users) sub`)
            let SetExpr::Select(inner_sel) = subquery.body.as_ref() else {
                scope.has_unresolved_derived = true;
                return false;
            };
            let mut sub_scope = QueryScope::default();
            for twj in &inner_sel.from {
                if !register_table_with_joins(twj, default_database, default_schema, cte_map, &mut sub_scope) {
                    scope.has_unresolved_derived = true;
                    return false;
                }
            }
            for ut in &sub_scope.tables_in_order {
                if !scope.tables_in_order.contains(ut) {
                    scope.tables_in_order.push(ut.clone());
                }
            }
            // Only simple `SELECT *` or single-ident/aliased derived subqueries are resolved inline;
            // complex derived subqueries mark `has_unresolved_derived = true`.
            let mut derived_cols = HashMap::new();
            let mut has_wildcard = false;
            for item in &inner_sel.projection {
                match item {
                    SelectItem::Wildcard(opts) | SelectItem::QualifiedWildcard(_, opts) => {
                        if wildcard_opts_modify_columns(opts) {
                            scope.has_unresolved_derived = true;
                            return false;
                        }
                        has_wildcard = true;
                    }
                    SelectItem::UnnamedExpr(expr) => {
                        if as_direct_column_ref(expr).is_none() {
                            scope.has_unresolved_derived = true;
                            return false;
                        }
                    }
                    SelectItem::ExprWithAlias { expr, alias: col_alias } => {
                        // Record alias -> source column name mapping if needed; if complex expr inside derived
                        // table touches restricted table, mark unresolved so outer query cannot launder via alias!
                        if as_direct_column_ref(expr).is_none() && !extract_expr_column_refs(expr).is_empty() {
                            scope.has_unresolved_derived = true;
                            return false;
                        }
                        if let Some(src_cr) = as_direct_column_ref(expr) {
                            // Map `sub.col_alias` by resolving `src_cr` on `sub_scope` later:
                            // if `col_alias != src_cr.column`, mark unresolved if restricted table is involved unless CTE was used.
                            if !col_alias.value.eq_ignore_ascii_case(&src_cr.column) {
                                scope.has_unresolved_derived = true;
                                return false;
                            }
                        }
                        derived_cols.insert(col_alias.value.to_ascii_lowercase(), PlannedProjectionCol::ByColumnName);
                    }
                    SelectItem::ExprWithAliases { .. } => {
                        scope.has_unresolved_derived = true;
                        return false;
                    }
                }
            }
            if let Some(ref al) = alias {
                let al_lower = al.name.value.to_ascii_lowercase();
                if has_wildcard && sub_scope.tables_in_order.len() == 1 {
                    scope.alias_to_table.insert(al_lower.clone(), sub_scope.tables_in_order[0].clone());
                }
                scope.alias_to_derived.insert(
                    al_lower,
                    DerivedScope { columns: derived_cols, underlying_tables: sub_scope.tables_in_order, has_wildcard },
                );
            }
            true
        }
        _ => false,
    }
}

fn as_direct_column_ref(expr: &Expr) -> Option<ExprColRef> {
    match expr {
        Expr::Nested(inner) => as_direct_column_ref(inner),
        Expr::Identifier(ident) => Some(ExprColRef { qualifier: None, column: ident.value.clone() }),
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [col] => Some(ExprColRef { qualifier: None, column: col.value.clone() }),
            [qual, col] => Some(ExprColRef { qualifier: Some(qual.value.clone()), column: col.value.clone() }),
            [db, tbl, col] | [.., db, tbl, col] => {
                Some(ExprColRef { qualifier: Some(format!("{}.{}", db.value, tbl.value)), column: col.value.clone() })
            }
            [] => None,
        },
        _ => None,
    }
}

fn extract_expr_column_refs(expr: &Expr) -> Vec<ExprColRef> {
    #[derive(Default)]
    struct ColRefVisitor {
        refs: Vec<ExprColRef>,
    }
    impl Visitor for ColRefVisitor {
        type Break = ();
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<Self::Break> {
            match e {
                Expr::CompoundIdentifier(parts) => {
                    if let Some(cr) = as_direct_column_ref(&Expr::CompoundIdentifier(parts.clone())) {
                        self.refs.push(cr);
                    }
                }
                Expr::Identifier(ident) => {
                    self.refs.push(ExprColRef { qualifier: None, column: ident.value.clone() });
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    let mut vis = ColRefVisitor::default();
    let _ = expr.visit(&mut vis);
    vis.refs
}

fn expr_contains_subquery(expr: &Expr) -> bool {
    struct SubqVisitor {
        found: bool,
    }
    impl Visitor for SubqVisitor {
        type Break = ();
        fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<Self::Break> {
            self.found = true;
            ControlFlow::Break(())
        }
    }
    let mut v = SubqVisitor { found: false };
    let _ = expr.visit(&mut v);
    v.found
}

fn query_contains_subquery_select(query: &Query) -> bool {
    struct InnerQueryVisitor {
        seen_root: bool,
        found_inner: bool,
    }
    impl Visitor for InnerQueryVisitor {
        type Break = ();
        fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<Self::Break> {
            if !self.seen_root {
                self.seen_root = true;
                ControlFlow::Continue(())
            } else {
                self.found_inner = true;
                ControlFlow::Break(())
            }
        }
    }
    let mut v = InnerQueryVisitor { seen_root: false, found_inner: false };
    let _ = query.visit(&mut v);
    v.found_inner
}

fn query_has_select_into(query: &Query) -> bool {
    struct SelectIntoVisitor {
        found: bool,
    }
    impl Visitor for SelectIntoVisitor {
        type Break = ();
        fn pre_visit_select(&mut self, sel: &Select) -> ControlFlow<Self::Break> {
            if sel.into.is_some() {
                self.found = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }
    }
    let mut v = SelectIntoVisitor { found: false };
    let _ = query.visit(&mut v);
    v.found
}

fn expr_has_non_count_wildcard(expr: &Expr) -> bool {
    struct WildcardExprVisitor {
        found: bool,
    }
    impl Visitor for WildcardExprVisitor {
        type Break = ();
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<Self::Break> {
            match e {
                Expr::Function(func) => {
                    let is_count = func
                        .name
                        .0
                        .last()
                        .and_then(|p| p.as_ident())
                        .is_some_and(|i| i.value.eq_ignore_ascii_case("count"));
                    if !is_count {
                        if let FunctionArguments::List(ref list) = func.args {
                            for arg in &list.args {
                                let has_wc = matches!(
                                    arg,
                                    FunctionArg::Unnamed(
                                        FunctionArgExpr::Wildcard
                                            | FunctionArgExpr::QualifiedWildcard(_)
                                            | FunctionArgExpr::WildcardWithOptions(_)
                                    )
                                );
                                if has_wc {
                                    self.found = true;
                                    return ControlFlow::Break(());
                                }
                            }
                        }
                    }
                }
                Expr::Wildcard(_) | Expr::QualifiedWildcard(_, _) => {
                    self.found = true;
                    return ControlFlow::Break(());
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    let mut v = WildcardExprVisitor { found: false };
    let _ = expr.visit(&mut v);
    v.found
}

fn wildcard_opts_modify_columns(opts: &WildcardAdditionalOptions) -> bool {
    opts.opt_ilike.is_some()
        || opts.opt_exclude.is_some()
        || opts.opt_except.is_some()
        || opts.opt_replace.is_some()
        || opts.opt_rename.is_some()
}

fn extract_lexical_tables(sql: &str, default_database: &str, default_schema: Option<&str>) -> Vec<TableLoc> {
    let stripped = strip_sql_comments_and_literals(sql);
    let mut out = Vec::new();
    let unquote = |s: &str| -> String { s.trim_matches(|c| matches!(c, '`' | '"' | '[' | ']')).trim().to_string() };
    for cap in LEXICAL_TABLE_AFTER_KW_RE.captures_iter(&stripped) {
        let Some(raw_target) = cap.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let parts: Vec<String> = raw_target.split('.').map(unquote).filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        let loc = parts_to_table_loc(&parts, default_database, default_schema);
        if !loc.table.is_empty() && !out.contains(&loc) {
            out.push(loc);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::team::classifier::classify_sql;

    fn sample_rule(
        conn: &str,
        db: &str,
        table: &str,
        cols: &str,
        level: SensitivityLevel,
        alg: MaskingAlgorithm,
    ) -> DataMaskingRule {
        DataMaskingRule {
            id: format!("{conn}-{db}-{table}-{cols}"),
            tenant_id: "default".to_string(),
            name: cols.to_string(),
            connection_id: conn.to_string(),
            database_pattern: db.to_string(),
            schema_pattern: "*".to_string(),
            table_pattern: table.to_string(),
            column_patterns: cols.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            target_user_ids: Vec::new(),
            sensitivity_level: level,
            algorithm: alg,
            enabled: true,
            created_by: "admin".to_string(),
            created_at: 1,
            updated_at: 1,
        }
    }

    fn make_qr(columns: &[&str], rows: Vec<Vec<Value>>) -> QueryResult {
        QueryResult {
            deferred_large_value_cells: Vec::new(),
            columns: columns.iter().map(|s| (*s).to_string()).collect(),
            column_types: Vec::new(),
            column_sortables: Vec::new(),
            spatial_columns: Vec::new(),
            spatial_values: Vec::new(),
            rows,
            raw_key_cells: vec![dbx_types::types::OriginalKeyCell {
                row_index: 0,
                column_index: 0,
                value: serde_json::json!(1),
            }],
            raw_blob_cells: None,
            affected_rows: 0,
            execution_time_ms: 1,
            server_execute_time_us: None,
            query_timings_ms: None,
            truncated: false,
            session_id: None,
            has_more: false,
            elasticsearch_raw_body: Some("{\"hits\":[]}".to_string()),
            messages: Vec::new(),
        }
    }

    #[test]
    fn partial_mask_and_hmac_cover_common_pii_formats() {
        assert_eq!(apply_partial_mask("13812345678"), "138****5678");
        assert_eq!(apply_partial_mask("+86-13900157723"), "+86-139****7723");
        assert_eq!(apply_partial_mask("alice@company.com"), "a***@company.com");
        assert_eq!(apply_partial_mask("110101199003071234"), "1101**********1234");
        assert_eq!(apply_partial_mask("张三"), "张*");
        assert_eq!(apply_partial_mask("张小三"), "张*三");

        let engine = CompiledMaskingEngine::new(TeamMaskingPolicy::default(), &[], [7u8; 32], 1);
        let h1 = engine.compute_hmac_pseudonym("13812345678");
        let h2 = engine.compute_hmac_pseudonym("13812345678");
        let h3 = engine.compute_hmac_pseudonym("13900001111");
        assert!(h1.starts_with("hmac_") && h1.len() == 17);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn blocks_alias_bypass_expression_slicing_and_write_laundering() {
        let rules = vec![
            sample_rule("prod", "crm", "users", "phone, mobile", SensitivityLevel::L3, MaskingAlgorithm::Partial),
            sample_rule("prod", "crm", "users", "id_card", SensitivityLevel::L4, MaskingAlgorithm::Redact),
        ];
        let engine = CompiledMaskingEngine::new(TeamMaskingPolicy::default(), &rules, [9u8; 32], 1);

        // 1. Alias `SELECT phone AS x, SUBSTR(phone, 4, 4) AS mid, id_card FROM users` at L1 clearance:
        //    - `x` is partially masked
        //    - `mid` (function expression on sensitive col) is downgraded to `[MASKED]`
        //    - `id_card` is `[REDACTED]`
        //    - `raw_key_cells` and `elasticsearch_raw_body` are stripped!
        let sql = "SELECT id, phone AS x, SUBSTR(phone, 4, 4) AS mid, id_card FROM users";
        let plan = engine
            .analyze_and_plan_sql(
                "prod",
                "crm",
                None,
                DatabaseType::Mysql,
                sql,
                classify_sql(sql, DatabaseType::Mysql),
                "user",
                |_| SensitivityLevel::L1,
            )
            .expect("explicit select should succeed with masking plan");
        let mut qr = make_qr(
            &["id", "x", "mid", "id_card"],
            vec![vec![
                serde_json::json!(1),
                serde_json::json!("13812345678"),
                serde_json::json!("1234"),
                serde_json::json!("110101199001011234"),
            ]],
        );
        let (summary, _) = plan.apply_to_query_result("crm", &mut qr);
        assert_eq!(qr.rows[0][0], serde_json::json!(1));
        assert_eq!(qr.rows[0][1], serde_json::json!("138****5678"));
        assert_eq!(qr.rows[0][2], serde_json::json!("[MASKED]"));
        assert_eq!(qr.rows[0][3], serde_json::json!("[REDACTED]"));
        assert!(qr.raw_key_cells.is_empty());
        assert!(qr.elasticsearch_raw_body.is_none());
        assert_eq!(qr.masked_columns().len(), 3);
        assert_eq!(summary.to_audit_tag().as_deref(), Some("masked:3:L4"));

        // 2. Member with L3 clearance sees `phone` in plaintext (and audited!) while L4 `id_card` stays masked!
        let plan_l3 = engine
            .analyze_and_plan_sql(
                "prod",
                "crm",
                None,
                DatabaseType::Mysql,
                "SELECT phone, id_card FROM users",
                classify_sql("SELECT phone, id_card FROM users", DatabaseType::Mysql),
                "user",
                |_| SensitivityLevel::L3,
            )
            .unwrap();
        let mut qr_l3 = make_qr(
            &["phone", "id_card"],
            vec![vec![serde_json::json!("13812345678"), serde_json::json!("110101199001011234")]],
        );
        let (sum_l3, _) = plan_l3.apply_to_query_result("crm", &mut qr_l3);
        assert_eq!(qr_l3.rows[0][0], serde_json::json!("13812345678"));
        assert_eq!(qr_l3.rows[0][1], serde_json::json!("[REDACTED]"));
        assert_eq!(sum_l3.to_audit_tag().as_deref(), Some("plaintext:1:L3,masked:1:L4"));

        // 3. Write-path plaintext laundering MUST be rejected!
        for laundering_sql in [
            "INSERT INTO my_tmp(note) SELECT phone FROM users",
            "CREATE TABLE t_leak AS SELECT * FROM users",
            "UPDATE users SET nickname = phone WHERE id = 1",
            "SELECT phone INTO leak_tbl FROM users",
            "ALTER TABLE users RENAME COLUMN phone TO public_note",
        ] {
            let res = engine.analyze_and_plan_sql(
                "prod",
                "crm",
                None,
                DatabaseType::Mysql,
                laundering_sql,
                classify_sql(laundering_sql, DatabaseType::Mysql),
                "user",
                |_| SensitivityLevel::L1,
            );
            assert!(res.is_err(), "Expected laundering SQL to be blocked: {laundering_sql}");
        }

        // Ordinary non-laundering writes (`INSERT VALUES`, `UPDATE nickname = 'Bob' WHERE id = 1`) still work!
        for safe_write in [
            "INSERT INTO users(id, nickname, phone) VALUES (2, 'Alice', '13900001111')",
            "UPDATE users SET nickname = 'Bob' WHERE id = 1",
            "DELETE FROM users WHERE id = 2",
        ] {
            let res = engine.analyze_and_plan_sql(
                "prod",
                "crm",
                None,
                DatabaseType::Mysql,
                safe_write,
                classify_sql(safe_write, DatabaseType::Mysql),
                "user",
                |_| SensitivityLevel::L1,
            );
            assert!(res.is_ok(), "Expected safe write SQL to pass: {safe_write} -> {res:?}");
        }

        // 4. Blind-inference `WHERE phone LIKE '1381%'` is blocked while `WHERE phone IS NOT NULL` is allowed!
        let blind_where = "SELECT id FROM users WHERE phone LIKE '1381%'";
        assert!(engine
            .analyze_and_plan_sql(
                "prod",
                "crm",
                None,
                DatabaseType::Mysql,
                blind_where,
                classify_sql(blind_where, DatabaseType::Mysql),
                "user",
                |_| SensitivityLevel::L1,
            )
            .is_err());
        let null_check = "SELECT id FROM users WHERE phone IS NOT NULL";
        assert!(engine
            .analyze_and_plan_sql(
                "prod",
                "crm",
                None,
                DatabaseType::Mysql,
                null_check,
                classify_sql(null_check, DatabaseType::Mysql),
                "user",
                |_| SensitivityLevel::L1,
            )
            .is_ok());

        // 5. Unresolved UNION touching sensitive table is rejected in Reject mode!
        let union_sql = "SELECT phone FROM users UNION SELECT 'x'";
        assert!(engine
            .analyze_and_plan_sql(
                "prod",
                "crm",
                None,
                DatabaseType::Mysql,
                union_sql,
                classify_sql(union_sql, DatabaseType::Mysql),
                "user",
                |_| SensitivityLevel::L1,
            )
            .is_err());
    }

    #[test]
    fn error_sanitization_redacts_quoted_literals_and_pii() {
        let out = sanitize_sensitive_error_text(
            "Duplicate entry '13812345678' for key 'idx_phone'; invalid input: \"110101199003071234\"",
        );
        assert!(!out.contains("13812345678"));
        assert!(!out.contains("110101199003071234"));
        assert!(out.contains("[REDACTED]"));
    }
}
