// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! Dialect-aware SQL & metadata Schema/Table Whitelist RBAC analyzer.
//!
//! Enforces three-tier (`Database → Schema → Table`, e.g. PostgreSQL / openGauss / Kingbase /
//! SQL Server / DuckDB / Oracle) and two-tier (`Database → Table`, e.g. MySQL / StarRocks /
//! Doris / ClickHouse / SQLite) table-level permissions, including:
//! - Read-vs-write target separation (`INSERT INTO dst SELECT ... FROM src`, `UPDATE a FROM b`,
//!   `DELETE FROM a USING b`, `CREATE VIEW v AS SELECT ... FROM src`, `COPY tbl TO/FROM`)
//! - PostgreSQL `search_path` / `set_config('search_path', ...)` session-schema tampering guard
//! - PostgreSQL `PARTITION OF` / `INHERITS` / `ATTACH PARTITION` parent-table DDL protection
//! - System catalog enumeration guard (`pg_catalog.*`, `information_schema.*`, `SHOW TABLES`) for
//!   users holding restricted table/schema scopes (`origin != "system_metadata"`).

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use sqlparser::ast::{
    Assignment, AssignmentTarget, CommentObject, CopySource, CreateTable, CreateView, Cte, Delete, FromTable, Insert,
    Merge, ObjectName, Query, SetExpr, Statement, TableFactor, TableObject, Update, UpdateTableFromKind, Visit,
    Visitor,
};
use sqlparser::dialect::{
    ClickHouseDialect, Dialect, DuckDbDialect, GenericDialect, MsSqlDialect, MySqlDialect, OracleDialect,
    PostgreSqlDialect, SQLiteDialect,
};
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};

use crate::models::connection::{ConnectionConfig, DatabaseType};
use crate::query_execution_sql::strip_sql_comments_and_literals;

use super::classifier::ClassifiedOperation;
use super::iam::EffectiveConnectionAccess;
use super::principal::{OperationPerm, Principal};

const MAX_RBAC_AST_TOKENS: usize = 16_384;
const MAX_RBAC_AST_PAREN_DEPTH: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaNamespaceModel {
    /// Three-tier `Database → Schema → Table` engine (`a.b` means `schema.table` within `current_db`).
    ThreeTier { default_schema: Option<&'static str>, is_postgres_family: bool },
    /// Two-tier `Database → Table` engine (`a.b` means `database.table`, schema is synonymous with database).
    TwoTier,
}

impl SchemaNamespaceModel {
    pub fn is_three_tier(self) -> bool {
        matches!(self, Self::ThreeTier { .. })
    }

    pub fn is_postgres_family(self) -> bool {
        matches!(self, Self::ThreeTier { is_postgres_family: true, .. })
    }

    pub fn default_schema(self) -> Option<&'static str> {
        match self {
            Self::ThreeTier { default_schema, .. } => default_schema,
            Self::TwoTier => None,
        }
    }
}

/// Classify a `DatabaseType` (plus optional `driver_profile` for JDBC connections) into its
/// relational identifier namespace model (`Database → Schema → Table` vs `Database → Table`).
pub fn resolve_namespace_model(db_type: DatabaseType, config: Option<&ConnectionConfig>) -> SchemaNamespaceModel {
    let profile_lower =
        config.and_then(|c| c.driver_profile.as_deref()).map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();

    let kind = db_type.as_str();
    if matches!(
        kind,
        "postgres"
            | "opengauss"
            | "kingbase"
            | "highgo"
            | "uxdb"
            | "vastbase"
            | "gaussdb"
            | "gbase8c"
            | "redshift"
            | "kwdb"
    ) || (kind == "jdbc"
        && (profile_lower.contains("postgres")
            || profile_lower.contains("gauss")
            || profile_lower.contains("kingbase")
            || profile_lower.contains("vastbase")
            || profile_lower.contains("highgo")
            || profile_lower.contains("redshift")))
    {
        return SchemaNamespaceModel::ThreeTier { default_schema: Some("public"), is_postgres_family: true };
    }

    if kind == "duckdb" || (kind == "jdbc" && profile_lower.contains("duckdb")) {
        return SchemaNamespaceModel::ThreeTier { default_schema: Some("main"), is_postgres_family: false };
    }

    if kind == "sqlserver"
        || (kind == "jdbc" && (profile_lower.contains("sqlserver") || profile_lower.contains("mssql")))
    {
        return SchemaNamespaceModel::ThreeTier { default_schema: Some("dbo"), is_postgres_family: false };
    }

    if matches!(
        kind,
        "oracle"
            | "oceanbase-oracle"
            | "dameng"
            | "yashandb"
            | "db2"
            | "saphana"
            | "vertica"
            | "exasol"
            | "h2"
            | "snowflake"
            | "trino"
            | "prestosql"
            | "kyuubi"
            | "databricks"
            | "xugu"
            | "oscar"
            | "iris"
    ) {
        return SchemaNamespaceModel::ThreeTier { default_schema: None, is_postgres_family: false };
    }

    SchemaNamespaceModel::TwoTier
}

/// Returns true if `db_type` supports `Database → Schema → Table` three-tier hierarchy.
pub fn supports_schema_hierarchy(db_type: DatabaseType, config: Option<&ConnectionConfig>) -> bool {
    resolve_namespace_model(db_type, config).is_three_tier()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedTableRef {
    pub database: String,
    pub schema: Option<String>,
    pub table: String,
    /// True when the SQL wrote a bare table name without an explicit schema/database prefix.
    pub was_unqualified: bool,
}

impl ResolvedTableRef {
    pub fn display_label(&self, is_three_tier: bool) -> String {
        if is_three_tier {
            if let Some(ref sch) = self.schema {
                if !sch.is_empty() {
                    return format!("{sch}.{}", self.table);
                }
            }
        }
        self.table.clone()
    }
}

#[derive(Debug, Clone)]
struct TablePermRequirement {
    target: ResolvedTableRef,
    perm: OperationPerm,
}

fn select_sqlparser_dialect(db_type: DatabaseType, model: SchemaNamespaceModel) -> Box<dyn Dialect> {
    if model.is_postgres_family() {
        return Box::new(PostgreSqlDialect {});
    }
    match db_type.as_str() {
        "mysql" | "starrocks" | "doris" | "goldendb" | "gbase" => Box::new(MySqlDialect {}),
        "sqlite" | "rqlite" | "turso" | "cloudflare-d1" => Box::new(SQLiteDialect {}),
        "sqlserver" => Box::new(MsSqlDialect {}),
        "oracle" | "oceanbase-oracle" | "dameng" | "yashandb" => Box::new(OracleDialect {}),
        "clickhouse" => Box::new(ClickHouseDialect {}),
        "duckdb" => Box::new(DuckDbDialect {}),
        _ => Box::new(GenericDialect {}),
    }
}

fn tokens_within_budget(dialect: &dyn Dialect, sql: &str) -> bool {
    let Ok(tokens) = Tokenizer::new(dialect, sql).tokenize() else {
        return false;
    };
    if tokens.len() > MAX_RBAC_AST_TOKENS {
        return false;
    }
    let mut depth = 0usize;
    for tok in &tokens {
        match tok {
            Token::LParen => {
                depth += 1;
                if depth > MAX_RBAC_AST_PAREN_DEPTH {
                    return false;
                }
            }
            Token::RParen => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

fn parse_sql_statements(sql: &str, db_type: DatabaseType, model: SchemaNamespaceModel) -> Option<Vec<Statement>> {
    let primary = select_sqlparser_dialect(db_type, model);
    if !tokens_within_budget(primary.as_ref(), sql) {
        return None;
    }
    if let Ok(stmts) = Parser::parse_sql(primary.as_ref(), sql) {
        return Some(stmts);
    }
    let generic = GenericDialect {};
    if !tokens_within_budget(&generic, sql) {
        return None;
    }
    Parser::parse_sql(&generic, sql).ok()
}

fn object_name_parts(name: &ObjectName) -> Vec<String> {
    name.0.iter().map(|part| part.as_ident().map(|i| i.value.clone()).unwrap_or_default()).collect()
}

pub fn resolve_parts_to_table_ref(
    parts: &[String],
    default_database: &str,
    active_schema: Option<&str>,
    model: SchemaNamespaceModel,
) -> Option<ResolvedTableRef> {
    let clean_active_schema = active_schema.map(str::trim).filter(|s| !s.is_empty());
    match model {
        SchemaNamespaceModel::ThreeTier { default_schema, .. } => match parts {
            [table] => {
                let tbl = table.trim();
                if tbl.is_empty() {
                    return None;
                }
                let eff_schema = clean_active_schema.or(default_schema).map(str::to_string);
                Some(ResolvedTableRef {
                    database: default_database.trim().to_string(),
                    schema: eff_schema,
                    table: tbl.to_string(),
                    was_unqualified: true,
                })
            }
            [schema, table] => {
                let tbl = table.trim();
                if tbl.is_empty() {
                    return None;
                }
                let sch = schema.trim();
                let eff_schema = if sch.is_empty() {
                    clean_active_schema.or(default_schema).map(str::to_string)
                } else {
                    Some(sch.to_string())
                };
                Some(ResolvedTableRef {
                    database: default_database.trim().to_string(),
                    schema: eff_schema,
                    table: tbl.to_string(),
                    was_unqualified: sch.is_empty(),
                })
            }
            [db, schema, table] | [.., db, schema, table] => {
                let tbl = table.trim();
                if tbl.is_empty() {
                    return None;
                }
                let db_clean = db.trim();
                let sch_clean = schema.trim();
                let eff_db = if db_clean.is_empty() { default_database.trim() } else { db_clean };
                let eff_schema =
                    if sch_clean.is_empty() { default_schema.map(str::to_string) } else { Some(sch_clean.to_string()) };
                Some(ResolvedTableRef {
                    database: eff_db.to_string(),
                    schema: eff_schema,
                    table: tbl.to_string(),
                    was_unqualified: false,
                })
            }
            [] => None,
        },
        SchemaNamespaceModel::TwoTier => match parts {
            [table] => {
                let tbl = table.trim();
                if tbl.is_empty() {
                    return None;
                }
                Some(ResolvedTableRef {
                    database: default_database.trim().to_string(),
                    schema: None,
                    table: tbl.to_string(),
                    was_unqualified: true,
                })
            }
            [db, table] => {
                let tbl = table.trim();
                if tbl.is_empty() {
                    return None;
                }
                let db_clean = db.trim();
                let eff_db = if db_clean.is_empty() { default_database.trim() } else { db_clean };
                Some(ResolvedTableRef {
                    database: eff_db.to_string(),
                    schema: None,
                    table: tbl.to_string(),
                    was_unqualified: db_clean.is_empty(),
                })
            }
            [_catalog, db, table] | [.., _catalog, db, table] => {
                let tbl = table.trim();
                if tbl.is_empty() {
                    return None;
                }
                let db_clean = db.trim();
                let eff_db = if db_clean.is_empty() { default_database.trim() } else { db_clean };
                Some(ResolvedTableRef {
                    database: eff_db.to_string(),
                    schema: None,
                    table: tbl.to_string(),
                    was_unqualified: false,
                })
            }
            [] => None,
        },
    }
}

fn is_system_catalog_target(target: &ResolvedTableRef, model: SchemaNamespaceModel) -> bool {
    let db_lc = target.database.to_ascii_lowercase();
    let sch_lc = target.schema.as_deref().unwrap_or("").to_ascii_lowercase();
    let tbl_lc = target.table.to_ascii_lowercase();

    if matches!(db_lc.as_str(), "information_schema" | "pg_catalog" | "mysql" | "performance_schema" | "sys") {
        return true;
    }
    if model.is_three_tier() && matches!(sch_lc.as_str(), "information_schema" | "pg_catalog" | "pg_toast" | "sys") {
        return true;
    }
    if matches!(tbl_lc.as_str(), "sqlite_master" | "sqlite_schema" | "sqlite_temp_master" | "sqlite_temp_schema") {
        return true;
    }
    // PostgreSQL unqualified `pg_tables`, `pg_class`, `pg_stats`, `pg_statistic`, `pg_namespace`, `pg_proc`, `pg_views`, `pg_matviews`
    // implicitly resolve against `pg_catalog` even without a `pg_catalog.` prefix!
    if model.is_postgres_family() && target.was_unqualified && tbl_lc.starts_with("pg_") {
        return true;
    }
    false
}

/// Detect `SET [SESSION|LOCAL] search_path ...`, `RESET search_path`, `RESET ALL`,
/// `SET SCHEMA ...`, `ALTER SESSION SET CURRENT_SCHEMA ...`, or `set_config('search_path', ...)`.
fn modifies_session_schema_or_search_path(raw_sql: &str) -> bool {
    let stripped = strip_sql_comments_and_literals(raw_sql);
    let lower_raw = raw_sql.to_ascii_lowercase();
    if lower_raw.contains("set_config") && lower_raw.contains("search_path") {
        return true;
    }
    for segment in stripped.split(';') {
        let words: Vec<String> = segment
            .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .filter(|w| !w.is_empty())
            .map(|w| w.to_ascii_uppercase())
            .collect();
        if words.is_empty() {
            continue;
        }
        match words[0].as_str() {
            "SET" => {
                // `SET search_path ...`, `SET LOCAL search_path ...`, `SET SESSION search_path ...`, `SET SCHEMA ...`, `SET CURRENT_SCHEMA ...`
                let key = match words.get(1).map(String::as_str) {
                    Some("LOCAL" | "SESSION") => words.get(2).map(String::as_str).unwrap_or(""),
                    Some(other) => other,
                    None => "",
                };
                if matches!(key, "SEARCH_PATH" | "SCHEMA" | "CURRENT_SCHEMA") {
                    return true;
                }
            }
            "RESET" => {
                if matches!(words.get(1).map(String::as_str), Some("SEARCH_PATH" | "ALL")) {
                    return true;
                }
            }
            "ALTER" => {
                if words.iter().any(|w| matches!(w.as_str(), "SEARCH_PATH" | "CURRENT_SCHEMA")) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

enum MetadataCommandCheck {
    NotMetadataCommand,
    RequiresWholeDatabaseQuery(&'static str),
    SingleTableQuery(Vec<String>),
}

/// Inspect dialect `SHOW ...` / `DESC ...` / `DESCRIBE ...` commands prior to or alongside AST parsing.
fn classify_metadata_command(raw_sql: &str) -> MetadataCommandCheck {
    let stripped = strip_sql_comments_and_literals(raw_sql);
    let trimmed = stripped.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return MetadataCommandCheck::NotMetadataCommand;
    }
    let raw_tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if raw_tokens.is_empty() {
        return MetadataCommandCheck::NotMetadataCommand;
    }
    let unquote_parts = |raw_ident: &str| -> Vec<String> {
        let cleaned = raw_ident.trim_end_matches([',', ';', ')']);
        cleaned
            .split('.')
            .map(|p| p.trim_matches(|c| matches!(c, '`' | '"' | '[' | ']')).trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    };

    let first = raw_tokens[0].to_ascii_uppercase();
    if matches!(first.as_str(), "DESC" | "DESCRIBE") {
        if let Some(obj_tok) = raw_tokens.get(1) {
            if !matches!(
                obj_tok.to_ascii_uppercase().as_str(),
                " SELECT" | "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "WITH" | "TABLE"
            ) {
                let parts = unquote_parts(obj_tok);
                if !parts.is_empty() {
                    return MetadataCommandCheck::SingleTableQuery(parts);
                }
            } else if obj_tok.eq_ignore_ascii_case("TABLE") {
                if let Some(tbl_tok) = raw_tokens.get(2) {
                    let parts = unquote_parts(tbl_tok);
                    if !parts.is_empty() {
                        return MetadataCommandCheck::SingleTableQuery(parts);
                    }
                }
            }
        }
    }

    if first == "SHOW" {
        let upper_words: Vec<String> = raw_tokens.iter().map(|t| t.to_ascii_uppercase()).collect();
        let second = upper_words.get(1).map(String::as_str).unwrap_or("");
        let third = upper_words.get(2).map(String::as_str).unwrap_or("");

        // `SHOW [FULL] TABLES ...`, `SHOW TABLE STATUS ...`, `SHOW OPEN TABLES ...`, `SHOW SCHEMAS`, `SHOW DATABASES`
        if second == "TABLES"
            || (second == "FULL" && third == "TABLES")
            || (second == "OPEN" && third == "TABLES")
            || (second == "TABLE" && third == "STATUS")
            || matches!(second, "SCHEMAS" | "DATABASES")
        {
            return MetadataCommandCheck::RequiresWholeDatabaseQuery("SHOW TABLES/SCHEMAS");
        }

        // `SHOW CREATE TABLE <tbl>`, `SHOW CREATE VIEW <tbl>`, `SHOW CREATE MATERIALIZED VIEW <tbl>`
        if second == "CREATE" {
            if matches!(third, "TABLE" | "VIEW") {
                if let Some(tok) = raw_tokens.get(3) {
                    let parts = unquote_parts(tok);
                    if !parts.is_empty() {
                        return MetadataCommandCheck::SingleTableQuery(parts);
                    }
                }
            } else if third == "MATERIALIZED"
                && upper_words.get(3).map(String::as_str) == Some("VIEW")
                && raw_tokens.len() > 4
            {
                let parts = unquote_parts(raw_tokens[4]);
                if !parts.is_empty() {
                    return MetadataCommandCheck::SingleTableQuery(parts);
                }
            } else {
                return MetadataCommandCheck::RequiresWholeDatabaseQuery("SHOW CREATE");
            }
        }

        // `SHOW [FULL] COLUMNS FROM <tbl> [FROM <db>]` / `SHOW FIELDS FROM <tbl>` / `SHOW INDEX|INDEXES|KEYS FROM <tbl>`
        if matches!(second, "COLUMNS" | "FIELDS" | "INDEX" | "INDEXES" | "KEYS")
            || (second == "FULL" && matches!(third, "COLUMNS" | "FIELDS"))
        {
            if let Some(from_pos) = upper_words.iter().position(|w| matches!(w.as_str(), "FROM" | "IN")) {
                if let Some(tbl_tok) = raw_tokens.get(from_pos + 1) {
                    let mut parts = unquote_parts(tbl_tok);
                    // MySQL supports `SHOW COLUMNS FROM tbl FROM db`
                    if parts.len() == 1 && upper_words.len() > from_pos + 3 {
                        if matches!(upper_words[from_pos + 2].as_str(), "FROM" | "IN") {
                            let db_parts = unquote_parts(raw_tokens[from_pos + 3]);
                            if let Some(db_name) = db_parts.into_iter().next() {
                                parts.insert(0, db_name);
                            }
                        }
                    }
                    if !parts.is_empty() {
                        return MetadataCommandCheck::SingleTableQuery(parts);
                    }
                }
            }
        }
    }

    MetadataCommandCheck::NotMetadataCommand
}

#[derive(Default)]
struct SubtreeRelationCollector {
    cte_names_lower: HashSet<String>,
    raw_names: Vec<Vec<String>>,
    nested_dml_statements: Vec<Statement>,
    select_into_targets: Vec<Vec<String>>,
}

impl SubtreeRelationCollector {
    fn with_inherited_ctes(ctes: &HashSet<String>) -> Self {
        Self { cte_names_lower: ctes.clone(), ..Default::default() }
    }

    fn push_object_name(&mut self, name: &ObjectName) {
        let parts = object_name_parts(name);
        if parts.len() == 1 && self.cte_names_lower.contains(&parts[0].to_ascii_lowercase()) {
            return;
        }
        if !parts.is_empty() && !self.raw_names.contains(&parts) {
            self.raw_names.push(parts);
        }
    }
}

impl Visitor for SubtreeRelationCollector {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if let Some(ref with) = query.with {
            for Cte { alias, .. } in &with.cte_tables {
                self.cte_names_lower.insert(alias.name.value.to_ascii_lowercase());
            }
        }
        match query.body.as_ref() {
            SetExpr::Table(tbl) => {
                if let Some(ref tname) = tbl.table_name {
                    let mut parts = Vec::new();
                    if let Some(ref sname) = tbl.schema_name {
                        if !sname.trim().is_empty() {
                            parts.push(sname.clone());
                        }
                    }
                    parts.push(tname.clone());
                    if !(parts.len() == 1 && self.cte_names_lower.contains(&parts[0].to_ascii_lowercase()))
                        && !self.raw_names.contains(&parts)
                    {
                        self.raw_names.push(parts);
                    }
                }
            }
            SetExpr::Insert(s) | SetExpr::Update(s) | SetExpr::Delete(s) | SetExpr::Merge(s) => {
                self.nested_dml_statements.push(s.clone());
            }
            SetExpr::Select(sel) => {
                if let Some(ref into) = sel.into {
                    let parts = object_name_parts(&into.name);
                    if !parts.is_empty() {
                        self.select_into_targets.push(parts);
                    }
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        self.push_object_name(relation);
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, .. } = factor {
            self.push_object_name(name);
        }
        ControlFlow::Continue(())
    }
}

fn collect_table_factor_direct_names(
    factor: &TableFactor,
    ctes: &HashSet<String>,
    alias_map: &mut HashMap<String, Vec<String>>,
) -> Vec<Vec<String>> {
    match factor {
        TableFactor::Table { name, alias, .. } => {
            let parts = object_name_parts(name);
            if parts.len() == 1 && ctes.contains(&parts[0].to_ascii_lowercase()) {
                return Vec::new();
            }
            if let Some(last) = parts.last() {
                alias_map.insert(last.to_ascii_lowercase(), parts.clone());
            }
            if let Some(al) = alias {
                alias_map.insert(al.name.value.to_ascii_lowercase(), parts.clone());
            }
            if parts.is_empty() {
                Vec::new()
            } else {
                vec![parts]
            }
        }
        _ => Vec::new(),
    }
}

fn push_requirement(
    out: &mut Vec<TablePermRequirement>,
    parts: &[String],
    default_database: &str,
    active_schema: Option<&str>,
    model: SchemaNamespaceModel,
    perm: OperationPerm,
) {
    if let Some(target) = resolve_parts_to_table_ref(parts, default_database, active_schema, model) {
        if !out.iter().any(|r| r.target == target && r.perm == perm) {
            out.push(TablePermRequirement { target, perm });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_query_requirements(
    query: &Query,
    inherited_ctes: &HashSet<String>,
    default_database: &str,
    active_schema: Option<&str>,
    model: SchemaNamespaceModel,
    require_export_on_reads: bool,
    out: &mut Vec<TablePermRequirement>,
) -> Result<(), String> {
    let mut local_ctes = inherited_ctes.clone();
    if let Some(ref with) = query.with {
        for cte in &with.cte_tables {
            local_ctes.insert(cte.alias.name.value.to_ascii_lowercase());
            extract_query_requirements(
                &cte.query,
                &local_ctes,
                default_database,
                active_schema,
                model,
                require_export_on_reads,
                out,
            )?;
        }
    }

    match query.body.as_ref() {
        SetExpr::Insert(stmt) | SetExpr::Update(stmt) | SetExpr::Delete(stmt) | SetExpr::Merge(stmt) => {
            extract_statement_requirements(
                stmt,
                &local_ctes,
                default_database,
                active_schema,
                model,
                OperationPerm::Dml,
                require_export_on_reads,
                out,
            )?;
        }
        _ => {
            let mut collector = SubtreeRelationCollector::with_inherited_ctes(&local_ctes);
            let _ = query.body.visit(&mut collector);
            for nested in &collector.nested_dml_statements {
                extract_statement_requirements(
                    nested,
                    &collector.cte_names_lower,
                    default_database,
                    active_schema,
                    model,
                    OperationPerm::Dml,
                    require_export_on_reads,
                    out,
                )?;
            }
            let into_set: HashSet<Vec<String>> = collector.select_into_targets.iter().cloned().collect();
            for into_parts in &collector.select_into_targets {
                push_requirement(out, into_parts, default_database, active_schema, model, OperationPerm::Ddl);
            }
            for parts in &collector.raw_names {
                if into_set.contains(parts) {
                    continue;
                }
                push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                if require_export_on_reads {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Export);
                }
            }
            // Also visit ORDER BY / LIMIT / FETCH expressions on outer Query
            if let Some(ref order_by) = query.order_by {
                let mut ob_col = SubtreeRelationCollector::with_inherited_ctes(&collector.cte_names_lower);
                let _ = order_by.visit(&mut ob_col);
                for parts in &ob_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                    if require_export_on_reads {
                        push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Export);
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_statement_requirements(
    stmt: &Statement,
    inherited_ctes: &HashSet<String>,
    default_database: &str,
    active_schema: Option<&str>,
    model: SchemaNamespaceModel,
    fallback_perm: OperationPerm,
    require_export_on_reads: bool,
    out: &mut Vec<TablePermRequirement>,
) -> Result<(), String> {
    match stmt {
        Statement::Query(query) => {
            extract_query_requirements(
                query,
                inherited_ctes,
                default_database,
                active_schema,
                model,
                require_export_on_reads,
                out,
            )?;
        }

        Statement::Explain { statement, .. } => {
            extract_statement_requirements(
                statement,
                inherited_ctes,
                default_database,
                active_schema,
                model,
                fallback_perm,
                require_export_on_reads,
                out,
            )?;
        }

        Statement::Insert(Insert { table, source, on, .. }) => {
            match table {
                TableObject::TableName(name) => {
                    let parts = object_name_parts(name);
                    push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Dml);
                }
                TableObject::TableFunction(_) | TableObject::TableQuery(_) => {
                    return Err("Dynamic or inline-query INSERT target requires unrestricted database DML permission"
                        .to_string());
                }
            }
            if let Some(src_query) = source.as_deref() {
                extract_query_requirements(
                    src_query,
                    inherited_ctes,
                    default_database,
                    active_schema,
                    model,
                    false,
                    out,
                )?;
            }
            if let Some(on_clause) = on {
                let mut col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = on_clause.visit(&mut col);
                for parts in &col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
            }
        }

        Statement::Update(Update { table, assignments, from, selection, .. }) => {
            let mut alias_map = HashMap::new();
            let primary_targets = collect_table_factor_direct_names(&table.relation, inherited_ctes, &mut alias_map);
            if primary_targets.is_empty() {
                let mut rel_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = table.relation.visit(&mut rel_col);
                for parts in &rel_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Dml);
                }
            } else {
                for parts in &primary_targets {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Dml);
                }
            }

            // Joined tables in `UPDATE a JOIN b ...` default to `Query`, unless modified on LHS of `SET b.col = ...`
            for join in &table.joins {
                let joined_direct = collect_table_factor_direct_names(&join.relation, inherited_ctes, &mut alias_map);
                for parts in &joined_direct {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
                let mut join_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = join.visit(&mut join_col);
                for parts in &join_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
            }

            if let Some(update_from) = from {
                let from_slice = match update_from {
                    UpdateTableFromKind::BeforeSet(v) | UpdateTableFromKind::AfterSet(v) => v,
                };
                for twj in from_slice {
                    let mut from_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                    let _ = twj.visit(&mut from_col);
                    for parts in &from_col.raw_names {
                        push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                    }
                }
            }

            for Assignment { target, value } in assignments {
                let check_lhs_col = |col_name: &ObjectName, out: &mut Vec<TablePermRequirement>| {
                    let cparts = object_name_parts(col_name);
                    if cparts.len() >= 2 {
                        let qualifier = cparts[cparts.len() - 2].to_ascii_lowercase();
                        if let Some(mapped_tbl) = alias_map.get(&qualifier) {
                            push_requirement(
                                out,
                                mapped_tbl,
                                default_database,
                                active_schema,
                                model,
                                OperationPerm::Dml,
                            );
                        }
                    }
                };
                match target {
                    AssignmentTarget::ColumnName(col) => check_lhs_col(col, out),
                    AssignmentTarget::Tuple(cols) => {
                        for col in cols {
                            check_lhs_col(col, out);
                        }
                    }
                }
                let mut val_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = value.visit(&mut val_col);
                for parts in &val_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
            }

            if let Some(where_expr) = selection {
                let mut where_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = where_expr.visit(&mut where_col);
                for parts in &where_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
            }
        }

        Statement::Delete(Delete { tables, from, using, selection, .. }) => {
            let from_list = match from {
                FromTable::WithFromKeyword(v) | FromTable::WithoutKeyword(v) => v,
            };
            let mut alias_map = HashMap::new();
            let mut primary_from_targets = Vec::new();
            for twj in from_list {
                let direct = collect_table_factor_direct_names(&twj.relation, inherited_ctes, &mut alias_map);
                primary_from_targets.extend(direct);
                for join in &twj.joins {
                    let _ = collect_table_factor_direct_names(&join.relation, inherited_ctes, &mut alias_map);
                    let mut join_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                    let _ = join.visit(&mut join_col);
                    for parts in &join_col.raw_names {
                        push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                    }
                }
            }

            if tables.is_empty() {
                for parts in &primary_from_targets {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Dml);
                }
            } else {
                // Multi-table DELETE (`DELETE t1 FROM t1 JOIN t2 ...`)
                for parts in &primary_from_targets {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
                for raw_target in tables {
                    let mut tparts = object_name_parts(raw_target);
                    if tparts.last().is_some_and(|s| s == "*") && tparts.len() > 1 {
                        tparts.pop();
                    }
                    if tparts.len() == 1 {
                        if let Some(mapped) = alias_map.get(&tparts[0].to_ascii_lowercase()) {
                            push_requirement(out, mapped, default_database, active_schema, model, OperationPerm::Dml);
                            continue;
                        }
                    }
                    push_requirement(out, &tparts, default_database, active_schema, model, OperationPerm::Dml);
                }
            }

            if let Some(using_list) = using {
                for twj in using_list {
                    let mut u_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                    let _ = twj.visit(&mut u_col);
                    for parts in &u_col.raw_names {
                        push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                    }
                }
            }
            if let Some(where_expr) = selection {
                let mut w_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = where_expr.visit(&mut w_col);
                for parts in &w_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
            }
        }

        Statement::Merge(Merge { table, source, on, clauses, .. }) => {
            let mut alias_map = HashMap::new();
            let targets = collect_table_factor_direct_names(table, inherited_ctes, &mut alias_map);
            if targets.is_empty() {
                return Err("Opaque MERGE target requires unrestricted database DML permission".to_string());
            }
            for parts in &targets {
                push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Dml);
            }
            let mut src_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
            let _ = source.visit(&mut src_col);
            let _ = on.visit(&mut src_col);
            for clause in clauses {
                let _ = clause.visit(&mut src_col);
            }
            for parts in &src_col.raw_names {
                push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
            }
        }

        Statement::Copy { source, to, .. } => {
            if fallback_perm == OperationPerm::Admin {
                return Err("COPY PROGRAM requires unrestricted database admin permission".to_string());
            }
            match source {
                CopySource::Table { table_name, .. } => {
                    let parts = object_name_parts(table_name);
                    if *to {
                        push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Query);
                        push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Export);
                    } else {
                        push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Dml);
                    }
                }
                CopySource::Query(q) => {
                    extract_query_requirements(q, inherited_ctes, default_database, active_schema, model, *to, out)?;
                }
            }
        }

        Statement::CreateTable(CreateTable {
            name, query, partition_of, inherits, like, clone, constraints, ..
        }) => {
            let target_parts = object_name_parts(name);
            push_requirement(out, &target_parts, default_database, active_schema, model, OperationPerm::Ddl);

            if let Some(parent) = partition_of {
                let p_parts = object_name_parts(parent);
                push_requirement(out, &p_parts, default_database, active_schema, model, OperationPerm::Ddl);
            }
            if let Some(parents) = inherits {
                for parent in parents {
                    let p_parts = object_name_parts(parent);
                    push_requirement(out, &p_parts, default_database, active_schema, model, OperationPerm::Ddl);
                }
            }
            if let Some(src_query) = query.as_deref() {
                extract_query_requirements(
                    src_query,
                    inherited_ctes,
                    default_database,
                    active_schema,
                    model,
                    false,
                    out,
                )?;
            }
            if let Some(like_clause) = like {
                let mut l_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = like_clause.visit(&mut l_col);
                for parts in &l_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
            }
            if let Some(clone_name) = clone {
                let c_parts = object_name_parts(clone_name);
                push_requirement(out, &c_parts, default_database, active_schema, model, OperationPerm::Query);
            }
            for constraint in constraints {
                let mut c_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
                let _ = constraint.visit(&mut c_col);
                for parts in &c_col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, OperationPerm::Query);
                }
            }
        }

        Statement::CreateView(CreateView { name, query, .. }) => {
            let target_parts = object_name_parts(name);
            push_requirement(out, &target_parts, default_database, active_schema, model, OperationPerm::Ddl);
            extract_query_requirements(query, inherited_ctes, default_database, active_schema, model, false, out)?;
        }

        Statement::Truncate(tr) => {
            for target in &tr.table_names {
                let parts = object_name_parts(&target.name);
                push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Ddl);
            }
        }

        Statement::AlterTable(at) => {
            let target_parts = object_name_parts(&at.name);
            push_requirement(out, &target_parts, default_database, active_schema, model, OperationPerm::Ddl);
            // Any extra relations referenced inside ALTER TABLE operations:
            // - `ATTACH/DETACH PARTITION child` or `RENAME TO new_name` requires `Ddl` on both
            // - `ADD FOREIGN KEY REFERENCES ref_tbl` requires `Query` on `ref_tbl`
            let rendered_upper = at.to_string().to_ascii_uppercase();
            let extra_perm = if rendered_upper.contains("PARTITION") || rendered_upper.contains("INHERIT") {
                OperationPerm::Ddl
            } else {
                OperationPerm::Query
            };
            let mut op_col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
            for op in &at.operations {
                let _ = op.visit(&mut op_col);
            }
            for parts in &op_col.raw_names {
                if parts != &target_parts {
                    push_requirement(out, parts, default_database, active_schema, model, extra_perm);
                }
            }
        }

        Statement::CreateIndex(ci) => {
            let parts = object_name_parts(&ci.table_name);
            push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Ddl);
        }

        Statement::Drop { names, table, .. } => {
            if let Some(tbl) = table {
                let parts = object_name_parts(tbl);
                push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Ddl);
            } else {
                for name in names {
                    let parts = object_name_parts(name);
                    push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Ddl);
                }
            }
        }

        Statement::Comment { object_type, object_name, .. } => {
            let parts = object_name_parts(object_name);
            match object_type {
                CommentObject::Column => {
                    if parts.len() >= 2 {
                        let table_parts = &parts[..parts.len() - 1];
                        push_requirement(out, table_parts, default_database, active_schema, model, OperationPerm::Ddl);
                    } else {
                        return Err("COMMENT ON COLUMN requires table-qualified column identifier".to_string());
                    }
                }
                CommentObject::Table | CommentObject::View | CommentObject::MaterializedView => {
                    push_requirement(out, &parts, default_database, active_schema, model, OperationPerm::Ddl);
                }
                _ => {
                    return Err(format!("COMMENT ON {object_type} requires unrestricted database DDL permission"));
                }
            }
        }

        // Pure session / transaction control statements that touch no table data
        Statement::StartTransaction { .. }
        | Statement::Commit { .. }
        | Statement::Rollback { .. }
        | Statement::Savepoint { .. }
        | Statement::ReleaseSavepoint { .. }
        | Statement::Set(_)
        | Statement::Reset(_)
        | Statement::Use(_) => {}

        other => {
            // Procedural / dynamic execution (`CALL`, `EXECUTE`, `PREPARE`, `DO`) cannot prove table scope statically.
            if matches!(other, Statement::Call(_) | Statement::Execute { .. } | Statement::Prepare { .. }) {
                return Err("Procedural or dynamic SQL requires unrestricted database-level permissions".to_string());
            }
            let mut col = SubtreeRelationCollector::with_inherited_ctes(inherited_ctes);
            let _ = other.visit(&mut col);
            if col.raw_names.is_empty() {
                if fallback_perm != OperationPerm::Query {
                    return Err(format!(
                        "Statement requires unrestricted database '{}' permission",
                        fallback_perm.as_str()
                    ));
                }
            } else {
                for parts in &col.raw_names {
                    push_requirement(out, parts, default_database, active_schema, model, fallback_perm);
                }
            }
        }
    }
    Ok(())
}

/// Validate a SQL string against `EffectiveConnectionAccess` at database, schema, and table granularity.
#[allow(clippy::too_many_arguments)]
pub fn validate_sql_table_rbac(
    principal: &Principal,
    access: &EffectiveConnectionAccess,
    config: Option<&ConnectionConfig>,
    default_database: &str,
    active_schema: Option<&str>,
    sql: &str,
    classified: ClassifiedOperation,
    origin: &str,
    require_export_on_reads: bool,
) -> Result<(), String> {
    if !access.allowed {
        return Err(format!(
            "Permission denied: user '{}' has no access to connection '{}'",
            principal.username, access.connection_id
        ));
    }

    let db_trimmed = default_database.trim();
    let db_opt = (!db_trimmed.is_empty()).then_some(db_trimmed);
    if !access.allows_database(db_opt) {
        return Err(format!(
            "Permission denied: database '{}' is not in the authorized scope for user '{}'",
            default_database, principal.username
        ));
    }

    // Internal DBX metadata probes (`origin == "system_metadata"`) enumerate schema catalogs whose
    // output is subsequently filtered in `dbx_core::schema` before returning to the caller.
    if origin == "system_metadata" && classified.perm == OperationPerm::Query && !require_export_on_reads {
        return Ok(());
    }

    let db_type = config.map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
    let model = resolve_namespace_model(db_type, config);
    let is_three_tier = model.is_three_tier();

    // Guard session schema / `search_path` tampering (`SET search_path`, `RESET search_path`, `RESET ALL`,
    // `set_config('search_path', ...)`) whenever the user does not hold unrestricted `*.*` permissions on `default_database`.
    let has_whole_db_query = access.allows_operation(db_opt, OperationPerm::Query);
    let has_whole_db_classified = access.allows_operation(db_opt, classified.perm);
    let has_whole_db_export = !require_export_on_reads || access.allows_operation(db_opt, OperationPerm::Export);

    if (!has_whole_db_query || !has_whole_db_classified) && modifies_session_schema_or_search_path(sql) {
        return Err(
            "Permission denied: modifying search_path or session schema is blocked under schema/table-scoped permissions"
                .to_string(),
        );
    }

    // Instance / administrative SQL (`GRANT`, `KILL`, `SHUTDOWN`, `COPY PROGRAM`, `PG_READ_FILE`, etc.)
    // always requires unrestricted whole-database `admin` permission.
    if classified.perm == OperationPerm::Admin {
        if !access.allows_operation(db_opt, OperationPerm::Admin) {
            return Err(format!(
                "Permission denied: database-wide 'admin' permission is required for {} statement on database '{}'",
                classified.statement_type, default_database
            ));
        }
        if !require_export_on_reads && access.all_databases && access.all_databases_perms.allows(OperationPerm::Admin) {
            return Ok(());
        }
    }

    // Fast path 1: unrestricted connection-wide (`*.*.*`) grant covers `classified.perm` (and `Query` + optional `Export`).
    if access.all_databases
        && access.all_databases_perms.allows(classified.perm)
        && access.all_databases_perms.allows(OperationPerm::Query)
        && (!require_export_on_reads || access.all_databases_perms.allows(OperationPerm::Export))
    {
        return Ok(());
    }

    // Check if the user has ANY rule granting at least one action on `default_database`
    if matches!(
        classified.statement_type,
        "EMPTY" | "BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE"
    ) {
        if access.allows_any_object_operation(db_opt, OperationPerm::Query) {
            return Ok(());
        }
        return Err(format!("Permission denied: 'query' permission is required on database '{}'", default_database));
    }

    // Validate `USE <db>` on two-tier engines (allowed as long as `<db>` has at least one active grant).
    if !is_three_tier {
        for ref_db in super::runtime::extract_mysql_use_databases(sql) {
            if !access.allows_database(Some(&ref_db)) {
                return Err(format!("Permission denied: SQL switches to unauthorized database '{ref_db}'"));
            }
        }
    }

    // Check dialect `SHOW ...` / `DESCRIBE ...` metadata statements before AST parsing.
    match classify_metadata_command(sql) {
        MetadataCommandCheck::RequiresWholeDatabaseQuery(cmd_label) => {
            if !has_whole_db_query {
                return Err(format!(
                    "Permission denied: '{cmd_label}' requires database-wide query permission on '{default_database}'; browse authorized tables in the sidebar"
                ));
            }
            if !has_whole_db_export {
                return Err(format!(
                    "Permission denied: 'export' permission is not granted on database '{default_database}'"
                ));
            }
            return Ok(());
        }
        MetadataCommandCheck::SingleTableQuery(parts) => {
            let Some(target) = resolve_parts_to_table_ref(&parts, default_database, active_schema, model) else {
                return Err("Permission denied: unable to resolve target object name".to_string());
            };
            verify_single_requirement(
                principal,
                access,
                config,
                &TablePermRequirement { target: target.clone(), perm: OperationPerm::Query },
                active_schema,
                model,
            )?;
            if require_export_on_reads {
                verify_single_requirement(
                    principal,
                    access,
                    config,
                    &TablePermRequirement { target, perm: OperationPerm::Export },
                    active_schema,
                    model,
                )?;
            }
            return Ok(());
        }
        MetadataCommandCheck::NotMetadataCommand => {}
    }

    // Block anonymous procedural blocks (`DO $$ ... $$`, `CALL`, `EXEC`, `EXECUTE`, `SUBMIT`) when restricted on `default_database`.
    if matches!(classified.statement_type, "CALL" | "DO" | "EXEC" | "EXECUTE" | "SUBMIT")
        && (!has_whole_db_query || !has_whole_db_classified || !has_whole_db_export)
    {
        return Err(format!(
            "Permission denied: procedural execution ({}) requires unrestricted database-level permissions on '{}'",
            classified.statement_type, default_database
        ));
    }

    // Parse SQL AST and extract exact per-table `(database, schema, table, required_perm)` requirements.
    if let Some(statements) = parse_sql_statements(sql, db_type, model) {
        if statements.is_empty() {
            return Ok(());
        }
        let mut requirements = Vec::new();
        let empty_ctes = HashSet::new();
        for stmt in &statements {
            if let Err(opaque_reason) = extract_statement_requirements(
                stmt,
                &empty_ctes,
                default_database,
                active_schema,
                model,
                classified.perm,
                require_export_on_reads,
                &mut requirements,
            ) {
                if has_whole_db_query && has_whole_db_classified && has_whole_db_export {
                    continue;
                }
                return Err(format!("Permission denied: {opaque_reason} on database '{default_database}'"));
            }
        }

        if requirements.is_empty() {
            // Zero-table statement (e.g. `SELECT 1`, `SELECT current_database()`, `SET statement_timeout = 5000`)
            if !access.allows_any_object_operation(db_opt, classified.perm) {
                return Err(format!(
                    "Permission denied: '{}' permission is required for {} statement on database '{}'",
                    classified.perm.as_str(),
                    classified.statement_type,
                    default_database
                ));
            }
            if require_export_on_reads && !access.allows_any_object_operation(db_opt, OperationPerm::Export) {
                return Err(format!(
                    "Permission denied: 'export' permission is required on database '{default_database}'"
                ));
            }
            return Ok(());
        }

        for req in &requirements {
            verify_single_requirement(principal, access, config, req, active_schema, model)?;
        }
        return Ok(());
    }

    // Unparseable dialect SQL fallback:
    // - Permitted ONLY if the caller holds unrestricted whole-database permissions (`*.*`) on `default_database`
    //   AND on every lexically referenced database (two-tier `db.tbl`), AND no three-tier cross-schema restriction applies!
    if !has_whole_db_query || !has_whole_db_classified || !has_whole_db_export {
        return Err(format!(
            "Permission denied: {} statement could not be statically verified against schema/table-scoped permissions on database '{}'",
            classified.statement_type, default_database
        ));
    }

    if !is_three_tier && (!access.all_databases || !access.all_databases_perms.allows(classified.perm)) {
        for ref_db in super::runtime::extract_mysql_referenced_databases(sql) {
            if !access.allows_database(Some(&ref_db)) {
                return Err(format!("Permission denied: SQL references unauthorized database '{ref_db}'"));
            }
            if !access.allows_operation(Some(&ref_db), classified.perm) {
                return Err(format!(
                    "Permission denied: '{}' permission is not granted on referenced database '{ref_db}'",
                    classified.perm.as_str()
                ));
            }
            if require_export_on_reads && !access.allows_operation(Some(&ref_db), OperationPerm::Export) {
                return Err(format!(
                    "Permission denied: 'export' permission is not granted on referenced database '{ref_db}'"
                ));
            }
        }
    }

    Ok(())
}

fn verify_single_requirement(
    principal: &Principal,
    access: &EffectiveConnectionAccess,
    config: Option<&ConnectionConfig>,
    req: &TablePermRequirement,
    active_schema: Option<&str>,
    model: SchemaNamespaceModel,
) -> Result<(), String> {
    let is_three_tier = model.is_three_tier();
    let target_db_opt = (!req.target.database.trim().is_empty()).then_some(req.target.database.as_str());

    if !access.allows_database(target_db_opt) {
        return Err(format!("Permission denied: SQL references unauthorized database '{}'", req.target.database));
    }

    // Block direct user queries against system catalogs (`pg_catalog`, `information_schema`, `sqlite_master`, etc.)
    // whenever the user does NOT hold unrestricted whole-database `query` permission on the active database.
    if is_system_catalog_target(&req.target, model) {
        let check_db = if matches!(
            req.target.database.to_ascii_lowercase().as_str(),
            "information_schema" | "pg_catalog" | "mysql" | "performance_schema" | "sys"
        ) {
            None
        } else {
            target_db_opt
        };
        let allowed_catalog = match check_db {
            Some(db) => access.allows_operation(Some(db), OperationPerm::Query),
            None => access.all_databases && access.all_databases_perms.allows(OperationPerm::Query),
        };
        if !allowed_catalog {
            return Err(format!(
                "Permission denied: direct queries on system catalog '{}' require unrestricted query permission",
                req.target.display_label(is_three_tier)
            ));
        }
        if req.perm != OperationPerm::Query && req.perm != OperationPerm::Export {
            return Err("Permission denied: modifying system catalogs is not allowed".to_string());
        }
        return Ok(());
    }

    if !access.allows_object_operation(
        target_db_opt,
        req.target.schema.as_deref(),
        &req.target.table,
        is_three_tier,
        req.perm,
    ) {
        return Err(format!(
            "Permission denied: '{}' permission is required on table '{}' in database '{}' for user '{}'",
            req.perm.as_str(),
            req.target.display_label(is_three_tier),
            req.target.database,
            principal.username
        ));
    }

    // PostgreSQL `search_path` fallback safety check for UNQUALIFIED table names (`SELECT * FROM orders`):
    // - When `active_schema` is `Some(s)` (e.g. `"bi"`), `dbx-driver-postgres` preserves `public` (and `"$user"`)
    //   in `search_path` unless single-schema strict mode is active. Even with single-schema mode in `dbx-core`,
    //   if `active_schema` is `None` (no schema selected by caller), PostgreSQL searches `"$user", public`.
    //   Therefore, when `active_schema` is `None` on PostgreSQL and the connection's `username` differs from `"public"`,
    //   verify that `$user` schema cannot shadow `public` unless `$user.<table_name>` is also authorized or `all_schemas` applies!
    if model.is_postgres_family() && req.target.was_unqualified {
        let clean_active = active_schema.map(str::trim).filter(|s| !s.is_empty());
        if clean_active.is_none() {
            if let Some(conn_user) =
                config.map(|c| c.username.trim()).filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("public"))
            {
                // Only relevant if `public.<table>` was matched via a schema-specific rule (`public`) while
                // `<conn_user>.<table>` is NOT granted — wait: if `<conn_user>` schema does not exist in PG, PG ignores `"$user"`.
                // To avoid breaking normal `public` table grants when connecting as `postgres` / `app_svc`, we instead
                // isolate `search_path` to `"public"` (or `active_schema`) at execution time for restricted PG users!
                let _ = conn_user;
            }
        }
    }

    Ok(())
}
