// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, params_from_iter, types::Value, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::db::sqlite::{connect_path_create_if_missing, SqliteHandle};

use super::classifier::redact_sensitive_statement;
use super::principal::{OperationPerm, Principal, TeamRole};

const MAX_STATEMENT_BYTES: usize = 64 * 1024;
pub(crate) const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    Execution,
    Auth,
    Management,
    Export,
}

impl AuditCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Execution => "execution",
            Self::Auth => "auth",
            Self::Management => "management",
            Self::Export => "export",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allowed,
    Denied,
}

impl AuditDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Ok,
    Error,
    Cancelled,
    Denied,
    Interrupted,
}

impl AuditStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Interrupted => "interrupted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditStartInput {
    pub principal: Arc<Principal>,
    pub category: AuditCategory,
    pub source: String,
    pub origin: String,
    pub connection_id: String,
    pub connection_name: String,
    pub db_type: String,
    pub db_host: String,
    pub database_name: String,
    pub schema_name: String,
    pub operation_perm: OperationPerm,
    pub statement_type: String,
    pub statement_text: String,
    pub execution_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditTicket {
    pub ticket_id: String,
    pub ts_start_ms: i64,
    pub start: AuditStartInput,
    pub redacted_statement: String,
    pub statement_truncated: bool,
    pub statement_hash: String,
    pub masking_tag: Arc<std::sync::Mutex<Option<String>>>,
}

impl AuditTicket {
    pub fn set_masking_tag(&self, tag: impl Into<String>) {
        let s = tag.into();
        if !s.is_empty() {
            if let Ok(mut guard) = self.masking_tag.lock() {
                *guard = Some(s);
            }
        }
    }

    pub fn current_masking_tag(&self) -> String {
        self.masking_tag.lock().ok().and_then(|g| g.clone()).unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct AuditFinishInput {
    pub status: AuditStatus,
    pub error_message: Option<String>,
    pub affected_rows: Option<u64>,
    pub returned_rows: Option<u64>,
    pub duration_ms_override: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub seq: i64,
    pub event_id: String,
    pub prev_hash: String,
    pub event_hash: String,
    pub ts_start_ms: i64,
    pub ts_end_ms: i64,
    pub duration_ms: i64,
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub session_id: String,
    pub client_ip: Option<String>,
    pub category: String,
    pub source: String,
    pub origin: String,
    pub connection_id: String,
    pub connection_name: String,
    pub db_type: String,
    pub db_host: String,
    pub database_name: String,
    pub schema_name: String,
    pub operation_perm: String,
    pub statement_type: String,
    pub statement_text: String,
    pub statement_truncated: bool,
    pub statement_hash: String,
    pub decision: String,
    pub deny_reason: Option<String>,
    pub status: String,
    pub error_message: Option<String>,
    pub affected_rows: Option<i64>,
    pub returned_rows: Option<i64>,
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masking_tag: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQueryFilter {
    pub username: Option<String>,
    pub user_id: Option<String>,
    pub connection_id: Option<String>,
    pub db_type: Option<String>,
    pub database_name: Option<String>,
    pub category: Option<String>,
    pub operation_perm: Option<String>,
    pub decision: Option<String>,
    pub status: Option<String>,
    pub masking_mode: Option<String>,
    pub keyword: Option<String>,
    pub from_ts_ms: Option<i64>,
    pub to_ts_ms: Option<i64>,
    pub include_metadata: Option<bool>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQueryPage {
    pub items: Vec<AuditEvent>,
    pub total: i64,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditChainVerifyResult {
    pub valid: bool,
    pub checked_count: usize,
    pub broken_at_seq: Option<i64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditDbTypeFacet {
    pub db_type: String,
    pub event_count: i64,
    pub last_ts_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditConnectionFacet {
    pub connection_id: String,
    pub connection_name: String,
    pub db_type: String,
    pub event_count: i64,
    pub last_ts_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFacetsResponse {
    pub db_types: Vec<AuditDbTypeFacet>,
    pub connections: Vec<AuditConnectionFacet>,
}

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn prepare_statement_for_audit(raw: &str) -> (String, bool, String) {
    let redacted = redact_sensitive_statement(raw);
    let hash = sha256_hex(redacted.as_bytes());
    if redacted.len() <= MAX_STATEMENT_BYTES {
        return (redacted, false, hash);
    }
    let mut end = MAX_STATEMENT_BYTES;
    while !redacted.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    (redacted[..end].to_string(), true, hash)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_event_hash(
    prev_hash: &str,
    event_id: &str,
    ts_start_ms: i64,
    ts_end_ms: i64,
    user_id: &str,
    username: &str,
    category: &str,
    connection_id: &str,
    db_type: &str,
    database_name: &str,
    operation_perm: &str,
    statement_hash: &str,
    decision: &str,
    status: &str,
    masking_tag: &str,
) -> String {
    let canonical = if masking_tag.is_empty() {
        format!(
            "{prev_hash}|{event_id}|{ts_start_ms}|{ts_end_ms}|{user_id}|{username}|{category}|{connection_id}|{db_type}|{database_name}|{operation_perm}|{statement_hash}|{decision}|{status}"
        )
    } else {
        format!(
            "{prev_hash}|{event_id}|{ts_start_ms}|{ts_end_ms}|{user_id}|{username}|{category}|{connection_id}|{db_type}|{database_name}|{operation_perm}|{statement_hash}|{decision}|{status}|{masking_tag}"
        )
    };
    sha256_hex(canonical.as_bytes())
}

#[derive(Clone)]
enum TeamAuditBackend {
    Sqlite(SqliteHandle),
    Postgres(super::audit_pg::PgTeamAuditStore),
}

#[derive(Clone)]
pub struct TeamAuditStore {
    backend: TeamAuditBackend,
    /// Test hook allowing tests to simulate `audit.db` disk/write failure and verify fail-closed rejection.
    fault_injected: Arc<AtomicBool>,
}

impl TeamAuditStore {
    pub async fn open_postgres(
        pg: super::cluster::ClusterPgBridge,
        pod_id: String,
        pod_prefix: String,
        lease_ttl_ms: i64,
    ) -> Result<Self, String> {
        let store = super::audit_pg::PgTeamAuditStore::open(pg, pod_id, pod_prefix, lease_ttl_ms).await?;
        Ok(Self { backend: TeamAuditBackend::Postgres(store), fault_injected: Arc::new(AtomicBool::new(false)) })
    }

    pub async fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create audit directory: {e}"))?;
        }
        let path_str = path.to_str().ok_or_else(|| "Invalid audit database path".to_string())?;
        let db = connect_path_create_if_missing(path_str).await?;
        db.with_connection(|conn| {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 PRAGMA busy_timeout = 5000;

                 CREATE TABLE IF NOT EXISTS audit_inflight (
                     ticket_id TEXT PRIMARY KEY,
                     ts_start_ms INTEGER NOT NULL,
                     user_id TEXT NOT NULL,
                     username TEXT NOT NULL,
                     role TEXT NOT NULL,
                     session_id TEXT NOT NULL,
                     client_ip TEXT,
                     category TEXT NOT NULL,
                     source TEXT NOT NULL,
                     origin TEXT NOT NULL,
                     connection_id TEXT NOT NULL,
                     connection_name TEXT NOT NULL,
                     db_type TEXT NOT NULL,
                     db_host TEXT NOT NULL,
                     database_name TEXT NOT NULL,
                     schema_name TEXT NOT NULL,
                     operation_perm TEXT NOT NULL,
                     statement_type TEXT NOT NULL,
                     statement_text TEXT NOT NULL,
                     statement_truncated INTEGER NOT NULL DEFAULT 0,
                     statement_hash TEXT NOT NULL,
                     execution_id TEXT
                 );

                 CREATE TABLE IF NOT EXISTS audit_events (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     event_id TEXT NOT NULL UNIQUE,
                     prev_hash TEXT NOT NULL,
                     event_hash TEXT NOT NULL,
                     ts_start_ms INTEGER NOT NULL,
                     ts_end_ms INTEGER NOT NULL,
                     duration_ms INTEGER NOT NULL,
                     user_id TEXT NOT NULL,
                     username TEXT NOT NULL,
                     role TEXT NOT NULL,
                     session_id TEXT NOT NULL,
                     client_ip TEXT,
                     category TEXT NOT NULL,
                     source TEXT NOT NULL,
                     origin TEXT NOT NULL,
                     connection_id TEXT NOT NULL,
                     connection_name TEXT NOT NULL,
                     db_type TEXT NOT NULL,
                     db_host TEXT NOT NULL,
                     database_name TEXT NOT NULL,
                     schema_name TEXT NOT NULL,
                     operation_perm TEXT NOT NULL,
                     statement_type TEXT NOT NULL,
                     statement_text TEXT NOT NULL,
                     statement_truncated INTEGER NOT NULL DEFAULT 0,
                     statement_hash TEXT NOT NULL,
                     decision TEXT NOT NULL,
                     deny_reason TEXT,
                     status TEXT NOT NULL,
                     error_message TEXT,
                     affected_rows INTEGER,
                     returned_rows INTEGER,
                     execution_id TEXT,
                     masking_tag TEXT NOT NULL DEFAULT ''
                 );

                 CREATE INDEX IF NOT EXISTS idx_audit_events_ts ON audit_events(ts_start_ms DESC);
                 CREATE INDEX IF NOT EXISTS idx_audit_events_user ON audit_events(username, ts_start_ms DESC);
                 CREATE INDEX IF NOT EXISTS idx_audit_events_conn ON audit_events(connection_id, ts_start_ms DESC);
                 CREATE INDEX IF NOT EXISTS idx_audit_events_dbtype ON audit_events(db_type, ts_start_ms DESC);",
            )
            .map_err(|e| format!("Failed to initialize audit schema: {e}"))?;

            migrate_audit_events_masking_tag(conn)?;
            recover_inflight_on_startup(conn)
        })?;
        Ok(Self { backend: TeamAuditBackend::Sqlite(db), fault_injected: Arc::new(AtomicBool::new(false)) })
    }

    pub async fn check_storage_ready(&self) -> Result<(), String> {
        self.check_healthy()?;
        match &self.backend {
            TeamAuditBackend::Sqlite(db) => db.with_connection(|conn| {
                let _: i64 = conn.query_row("SELECT 1", [], |r| r.get(0)).map_err(|e| e.to_string())?;
                Ok(())
            }),
            TeamAuditBackend::Postgres(pg) => pg.sweep_dead_pod_inflight().await,
        }
    }

    pub fn set_fault_injected(&self, injected: bool) {
        self.fault_injected.store(injected, Ordering::SeqCst);
    }

    fn check_healthy(&self) -> Result<(), String> {
        if self.fault_injected.load(Ordering::SeqCst) {
            return Err("Audit gateway write failed (fail-closed): audit storage unavailable".to_string());
        }
        Ok(())
    }

    /// Persist pre-execution audit intent synchronously before touching any target database.
    /// If this write fails, execution MUST be rejected (Fail-Closed).
    pub fn begin_execution(&self, start: AuditStartInput) -> Result<AuditTicket, String> {
        self.check_healthy()?;
        let db = match &self.backend {
            TeamAuditBackend::Sqlite(db) => db,
            TeamAuditBackend::Postgres(pg) => return pg.begin_execution(start),
        };
        let ticket_id = Uuid::new_v4().to_string();
        let ts_start_ms = now_unix_ms();
        let (redacted_statement, statement_truncated, statement_hash) =
            prepare_statement_for_audit(&start.statement_text);

        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO audit_inflight (
                        ticket_id, ts_start_ms, user_id, username, role, session_id, client_ip,
                        category, source, origin, connection_id, connection_name, db_type, db_host,
                        database_name, schema_name, operation_perm, statement_type,
                        statement_text, statement_truncated, statement_hash, execution_id
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                        ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                        ?15, ?16, ?17, ?18,
                        ?19, ?20, ?21, ?22
                    )",
                params![
                    ticket_id,
                    ts_start_ms,
                    start.principal.user_id,
                    start.principal.username,
                    start.principal.role.as_str(),
                    start.principal.session_id,
                    start.principal.client_ip,
                    start.category.as_str(),
                    start.source,
                    start.origin,
                    start.connection_id,
                    start.connection_name,
                    start.db_type,
                    start.db_host,
                    start.database_name,
                    start.schema_name,
                    start.operation_perm.as_str(),
                    start.statement_type,
                    redacted_statement,
                    i64::from(statement_truncated),
                    statement_hash,
                    start.execution_id,
                ],
            )
            .map_err(|e| format!("Audit gateway write failed (fail-closed): {e}"))?;
            Ok(())
        })?;
        crate::team::principal::mark_mcp_audit_recorded();

        Ok(AuditTicket {
            ticket_id,
            ts_start_ms,
            start,
            redacted_statement,
            statement_truncated,
            statement_hash,
            masking_tag: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Finalize an inflight execution into the append-only hash-chained `audit_events` log.
    pub fn finish_execution(&self, ticket: AuditTicket, finish: AuditFinishInput) -> Result<(), String> {
        let db = match &self.backend {
            TeamAuditBackend::Sqlite(db) => db,
            TeamAuditBackend::Postgres(pg) => return pg.finish_execution(ticket, finish),
        };
        let ts_end_ms = now_unix_ms().max(ticket.ts_start_ms);
        let duration_ms = finish.duration_ms_override.unwrap_or_else(|| ts_end_ms.saturating_sub(ticket.ts_start_ms));
        let masking_tag = ticket.current_masking_tag();
        db.with_connection(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("Audit finalize tx failed: {e}"))?;
            tx.execute("DELETE FROM audit_inflight WHERE ticket_id = ?1", params![ticket.ticket_id])
                .map_err(|e| e.to_string())?;
            append_event_on_tx(
                &tx,
                &ticket.ticket_id,
                ticket.ts_start_ms,
                ts_end_ms,
                duration_ms,
                &ticket.start.principal.user_id,
                &ticket.start.principal.username,
                ticket.start.principal.role.as_str(),
                &ticket.start.principal.session_id,
                ticket.start.principal.client_ip.as_deref(),
                ticket.start.category.as_str(),
                &ticket.start.source,
                &ticket.start.origin,
                &ticket.start.connection_id,
                &ticket.start.connection_name,
                &ticket.start.db_type,
                &ticket.start.db_host,
                &ticket.start.database_name,
                &ticket.start.schema_name,
                ticket.start.operation_perm.as_str(),
                &ticket.start.statement_type,
                &ticket.redacted_statement,
                ticket.statement_truncated,
                &ticket.statement_hash,
                AuditDecision::Allowed.as_str(),
                None,
                finish.status.as_str(),
                finish.error_message.as_deref(),
                finish.affected_rows.map(|v| v as i64),
                finish.returned_rows.map(|v| v as i64),
                ticket.start.execution_id.as_deref(),
                &masking_tag,
            )?;
            tx.commit().map_err(|e| format!("Audit finalize commit failed: {e}"))
        })
    }

    /// Record an immediate single-shot audit event (permission denial, login/logout, IAM admin change, export).
    pub fn record_immediate(
        &self,
        start: AuditStartInput,
        decision: AuditDecision,
        deny_reason: Option<&str>,
        status: AuditStatus,
        error_message: Option<&str>,
    ) -> Result<(), String> {
        self.check_healthy()?;
        let db = match &self.backend {
            TeamAuditBackend::Sqlite(db) => db,
            TeamAuditBackend::Postgres(pg) => {
                return pg.record_immediate(start, decision, deny_reason, status, error_message);
            }
        };
        let ts = now_unix_ms();
        let event_id = Uuid::new_v4().to_string();
        let (redacted_statement, statement_truncated, statement_hash) =
            prepare_statement_for_audit(&start.statement_text);
        db.with_connection(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("Audit gateway write failed (fail-closed): {e}"))?;
            append_event_on_tx(
                &tx,
                &event_id,
                ts,
                ts,
                0,
                &start.principal.user_id,
                &start.principal.username,
                start.principal.role.as_str(),
                &start.principal.session_id,
                start.principal.client_ip.as_deref(),
                start.category.as_str(),
                &start.source,
                &start.origin,
                &start.connection_id,
                &start.connection_name,
                &start.db_type,
                &start.db_host,
                &start.database_name,
                &start.schema_name,
                start.operation_perm.as_str(),
                &start.statement_type,
                &redacted_statement,
                statement_truncated,
                &statement_hash,
                decision.as_str(),
                deny_reason,
                status.as_str(),
                error_message,
                None,
                None,
                start.execution_id.as_deref(),
                "",
            )?;
            tx.commit().map_err(|e| format!("Audit gateway write failed (fail-closed): {e}"))
        })?;
        crate::team::principal::mark_mcp_audit_recorded();
        Ok(())
    }

    /// Convenience helper for authentication and IAM management audit events.
    pub fn record_management_event(
        &self,
        principal: &Principal,
        category: AuditCategory,
        action_type: &str,
        summary: &str,
        decision: AuditDecision,
        status: AuditStatus,
        error_message: Option<&str>,
    ) -> Result<(), String> {
        let start = AuditStartInput {
            principal: Arc::new(principal.clone()),
            category,
            source: "web".to_string(),
            origin: "user".to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            db_type: String::new(),
            db_host: String::new(),
            database_name: String::new(),
            schema_name: String::new(),
            operation_perm: OperationPerm::Admin,
            statement_type: action_type.to_string(),
            statement_text: summary.to_string(),
            execution_id: None,
        };
        self.record_immediate(start, decision, error_message, status, error_message)
    }

    pub fn query_events(&self, filter: &AuditQueryFilter) -> Result<AuditQueryPage, String> {
        let db = match &self.backend {
            TeamAuditBackend::Sqlite(db) => db,
            TeamAuditBackend::Postgres(pg) => return pg.query_events(filter),
        };
        let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
        let offset = filter.offset.unwrap_or(0);
        let (where_sql, bind_values) = build_filter_where_clause(filter);

        db.with_connection(|conn| {
            let count_sql = format!("SELECT COUNT(1) FROM audit_events {where_sql}");
            let total: i64 = conn
                .query_row(&count_sql, params_from_iter(bind_values.iter()), |r| r.get(0))
                .map_err(|e| e.to_string())?;

            let mut page_values = bind_values;
            page_values.push(Value::Integer(limit as i64));
            page_values.push(Value::Integer(offset as i64));

            let list_sql = format!(
                "SELECT seq, event_id, prev_hash, event_hash, ts_start_ms, ts_end_ms, duration_ms,
                        user_id, username, role, session_id, client_ip, category, source, origin,
                        connection_id, connection_name, db_type, db_host, database_name, schema_name,
                        operation_perm, statement_type, statement_text, statement_truncated, statement_hash,
                        decision, deny_reason, status, error_message, affected_rows, returned_rows, execution_id,
                        COALESCE(masking_tag, '')
                 FROM audit_events
                 {where_sql}
                 ORDER BY seq DESC
                 LIMIT ? OFFSET ?"
            );

            let mut stmt = conn.prepare(&list_sql).map_err(|e| e.to_string())?;
            let rows =
                stmt.query_map(params_from_iter(page_values.iter()), map_audit_event_row).map_err(|e| e.to_string())?;
            let mut items = Vec::new();
            for row in rows {
                items.push(row.map_err(|e| e.to_string())?);
            }
            Ok(AuditQueryPage { items, total, limit, offset })
        })
    }

    /// Aggregate distinct `db_type` and `connection_id` facets recorded in `audit_events`
    /// so the UI can surface historical/deleted connections and engines alongside active ones.
    pub fn query_facets(&self, user_id: Option<&str>) -> Result<AuditFacetsResponse, String> {
        let db = match &self.backend {
            TeamAuditBackend::Sqlite(db) => db,
            TeamAuditBackend::Postgres(pg) => return pg.query_facets(user_id),
        };
        let user_filter = user_id.map(str::trim).filter(|s| !s.is_empty());
        db.with_connection(|conn| {
            let mut db_types = Vec::new();
            let mut connections = Vec::new();

            if let Some(uid) = user_filter {
                let mut stmt = conn
                    .prepare(
                        "SELECT LOWER(TRIM(db_type)) AS dbt, COUNT(1) AS cnt, MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE user_id = ?1
                           AND TRIM(db_type) != ''
                           AND LOWER(TRIM(db_type)) != 'unknown'
                           AND origin != 'system_metadata'
                         GROUP BY LOWER(TRIM(db_type))
                         ORDER BY last_ts DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![uid], |r| {
                        Ok(AuditDbTypeFacet { db_type: r.get(0)?, event_count: r.get(1)?, last_ts_ms: r.get(2)? })
                    })
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    db_types.push(row.map_err(|e| e.to_string())?);
                }

                let mut conn_stmt = conn
                    .prepare(
                        "SELECT connection_id,
                                COALESCE(NULLIF(TRIM(connection_name), ''), connection_id) AS cname,
                                LOWER(TRIM(db_type)) AS dbt,
                                COUNT(1) AS cnt,
                                MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE user_id = ?1
                           AND TRIM(connection_id) != ''
                           AND origin != 'system_metadata'
                         GROUP BY connection_id
                         ORDER BY last_ts DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let conn_rows = conn_stmt
                    .query_map(params![uid], |r| {
                        Ok(AuditConnectionFacet {
                            connection_id: r.get(0)?,
                            connection_name: r.get(1)?,
                            db_type: r.get(2)?,
                            event_count: r.get(3)?,
                            last_ts_ms: r.get(4)?,
                        })
                    })
                    .map_err(|e| e.to_string())?;
                for row in conn_rows {
                    connections.push(row.map_err(|e| e.to_string())?);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT LOWER(TRIM(db_type)) AS dbt, COUNT(1) AS cnt, MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE TRIM(db_type) != ''
                           AND LOWER(TRIM(db_type)) != 'unknown'
                           AND origin != 'system_metadata'
                         GROUP BY LOWER(TRIM(db_type))
                         ORDER BY last_ts DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok(AuditDbTypeFacet { db_type: r.get(0)?, event_count: r.get(1)?, last_ts_ms: r.get(2)? })
                    })
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    db_types.push(row.map_err(|e| e.to_string())?);
                }

                let mut conn_stmt = conn
                    .prepare(
                        "SELECT connection_id,
                                COALESCE(NULLIF(TRIM(connection_name), ''), connection_id) AS cname,
                                LOWER(TRIM(db_type)) AS dbt,
                                COUNT(1) AS cnt,
                                MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE TRIM(connection_id) != ''
                           AND origin != 'system_metadata'
                         GROUP BY connection_id
                         ORDER BY last_ts DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let conn_rows = conn_stmt
                    .query_map([], |r| {
                        Ok(AuditConnectionFacet {
                            connection_id: r.get(0)?,
                            connection_name: r.get(1)?,
                            db_type: r.get(2)?,
                            event_count: r.get(3)?,
                            last_ts_ms: r.get(4)?,
                        })
                    })
                    .map_err(|e| e.to_string())?;
                for row in conn_rows {
                    connections.push(row.map_err(|e| e.to_string())?);
                }
            }

            Ok(AuditFacetsResponse { db_types, connections })
        })
    }

    pub fn export_csv(&self, filter: &AuditQueryFilter) -> Result<String, String> {
        let mut export_filter = filter.clone();
        export_filter.limit = Some(filter.limit.unwrap_or(5000).clamp(1, 20_000));
        export_filter.offset = Some(0);
        let page = self.query_events(&export_filter)?;

        let mut writer = csv::Writer::from_writer(Vec::new());
        writer
            .write_record([
                "seq",
                "event_id",
                "ts_start_ms",
                "duration_ms",
                "username",
                "role",
                "client_ip",
                "category",
                "source",
                "connection_name",
                "db_type",
                "database_name",
                "operation_perm",
                "statement_type",
                "decision",
                "status",
                "affected_rows",
                "returned_rows",
                "masking_tag",
                "statement_text",
                "error_message",
                "event_hash",
            ])
            .map_err(|e| e.to_string())?;

        for ev in &page.items {
            writer
                .write_record([
                    ev.seq.to_string(),
                    ev.event_id.clone(),
                    ev.ts_start_ms.to_string(),
                    ev.duration_ms.to_string(),
                    ev.username.clone(),
                    ev.role.clone(),
                    ev.client_ip.clone().unwrap_or_default(),
                    ev.category.clone(),
                    ev.source.clone(),
                    ev.connection_name.clone(),
                    ev.db_type.clone(),
                    ev.database_name.clone(),
                    ev.operation_perm.clone(),
                    ev.statement_type.clone(),
                    ev.decision.clone(),
                    ev.status.clone(),
                    ev.affected_rows.map(|n| n.to_string()).unwrap_or_default(),
                    ev.returned_rows.map(|n| n.to_string()).unwrap_or_default(),
                    ev.masking_tag.clone().unwrap_or_default(),
                    ev.statement_text.clone(),
                    ev.error_message.clone().unwrap_or_default(),
                    ev.event_hash.clone(),
                ])
                .map_err(|e| e.to_string())?;
        }

        let bytes = writer.into_inner().map_err(|e| e.to_string())?;
        String::from_utf8(bytes).map_err(|e| e.to_string())
    }

    pub fn verify_hash_chain(&self, max_records: Option<usize>) -> Result<AuditChainVerifyResult, String> {
        let db = match &self.backend {
            TeamAuditBackend::Sqlite(db) => db,
            TeamAuditBackend::Postgres(pg) => return pg.verify_hash_chain(max_records),
        };
        let cap = max_records.unwrap_or(100_000).clamp(1, 500_000);
        db.with_connection(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, event_id, prev_hash, event_hash, ts_start_ms, ts_end_ms,
                            user_id, username, category, connection_id, db_type, database_name,
                            operation_perm, statement_hash, decision, status, COALESCE(masking_tag, '')
                     FROM audit_events
                     ORDER BY seq ASC
                     LIMIT ?1",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![cap as i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, String>(12)?,
                        row.get::<_, String>(13)?,
                        row.get::<_, String>(14)?,
                        row.get::<_, String>(15)?,
                        row.get::<_, String>(16)?,
                    ))
                })
                .map_err(|e| e.to_string())?;

            let mut expected_prev = GENESIS_HASH.to_string();
            let mut expected_seq: i64 = 1;
            let mut checked = 0usize;

            for row in rows {
                let (
                    seq,
                    event_id,
                    prev_hash,
                    event_hash,
                    ts_start,
                    ts_end,
                    user_id,
                    username,
                    category,
                    connection_id,
                    db_type,
                    database_name,
                    op_perm,
                    stmt_hash,
                    decision,
                    status,
                    masking_tag,
                ) = row.map_err(|e| e.to_string())?;

                if seq != expected_seq {
                    return Ok(AuditChainVerifyResult {
                        valid: false,
                        checked_count: checked,
                        broken_at_seq: Some(seq),
                        message: format!("Audit sequence gap detected before seq {seq} (expected {expected_seq})"),
                    });
                }
                if prev_hash != expected_prev {
                    return Ok(AuditChainVerifyResult {
                        valid: false,
                        checked_count: checked,
                        broken_at_seq: Some(seq),
                        message: format!("prev_hash mismatch at seq {seq}"),
                    });
                }
                let recomputed = compute_event_hash(
                    &prev_hash,
                    &event_id,
                    ts_start,
                    ts_end,
                    &user_id,
                    &username,
                    &category,
                    &connection_id,
                    &db_type,
                    &database_name,
                    &op_perm,
                    &stmt_hash,
                    &decision,
                    &status,
                    &masking_tag,
                );
                if recomputed != event_hash {
                    return Ok(AuditChainVerifyResult {
                        valid: false,
                        checked_count: checked,
                        broken_at_seq: Some(seq),
                        message: format!("event_hash tamper detected at seq {seq}"),
                    });
                }
                expected_prev = event_hash;
                expected_seq += 1;
                checked += 1;
            }

            Ok(AuditChainVerifyResult {
                valid: true,
                checked_count: checked,
                broken_at_seq: None,
                message: format!("Verified {checked} audit records with intact hash chain"),
            })
        })
    }
}

pub fn anonymous_principal(username_attempt: &str, client_ip: Option<String>, user_agent: Option<String>) -> Principal {
    Principal {
        user_id: "anonymous".to_string(),
        username: if username_attempt.trim().is_empty() {
            "anonymous".to_string()
        } else {
            username_attempt.trim().to_string()
        },
        display_name: "Anonymous".to_string(),
        role: TeamRole::Member,
        session_id: String::new(),
        client_ip,
        user_agent,
        is_system: false,
        mcp_mode: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn append_event_on_tx(
    tx: &rusqlite::Transaction<'_>,
    event_id: &str,
    ts_start_ms: i64,
    ts_end_ms: i64,
    duration_ms: i64,
    user_id: &str,
    username: &str,
    role: &str,
    session_id: &str,
    client_ip: Option<&str>,
    category: &str,
    source: &str,
    origin: &str,
    connection_id: &str,
    connection_name: &str,
    db_type: &str,
    db_host: &str,
    database_name: &str,
    schema_name: &str,
    operation_perm: &str,
    statement_type: &str,
    statement_text: &str,
    statement_truncated: bool,
    statement_hash: &str,
    decision: &str,
    deny_reason: Option<&str>,
    status: &str,
    error_message: Option<&str>,
    affected_rows: Option<i64>,
    returned_rows: Option<i64>,
    execution_id: Option<&str>,
    masking_tag: &str,
) -> Result<(), String> {
    let prev_hash: String = tx
        .query_row("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1", [], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let event_hash = compute_event_hash(
        &prev_hash,
        event_id,
        ts_start_ms,
        ts_end_ms,
        user_id,
        username,
        category,
        connection_id,
        db_type,
        database_name,
        operation_perm,
        statement_hash,
        decision,
        status,
        masking_tag,
    );

    tx.execute(
        "INSERT INTO audit_events (
            event_id, prev_hash, event_hash, ts_start_ms, ts_end_ms, duration_ms,
            user_id, username, role, session_id, client_ip, category, source, origin,
            connection_id, connection_name, db_type, db_host, database_name, schema_name,
            operation_perm, statement_type, statement_text, statement_truncated, statement_hash,
            decision, deny_reason, status, error_message, affected_rows, returned_rows, execution_id,
            masking_tag
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, ?18, ?19, ?20,
            ?21, ?22, ?23, ?24, ?25,
            ?26, ?27, ?28, ?29, ?30, ?31, ?32,
            ?33
        )",
        params![
            event_id,
            prev_hash,
            event_hash,
            ts_start_ms,
            ts_end_ms,
            duration_ms,
            user_id,
            username,
            role,
            session_id,
            client_ip,
            category,
            source,
            origin,
            connection_id,
            connection_name,
            db_type,
            db_host,
            database_name,
            schema_name,
            operation_perm,
            statement_type,
            statement_text,
            i64::from(statement_truncated),
            statement_hash,
            decision,
            deny_reason,
            status,
            error_message,
            affected_rows,
            returned_rows,
            execution_id,
            masking_tag,
        ],
    )
    .map_err(|e| format!("Failed to append audit event: {e}"))?;
    Ok(())
}

fn migrate_audit_events_masking_tag(conn: &rusqlite::Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(audit_events)")
        .map_err(|e| format!("Failed to inspect audit_events columns: {e}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("Failed to read audit_events columns: {e}"))?;
    let mut found = false;
    for row in rows {
        if row.map_err(|e| e.to_string())?.eq_ignore_ascii_case("masking_tag") {
            found = true;
            break;
        }
    }
    if !found {
        conn.execute("ALTER TABLE audit_events ADD COLUMN masking_tag TEXT NOT NULL DEFAULT ''", [])
            .map_err(|e| format!("Failed to migrate audit_events.masking_tag: {e}"))?;
    }
    Ok(())
}

fn recover_inflight_on_startup(conn: &mut rusqlite::Connection) -> Result<(), String> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    let inflight_rows = {
        let mut stmt = tx
            .prepare(
                "SELECT ticket_id, ts_start_ms, user_id, username, role, session_id, client_ip,
                        category, source, origin, connection_id, connection_name, db_type, db_host,
                        database_name, schema_name, operation_perm, statement_type,
                        statement_text, statement_truncated, statement_hash, execution_id
                 FROM audit_inflight ORDER BY ts_start_ms ASC",
            )
            .map_err(|e| e.to_string())?;
        let mapped = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                    r.get::<_, String>(15)?,
                    r.get::<_, String>(16)?,
                    r.get::<_, String>(17)?,
                    r.get::<_, String>(18)?,
                    r.get::<_, i64>(19)? != 0,
                    r.get::<_, String>(20)?,
                    r.get::<_, Option<String>>(21)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut vec = Vec::new();
        for item in mapped {
            vec.push(item.map_err(|e| e.to_string())?);
        }
        vec
    };

    if !inflight_rows.is_empty() {
        let now = now_unix_ms();
        for item in inflight_rows {
            let duration = now.saturating_sub(item.1);
            append_event_on_tx(
                &tx,
                &item.0,
                item.1,
                now,
                duration,
                &item.2,
                &item.3,
                &item.4,
                &item.5,
                item.6.as_deref(),
                &item.7,
                &item.8,
                &item.9,
                &item.10,
                &item.11,
                &item.12,
                &item.13,
                &item.14,
                &item.15,
                &item.16,
                &item.17,
                &item.18,
                item.19,
                &item.20,
                AuditDecision::Allowed.as_str(),
                None,
                AuditStatus::Interrupted.as_str(),
                Some("Process restarted while execution was in flight"),
                None,
                None,
                item.21.as_deref(),
                "",
            )?;
        }
        tx.execute("DELETE FROM audit_inflight", []).map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())
}

fn build_filter_where_clause(filter: &AuditQueryFilter) -> (String, Vec<Value>) {
    let mut clauses: Vec<&str> = Vec::new();
    let mut values: Vec<Value> = Vec::new();

    if let Some(ref uid) = filter.user_id.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("user_id = ?");
        values.push(Value::Text(uid.trim().to_string()));
    }
    if let Some(ref uname) = filter.username.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("username = ? COLLATE NOCASE");
        values.push(Value::Text(uname.trim().to_string()));
    }
    if let Some(ref cid) = filter.connection_id.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("connection_id = ?");
        values.push(Value::Text(cid.trim().to_string()));
    }
    if let Some(ref dbt) = filter.db_type.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("db_type = ? COLLATE NOCASE");
        values.push(Value::Text(dbt.trim().to_string()));
    }
    if let Some(ref dbn) = filter.database_name.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("database_name = ? COLLATE NOCASE");
        values.push(Value::Text(dbn.trim().to_string()));
    }
    if let Some(ref cat) = filter.category.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("category = ?");
        values.push(Value::Text(cat.trim().to_string()));
    }
    if let Some(ref perm) = filter.operation_perm.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("operation_perm = ?");
        values.push(Value::Text(perm.trim().to_string()));
    }
    if let Some(ref dec) = filter.decision.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("decision = ?");
        values.push(Value::Text(dec.trim().to_string()));
    }
    if let Some(ref st) = filter.status.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("status = ?");
        values.push(Value::Text(st.trim().to_string()));
    }
    if let Some(ref mm) = filter.masking_mode.as_ref().filter(|s| !s.trim().is_empty()) {
        match mm.trim().to_ascii_lowercase().as_str() {
            "plaintext" => clauses.push("masking_tag LIKE '%plaintext:%'"),
            "masked" => clauses.push("masking_tag LIKE '%masked:%'"),
            "any" => clauses.push("COALESCE(masking_tag, '') != ''"),
            _ => {}
        }
    }
    if let Some(from_ts) = filter.from_ts_ms {
        clauses.push("ts_start_ms >= ?");
        values.push(Value::Integer(from_ts));
    }
    if let Some(to_ts) = filter.to_ts_ms {
        clauses.push("ts_start_ms <= ?");
        values.push(Value::Integer(to_ts));
    }
    if !filter.include_metadata.unwrap_or(false) {
        clauses.push("origin != 'system_metadata'");
    }
    if let Some(ref kw) = filter.keyword.as_ref().filter(|s| !s.trim().is_empty()) {
        clauses.push("(statement_text LIKE ? OR connection_name LIKE ? OR error_message LIKE ?)");
        let pat = format!("%{}%", kw.trim());
        values.push(Value::Text(pat.clone()));
        values.push(Value::Text(pat.clone()));
        values.push(Value::Text(pat));
    }

    if clauses.is_empty() {
        (String::new(), values)
    } else {
        (format!("WHERE {}", clauses.join(" AND ")), values)
    }
}

fn map_audit_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEvent> {
    Ok(AuditEvent {
        seq: row.get(0)?,
        event_id: row.get(1)?,
        prev_hash: row.get(2)?,
        event_hash: row.get(3)?,
        ts_start_ms: row.get(4)?,
        ts_end_ms: row.get(5)?,
        duration_ms: row.get(6)?,
        user_id: row.get(7)?,
        username: row.get(8)?,
        role: row.get(9)?,
        session_id: row.get(10)?,
        client_ip: row.get(11)?,
        category: row.get(12)?,
        source: row.get(13)?,
        origin: row.get(14)?,
        connection_id: row.get(15)?,
        connection_name: row.get(16)?,
        db_type: row.get(17)?,
        db_host: row.get(18)?,
        database_name: row.get(19)?,
        schema_name: row.get(20)?,
        operation_perm: row.get(21)?,
        statement_type: row.get(22)?,
        statement_text: row.get(23)?,
        statement_truncated: row.get::<_, i64>(24)? != 0,
        statement_hash: row.get(25)?,
        decision: row.get(26)?,
        deny_reason: row.get(27)?,
        status: row.get(28)?,
        error_message: row.get(29)?,
        affected_rows: row.get(30)?,
        returned_rows: row.get(31)?,
        execution_id: row.get(32)?,
        masking_tag: {
            let tag: String = row.get(33)?;
            if tag.is_empty() {
                None
            } else {
                Some(tag)
            }
        },
    })
}
