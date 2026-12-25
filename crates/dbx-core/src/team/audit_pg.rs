// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL backend for `TeamAuditStore` in L2 Kubernetes Active-Active cluster deployments.
//!
//! Guarantees:
//! - **Fail-Closed Execution Gate**: `begin_execution` writes synchronously to PostgreSQL
//!   before any business query runs; database errors immediately block execution.
//! - **Gapless Multi-Pod SHA-256 Hash Chain**: `audit_chain_head` row-level lock (`FOR UPDATE`)
//!   serializes `seq` allocation (`1..=N` without `BIGSERIAL` rollback gaps) and `prev_hash -> event_hash`
//!   chaining across all concurrent Pods.
//! - **Pod-Scoped Crash Recovery**: `audit_inflight` tracks `pod_id` and `pod_prefix`, recovering
//!   only tickets from restarted/lease-expired Pods without interrupting live queries on healthy peers.

use tokio_postgres::types::ToSql;
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

use super::audit::{
    compute_event_hash, now_unix_ms, prepare_statement_for_audit, AuditChainVerifyResult, AuditConnectionFacet,
    AuditDbTypeFacet, AuditDecision, AuditEvent, AuditFacetsResponse, AuditFinishInput, AuditQueryFilter,
    AuditQueryPage, AuditStartInput, AuditStatus, AuditTicket, GENESIS_HASH,
};
use super::cluster::ClusterPgBridge;

const DEFAULT_CHAIN_ID: &str = "default";
const PG_AUDIT_SCHEMA_MIGRATION_LOCK_ID: i64 = 728_194_003;

#[derive(Clone)]
pub struct PgTeamAuditStore {
    pg: ClusterPgBridge,
    pod_id: String,
    pod_prefix: String,
    lease_ttl_ms: i64,
}

impl PgTeamAuditStore {
    pub async fn open(
        pg: ClusterPgBridge,
        pod_id: String,
        pod_prefix: String,
        lease_ttl_ms: i64,
    ) -> Result<Self, String> {
        let init_pod_id = pod_id.clone();
        let init_pod_prefix = pod_prefix.clone();
        pg.run_async(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| format!("Audit PostgreSQL checkout failed: {e}"))?;
            {
                let ddl_tx = client
                    .transaction()
                    .await
                    .map_err(|e| format!("Failed to start PostgreSQL audit migration transaction: {e}"))?;
                ddl_tx
                    .execute("SELECT pg_advisory_xact_lock($1)", &[&PG_AUDIT_SCHEMA_MIGRATION_LOCK_ID])
                    .await
                    .map_err(|e| format!("Failed to acquire PostgreSQL audit migration lock: {e}"))?;
                ddl_tx
                    .batch_execute(
                        "CREATE TABLE IF NOT EXISTS audit_chain_head (
                         chain_id TEXT PRIMARY KEY,
                         last_seq BIGINT NOT NULL,
                         last_hash TEXT NOT NULL
                     );

                     CREATE TABLE IF NOT EXISTS audit_inflight (
                         ticket_id TEXT PRIMARY KEY,
                         pod_id TEXT NOT NULL DEFAULT '',
                         pod_prefix TEXT NOT NULL DEFAULT '',
                         ts_start_ms BIGINT NOT NULL,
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
                         statement_truncated BIGINT NOT NULL DEFAULT 0,
                         statement_hash TEXT NOT NULL,
                         execution_id TEXT
                     );
                     CREATE INDEX IF NOT EXISTS idx_audit_inflight_pod
                         ON audit_inflight(pod_id);

                     CREATE TABLE IF NOT EXISTS audit_events (
                         seq BIGINT PRIMARY KEY,
                         event_id TEXT NOT NULL UNIQUE,
                         prev_hash TEXT NOT NULL,
                         event_hash TEXT NOT NULL,
                         ts_start_ms BIGINT NOT NULL,
                         ts_end_ms BIGINT NOT NULL,
                         duration_ms BIGINT NOT NULL,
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
                         statement_truncated BIGINT NOT NULL DEFAULT 0,
                         statement_hash TEXT NOT NULL,
                         decision TEXT NOT NULL,
                         deny_reason TEXT,
                         status TEXT NOT NULL,
                         error_message TEXT,
                         affected_rows BIGINT,
                         returned_rows BIGINT,
                         execution_id TEXT,
                         masking_tag TEXT NOT NULL DEFAULT ''
                     );
                     ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS masking_tag TEXT NOT NULL DEFAULT '';
                     CREATE INDEX IF NOT EXISTS idx_audit_events_ts
                         ON audit_events(ts_start_ms DESC);
                     CREATE INDEX IF NOT EXISTS idx_audit_events_user
                         ON audit_events(LOWER(username), ts_start_ms DESC);
                     CREATE INDEX IF NOT EXISTS idx_audit_events_conn
                         ON audit_events(connection_id, ts_start_ms DESC);
                     CREATE INDEX IF NOT EXISTS idx_audit_events_dbtype
                         ON audit_events(LOWER(db_type), ts_start_ms DESC);",
                    )
                    .await
                    .map_err(|e| format!("Failed to initialize PostgreSQL audit schema: {e}"))?;
                ddl_tx
                    .commit()
                    .await
                    .map_err(|e| format!("Failed to commit PostgreSQL audit schema migration: {e}"))?;
            }

            client
                .execute(
                    "INSERT INTO audit_chain_head (chain_id, last_seq, last_hash)
                     VALUES ($1, 0, $2)
                     ON CONFLICT (chain_id) DO NOTHING",
                    &[&DEFAULT_CHAIN_ID, &GENESIS_HASH],
                )
                .await
                .map_err(|e| format!("Failed to seed audit_chain_head: {e}"))?;

            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            recover_stale_inflight_pg_tx(&tx, &init_pod_id, &init_pod_prefix, lease_ttl_ms).await?;
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(())
        })
        .await?;

        Ok(Self { pg, pod_id, pod_prefix, lease_ttl_ms })
    }

    pub async fn sweep_dead_pod_inflight(&self) -> Result<(), String> {
        let pod_id = self.pod_id.clone();
        let pod_prefix = self.pod_prefix.clone();
        let ttl = self.lease_ttl_ms;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                recover_stale_inflight_pg_tx(&tx, &pod_id, &pod_prefix, ttl).await?;
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }

    pub fn begin_execution(&self, start: AuditStartInput) -> Result<AuditTicket, String> {
        let ticket_id = Uuid::new_v4().to_string();
        let ts_start_ms = now_unix_ms();
        let (redacted_statement, statement_truncated, statement_hash) =
            prepare_statement_for_audit(&start.statement_text);

        let tid = ticket_id.clone();
        let pod_id = self.pod_id.clone();
        let pod_prefix = self.pod_prefix.clone();
        let start_clone = start.clone();
        let redacted_clone = redacted_statement.clone();
        let hash_clone = statement_hash.clone();
        let trunc_i = i64::from(statement_truncated);

        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| format!("Audit gateway write failed (fail-closed): {e}"))?;
            let role_s = start_clone.principal.role.as_str();
            let cat_s = start_clone.category.as_str();
            let perm_s = start_clone.operation_perm.as_str();
            client
                .execute(
                    "INSERT INTO audit_inflight (
                        ticket_id, pod_id, pod_prefix, ts_start_ms, user_id, username, role, session_id, client_ip,
                        category, source, origin, connection_id, connection_name, db_type, db_host,
                        database_name, schema_name, operation_perm, statement_type,
                        statement_text, statement_truncated, statement_hash, execution_id
                    ) VALUES (
                        $1, $2, $3, $4, $5, $6, $7, $8, $9,
                        $10, $11, $12, $13, $14, $15, $16,
                        $17, $18, $19, $20,
                        $21, $22, $23, $24
                    )",
                    &[
                        &tid,
                        &pod_id,
                        &pod_prefix,
                        &ts_start_ms,
                        &start_clone.principal.user_id,
                        &start_clone.principal.username,
                        &role_s,
                        &start_clone.principal.session_id,
                        &start_clone.principal.client_ip,
                        &cat_s,
                        &start_clone.source,
                        &start_clone.origin,
                        &start_clone.connection_id,
                        &start_clone.connection_name,
                        &start_clone.db_type,
                        &start_clone.db_host,
                        &start_clone.database_name,
                        &start_clone.schema_name,
                        &perm_s,
                        &start_clone.statement_type,
                        &redacted_clone,
                        &trunc_i,
                        &hash_clone,
                        &start_clone.execution_id,
                    ],
                )
                .await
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
            masking_tag: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    pub fn finish_execution(&self, ticket: AuditTicket, finish: AuditFinishInput) -> Result<(), String> {
        let ts_end_ms = now_unix_ms().max(ticket.ts_start_ms);
        let duration_ms = finish.duration_ms_override.unwrap_or_else(|| ts_end_ms.saturating_sub(ticket.ts_start_ms));
        let masking_tag = ticket.current_masking_tag();

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| format!("Audit finalize checkout failed: {e}"))?;
            let tx = client.transaction().await.map_err(|e| format!("Audit finalize tx failed: {e}"))?;
            tx.execute("DELETE FROM audit_inflight WHERE ticket_id = $1", &[&ticket.ticket_id])
                .await
                .map_err(|e| e.to_string())?;

            append_event_pg_tx(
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
            )
            .await?;
            tx.commit().await.map_err(|e| format!("Audit finalize commit failed: {e}"))
        })
    }

    pub fn record_immediate(
        &self,
        start: AuditStartInput,
        decision: AuditDecision,
        deny_reason: Option<&str>,
        status: AuditStatus,
        error_message: Option<&str>,
    ) -> Result<(), String> {
        let ts = now_unix_ms();
        let event_id = Uuid::new_v4().to_string();
        let (redacted_statement, statement_truncated, statement_hash) =
            prepare_statement_for_audit(&start.statement_text);
        let deny_owned = deny_reason.map(str::to_string);
        let err_owned = error_message.map(str::to_string);

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| format!("Audit gateway write failed (fail-closed): {e}"))?;
            let tx =
                client.transaction().await.map_err(|e| format!("Audit gateway write failed (fail-closed): {e}"))?;
            append_event_pg_tx(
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
                deny_owned.as_deref(),
                status.as_str(),
                err_owned.as_deref(),
                None,
                None,
                start.execution_id.as_deref(),
                "",
            )
            .await?;
            tx.commit().await.map_err(|e| format!("Audit gateway write failed (fail-closed): {e}"))
        })?;

        crate::team::principal::mark_mcp_audit_recorded();
        Ok(())
    }

    pub fn query_events(&self, filter: &AuditQueryFilter) -> Result<AuditQueryPage, String> {
        let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
        let offset = filter.offset.unwrap_or(0);
        let filter_clone = filter.clone();

        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let (where_sql, mut params) = build_pg_filter_where_clause(&filter_clone);

            let count_sql = format!("SELECT COUNT(1) FROM audit_events {where_sql}");
            let count_refs: Vec<&(dyn ToSql + Sync)> =
                params.iter().map(|p| p.as_ref() as &(dyn ToSql + Sync)).collect();
            let total: i64 = client.query_one(&count_sql, &count_refs).await.map_err(|e| e.to_string())?.get(0);

            let limit_idx = params.len() + 1;
            let offset_idx = params.len() + 2;
            params.push(Box::new(limit as i64));
            params.push(Box::new(offset as i64));
            let list_refs: Vec<&(dyn ToSql + Sync)> =
                params.iter().map(|p| p.as_ref() as &(dyn ToSql + Sync)).collect();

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
                 LIMIT ${limit_idx} OFFSET ${offset_idx}"
            );

            let rows = client.query(&list_sql, &list_refs).await.map_err(|e| e.to_string())?;
            let items = rows.into_iter().map(|r| map_pg_audit_event_row(&r)).collect();
            Ok(AuditQueryPage { items, total, limit, offset })
        })
    }

    pub fn query_facets(&self, user_id: Option<&str>) -> Result<AuditFacetsResponse, String> {
        let uid_opt = user_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let (dbt_rows, conn_rows) = if let Some(ref uid) = uid_opt {
                let d_rows = client
                    .query(
                        "SELECT LOWER(TRIM(db_type)) AS dbt, COUNT(1) AS cnt, MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE user_id = $1
                           AND TRIM(db_type) != ''
                           AND LOWER(TRIM(db_type)) != 'unknown'
                           AND origin != 'system_metadata'
                         GROUP BY LOWER(TRIM(db_type))
                         ORDER BY last_ts DESC",
                        &[uid],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let c_rows = client
                    .query(
                        "SELECT connection_id,
                                COALESCE(NULLIF(TRIM(connection_name), ''), connection_id) AS cname,
                                LOWER(TRIM(db_type)) AS dbt,
                                COUNT(1) AS cnt,
                                MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE user_id = $1
                           AND TRIM(connection_id) != ''
                           AND origin != 'system_metadata'
                         GROUP BY connection_id, COALESCE(NULLIF(TRIM(connection_name), ''), connection_id), LOWER(TRIM(db_type))
                         ORDER BY last_ts DESC",
                        &[uid],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                (d_rows, c_rows)
            } else {
                let d_rows = client
                    .query(
                        "SELECT LOWER(TRIM(db_type)) AS dbt, COUNT(1) AS cnt, MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE TRIM(db_type) != ''
                           AND LOWER(TRIM(db_type)) != 'unknown'
                           AND origin != 'system_metadata'
                         GROUP BY LOWER(TRIM(db_type))
                         ORDER BY last_ts DESC",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let c_rows = client
                    .query(
                        "SELECT connection_id,
                                COALESCE(NULLIF(TRIM(connection_name), ''), connection_id) AS cname,
                                LOWER(TRIM(db_type)) AS dbt,
                                COUNT(1) AS cnt,
                                MAX(ts_start_ms) AS last_ts
                         FROM audit_events
                         WHERE TRIM(connection_id) != ''
                           AND origin != 'system_metadata'
                         GROUP BY connection_id, COALESCE(NULLIF(TRIM(connection_name), ''), connection_id), LOWER(TRIM(db_type))
                         ORDER BY last_ts DESC",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                (d_rows, c_rows)
            };

            let db_types = dbt_rows
                .into_iter()
                .map(|r| AuditDbTypeFacet { db_type: r.get(0), event_count: r.get(1), last_ts_ms: r.get(2) })
                .collect();

            // Merge multiple historical names/db_types per `connection_id` so facets match SQLite's `GROUP BY connection_id`.
            let mut merged_conns: Vec<AuditConnectionFacet> = Vec::new();
            for r in conn_rows {
                let cid: String = r.get(0);
                let cname: String = r.get(1);
                let dbt: String = r.get(2);
                let cnt: i64 = r.get(3);
                let last_ts: i64 = r.get(4);
                if let Some(existing) = merged_conns.iter_mut().find(|c| c.connection_id == cid) {
                    existing.event_count += cnt;
                    if last_ts > existing.last_ts_ms {
                        existing.last_ts_ms = last_ts;
                        existing.connection_name = cname;
                        existing.db_type = dbt;
                    }
                } else {
                    merged_conns.push(AuditConnectionFacet {
                        connection_id: cid,
                        connection_name: cname,
                        db_type: dbt,
                        event_count: cnt,
                        last_ts_ms: last_ts,
                    });
                }
            }
            merged_conns.sort_by(|a, b| b.last_ts_ms.cmp(&a.last_ts_ms));

            Ok(AuditFacetsResponse { db_types, connections: merged_conns })
        })
    }

    pub fn verify_hash_chain(&self, max_records: Option<usize>) -> Result<AuditChainVerifyResult, String> {
        let cap = max_records.unwrap_or(100_000).clamp(1, 500_000) as i64;
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let rows = client
                .query(
                    "SELECT seq, event_id, prev_hash, event_hash, ts_start_ms, ts_end_ms,
                            user_id, username, category, connection_id, db_type, database_name,
                            operation_perm, statement_hash, decision, status, COALESCE(masking_tag, '')
                     FROM audit_events
                     ORDER BY seq ASC
                     LIMIT $1",
                    &[&cap],
                )
                .await
                .map_err(|e| e.to_string())?;

            let mut expected_prev = GENESIS_HASH.to_string();
            let mut expected_seq: i64 = 1;
            let mut checked = 0usize;

            for row in rows {
                let seq: i64 = row.get(0);
                let event_id: String = row.get(1);
                let prev_hash: String = row.get(2);
                let event_hash: String = row.get(3);
                let ts_start: i64 = row.get(4);
                let ts_end: i64 = row.get(5);
                let user_id: String = row.get(6);
                let username: String = row.get(7);
                let category: String = row.get(8);
                let connection_id: String = row.get(9);
                let db_type: String = row.get(10);
                let database_name: String = row.get(11);
                let op_perm: String = row.get(12);
                let stmt_hash: String = row.get(13);
                let decision: String = row.get(14);
                let status: String = row.get(15);
                let masking_tag: String = row.get(16);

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

#[allow(clippy::too_many_arguments)]
async fn append_event_pg_tx(
    tx: &Transaction<'_>,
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
    let head_row = tx
        .query_one(
            "SELECT last_seq, last_hash FROM audit_chain_head WHERE chain_id = $1 FOR UPDATE",
            &[&DEFAULT_CHAIN_ID],
        )
        .await
        .map_err(|e| format!("Failed to lock audit_chain_head: {e}"))?;
    let last_seq: i64 = head_row.get(0);
    let prev_hash: String = head_row.get(1);
    let next_seq = last_seq + 1;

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
    let trunc_i = i64::from(statement_truncated);

    tx.execute(
        "INSERT INTO audit_events (
            seq, event_id, prev_hash, event_hash, ts_start_ms, ts_end_ms, duration_ms,
            user_id, username, role, session_id, client_ip, category, source, origin,
            connection_id, connection_name, db_type, db_host, database_name, schema_name,
            operation_perm, statement_type, statement_text, statement_truncated, statement_hash,
            decision, deny_reason, status, error_message, affected_rows, returned_rows, execution_id,
            masking_tag
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11, $12, $13, $14, $15,
            $16, $17, $18, $19, $20, $21,
            $22, $23, $24, $25, $26,
            $27, $28, $29, $30, $31, $32, $33,
            $34
        )",
        &[
            &next_seq,
            &event_id,
            &prev_hash,
            &event_hash,
            &ts_start_ms,
            &ts_end_ms,
            &duration_ms,
            &user_id,
            &username,
            &role,
            &session_id,
            &client_ip,
            &category,
            &source,
            &origin,
            &connection_id,
            &connection_name,
            &db_type,
            &db_host,
            &database_name,
            &schema_name,
            &operation_perm,
            &statement_type,
            &statement_text,
            &trunc_i,
            &statement_hash,
            &decision,
            &deny_reason,
            &status,
            &error_message,
            &affected_rows,
            &returned_rows,
            &execution_id,
            &masking_tag,
        ],
    )
    .await
    .map_err(|e| format!("Failed to append PostgreSQL audit event: {e}"))?;

    tx.execute(
        "UPDATE audit_chain_head SET last_seq = $1, last_hash = $2 WHERE chain_id = $3",
        &[&next_seq, &event_hash, &DEFAULT_CHAIN_ID],
    )
    .await
    .map_err(|e| format!("Failed to advance audit_chain_head: {e}"))?;

    Ok(())
}

async fn recover_stale_inflight_pg_tx(
    tx: &Transaction<'_>,
    current_pod_id: &str,
    current_pod_prefix: &str,
    lease_ttl_ms: i64,
) -> Result<(), String> {
    let now = now_unix_ms();
    let stale_cutoff = now - (lease_ttl_ms * 2);
    // Recover only inflight rows belonging to:
    // 1) An older boot of THIS Pod (`pod_prefix = current_pod_prefix AND pod_id != current_pod_id`), or
    // 2) An orphaned/crashed peer Pod whose heartbeat in `team_cluster_pods` has expired or disappeared.
    let rows = tx
        .query(
            "SELECT ticket_id, ts_start_ms, user_id, username, role, session_id, client_ip,
                    category, source, origin, connection_id, connection_name, db_type, db_host,
                    database_name, schema_name, operation_perm, statement_type,
                    statement_text, statement_truncated, statement_hash, execution_id
             FROM audit_inflight i
             WHERE (i.pod_prefix = $1 AND i.pod_id != $2)
                OR i.pod_id = ''
                OR NOT EXISTS (
                    SELECT 1 FROM team_cluster_pods p
                    WHERE p.pod_id = i.pod_id AND p.heartbeat_at_ms >= $3
                )
             ORDER BY i.ts_start_ms ASC
             FOR UPDATE SKIP LOCKED",
            &[&current_pod_prefix, &current_pod_id, &stale_cutoff],
        )
        .await
        .map_err(|e| e.to_string())?;

    for r in rows {
        let ticket_id: String = r.get(0);
        let ts_start: i64 = r.get(1);
        let duration = now.saturating_sub(ts_start);
        append_event_pg_tx(
            tx,
            &ticket_id,
            ts_start,
            now,
            duration,
            &r.get::<_, String>(2),
            &r.get::<_, String>(3),
            &r.get::<_, String>(4),
            &r.get::<_, String>(5),
            r.get::<_, Option<String>>(6).as_deref(),
            &r.get::<_, String>(7),
            &r.get::<_, String>(8),
            &r.get::<_, String>(9),
            &r.get::<_, String>(10),
            &r.get::<_, String>(11),
            &r.get::<_, String>(12),
            &r.get::<_, String>(13),
            &r.get::<_, String>(14),
            &r.get::<_, String>(15),
            &r.get::<_, String>(16),
            &r.get::<_, String>(17),
            &r.get::<_, String>(18),
            r.get::<_, i64>(19) != 0,
            &r.get::<_, String>(20),
            AuditDecision::Allowed.as_str(),
            None,
            AuditStatus::Interrupted.as_str(),
            Some("Pod restarted or lease expired while execution was in flight"),
            None,
            None,
            r.get::<_, Option<String>>(21).as_deref(),
            "",
        )
        .await?;
        tx.execute("DELETE FROM audit_inflight WHERE ticket_id = $1", &[&ticket_id])
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

type BoxedPgParam = Box<dyn ToSql + Sync + Send>;

fn build_pg_filter_where_clause(filter: &AuditQueryFilter) -> (String, Vec<BoxedPgParam>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<BoxedPgParam> = Vec::new();

    let mut push_text = |val: String| -> usize {
        params.push(Box::new(val));
        params.len()
    };

    if let Some(ref uid) = filter.user_id.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(uid.trim().to_string());
        clauses.push(format!("user_id = ${idx}"));
    }
    if let Some(ref uname) = filter.username.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(uname.trim().to_string());
        clauses.push(format!("LOWER(username) = LOWER(${idx})"));
    }
    if let Some(ref cid) = filter.connection_id.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(cid.trim().to_string());
        clauses.push(format!("connection_id = ${idx}"));
    }
    if let Some(ref dbt) = filter.db_type.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(dbt.trim().to_string());
        clauses.push(format!("LOWER(db_type) = LOWER(${idx})"));
    }
    if let Some(ref dbn) = filter.database_name.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(dbn.trim().to_string());
        clauses.push(format!("LOWER(database_name) = LOWER(${idx})"));
    }
    if let Some(ref cat) = filter.category.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(cat.trim().to_string());
        clauses.push(format!("category = ${idx}"));
    }
    if let Some(ref perm) = filter.operation_perm.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(perm.trim().to_string());
        clauses.push(format!("operation_perm = ${idx}"));
    }
    if let Some(ref dec) = filter.decision.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(dec.trim().to_string());
        clauses.push(format!("decision = ${idx}"));
    }
    if let Some(ref st) = filter.status.as_ref().filter(|s| !s.trim().is_empty()) {
        let idx = push_text(st.trim().to_string());
        clauses.push(format!("status = ${idx}"));
    }
    if let Some(ref mm) = filter.masking_mode.as_ref().filter(|s| !s.trim().is_empty()) {
        match mm.trim().to_ascii_lowercase().as_str() {
            "plaintext" => clauses.push("COALESCE(masking_tag, '') LIKE '%plaintext:%'".to_string()),
            "masked" => clauses.push("COALESCE(masking_tag, '') LIKE '%masked:%'".to_string()),
            "any" => clauses.push("COALESCE(masking_tag, '') != ''".to_string()),
            _ => {}
        }
    }
    if let Some(from_ts) = filter.from_ts_ms {
        params.push(Box::new(from_ts));
        clauses.push(format!("ts_start_ms >= ${}", params.len()));
    }
    if let Some(to_ts) = filter.to_ts_ms {
        params.push(Box::new(to_ts));
        clauses.push(format!("ts_start_ms <= ${}", params.len()));
    }
    if !filter.include_metadata.unwrap_or(false) {
        clauses.push("origin != 'system_metadata'".to_string());
    }
    if let Some(ref kw) = filter.keyword.as_ref().filter(|s| !s.trim().is_empty()) {
        let pat = format!("%{}%", kw.trim());
        params.push(Box::new(pat));
        let idx = params.len();
        clauses.push(format!(
            "(statement_text ILIKE ${idx} OR connection_name ILIKE ${idx} OR COALESCE(error_message, '') ILIKE ${idx})"
        ));
    }

    if clauses.is_empty() {
        (String::new(), params)
    } else {
        (format!("WHERE {}", clauses.join(" AND ")), params)
    }
}

fn map_pg_audit_event_row(row: &Row) -> AuditEvent {
    AuditEvent {
        seq: row.get(0),
        event_id: row.get(1),
        prev_hash: row.get(2),
        event_hash: row.get(3),
        ts_start_ms: row.get(4),
        ts_end_ms: row.get(5),
        duration_ms: row.get(6),
        user_id: row.get(7),
        username: row.get(8),
        role: row.get(9),
        session_id: row.get(10),
        client_ip: row.get(11),
        category: row.get(12),
        source: row.get(13),
        origin: row.get(14),
        connection_id: row.get(15),
        connection_name: row.get(16),
        db_type: row.get(17),
        db_host: row.get(18),
        database_name: row.get(19),
        schema_name: row.get(20),
        operation_perm: row.get(21),
        statement_type: row.get(22),
        statement_text: row.get(23),
        statement_truncated: row.get::<_, i64>(24) != 0,
        statement_hash: row.get(25),
        decision: row.get(26),
        deny_reason: row.get(27),
        status: row.get(28),
        error_message: row.get(29),
        affected_rows: row.get(30),
        returned_rows: row.get(31),
        execution_id: row.get(32),
        masking_tag: {
            let tag: String = row.get(33);
            if tag.is_empty() {
                None
            } else {
                Some(tag)
            }
        },
    }
}
