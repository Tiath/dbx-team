// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! Row-level incremental PostgreSQL replication for shared `Storage` (`dbx.db`) tables
//! in L2 Kubernetes multi-replica cluster deployments.
//!
//! Why this architecture:
//! - Preserves 100% compatibility with `dbx-core::storage::Storage` (~18.5k lines of SQLite
//!   business logic, AES-256-GCM `dbxenc1...` secret envelopes, tunnel profiles, AI configs,
//!   MCP policies, and saved SQL library) without invasive upstream SQL forks.
//! - Replicates at `(table_name, row_pk)` granularity with monotonic PG revisions (`rev`) and
//!   advisory transaction serialization (`pg_advisory_xact_lock`), so concurrent edits to
//!   different saved SQL files, connections, or settings across Pods merge cleanly without
//!   overwriting each other.
//! - Uses `sqlite3_total_changes` as an `O(1)` fast-path guard so read/query endpoints and
//!   Pod-local cache writes (`schema_cache`, `tab_runtime_cache`) incur zero PG traffic.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rusqlite::types::{Value as SqliteValue, ValueRef};
use rusqlite::{params_from_iter, Connection as SqliteConn, TransactionBehavior};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::storage::Storage;

use super::cluster::{now_unix_ms, ClusterPgBridge, CLUSTER_NOTIFY_CHANNEL};

const PG_STORAGE_SYNC_LOCK_ID: i64 = 728_194_010;
const STORAGE_META_SCOPE: &str = "default";

/// Shared `dbx.db` tables replicated across cluster Pods.
/// Excluded intentionally:
/// - `data_migrations`: Pod-local migration preflight cache/paths.
/// - `schema_cache`, `tab_runtime_cache`: Pod-local ephemeral UI caches.
/// - `history`: Redirected to `TeamAuditStore` in Team Mode.
pub const REPLICATED_STORAGE_TABLES: &[&str] = &[
    "connections",
    "connection_secrets",
    "tunnel_profiles",
    "app_settings",
    "app_state",
    "sidebar_layout",
    "table_vgroups",
    "ai_config",
    "ai_provider_configs",
    "ai_configs",
    "ai_conversations",
    "prompt_templates",
    "mq_token_records",
    "saved_sql_folders",
    "saved_sql_files",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v")]
enum CellVal {
    #[serde(rename = "n")]
    Null,
    #[serde(rename = "i")]
    Int(i64),
    #[serde(rename = "f")]
    Float(f64),
    #[serde(rename = "s")]
    Text(String),
    #[serde(rename = "b")]
    Blob(String),
}

impl CellVal {
    fn from_ref(v: ValueRef<'_>) -> Self {
        match v {
            ValueRef::Null => Self::Null,
            ValueRef::Integer(i) => Self::Int(i),
            ValueRef::Real(f) => Self::Float(f),
            ValueRef::Text(bytes) => Self::Text(String::from_utf8_lossy(bytes).into_owned()),
            ValueRef::Blob(bytes) => Self::Blob(BASE64.encode(bytes)),
        }
    }

    fn to_sqlite(&self) -> Result<SqliteValue, String> {
        Ok(match self {
            Self::Null => SqliteValue::Null,
            Self::Int(i) => SqliteValue::Integer(*i),
            Self::Float(f) => SqliteValue::Real(*f),
            Self::Text(s) => SqliteValue::Text(s.clone()),
            Self::Blob(b64) => {
                let bytes = BASE64.decode(b64).map_err(|e| format!("Invalid replicated BLOB base64: {e}"))?;
                SqliteValue::Blob(bytes)
            }
        })
    }
}

#[derive(Debug, Clone)]
struct TableSpec {
    columns: Vec<String>,
    pk_indices: Vec<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct StoragePullReport {
    pub changed_tables: HashSet<String>,
    pub applied_rows: usize,
    pub new_rev: i64,
}

impl StoragePullReport {
    pub fn connections_changed(&self) -> bool {
        self.changed_tables.contains("connections")
            || self.changed_tables.contains("connection_secrets")
            || self.changed_tables.contains("tunnel_profiles")
    }

    pub fn settings_changed(&self) -> bool {
        self.changed_tables.contains("app_settings") || self.changed_tables.contains("app_state")
    }
}

#[derive(Default)]
struct ReplicatorState {
    local_rev: i64,
    baseline: HashMap<(String, String), String>,
    last_sqlite_changes: u64,
}

pub struct StorageReplicator {
    pg: ClusterPgBridge,
    pod_id: String,
    state: Mutex<ReplicatorState>,
}

impl StorageReplicator {
    pub async fn open(pg: ClusterPgBridge, pod_id: String) -> Result<Arc<Self>, String> {
        pg.run_async(|pool| async move {
            let mut client = pool.get().await.map_err(|e| format!("Storage replicator PG checkout failed: {e}"))?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| format!("Failed to start PostgreSQL storage replication schema transaction: {e}"))?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&PG_STORAGE_SYNC_LOCK_ID])
                .await
                .map_err(|e| format!("Failed to acquire PostgreSQL storage replication schema lock: {e}"))?;
            tx.batch_execute(
                "CREATE TABLE IF NOT EXISTS team_cluster_storage_meta (
                     scope_id TEXT PRIMARY KEY,
                     current_rev BIGINT NOT NULL DEFAULT 0,
                     updated_at_ms BIGINT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS team_cluster_storage_rows (
                     table_name TEXT NOT NULL,
                     row_pk TEXT NOT NULL,
                     row_json TEXT NOT NULL,
                     deleted BOOLEAN NOT NULL DEFAULT FALSE,
                     rev BIGINT NOT NULL,
                     updated_by_pod TEXT NOT NULL,
                     updated_at_ms BIGINT NOT NULL,
                     PRIMARY KEY (table_name, row_pk)
                 );
                 CREATE INDEX IF NOT EXISTS idx_team_cluster_storage_rows_rev
                     ON team_cluster_storage_rows(rev ASC);",
            )
            .await
            .map_err(|e| format!("Failed to initialize PostgreSQL storage replication schema: {e}"))?;

            tx.execute(
                "INSERT INTO team_cluster_storage_meta (scope_id, current_rev, updated_at_ms)
                 VALUES ($1, 0, 0)
                 ON CONFLICT (scope_id) DO NOTHING",
                &[&STORAGE_META_SCOPE],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| format!("Failed to commit PostgreSQL storage replication schema: {e}"))?;
            Ok(())
        })
        .await?;

        Ok(Arc::new(Self { pg, pod_id, state: Mutex::new(ReplicatorState::default()) }))
    }

    /// Synchronize initial state on Pod startup:
    /// - If PostgreSQL already holds cluster state (`current_rev > 0`), hydrate local `dbx.db` from PG.
    /// - If PostgreSQL is empty (`current_rev == 0`) and local `dbx.db` has pre-existing rows
    ///   (e.g. upgrading a single-node SQLite deployment to L2 cluster mode), seed PG at `rev = 1`.
    pub async fn bootstrap(&self, storage: &Storage) -> Result<StoragePullReport, String> {
        let mut guard = self.state.lock().await;
        let local_snapshot = storage.with_raw_sqlite_connection(|conn| snapshot_replicated_tables(conn))?;

        let pod_id = self.pod_id.clone();
        let local_for_seed = local_snapshot.0.clone();

        let (remote_rev, remote_rows, seeded) = self
            .pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                tx.execute("SELECT pg_advisory_xact_lock($1)", &[&PG_STORAGE_SYNC_LOCK_ID])
                    .await
                    .map_err(|e| e.to_string())?;

                let current_rev: i64 = tx
                    .query_one(
                        "SELECT current_rev FROM team_cluster_storage_meta WHERE scope_id = $1 FOR UPDATE",
                        &[&STORAGE_META_SCOPE],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    .get(0);

                if current_rev == 0 && !local_for_seed.is_empty() {
                    let now = now_unix_ms();
                    let seed_rev: i64 = 1;
                    for ((table_name, row_pk), row_json) in &local_for_seed {
                        tx.execute(
                            "INSERT INTO team_cluster_storage_rows
                             (table_name, row_pk, row_json, deleted, rev, updated_by_pod, updated_at_ms)
                             VALUES ($1, $2, $3, FALSE, $4, $5, $6)
                             ON CONFLICT (table_name, row_pk) DO UPDATE
                             SET row_json = EXCLUDED.row_json,
                                 deleted = FALSE,
                                 rev = EXCLUDED.rev,
                                 updated_by_pod = EXCLUDED.updated_by_pod,
                                 updated_at_ms = EXCLUDED.updated_at_ms",
                            &[table_name, row_pk, row_json, &seed_rev, &pod_id, &now],
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                    tx.execute(
                        "UPDATE team_cluster_storage_meta SET current_rev = $1, updated_at_ms = $2 WHERE scope_id = $3",
                        &[&seed_rev, &now, &STORAGE_META_SCOPE],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    tx.commit().await.map_err(|e| e.to_string())?;
                    return Ok((seed_rev, Vec::new(), true));
                }

                let rows = if current_rev > 0 {
                    let pg_rows = tx
                        .query(
                            "SELECT table_name, row_pk, row_json
                             FROM team_cluster_storage_rows
                             WHERE deleted = FALSE
                             ORDER BY rev ASC",
                            &[],
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    pg_rows
                        .into_iter()
                        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1), r.get::<_, String>(2)))
                        .collect()
                } else {
                    Vec::new()
                };
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok((current_rev, rows, false))
            })
            .await?;

        if seeded || remote_rev == 0 {
            guard.local_rev = remote_rev;
            guard.baseline = local_snapshot.0;
            guard.last_sqlite_changes = local_snapshot.1;
            return Ok(StoragePullReport { changed_tables: HashSet::new(), applied_rows: 0, new_rev: remote_rev });
        }

        let mut changed_tables = HashSet::new();
        let applied_rows = remote_rows.len();
        let mut next_baseline = HashMap::with_capacity(applied_rows);
        for (t, pk, json) in &remote_rows {
            changed_tables.insert(t.clone());
            next_baseline.insert((t.clone(), pk.clone()), json.clone());
        }

        let total_changes = storage.with_raw_sqlite_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
            for &table in REPLICATED_STORAGE_TABLES {
                if table_exists(&tx, table)? {
                    tx.execute(&format!("DELETE FROM \"{table}\""), []).map_err(|e| e.to_string())?;
                }
            }
            let mut specs: HashMap<String, TableSpec> = HashMap::new();
            for (table_name, _pk, row_json) in &remote_rows {
                let spec = match specs.get(table_name) {
                    Some(s) => s,
                    None => {
                        if let Some(loaded) = inspect_table_spec(&tx, table_name)? {
                            specs.insert(table_name.clone(), loaded);
                            specs.get(table_name).unwrap()
                        } else {
                            continue;
                        }
                    }
                };
                apply_row_upsert(&tx, table_name, spec, row_json)?;
            }
            tx.commit().map_err(|e| e.to_string())?;
            Ok(conn.total_changes() as u64)
        })?;

        guard.local_rev = remote_rev;
        guard.baseline = next_baseline;
        guard.last_sqlite_changes = total_changes;

        Ok(StoragePullReport { changed_tables, applied_rows, new_rev: remote_rev })
    }

    /// Check for local SQLite mutations to replicated tables and push row-level deltas to PostgreSQL.
    /// Fast-paths in `O(1)` when `sqlite3_total_changes` has not moved.
    pub async fn push_local_mutations(&self, storage: &Storage) -> Result<Option<i64>, String> {
        let mut guard = self.state.lock().await;
        let current_changes = storage.with_raw_sqlite_connection(|conn| Ok(conn.total_changes() as u64))?;
        if current_changes == guard.last_sqlite_changes {
            return Ok(None);
        }

        let (current_map, observed_changes) =
            storage.with_raw_sqlite_connection(|conn| snapshot_replicated_tables(conn))?;

        let mut upserts: Vec<(String, String, String)> = Vec::new();
        let mut deletes: Vec<(String, String)> = Vec::new();
        let mut touched_keys: HashSet<(String, String)> = HashSet::new();
        let mut changed_tables: Vec<String> = Vec::new();

        for (k, row_json) in &current_map {
            let differs = guard.baseline.get(k).is_none_or(|prev| prev != row_json);
            if differs {
                upserts.push((k.0.clone(), k.1.clone(), row_json.clone()));
                touched_keys.insert(k.clone());
                if !changed_tables.contains(&k.0) {
                    changed_tables.push(k.0.clone());
                }
            }
        }
        for k in guard.baseline.keys() {
            if !current_map.contains_key(k) {
                deletes.push((k.0.clone(), k.1.clone()));
                touched_keys.insert(k.clone());
                if !changed_tables.contains(&k.0) {
                    changed_tables.push(k.0.clone());
                }
            }
        }

        if upserts.is_empty() && deletes.is_empty() {
            guard.last_sqlite_changes = observed_changes;
            return Ok(None);
        }

        let base_rev = guard.local_rev;
        let pod_id = self.pod_id.clone();
        let event_payload = serde_json::json!({
            "tables": changed_tables,
            "pod": pod_id,
        })
        .to_string();

        let (new_rev, missed_peer_rows) = self
            .pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                tx.execute("SELECT pg_advisory_xact_lock($1)", &[&PG_STORAGE_SYNC_LOCK_ID])
                    .await
                    .map_err(|e| e.to_string())?;

                let current_rev: i64 = tx
                    .query_one(
                        "SELECT current_rev FROM team_cluster_storage_meta WHERE scope_id = $1 FOR UPDATE",
                        &[&STORAGE_META_SCOPE],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    .get(0);

                let peer_rows = if current_rev > base_rev {
                    let rows = tx
                        .query(
                            "SELECT table_name, row_pk, row_json, deleted
                             FROM team_cluster_storage_rows
                             WHERE rev > $1
                             ORDER BY rev ASC",
                            &[&base_rev],
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    rows.into_iter()
                        .map(|r| {
                            (r.get::<_, String>(0), r.get::<_, String>(1), r.get::<_, String>(2), r.get::<_, bool>(3))
                        })
                        .collect()
                } else {
                    Vec::new()
                };

                let next_rev = current_rev + 1;
                let now = now_unix_ms();

                for (table_name, row_pk, row_json) in &upserts {
                    tx.execute(
                        "INSERT INTO team_cluster_storage_rows
                         (table_name, row_pk, row_json, deleted, rev, updated_by_pod, updated_at_ms)
                         VALUES ($1, $2, $3, FALSE, $4, $5, $6)
                         ON CONFLICT (table_name, row_pk) DO UPDATE
                         SET row_json = EXCLUDED.row_json,
                             deleted = FALSE,
                             rev = EXCLUDED.rev,
                             updated_by_pod = EXCLUDED.updated_by_pod,
                             updated_at_ms = EXCLUDED.updated_at_ms",
                        &[table_name, row_pk, row_json, &next_rev, &pod_id, &now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }

                for (table_name, row_pk) in &deletes {
                    let empty_obj = "{}";
                    tx.execute(
                        "INSERT INTO team_cluster_storage_rows
                         (table_name, row_pk, row_json, deleted, rev, updated_by_pod, updated_at_ms)
                         VALUES ($1, $2, $3, TRUE, $4, $5, $6)
                         ON CONFLICT (table_name, row_pk) DO UPDATE
                         SET row_json = EXCLUDED.row_json,
                             deleted = TRUE,
                             rev = EXCLUDED.rev,
                             updated_by_pod = EXCLUDED.updated_by_pod,
                             updated_at_ms = EXCLUDED.updated_at_ms",
                        &[table_name, row_pk, &empty_obj, &next_rev, &pod_id, &now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }

                tx.execute(
                    "UPDATE team_cluster_storage_meta SET current_rev = $1, updated_at_ms = $2 WHERE scope_id = $3",
                    &[&next_rev, &now, &STORAGE_META_SCOPE],
                )
                .await
                .map_err(|e| e.to_string())?;

                let ev_kind = "storage_sync";
                let ev_row = tx
                    .query_one(
                        "INSERT INTO team_cluster_events (created_at_ms, pod_id, kind, payload_json)
                         VALUES ($1, $2, $3, $4)
                         RETURNING seq",
                        &[&now, &pod_id, &ev_kind, &event_payload],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let ev_seq: i64 = ev_row.get(0);
                let notify_msg = ev_seq.to_string();
                let _ = tx.execute("SELECT pg_notify($1, $2)", &[&CLUSTER_NOTIFY_CHANNEL, &notify_msg]).await;

                tx.commit().await.map_err(|e| e.to_string())?;
                Ok((next_rev, peer_rows))
            })
            .await?;

        let mut merged_baseline = current_map;
        let non_conflicting_peer: Vec<(String, String, String, bool)> = missed_peer_rows
            .into_iter()
            .filter(|(t, pk, _, _)| !touched_keys.contains(&(t.clone(), pk.clone())))
            .collect();

        let final_changes = if !non_conflicting_peer.is_empty() {
            for (t, pk, json, deleted) in &non_conflicting_peer {
                if *deleted {
                    merged_baseline.remove(&(t.clone(), pk.clone()));
                } else {
                    merged_baseline.insert((t.clone(), pk.clone()), json.clone());
                }
            }
            storage.with_raw_sqlite_connection(|conn| {
                apply_delta_rows_to_sqlite(conn, &non_conflicting_peer)?;
                Ok(conn.total_changes() as u64)
            })?
        } else {
            observed_changes
        };

        guard.baseline = merged_baseline;
        guard.local_rev = new_rev;
        guard.last_sqlite_changes = final_changes;
        Ok(Some(new_rev))
    }

    /// Pull incremental row changes (`rev > local_rev`) committed by peer Pods in PostgreSQL.
    pub async fn pull_remote_changes(&self, storage: &Storage) -> Result<StoragePullReport, String> {
        let mut guard = self.state.lock().await;
        let since_rev = guard.local_rev;

        let deltas = self
            .pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let rows = client
                    .query(
                        "SELECT rev, table_name, row_pk, row_json, deleted
                         FROM team_cluster_storage_rows
                         WHERE rev > $1
                         ORDER BY rev ASC",
                        &[&since_rev],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    out.push((
                        r.get::<_, i64>(0),
                        r.get::<_, String>(1),
                        r.get::<_, String>(2),
                        r.get::<_, String>(3),
                        r.get::<_, bool>(4),
                    ));
                }
                Ok(out)
            })
            .await?;

        if deltas.is_empty() {
            return Ok(StoragePullReport { changed_tables: HashSet::new(), applied_rows: 0, new_rev: since_rev });
        }

        let mut max_rev = since_rev;
        let mut changed_tables = HashSet::new();
        let mut to_apply = Vec::with_capacity(deltas.len());

        for (rev, table_name, row_pk, row_json, deleted) in deltas {
            if rev > max_rev {
                max_rev = rev;
            }
            changed_tables.insert(table_name.clone());
            if deleted {
                guard.baseline.remove(&(table_name.clone(), row_pk.clone()));
            } else {
                guard.baseline.insert((table_name.clone(), row_pk.clone()), row_json.clone());
            }
            to_apply.push((table_name, row_pk, row_json, deleted));
        }

        let applied_rows = to_apply.len();
        let final_changes = storage.with_raw_sqlite_connection(|conn| {
            apply_delta_rows_to_sqlite(conn, &to_apply)?;
            Ok(conn.total_changes() as u64)
        })?;

        guard.local_rev = max_rev;
        guard.last_sqlite_changes = final_changes;

        Ok(StoragePullReport { changed_tables, applied_rows, new_rev: max_rev })
    }
}

fn table_exists(conn: &SqliteConn, table_name: &str) -> Result<bool, String> {
    let exists: i64 = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)", [table_name], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())?;
    Ok(exists != 0)
}

fn inspect_table_spec(conn: &SqliteConn, table_name: &str) -> Result<Option<TableSpec>, String> {
    if !table_exists(conn, table_name)? {
        return Ok(None);
    }
    let mut stmt = conn.prepare(&format!("PRAGMA table_info(\"{table_name}\")")).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(5)?))).map_err(|e| e.to_string())?;

    let mut columns = Vec::new();
    let mut pks_with_order: Vec<(i64, usize)> = Vec::new();
    for (idx, row) in rows.enumerate() {
        let (col_name, pk_ord) = row.map_err(|e| e.to_string())?;
        if pk_ord > 0 {
            pks_with_order.push((pk_ord, idx));
        }
        columns.push(col_name);
    }
    if columns.is_empty() || pks_with_order.is_empty() {
        return Ok(None);
    }
    pks_with_order.sort_by_key(|(ord, _)| *ord);
    let pk_indices = pks_with_order.into_iter().map(|(_, idx)| idx).collect();
    Ok(Some(TableSpec { columns, pk_indices }))
}

fn snapshot_replicated_tables(conn: &SqliteConn) -> Result<(HashMap<(String, String), String>, u64), String> {
    let mut map = HashMap::new();
    for &table in REPLICATED_STORAGE_TABLES {
        let Some(spec) = inspect_table_spec(conn, table)? else {
            continue;
        };
        let quoted_cols = spec.columns.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", ");
        let sql = format!("SELECT {quoted_cols} FROM \"{table}\"");
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let col_count = spec.columns.len();
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let mut cells = Vec::with_capacity(col_count);
            let mut obj = BTreeMap::new();
            for (idx, col_name) in spec.columns.iter().enumerate() {
                let vref = row.get_ref(idx).map_err(|e| e.to_string())?;
                let cell = CellVal::from_ref(vref);
                cells.push(cell.clone());
                obj.insert(col_name.clone(), cell);
            }
            let pk_cells: Vec<&CellVal> = spec.pk_indices.iter().map(|&i| &cells[i]).collect();
            let row_pk = serde_json::to_string(&pk_cells).map_err(|e| e.to_string())?;
            let row_json = serde_json::to_string(&obj).map_err(|e| e.to_string())?;
            map.insert((table.to_string(), row_pk), row_json);
        }
    }
    Ok((map, conn.total_changes() as u64))
}

fn apply_delta_rows_to_sqlite(conn: &mut SqliteConn, deltas: &[(String, String, String, bool)]) -> Result<(), String> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    let mut specs: HashMap<String, TableSpec> = HashMap::new();
    for (table_name, row_pk, row_json, deleted) in deltas {
        if !REPLICATED_STORAGE_TABLES.contains(&table_name.as_str()) {
            continue;
        }
        if !specs.contains_key(table_name) {
            if let Some(loaded) = inspect_table_spec(&tx, table_name)? {
                specs.insert(table_name.clone(), loaded);
            } else {
                continue;
            }
        }
        let spec = specs.get(table_name).unwrap();
        if *deleted {
            apply_row_delete(&tx, table_name, spec, row_pk)?;
        } else {
            apply_row_upsert(&tx, table_name, spec, row_json)?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

fn apply_row_upsert(conn: &SqliteConn, table_name: &str, spec: &TableSpec, row_json: &str) -> Result<(), String> {
    let parsed: BTreeMap<String, CellVal> =
        serde_json::from_str(row_json).map_err(|e| format!("Invalid replicated row JSON for '{table_name}': {e}"))?;
    let mut col_names = Vec::new();
    let mut values = Vec::new();
    for col in &spec.columns {
        if let Some(cell) = parsed.get(col) {
            col_names.push(format!("\"{col}\""));
            values.push(cell.to_sqlite()?);
        }
    }
    if col_names.is_empty() {
        return Ok(());
    }
    let placeholders = (1..=col_names.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    let sql = format!("INSERT OR REPLACE INTO \"{table_name}\" ({}) VALUES ({placeholders})", col_names.join(", "));
    conn.execute(&sql, params_from_iter(values.iter()))
        .map_err(|e| format!("Failed to upsert replicated row in '{table_name}': {e}"))?;
    Ok(())
}

fn apply_row_delete(conn: &SqliteConn, table_name: &str, spec: &TableSpec, row_pk: &str) -> Result<(), String> {
    let pk_vals: Vec<CellVal> =
        serde_json::from_str(row_pk).map_err(|e| format!("Invalid replicated PK JSON for '{table_name}': {e}"))?;
    if pk_vals.len() != spec.pk_indices.len() {
        return Ok(());
    }
    let mut clauses = Vec::with_capacity(pk_vals.len());
    let mut values = Vec::with_capacity(pk_vals.len());
    for (pos, &col_idx) in spec.pk_indices.iter().enumerate() {
        let col_name = &spec.columns[col_idx];
        clauses.push(format!("\"{col_name}\" = ?{}", pos + 1));
        values.push(pk_vals[pos].to_sqlite()?);
    }
    let sql = format!("DELETE FROM \"{table_name}\" WHERE {}", clauses.join(" AND "));
    conn.execute(&sql, params_from_iter(values.iter()))
        .map_err(|e| format!("Failed to delete replicated row from '{table_name}': {e}"))?;
    Ok(())
}
