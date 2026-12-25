// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL backend for `BackupStore` in L2 Kubernetes multi-replica cluster deployments.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::Utc;
use serde::{de::DeserializeOwned, Serialize};
use tokio_postgres::Transaction;

use crate::team::ClusterPgBridge;

use super::models::*;
use super::store::BackupSnapshot;

fn encode(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}

fn decode<T: DeserializeOwned>(value: String) -> Result<T, String> {
    serde_json::from_str(&value).map_err(|e| e.to_string())
}

const PG_BACKUP_SCHEMA_MIGRATION_LOCK_ID: i64 = 728_194_005;

#[derive(Clone)]
pub struct PgBackupStore {
    pg: ClusterPgBridge,
    schema_ready: Arc<AtomicBool>,
}

impl PgBackupStore {
    pub fn new(pg: ClusterPgBridge) -> Self {
        Self { pg, schema_ready: Arc::new(AtomicBool::new(false)) }
    }

    async fn ensure_schema(&self) -> Result<(), String> {
        if self.schema_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        self.pg
            .run_async(|pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                tx.execute("SELECT pg_advisory_xact_lock($1)", &[&PG_BACKUP_SCHEMA_MIGRATION_LOCK_ID])
                    .await
                    .map_err(|e| format!("Failed to acquire PostgreSQL backup store schema lock: {e}"))?;
                tx.batch_execute(
                    "CREATE TABLE IF NOT EXISTS team_backup_schedules (
                         id TEXT PRIMARY KEY,
                         payload TEXT NOT NULL
                     );
                     CREATE TABLE IF NOT EXISTS team_backup_runs (
                         id TEXT PRIMARY KEY,
                         schedule_id TEXT,
                         state TEXT NOT NULL,
                         payload TEXT NOT NULL,
                         job TEXT,
                         created_at TEXT NOT NULL,
                         cancel BIGINT NOT NULL DEFAULT 0
                     );
                     CREATE INDEX IF NOT EXISTS idx_team_backup_runs_pending
                         ON team_backup_runs(state, created_at);
                     CREATE TABLE IF NOT EXISTS team_backup_metadata (
                         key TEXT PRIMARY KEY,
                         value TEXT NOT NULL
                     );",
                )
                .await
                .map_err(|e| format!("Failed to initialize PostgreSQL backup store schema: {e}"))?;
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(())
            })
            .await?;
        self.schema_ready.store(true, Ordering::Release);
        Ok(())
    }

    pub async fn snapshot(&self) -> Result<BackupSnapshot, String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(|pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let s_rows = client
                    .query("SELECT payload FROM team_backup_schedules ORDER BY id", &[])
                    .await
                    .map_err(|e| e.to_string())?;
                let mut schedules = Vec::with_capacity(s_rows.len());
                for r in s_rows {
                    schedules.push(decode(r.get::<_, String>(0))?);
                }

                let r_rows = client
                    .query("SELECT payload FROM team_backup_runs ORDER BY created_at DESC, id DESC", &[])
                    .await
                    .map_err(|e| e.to_string())?;
                let mut runs = Vec::with_capacity(r_rows.len());
                for r in r_rows {
                    runs.push(decode(r.get::<_, String>(0))?);
                }

                let q_rows = client
                    .query("SELECT id FROM team_backup_runs WHERE state = 'queued'", &[])
                    .await
                    .map_err(|e| e.to_string())?;
                let queued_run_ids = q_rows.into_iter().map(|r| r.get::<_, String>(0)).collect();

                let migrated: bool = client
                    .query_one("SELECT EXISTS(SELECT 1 FROM team_backup_metadata WHERE key = 'migrated')", &[])
                    .await
                    .map_err(|e| e.to_string())?
                    .get(0);
                let heartbeat = client
                    .query_opt("SELECT value FROM team_backup_metadata WHERE key = 'heartbeat'", &[])
                    .await
                    .map_err(|e| e.to_string())?
                    .map(|r| r.get::<_, String>(0));

                Ok(BackupSnapshot { schedules, runs, queued_run_ids, migrated, heartbeat })
            })
            .await
    }

    pub async fn save_schedule(&self, mut value: BackupSchedule) -> Result<BackupSchedule, String> {
        value.validate()?;
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                if active_pg(&tx, &value.id).await? {
                    return Err("Cannot edit a running backup schedule".into());
                }
                let old = tx
                    .query_opt("SELECT payload FROM team_backup_schedules WHERE id = $1 FOR UPDATE", &[&value.id])
                    .await
                    .map_err(|e| e.to_string())?
                    .map(|r| r.get::<_, String>(0));
                let now = Utc::now();
                let mut timing_changed = true;
                if let Some(old) = old {
                    let old: BackupSchedule = decode(old)?;
                    if old.updated_at != value.updated_at {
                        return Err("Backup schedule changed; reload before saving".into());
                    }
                    timing_changed = old.frequency != value.frequency
                        || old.interval_hours != value.interval_hours
                        || old.time_of_day != value.time_of_day
                        || old.weekday != value.weekday
                        || old.time_zone != value.time_zone
                        || (!old.enabled && value.enabled);
                    value.created_at = old.created_at;
                    value.last_run_at = old.last_run_at;
                    value.last_run_status = old.last_run_status;
                    value.next_run_at = old.next_run_at;
                } else {
                    value.created_at = now.to_rfc3339();
                    value.last_run_at = None;
                    value.last_run_status = None;
                }
                if timing_changed {
                    value.next_run_at = value.next_after(now)?.to_rfc3339();
                }
                value.updated_at = now.to_rfc3339();
                let encoded = encode(&value)?;
                tx.execute(
                    "INSERT INTO team_backup_schedules (id, payload) VALUES ($1, $2)
                     ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload",
                    &[&value.id, &encoded],
                )
                .await
                .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(value)
            })
            .await
    }

    pub async fn delete_schedule(&self, id: String) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                if active_pg(&tx, &id).await? {
                    return Err("Cannot delete a running backup schedule".into());
                }
                tx.execute("DELETE FROM team_backup_schedules WHERE id = $1", &[&id])
                    .await
                    .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }

    pub async fn migrate(&self, migration: Migration) -> Result<(), String> {
        if migration.schedules.len() > 1000 || migration.runs.len() > 10_000 {
            return Err("Backup migration is too large".into());
        }
        for schedule in &migration.schedules {
            schedule.validate()?;
        }
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let done: bool = tx
                    .query_one("SELECT EXISTS(SELECT 1 FROM team_backup_metadata WHERE key = 'migrated')", &[])
                    .await
                    .map_err(|e| e.to_string())?
                    .get(0);
                if done {
                    return Ok(());
                }
                for mut schedule in migration.schedules {
                    if chrono::DateTime::parse_from_rfc3339(&schedule.next_run_at).is_err() {
                        schedule.next_run_at = schedule.next_after(Utc::now())?.to_rfc3339();
                    }
                    let enc = encode(&schedule)?;
                    tx.execute(
                        "INSERT INTO team_backup_schedules (id, payload) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING",
                        &[&schedule.id, &enc],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }
                for mut run in migration.runs {
                    if run.status == "running" {
                        run.status = "failed".into();
                        run.error = Some("Backup interrupted before migration".into());
                        run.completed_at = Some(Utc::now().to_rfc3339());
                    }
                    if !matches!(run.status.as_str(), "success" | "failed" | "cancelled") {
                        return Err("Invalid migrated backup status".into());
                    }
                    let enc = encode(&run)?;
                    tx.execute(
                        "INSERT INTO team_backup_runs (id, schedule_id, state, payload, created_at)
                         VALUES ($1, $2, $3, $4, $5)
                         ON CONFLICT (id) DO NOTHING",
                        &[&run.id, &run.schedule_id, &run.status, &enc, &run.started_at],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }
                tx.execute(
                    "INSERT INTO team_backup_metadata (key, value) VALUES ('migrated', '1') ON CONFLICT (key) DO NOTHING",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }

    pub async fn enqueue(&self, request: RunRequest) -> Result<BackupRun, String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let run = if let Some(id) = request.schedule_id {
                    if active_pg(&tx, &id).await? {
                        return Err("Backup schedule is already running".into());
                    }
                    let row = tx
                        .query_opt("SELECT payload FROM team_backup_schedules WHERE id = $1", &[&id])
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| "Backup schedule not found".to_string())?;
                    let schedule: BackupSchedule = decode(row.get(0))?;
                    insert_job_pg(&tx, schedule.config.clone(), Some(&schedule), schedule.name.clone(), "manual", None)
                        .await?
                } else {
                    let config = request.config.ok_or("Backup configuration is required")?;
                    config.validate()?;
                    let name = request.display_name.unwrap_or_else(|| "Database backup".into());
                    bounded_text(&name, 256, "Backup name")?;
                    insert_job_pg(&tx, config, None, name, "manual", request.time_zone).await?
                };
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(run)
            })
            .await
    }

    pub async fn enqueue_due(&self) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(|pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let now = Utc::now();
                let s_rows = tx
                    .query("SELECT payload FROM team_backup_schedules ORDER BY id FOR UPDATE", &[])
                    .await
                    .map_err(|e| e.to_string())?;
                for r in s_rows {
                    let mut schedule: BackupSchedule = decode(r.get(0))?;
                    if !schedule.enabled {
                        continue;
                    }
                    let pending: i64 = tx
                        .query_one("SELECT COUNT(*) FROM team_backup_runs WHERE state IN ('queued', 'running')", &[])
                        .await
                        .map_err(|e| e.to_string())?
                        .get(0);
                    if pending >= 100 {
                        break;
                    }
                    let due = chrono::DateTime::parse_from_rfc3339(&schedule.next_run_at)
                        .map_err(|_| "Invalid persisted backup time")?
                        .with_timezone(&Utc)
                        <= now;
                    if !due || active_pg(&tx, &schedule.id).await? {
                        continue;
                    }
                    insert_job_pg(
                        &tx,
                        schedule.config.clone(),
                        Some(&schedule),
                        schedule.name.clone(),
                        "scheduled",
                        None,
                    )
                    .await?;
                    schedule.next_run_at = schedule.next_after(now)?.to_rfc3339();
                    let enc = encode(&schedule)?;
                    tx.execute("UPDATE team_backup_schedules SET payload = $1 WHERE id = $2", &[&enc, &schedule.id])
                        .await
                        .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }

    pub async fn has_pending_work(&self) -> Result<bool, String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(|pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let pending: bool = client
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM team_backup_runs WHERE state IN ('queued', 'running'))",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    .get(0);
                if pending {
                    return Ok(true);
                }
                let now = Utc::now();
                let s_rows = client
                    .query("SELECT payload FROM team_backup_schedules ORDER BY id", &[])
                    .await
                    .map_err(|e| e.to_string())?;
                for r in s_rows {
                    let schedule: BackupSchedule = decode(r.get(0))?;
                    if schedule.is_due(now)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .await
    }

    pub async fn claim(&self, desktop_fallback: bool) -> Result<Option<Job>, String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let row = tx
                    .query_opt(
                        "SELECT id, job FROM team_backup_runs
                         WHERE state = 'queued'
                         ORDER BY created_at, id
                         LIMIT 1
                         FOR UPDATE SKIP LOCKED",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let Some(row) = row else {
                    return Ok(None);
                };
                let id: String = row.get(0);
                let payload: Option<String> = row.get(1);
                let mut job: Option<Job> = payload.map(decode).transpose()?;
                if let Some(job) = &mut job {
                    job.run.desktop_fallback = desktop_fallback;
                    let run_enc = encode(&job.run)?;
                    tx.execute(
                        "UPDATE team_backup_runs SET state = 'running', payload = $1 WHERE id = $2",
                        &[&run_enc, &id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(job)
            })
            .await
    }

    pub async fn cancel(&self, id: String) -> Result<bool, String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let queued = tx
                    .query_opt(
                        "SELECT payload FROM team_backup_runs WHERE id = $1 AND state = 'queued' FOR UPDATE",
                        &[&id],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    .map(|r| r.get::<_, String>(0));
                let accepted = if let Some(payload) = queued {
                    let mut run: BackupRun = decode(payload)?;
                    run.status = "cancelled".into();
                    run.completed_at = Some(Utc::now().to_rfc3339());
                    let enc = encode(&run)?;
                    tx.execute(
                        "UPDATE team_backup_runs SET state = 'cancelled', cancel = 1, job = NULL, payload = $1 WHERE id = $2",
                        &[&enc, &id],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                        > 0
                } else {
                    tx.execute(
                        "UPDATE team_backup_runs SET cancel = 1 WHERE id = $1 AND state = 'running'",
                        &[&id],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                        > 0
                };
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(accepted)
            })
            .await
    }

    pub async fn cancelled(&self, id: String) -> Result<bool, String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_one("SELECT cancel FROM team_backup_runs WHERE id = $1", &[&id])
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.get::<_, i64>(0) != 0)
            })
            .await
    }

    pub async fn progress(&self, run: BackupRun) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let enc = encode(&run)?;
                client
                    .execute(
                        "UPDATE team_backup_runs SET payload = $1 WHERE id = $2 AND state = 'running'",
                        &[&enc, &run.id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
    }

    pub async fn finish(&self, run: BackupRun) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let enc = encode(&run)?;
                tx.execute(
                    "UPDATE team_backup_runs SET state = $1, payload = $2, job = NULL WHERE id = $3",
                    &[&run.status, &enc, &run.id],
                )
                .await
                .map_err(|e| e.to_string())?;
                if let Some(ref sid) = run.schedule_id {
                    let row = tx
                        .query_opt("SELECT payload FROM team_backup_schedules WHERE id = $1 FOR UPDATE", &[sid])
                        .await
                        .map_err(|e| e.to_string())?;
                    if let Some(row) = row {
                        let mut schedule: BackupSchedule = decode(row.get(0))?;
                        schedule.last_run_at = run.completed_at.clone();
                        schedule.last_run_status = Some(run.status.clone());
                        let now = Utc::now();
                        if chrono::DateTime::parse_from_rfc3339(&schedule.next_run_at)
                            .is_ok_and(|t| t.with_timezone(&Utc) <= now)
                        {
                            schedule.next_run_at = schedule.next_after(now)?.to_rfc3339();
                        }
                        let s_enc = encode(&schedule)?;
                        tx.execute("UPDATE team_backup_schedules SET payload = $1 WHERE id = $2", &[&s_enc, sid])
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                }
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }

    pub async fn insert_completed(&self, runs: Vec<BackupRun>) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                for run in runs {
                    let enc = encode(&run)?;
                    tx.execute(
                        "INSERT INTO team_backup_runs (id, schedule_id, state, payload, job, created_at)
                         VALUES ($1, NULL, $2, $3, NULL, $4)",
                        &[&run.id, &run.status, &enc, &run.started_at],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }

    pub async fn rename(&self, id: String, name: String) -> Result<(), String> {
        bounded_text(&name, 256, "Backup name")?;
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let row = tx
                    .query_opt(
                        "SELECT payload FROM team_backup_runs
                         WHERE id = $1 AND state IN ('success', 'failed', 'cancelled')
                         FOR UPDATE",
                        &[&id],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "Backup run not found".to_string())?;
                let mut run: BackupRun = decode(row.get(0))?;
                run.display_name = Some(name);
                let enc = encode(&run)?;
                tx.execute("UPDATE team_backup_runs SET payload = $1 WHERE id = $2", &[&enc, &id])
                    .await
                    .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }

    pub async fn mark_deleting(&self, ids: Vec<String>) -> Result<Vec<BackupRun>, String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let mut runs = Vec::with_capacity(ids.len());
                for id in ids {
                    let row = tx
                        .query_opt(
                            "SELECT payload FROM team_backup_runs
                             WHERE id = $1 AND state IN ('success', 'failed', 'cancelled', 'deleting')
                             FOR UPDATE",
                            &[&id],
                        )
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| "Backup run not found".to_string())?;
                    runs.push(decode(row.get(0))?);
                    tx.execute("UPDATE team_backup_runs SET state = 'deleting' WHERE id = $1", &[&id])
                        .await
                        .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(runs)
            })
            .await
    }

    pub async fn remove_run(&self, id: String) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                client
                    .execute("DELETE FROM team_backup_runs WHERE id = $1 AND state = 'deleting'", &[&id])
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
    }

    pub async fn deletion_failed(&self, run: BackupRun) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let enc = encode(&run)?;
                client
                    .execute(
                        "UPDATE team_backup_runs SET state = $1, payload = $2 WHERE id = $3 AND state = 'deleting'",
                        &[&run.status, &enc, &run.id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
    }

    pub async fn heartbeat(&self) -> Result<(), String> {
        self.ensure_schema().await?;
        let now = Utc::now().to_rfc3339();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                client
                    .execute(
                        "INSERT INTO team_backup_metadata (key, value) VALUES ('heartbeat', $1)
                         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                        &[&now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
    }

    pub async fn recover_interrupted(&self, include_deletions: bool) -> Result<(), String> {
        self.ensure_schema().await?;
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let rows = tx
                    .query(
                        "SELECT payload FROM team_backup_runs
                         WHERE state = 'running' OR ($1 AND state = 'deleting')
                         FOR UPDATE",
                        &[&include_deletions],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                for r in rows {
                    let mut run: BackupRun = decode(r.get(0))?;
                    run.status = "failed".into();
                    run.error = Some(
                        "Backup interrupted: the previous leader worker stopped. Retained files may be incomplete."
                            .into(),
                    );
                    run.completed_at = Some(Utc::now().to_rfc3339());
                    let enc = encode(&run)?;
                    tx.execute(
                        "UPDATE team_backup_runs SET state = 'failed', payload = $1, job = NULL WHERE id = $2",
                        &[&enc, &run.id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())
            })
            .await
    }
}

async fn active_pg(tx: &Transaction<'_>, schedule_id: &str) -> Result<bool, String> {
    let row = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM team_backup_runs WHERE schedule_id = $1 AND state IN ('queued', 'running'))",
            &[&schedule_id],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.get(0))
}

async fn insert_job_pg(
    tx: &Transaction<'_>,
    config: BackupConfig,
    schedule: Option<&BackupSchedule>,
    name: String,
    trigger: &str,
    time_zone: Option<String>,
) -> Result<BackupRun, String> {
    let count: i64 = tx
        .query_one("SELECT COUNT(*) FROM team_backup_runs WHERE state IN ('queued', 'running')", &[])
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    if count >= 100 {
        return Err("Too many pending backups".into());
    }
    let run = BackupRun {
        id: uuid::Uuid::new_v4().simple().to_string(),
        schedule_id: schedule.map(|s| s.id.clone()),
        schedule_name: name,
        display_name: None,
        connection_id: config.connection_id.clone(),
        connection_name: String::new(),
        destination_directory: config.destination_directory.clone(),
        trigger: trigger.into(),
        source: if schedule.is_some() { "scheduled" } else { "one-shot" }.into(),
        desktop_fallback: false,
        status: "running".into(),
        started_at: Utc::now().to_rfc3339(),
        completed_at: None,
        files: Vec::new(),
        progress_percent: 0.0,
        error: None,
    };
    let time_zone = schedule.map(|s| s.time_zone.clone()).or(time_zone).unwrap_or_else(|| "UTC".into());
    time_zone.parse::<chrono_tz::Tz>().map_err(|_| "Invalid backup time zone")?;
    let job = Job {
        run: run.clone(),
        config,
        directory_pattern: schedule
            .map(|s| s.run_directory_pattern.clone().unwrap_or_else(|| DEFAULT_DIRECTORY.into())),
        time_zone,
    };
    let run_enc = encode(&run)?;
    let job_enc = encode(&job)?;
    tx.execute(
        "INSERT INTO team_backup_runs (id, schedule_id, state, payload, job, created_at)
         VALUES ($1, $2, 'queued', $3, $4, $5)",
        &[&run.id, &run.schedule_id, &run_enc, &job_enc, &run.started_at],
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(run)
}
