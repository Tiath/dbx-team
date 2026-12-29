// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL cluster coordination layer for L2 Kubernetes Active-Active deployments.
//!
//! Provides:
//! - Dedicated multi-thread Tokio worker bridge (`ClusterPgBridge`) so synchronous IAM/Audit
//!   gates can execute against `deadpool_postgres::Pool` safely from any async or blocking context
//!   without deadlocking single-thread test runtimes or starving Axum workers.
//! - Pod liveness & heartbeat registry (`team_cluster_pods`).
//! - PgBouncer-compatible transactional lease leader election (`team_cluster_leases`).
//! - Distributed handle ownership registry (`team_cluster_handles`).
//! - Distributed pre-login single-use captcha challenges (`team_cluster_captchas`) and
//!   login brute-force rate limiting (`team_cluster_rate_limits`).
//! - Distributed Web export artifact metadata (`team_cluster_export_artifacts`).
//! - Reliable ordered event log (`team_cluster_events`) + `PG LISTEN / NOTIFY` low-latency wakeup
//!   for cross-Pod config cache sync, connection pool eviction, and remote query cancellation.

use std::future::Future;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use deadpool_postgres::Pool;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_postgres::AsyncMessage;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::persistence::secret_codec::{SecretCodec, SecretKeyPolicy};

use super::object_store::ClusterObjectStore;

pub const CLUSTER_NOTIFY_CHANNEL: &str = "dbx_team_cluster";
pub const BACKUP_LEADER_LEASE_KEY: &str = "scheduled_backup_leader";
pub const DEFAULT_POD_LEASE_TTL_MS: i64 = 30_000;
const EXPORT_ARTIFACT_TTL_MS: i64 = 30 * 60 * 1000;
const HANDLE_TTL_SECS: i64 = 24 * 3600;
const CLUSTER_EVENT_RETENTION_MS: i64 = 3600 * 1000;

pub fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn read_env_or_file(var_name: &str) -> Result<Option<String>, String> {
    let file_var = format!("{var_name}_FILE");
    if let Ok(file_path) = std::env::var(&file_var) {
        let trimmed = file_path.trim();
        if !trimmed.is_empty() {
            let raw = std::fs::read_to_string(trimmed)
                .map_err(|e| format!("Failed to read {file_var} from '{trimmed}': {e}"))?;
            let val = raw.trim_end_matches(['\r', '\n']).trim().to_string();
            if !val.is_empty() {
                return Ok(Some(val));
            }
        }
    }
    Ok(std::env::var(var_name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
}

#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub database_url: String,
    pub max_connections: usize,
    pub pod_id: String,
    pub lease_ttl_ms: i64,
    pub require_external_secret_key: bool,
}

impl ClusterConfig {
    pub fn from_env() -> Result<Option<Self>, String> {
        let url = match read_env_or_file("DBX_CLUSTER_DATABASE_URL")? {
            Some(u) => Some(u),
            None => read_env_or_file("DBX_PG_URL")?,
        };
        let Some(database_url) = url else {
            return Ok(None);
        };
        let max_connections = std::env::var("DBX_CLUSTER_PG_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| (2..=128).contains(&n))
            .unwrap_or(16);
        let base_pod = std::env::var("DBX_POD_ID")
            .ok()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "dbx-pod".to_string());
        // Append a short boot suffix so a restarted Pod with the same StatefulSet/Deployment
        // hostname gets a fresh boot identity and immediately cleans up its own prior inflight rows.
        let boot_nonce = &Uuid::new_v4().simple().to_string()[..8];
        let pod_id = format!("{base_pod}-{boot_nonce}");
        let lease_ttl_ms = std::env::var("DBX_CLUSTER_LEASE_TTL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&s| (6..=300).contains(&s))
            .map(|s| s * 1000)
            .unwrap_or(DEFAULT_POD_LEASE_TTL_MS);

        let allow_ephemeral_key = std::env::var("DBX_CLUSTER_ALLOW_EPHEMERAL_SECRET_KEY")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        Ok(Some(Self {
            database_url,
            max_connections,
            pod_id,
            lease_ttl_ms,
            require_external_secret_key: !allow_ephemeral_key,
        }))
    }

    pub fn validate_secret_key_for_cluster(&self, data_dir: &Path) -> Result<(), String> {
        if !self.require_external_secret_key {
            return Ok(());
        }
        SecretCodec::resolve(SecretKeyPolicy::ExternalOnly, data_dir, false).map(|_| ()).map_err(|_| {
            "Cluster mode (DBX_CLUSTER_DATABASE_URL) requires an explicit shared DBX_SECRET_KEY or DBX_SECRET_KEY_FILE (e.g. mounted from a Kubernetes Secret) so all replica Pods can decrypt connection credentials.".to_string()
        })
    }
}

struct BackgroundTokioRuntime(Option<tokio::runtime::Runtime>);

impl BackgroundTokioRuntime {
    fn handle(&self) -> &tokio::runtime::Runtime {
        self.0.as_ref().expect("ClusterPgBridge runtime active")
    }
}

impl Drop for BackgroundTokioRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

const PG_CLUSTER_SCHEMA_MIGRATION_LOCK_ID: i64 = 728_194_004;

/// Dedicated PostgreSQL connection pool and background Tokio runtime bridge.
#[derive(Clone)]
pub struct ClusterPgBridge {
    pool: Pool,
    database_url: String,
    runtime: Arc<BackgroundTokioRuntime>,
}

impl ClusterPgBridge {
    pub async fn connect(database_url: &str, max_connections: usize) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(8 * 1024 * 1024)
            .thread_name("dbx-cluster-pg")
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to build cluster PostgreSQL runtime: {e}"))?;
        let runtime = Arc::new(BackgroundTokioRuntime(Some(rt)));
        let url_owned = database_url.to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        runtime.handle().spawn(async move {
            let res =
                crate::db::postgres::connect_with_max_connections(&url_owned, Duration::from_secs(10), max_connections)
                    .await;
            let _ = tx.send(res);
        });
        let pool = rx.await.map_err(|_| "Cluster PostgreSQL connect task cancelled".to_string())??;
        Ok(Self { pool, database_url: database_url.to_string(), runtime })
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    /// Execute an async PostgreSQL operation on the dedicated cluster PG runtime,
    /// returning synchronously without starving Axum workers or panicking on current-thread tests.
    pub fn run_sync<T, F, Fut>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(Pool) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, String>> + Send + 'static,
    {
        let pool = self.pool.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.runtime.handle().spawn(async move {
            let out = f(pool).await;
            let _ = tx.send(out);
        });
        let is_multithread_tokio = tokio::runtime::Handle::try_current()
            .ok()
            .is_some_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
        if is_multithread_tokio {
            tokio::task::block_in_place(|| rx.recv().map_err(|_| "Cluster PG worker channel closed".to_string())?)
        } else {
            rx.recv().map_err(|_| "Cluster PG worker channel closed".to_string())?
        }
    }

    pub async fn run_async<T, F, Fut>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(Pool) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, String>> + Send + 'static,
    {
        let pool = self.pool.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.runtime.handle().spawn(async move {
            let out = f(pool).await;
            let _ = tx.send(out);
        });
        rx.await.map_err(|_| "Cluster PG worker task cancelled".to_string())?
    }

    pub async fn ping(&self) -> Result<(), String> {
        self.run_async(|pool| async move {
            let client = tokio::time::timeout(Duration::from_secs(3), pool.get())
                .await
                .map_err(|_| "Cluster PostgreSQL health check timed out acquiring connection".to_string())?
                .map_err(|e| format!("Cluster PostgreSQL pool error: {e}"))?;
            tokio::time::timeout(Duration::from_secs(3), client.query_one("SELECT 1", &[]))
                .await
                .map_err(|_| "Cluster PostgreSQL health probe query timed out".to_string())?
                .map_err(|e| format!("Cluster PostgreSQL probe failed: {e}"))?;
            Ok(())
        })
        .await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterEvent {
    pub seq: i64,
    pub created_at_ms: i64,
    pub pod_id: String,
    pub kind: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterExportArtifact {
    pub export_id: String,
    pub object_key: String,
    pub download_filename: String,
    pub format: String,
    pub owner_user_id: Option<String>,
}

pub struct TeamClusterCoordinator {
    pub pg: ClusterPgBridge,
    pub pod_id: String,
    pub pod_prefix: String,
    pub lease_ttl_ms: i64,
    pub object_store: Option<ClusterObjectStore>,
    last_event_seq: AtomicI64,
    event_wakeup: Arc<Notify>,
}

impl TeamClusterCoordinator {
    pub async fn open(cfg: ClusterConfig, object_store: Option<ClusterObjectStore>) -> Result<Arc<Self>, String> {
        let pg = ClusterPgBridge::connect(&cfg.database_url, cfg.max_connections).await?;
        let pod_id = cfg.pod_id.clone();
        let pod_prefix = pod_id.rsplit_once('-').map(|(base, _)| base.to_string()).unwrap_or_else(|| pod_id.clone());
        let lease_ttl_ms = cfg.lease_ttl_ms;

        let initial_seq = pg
            .run_async({
                let pod_id = pod_id.clone();
                let pod_prefix = pod_prefix.clone();
                move |pool| async move {
                    let mut client =
                        pool.get().await.map_err(|e| format!("Cluster PG bootstrap checkout failed: {e}"))?;
                    {
                        let ddl_tx = client
                            .transaction()
                            .await
                            .map_err(|e| format!("Failed to start cluster coordination schema transaction: {e}"))?;
                        ddl_tx
                            .execute("SELECT pg_advisory_xact_lock($1)", &[&PG_CLUSTER_SCHEMA_MIGRATION_LOCK_ID])
                            .await
                            .map_err(|e| format!("Failed to acquire cluster coordination schema lock: {e}"))?;
                        ddl_tx
                            .batch_execute(
                                "CREATE TABLE IF NOT EXISTS team_cluster_pods (
                                     pod_id TEXT PRIMARY KEY,
                                     pod_prefix TEXT NOT NULL,
                                     started_at_ms BIGINT NOT NULL,
                                     heartbeat_at_ms BIGINT NOT NULL
                                 );

                                 CREATE TABLE IF NOT EXISTS team_cluster_leases (
                                     lease_key TEXT PRIMARY KEY,
                                     holder_pod_id TEXT NOT NULL,
                                     expires_at_ms BIGINT NOT NULL,
                                     fencing_token BIGINT NOT NULL DEFAULT 1
                                 );

                                 CREATE TABLE IF NOT EXISTS team_cluster_handles (
                                     handle_key TEXT PRIMARY KEY,
                                     user_id TEXT NOT NULL,
                                     pod_id TEXT NOT NULL,
                                     created_at_secs BIGINT NOT NULL,
                                     expires_at_secs BIGINT NOT NULL
                                 );
                                 CREATE INDEX IF NOT EXISTS idx_team_cluster_handles_exp
                                     ON team_cluster_handles(expires_at_secs);

                                 CREATE TABLE IF NOT EXISTS team_cluster_captchas (
                                     captcha_id TEXT PRIMARY KEY,
                                     code_upper TEXT NOT NULL,
                                     expires_at_ms BIGINT NOT NULL
                                 );

                                 CREATE TABLE IF NOT EXISTS team_cluster_rate_limits (
                                     scope_key TEXT PRIMARY KEY,
                                     fail_count BIGINT NOT NULL DEFAULT 0,
                                     locked_until_ms BIGINT,
                                     updated_at_ms BIGINT NOT NULL
                                 );

                                 CREATE TABLE IF NOT EXISTS team_cluster_export_artifacts (
                                     export_id TEXT PRIMARY KEY,
                                     object_key TEXT NOT NULL,
                                     download_filename TEXT NOT NULL,
                                     format TEXT NOT NULL,
                                     owner_user_id TEXT,
                                     created_at_ms BIGINT NOT NULL,
                                     expires_at_ms BIGINT NOT NULL
                                 );

                                 CREATE TABLE IF NOT EXISTS team_cluster_events (
                                     seq BIGSERIAL PRIMARY KEY,
                                     created_at_ms BIGINT NOT NULL,
                                     pod_id TEXT NOT NULL,
                                     kind TEXT NOT NULL,
                                     payload_json TEXT NOT NULL
                                 );
                                 CREATE INDEX IF NOT EXISTS idx_team_cluster_events_created
                                     ON team_cluster_events(created_at_ms);",
                            )
                            .await
                            .map_err(|e| format!("Failed to initialize cluster coordination schema: {e}"))?;
                        ddl_tx
                            .commit()
                            .await
                            .map_err(|e| format!("Failed to commit cluster coordination schema: {e}"))?;
                    }

                    let now = now_unix_ms();
                    client
                        .execute(
                            "INSERT INTO team_cluster_pods (pod_id, pod_prefix, started_at_ms, heartbeat_at_ms)
                             VALUES ($1, $2, $3, $3)
                             ON CONFLICT (pod_id) DO UPDATE SET heartbeat_at_ms = EXCLUDED.heartbeat_at_ms",
                            &[&pod_id, &pod_prefix, &now],
                        )
                        .await
                        .map_err(|e| format!("Failed to register cluster Pod '{pod_id}': {e}"))?;

                    let row = client
                        .query_one("SELECT COALESCE(MAX(seq), 0) FROM team_cluster_events", &[])
                        .await
                        .map_err(|e| format!("Failed to query cluster event head: {e}"))?;
                    Ok(row.get::<_, i64>(0))
                }
            })
            .await?;

        Ok(Arc::new(Self {
            pg,
            pod_id,
            pod_prefix,
            lease_ttl_ms,
            object_store,
            last_event_seq: AtomicI64::new(initial_seq),
            event_wakeup: Arc::new(Notify::new()),
        }))
    }

    pub fn event_wakeup(&self) -> Arc<Notify> {
        self.event_wakeup.clone()
    }

    /// Start background Pod heartbeat renewal & `LISTEN dbx_team_cluster` push wakeup task.
    pub fn start_background_tasks(self: &Arc<Self>, stop: CancellationToken) {
        let coord = self.clone();
        let hb_stop = stop.clone();
        let interval_ms = (self.lease_ttl_ms / 3).clamp(2_000, 15_000) as u64;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = hb_stop.cancelled() => {
                        let _ = coord.unregister_pod().await;
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {
                        if let Err(err) = coord.heartbeat_pod().await {
                            log::warn!("[team-cluster] Pod heartbeat failed for '{}': {err}", coord.pod_id);
                        }
                    }
                }
            }
        });

        // Best-effort low-latency `LISTEN dbx_team_cluster` loop (wakes `event_wakeup` in ~1ms on direct TCP PG;
        // falls back silently to 1s cursor polling when behind PgBouncer transaction pooling or strict TLS).
        let listen_url = strip_custom_query_for_raw_listen(self.pg.database_url());
        let wakeup = self.event_wakeup.clone();
        let listen_stop = stop;
        let runtime_handle = self.pg.runtime.handle().clone();
        runtime_handle.spawn(async move {
            while !listen_stop.is_cancelled() {
                match tokio_postgres::connect(&listen_url, tokio_postgres::NoTls).await {
                    Ok((client, mut connection)) => {
                        let notify_forward = wakeup.clone();
                        let conn_stop = listen_stop.clone();
                        let conn_driver = tokio::spawn(async move {
                            let mut stream = futures::stream::poll_fn(move |cx| connection.poll_message(cx));
                            loop {
                                tokio::select! {
                                    _ = conn_stop.cancelled() => break,
                                    msg = stream.next() => {
                                        match msg {
                                            Some(Ok(AsyncMessage::Notification(_))) => {
                                                notify_forward.notify_waiters();
                                            }
                                            Some(Ok(_)) => {}
                                            Some(Err(_)) | None => break,
                                        }
                                    }
                                }
                            }
                        });
                        if client.batch_execute(&format!("LISTEN {CLUSTER_NOTIFY_CHANNEL}")).await.is_ok() {
                            wakeup.notify_waiters();
                            let _ = conn_driver.await;
                        } else {
                            conn_driver.abort();
                            break;
                        }
                    }
                    Err(err) => {
                        log::debug!(
                            "[team-cluster] Direct NoTls LISTEN unavailable ({err}); relying on ordered event cursor polling"
                        );
                        break;
                    }
                }
                tokio::select! {
                    _ = listen_stop.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                }
            }
        });
    }

    pub async fn heartbeat_pod(&self) -> Result<(), String> {
        let pod_id = self.pod_id.clone();
        let pod_prefix = self.pod_prefix.clone();
        let stale_cutoff = now_unix_ms() - (self.lease_ttl_ms * 4);
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let now = now_unix_ms();
                client
                    .execute(
                        "INSERT INTO team_cluster_pods (pod_id, pod_prefix, started_at_ms, heartbeat_at_ms)
                         VALUES ($1, $2, $3, $3)
                         ON CONFLICT (pod_id) DO UPDATE SET heartbeat_at_ms = EXCLUDED.heartbeat_at_ms",
                        &[&pod_id, &pod_prefix, &now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = client
                    .execute(
                        "DELETE FROM team_cluster_pods WHERE pod_id != $1 AND heartbeat_at_ms < $2",
                        &[&pod_id, &stale_cutoff],
                    )
                    .await;
                let event_cutoff = now - CLUSTER_EVENT_RETENTION_MS;
                let _ =
                    client.execute("DELETE FROM team_cluster_events WHERE created_at_ms < $1", &[&event_cutoff]).await;
                Ok(())
            })
            .await
    }

    pub async fn unregister_pod(&self) -> Result<(), String> {
        let pod_id = self.pod_id.clone();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let _ = client.execute("DELETE FROM team_cluster_leases WHERE holder_pod_id = $1", &[&pod_id]).await;
                let _ = client.execute("DELETE FROM team_cluster_pods WHERE pod_id = $1", &[&pod_id]).await;
                Ok(())
            })
            .await
    }

    /// Acquire or renew a distributed cluster lease (PgBouncer transaction-mode safe).
    pub async fn try_acquire_or_renew_lease(&self, lease_key: &str, ttl_ms: i64) -> Result<bool, String> {
        let key = lease_key.to_string();
        let pod_id = self.pod_id.clone();
        let ttl = ttl_ms.max(5_000);
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let now = now_unix_ms();
                let expires = now + ttl;
                let updated = client
                    .execute(
                        "INSERT INTO team_cluster_leases (lease_key, holder_pod_id, expires_at_ms, fencing_token)
                         VALUES ($1, $2, $3, 1)
                         ON CONFLICT (lease_key) DO UPDATE
                         SET holder_pod_id = EXCLUDED.holder_pod_id,
                             expires_at_ms = EXCLUDED.expires_at_ms,
                             fencing_token = CASE
                                 WHEN team_cluster_leases.holder_pod_id = EXCLUDED.holder_pod_id
                                 THEN team_cluster_leases.fencing_token
                                 ELSE team_cluster_leases.fencing_token + 1
                             END
                         WHERE team_cluster_leases.holder_pod_id = EXCLUDED.holder_pod_id
                            OR team_cluster_leases.expires_at_ms <= $4",
                        &[&key, &pod_id, &expires, &now],
                    )
                    .await
                    .map_err(|e| format!("Failed to acquire/renew lease '{key}': {e}"))?;
                Ok(updated > 0)
            })
            .await
    }

    pub async fn release_lease(&self, lease_key: &str) -> Result<(), String> {
        let key = lease_key.to_string();
        let pod_id = self.pod_id.clone();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                client
                    .execute(
                        "DELETE FROM team_cluster_leases WHERE lease_key = $1 AND holder_pod_id = $2",
                        &[&key, &pod_id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
    }

    // --- Distributed Handle Ownership ---

    pub fn claim_handle(&self, handle_key: &str, user_id: &str) {
        let key = handle_key.to_string();
        let uid = user_id.to_string();
        let pod_id = self.pod_id.clone();
        let now = now_unix_secs();
        let expires = now + HANDLE_TTL_SECS;
        let _ = self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let _ = client.execute("DELETE FROM team_cluster_handles WHERE expires_at_secs <= $1", &[&now]).await;
            client
                .execute(
                    "INSERT INTO team_cluster_handles (handle_key, user_id, pod_id, created_at_secs, expires_at_secs)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (handle_key) DO UPDATE
                     SET user_id = EXCLUDED.user_id,
                         pod_id = EXCLUDED.pod_id,
                         created_at_secs = EXCLUDED.created_at_secs,
                         expires_at_secs = EXCLUDED.expires_at_secs",
                    &[&key, &uid, &pod_id, &now, &expires],
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(())
        });
    }

    pub fn verify_handle_owner(&self, handle_key: &str, expected_user_id: &str) -> bool {
        let key = handle_key.to_string();
        let expected = expected_user_id.to_string();
        let now = now_unix_secs();
        self.pg
            .run_sync(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_opt(
                        "SELECT user_id FROM team_cluster_handles WHERE handle_key = $1 AND expires_at_secs > $2",
                        &[&key, &now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.is_some_and(|r| r.get::<_, String>(0) == expected))
            })
            .unwrap_or(false)
    }

    pub fn release_handle(&self, handle_key: &str) {
        let key = handle_key.to_string();
        let _ = self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let _ = client.execute("DELETE FROM team_cluster_handles WHERE handle_key = $1", &[&key]).await;
            Ok(())
        });
    }

    pub async fn has_active_handle(&self, handle_key: &str) -> Result<bool, String> {
        let key = handle_key.to_string();
        let now = now_unix_secs();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_opt(
                        "SELECT 1 FROM team_cluster_handles WHERE handle_key = $1 AND expires_at_secs > $2",
                        &[&key, &now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.is_some())
            })
            .await
    }

    // --- Distributed Pre-Login Captcha & Rate Limit ---

    pub async fn store_captcha(&self, captcha_id: &str, code: &str, ttl: Duration) -> Result<(), String> {
        let cid = captcha_id.to_string();
        let upper = code.trim().to_ascii_uppercase();
        let now = now_unix_ms();
        let expires = now + (ttl.as_millis() as i64);
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let _ = client.execute("DELETE FROM team_cluster_captchas WHERE expires_at_ms <= $1", &[&now]).await;
                client
                    .execute(
                        "INSERT INTO team_cluster_captchas (captcha_id, code_upper, expires_at_ms)
                         VALUES ($1, $2, $3)
                         ON CONFLICT (captcha_id) DO UPDATE
                         SET code_upper = EXCLUDED.code_upper, expires_at_ms = EXCLUDED.expires_at_ms",
                        &[&cid, &upper, &expires],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await
    }

    /// Single-use atomic captcha verification across Pods (`DELETE ... RETURNING`).
    pub async fn verify_and_consume_captcha(&self, captcha_id: &str, answer: &str) -> Result<bool, String> {
        let cid = captcha_id.trim().to_string();
        let ans = answer.trim().to_ascii_uppercase();
        if cid.is_empty() || ans.is_empty() {
            if !cid.is_empty() {
                let _ = self
                    .pg
                    .run_async(move |pool| async move {
                        let client = pool.get().await.map_err(|e| e.to_string())?;
                        let _ =
                            client.execute("DELETE FROM team_cluster_captchas WHERE captcha_id = $1", &[&cid]).await;
                        Ok(())
                    })
                    .await;
            }
            return Ok(false);
        }
        let now = now_unix_ms();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_opt(
                        "DELETE FROM team_cluster_captchas WHERE captcha_id = $1 RETURNING code_upper, expires_at_ms",
                        &[&cid],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let Some(row) = row else {
                    return Ok(false);
                };
                let expected: String = row.get(0);
                let expires_at_ms: i64 = row.get(1);
                if expires_at_ms <= now {
                    return Ok(false);
                }
                Ok(constant_time_eq(expected.as_bytes(), ans.as_bytes()))
            })
            .await
    }

    pub async fn get_login_fail_count(&self, scope_key: &str) -> u32 {
        let key = scope_key.to_string();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_opt("SELECT fail_count FROM team_cluster_rate_limits WHERE scope_key = $1", &[&key])
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.map(|r| r.get::<_, i64>(0).clamp(0, u32::MAX as i64) as u32).unwrap_or(0))
            })
            .await
            .unwrap_or(0)
    }

    pub async fn record_login_failure(&self, scope_key: &str, max_attempts: u32) -> u32 {
        let key = scope_key.to_string();
        let cap = max_attempts as i64;
        let now = now_unix_ms();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_one(
                        "INSERT INTO team_cluster_rate_limits (scope_key, fail_count, updated_at_ms)
                         VALUES ($1, 1, $2)
                         ON CONFLICT (scope_key) DO UPDATE
                         SET fail_count = LEAST(team_cluster_rate_limits.fail_count + 1, $3),
                             updated_at_ms = EXCLUDED.updated_at_ms
                         RETURNING fail_count",
                        &[&key, &now, &cap],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.get::<_, i64>(0).clamp(0, u32::MAX as i64) as u32)
            })
            .await
            .unwrap_or(1)
    }

    pub async fn reset_login_failures(&self, scope_key: &str) {
        let key = scope_key.to_string();
        let _ = self
            .pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let _ = client.execute("DELETE FROM team_cluster_rate_limits WHERE scope_key = $1", &[&key]).await;
                Ok(())
            })
            .await;
    }

    // --- Distributed Export Artifacts (S3/MinIO + PG registry) ---

    pub async fn publish_export_artifact(
        &self,
        export_id: &str,
        local_path: &Path,
        download_filename: &str,
        format: &str,
        owner_user_id: Option<&str>,
    ) -> Result<bool, String> {
        let Some(ref store) = self.object_store else {
            return Ok(false);
        };
        let rel_key = format!("exports/{export_id}/{download_filename}");
        let full_key = store.upload_file(&rel_key, local_path, None).await?;
        let eid = export_id.to_string();
        let fname = download_filename.to_string();
        let fmt = format.to_string();
        let owner = owner_user_id.map(str::to_string);
        let now = now_unix_ms();
        let expires = now + EXPORT_ARTIFACT_TTL_MS;

        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let _ = client
                    .execute("DELETE FROM team_cluster_export_artifacts WHERE expires_at_ms <= $1", &[&now])
                    .await;
                client
                    .execute(
                        "INSERT INTO team_cluster_export_artifacts
                         (export_id, object_key, download_filename, format, owner_user_id, created_at_ms, expires_at_ms)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)
                         ON CONFLICT (export_id) DO UPDATE
                         SET object_key = EXCLUDED.object_key,
                             download_filename = EXCLUDED.download_filename,
                             format = EXCLUDED.format,
                             owner_user_id = EXCLUDED.owner_user_id,
                             expires_at_ms = EXCLUDED.expires_at_ms",
                        &[&eid, &full_key, &fname, &fmt, &owner, &now, &expires],
                    )
                    .await
                    .map_err(|e| format!("Failed to register cluster export artifact: {e}"))?;
                Ok(())
            })
            .await?;
        Ok(true)
    }

    /// Check whether an export artifact is already published and ready in PG + S3/MinIO across Pods.
    pub async fn has_export_artifact(&self, export_id: &str) -> Result<bool, String> {
        if self.object_store.is_none() {
            return Ok(false);
        }
        let eid = export_id.to_string();
        let now = now_unix_ms();
        self.pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_opt(
                        "SELECT 1 FROM team_cluster_export_artifacts WHERE export_id = $1 AND expires_at_ms > $2",
                        &[&eid, &now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.is_some())
            })
            .await
    }

    /// Consume an export artifact from PG + S3/MinIO across Pods, returning `(download_filename, format, bytes)`.
    pub async fn consume_export_artifact(&self, export_id: &str) -> Result<Option<(String, String, Vec<u8>)>, String> {
        let Some(ref store) = self.object_store else {
            return Ok(None);
        };
        let eid = export_id.to_string();
        let now = now_unix_ms();
        let meta = self
            .pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_opt(
                        "DELETE FROM team_cluster_export_artifacts
                         WHERE export_id = $1 AND expires_at_ms > $2
                         RETURNING object_key, download_filename, format",
                        &[&eid, &now],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.map(|r| (r.get::<_, String>(0), r.get::<_, String>(1), r.get::<_, String>(2))))
            })
            .await?;
        let Some((object_key, download_filename, format)) = meta else {
            return Ok(None);
        };
        let maybe_bytes = store.get_raw_key_bytes(&object_key).await?;
        let _ = store.delete_raw_key(&object_key).await;
        Ok(maybe_bytes.map(|bytes| (download_filename, format, bytes)))
    }

    pub async fn remove_export_artifact(&self, export_id: &str) {
        let eid = export_id.to_string();
        let key = self
            .pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_opt(
                        "DELETE FROM team_cluster_export_artifacts WHERE export_id = $1 RETURNING object_key",
                        &[&eid],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(row.map(|r| r.get::<_, String>(0)))
            })
            .await
            .ok()
            .flatten();
        if let (Some(store), Some(object_key)) = (&self.object_store, key) {
            let _ = store.delete_raw_key(&object_key).await;
        }
    }

    // --- Cluster Event Bus (`team_cluster_events` + `PG NOTIFY`) ---

    pub async fn publish_event(&self, kind: &str, payload: &serde_json::Value) -> Result<i64, String> {
        let pod_id = self.pod_id.clone();
        let kind_owned = kind.to_string();
        let payload_str = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        let now = now_unix_ms();
        self.pg
            .run_async(move |pool| async move {
                let mut client = pool.get().await.map_err(|e| e.to_string())?;
                let tx = client.transaction().await.map_err(|e| e.to_string())?;
                let row = tx
                    .query_one(
                        "INSERT INTO team_cluster_events (created_at_ms, pod_id, kind, payload_json)
                         VALUES ($1, $2, $3, $4)
                         RETURNING seq",
                        &[&now, &pod_id, &kind_owned, &payload_str],
                    )
                    .await
                    .map_err(|e| format!("Failed to publish cluster event '{kind_owned}': {e}"))?;
                let seq: i64 = row.get(0);
                let notify_payload = seq.to_string();
                let _ = tx.execute("SELECT pg_notify($1, $2)", &[&CLUSTER_NOTIFY_CHANNEL, &notify_payload]).await;
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(seq)
            })
            .await
    }

    pub async fn drain_peer_events(&self) -> Result<Vec<ClusterEvent>, String> {
        let since = self.last_event_seq.load(Ordering::Acquire);
        let self_pod = self.pod_id.clone();
        let rows = self
            .pg
            .run_async(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let rows = client
                    .query(
                        "SELECT seq, created_at_ms, pod_id, kind, payload_json
                         FROM team_cluster_events
                         WHERE seq > $1
                         ORDER BY seq ASC
                         LIMIT 256",
                        &[&since],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    out.push(ClusterEvent {
                        seq: r.get(0),
                        created_at_ms: r.get(1),
                        pod_id: r.get(2),
                        kind: r.get(3),
                        payload_json: r.get(4),
                    });
                }
                Ok(out)
            })
            .await?;

        if let Some(last) = rows.last() {
            self.last_event_seq.fetch_max(last.seq, Ordering::AcqRel);
        }
        Ok(rows.into_iter().filter(|ev| ev.pod_id != self_pod).collect())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn strip_custom_query_for_raw_listen(url: &str) -> String {
    if tokio_postgres::Config::from_str(url).is_ok() {
        return url.to_string();
    }
    url.split('?').next().unwrap_or(url).to_string()
}
