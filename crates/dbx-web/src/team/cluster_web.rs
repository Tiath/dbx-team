// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! Kubernetes L2 Active-Active cluster runtime integration for `dbx-web`.
//!
//! Responsibilities:
//! - `/healthz` (Kubernetes liveness probe) & `/readyz` (Kubernetes readiness probe with
//!   graceful SIGTERM pre-drain + Fail-Closed PostgreSQL/SQLite audit & S3 health verification).
//! - Startup `StorageReplicator::bootstrap` hydration so new Pods immediately inherit saved
//!   connections, AES-256-GCM credentials, tunnel profiles, global MCP settings, and saved SQL.
//! - Post-mutation Axum middleware pushing row-level `dbx.db` changes to PostgreSQL.
//! - Background cluster event loop (`LISTEN dbx_team_cluster` + ordered cursor fallback)
//!   reconciling `AppState.configs`, evicting stale connection pools, reloading `WebMcpRuntime`,
//!   and propagating cross-Pod query/export cancellations.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use dbx_core::models::connection::ConnectionConfig;
use dbx_core::team::StoragePullReport;
use tokio_util::sync::CancellationToken;

use crate::state::WebState;

static PROCESS_DRAINING: AtomicBool = AtomicBool::new(false);

pub fn mark_server_draining(state: &WebState) {
    if let Some(team) = state.app.team_runtime() {
        team.set_draining(true);
    } else {
        PROCESS_DRAINING.store(true, Ordering::Release);
    }
}

fn is_server_draining(state: &WebState) -> bool {
    if let Some(team) = state.app.team_runtime() {
        return team.is_draining();
    }
    PROCESS_DRAINING.load(Ordering::Acquire)
}

/// Kubernetes Liveness Probe (`GET /healthz` & `GET /api/healthz`).
/// Confirms the Tokio runtime and HTTP server are responsive.
pub async fn healthz(State(state): State<Arc<WebState>>) -> Response {
    let pod_id = state.team_cluster().map(|c| c.pod_id.clone());
    (
        StatusCode::OK,
        [("cache-control", "no-store")],
        Json(serde_json::json!({
            "status": "ok",
            "teamMode": state.is_team_mode(),
            "clusterMode": state.team_cluster().is_some(),
            "podId": pod_id,
        })),
    )
        .into_response()
}

/// Kubernetes Readiness Probe (`GET /readyz` & `GET /api/readyz`).
/// Immediately flips to `503 Service Unavailable` when draining (`SIGTERM`) or when
/// the Fail-Closed audit store / cluster PostgreSQL database is unreachable.
pub async fn readyz(State(state): State<Arc<WebState>>) -> Response {
    let pod_id = state.team_cluster().map(|c| c.pod_id.clone());
    if is_server_draining(&state) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("cache-control", "no-store")],
            Json(serde_json::json!({
                "status": "draining",
                "ready": false,
                "podId": pod_id,
            })),
        )
            .into_response();
    }

    if !state.migration_ready.load(Ordering::Acquire) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("cache-control", "no-store")],
            Json(serde_json::json!({
                "status": "migration_required",
                "ready": false,
                "podId": pod_id,
            })),
        )
            .into_response();
    }

    if let Some(team) = state.app.team_runtime() {
        if let Err(err) = team.audit.check_storage_ready().await {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [("cache-control", "no-store")],
                Json(serde_json::json!({
                    "status": "audit_unavailable",
                    "ready": false,
                    "error": err,
                    "podId": pod_id,
                })),
            )
                .into_response();
        }
        if let Some(ref cluster) = team.cluster {
            if let Err(err) = cluster.pg.ping().await {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [("cache-control", "no-store")],
                    Json(serde_json::json!({
                        "status": "cluster_db_unavailable",
                        "ready": false,
                        "error": err,
                        "podId": pod_id,
                    })),
                )
                    .into_response();
            }
        }
        let s3_required = std::env::var("DBX_S3_READINESS_REQUIRED")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        if s3_required {
            if let Some(ref store) = team.object_store {
                if let Err(err) = store.check_health().await {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [("cache-control", "no-store")],
                        Json(serde_json::json!({
                            "status": "object_store_unavailable",
                            "ready": false,
                            "error": err,
                            "podId": pod_id,
                        })),
                    )
                        .into_response();
                }
            }
        }
    }

    (
        StatusCode::OK,
        [("cache-control", "no-store")],
        Json(serde_json::json!({
            "status": "ready",
            "ready": true,
            "teamMode": state.is_team_mode(),
            "clusterMode": state.team_cluster().is_some(),
            "s3Enabled": state.has_cluster_object_store(),
            "podId": pod_id,
        })),
    )
        .into_response()
}

/// Hydrate initial shared `Storage` (`dbx.db`) tables from PostgreSQL on Pod boot
/// and synchronize in-memory caches (`AppState.configs`, `WebMcpRuntime`, `CaptchaMode`).
pub async fn bootstrap_cluster_state(state: &Arc<WebState>) -> Result<(), String> {
    let Some(team) = state.app.team_runtime().cloned() else {
        return Ok(());
    };
    let Some(ref replicator) = team.storage_sync else {
        return Ok(());
    };
    let report = replicator.bootstrap(&state.app.storage).await?;
    log::info!(
        "[team-cluster] Storage replicator initialized at revision {} ({} rows hydrated)",
        report.new_rev,
        report.applied_rows
    );

    // Ensure `AppState.configs` always reflects stored connections on startup.
    reconcile_connections_from_storage(state).await?;
    reload_settings_from_storage(state).await;

    let ready = state.app.storage.inspect_data_migration().await.map(|s| s.is_ready()).unwrap_or(false);
    state.migration_ready.store(ready, Ordering::Release);
    Ok(())
}

/// Axum middleware that pushes any local `dbx.db` shared-table mutations to PostgreSQL
/// immediately after a mutating HTTP or MCP request completes.
pub async fn cluster_storage_sync_middleware(
    State(state): State<Arc<WebState>>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let is_read_only_method = matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let response = next.run(request).await;
    if !is_read_only_method {
        if let Some(replicator) = state.app.team_runtime().and_then(|t| t.storage_sync.clone()) {
            if let Err(err) = replicator.push_local_mutations(&state.app.storage).await {
                log::error!("[team-cluster] Failed to replicate storage mutation to PostgreSQL: {err}");
            }
        }
    }
    response
}

/// Start background Pod heartbeat, `LISTEN dbx_team_cluster` wakeup, and peer event processor.
pub fn start_cluster_subscriber(state: Arc<WebState>, stop: CancellationToken) {
    let Some(team) = state.app.team_runtime().cloned() else {
        return;
    };
    let Some(cluster) = team.cluster.clone() else {
        return;
    };
    cluster.start_background_tasks(stop.clone());

    let wakeup = cluster.event_wakeup();
    tokio::spawn(async move {
        let mut ticks: u64 = 0;
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = wakeup.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            if stop.is_cancelled() {
                break;
            }
            ticks = ticks.wrapping_add(1);
            let mut need_storage_pull = ticks % 5 == 0;

            match cluster.drain_peer_events().await {
                Ok(events) => {
                    for ev in events {
                        match ev.kind.as_str() {
                            "storage_sync" => {
                                need_storage_pull = true;
                            }
                            "masking_sync" => {
                                if let Err(err) = team.reload_masking_engine() {
                                    log::warn!("[team-cluster] Failed to reload dynamic masking engine: {err}");
                                }
                            }
                            "cancel_query" => {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.payload_json) {
                                    if let Some(exec_id) = v.get("execution_id").and_then(|s| s.as_str()) {
                                        state.app.running_queries.cancel(exec_id);
                                    }
                                }
                            }
                            "cancel_export" => {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.payload_json) {
                                    if let Some(export_id) = v.get("export_id").and_then(|s| s.as_str()) {
                                        if let Some(gen_str) = v.get("generation").and_then(|s| s.as_str()) {
                                            if let Ok(gen_uuid) = uuid::Uuid::parse_str(gen_str) {
                                                state.download_jobs.cancel_by_generation(export_id, gen_uuid);
                                            }
                                        }
                                        dbx_core::database_export::set_export_cancelled(export_id).await;
                                        dbx_core::transfer::set_cancelled(export_id).await;
                                    }
                                    if let Some(exec_id) = v.get("execution_id").and_then(|s| s.as_str()) {
                                        state.app.running_queries.cancel(exec_id);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(err) => {
                    log::warn!("[team-cluster] Failed to drain cluster events: {err}");
                }
            }

            if need_storage_pull {
                if let Some(ref replicator) = team.storage_sync {
                    match replicator.pull_remote_changes(&state.app.storage).await {
                        Ok(report) if report.applied_rows > 0 => {
                            apply_pull_side_effects(&state, &report).await;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            log::warn!("[team-cluster] Failed to pull remote storage changes: {err}");
                        }
                    }
                }
            }
        }
    });
}

async fn apply_pull_side_effects(state: &Arc<WebState>, report: &StoragePullReport) {
    if report.connections_changed() {
        if let Err(err) = reconcile_connections_from_storage(state).await {
            log::warn!("[team-cluster] Failed to reconcile peer connection configs: {err}");
        }
    }
    if report.settings_changed() {
        reload_settings_from_storage(state).await;
    }
}

pub async fn reconcile_connections_from_storage(state: &Arc<WebState>) -> Result<(), String> {
    let loaded = state.app.storage.load_connections().await?;
    let mut fresh_map: HashMap<String, ConnectionConfig> = HashMap::with_capacity(loaded.len());
    for cfg in loaded {
        let canonical = cfg.canonicalized();
        fresh_map.insert(canonical.id.clone(), canonical);
    }

    let evict_ids: Vec<String> = {
        let mut current = state.app.configs.write().await;
        let mut changed = Vec::new();
        for (old_id, old_cfg) in current.iter() {
            match fresh_map.get(old_id) {
                None => changed.push(old_id.clone()),
                Some(new_cfg) if new_cfg != old_cfg => changed.push(old_id.clone()),
                Some(_) => {}
            }
        }
        *current = fresh_map;
        changed
    };

    for cid in evict_ids {
        state.app.session_credentials.clear_connection(&cid);
        let _ = state.app.remove_connection_pools_detached_checked(&cid).await;
        state.app.nacos_registry.drop_connection(&cid).await;
        #[cfg(feature = "mq-admin")]
        state.app.mq_registry.drop_connection(&cid).await;
    }
    Ok(())
}

async fn reload_settings_from_storage(state: &Arc<WebState>) {
    if let Err(err) = state.web_mcp.reload(&state.app.storage, true, state.app.team_runtime().cloned()).await {
        log::warn!("[team-cluster] Failed to reload Web MCP settings after peer update: {err}");
    }
    if !state.captcha_env_locked {
        if let Ok(Some(stored)) = state.app.storage.load_web_login_captcha_mode().await {
            *state.captcha_mode.write().await = crate::captcha::CaptchaMode::parse(&stored);
        }
    }
}

pub async fn broadcast_query_cancel(state: &WebState, execution_id: &str) {
    if let Some(cluster) = state.team_cluster() {
        let _ = cluster.publish_event("cancel_query", &serde_json::json!({ "execution_id": execution_id })).await;
    }
}

pub async fn broadcast_export_cancel(state: &WebState, export_id: &str, execution_id: Option<&str>) {
    if let Some(cluster) = state.team_cluster() {
        let _ = cluster
            .publish_event(
                "cancel_export",
                &serde_json::json!({
                    "export_id": export_id,
                    "execution_id": execution_id,
                }),
            )
            .await;
    }
}

pub async fn broadcast_download_job_cancel(state: &WebState, export_id: &str, generation: uuid::Uuid) {
    if let Some(cluster) = state.team_cluster() {
        let _ = cluster
            .publish_event(
                "cancel_export",
                &serde_json::json!({
                    "export_id": export_id,
                    "generation": generation.to_string(),
                }),
            )
            .await;
    }
}
