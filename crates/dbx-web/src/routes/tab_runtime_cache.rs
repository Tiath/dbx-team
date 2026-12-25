// Modified by Tiath for DBX Team Edition
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::Json;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::state::WebState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveTabRuntimeCacheRequest {
    pub key: String,
    pub payload_base64: String,
    pub row_count: i64,
    pub column_count: i64,
    pub owner_id: Option<String>,
}

#[derive(Deserialize)]
pub struct TabRuntimeCacheKeyQuery {
    pub key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadTabRuntimeCacheResponse {
    pub key: String,
    pub payload_base64: String,
    pub row_count: i64,
    pub column_count: i64,
    pub byte_size: i64,
    pub updated_at: String,
    pub created_at: i64,
    pub last_accessed_at: i64,
    pub owner_id: Option<String>,
}

fn team_scoped_cache_prefix(state: &WebState) -> Option<String> {
    let team = state.app.team_runtime()?;
    dbx_core::team::current_principal().map(|p| {
        let epoch = team.cache_masking_epoch_tag(&p);
        format!("team_u:{}:{epoch}:", p.user_id)
    })
}

fn scope_key(state: &WebState, key: &str) -> String {
    match team_scoped_cache_prefix(state) {
        Some(prefix) => format!("{prefix}{key}"),
        None => key.to_string(),
    }
}

pub async fn save_tab_runtime_cache(
    State(state): State<Arc<WebState>>,
    Json(req): Json<SaveTabRuntimeCacheRequest>,
) -> Result<Json<()>, AppError> {
    let payload = BASE64.decode(req.payload_base64).map_err(|e| AppError::bad_request(e.to_string()))?;
    let key = scope_key(&state, &req.key);
    let owner_id = if state.is_team_mode() {
        dbx_core::team::current_principal().map(|p| format!("team_u:{}", p.user_id))
    } else {
        req.owner_id
    };
    state
        .app
        .storage
        .save_tab_runtime_cache(&key, payload, req.row_count, req.column_count, owner_id)
        .await
        .map_err(AppError::internal)?;
    Ok(Json(()))
}

pub async fn load_tab_runtime_cache(
    State(state): State<Arc<WebState>>,
    Query(query): Query<TabRuntimeCacheKeyQuery>,
) -> Result<Json<Option<LoadTabRuntimeCacheResponse>>, AppError> {
    let scoped = scope_key(&state, &query.key);
    let entry = state.app.storage.load_tab_runtime_cache(&scoped).await.map_err(AppError::internal)?;
    Ok(Json(entry.map(|entry| LoadTabRuntimeCacheResponse {
        key: query.key,
        payload_base64: BASE64.encode(entry.payload),
        row_count: entry.row_count,
        column_count: entry.column_count,
        byte_size: entry.byte_size,
        updated_at: entry.updated_at,
        created_at: entry.created_at,
        last_accessed_at: entry.last_accessed_at,
        owner_id: entry.owner_id,
    })))
}

pub async fn list_tab_runtime_cache_metadata(
    State(state): State<Arc<WebState>>,
) -> Result<Json<Vec<dbx_core::storage::TabRuntimeCacheMetadata>>, AppError> {
    let all = state.app.storage.list_tab_runtime_cache_metadata().await.map_err(AppError::internal)?;
    if let Some(prefix) = team_scoped_cache_prefix(&state) {
        let filtered = all
            .into_iter()
            .filter_map(|mut item| {
                let stripped = item.key.strip_prefix(&prefix)?.to_string();
                item.key = stripped;
                Some(item)
            })
            .collect();
        return Ok(Json(filtered));
    }
    Ok(Json(all))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneTabRuntimeCacheRequest {
    pub live_keys: Vec<String>,
    pub max_bytes: i64,
    pub orphan_grace_ms: i64,
    pub max_age_ms: Option<i64>,
}

pub async fn prune_tab_runtime_cache(
    State(state): State<Arc<WebState>>,
    Json(request): Json<PruneTabRuntimeCacheRequest>,
) -> Result<Json<dbx_core::storage::TabRuntimeCachePruneResult>, AppError> {
    if state.is_team_mode() && !dbx_core::team::current_principal().is_some_and(|p| p.role.is_admin()) {
        return Ok(Json(dbx_core::storage::TabRuntimeCachePruneResult {
            deleted_entries: 0,
            deleted_bytes: 0,
            orphan_deletions: 0,
            remaining_entries: 0,
            remaining_bytes: 0,
        }));
    }
    Ok(Json(
        state
            .app
            .storage
            .prune_tab_runtime_cache(request.live_keys, request.max_bytes, request.orphan_grace_ms, request.max_age_ms)
            .await
            .map_err(AppError::internal)?,
    ))
}

#[derive(Deserialize)]
pub struct TabRuntimeCacheOwnerQuery {
    pub owner_id: String,
}

pub async fn delete_tab_runtime_cache_owner(
    State(state): State<Arc<WebState>>,
    Query(query): Query<TabRuntimeCacheOwnerQuery>,
) -> Result<Json<usize>, AppError> {
    let owner_id = if state.is_team_mode() {
        dbx_core::team::current_principal().map(|p| format!("team_u:{}", p.user_id)).unwrap_or(query.owner_id)
    } else {
        query.owner_id
    };
    Ok(Json(state.app.storage.delete_tab_runtime_cache_owner(&owner_id).await.map_err(AppError::internal)?))
}

pub async fn delete_tab_runtime_cache(
    State(state): State<Arc<WebState>>,
    Query(query): Query<TabRuntimeCacheKeyQuery>,
) -> Result<Json<()>, AppError> {
    let scoped = scope_key(&state, &query.key);
    state.app.storage.delete_tab_runtime_cache(&scoped).await.map_err(AppError::internal)?;
    Ok(Json(()))
}
