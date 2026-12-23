// Modified by Tiath for DBX Team Edition
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::Json;
use dbx_core::history::{HistoryConnectionOption, HistoryEntry, HistorySearchRequest, HistorySearchResult};
use dbx_core::team::{AuditEvent, AuditQueryFilter};
use serde::Deserialize;

use crate::error::AppError;
use crate::state::WebState;

#[derive(Deserialize)]
pub struct HistoryQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub activity_kind: Option<String>,
}

#[derive(Deserialize)]
pub struct HistoryClearQuery {
    pub source: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveHistoryRequest {
    pub entry: HistoryEntry,
}

fn audit_event_to_history_entry(ev: AuditEvent) -> HistoryEntry {
    let executed_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ev.ts_start_ms)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default();
    HistoryEntry {
        id: ev.event_id,
        connection_id: ev.connection_id,
        connection_name: ev.connection_name,
        database: ev.database_name,
        sql: ev.statement_text,
        executed_at,
        execution_time_ms: ev.duration_ms.max(0) as u128,
        success: ev.status == "ok",
        error: ev.error_message.or(ev.deny_reason),
        activity_kind: "query".to_string(),
        operation: ev.statement_type,
        target: String::new(),
        affected_rows: ev.affected_rows,
        rollback_sql: None,
        details_json: None,
        source: "sql".to_string(),
        mcp_tool_name: None,
        mcp_request_json: None,
        mcp_response_json: None,
        mcp_session_id: None,
    }
}

pub async fn save_history(
    State(state): State<Arc<WebState>>,
    Json(body): Json<SaveHistoryRequest>,
) -> Result<Json<()>, AppError> {
    if state.is_team_mode() {
        // In team mode, execution history is authoritatively recorded by the backend audit gateway;
        // ignore client-submitted history writes to prevent tampering and cross-user leakage.
        return Ok(Json(()));
    }
    state.app.storage.save_history_entry(&body.entry).await.map_err(AppError::from)?;
    Ok(Json(()))
}

pub async fn load_history(
    State(state): State<Arc<WebState>>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<Vec<HistoryEntry>>, AppError> {
    let limit = q.limit.unwrap_or(100);
    let offset = q.offset.unwrap_or(0);
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        let page = team
            .audit
            .query_events(&AuditQueryFilter {
                user_id: Some(principal.user_id.clone()),
                category: Some("execution".to_string()),
                limit: Some(limit),
                offset: Some(offset),
                ..Default::default()
            })
            .map_err(AppError::internal)?;
        return Ok(Json(page.items.into_iter().map(audit_event_to_history_entry).collect()));
    }
    let entries =
        state.app.storage.load_history_entries(limit, offset, q.activity_kind).await.map_err(AppError::from)?;
    Ok(Json(entries))
}

pub async fn search_history(
    State(state): State<Arc<WebState>>,
    Json(request): Json<HistorySearchRequest>,
) -> Result<Json<HistorySearchResult>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        let connection_id = request.connections.first().map(|c| c.connection_id.clone()).filter(|s| !s.is_empty());
        let database_name = request.databases.first().map(|d| d.database.clone()).filter(|s| !s.is_empty());
        let status = request.success.map(|ok| if ok { "ok".to_string() } else { "error".to_string() });
        let limit = if request.limit == 0 { 100 } else { request.limit };
        let page = team
            .audit
            .query_events(&AuditQueryFilter {
                user_id: Some(principal.user_id.clone()),
                category: Some("execution".to_string()),
                connection_id,
                database_name,
                status,
                keyword: if request.search_text.trim().is_empty() { None } else { Some(request.search_text) },
                limit: Some(limit),
                offset: Some(0),
                ..Default::default()
            })
            .map_err(AppError::internal)?;
        return Ok(Json(HistorySearchResult {
            entries: page.items.into_iter().map(audit_event_to_history_entry).collect(),
            next_cursor: None,
            total: page.total.max(0) as usize,
        }));
    }
    state.app.storage.search_history_entries(request).await.map(Json).map_err(AppError::from)
}

pub async fn load_history_connection_options(
    State(state): State<Arc<WebState>>,
) -> Result<Json<Vec<HistoryConnectionOption>>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        let page = team
            .audit
            .query_events(&AuditQueryFilter {
                user_id: Some(principal.user_id.clone()),
                category: Some("execution".to_string()),
                limit: Some(500),
                offset: Some(0),
                ..Default::default()
            })
            .map_err(AppError::internal)?;
        let mut grouped: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
        for ev in page.items {
            if ev.connection_id.is_empty() {
                continue;
            }
            let entry = grouped.entry(ev.connection_id.clone()).or_insert_with(|| (ev.connection_name, Vec::new()));
            if !ev.database_name.is_empty() && !entry.1.contains(&ev.database_name) {
                entry.1.push(ev.database_name);
            }
        }
        let options = grouped
            .into_iter()
            .map(|(connection_id, (connection_name, databases))| HistoryConnectionOption {
                connection_id,
                connection_name,
                databases,
            })
            .collect();
        return Ok(Json(options));
    }
    state.app.storage.load_history_connection_options().await.map(Json).map_err(AppError::from)
}

pub async fn clear_history(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HistoryClearQuery>,
) -> Result<Json<()>, AppError> {
    if state.is_team_mode() {
        return Ok(Json(()));
    }
    if let Some(source) = query.source.as_deref().filter(|source| !source.trim().is_empty()) {
        state.app.storage.clear_history_by_source(source).await.map_err(AppError::from)?;
    } else {
        state.app.storage.clear_history().await.map_err(AppError::from)?;
    }
    Ok(Json(()))
}

pub async fn delete_history_entry(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Result<Json<()>, AppError> {
    if state.is_team_mode() {
        return Ok(Json(()));
    }
    state.app.storage.delete_history_entry(&id).await.map_err(AppError::from)?;
    Ok(Json(()))
}
