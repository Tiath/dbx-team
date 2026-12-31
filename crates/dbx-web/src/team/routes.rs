// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use dbx_core::team::{
    canonical_team_db_type, current_principal, AuditCategory, AuditChainVerifyResult, AuditDecision,
    AuditFacetsResponse, AuditQueryFilter, AuditQueryPage, AuditStatus, ConnectionGrant, CreateTeamUserInput,
    DataMaskingRule, EffectiveConnectionAccess, IssuedTeamMcpToken, SaveConnectionGrantInput, SaveDataMaskingRuleInput,
    SaveTeamGroupInput, TeamGroup, TeamMaskingPolicy, TeamMcpMode, TeamMcpTokenInfo, TeamRole, TeamSessionInfo,
    TeamUser, TeamWatermarkSettings, UpdateTeamUserInput,
};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::state::WebState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMeResponse {
    pub team_mode: bool,
    pub user: Option<TeamMeUser>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark: Option<TeamWatermarkSettings>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMeUser {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: TeamRole,
    pub mcp_mode: TeamMcpMode,
    pub effective_mcp_mode: TeamMcpMode,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MyMcpTokensResponse {
    pub endpoint_enabled: bool,
    pub endpoint_path: String,
    pub mcp_mode: TeamMcpMode,
    pub effective_mcp_mode: TeamMcpMode,
    pub tokens: Vec<TeamMcpTokenInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueMcpTokenRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

#[derive(Deserialize)]
pub struct ListMcpTokensQuery {
    pub user_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminConnectionSummary {
    pub id: String,
    pub name: String,
    pub db_type: String,
    pub database: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDatabasesResponse {
    pub connection_id: String,
    pub databases: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListConnectionObjectsQuery {
    pub database: String,
    #[serde(default)]
    pub schema: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDatabaseObjectsResponse {
    pub connection_id: String,
    pub database: String,
    pub supports_schemas: bool,
    pub schemas: Vec<String>,
    pub active_schema: Option<String>,
    pub tables: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminResetPasswordRequest {
    pub new_password: String,
    #[serde(default)]
    pub must_change_password: bool,
}

#[derive(Deserialize)]
pub struct ListGrantsQuery {
    pub connection_id: Option<String>,
}

pub async fn get_me(State(state): State<Arc<WebState>>) -> Json<TeamMeResponse> {
    if !state.is_team_mode() {
        return Json(TeamMeResponse { team_mode: false, user: None, client_ip: None, watermark: None });
    }
    let principal_opt = current_principal();
    let client_ip = principal_opt.as_ref().and_then(|p| p.client_ip.clone());
    let user = principal_opt.map(|p| {
        let (mcp_mode, effective_mcp_mode) = state
            .app
            .team_runtime()
            .and_then(|team| team.iam.get_user_by_id(&p.user_id).ok().flatten())
            .map(|u| (u.mcp_mode, u.effective_mcp_mode))
            .unwrap_or_else(|| {
                let fallback = if p.role.is_admin() { TeamMcpMode::Inherit } else { TeamMcpMode::Disabled };
                (fallback, fallback)
            });
        TeamMeUser {
            id: p.user_id.clone(),
            username: p.username.clone(),
            display_name: p.display_name.clone(),
            role: p.role,
            mcp_mode,
            effective_mcp_mode,
        }
    });
    let watermark = if user.is_some() { state.app.storage.load_team_watermark_settings().await.ok() } else { None };
    Json(TeamMeResponse { team_mode: true, user, client_ip, watermark })
}

pub async fn get_my_grants(
    State(state): State<Arc<WebState>>,
) -> Result<Json<Vec<EffectiveConnectionAccess>>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let principal = team.require_principal().map_err(AppError::unauthorized)?;
    if principal.role == TeamRole::Admin {
        let connections = state.app.storage.load_connections().await.map_err(AppError::from)?;
        let all = connections.into_iter().map(|c| EffectiveConnectionAccess::full_admin(&c.id)).collect();
        return Ok(Json(all));
    }
    let map = team.iam.effective_access_map(&principal.user_id, principal.role).map_err(AppError::internal)?;
    Ok(Json(map.into_values().collect()))
}

pub async fn list_connections_summary(
    State(state): State<Arc<WebState>>,
) -> Result<Json<Vec<AdminConnectionSummary>>, AppError> {
    let configs = state.app.storage.load_connections().await.map_err(AppError::from)?;
    let allowed_ids = if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role.can_view_all_audit() {
            None
        } else {
            let map = team.iam.effective_access_map(&principal.user_id, principal.role).map_err(AppError::internal)?;
            Some(
                map.into_iter()
                    .filter_map(|(cid, access)| access.allowed.then_some(cid))
                    .collect::<std::collections::HashSet<String>>(),
            )
        }
    } else {
        None
    };

    let out = configs
        .into_iter()
        .filter(|cfg| allowed_ids.as_ref().is_none_or(|ids| ids.contains(&cfg.id)))
        .map(|cfg| {
            let db_type = canonical_team_db_type(&cfg);
            AdminConnectionSummary { id: cfg.id, name: cfg.name, db_type, database: cfg.database }
        })
        .collect();
    Ok(Json(out))
}

pub async fn list_connection_databases(
    State(state): State<Arc<WebState>>,
    Path(connection_id): Path<String>,
) -> Result<Json<ConnectionDatabasesResponse>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }

    let stored = state
        .app
        .storage
        .load_connections()
        .await
        .map_err(AppError::from)?
        .into_iter()
        .find(|c| c.id == connection_id)
        .ok_or_else(|| AppError::not_found(format!("Connection '{connection_id}' not found")))?;

    {
        let mut runtime_configs = state.app.configs.write().await;
        runtime_configs.entry(connection_id.clone()).or_insert_with(|| stored.clone());
    }

    use dbx_core::models::connection::DatabaseType;
    let mut names: Vec<String> = match stored.db_type {
        DatabaseType::Redis => dbx_core::redis_ops::redis_list_databases_core(&state.app, &connection_id)
            .await
            .map_err(AppError::from)?
            .into_iter()
            .map(|info| info.db.to_string())
            .collect(),
        DatabaseType::MongoDb
        | DatabaseType::DynamoDb
        | DatabaseType::Elasticsearch
        | DatabaseType::Easysearch
        | DatabaseType::Solr
        | DatabaseType::CouchDb
        | DatabaseType::Meilisearch => {
            if !state.app.is_connection_open(&connection_id).await {
                state.app.get_or_create_pool(&connection_id, None).await.map_err(AppError::from)?;
            }
            dbx_core::document_ops::list_databases_core(&state.app, &connection_id).await.map_err(AppError::from)?
        }
        _ => dbx_core::schema::list_databases_core(&state.app, &connection_id)
            .await
            .map_err(AppError::from)?
            .into_iter()
            .map(|info| info.name)
            .collect(),
    };

    if let Some(configured_db) = stored.database.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(configured_db)) {
            names.insert(0, configured_db.to_string());
        }
    }

    Ok(Json(ConnectionDatabasesResponse { connection_id, databases: names }))
}

pub async fn list_connection_objects(
    State(state): State<Arc<WebState>>,
    Path(connection_id): Path<String>,
    Query(query): Query<ListConnectionObjectsQuery>,
) -> Result<Json<ConnectionDatabaseObjectsResponse>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }

    let database = query.database.trim().to_string();
    if database.is_empty() {
        return Err(AppError::bad_request("database query parameter is required"));
    }

    let stored = state
        .app
        .storage
        .load_connections()
        .await
        .map_err(AppError::from)?
        .into_iter()
        .find(|c| c.id == connection_id)
        .ok_or_else(|| AppError::not_found(format!("Connection '{connection_id}' not found")))?;

    {
        let mut runtime_configs = state.app.configs.write().await;
        runtime_configs.entry(connection_id.clone()).or_insert_with(|| stored.clone());
    }

    use dbx_core::models::connection::DatabaseType;
    match stored.db_type {
        DatabaseType::Redis => Ok(Json(ConnectionDatabaseObjectsResponse {
            connection_id,
            database,
            supports_schemas: false,
            schemas: Vec::new(),
            active_schema: None,
            tables: Vec::new(),
        })),
        DatabaseType::MongoDb
        | DatabaseType::DynamoDb
        | DatabaseType::Elasticsearch
        | DatabaseType::Easysearch
        | DatabaseType::Solr
        | DatabaseType::CouchDb
        | DatabaseType::Meilisearch => {
            if !state.app.is_connection_open(&connection_id).await {
                state.app.get_or_create_pool(&connection_id, None).await.map_err(AppError::from)?;
            }
            let collections = dbx_core::document_ops::list_collections_core(&state.app, &connection_id, &database)
                .await
                .map_err(AppError::from)?
                .into_iter()
                .map(|c| c.name)
                .collect();
            Ok(Json(ConnectionDatabaseObjectsResponse {
                connection_id,
                database,
                supports_schemas: false,
                schemas: Vec::new(),
                active_schema: None,
                tables: collections,
            }))
        }
        _ => {
            let model = dbx_core::team::resolve_namespace_model(stored.db_type, Some(&stored));
            if model.is_three_tier() {
                let schemas = dbx_core::schema::list_schemas_core(&state.app, &connection_id, &database)
                    .await
                    .map_err(AppError::from)?;
                let requested_schema = query.schema.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let active_schema = if let Some(req_sch) = requested_schema {
                    Some(
                        schemas
                            .iter()
                            .find(|s| s.eq_ignore_ascii_case(req_sch))
                            .cloned()
                            .unwrap_or_else(|| req_sch.to_string()),
                    )
                } else if let Some(def_sch) = model.default_schema() {
                    schemas
                        .iter()
                        .find(|s| s.eq_ignore_ascii_case(def_sch))
                        .cloned()
                        .or_else(|| schemas.first().cloned())
                        .or_else(|| Some(def_sch.to_string()))
                } else {
                    schemas.first().cloned()
                };

                let tables = if let Some(ref sch) = active_schema {
                    dbx_core::schema::list_tables_core(
                        &state.app,
                        &connection_id,
                        &database,
                        sch,
                        None,
                        Some(1000),
                        Some(0),
                        None,
                        None,
                    )
                    .await
                    .map_err(AppError::from)?
                    .into_iter()
                    .map(|t| t.name)
                    .collect()
                } else {
                    Vec::new()
                };
                Ok(Json(ConnectionDatabaseObjectsResponse {
                    connection_id,
                    database,
                    supports_schemas: true,
                    schemas,
                    active_schema,
                    tables,
                }))
            } else {
                let tables = dbx_core::schema::list_tables_core(
                    &state.app,
                    &connection_id,
                    &database,
                    &database,
                    None,
                    Some(1000),
                    Some(0),
                    None,
                    None,
                )
                .await
                .map_err(AppError::from)?
                .into_iter()
                .map(|t| t.name)
                .collect();
                Ok(Json(ConnectionDatabaseObjectsResponse {
                    connection_id,
                    database,
                    supports_schemas: false,
                    schemas: Vec::new(),
                    active_schema: None,
                    tables,
                }))
            }
        }
    }
}

pub async fn list_users(State(state): State<Arc<WebState>>) -> Result<Json<Vec<TeamUser>>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let users = team.iam.list_users().map_err(AppError::internal)?;
    Ok(Json(users))
}

pub async fn create_user(
    State(state): State<Arc<WebState>>,
    Json(input): Json<CreateTeamUserInput>,
) -> Result<Json<TeamUser>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let created = team.iam.create_user(input).map_err(AppError::bad_request)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:CREATE_USER",
            &format!(
                "Created user '{}' with role '{}' (mcp_mode={})",
                created.username,
                created.role.as_str(),
                created.mcp_mode.as_str()
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(created))
}

pub async fn update_user(
    State(state): State<Arc<WebState>>,
    Path(user_id): Path<String>,
    Json(input): Json<UpdateTeamUserInput>,
) -> Result<Json<TeamUser>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let (updated, revoked_sessions) = team.iam.update_user(&user_id, input).map_err(AppError::bad_request)?;
    for sid in &revoked_sessions {
        dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, sid);
        state.app.session_credentials.clear_owner(sid);
    }
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:UPDATE_USER",
            &format!(
                "Updated user '{}' (role={}, enabled={}, mcp_mode={}, effective_mcp={})",
                updated.username,
                updated.role.as_str(),
                updated.enabled,
                updated.mcp_mode.as_str(),
                updated.effective_mcp_mode.as_str()
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(updated))
}

pub async fn reset_user_password(
    State(state): State<Arc<WebState>>,
    Path(user_id): Path<String>,
    Json(body): Json<AdminResetPasswordRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let revoked = team
        .iam
        .admin_reset_password(&user_id, &body.new_password, body.must_change_password)
        .map_err(AppError::bad_request)?;
    for sid in &revoked {
        dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, sid);
        state.app.session_credentials.clear_owner(sid);
    }
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:RESET_PASSWORD",
            &format!("Reset password for user_id='{user_id}'"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true, "revokedSessions": revoked.len() })))
}

pub async fn delete_user(
    State(state): State<Arc<WebState>>,
    Path(user_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if actor.user_id == user_id {
        return Err(AppError::bad_request("Cannot delete your own active account"));
    }
    let revoked = team.iam.delete_user(&user_id).map_err(AppError::bad_request)?;
    for sid in &revoked {
        dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, sid);
        state.app.session_credentials.clear_owner(sid);
    }
    let _ = state.app.storage.delete_tab_runtime_cache_owner(&format!("team_u:{user_id}")).await;
    let _ = state.app.storage.delete_team_user_personal_data(&user_id).await;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:DELETE_USER",
            &format!("Deleted user_id='{user_id}'"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn list_groups(State(state): State<Arc<WebState>>) -> Result<Json<Vec<TeamGroup>>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    Ok(Json(team.iam.list_groups().map_err(AppError::internal)?))
}

pub async fn create_group(
    State(state): State<Arc<WebState>>,
    Json(input): Json<SaveTeamGroupInput>,
) -> Result<Json<TeamGroup>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let group = team.iam.create_group(input).map_err(AppError::bad_request)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:CREATE_GROUP",
            &format!(
                "Created group '{}' ({} members, mcp_mode={})",
                group.name,
                group.member_user_ids.len(),
                group.mcp_mode.as_str()
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(group))
}

pub async fn update_group(
    State(state): State<Arc<WebState>>,
    Path(group_id): Path<String>,
    Json(input): Json<SaveTeamGroupInput>,
) -> Result<Json<TeamGroup>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let group = team.iam.update_group(&group_id, input).map_err(AppError::bad_request)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:UPDATE_GROUP",
            &format!(
                "Updated group '{}' ({} members, mcp_mode={})",
                group.name,
                group.member_user_ids.len(),
                group.mcp_mode.as_str()
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(group))
}

pub async fn delete_group(
    State(state): State<Arc<WebState>>,
    Path(group_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    team.iam.delete_group(&group_id).map_err(AppError::bad_request)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:DELETE_GROUP",
            &format!("Deleted group_id='{group_id}'"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn list_grants(
    State(state): State<Arc<WebState>>,
    Query(query): Query<ListGrantsQuery>,
) -> Result<Json<Vec<ConnectionGrant>>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    Ok(Json(team.iam.list_grants(query.connection_id.as_deref()).map_err(AppError::internal)?))
}

pub async fn upsert_grant(
    State(state): State<Arc<WebState>>,
    Json(input): Json<SaveConnectionGrantInput>,
) -> Result<Json<ConnectionGrant>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let grant = team.iam.upsert_grant(input, &actor.username).map_err(AppError::bad_request)?;
    let scope_desc = if grant.all_databases { "*".to_string() } else { grant.databases.join(",") };
    let schema_desc = if grant.all_schemas { "*".to_string() } else { grant.schemas.join(",") };
    let table_desc = if grant.all_tables { "*".to_string() } else { grant.tables.join(",") };
    let expiry_desc = grant.expires_at.map_or_else(|| "permanent".to_string(), |ts| format!("expires_at={ts}"));
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:UPSERT_GRANT",
            &format!(
                "Granted connection='{}' dbs='{}' schemas='{}' tables='{}' to {}:{} (query={}, dml={}, ddl={}, export={}, admin={}, clearance={}, {})",
                grant.connection_id,
                scope_desc,
                schema_desc,
                table_desc,
                grant.subject_type.as_str(),
                grant.subject_id,
                grant.perms.can_query,
                grant.perms.can_dml,
                grant.perms.can_ddl,
                grant.perms.can_export,
                grant.perms.can_admin,
                grant.clearance_level.as_str(),
                expiry_desc
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(grant))
}

pub async fn delete_expired_grants(State(state): State<Arc<WebState>>) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let removed_count = team.iam.delete_expired_grants().map_err(AppError::internal)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:CLEANUP_EXPIRED_GRANTS",
            &format!("Cleaned up {removed_count} expired connection grants"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true, "removedCount": removed_count })))
}

pub async fn get_watermark_settings(
    State(state): State<Arc<WebState>>,
) -> Result<Json<TeamWatermarkSettings>, AppError> {
    if !state.is_team_mode() {
        return Err(AppError::bad_request("Team mode is not enabled"));
    }
    let settings = state.app.storage.load_team_watermark_settings().await.map_err(AppError::from)?;
    Ok(Json(settings))
}

pub async fn update_watermark_settings(
    State(state): State<Arc<WebState>>,
    Json(input): Json<TeamWatermarkSettings>,
) -> Result<Json<TeamWatermarkSettings>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }
    let saved = state.app.storage.save_team_watermark_settings(&input).await.map_err(AppError::from)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:UPDATE_WATERMARK",
            &format!(
                "Updated screen watermark policy (enabled={}, show_ip={}, show_time={}, density={}, custom_text='{}')",
                saved.enabled, saved.show_ip, saved.show_time, saved.density, saved.custom_text
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(saved))
}

pub async fn delete_grant(
    State(state): State<Arc<WebState>>,
    Path(grant_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let removed = team.iam.delete_grant(&grant_id).map_err(AppError::internal)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:DELETE_GRANT",
            &format!("Revoked grant_id='{grant_id}' (removed={removed})"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

#[derive(Deserialize)]
pub struct ListMaskingRulesQuery {
    #[serde(default, alias = "connectionId")]
    pub connection_id: Option<String>,
}

async fn notify_cluster_masking_sync(team: &dbx_core::team::TeamRuntime) {
    if let Some(ref cluster) = team.cluster {
        if let Err(err) = cluster.publish_event("masking_sync", &serde_json::json!({})).await {
            log::warn!("[team-cluster] Failed to publish masking_sync event: {err}");
        }
    }
}

pub async fn get_masking_policy(State(state): State<Arc<WebState>>) -> Result<Json<TeamMaskingPolicy>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }
    let policy = team.iam.get_masking_policy().map_err(AppError::internal)?;
    Ok(Json(policy))
}

pub async fn update_masking_policy(
    State(state): State<Arc<WebState>>,
    Json(input): Json<TeamMaskingPolicy>,
) -> Result<Json<TeamMaskingPolicy>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }
    let saved = team.iam.save_masking_policy(&input).map_err(AppError::bad_request)?;
    team.reload_masking_engine().map_err(AppError::internal)?;
    notify_cluster_masking_sync(team).await;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:UPDATE_MASKING_POLICY",
            &format!(
                "Updated dynamic data masking policy (enabled={}, enforce_on_mcp_and_ai={}, apply_to_admins={}, block_where_on_sensitive={}, unresolved_query_mode={})",
                saved.enabled,
                saved.enforce_on_mcp_and_ai,
                saved.apply_to_admins,
                saved.block_where_on_sensitive,
                saved.unresolved_query_mode.as_str()
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(saved))
}

pub async fn list_masking_rules(
    State(state): State<Arc<WebState>>,
    Query(query): Query<ListMaskingRulesQuery>,
) -> Result<Json<Vec<DataMaskingRule>>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }
    let filter_conn = query.connection_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let rules = team.iam.list_masking_rules(filter_conn).map_err(AppError::internal)?;
    Ok(Json(rules))
}

pub async fn upsert_masking_rule(
    State(state): State<Arc<WebState>>,
    Json(input): Json<SaveDataMaskingRuleInput>,
) -> Result<Json<DataMaskingRule>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }
    let rule = team.iam.upsert_masking_rule(input, &actor.username).map_err(AppError::bad_request)?;
    team.reload_masking_engine().map_err(AppError::internal)?;
    notify_cluster_masking_sync(team).await;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:UPSERT_MASKING_RULE",
            &format!(
                "Saved masking rule id='{}' name='{}' scope='{}:{}.{}.{}' cols=[{}] users=[{}] level={} algo={} enabled={}",
                rule.id,
                rule.name,
                rule.connection_id,
                rule.database_pattern,
                rule.schema_pattern,
                rule.table_pattern,
                rule.column_patterns.join(","),
                if rule.target_user_ids.is_empty() { "*".to_string() } else { rule.target_user_ids.join(",") },
                rule.sensitivity_level.as_str(),
                rule.algorithm.as_str(),
                rule.enabled
            ),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(rule))
}

pub async fn delete_masking_rule(
    State(state): State<Arc<WebState>>,
    Path(rule_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    if !actor.role.is_admin() {
        return Err(AppError::forbidden("Administrator role required"));
    }
    let removed = team.iam.delete_masking_rule(&rule_id).map_err(AppError::internal)?;
    team.reload_masking_engine().map_err(AppError::internal)?;
    notify_cluster_masking_sync(team).await;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:DELETE_MASKING_RULE",
            &format!("Deleted masking rule id='{rule_id}' (removed={removed})"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

pub async fn list_sessions(State(state): State<Arc<WebState>>) -> Result<Json<Vec<TeamSessionInfo>>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    Ok(Json(team.iam.list_active_sessions().map_err(AppError::internal)?))
}

pub async fn revoke_session(
    State(state): State<Arc<WebState>>,
    Path(session_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let removed = team.iam.revoke_session_by_id(&session_id).map_err(AppError::internal)?;
    if removed {
        dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, &session_id);
        state.app.session_credentials.clear_owner(&session_id);
    }
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:REVOKE_SESSION",
            &format!("Force-revoked session_id='{session_id}'"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

pub async fn get_my_mcp_tokens(State(state): State<Arc<WebState>>) -> Result<Json<MyMcpTokensResponse>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let user = team
        .iam
        .get_user_by_id(&actor.user_id)
        .map_err(AppError::internal)?
        .ok_or_else(|| AppError::unauthorized("User not found"))?;
    let tokens = team.iam.list_mcp_tokens(Some(&actor.user_id)).map_err(AppError::internal)?;
    let endpoint_path =
        if state.public_base_path == "/" { "/mcp".to_string() } else { format!("{}/mcp", state.public_base_path) };
    Ok(Json(MyMcpTokensResponse {
        endpoint_enabled: !state.demo_mode && state.web_mcp.is_enabled(),
        endpoint_path,
        mcp_mode: user.mcp_mode,
        effective_mcp_mode: user.effective_mcp_mode,
        tokens,
    }))
}

pub async fn issue_my_mcp_token(
    State(state): State<Arc<WebState>>,
    Json(body): Json<IssueMcpTokenRequest>,
) -> Result<Json<IssuedTeamMcpToken>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let issued = match team.iam.issue_mcp_token(&actor.user_id, body.name.as_deref(), body.ttl_secs) {
        Ok(issued) => issued,
        Err(reason) => {
            let _ = team.audit.record_management_event(
                &actor,
                AuditCategory::Auth,
                "MCP:ISSUE_TOKEN",
                "Attempted to issue personal MCP token",
                AuditDecision::Denied,
                AuditStatus::Denied,
                Some(&reason),
            );
            return Err(AppError::bad_request(reason));
        }
    };
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Auth,
            "MCP:ISSUE_TOKEN",
            &format!("Issued personal MCP token '{}' (prefix={})", issued.token.name, issued.token.token_prefix),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(issued))
}

pub async fn revoke_my_mcp_token(
    State(state): State<Arc<WebState>>,
    Path(token_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let removed = team.iam.revoke_mcp_token(&token_id, Some(&actor.user_id)).map_err(AppError::internal)?;
    if removed {
        state.app.session_credentials.clear_owner(&format!("mcp:{token_id}"));
    }
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Auth,
            "MCP:REVOKE_TOKEN",
            &format!("Revoked personal MCP token id='{token_id}' (removed={removed})"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

pub async fn list_all_mcp_tokens(
    State(state): State<Arc<WebState>>,
    Query(query): Query<ListMcpTokensQuery>,
) -> Result<Json<Vec<TeamMcpTokenInfo>>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let tokens = team.iam.list_mcp_tokens(query.user_id.as_deref()).map_err(AppError::internal)?;
    Ok(Json(tokens))
}

pub async fn admin_revoke_mcp_token(
    State(state): State<Arc<WebState>>,
    Path(token_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let removed = team.iam.revoke_mcp_token(&token_id, None).map_err(AppError::internal)?;
    if removed {
        state.app.session_credentials.clear_owner(&format!("mcp:{token_id}"));
    }
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Management,
            "IAM:REVOKE_MCP_TOKEN",
            &format!("Admin force-revoked MCP token id='{token_id}' (removed={removed})"),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

pub async fn query_audit_events(
    State(state): State<Arc<WebState>>,
    Json(mut filter): Json<AuditQueryFilter>,
) -> Result<Json<AuditQueryPage>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    // Ordinary members may only query their own execution audit events.
    if !actor.role.can_view_all_audit() {
        filter.user_id = Some(actor.user_id.clone());
        filter.username = None;
    }
    let page = team.audit.query_events(&filter).map_err(AppError::internal)?;
    Ok(Json(page))
}

pub async fn get_audit_facets(State(state): State<Arc<WebState>>) -> Result<Json<AuditFacetsResponse>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    let user_scope = (!actor.role.can_view_all_audit()).then_some(actor.user_id.as_str());
    let facets = team.audit.query_facets(user_scope).map_err(AppError::internal)?;
    Ok(Json(facets))
}

pub async fn verify_audit_chain(State(state): State<Arc<WebState>>) -> Result<Json<AuditChainVerifyResult>, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let result = team.audit.verify_hash_chain(None).map_err(AppError::internal)?;
    Ok(Json(result))
}

pub async fn export_audit_csv(
    State(state): State<Arc<WebState>>,
    Json(filter): Json<AuditQueryFilter>,
) -> Result<Response, AppError> {
    let team = state.app.team_runtime().ok_or_else(|| AppError::bad_request("Team mode is not enabled"))?;
    let actor = team.require_principal().map_err(AppError::unauthorized)?;
    team.audit
        .record_management_event(
            &actor,
            AuditCategory::Export,
            "AUDIT:EXPORT_CSV",
            "Exported audit log to CSV",
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        )
        .map_err(AppError::internal)?;
    let csv_body = team.audit.export_csv(&filter).map_err(AppError::internal)?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"dbx-audit-events.csv\""),
        ],
        csv_body,
    )
        .into_response())
}
