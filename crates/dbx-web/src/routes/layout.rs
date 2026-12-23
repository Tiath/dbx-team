// Modified by Tiath for DBX Team Edition
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use dbx_core::team::TeamRole;
use serde::Deserialize;

use crate::error::AppError;
use crate::state::WebState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveLayoutRequest {
    pub layout: serde_json::Value,
}

pub async fn save_sidebar_layout(
    State(state): State<Arc<WebState>>,
    Json(body): Json<SaveLayoutRequest>,
) -> Result<Json<()>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Ok(Json(()));
        }
        if !principal.role.is_admin() {
            state
                .app
                .storage
                .save_team_user_sidebar_layout(&principal.user_id, &body.layout)
                .await
                .map_err(AppError::from)?;
            return Ok(Json(()));
        }
    }
    state.app.storage.save_sidebar_layout(&body.layout).await.map_err(AppError::from)?;
    Ok(Json(()))
}

pub async fn load_sidebar_layout(State(state): State<Arc<WebState>>) -> Result<Json<serde_json::Value>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Ok(Json(serde_json::Value::Null));
        }
        if !principal.role.is_admin() {
            let allowed_ids: HashSet<String> = team
                .iam
                .effective_access_map(&principal.user_id, principal.role)
                .map_err(AppError::internal)?
                .into_iter()
                .filter_map(|(cid, access)| access.allowed.then_some(cid))
                .collect();
            let global = state.app.storage.load_sidebar_layout().await.map_err(AppError::from)?;
            let personal =
                state.app.storage.load_team_user_sidebar_layout(&principal.user_id).await.map_err(AppError::from)?;
            return Ok(Json(project_member_sidebar_layout(global, personal, &allowed_ids)));
        }
    }
    let layout = state.app.storage.load_sidebar_layout().await.map_err(AppError::from)?;
    Ok(Json(layout.unwrap_or(serde_json::Value::Null)))
}

fn extract_personal_collapsed_map(personal: Option<&serde_json::Value>) -> HashMap<String, bool> {
    let mut out = HashMap::new();
    let Some(groups) = personal.and_then(|v| v.get("groups")).and_then(|g| g.as_array()) else {
        return out;
    };
    for grp in groups {
        if let (Some(id), Some(collapsed)) =
            (grp.get("id").and_then(|v| v.as_str()), grp.get("collapsed").and_then(|v| v.as_bool()))
        {
            out.insert(id.to_string(), collapsed);
        }
    }
    out
}

fn filter_order_entries(
    entries: &[serde_json::Value],
    allowed_ids: &HashSet<String>,
    kept_group_ids: &mut HashSet<String>,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for entry in entries {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        match obj.get("type").and_then(|v| v.as_str()) {
            Some("connection") => {
                if obj.get("id").and_then(|v| v.as_str()).is_some_and(|id| allowed_ids.contains(id)) {
                    out.push(entry.clone());
                }
            }
            Some("group") => {
                let Some(group_id) = obj.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                let mut next_obj = obj.clone();
                let mut has_any = false;
                if let Some(children) = obj.get("children").and_then(|v| v.as_array()) {
                    let filtered_children = filter_order_entries(children, allowed_ids, kept_group_ids);
                    has_any |= !filtered_children.is_empty();
                    next_obj.insert("children".to_string(), serde_json::Value::Array(filtered_children));
                }
                if let Some(conn_ids) = obj.get("connectionIds").and_then(|v| v.as_array()) {
                    let filtered_conns: Vec<serde_json::Value> = conn_ids
                        .iter()
                        .filter(|v| v.as_str().is_some_and(|id| allowed_ids.contains(id)))
                        .cloned()
                        .collect();
                    has_any |= !filtered_conns.is_empty();
                    next_obj.insert("connectionIds".to_string(), serde_json::Value::Array(filtered_conns));
                }
                if has_any {
                    kept_group_ids.insert(group_id.to_string());
                    out.push(serde_json::Value::Object(next_obj));
                }
            }
            _ => {}
        }
    }
    out
}

pub(crate) fn project_member_sidebar_layout(
    global: Option<serde_json::Value>,
    personal: Option<serde_json::Value>,
    allowed_ids: &HashSet<String>,
) -> serde_json::Value {
    let personal_collapsed = extract_personal_collapsed_map(personal.as_ref());
    let Some(base) = global.or(personal) else {
        return serde_json::Value::Null;
    };
    let Some(base_obj) = base.as_object() else {
        return serde_json::Value::Null;
    };
    let order_arr = base_obj.get("order").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut kept_group_ids = HashSet::new();
    let filtered_order = filter_order_entries(&order_arr, allowed_ids, &mut kept_group_ids);

    let groups_arr = base_obj.get("groups").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut filtered_groups = Vec::new();
    for mut grp in groups_arr {
        let Some(grp_obj) = grp.as_object_mut() else {
            continue;
        };
        let Some(gid) = grp_obj.get("id").and_then(|v| v.as_str()).map(str::to_string) else {
            continue;
        };
        if !kept_group_ids.contains(&gid) {
            continue;
        }
        if let Some(&collapsed) = personal_collapsed.get(&gid) {
            grp_obj.insert("collapsed".to_string(), serde_json::Value::Bool(collapsed));
        }
        filtered_groups.push(grp);
    }

    serde_json::json!({
        "groups": filtered_groups,
        "order": filtered_order,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveTableVGroupsRequest {
    pub scope_key: String,
    pub layout: serde_json::Value,
}

pub async fn save_table_vgroups(
    State(state): State<Arc<WebState>>,
    Json(body): Json<SaveTableVGroupsRequest>,
) -> Result<Json<()>, AppError> {
    state.app.storage.save_table_vgroups(&body.scope_key, &body.layout).await.map_err(AppError::from)?;
    Ok(Json(()))
}

pub async fn load_table_vgroups(State(state): State<Arc<WebState>>) -> Result<Json<serde_json::Value>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Ok(Json(serde_json::json!({})));
        }
        if !principal.role.is_admin() {
            let allowed_ids: HashSet<String> = team
                .iam
                .effective_access_map(&principal.user_id, principal.role)
                .map_err(AppError::internal)?
                .into_iter()
                .filter_map(|(cid, access)| access.allowed.then_some(cid))
                .collect();
            let layouts = state.app.storage.load_table_vgroups().await.map_err(AppError::from)?;
            if let serde_json::Value::Object(map) = layouts {
                let filtered: serde_json::Map<String, serde_json::Value> = map
                    .into_iter()
                    .filter(|(scope_key, _)| scope_key.split('\0').next().is_some_and(|cid| allowed_ids.contains(cid)))
                    .collect();
                return Ok(Json(serde_json::Value::Object(filtered)));
            }
            return Ok(Json(serde_json::json!({})));
        }
    }
    let layouts = state.app.storage.load_table_vgroups().await.map_err(AppError::from)?;
    Ok(Json(layouts))
}

pub async fn delete_table_vgroups_for_connection(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(connection_id): axum::extract::Path<String>,
) -> Result<Json<()>, AppError> {
    state.app.storage.delete_table_vgroups_for_connection(&connection_id).await.map_err(AppError::from)?;
    Ok(Json(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_sidebar_projection_strips_ungranted_groups_and_overlays_personal_collapse() {
        let global = serde_json::json!({
            "groups": [
                { "id": "g-orders", "name": "Orders Cluster", "collapsed": false },
                { "id": "g-secret", "name": "Finance Secret", "collapsed": false }
            ],
            "order": [
                {
                    "type": "group",
                    "id": "g-orders",
                    "children": [
                        { "type": "connection", "id": "conn-allowed" },
                        { "type": "connection", "id": "conn-denied" }
                    ]
                },
                {
                    "type": "group",
                    "id": "g-secret",
                    "children": [
                        { "type": "connection", "id": "conn-finance" }
                    ]
                }
            ]
        });
        let personal = serde_json::json!({
            "groups": [
                { "id": "g-orders", "name": "Orders Cluster", "collapsed": true }
            ],
            "order": []
        });
        let allowed = HashSet::from(["conn-allowed".to_string()]);
        let projected = project_member_sidebar_layout(Some(global), Some(personal), &allowed);
        let groups = projected["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["id"], "g-orders");
        assert_eq!(groups[0]["collapsed"], true);

        let order = projected["order"].as_array().unwrap();
        assert_eq!(order.len(), 1);
        let children = order[0]["children"].as_array().unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0]["id"], "conn-allowed");
    }
}
