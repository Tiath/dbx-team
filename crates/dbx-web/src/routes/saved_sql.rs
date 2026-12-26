use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::Json;
use dbx_core::saved_sql::{SavedSqlFile, SavedSqlFolder, SavedSqlLibrary, SavedSqlScope, SavedSqlTargetUpdate};
use dbx_core::team::{AuditCategory, AuditDecision, AuditStatus, EffectiveConnectionAccess, TeamRole};

use crate::error::AppError;
use crate::state::WebState;

fn map_team_saved_sql_error(err: String) -> AppError {
    if err.contains("belongs to another scope or user") || err.contains("Only administrators can") {
        AppError::forbidden(err)
    } else if err.contains("does not exist in target scope") || err.contains("cannot be its own parent") {
        AppError::bad_request(err)
    } else if err.contains("Default query no longer exists") {
        AppError::not_found(err)
    } else {
        AppError::from(err)
    }
}

fn member_can_view_team_file(file: &SavedSqlFile, access_map: &HashMap<String, EffectiveConnectionAccess>) -> bool {
    let cid = file.connection_id.trim();
    if cid.is_empty() {
        return false;
    }
    let Some(access) = access_map.get(cid) else {
        return false;
    };
    if !access.allowed {
        return false;
    }
    let db = file.database.trim();
    db.is_empty() || access.allows_database(Some(db))
}

fn filter_member_saved_sql_library(
    library: SavedSqlLibrary,
    access_map: &HashMap<String, EffectiveConnectionAccess>,
) -> SavedSqlLibrary {
    let mut personal_folders = Vec::new();
    let mut team_folders = Vec::new();
    for folder in library.folders {
        if folder.scope == Some(SavedSqlScope::Team) {
            team_folders.push(folder);
        } else {
            personal_folders.push(folder);
        }
    }

    let mut personal_files = Vec::new();
    let mut team_files = Vec::new();
    for file in library.files {
        if file.scope == Some(SavedSqlScope::Team) {
            team_files.push(file);
        } else {
            personal_files.push(file);
        }
    }

    let team_folder_by_id: HashMap<String, &SavedSqlFolder> =
        team_folders.iter().map(|folder| (folder.id.clone(), folder)).collect();

    let mut folders_with_any_team_file = HashSet::new();
    for file in &team_files {
        let mut cursor = file.folder_id.as_deref();
        let mut seen = HashSet::new();
        while let Some(fid) = cursor {
            if !seen.insert(fid.to_string()) {
                break;
            }
            let Some(folder) = team_folder_by_id.get(fid) else {
                break;
            };
            folders_with_any_team_file.insert(folder.id.clone());
            cursor = folder.parent_folder_id.as_deref();
        }
    }

    let mut visible_team_files: Vec<SavedSqlFile> =
        team_files.into_iter().filter(|file| member_can_view_team_file(file, access_map)).collect();

    let mut visible_team_folder_ids = HashSet::new();
    let mut fallback_conn_by_folder: HashMap<String, String> = HashMap::new();

    for file in &visible_team_files {
        let mut cursor = file.folder_id.as_deref();
        let mut seen = HashSet::new();
        while let Some(fid) = cursor {
            if !seen.insert(fid.to_string()) {
                break;
            }
            let Some(folder) = team_folder_by_id.get(fid) else {
                break;
            };
            visible_team_folder_ids.insert(folder.id.clone());
            fallback_conn_by_folder.entry(folder.id.clone()).or_insert_with(|| file.connection_id.clone());
            cursor = folder.parent_folder_id.as_deref();
        }
    }

    for folder in &team_folders {
        let cid = folder.connection_id.trim();
        let is_empty_branch = !folders_with_any_team_file.contains(&folder.id);
        let connection_granted = !cid.is_empty() && access_map.get(cid).is_some_and(|access| access.allowed);
        if is_empty_branch && connection_granted {
            let mut cursor = Some(folder.id.as_str());
            let mut seen = HashSet::new();
            while let Some(fid) = cursor {
                if !seen.insert(fid.to_string()) {
                    break;
                }
                let Some(anc) = team_folder_by_id.get(fid) else {
                    break;
                };
                visible_team_folder_ids.insert(anc.id.clone());
                fallback_conn_by_folder.entry(anc.id.clone()).or_insert_with(|| cid.to_string());
                cursor = anc.parent_folder_id.as_deref();
            }
        }
    }

    let mut filtered_team_folders = Vec::new();
    for mut folder in team_folders {
        if !visible_team_folder_ids.contains(&folder.id) {
            continue;
        }
        let cid = folder.connection_id.trim();
        let connection_granted = !cid.is_empty() && access_map.get(cid).is_some_and(|access| access.allowed);
        if !connection_granted {
            folder.connection_id = fallback_conn_by_folder.get(&folder.id).cloned().unwrap_or_default();
        }
        filtered_team_folders.push(folder);
    }

    for file in &mut visible_team_files {
        if file.folder_id.as_ref().is_some_and(|fid| !visible_team_folder_ids.contains(fid)) {
            file.folder_id = None;
        }
    }

    personal_folders.extend(filtered_team_folders);
    personal_files.extend(visible_team_files);
    SavedSqlLibrary { folders: personal_folders, files: personal_files }
}

pub async fn load_saved_sql_library(State(state): State<Arc<WebState>>) -> Result<Json<SavedSqlLibrary>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Ok(Json(SavedSqlLibrary::default()));
        }
        let library =
            state.app.storage.load_team_saved_sql_library_summary(&principal.user_id).await.map_err(AppError::from)?;
        if principal.role.is_admin() {
            return Ok(Json(library));
        }
        let access_map =
            team.iam.effective_access_map(&principal.user_id, principal.role).map_err(AppError::internal)?;
        return Ok(Json(filter_member_saved_sql_library(library, &access_map)));
    }

    let library = state.app.storage.load_saved_sql_library_summary().await.map_err(AppError::from)?;
    Ok(Json(library))
}

pub async fn load_saved_sql_file(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Result<Json<Option<SavedSqlFile>>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot access saved SQL scripts"));
        }
        let Some((owner_user_id, file)) =
            state.app.storage.load_team_saved_sql_file_with_owner(&id).await.map_err(AppError::from)?
        else {
            return Ok(Json(None));
        };
        if !owner_user_id.is_empty() {
            if owner_user_id != principal.user_id {
                return Err(AppError::not_found("Saved SQL file not found"));
            }
            return Ok(Json(Some(file)));
        }
        if !principal.role.is_admin() {
            let access_map =
                team.iam.effective_access_map(&principal.user_id, principal.role).map_err(AppError::internal)?;
            if !member_can_view_team_file(&file, &access_map) {
                return Err(AppError::not_found("Saved SQL file not found"));
            }
        }
        return Ok(Json(Some(file)));
    }

    let file = state.app.storage.load_saved_sql_file(&id).await.map_err(AppError::from)?;
    Ok(Json(file))
}

pub async fn save_saved_sql_folder(
    State(state): State<Arc<WebState>>,
    Json(folder): Json<SavedSqlFolder>,
) -> Result<Json<SavedSqlFolder>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot modify saved SQL folders"));
        }
        let requested_scope = folder.scope.unwrap_or(SavedSqlScope::Personal);
        if requested_scope == SavedSqlScope::Team {
            if !principal.role.is_admin() {
                return Err(AppError::forbidden("Only administrators can create or modify team-shared SQL folders"));
            }
            let saved =
                state.app.storage.save_team_saved_sql_folder("", &folder).await.map_err(map_team_saved_sql_error)?;
            let _ = team.audit.record_management_event(
                &principal,
                AuditCategory::Management,
                "IAM:SAVE_TEAM_SQL_FOLDER",
                &format!("Saved team SQL folder '{}' (id={})", saved.name, saved.id),
                AuditDecision::Allowed,
                AuditStatus::Ok,
                None,
            );
            return Ok(Json(saved));
        }

        let saved = state
            .app
            .storage
            .save_team_saved_sql_folder(&principal.user_id, &folder)
            .await
            .map_err(map_team_saved_sql_error)?;
        return Ok(Json(saved));
    }

    state.app.storage.save_saved_sql_folder(&folder).await.map_err(AppError::from)?;
    Ok(Json(folder))
}

pub async fn delete_saved_sql_folder(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Result<Json<()>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot delete saved SQL folders"));
        }
        let Some(owner) = state.app.storage.load_team_saved_sql_folder_owner(&id).await.map_err(AppError::from)? else {
            return Ok(Json(()));
        };
        if owner.is_empty() {
            if !principal.role.is_admin() {
                return Err(AppError::forbidden("Only administrators can delete team-shared SQL folders"));
            }
            state.app.storage.delete_team_saved_sql_folder("", &id).await.map_err(map_team_saved_sql_error)?;
            let _ = team.audit.record_management_event(
                &principal,
                AuditCategory::Management,
                "IAM:DELETE_TEAM_SQL_FOLDER",
                &format!("Deleted team SQL folder (id={id})"),
                AuditDecision::Allowed,
                AuditStatus::Ok,
                None,
            );
            return Ok(Json(()));
        }
        if owner != principal.user_id {
            return Err(AppError::forbidden("Cannot delete another user's SQL folder"));
        }
        state
            .app
            .storage
            .delete_team_saved_sql_folder(&principal.user_id, &id)
            .await
            .map_err(map_team_saved_sql_error)?;
        return Ok(Json(()));
    }

    state.app.storage.delete_saved_sql_folder(&id).await.map_err(AppError::from)?;
    Ok(Json(()))
}

#[derive(serde::Deserialize)]
pub struct SaveFileOptions {
    #[serde(default)]
    restore: bool,
}

pub async fn save_saved_sql_file(
    State(state): State<Arc<WebState>>,
    Query(options): Query<SaveFileOptions>,
    Json(file): Json<SavedSqlFile>,
) -> Result<Json<SavedSqlFile>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot modify saved SQL scripts"));
        }
        let requested_scope =
            if file.is_default_query { SavedSqlScope::Personal } else { file.scope.unwrap_or(SavedSqlScope::Personal) };
        if requested_scope == SavedSqlScope::Team {
            if !principal.role.is_admin() {
                return Err(AppError::forbidden("Only administrators can create or modify team-shared SQL scripts"));
            }
            let saved = if options.restore {
                state.app.storage.restore_team_saved_sql_file("", &file).await.map_err(map_team_saved_sql_error)?
            } else {
                state.app.storage.save_team_saved_sql_file("", &file).await.map_err(map_team_saved_sql_error)?
            };
            let _ = team.audit.record_management_event(
                &principal,
                AuditCategory::Management,
                "IAM:SAVE_TEAM_SQL",
                &format!(
                    "Saved team SQL script '{}' (id={}, connection={}, database={})",
                    saved.name, saved.id, saved.connection_id, saved.database
                ),
                AuditDecision::Allowed,
                AuditStatus::Ok,
                None,
            );
            return Ok(Json(saved));
        }

        let saved = if options.restore {
            state
                .app
                .storage
                .restore_team_saved_sql_file(&principal.user_id, &file)
                .await
                .map_err(map_team_saved_sql_error)?
        } else {
            state
                .app
                .storage
                .save_team_saved_sql_file(&principal.user_id, &file)
                .await
                .map_err(map_team_saved_sql_error)?
        };
        return Ok(Json(saved));
    }

    if options.restore {
        state.app.storage.restore_saved_sql_file(&file).await.map_err(AppError::from)?;
    } else {
        state.app.storage.save_saved_sql_file(&file).await.map_err(AppError::from)?;
    }
    Ok(Json(file))
}

pub async fn update_saved_sql_targets(
    State(state): State<Arc<WebState>>,
    Json(updates): Json<Vec<SavedSqlTargetUpdate>>,
) -> Result<Json<Vec<Option<String>>>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot modify saved SQL scripts"));
        }
        let (errors, team_updated) = state
            .app
            .storage
            .update_team_saved_sql_targets(&principal.user_id, principal.role.is_admin(), updates)
            .await
            .map_err(map_team_saved_sql_error)?;
        if team_updated > 0 {
            let _ = team.audit.record_management_event(
                &principal,
                AuditCategory::Management,
                "IAM:UPDATE_TEAM_SQL_TARGETS",
                &format!("Batch-updated execution target for {team_updated} team SQL script(s)"),
                AuditDecision::Allowed,
                AuditStatus::Ok,
                None,
            );
        }
        return Ok(Json(errors));
    }

    let errors = state.app.storage.update_saved_sql_targets(updates).await.map_err(AppError::from)?;
    Ok(Json(errors))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteFileOptions {
    #[serde(default)]
    undo_snapshot: bool,
}

pub async fn delete_saved_sql_file(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(options): Query<DeleteFileOptions>,
) -> Result<Json<Option<SavedSqlFile>>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot delete saved SQL scripts"));
        }
        let Some((owner, file)) =
            state.app.storage.load_team_saved_sql_file_with_owner(&id).await.map_err(AppError::from)?
        else {
            return Ok(Json(None));
        };
        if owner.is_empty() {
            if !principal.role.is_admin() {
                return Err(AppError::forbidden("Only administrators can delete team-shared SQL scripts"));
            }
            let deleted =
                state.app.storage.delete_team_saved_sql_file("", &id).await.map_err(map_team_saved_sql_error)?;
            if deleted {
                let _ = team.audit.record_management_event(
                    &principal,
                    AuditCategory::Management,
                    "IAM:DELETE_TEAM_SQL",
                    &format!("Deleted team SQL script '{}' (id={id})", file.name),
                    AuditDecision::Allowed,
                    AuditStatus::Ok,
                    None,
                );
            }
            return Ok(Json((deleted && options.undo_snapshot).then_some(file)));
        }
        if owner != principal.user_id {
            return Err(AppError::forbidden("Cannot delete another user's SQL script"));
        }
        let deleted = state
            .app
            .storage
            .delete_team_saved_sql_file(&principal.user_id, &id)
            .await
            .map_err(map_team_saved_sql_error)?;
        return Ok(Json((deleted && options.undo_snapshot).then_some(file)));
    }

    if options.undo_snapshot {
        return state.app.storage.take_saved_sql_file(&id).await.map(Json).map_err(AppError::from);
    }
    state.app.storage.delete_saved_sql_file(&id).await.map_err(AppError::from)?;
    Ok(Json(None))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreFileLocation {
    from_folder_id: Option<String>,
    to_folder_id: Option<String>,
    order_index: i64,
}

pub async fn restore_saved_sql_file_location(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Json(location): Json<RestoreFileLocation>,
) -> Result<Json<()>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot modify saved SQL scripts"));
        }
        let (is_team_scope, file_name) = state
            .app
            .storage
            .restore_team_saved_sql_file_location(
                &principal.user_id,
                principal.role.is_admin(),
                id.clone(),
                location.from_folder_id,
                location.to_folder_id,
                location.order_index,
            )
            .await
            .map_err(map_team_saved_sql_error)?;
        if is_team_scope {
            let _ = team.audit.record_management_event(
                &principal,
                AuditCategory::Management,
                "IAM:SAVE_TEAM_SQL",
                &format!("Restored team SQL script location '{}' (id={id})", file_name),
                AuditDecision::Allowed,
                AuditStatus::Ok,
                None,
            );
        }
        return Ok(Json(()));
    }

    state
        .app
        .storage
        .restore_saved_sql_file_location(id, location.from_folder_id, location.to_folder_id, location.order_index)
        .await
        .map_err(AppError::from)?;
    Ok(Json(()))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultQueryContent {
    sql: String,
    updated_at: String,
}

pub async fn save_default_query_content(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Json(content): Json<DefaultQueryContent>,
) -> Result<Json<()>, AppError> {
    if let Some(team) = state.app.team_runtime() {
        let principal = team.require_principal().map_err(AppError::unauthorized)?;
        if principal.role == TeamRole::Auditor {
            return Err(AppError::forbidden("Auditor role cannot modify default queries"));
        }
        state
            .app
            .storage
            .save_team_default_query_content(&principal.user_id, &id, &content.sql, &content.updated_at)
            .await
            .map_err(map_team_saved_sql_error)?;
        return Ok(Json(()));
    }

    state
        .app
        .storage
        .save_default_query_content(&id, &content.sql, &content.updated_at)
        .await
        .map_err(AppError::from)?;
    Ok(Json(()))
}
