use serde::{Deserialize, Serialize};

fn default_sql_loaded() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedSqlScope {
    Personal,
    Team,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSqlFolder {
    pub id: String,
    pub connection_id: String,
    pub parent_folder_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub order_index: i64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<SavedSqlScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSqlFile {
    #[serde(default)]
    pub is_default_query: bool,
    pub id: String,
    pub connection_id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub database: String,
    /// `None` is the built-in/default catalog and preserves legacy saved SQL scope.
    #[serde(default)]
    pub catalog: Option<String>,
    pub schema: Option<String>,
    pub sql: String,
    #[serde(default = "default_sql_loaded")]
    pub sql_loaded: bool,
    #[serde(default)]
    pub order_index: i64,
    #[serde(default)]
    pub open_count: i64,
    pub opened_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<SavedSqlScope>,
}

/// A library reassignment never needs to carry the SQL text across IPC.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSqlTargetUpdate {
    pub id: String,
    pub connection_id: String,
    pub folder_id: Option<String>,
    pub database: String,
    pub catalog: Option<String>,
    pub schema: Option<String>,
    #[serde(default)]
    pub order_index: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSqlLibrary {
    pub folders: Vec<SavedSqlFolder>,
    pub files: Vec<SavedSqlFile>,
}

#[cfg(test)]
mod tests {
    use super::{SavedSqlFile, SavedSqlScope};

    #[test]
    fn saved_sql_file_deserializes_legacy_json_without_catalog() {
        let file: SavedSqlFile = serde_json::from_value(serde_json::json!({
            "id": "legacy",
            "connectionId": "conn-1",
            "folderId": null,
            "name": "legacy.sql",
            "database": "analytics",
            "schema": null,
            "sql": "SELECT 1;",
            "createdAt": "2026-08-12",
            "updatedAt": "2026-08-12"
        }))
        .unwrap();

        assert_eq!(file.catalog, None);
        assert_eq!(file.scope, None);
        let serialized = serde_json::to_value(&file).unwrap();
        assert!(serialized.get("scope").is_none());
    }

    #[test]
    fn saved_sql_file_roundtrips_team_and_personal_scopes() {
        let mut file: SavedSqlFile = serde_json::from_value(serde_json::json!({
            "id": "team-1",
            "connectionId": "conn-1",
            "folderId": null,
            "name": "shared.sql",
            "database": "analytics",
            "schema": null,
            "sql": "SELECT 1;",
            "createdAt": "2026-12-23",
            "updatedAt": "2026-12-23",
            "scope": "team"
        }))
        .unwrap();

        assert_eq!(file.scope, Some(SavedSqlScope::Team));
        assert_eq!(serde_json::to_value(&file).unwrap()["scope"], "team");

        file.scope = Some(SavedSqlScope::Personal);
        assert_eq!(serde_json::to_value(&file).unwrap()["scope"], "personal");
    }
}
