// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
pub mod route_gate;
pub mod routes;

use std::path::Path;
use std::sync::Arc;

use axum::http::HeaderMap;
use axum::routing::{delete, get, post, put};
use axum::Router;
use dbx_core::team::{TeamRuntime, TeamRuntimeConfig};

use crate::state::WebState;

pub fn team_mode_from_env() -> bool {
    let parse_flag = |key: &str| -> Option<bool> {
        std::env::var(key).ok().map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
    };
    parse_flag("DBX_TEAM_MODE").or_else(|| parse_flag("DBX_MULTI_TENANT")).unwrap_or(false)
}

pub async fn initialize_team_runtime(data_dir: &Path) -> Result<Arc<TeamRuntime>, String> {
    let cfg = TeamRuntimeConfig::from_data_dir(data_dir);
    let runtime = Arc::new(TeamRuntime::open(cfg).await?);

    let admin_user = std::env::var("DBX_ADMIN_USER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "admin".to_string());

    let admin_password = std::env::var("DBX_ADMIN_PASSWORD_FILE")
        .ok()
        .and_then(|file_path| std::fs::read_to_string(file_path.trim()).ok())
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("DBX_ADMIN_PASSWORD").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("DBX_PASSWORD").ok().filter(|s| !s.is_empty()));

    if let Some(pwd) = admin_password {
        if let Some(created) = runtime.iam.ensure_bootstrap_admin(&admin_user, &pwd)? {
            log::info!("[team] Bootstrapped initial administrator '{}'", created.username);
        }
    }

    Ok(runtime)
}

pub fn extract_client_ip(headers: &HeaderMap) -> Option<String> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(first.to_string());
        }
    }
    headers.get("x-real-ip").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

pub fn extract_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(256).collect())
}

pub fn add_team_routes(router: Router<Arc<WebState>>) -> Router<Arc<WebState>> {
    router
        .route("/team/me", get(routes::get_me))
        .route("/team/my-grants", get(routes::get_my_grants))
        .route("/team/connections-summary", get(routes::list_connections_summary))
        .route("/team/connections/{connection_id}/databases", get(routes::list_connection_databases))
        .route("/team/users", get(routes::list_users).post(routes::create_user))
        .route("/team/users/{user_id}", put(routes::update_user).delete(routes::delete_user))
        .route("/team/users/{user_id}/password", post(routes::reset_user_password))
        .route("/team/groups", get(routes::list_groups).post(routes::create_group))
        .route("/team/groups/{group_id}", put(routes::update_group).delete(routes::delete_group))
        .route("/team/grants", get(routes::list_grants).post(routes::upsert_grant))
        .route("/team/grants/{grant_id}", delete(routes::delete_grant))
        .route("/team/sessions", get(routes::list_sessions))
        .route("/team/sessions/{session_id}", delete(routes::revoke_session))
        .route("/team/audit/events", post(routes::query_audit_events))
        .route("/team/audit/verify", get(routes::verify_audit_chain))
        .route("/team/audit/export", post(routes::export_audit_csv))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, StatusCode};
    use axum::middleware;
    use dbx_core::connection::AppState;

    fn extract_cookie(resp: &reqwest::Response) -> String {
        let raw = resp.headers().get(header::SET_COOKIE).expect("missing set-cookie").to_str().unwrap();
        raw.split(';').next().unwrap().to_string()
    }

    #[tokio::test]
    async fn team_http_auth_and_role_gates_enforce_admin_member_and_auditor_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dbx_core::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let app_state = Arc::new(AppState::new(storage));
        let team_runtime =
            Arc::new(TeamRuntime::open(TeamRuntimeConfig::from_data_dir(dir.path())).await.expect("open team runtime"));
        app_state.set_team_runtime(team_runtime);
        let web_state = Arc::new(WebState::for_tests(app_state, dir.path().to_path_buf()));

        let api = add_team_routes(
            Router::new()
                .route("/auth/check", get(crate::auth::check))
                .route("/auth/setup", post(crate::auth::setup))
                .route("/auth/login", post(crate::auth::login))
                .route("/auth/logout", post(crate::auth::logout))
                .route("/connection/save", post(|| async { "saved" }))
                .route("/query/execute", post(|| async { "executed" })),
        )
        .layer(middleware::from_fn_with_state(web_state.clone(), crate::auth::auth_middleware))
        .with_state(web_state);

        let router = Router::new().nest("/api", api);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::new();

        // 1. Initial check shows setup_required=true and team_mode=true
        let check: serde_json::Value =
            client.get(format!("http://{addr}/api/auth/check")).send().await.unwrap().json().await.unwrap();
        assert_eq!(check["team_mode"], true);
        assert_eq!(check["setup_required"], true);
        assert_eq!(check["authenticated"], false);

        // 2. Setup initial admin
        let setup_resp = client
            .post(format!("http://{addr}/api/auth/setup"))
            .json(&serde_json::json!({ "username": "admin", "password": "AdminPassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::OK);
        let admin_cookie = extract_cookie(&setup_resp);

        // 3. Admin creates a member and an auditor
        let create_member = client
            .post(format!("http://{addr}/api/team/users"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "username": "alice",
                "displayName": "Alice",
                "password": "AlicePassword123!",
                "role": "member",
                "groupIds": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_member.status(), StatusCode::OK);
        let alice_json: serde_json::Value = create_member.json().await.unwrap();
        let alice_id = alice_json["id"].as_str().unwrap().to_string();

        // Admin configures two per-database grants for alice on the same connection and later adjusts one in place
        let grant1_resp = client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "connectionId": "conn-mysql",
                "subjectType": "user",
                "subjectId": alice_id,
                "allDatabases": false,
                "databases": ["orders"],
                "perms": { "canQuery": true, "canDml": false, "canDdl": false, "canExport": false, "canAdmin": false }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(grant1_resp.status(), StatusCode::OK);
        let grant1_json: serde_json::Value = grant1_resp.json().await.unwrap();
        let grant1_id = grant1_json["id"].as_str().unwrap().to_string();

        let grant2_resp = client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "connectionId": "conn-mysql",
                "subjectType": "user",
                "subjectId": alice_id,
                "allDatabases": false,
                "databases": ["sandbox"],
                "perms": { "canQuery": true, "canDml": true, "canDdl": false, "canExport": false, "canAdmin": false }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(grant2_resp.status(), StatusCode::OK);

        // Adjust grant1 in place to include `analytics` and `canExport: true`
        let edit_grant1 = client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "id": grant1_id,
                "connectionId": "conn-mysql",
                "subjectType": "user",
                "subjectId": alice_id,
                "allDatabases": false,
                "databases": ["orders", "analytics"],
                "perms": { "canQuery": true, "canDml": false, "canDdl": false, "canExport": true, "canAdmin": false }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(edit_grant1.status(), StatusCode::OK);

        let create_auditor = client
            .post(format!("http://{addr}/api/team/users"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "username": "bob_auditor",
                "displayName": "Bob Auditor",
                "password": "AuditorPassword123!",
                "role": "auditor",
                "groupIds": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_auditor.status(), StatusCode::OK);

        // 4. Member logs in: cannot save connections or verify global audit chain
        let member_login = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({ "username": "alice", "password": "AlicePassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(member_login.status(), StatusCode::OK);
        let member_cookie = extract_cookie(&member_login);

        let member_save_conn = client
            .post(format!("http://{addr}/api/connection/save"))
            .header(header::COOKIE, &member_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(member_save_conn.status(), StatusCode::FORBIDDEN);

        let member_verify_audit = client
            .get(format!("http://{addr}/api/team/audit/verify"))
            .header(header::COOKIE, &member_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(member_verify_audit.status(), StatusCode::FORBIDDEN);

        let member_conn_dbs = client
            .get(format!("http://{addr}/api/team/connections/conn-mysql/databases"))
            .header(header::COOKIE, &member_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(member_conn_dbs.status(), StatusCode::FORBIDDEN);

        let my_grants_resp = client
            .get(format!("http://{addr}/api/team/my-grants"))
            .header(header::COOKIE, &member_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(my_grants_resp.status(), StatusCode::OK);
        let my_grants_json: serde_json::Value = my_grants_resp.json().await.unwrap();
        assert_eq!(my_grants_json.as_array().unwrap().len(), 1);
        assert_eq!(my_grants_json[0]["databasePerms"].as_array().unwrap().len(), 3);

        // 5. Auditor logs in: cannot execute DB queries, CAN verify audit chain and query all audit events
        let auditor_login = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({ "username": "bob_auditor", "password": "AuditorPassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(auditor_login.status(), StatusCode::OK);
        let auditor_cookie = extract_cookie(&auditor_login);

        let auditor_exec = client
            .post(format!("http://{addr}/api/query/execute"))
            .header(header::COOKIE, &auditor_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(auditor_exec.status(), StatusCode::FORBIDDEN);

        let auditor_verify = client
            .get(format!("http://{addr}/api/team/audit/verify"))
            .header(header::COOKIE, &auditor_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(auditor_verify.status(), StatusCode::OK);
        let verify_json: serde_json::Value = auditor_verify.json().await.unwrap();
        assert_eq!(verify_json["valid"], true);

        server.abort();
    }
}
