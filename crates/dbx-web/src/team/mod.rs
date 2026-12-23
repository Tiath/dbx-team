// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
pub mod cluster_web;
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
    let cfg = TeamRuntimeConfig::from_data_dir_checked(data_dir)?;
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
        .route("/team/mcp/my-tokens", get(routes::get_my_mcp_tokens).post(routes::issue_my_mcp_token))
        .route("/team/mcp/my-tokens/{token_id}", delete(routes::revoke_my_mcp_token))
        .route("/team/mcp/tokens", get(routes::list_all_mcp_tokens))
        .route("/team/mcp/tokens/{token_id}", delete(routes::admin_revoke_mcp_token))
        .route("/team/audit/events", post(routes::query_audit_events))
        .route("/team/audit/facets", get(routes::get_audit_facets))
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
        app_state.set_team_runtime(team_runtime.clone());

        // Seed two admin-configured connections (StarRocks via MySQL driver_profile + Nacos)
        {
            let sr_cfg: dbx_core::models::connection::ConnectionConfig = serde_json::from_value(serde_json::json!({
                "id": "sr-prod",
                "name": "Prod StarRocks",
                "db_type": "mysql",
                "driver_profile": "starrocks",
                "host": "10.0.0.10",
                "port": 9030,
                "username": "sr_svc",
                "password": "",
                "database": "analytics"
            }))
            .unwrap();
            let nacos_cfg: dbx_core::models::connection::ConnectionConfig = serde_json::from_value(serde_json::json!({
                "id": "nacos-prod",
                "name": "Prod Nacos",
                "db_type": "nacos",
                "host": "10.0.0.20",
                "port": 8848,
                "username": "nacos",
                "password": "",
                "database": "public"
            }))
            .unwrap();
            app_state.storage.save_connections(&[sr_cfg.clone(), nacos_cfg.clone()]).await.unwrap();
            let mut cfgs = app_state.configs.write().await;
            cfgs.insert("sr-prod".to_string(), sr_cfg);
            cfgs.insert("nacos-prod".to_string(), nacos_cfg);
        }

        let web_state = Arc::new(WebState::for_tests(app_state.clone(), dir.path().to_path_buf()));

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

        // Admin configures two per-database grants for alice on `sr-prod` (leaving `nacos-prod` ungranted) and adjusts one in place
        let grant1_resp = client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "connectionId": "sr-prod",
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
                "connectionId": "sr-prod",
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
                "connectionId": "sr-prod",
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

        // Seed two historical audit events on deleted connections: one by admin (kafka), one by alice (redis)
        {
            use dbx_core::team::{with_principal, ClassifiedOperation, OperationPerm, Principal, TeamRole};
            let admin_me: serde_json::Value = client
                .get(format!("http://{addr}/api/team/me"))
                .header(header::COOKIE, &admin_cookie)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let admin_id = admin_me["user"]["id"].as_str().unwrap().to_string();

            let kafka_deleted: dbx_core::models::connection::ConnectionConfig =
                serde_json::from_value(serde_json::json!({
                    "id": "deleted-kafka",
                    "name": "Deleted Kafka",
                    "db_type": "mq",
                    "external_config": {
                        "systemKind": "kafka",
                        "adminUrl": ""
                    },
                    "host": "10.0.0.30",
                    "port": 9092,
                    "username": "",
                    "password": ""
                }))
                .unwrap();
            let redis_deleted: dbx_core::models::connection::ConnectionConfig =
                serde_json::from_value(serde_json::json!({
                    "id": "deleted-redis",
                    "name": "Deleted Redis",
                    "db_type": "redis",
                    "host": "10.0.0.40",
                    "port": 6379,
                    "username": "",
                    "password": ""
                }))
                .unwrap();

            let admin_p = Arc::new(Principal {
                user_id: admin_id,
                username: "admin".to_string(),
                display_name: "admin".to_string(),
                role: TeamRole::Admin,
                session_id: "s-admin".to_string(),
                client_ip: None,
                user_agent: None,
                is_system: false,
                mcp_mode: None,
            });
            with_principal(admin_p, async {
                let ticket = team_runtime
                    .authorize_and_begin_operation(
                        "deleted-kafka",
                        Some(&kafka_deleted),
                        None,
                        Some("orders"),
                        ClassifiedOperation::new(OperationPerm::Query, "MQ:LIST_TOPICS"),
                        "mq.listTopics('orders')",
                        "mq",
                        "user",
                        "kafka",
                    )
                    .unwrap();
                team_runtime.finish_ticket(
                    ticket,
                    dbx_core::team::AuditFinishInput {
                        status: dbx_core::team::AuditStatus::Ok,
                        error_message: None,
                        affected_rows: None,
                        returned_rows: Some(3),
                        duration_ms_override: Some(5),
                    },
                );
            })
            .await;

            let alice_p = Arc::new(Principal {
                user_id: alice_id.clone(),
                username: "alice".to_string(),
                display_name: "Alice".to_string(),
                role: TeamRole::Member,
                session_id: "s-alice".to_string(),
                client_ip: None,
                user_agent: None,
                is_system: false,
                mcp_mode: None,
            });
            with_principal(alice_p, async {
                // Ungranted attempt on deleted-redis still writes a Denied audit event under Alice
                let _ = team_runtime.authorize_and_begin_redis(
                    "deleted-redis",
                    Some(&redis_deleted),
                    Some(0),
                    "GET k1",
                    None,
                    "redis",
                    "user",
                );
            })
            .await;
        }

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
            .get(format!("http://{addr}/api/team/connections/sr-prod/databases"))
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

        // Member connections-summary returns ONLY granted connection `sr-prod` (with canonical dbType="starrocks")
        let member_conns: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/team/connections-summary"))
            .header(header::COOKIE, &member_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(member_conns.len(), 1);
        assert_eq!(member_conns[0]["id"], "sr-prod");
        assert_eq!(member_conns[0]["dbType"], "starrocks");

        // Member audit facets return ONLY Alice's historical redis facet (never leaking admin's kafka facet)
        let member_facets: serde_json::Value = client
            .get(format!("http://{addr}/api/team/audit/facets"))
            .header(header::COOKIE, &member_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let member_facet_types: Vec<&str> =
            member_facets["dbTypes"].as_array().unwrap().iter().map(|item| item["dbType"].as_str().unwrap()).collect();
        assert_eq!(member_facet_types, vec!["redis"]);

        // 5. Auditor logs in: cannot execute DB queries, CAN verify audit chain and query all audit events & summaries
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

        // Auditor receives ALL configured connection summaries (without secrets) and ALL historical facets
        let auditor_conns: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/team/connections-summary"))
            .header(header::COOKIE, &auditor_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(auditor_conns.len(), 2);
        let auditor_conn_ids: Vec<&str> = auditor_conns.iter().map(|c| c["id"].as_str().unwrap()).collect();
        assert!(auditor_conn_ids.contains(&"sr-prod"));
        assert!(auditor_conn_ids.contains(&"nacos-prod"));

        let auditor_facets: serde_json::Value = client
            .get(format!("http://{addr}/api/team/audit/facets"))
            .header(header::COOKIE, &auditor_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let auditor_facet_types: Vec<&str> =
            auditor_facets["dbTypes"].as_array().unwrap().iter().map(|item| item["dbType"].as_str().unwrap()).collect();
        assert!(auditor_facet_types.contains(&"kafka"));
        assert!(auditor_facet_types.contains(&"redis"));

        server.abort();
    }

    fn parse_mcp_jsonrpc_body(raw: &str) -> serde_json::Value {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
            return json;
        }
        let mut last = None;
        for line in raw.lines() {
            if let Some(payload) = line.trim().strip_prefix("data:") {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(payload.trim()) {
                    last = Some(json);
                }
            }
        }
        last.unwrap_or_else(|| panic!("Failed to parse MCP JSON-RPC response body: {raw}"))
    }

    async fn mcp_rpc_call(
        client: &reqwest::Client,
        mcp_url: &str,
        bearer_token: &str,
        id: u64,
        method: &str,
        params: serde_json::Value,
    ) -> (StatusCode, Option<serde_json::Value>) {
        let resp = client
            .post(mcp_url)
            .bearer_auth(bearer_token)
            .header("accept", "application/json, text/event-stream")
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        if status != StatusCode::OK {
            return (status, None);
        }
        let text = resp.text().await.unwrap();
        (status, Some(parse_mcp_jsonrpc_body(&text)))
    }

    #[test]
    fn team_mcp_http_enforces_user_and_group_modes_db_scope_and_records_audit_chain() {
        let runtime = dbx_core::scheduled_backup::worker_runtime().expect("build worker runtime");
        runtime.block_on(async {
            runtime.spawn(team_mcp_http_integration_scenario()).await.expect("team mcp http integration scenario")
        });
    }

    async fn team_mcp_http_integration_scenario() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let storage = dbx_core::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let app_state = Arc::new(AppState::new(storage));
        let team_runtime =
            Arc::new(TeamRuntime::open(TeamRuntimeConfig::from_data_dir(dir.path())).await.expect("open team runtime"));
        app_state.set_team_runtime(team_runtime.clone());

        let orders_db_path = dir.path().join("orders.sqlite");
        let secret_db_path = dir.path().join("secret.sqlite");
        dbx_core::db::sqlite::connect_path_create_if_missing(orders_db_path.to_str().unwrap()).await.unwrap();
        dbx_core::db::sqlite::connect_path_create_if_missing(secret_db_path.to_str().unwrap()).await.unwrap();
        let orders_cfg: dbx_core::models::connection::ConnectionConfig = serde_json::from_value(serde_json::json!({
            "id": "sqlite-orders",
            "name": "Orders SQLite",
            "db_type": "sqlite",
            "host": orders_db_path.to_string_lossy(),
            "port": 0,
            "username": "",
            "password": "",
            "database": "main"
        }))
        .unwrap();
        let secret_cfg: dbx_core::models::connection::ConnectionConfig = serde_json::from_value(serde_json::json!({
            "id": "sqlite-secret",
            "name": "Secret SQLite",
            "db_type": "sqlite",
            "host": secret_db_path.to_string_lossy(),
            "port": 0,
            "username": "",
            "password": "",
            "database": "main"
        }))
        .unwrap();
        app_state.storage.save_connections(&[orders_cfg.clone(), secret_cfg.clone()]).await.unwrap();
        {
            let mut cfgs = app_state.configs.write().await;
            cfgs.insert("sqlite-orders".to_string(), orders_cfg);
            cfgs.insert("sqlite-secret".to_string(), secret_cfg);
        }

        // Seed orders.sqlite using system principal
        dbx_core::team::with_system_principal("test_seed", async {
            dbx_core::query::execute_sql_statement_with_options(
                &app_state,
                "sqlite-orders",
                "main",
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)",
                None,
                None,
                Default::default(),
            )
            .await
            .unwrap();
            dbx_core::query::execute_sql_statement_with_options(
                &app_state,
                "sqlite-orders",
                "main",
                "INSERT INTO items (id, name) VALUES (1, 'widget')",
                None,
                None,
                Default::default(),
            )
            .await
            .unwrap();
            dbx_core::query::execute_sql_statement_with_options(
                &app_state,
                "sqlite-secret",
                "main",
                "CREATE TABLE secrets (id INTEGER PRIMARY KEY, token TEXT)",
                None,
                None,
                Default::default(),
            )
            .await
            .unwrap();
        })
        .await;

        let web_state = Arc::new(WebState::for_tests(app_state.clone(), dir.path().to_path_buf()));
        let api = add_team_routes(
            Router::new()
                .route("/auth/check", get(crate::auth::check))
                .route("/auth/setup", post(crate::auth::setup))
                .route("/auth/login", post(crate::auth::login))
                .route("/app-settings/mcp-http-status", get(crate::routes::app_settings::load_web_mcp_http_status))
                .route("/app-settings/mcp-http", put(crate::routes::app_settings::save_web_mcp_http_settings)),
        )
        .layer(middleware::from_fn_with_state(web_state.clone(), crate::auth::auth_middleware))
        .with_state(web_state.clone());

        let mcp_backend: Arc<dyn dbx_mcp::DbxBackend> =
            Arc::new(dbx_mcp::LocalBackend::from_app_state(web_state.app.clone(), web_state.data_dir.clone()));
        let mcp_router = dbx_mcp::streamable_http_router(
            mcp_backend,
            "/mcp",
            web_state.web_mcp.auth(),
            web_state.web_mcp.allowed_hosts(),
            true,
        )
        .unwrap();

        let router = Router::new().nest("/api", api).merge(mcp_router);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::new();
        let mcp_url = format!("http://{addr}/mcp");

        // 1. Setup initial admin and enable Team Web MCP HTTP endpoint
        let setup_resp = client
            .post(format!("http://{addr}/api/auth/setup"))
            .json(&serde_json::json!({ "username": "admin", "password": "AdminPassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::OK);
        let admin_cookie = extract_cookie(&setup_resp);

        let enable_mcp_resp = client
            .put(format!("http://{addr}/api/app-settings/mcp-http"))
            .header(header::COOKIE, &admin_cookie)
            .header("x-dbx-mcp-settings", "1")
            .json(&serde_json::json!({
                "enabled": true,
                "allowedHosts": [addr.to_string()],
                "allowedOrigins": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(enable_mcp_resp.status(), StatusCode::OK);

        // 2. Admin creates Alice (default mcp_mode = disabled) and grants her Query + DML on sqlite-orders only
        let create_alice = client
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
        assert_eq!(create_alice.status(), StatusCode::OK);
        let alice_user: serde_json::Value = create_alice.json().await.unwrap();
        let alice_id = alice_user["id"].as_str().unwrap().to_string();
        assert_eq!(alice_user["mcpMode"], "disabled");
        assert_eq!(alice_user["effectiveMcpMode"], "disabled");

        let grant_resp = client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "connectionId": "sqlite-orders",
                "subjectType": "user",
                "subjectId": alice_id,
                "allDatabases": true,
                "databases": [],
                "perms": { "canQuery": true, "canDml": true, "canDdl": false, "canExport": false, "canAdmin": false }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(grant_resp.status(), StatusCode::OK);

        let alice_login = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({ "username": "alice", "password": "AlicePassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(alice_login.status(), StatusCode::OK);
        let alice_cookie = extract_cookie(&alice_login);

        // Alice cannot issue a personal MCP token while effective_mcp_mode == disabled
        let denied_token_resp = client
            .post(format!("http://{addr}/api/team/mcp/my-tokens"))
            .header(header::COOKIE, &alice_cookie)
            .json(&serde_json::json!({ "name": "Claude Code" }))
            .send()
            .await
            .unwrap();
        assert_eq!(denied_token_resp.status(), StatusCode::BAD_REQUEST);

        // 3. Admin creates group `ai-readonly` (mcpMode = read_only) with Alice -> Alice inherits read_only MCP
        let create_group = client
            .post(format!("http://{addr}/api/team/groups"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "name": "ai-readonly",
                "description": "Read-only MCP access",
                "memberUserIds": [alice_id],
                "mcpMode": "read_only"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_group.status(), StatusCode::OK);
        let group_json: serde_json::Value = create_group.json().await.unwrap();
        let group_id = group_json["id"].as_str().unwrap().to_string();

        let issue_resp = client
            .post(format!("http://{addr}/api/team/mcp/my-tokens"))
            .header(header::COOKIE, &alice_cookie)
            .json(&serde_json::json!({ "name": "Claude Code" }))
            .send()
            .await
            .unwrap();
        assert_eq!(issue_resp.status(), StatusCode::OK);
        let issued_json: serde_json::Value = issue_resp.json().await.unwrap();
        let alice_mcp_token = issued_json["rawToken"].as_str().unwrap().to_string();
        assert!(alice_mcp_token.starts_with("dbx_mcp_"));

        // 4. Verify `/mcp` under Alice's read_only MCP mode:
        //    - connection management tools hidden
        //    - only sqlite-orders visible (sqlite-secret hidden)
        //    - SELECT succeeds
        //    - INSERT rejected despite Alice having Web DML!
        let (status, tools_res) =
            mcp_rpc_call(&client, &mcp_url, &alice_mcp_token, 1, "tools/list", serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK);
        let tool_names: Vec<&str> = tools_res.as_ref().unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(tool_names.contains(&"dbx_list_connections"));
        assert!(tool_names.contains(&"dbx_execute_query"));
        assert!(!tool_names.contains(&"dbx_add_connection"));
        assert!(!tool_names.contains(&"dbx_remove_connection"));

        let (_, conns_res) = mcp_rpc_call(
            &client,
            &mcp_url,
            &alice_mcp_token,
            2,
            "tools/call",
            serde_json::json!({ "name": "dbx_list_connections", "arguments": {} }),
        )
        .await;
        let listed_conns = conns_res.unwrap()["result"]["structuredContent"]["connections"].as_array().unwrap().clone();
        assert_eq!(listed_conns.len(), 1);
        assert_eq!(listed_conns[0]["id"], "sqlite-orders");

        let (_, select_res) = mcp_rpc_call(
            &client,
            &mcp_url,
            &alice_mcp_token,
            3,
            "tools/call",
            serde_json::json!({
                "name": "dbx_execute_query",
                "arguments": { "connection_id": "sqlite-orders", "sql": "SELECT name FROM items WHERE id = 1" }
            }),
        )
        .await;
        let select_result = &select_res.unwrap()["result"];
        assert_ne!(select_result["isError"], serde_json::json!(true), "SELECT failed: {select_result}");
        assert!(select_result["content"][0]["text"].as_str().unwrap().contains("widget"));

        let (_, insert_ro_res) = mcp_rpc_call(
            &client,
            &mcp_url,
            &alice_mcp_token,
            4,
            "tools/call",
            serde_json::json!({
                "name": "dbx_execute_query",
                "arguments": { "connection_id": "sqlite-orders", "sql": "INSERT INTO items (id, name) VALUES (2, 'blocked')" }
            }),
        )
        .await;
        assert_eq!(insert_ro_res.unwrap()["result"]["isError"], serde_json::json!(true));

        // 5. Admin upgrades Alice's direct mcpMode to `inherit` -> DML now succeeds, DDL still blocked!
        let upgrade_alice = client
            .put(format!("http://{addr}/api/team/users/{alice_id}"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "mcpMode": "inherit"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(upgrade_alice.status(), StatusCode::OK);

        let (_, insert_inherit_res) = mcp_rpc_call(
            &client,
            &mcp_url,
            &alice_mcp_token,
            5,
            "tools/call",
            serde_json::json!({
                "name": "dbx_execute_query",
                "arguments": { "connection_id": "sqlite-orders", "sql": "INSERT INTO items (id, name) VALUES (2, 'allowed')" }
            }),
        )
        .await;
        let insert_inherit_result = &insert_inherit_res.unwrap()["result"];
        assert_ne!(
            insert_inherit_result["isError"],
            serde_json::json!(true),
            "INSERT in inherit mode failed: {insert_inherit_result}"
        );

        let (_, ddl_res) = mcp_rpc_call(
            &client,
            &mcp_url,
            &alice_mcp_token,
            6,
            "tools/call",
            serde_json::json!({
                "name": "dbx_execute_query",
                "arguments": { "connection_id": "sqlite-orders", "sql": "DROP TABLE items" }
            }),
        )
        .await;
        assert_eq!(ddl_res.unwrap()["result"]["isError"], serde_json::json!(true));

        // 6. Revoking Alice's MCP access (user disabled + removed from group) immediately invalidates token (401)
        let _ = client
            .put(format!("http://{addr}/api/team/groups/{group_id}"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "name": "ai-readonly",
                "description": "Read-only MCP access",
                "memberUserIds": [],
                "mcpMode": "read_only"
            }))
            .send()
            .await
            .unwrap();
        let _ = client
            .put(format!("http://{addr}/api/team/users/{alice_id}"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({ "mcpMode": "disabled" }))
            .send()
            .await
            .unwrap();

        let (revoked_status, _) =
            mcp_rpc_call(&client, &mcp_url, &alice_mcp_token, 7, "tools/list", serde_json::json!({})).await;
        assert_eq!(revoked_status, StatusCode::UNAUTHORIZED);

        // 7. Verify tamper-evident hash chain and confirm MCP SQL executions (both Allowed and Denied) are audited!
        let verify = team_runtime.audit.verify_hash_chain(None).unwrap();
        assert!(verify.valid, "audit hash chain broken: {}", verify.message);

        let alice_audit = team_runtime
            .audit
            .query_events(&dbx_core::team::AuditQueryFilter {
                username: Some("alice".to_string()),
                category: Some("execution".to_string()),
                limit: Some(50),
                ..Default::default()
            })
            .unwrap();
        assert!(
            alice_audit.items.iter().any(|ev| ev.source.starts_with("mcp:")
                && ev.decision == "allowed"
                && ev.statement_text.contains("SELECT name FROM items")),
            "expected audited MCP SELECT in {:?}",
            alice_audit.items
        );
        assert!(
            alice_audit.items.iter().any(|ev| ev.source.starts_with("mcp:")
                && ev.decision == "allowed"
                && ev.statement_text.contains("INSERT INTO items (id, name) VALUES (2, 'allowed')")),
            "expected audited MCP INSERT in {:?}",
            alice_audit.items
        );
        assert!(
            alice_audit.items.iter().any(|ev| ev.source.starts_with("mcp:")
                && ev.decision == "denied"
                && ev.statement_text.contains("INSERT INTO items (id, name) VALUES (2, 'blocked')")),
            "expected audited early-denied read-only MCP INSERT in {:?}",
            alice_audit.items
        );
        assert!(
            alice_audit.items.iter().any(|ev| ev.source.starts_with("mcp:")
                && ev.decision == "denied"
                && ev.statement_text.contains("DROP TABLE items")),
            "expected audited denied MCP DDL in {:?}",
            alice_audit.items
        );

        server.abort();
    }

    #[tokio::test]
    async fn k8s_healthz_and_readyz_probes_reflect_fail_closed_audit_and_draining_states() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dbx_core::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let app_state = Arc::new(AppState::new(storage));
        let team_runtime =
            Arc::new(TeamRuntime::open(TeamRuntimeConfig::from_data_dir(dir.path())).await.expect("open team runtime"));
        app_state.set_team_runtime(team_runtime.clone());
        let web_state = Arc::new(WebState::for_tests(app_state, dir.path().to_path_buf()));

        let api = add_team_routes(
            Router::new().route("/healthz", get(cluster_web::healthz)).route("/readyz", get(cluster_web::readyz)),
        )
        .layer(middleware::from_fn_with_state(web_state.clone(), crate::auth::auth_middleware))
        .with_state(web_state.clone());

        let router = Router::new()
            .route("/healthz", get(cluster_web::healthz).with_state(web_state.clone()))
            .route("/readyz", get(cluster_web::readyz).with_state(web_state.clone()))
            .nest("/api", api);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::new();

        // 1. Healthy & unauthenticated probes pass on both root and /api
        for path in ["/healthz", "/readyz", "/api/healthz", "/api/readyz"] {
            let resp = client.get(format!("http://{addr}{path}")).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "probe {path} should return 200");
        }

        // 2. Fail-Closed audit fault makes /readyz return 503 while /healthz stays 200
        team_runtime.audit.set_fault_injected(true);
        let liveness = client.get(format!("http://{addr}/healthz")).send().await.unwrap();
        assert_eq!(liveness.status(), StatusCode::OK);
        let readiness = client.get(format!("http://{addr}/readyz")).send().await.unwrap();
        assert_eq!(readiness.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value = readiness.json().await.unwrap();
        assert_eq!(body["status"], "audit_unavailable");
        team_runtime.audit.set_fault_injected(false);

        let recovered = client.get(format!("http://{addr}/readyz")).send().await.unwrap();
        assert_eq!(recovered.status(), StatusCode::OK);

        // 3. SIGTERM pre-drain switches /readyz to 503 draining
        cluster_web::mark_server_draining(&web_state);
        let draining = client.get(format!("http://{addr}/readyz")).send().await.unwrap();
        assert_eq!(draining.status(), StatusCode::SERVICE_UNAVAILABLE);
        let drain_body: serde_json::Value = draining.json().await.unwrap();
        assert_eq!(drain_body["status"], "draining");

        server.abort();
    }
}
