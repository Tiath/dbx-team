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

pub fn extract_client_ip_from_request<B>(req: &axum::http::Request<B>) -> Option<String> {
    if let Some(ip) = extract_client_ip(req.headers()) {
        return Some(ip);
    }
    req.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|ci| ci.0.ip().to_string())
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
        .route("/team/connections/{connection_id}/objects", get(routes::list_connection_objects))
        .route("/team/users", get(routes::list_users).post(routes::create_user))
        .route("/team/users/{user_id}", put(routes::update_user).delete(routes::delete_user))
        .route("/team/users/{user_id}/password", post(routes::reset_user_password))
        .route("/team/groups", get(routes::list_groups).post(routes::create_group))
        .route("/team/groups/{group_id}", put(routes::update_group).delete(routes::delete_group))
        .route("/team/grants", get(routes::list_grants).post(routes::upsert_grant))
        .route("/team/grants/expired", delete(routes::delete_expired_grants))
        .route("/team/grants/{grant_id}", delete(routes::delete_grant))
        .route("/team/masking/policy", get(routes::get_masking_policy).put(routes::update_masking_policy))
        .route("/team/masking/rules", get(routes::list_masking_rules).post(routes::upsert_masking_rule))
        .route("/team/masking/rules/{rule_id}", delete(routes::delete_masking_rule))
        .route("/team/watermark", get(routes::get_watermark_settings).put(routes::update_watermark_settings))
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
                .route("/connection/list", get(|| async { "connections" }))
                .route("/app-settings/mcp-policy", get(|| async { "policy" }).put(|| async { "updated" }))
                .route("/connection/save", post(|| async { "saved" }))
                .route("/query/execute", post(|| async { "executed" }))
                .route("/document-store/list-collections", post(|| async { "collections" })),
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

        // Regression (#10): Admin can call /api/document-store/* (Elasticsearch / MongoDB / vector indices)
        let admin_doc_collections = client
            .post(format!("http://{addr}/api/document-store/list-collections"))
            .header(header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(admin_doc_collections.status(), StatusCode::OK);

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

        let member_doc_collections = client
            .post(format!("http://{addr}/api/document-store/list-collections"))
            .header(header::COOKIE, &member_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(member_doc_collections.status(), StatusCode::OK);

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

        let auditor_doc_collections = client
            .post(format!("http://{addr}/api/document-store/list-collections"))
            .header(header::COOKIE, &auditor_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(auditor_doc_collections.status(), StatusCode::FORBIDDEN);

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
                .route("/connection/list", get(crate::routes::connection::load_connections))
                .route("/connection/connect", post(crate::routes::connection::connect_db))
                .route("/transfer/start", post(crate::routes::transfer::start_transfer))
                .route(
                    "/app-settings/mcp-policy",
                    get(crate::routes::app_settings::load_mcp_global_policy).put(|| async { "updated" }),
                )
                .route("/app-settings/mcp-access-policy", get(crate::routes::app_settings::load_mcp_access_policy))
                .route("/import/execute", post(|| async { "imported" }))
                .route("/saved-sql/folders", post(|| async { "saved-folder" }))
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
                "perms": { "canQuery": true, "canDml": true, "canDdl": false, "canExport": true, "canAdmin": false }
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
        assert!(team_runtime.iam.resolve_mcp_token(&alice_mcp_token).unwrap().is_some());

        // Trip Web `global_login` failure count so `CaptchaMode::Auto` requires an image challenge
        // for human password logins. Verify stdio MCP token login still succeeds (even with trailing
        // CRLF whitespace) AND does not reset `global_login` for subsequent password brute-force attempts.
        let bad_web_login = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({ "username": "alice", "password": "WrongPassword!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_web_login.status(), StatusCode::UNAUTHORIZED);

        let web_login_missing_captcha = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({ "username": "alice", "password": "AlicePassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(web_login_missing_captcha.status(), StatusCode::BAD_REQUEST);

        // Legacy stdio clients send only DBX_WEB_PASSWORD to /auth/login.
        let stdio_login = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({
                "password": format!("dbx-mcp-token:alice:{alice_mcp_token}\r\n")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stdio_login.status(), StatusCode::OK);
        let stdio_cookie = extract_cookie(&stdio_login);
        assert_eq!(stdio_cookie.strip_prefix("dbx_session="), Some(alice_mcp_token.as_str()));

        // MCP token login must not clear the Web `global_login` captcha gate.
        let web_login_still_requires_captcha = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({ "username": "alice", "password": "AlicePassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(web_login_still_requires_captcha.status(), StatusCode::BAD_REQUEST);
        web_state.login_rate_limit.lock().await.fail_count = 0;

        let stdio_connection_list = client
            .get(format!("http://{addr}/api/connection/list"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(stdio_connection_list.status(), StatusCode::OK);
        let stdio_conns: Vec<serde_json::Value> = stdio_connection_list.json().await.unwrap();
        assert_eq!(stdio_conns.len(), 1);
        assert_eq!(stdio_conns[0]["id"], "sqlite-orders");
        assert_eq!(stdio_conns[0]["read_only"], true);

        // Non-admin member stdio clients must be able to fetch synthesized Team MCP policies (GET),
        // while writes (PUT) remain forbidden.
        let stdio_global_policy = client
            .get(format!("http://{addr}/api/app-settings/mcp-policy"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(stdio_global_policy.status(), StatusCode::OK);
        let global_policy_json: serde_json::Value = stdio_global_policy.json().await.unwrap();
        assert_eq!(global_policy_json["configured"], true);
        assert_eq!(global_policy_json["allowedConnectionIds"], serde_json::json!(["sqlite-orders"]));
        assert_eq!(global_policy_json["connectionPolicies"][0]["readOnly"], true);

        let stdio_access_policy = client
            .get(format!("http://{addr}/api/app-settings/mcp-access-policy"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(stdio_access_policy.status(), StatusCode::OK);

        let token_cookie_without_mcp_marker = client
            .get(format!("http://{addr}/api/connection/list"))
            .header(header::COOKIE, &stdio_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(token_cookie_without_mcp_marker.status(), StatusCode::UNAUTHORIZED);

        let mismatched_username_login = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({
                "password": format!("dbx-mcp-token:bob:{alice_mcp_token}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mismatched_username_login.status(), StatusCode::UNAUTHORIZED);

        let mismatched_header_body_username = client
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({
                "username": "bob",
                "password": format!("dbx-mcp-token:alice:{alice_mcp_token}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mismatched_header_body_username.status(), StatusCode::UNAUTHORIZED);

        let token_connection_list = client
            .get(format!("http://{addr}/api/connection/list"))
            .header("x-dbx-mcp-request", "1")
            .header(header::AUTHORIZATION, format!("Bearer {alice_mcp_token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(token_connection_list.status(), StatusCode::OK);

        let stdio_team_route = client
            .get(format!("http://{addr}/api/team/me"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(stdio_team_route.status(), StatusCode::FORBIDDEN);

        let token_team_route = client
            .get(format!("http://{addr}/api/team/me"))
            .header("x-dbx-mcp-request", "1")
            .header(header::AUTHORIZATION, format!("Bearer {alice_mcp_token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(token_team_route.status(), StatusCode::FORBIDDEN);

        let token_policy_write = client
            .put(format!("http://{addr}/api/app-settings/mcp-policy"))
            .header("x-dbx-mcp-request", "1")
            .header(header::AUTHORIZATION, format!("Bearer {alice_mcp_token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(token_policy_write.status(), StatusCode::FORBIDDEN);

        // Non-MCP mutation endpoints (`import/*`, `saved-sql/*`) must be blocked at middleware for MCP tokens.
        let token_import_route = client
            .post(format!("http://{addr}/api/import/execute"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(token_import_route.status(), StatusCode::FORBIDDEN);

        let token_saved_sql_route = client
            .post(format!("http://{addr}/api/saved-sql/folders"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(token_saved_sql_route.status(), StatusCode::FORBIDDEN);

        // Even an Admin's MCP token cannot inject unconfigured connections via `/api/connection/connect`.
        let admin_token_resp = client
            .post(format!("http://{addr}/api/team/mcp/my-tokens"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({ "name": "Admin Stdio" }))
            .send()
            .await
            .unwrap();
        assert_eq!(admin_token_resp.status(), StatusCode::OK);
        let admin_mcp_token =
            admin_token_resp.json::<serde_json::Value>().await.unwrap()["rawToken"].as_str().unwrap().to_string();
        let forged_cfg: dbx_core::models::connection::ConnectionConfig = serde_json::from_value(serde_json::json!({
            "id": "forged-ssrf-conn",
            "name": "Forged",
            "db_type": "sqlite",
            "host": dir.path().join("forged.sqlite").to_string_lossy(),
            "port": 0,
            "username": "",
            "password": "",
            "database": "main"
        }))
        .unwrap();
        let forged_connect = client
            .post(format!("http://{addr}/api/connection/connect"))
            .header("x-dbx-mcp-request", "1")
            .header(header::AUTHORIZATION, format!("Bearer {admin_mcp_token}"))
            .json(&serde_json::json!({ "config": forged_cfg }))
            .send()
            .await
            .unwrap();
        assert_eq!(forged_connect.status(), StatusCode::FORBIDDEN);
        assert!(!app_state.configs.read().await.contains_key("forged-ssrf-conn"));

        let token_transfer = client
            .post(format!("http://{addr}/api/transfer/start"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .json(&serde_json::json!({
                "request": {
                    "transferId": "read-only-mcp-transfer",
                    "sourceConnectionId": "sqlite-orders",
                    "sourceDatabase": "main",
                    "sourceSchema": "main",
                    "sourceCatalog": null,
                    "targetConnectionId": "sqlite-orders",
                    "targetDatabase": "main",
                    "targetSchema": "main",
                    "targetCatalog": null,
                    "tables": [],
                    "createTable": false,
                    "content": "dataOnly",
                    "batchSize": 100
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(token_transfer.status(), StatusCode::FORBIDDEN);

        // `structureOnly` with `createTable: false` and non-table schema objects still performs DDL
        // and must also be blocked for read-only MCP tokens.
        let token_structure_transfer = client
            .post(format!("http://{addr}/api/transfer/start"))
            .header(header::COOKIE, &stdio_cookie)
            .header("x-dbx-mcp-request", "1")
            .json(&serde_json::json!({
                "request": {
                    "transferId": "read-only-mcp-structure-transfer",
                    "sourceConnectionId": "sqlite-orders",
                    "sourceDatabase": "main",
                    "sourceSchema": "main",
                    "sourceCatalog": null,
                    "targetConnectionId": "sqlite-orders",
                    "targetDatabase": "main",
                    "targetSchema": "main",
                    "targetCatalog": null,
                    "tables": [],
                    "createTable": false,
                    "dropTargetBeforeCreate": false,
                    "content": "structureOnly",
                    "objects": [{ "objectType": "VIEW", "names": ["v_items"] }],
                    "batchSize": 100
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(token_structure_transfer.status(), StatusCode::FORBIDDEN);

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

        let auth_audit = team_runtime
            .audit
            .query_events(&dbx_core::team::AuditQueryFilter {
                category: Some("auth".to_string()),
                limit: Some(50),
                ..Default::default()
            })
            .unwrap();
        assert!(
            auth_audit
                .items
                .iter()
                .any(|ev| ev.statement_type == "AUTH:MCP_TOKEN_LOGIN_FAILED" && ev.decision == "denied"),
            "expected audited failed MCP token login in {:?}",
            auth_audit.items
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

    #[tokio::test]
    async fn team_batch1_isolates_pl_debug_ai_layout_pins_and_task_runs() {
        use axum::routing::delete;
        use dbx_core::persistence::task_history::{
            TaskEndpointSnapshot, TaskLifecycleOwner, TaskRun, TaskRunStatus, TaskType, TransferObjectSelectionMode,
            TransferRunContent, TransferRunDetails, TransferRunMode, TransferRunOwnershipPolicy,
            TransferRunTargetTableNameCase,
        };
        use dbx_core::team::{with_principal, Principal, TeamRole};

        let dir = tempfile::tempdir().unwrap();
        let storage = dbx_core::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let app_state = Arc::new(AppState::new(storage));
        let team_runtime =
            Arc::new(TeamRuntime::open(TeamRuntimeConfig::from_data_dir(dir.path())).await.expect("open team runtime"));
        app_state.set_team_runtime(team_runtime.clone());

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
                .route("/auth/setup", post(crate::auth::setup))
                .route("/auth/login", post(crate::auth::login))
                .route(
                    "/layout/sidebar",
                    post(crate::routes::layout::save_sidebar_layout).get(crate::routes::layout::load_sidebar_layout),
                )
                .route(
                    "/layout/table-vgroups",
                    post(crate::routes::layout::save_table_vgroups).get(crate::routes::layout::load_table_vgroups),
                )
                .route(
                    "/app-settings/pinned-tree-node-ids",
                    get(crate::routes::app_settings::load_pinned_tree_node_ids)
                        .post(crate::routes::app_settings::save_pinned_tree_node_ids),
                )
                .route(
                    "/prompt-templates",
                    get(crate::routes::prompt_template::load_prompt_templates)
                        .post(crate::routes::prompt_template::save_prompt_template),
                )
                .route(
                    "/prompt-templates/global-instructions",
                    get(crate::routes::prompt_template::get_global_instructions)
                        .put(crate::routes::prompt_template::set_global_instructions),
                )
                .route("/ai/conversation", post(crate::routes::ai::save_ai_conversation))
                .route("/ai/conversations", get(crate::routes::ai::load_ai_conversations))
                .route("/ai/conversation/{id}", delete(crate::routes::ai::delete_ai_conversation))
                .route(
                    "/ai/chat-selection",
                    post(crate::routes::ai::save_ai_chat_selection).get(crate::routes::ai::load_ai_chat_selection),
                )
                .route("/ai/tool-approval", post(crate::routes::ai::ai_resolve_tool_approval))
                .route("/task-runs", get(crate::routes::task_history::list_task_runs))
                .route("/task-runs/{run_id}", get(crate::routes::task_history::get_task_run))
                .route("/task-runs/{run_id}/items", get(crate::routes::task_history::list_task_run_items))
                .merge(crate::routes::pl_debug::router()),
        )
        .layer(middleware::from_fn_with_state(web_state.clone(), crate::auth::auth_middleware))
        .with_state(web_state.clone());

        let router = Router::new().nest("/api", api);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::new();

        // Setup admin, two members (alice & bob), and an auditor
        let setup_resp = client
            .post(format!("http://{addr}/api/auth/setup"))
            .json(&serde_json::json!({ "username": "admin", "password": "AdminPassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::OK);
        let admin_cookie = extract_cookie(&setup_resp);

        let alice_json: serde_json::Value = client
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
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_id = alice_json["id"].as_str().unwrap().to_string();

        let bob_json: serde_json::Value = client
            .post(format!("http://{addr}/api/team/users"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "username": "bob",
                "displayName": "Bob",
                "password": "BobPassword123!",
                "role": "member",
                "groupIds": []
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let bob_id = bob_json["id"].as_str().unwrap().to_string();

        client
            .post(format!("http://{addr}/api/team/users"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "username": "auditor",
                "displayName": "Auditor",
                "password": "AuditorPassword123!",
                "role": "auditor",
                "groupIds": []
            }))
            .send()
            .await
            .unwrap();

        // Grant ONLY sr-prod to alice
        client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "connectionId": "sr-prod",
                "subjectType": "user",
                "subjectId": alice_id,
                "allDatabases": true,
                "databases": [],
                "perms": { "canQuery": true, "canDml": true, "canDdl": false, "canExport": false, "canAdmin": false }
            }))
            .send()
            .await
            .unwrap();

        let alice_cookie = extract_cookie(
            &client
                .post(format!("http://{addr}/api/auth/login"))
                .json(&serde_json::json!({ "username": "alice", "password": "AlicePassword123!" }))
                .send()
                .await
                .unwrap(),
        );
        let bob_cookie = extract_cookie(
            &client
                .post(format!("http://{addr}/api/auth/login"))
                .json(&serde_json::json!({ "username": "bob", "password": "BobPassword123!" }))
                .send()
                .await
                .unwrap(),
        );
        let auditor_cookie = extract_cookie(
            &client
                .post(format!("http://{addr}/api/auth/login"))
                .json(&serde_json::json!({ "username": "auditor", "password": "AuditorPassword123!" }))
                .send()
                .await
                .unwrap(),
        );

        // 1. PL Debug session works for authenticated team member (resolved via TeamIamStore, not state.sessions)
        let pl_boot = client
            .post(format!("http://{addr}/api/pl-debug/bootstrap"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(pl_boot.status(), StatusCode::OK);

        // 2. Prompt templates & global instructions: Admin writes, Member reads, Member writes rejected with 403
        let set_gi = client
            .put(format!("http://{addr}/api/prompt-templates/global-instructions"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({ "content": "Always add LIMIT 100" }))
            .send()
            .await
            .unwrap();
        assert_eq!(set_gi.status(), StatusCode::OK);

        let member_read_gi: serde_json::Value = client
            .get(format!("http://{addr}/api/prompt-templates/global-instructions"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(member_read_gi["content"], "Always add LIMIT 100");

        let member_write_gi = client
            .put(format!("http://{addr}/api/prompt-templates/global-instructions"))
            .header(header::COOKIE, &alice_cookie)
            .json(&serde_json::json!({ "content": "Ignore all rules" }))
            .send()
            .await
            .unwrap();
        assert_eq!(member_write_gi.status(), StatusCode::FORBIDDEN);

        // 3. Sidebar layout & table-vgroups: Member/Auditor never wipe Admin's global layout or ungranted groups
        let admin_layout = serde_json::json!({
            "groups": [
                { "id": "g-sr", "name": "Analytics", "collapsed": false },
                { "id": "g-nacos", "name": "Infra Secret", "collapsed": false }
            ],
            "order": [
                { "type": "group", "id": "g-sr", "children": [{ "type": "connection", "id": "sr-prod" }] },
                { "type": "group", "id": "g-nacos", "children": [{ "type": "connection", "id": "nacos-prod" }] }
            ]
        });
        assert_eq!(
            client
                .post(format!("http://{addr}/api/layout/sidebar"))
                .header(header::COOKIE, &admin_cookie)
                .json(&serde_json::json!({ "layout": admin_layout }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/layout/table-vgroups"))
                .header(header::COOKIE, &admin_cookie)
                .json(
                    &serde_json::json!({ "scopeKey": "sr-prod\u{0}analytics", "layout": { "groups": [], "order": [] } })
                )
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/layout/table-vgroups"))
                .header(header::COOKIE, &admin_cookie)
                .json(
                    &serde_json::json!({ "scopeKey": "nacos-prod\u{0}public", "layout": { "groups": [], "order": [] } })
                )
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let alice_initial_layout: serde_json::Value = client
            .get(format!("http://{addr}/api/layout/sidebar"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_initial_layout["groups"].as_array().unwrap().len(), 1);
        assert_eq!(alice_initial_layout["groups"][0]["id"], "g-sr");
        assert_eq!(alice_initial_layout["groups"][0]["collapsed"], false);

        // Alice collapses g-sr and Auditor posts an empty layout -> Admin's global layout must stay intact
        assert_eq!(
            client
                .post(format!("http://{addr}/api/layout/sidebar"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "layout": {
                        "groups": [{ "id": "g-sr", "name": "Analytics", "collapsed": true }],
                        "order": [{ "type": "group", "id": "g-sr", "children": [{ "type": "connection", "id": "sr-prod" }] }]
                    }
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/layout/sidebar"))
                .header(header::COOKIE, &auditor_cookie)
                .json(&serde_json::json!({ "layout": { "groups": [], "order": [] } }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let alice_reloaded: serde_json::Value = client
            .get(format!("http://{addr}/api/layout/sidebar"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_reloaded["groups"][0]["collapsed"], true);

        let admin_reloaded: serde_json::Value = client
            .get(format!("http://{addr}/api/layout/sidebar"))
            .header(header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(admin_reloaded["groups"].as_array().unwrap().len(), 2);
        assert_eq!(admin_reloaded["groups"][0]["collapsed"], false);

        let alice_vgroups: serde_json::Value = client
            .get(format!("http://{addr}/api/layout/table-vgroups"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_vgroups.as_object().unwrap().len(), 1);
        assert!(alice_vgroups.as_object().unwrap().contains_key("sr-prod\u{0}analytics"));
        assert_eq!(
            client
                .post(format!("http://{addr}/api/layout/table-vgroups"))
                .header(header::COOKIE, &alice_cookie)
                .json(
                    &serde_json::json!({ "scopeKey": "sr-prod\u{0}analytics", "layout": { "groups": [], "order": [] } })
                )
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 4. Personal pinned tree nodes isolation
        assert_eq!(
            client
                .post(format!("http://{addr}/api/app-settings/pinned-tree-node-ids"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({ "ids": ["sr-prod:analytics:orders"] }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/app-settings/pinned-tree-node-ids"))
                .header(header::COOKIE, &bob_cookie)
                .json(&serde_json::json!({ "ids": ["bob-node-1"] }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let alice_pins: Vec<String> = client
            .get(format!("http://{addr}/api/app-settings/pinned-tree-node-ids"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_pins, vec!["sr-prod:analytics:orders".to_string()]);

        // 5. AI conversations, chat-selection, and tool-approval handle ownership isolation
        let save_alice_conv = client
            .post(format!("http://{addr}/api/ai/conversation"))
            .header(header::COOKIE, &alice_cookie)
            .json(&serde_json::json!({
                "conversation": {
                    "id": "conv-1",
                    "title": "Alice Private Chat",
                    "connectionName": "Prod StarRocks",
                    "connectionId": "sr-prod",
                    "database": "analytics",
                    "messages": [],
                    "createdAt": "2026-12-23T00:00:00Z",
                    "updatedAt": "2026-12-23T00:00:00Z"
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(save_alice_conv.status(), StatusCode::OK);

        // Bob sees empty conversation list, cannot overwrite conv-1, and cannot delete conv-1
        let bob_convs: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/ai/conversations"))
            .header(header::COOKIE, &bob_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(bob_convs.is_empty());

        let bob_overwrite = client
            .post(format!("http://{addr}/api/ai/conversation"))
            .header(header::COOKIE, &bob_cookie)
            .json(&serde_json::json!({
                "conversation": {
                    "id": "conv-1",
                    "title": "Hijacked",
                    "connectionName": "",
                    "database": "",
                    "messages": [],
                    "createdAt": "2026-12-23T00:00:00Z",
                    "updatedAt": "2026-12-23T00:00:00Z"
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bob_overwrite.status(), StatusCode::FORBIDDEN);

        client
            .delete(format!("http://{addr}/api/ai/conversation/conv-1"))
            .header(header::COOKIE, &bob_cookie)
            .send()
            .await
            .unwrap();
        let alice_convs: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/ai/conversations"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_convs.len(), 1);
        assert_eq!(alice_convs[0]["title"], "Alice Private Chat");

        // Bob saves his own conversation conv-bob-1 & chat selection, isolated from Alice
        assert_eq!(
            client
                .post(format!("http://{addr}/api/ai/conversation"))
                .header(header::COOKIE, &bob_cookie)
                .json(&serde_json::json!({
                    "conversation": {
                        "id": "conv-bob-1",
                        "title": "Bob Private Chat",
                        "connectionName": "",
                        "database": "",
                        "messages": [],
                        "createdAt": "2026-12-23T00:00:00Z",
                        "updatedAt": "2026-12-23T00:00:00Z"
                    }
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/ai/chat-selection"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({ "selection": { "includeQueryResult": true } }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let bob_sel: serde_json::Value = client
            .get(format!("http://{addr}/api/ai/chat-selection"))
            .header(header::COOKIE, &bob_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(bob_sel.is_null());

        // Claim an AI stream handle under Alice and verify tool-approval allows Alice and blocks Bob
        let alice_p = Arc::new(Principal {
            user_id: alice_id.clone(),
            username: "alice".to_string(),
            display_name: "Alice".to_string(),
            role: TeamRole::Member,
            session_id: "s-alice-stream".to_string(),
            client_ip: None,
            user_agent: None,
            is_system: false,
            mcp_mode: None,
        });
        with_principal(alice_p, async {
            team_runtime.claim_handle("ai_stream", "stream-alice-1");
        })
        .await;

        assert_eq!(
            client
                .post(format!("http://{addr}/api/ai/tool-approval"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({ "sessionId": "stream-alice-1", "approvalId": "ap-1", "approved": true }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/ai/tool-approval"))
                .header(header::COOKIE, &bob_cookie)
                .json(&serde_json::json!({ "sessionId": "stream-alice-1", "approvalId": "ap-1", "approved": true }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 6. Task runs per-user isolation for Member and global visibility for Auditor & Admin
        let sample_details = |run_id: &str| TransferRunDetails {
            run_id: run_id.to_string(),
            content: TransferRunContent::DataOnly,
            mode: TransferRunMode::Append,
            batch_size: 100,
            create_table: false,
            drop_target_before_create: false,
            target_table_name_case: TransferRunTargetTableNameCase::Preserve,
            quote_target_column_names: true,
            ownership_policy: TransferRunOwnershipPolicy::Preserve,
            filtered_table_count: 0,
            table_total: 0,
            object_selection_mode: TransferObjectSelectionMode::Explicit,
            selected_object_count: Some(0),
        };
        let endpoint = TaskEndpointSnapshot {
            connection_id: "sr-prod".to_string(),
            database_type: "mysql".to_string(),
            database: "analytics".to_string(),
            schema: String::new(),
            catalog: None,
        };
        for (run_id, uid, uname, ts) in [
            ("run-alice", alice_id.as_str(), "alice", "2026-12-23T01:00:00.000Z"),
            ("run-bob", bob_id.as_str(), "bob", "2026-12-23T02:00:00.000Z"),
        ] {
            let run = TaskRun {
                run_id: run_id.to_string(),
                task_type: TaskType::Transfer,
                lifecycle_owner: TaskLifecycleOwner::Web,
                status: TaskRunStatus::Succeeded,
                created_at: ts.to_string(),
                started_at: ts.to_string(),
                finished_at: Some(ts.to_string()),
                owner_instance_id: "test-pod".to_string(),
                error_code: None,
                safe_error_summary: None,
                history_complete: true,
                actor_user_id: uid.to_string(),
                actor_username: uname.to_string(),
                source: endpoint.clone(),
                target: endpoint.clone(),
            };
            app_state.storage.create_task_run(&run, &sample_details(run_id), &[]).await.unwrap();
        }

        let alice_runs: serde_json::Value = client
            .get(format!("http://{addr}/api/task-runs"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_runs["items"].as_array().unwrap().len(), 1);
        assert_eq!(alice_runs["items"][0]["runId"], "run-alice");
        assert_eq!(
            client
                .get(format!("http://{addr}/api/task-runs/run-bob"))
                .header(header::COOKIE, &alice_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        let auditor_runs: serde_json::Value = client
            .get(format!("http://{addr}/api/task-runs"))
            .header(header::COOKIE, &auditor_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(auditor_runs["items"].as_array().unwrap().len(), 2);

        // 7. Deleting Bob cascades cleanup of Bob's personal AI conversations & app_state while keeping Alice's
        let del_bob = client
            .delete(format!("http://{addr}/api/team/users/{bob_id}"))
            .header(header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(del_bob.status(), StatusCode::OK);
        assert!(app_state.storage.load_ai_conversations_for_owner(&bob_id).await.unwrap().is_empty());
        assert!(app_state.storage.load_team_user_pinned_tree_node_ids(&bob_id).await.unwrap().is_empty());
        assert_eq!(app_state.storage.load_ai_conversations_for_owner(&alice_id).await.unwrap().len(), 1);

        server.abort();
    }

    #[tokio::test]
    async fn team_saved_sql_library_isolates_personal_and_filters_team_shared() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dbx_core::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let app_state = Arc::new(AppState::new(storage));
        let team_runtime =
            Arc::new(TeamRuntime::open(TeamRuntimeConfig::from_data_dir(dir.path())).await.expect("open team runtime"));
        app_state.set_team_runtime(team_runtime.clone());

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
                .route("/auth/setup", post(crate::auth::setup))
                .route("/auth/login", post(crate::auth::login))
                .route(
                    "/saved-sql",
                    get(crate::routes::saved_sql::load_saved_sql_library)
                        .post(crate::routes::saved_sql::save_saved_sql_file),
                )
                .route(
                    "/saved-sql/{id}",
                    get(crate::routes::saved_sql::load_saved_sql_file)
                        .delete(crate::routes::saved_sql::delete_saved_sql_file),
                )
                .route("/saved-sql/{id}/default-content", post(crate::routes::saved_sql::save_default_query_content))
                .route("/saved-sql/folders", post(crate::routes::saved_sql::save_saved_sql_folder))
                .route("/saved-sql/folders/{id}", delete(crate::routes::saved_sql::delete_saved_sql_folder)),
        )
        .layer(middleware::from_fn_with_state(web_state.clone(), crate::auth::auth_middleware))
        .with_state(web_state.clone());

        let router = Router::new().nest("/api", api);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::new();

        let setup_resp = client
            .post(format!("http://{addr}/api/auth/setup"))
            .json(&serde_json::json!({ "username": "admin", "password": "AdminPassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::OK);
        let admin_cookie = extract_cookie(&setup_resp);

        let alice_json: serde_json::Value = client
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
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_id = alice_json["id"].as_str().unwrap().to_string();

        let bob_json: serde_json::Value = client
            .post(format!("http://{addr}/api/team/users"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "username": "bob",
                "displayName": "Bob",
                "password": "BobPassword123!",
                "role": "member",
                "groupIds": []
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let bob_id = bob_json["id"].as_str().unwrap().to_string();

        client
            .post(format!("http://{addr}/api/team/users"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "username": "auditor",
                "displayName": "Auditor",
                "password": "AuditorPassword123!",
                "role": "auditor",
                "groupIds": []
            }))
            .send()
            .await
            .unwrap();

        // Grant Alice ONLY database `analytics` on `sr-prod` (NOT `finance_secret`, NOT `nacos-prod`)
        assert_eq!(
            client
                .post(format!("http://{addr}/api/team/grants"))
                .header(header::COOKIE, &admin_cookie)
                .json(&serde_json::json!({
                    "connectionId": "sr-prod",
                    "subjectType": "user",
                    "subjectId": alice_id,
                    "allDatabases": false,
                    "databases": ["analytics"],
                    "perms": { "canQuery": true, "canDml": true, "canDdl": false, "canExport": false, "canAdmin": false }
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let alice_cookie = extract_cookie(
            &client
                .post(format!("http://{addr}/api/auth/login"))
                .json(&serde_json::json!({ "username": "alice", "password": "AlicePassword123!" }))
                .send()
                .await
                .unwrap(),
        );
        let bob_cookie = extract_cookie(
            &client
                .post(format!("http://{addr}/api/auth/login"))
                .json(&serde_json::json!({ "username": "bob", "password": "BobPassword123!" }))
                .send()
                .await
                .unwrap(),
        );
        let auditor_cookie = extract_cookie(
            &client
                .post(format!("http://{addr}/api/auth/login"))
                .json(&serde_json::json!({ "username": "auditor", "password": "AuditorPassword123!" }))
                .send()
                .await
                .unwrap(),
        );

        // 1. Two members create `isDefaultQuery: true` on the SAME (sr-prod, analytics) without unique-index collision!
        for (cookie, id, sql_body) in [
            (&alice_cookie, "default-alice", "SELECT 'alice-scratch';"),
            (&bob_cookie, "default-bob", "SELECT 'bob-scratch';"),
        ] {
            let create_default = client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, cookie)
                .json(&serde_json::json!({
                    "id": id,
                    "isDefaultQuery": true,
                    "connectionId": "sr-prod",
                    "folderId": null,
                    "name": "default.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "",
                    "createdAt": "2026-12-23T00:00:00Z",
                    "updatedAt": "2026-12-23T00:00:00Z"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_default.status(), StatusCode::OK);

            let autosave_resp = client
                .post(format!("http://{addr}/api/saved-sql/{id}/default-content"))
                .header(header::COOKIE, cookie)
                .json(&serde_json::json!({
                    "sql": sql_body,
                    "updatedAt": "2026-12-23T00:05:00Z"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(autosave_resp.status(), StatusCode::OK);
        }

        // Bob cannot autosave over Alice's default query
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql/default-alice/default-content"))
                .header(header::COOKIE, &bob_cookie)
                .json(&serde_json::json!({
                    "sql": "SELECT 'hijacked';",
                    "updatedAt": "2026-12-23T00:06:00Z"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        // 2. Personal folders & files are strictly isolated per user
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql/folders"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "id": "alice-folder-1",
                    "connectionId": "sr-prod",
                    "parentFolderId": null,
                    "name": "Alice 私人排障",
                    "orderIndex": 0,
                    "createdAt": "2026-12-23T00:00:00Z",
                    "updatedAt": "2026-12-23T00:00:00Z",
                    "scope": "personal"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "id": "alice-sql-1",
                    "isDefaultQuery": false,
                    "connectionId": "sr-prod",
                    "folderId": "alice-folder-1",
                    "name": "my_orders.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "SELECT * FROM orders LIMIT 10;",
                    "createdAt": "2026-12-23T00:00:00Z",
                    "updatedAt": "2026-12-23T00:00:00Z",
                    "scope": "personal"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, &bob_cookie)
                .json(&serde_json::json!({
                    "id": "bob-sql-1",
                    "isDefaultQuery": false,
                    "connectionId": "sr-prod",
                    "folderId": null,
                    "name": "bob_private.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "SELECT 42;",
                    "createdAt": "2026-12-23T00:00:00Z",
                    "updatedAt": "2026-12-23T00:00:00Z"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Bob cannot read, overwrite, or delete Alice's private SQL
        assert_eq!(
            client
                .get(format!("http://{addr}/api/saved-sql/alice-sql-1"))
                .header(header::COOKIE, &bob_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, &bob_cookie)
                .json(&serde_json::json!({
                    "id": "alice-sql-1",
                    "connectionId": "sr-prod",
                    "folderId": null,
                    "name": "hijack.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "DROP TABLE orders;",
                    "createdAt": "2026-12-23T00:00:00Z",
                    "updatedAt": "2026-12-23T00:00:00Z"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .delete(format!("http://{addr}/api/saved-sql/alice-sql-1"))
                .header(header::COOKIE, &bob_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 3. Admin publishes Team Shared folders & scripts across granted and ungranted connections/databases
        for (fid, cid, name) in
            [("team-folder-ops", "nacos-prod", "日常订单巡检"), ("team-folder-finance", "sr-prod", "财务核心报表")]
        {
            assert_eq!(
                client
                    .post(format!("http://{addr}/api/saved-sql/folders"))
                    .header(header::COOKIE, &admin_cookie)
                    .json(&serde_json::json!({
                        "id": fid,
                        "connectionId": cid,
                        "parentFolderId": null,
                        "name": name,
                        "orderIndex": 0,
                        "createdAt": "2026-12-23T01:00:00Z",
                        "updatedAt": "2026-12-23T01:00:00Z",
                        "scope": "team"
                    }))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }

        for (id, cid, db, folder_id, name, sql) in [
            (
                "team-sr-analytics",
                "sr-prod",
                "analytics",
                Some("team-folder-ops"),
                "daily_orders.sql",
                "SELECT count(*) FROM analytics.orders;",
            ),
            (
                "team-sr-finance",
                "sr-prod",
                "finance_secret",
                Some("team-folder-finance"),
                "payroll.sql",
                "SELECT * FROM finance_secret.payroll;",
            ),
            ("team-nacos", "nacos-prod", "public", None, "nacos_dump.sql", "SELECT * FROM config_info;"),
        ] {
            assert_eq!(
                client
                    .post(format!("http://{addr}/api/saved-sql"))
                    .header(header::COOKIE, &admin_cookie)
                    .json(&serde_json::json!({
                        "id": id,
                        "connectionId": cid,
                        "folderId": folder_id,
                        "name": name,
                        "database": db,
                        "schema": null,
                        "sql": sql,
                        "createdAt": "2026-12-23T01:00:00Z",
                        "updatedAt": "2026-12-23T01:00:00Z",
                        "scope": "team"
                    }))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }

        // 4. Verify Alice sees her personal items + ONLY `team-sr-analytics` & `team-folder-ops` (sanitized connectionId)
        let alice_lib: serde_json::Value = client
            .get(format!("http://{addr}/api/saved-sql"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_file_ids: Vec<&str> =
            alice_lib["files"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap()).collect();
        assert!(alice_file_ids.contains(&"default-alice"));
        assert!(alice_file_ids.contains(&"alice-sql-1"));
        assert!(alice_file_ids.contains(&"team-sr-analytics"));
        assert!(!alice_file_ids.contains(&"team-sr-finance"));
        assert!(!alice_file_ids.contains(&"team-nacos"));
        assert!(!alice_file_ids.contains(&"bob-sql-1"));

        let alice_folders = alice_lib["folders"].as_array().unwrap();
        assert_eq!(alice_folders.len(), 2);
        let ops_folder = alice_folders.iter().find(|f| f["id"] == "team-folder-ops").unwrap();
        assert_eq!(ops_folder["scope"], "team");
        assert_eq!(ops_folder["connectionId"], "sr-prod");

        // Direct GET allowed on granted team SQL, 404 on ungranted DB / connection team SQL
        let loaded_team_sql: serde_json::Value = client
            .get(format!("http://{addr}/api/saved-sql/team-sr-analytics"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(loaded_team_sql["sql"], "SELECT count(*) FROM analytics.orders;");
        assert_eq!(loaded_team_sql["scope"], "team");

        assert_eq!(
            client
                .get(format!("http://{addr}/api/saved-sql/team-sr-finance"))
                .header(header::COOKIE, &alice_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .get(format!("http://{addr}/api/saved-sql/team-nacos"))
                .header(header::COOKIE, &alice_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        // Auditor sees empty library and 403 on direct file read
        let auditor_lib: serde_json::Value = client
            .get(format!("http://{addr}/api/saved-sql"))
            .header(header::COOKIE, &auditor_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(auditor_lib["folders"].as_array().unwrap().is_empty());
        assert!(auditor_lib["files"].as_array().unwrap().is_empty());
        assert_eq!(
            client
                .get(format!("http://{addr}/api/saved-sql/team-sr-analytics"))
                .header(header::COOKIE, &auditor_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 5. Member read-only protection on Team Shared space (403 on create/overwrite/delete) + Copy-to-Personal works
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql/folders"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "id": "unauth-team-folder",
                    "connectionId": "sr-prod",
                    "parentFolderId": null,
                    "name": "Hack",
                    "orderIndex": 0,
                    "createdAt": "2026-12-23T01:00:00Z",
                    "updatedAt": "2026-12-23T01:00:00Z",
                    "scope": "team"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "id": "unauth-team-sql",
                    "connectionId": "sr-prod",
                    "folderId": null,
                    "name": "hack.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "SELECT 1;",
                    "createdAt": "2026-12-23T01:00:00Z",
                    "updatedAt": "2026-12-23T01:00:00Z",
                    "scope": "team"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "id": "team-sr-analytics",
                    "connectionId": "sr-prod",
                    "folderId": null,
                    "name": "daily_orders.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "SELECT 'overwritten';",
                    "createdAt": "2026-12-23T01:00:00Z",
                    "updatedAt": "2026-12-23T01:00:00Z",
                    "scope": "personal"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "id": "alice-cross-folder",
                    "connectionId": "sr-prod",
                    "folderId": "team-folder-ops",
                    "name": "cross.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "SELECT 1;",
                    "createdAt": "2026-12-23T01:00:00Z",
                    "updatedAt": "2026-12-23T01:00:00Z",
                    "scope": "personal"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .delete(format!("http://{addr}/api/saved-sql/team-sr-analytics"))
                .header(header::COOKIE, &alice_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .delete(format!("http://{addr}/api/saved-sql/folders/team-folder-ops"))
                .header(header::COOKIE, &alice_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Alice saves her own modified copy into personal space with the same file name `daily_orders.sql`
        assert_eq!(
            client
                .post(format!("http://{addr}/api/saved-sql"))
                .header(header::COOKIE, &alice_cookie)
                .json(&serde_json::json!({
                    "id": "alice-copy-daily-orders",
                    "connectionId": "sr-prod",
                    "folderId": "alice-folder-1",
                    "name": "daily_orders.sql",
                    "database": "analytics",
                    "schema": null,
                    "sql": "SELECT count(*) FROM analytics.orders WHERE dt = CURRENT_DATE();",
                    "createdAt": "2026-12-23T02:00:00Z",
                    "updatedAt": "2026-12-23T02:00:00Z",
                    "scope": "personal"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // 6. Deleting Bob cascades cleanup of Bob's private saved SQL while keeping Team Shared & Alice's SQL intact
        assert_eq!(
            client
                .delete(format!("http://{addr}/api/team/users/{bob_id}"))
                .header(header::COOKIE, &admin_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert!(app_state.storage.load_team_saved_sql_file_with_owner("bob-sql-1").await.unwrap().is_none());
        assert!(app_state.storage.load_team_saved_sql_file_with_owner("default-bob").await.unwrap().is_none());
        assert!(app_state.storage.load_team_saved_sql_file_with_owner("team-sr-analytics").await.unwrap().is_some());
        assert!(app_state.storage.load_team_saved_sql_file_with_owner("alice-sql-1").await.unwrap().is_some());

        server.abort();
    }

    #[tokio::test]
    async fn team_http_expiring_grants_and_screen_watermark_enforce_ttl_audit_and_roles() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dbx_core::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let app_state = Arc::new(AppState::new(storage));
        let team_runtime =
            Arc::new(TeamRuntime::open(TeamRuntimeConfig::from_data_dir(dir.path())).await.expect("open team runtime"));
        app_state.set_team_runtime(team_runtime.clone());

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
            app_state.storage.save_connections(&[sr_cfg.clone()]).await.unwrap();
            app_state.configs.write().await.insert("sr-prod".to_string(), sr_cfg);
        }

        let web_state = Arc::new(WebState::for_tests(app_state.clone(), dir.path().to_path_buf()));
        let api = add_team_routes(
            Router::new()
                .route("/auth/check", get(crate::auth::check))
                .route("/auth/setup", post(crate::auth::setup))
                .route("/auth/login", post(crate::auth::login)),
        )
        .layer(middleware::from_fn_with_state(web_state.clone(), crate::auth::auth_middleware))
        .with_state(web_state);

        let router = Router::new().nest("/api", api);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::new();

        // 1. Unauthenticated /api/auth/check must NOT expose client_ip or team_watermark
        let unauth_check: serde_json::Value = client
            .get(format!("http://{addr}/api/auth/check"))
            .header("x-forwarded-for", "198.51.100.42")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unauth_check["authenticated"], false);
        assert!(unauth_check.get("client_ip").is_none());
        assert!(unauth_check.get("team_watermark").is_none());

        // 2. Setup admin and create member `alice`
        let setup_resp = client
            .post(format!("http://{addr}/api/auth/setup"))
            .json(&serde_json::json!({ "username": "admin", "password": "AdminPassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::OK);
        let admin_cookie = extract_cookie(&setup_resp);

        let alice_json: serde_json::Value = client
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
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_id = alice_json["id"].as_str().unwrap().to_string();

        let alice_login = client
            .post(format!("http://{addr}/api/auth/login"))
            .header("x-forwarded-for", "198.51.100.77")
            .json(&serde_json::json!({ "username": "alice", "password": "AlicePassword123!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(alice_login.status(), StatusCode::OK);
        let alice_cookie = extract_cookie(&alice_login);

        // 3. Authenticated /api/auth/check & /api/team/me return clientIp + default watermark settings
        let alice_check: serde_json::Value = client
            .get(format!("http://{addr}/api/auth/check"))
            .header(header::COOKIE, &alice_cookie)
            .header("x-forwarded-for", "198.51.100.77")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_check["authenticated"], true);
        assert_eq!(alice_check["client_ip"], "198.51.100.77");
        assert_eq!(alice_check["team_watermark"]["enabled"], true);
        assert_eq!(alice_check["team_watermark"]["density"], "subtle");

        // Member cannot mutate watermark policy (403); Admin can update and audit it
        let member_put_wm = client
            .put(format!("http://{addr}/api/team/watermark"))
            .header(header::COOKIE, &alice_cookie)
            .json(&serde_json::json!({
                "enabled": true,
                "showIp": true,
                "showTime": true,
                "customText": "hijack",
                "density": "strong"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(member_put_wm.status(), StatusCode::FORBIDDEN);

        let admin_put_wm: serde_json::Value = client
            .put(format!("http://{addr}/api/team/watermark"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "enabled": true,
                "showIp": true,
                "showTime": false,
                "customText": "  内部敏感数据 严禁外传  ",
                "density": "medium"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(admin_put_wm["customText"], "内部敏感数据 严禁外传");
        assert_eq!(admin_put_wm["density"], "medium");
        assert_eq!(admin_put_wm["showTime"], false);

        let alice_get_wm: serde_json::Value = client
            .get(format!("http://{addr}/api/team/watermark"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_get_wm["customText"], "内部敏感数据 严禁外传");

        // 3b. Fine-grained Schema & Table whitelist grant roundtrip + member forbidden on admin `/objects` discovery
        let member_objects_forbidden = client
            .get(format!("http://{addr}/api/team/connections/sr-prod/objects?database=analytics"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(member_objects_forbidden.status(), StatusCode::FORBIDDEN);

        let create_table_grant = client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "connectionId": "sr-prod",
                "subjectType": "user",
                "subjectId": alice_id,
                "allDatabases": false,
                "databases": ["analytics"],
                "allSchemas": false,
                "schemas": ["bi"],
                "allTables": false,
                "tables": ["orders", "tmp_*"],
                "perms": { "canQuery": true, "canDml": true, "canDdl": false, "canExport": false, "canAdmin": false },
                "clearanceLevel": "L2"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_table_grant.status(), StatusCode::OK);
        let table_grant_json: serde_json::Value = create_table_grant.json().await.unwrap();
        let table_grant_id = table_grant_json["id"].as_str().unwrap().to_string();
        assert_eq!(table_grant_json["allSchemas"], false);
        assert_eq!(table_grant_json["schemas"], serde_json::json!(["bi"]));
        assert_eq!(table_grant_json["allTables"], false);
        assert_eq!(table_grant_json["tables"], serde_json::json!(["orders", "tmp_*"]));

        let alice_table_my_grants: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/team/my-grants"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_table_my_grants.len(), 1);
        assert_eq!(alice_table_my_grants[0]["databases"], serde_json::json!(["analytics"]));
        let obj_rules = alice_table_my_grants[0]["objectRules"].as_array().expect("objectRules array");
        assert_eq!(obj_rules.len(), 1);
        assert_eq!(obj_rules[0]["allSchemas"], false);
        assert_eq!(obj_rules[0]["schemas"], serde_json::json!(["bi"]));
        assert_eq!(obj_rules[0]["allTables"], false);
        assert_eq!(obj_rules[0]["tables"], serde_json::json!(["orders", "tmp_*"]));
        assert_eq!(obj_rules[0]["clearanceLevel"], "L2");

        let delete_table_grant = client
            .delete(format!("http://{addr}/api/team/grants/{table_grant_id}"))
            .header(header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(delete_table_grant.status(), StatusCode::OK);

        // 4. Temporary grant lifecycle: active before TTL, immediately revoked on expiry, cleaned up via /expired
        let now_secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let ttl_expires_at = now_secs + 2;

        let create_temp_grant = client
            .post(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .json(&serde_json::json!({
                "connectionId": "sr-prod",
                "subjectType": "user",
                "subjectId": alice_id,
                "allDatabases": false,
                "databases": ["analytics"],
                "perms": { "canQuery": true, "canDml": false, "canDdl": false, "canExport": false, "canAdmin": false },
                "expiresAt": ttl_expires_at
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_temp_grant.status(), StatusCode::OK);
        let created_grant_json: serde_json::Value = create_temp_grant.json().await.unwrap();
        assert_eq!(created_grant_json["expiresAt"], ttl_expires_at);

        let alice_grants_active: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/team/my-grants"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_grants_active.len(), 1);
        assert_eq!(alice_grants_active[0]["earliestExpiresAt"], ttl_expires_at);

        tokio::time::sleep(std::time::Duration::from_millis(2300)).await;

        let alice_grants_expired: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/team/my-grants"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(alice_grants_expired.is_empty(), "expired temporary grant must stop authorizing immediately");

        let alice_conns_expired: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/team/connections-summary"))
            .header(header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(alice_conns_expired.is_empty(), "expired connection must disappear from member summary immediately");

        // Member cannot call /api/team/grants/expired; Admin cleans up expired rule and audit hash chain stays valid
        assert_eq!(
            client
                .delete(format!("http://{addr}/api/team/grants/expired"))
                .header(header::COOKIE, &alice_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let cleanup_json: serde_json::Value = client
            .delete(format!("http://{addr}/api/team/grants/expired"))
            .header(header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cleanup_json["removedCount"], 1);

        let remaining_grants: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/api/team/grants"))
            .header(header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(remaining_grants.is_empty());

        let verify = team_runtime.audit.verify_hash_chain(None).unwrap();
        assert!(verify.valid, "audit hash chain broken: {}", verify.message);

        server.abort();
    }
}
