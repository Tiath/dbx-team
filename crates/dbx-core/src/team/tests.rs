// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::sync::Arc;

use crate::models::connection::{ConnectionConfig, DatabaseType};

use super::audit::{AuditFinishInput, AuditQueryFilter, AuditStatus};
use super::classifier::{
    classify_mongo_aggregate, classify_mongo_run_command, classify_redis_command, classify_sql,
    redact_sensitive_statement, ClassifiedOperation,
};
use super::iam::{
    CreateTeamUserInput, GrantSubjectType, SaveConnectionGrantInput, SaveTeamGroupInput, UpdateTeamUserInput,
};
use super::principal::{with_principal, OperationPerm, PermSet, Principal, TeamMcpMode, TeamRole};
use super::runtime::{TeamRuntime, TeamRuntimeConfig};

fn sample_starrocks_config() -> ConnectionConfig {
    serde_json::from_value(serde_json::json!({
        "id": "sr-prod",
        "name": "Prod StarRocks",
        "db_type": "starrocks",
        "host": "10.0.0.10",
        "port": 9030,
        "username": "sr_svc",
        "password": "",
        "database": "analytics"
    }))
    .expect("valid starrocks config")
}

#[test]
fn sql_classifier_covers_starrocks_mysql_and_postgres() {
    assert_eq!(classify_sql("SELECT * FROM orders LIMIT 10", DatabaseType::StarRocks).perm, OperationPerm::Query);
    assert_eq!(
        classify_sql("WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d", DatabaseType::Postgres).perm,
        OperationPerm::Dml
    );
    assert_eq!(
        classify_sql("INSERT INTO analytics.events VALUES (1, 'click')", DatabaseType::Mysql).perm,
        OperationPerm::Dml
    );
    assert_eq!(
        classify_sql("ALTER TABLE orders ADD COLUMN note VARCHAR(64)", DatabaseType::StarRocks).perm,
        OperationPerm::Ddl
    );
    assert_eq!(
        classify_sql("SELECT * FROM users INTO OUTFILE '/tmp/dump.csv'", DatabaseType::Mysql).perm,
        OperationPerm::Admin
    );
    assert_eq!(
        classify_sql("GRANT SELECT ON analytics.* TO 'alice'@'%'", DatabaseType::Mysql).perm,
        OperationPerm::Admin
    );
    assert_eq!(
        classify_sql("EXPORT TABLE analytics.orders TO 's3://bucket/path'", DatabaseType::StarRocks).perm,
        OperationPerm::Export
    );
}

#[test]
fn redis_and_mongo_classifiers_separate_read_write_ddl_and_admin() {
    assert_eq!(classify_redis_command("GET session:123").perm, OperationPerm::Query);
    assert_eq!(classify_redis_command("HSET user:1 name alice").perm, OperationPerm::Dml);
    assert_eq!(classify_redis_command("FLUSHDB").perm, OperationPerm::Admin);
    assert_eq!(classify_redis_command("CONFIG SET requirepass s3cr3t").perm, OperationPerm::Admin);

    assert_eq!(classify_mongo_aggregate(r#"[{"$match":{"status":"paid"}}]"#).perm, OperationPerm::Query);
    assert_eq!(
        classify_mongo_aggregate(r#"[{"$match":{"status":"paid"}},{"$merge":"archive"}]"#).perm,
        OperationPerm::Dml
    );
    assert_eq!(classify_mongo_run_command(r#"{"ping":1}"#).perm, OperationPerm::Query);
    assert_eq!(classify_mongo_run_command(r#"{"drop":"old_events"}"#).perm, OperationPerm::Ddl);
    assert_eq!(
        classify_mongo_run_command(r#"{"createUser":"bob","pwd":"secret","roles":[]}"#).perm,
        OperationPerm::Admin
    );
}

#[test]
fn redactor_masks_passwords_across_sql_redis_and_mongo() {
    let sql = "CREATE USER 'bob'@'%' IDENTIFIED BY 'MySup3rSecret!'";
    let redacted_sql = redact_sensitive_statement(sql);
    assert!(!redacted_sql.contains("MySup3rSecret!"));
    assert!(redacted_sql.contains("'***'"));

    let redis_cmd = "CONFIG SET requirepass TopSecretRedisPass";
    let redacted_redis = redact_sensitive_statement(redis_cmd);
    assert!(!redacted_redis.contains("TopSecretRedisPass"));

    let mongo_cmd = r#"db.runCommand({"createUser":"bob","pwd":"MongoPassword123"})"#;
    let redacted_mongo = redact_sensitive_statement(mongo_cmd);
    assert!(!redacted_mongo.contains("MongoPassword123"));
}

#[tokio::test]
async fn iam_group_grants_db_scope_and_fail_closed_audit_gateway_work_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = Arc::new(
        TeamRuntime::open(TeamRuntimeConfig {
            iam_db_path: dir.path().join("team.db"),
            audit_db_path: dir.path().join("audit.db"),
            audit_metadata: false,
            session_ttl_secs: 3600,
            session_idle_secs: 1800,
            cluster: None,
            object_store: None,
        })
        .await
        .expect("open team runtime"),
    );

    let admin = runtime.iam.bootstrap_admin("admin", "AdminPass#2026").expect("bootstrap admin");
    assert_eq!(admin.role, TeamRole::Admin);

    let alice = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "alice".to_string(),
            display_name: Some("Alice Analyst".to_string()),
            password: "AlicePass#1".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: None,
        })
        .expect("create alice");

    let analysts = runtime
        .iam
        .create_group(SaveTeamGroupInput {
            name: "analysts".to_string(),
            description: "BI Analysts".to_string(),
            member_user_ids: vec![alice.id.clone()],
            mcp_mode: TeamMcpMode::Disabled,
        })
        .expect("create group");

    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::Group,
                subject_id: analysts.id.clone(),
                all_databases: false,
                databases: vec!["analytics".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("grant group");

    let (_, raw_token, session_id) =
        runtime.iam.authenticate("alice", "AlicePass#1", Some("10.10.1.5"), Some("Vitest"), 3600).expect("login alice");
    let resolved = runtime.iam.resolve_session(&raw_token, 1800).expect("resolve").expect("active session");
    assert_eq!(resolved.0.username, "alice");

    let alice_principal = Arc::new(Principal {
        user_id: alice.id.clone(),
        username: alice.username.clone(),
        display_name: alice.display_name.clone(),
        role: alice.role,
        session_id,
        client_ip: Some("10.10.1.5".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });

    let sr_cfg = sample_starrocks_config();

    with_principal(alice_principal.clone(), async {
        // 1. Authorized SELECT on `analytics` succeeds and writes to audit.db
        let ticket = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT count(*) FROM events",
                "editor",
                "user",
                Some("exec-1"),
            )
            .expect("select allowed");
        runtime.finish_ticket(
            ticket,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(1),
                duration_ms_override: Some(12),
            },
        );

        // 2. Unauthorized DML on `analytics` is rejected and audited as denied
        let dml_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "DELETE FROM events WHERE id = 1",
                "editor",
                "user",
                Some("exec-2"),
            )
            .expect_err("dml must be denied");
        assert!(dml_err.contains("Permission denied"));

        // 3. Cross-database SELECT (`payroll.salaries`) is rejected even when connected to `analytics`
        let cross_db_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT * FROM payroll.salaries",
                "editor",
                "user",
                Some("exec-3"),
            )
            .expect_err("cross-db must be denied");
        assert!(cross_db_err.contains("payroll"));

        // 4. Fail-closed verification: when audit storage fails, even authorized SELECT is rejected!
        runtime.audit.set_fault_injected(true);
        let fail_closed_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT 1",
                "editor",
                "user",
                Some("exec-4"),
            )
            .expect_err("must reject execution when audit fails");
        assert!(fail_closed_err.contains("fail-closed"));
        runtime.audit.set_fault_injected(false);
    })
    .await;

    // Verify all 3 persisted events (1 allowed, 2 denied) and tamper-evident hash chain
    let page = runtime.audit.query_events(&AuditQueryFilter::default()).expect("query audit");
    assert_eq!(page.total, 3);
    assert_eq!(page.items[0].decision, "denied");
    assert_eq!(page.items[1].decision, "denied");
    assert_eq!(page.items[2].decision, "allowed");
    assert_eq!(page.items[2].returned_rows, Some(1));

    let verify = runtime.audit.verify_hash_chain(None).expect("verify hash chain");
    assert!(verify.valid, "hash chain must be valid: {}", verify.message);
    assert_eq!(verify.checked_count, 3);

    // Also verify Mongo & Redis audit recording under admin principal
    let admin_principal = Arc::new(Principal {
        user_id: admin.id.clone(),
        username: admin.username.clone(),
        display_name: admin.display_name.clone(),
        role: TeamRole::Admin,
        session_id: "admin-sess".to_string(),
        client_ip: Some("127.0.0.1".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });

    with_principal(admin_principal, async {
        let r_ticket = runtime
            .authorize_and_begin_redis("redis-main", None, Some(0), "SET k1 v1", None, "redis", "user")
            .expect("redis allowed");
        runtime.finish_ticket(
            r_ticket,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: Some(1),
                returned_rows: None,
                duration_ms_override: Some(2),
            },
        );

        let m_ticket = runtime
            .authorize_and_begin_mongo(
                "mongo-main",
                None,
                Some("shop"),
                ClassifiedOperation::new(OperationPerm::Dml, "MONGO:INSERT"),
                r#"db.orders.insertOne({"item":"book"})"#,
                "mongo",
                "user",
            )
            .expect("mongo allowed");
        runtime.finish_ticket(
            m_ticket,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: Some(1),
                returned_rows: None,
                duration_ms_override: Some(4),
            },
        );
    })
    .await;

    let verify_after = runtime.audit.verify_hash_chain(None).expect("verify hash chain after");
    assert!(verify_after.valid);
    assert_eq!(verify_after.checked_count, 5);
}

#[tokio::test]
async fn per_database_differentiated_grants_and_in_place_adjustment_enforce_exact_db_boundaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = Arc::new(
        TeamRuntime::open(TeamRuntimeConfig {
            iam_db_path: dir.path().join("team.db"),
            audit_db_path: dir.path().join("audit.db"),
            audit_metadata: false,
            session_ttl_secs: 3600,
            session_idle_secs: 1800,
            cluster: None,
            object_store: None,
        })
        .await
        .expect("open team runtime"),
    );

    runtime.iam.bootstrap_admin("admin", "AdminPass#2026").expect("bootstrap admin");
    let charlie = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "charlie".to_string(),
            display_name: Some("Charlie Dev".to_string()),
            password: "CharliePass#1".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: None,
        })
        .expect("create charlie");

    // Rule 1 on sr-prod: read-only (`query`) on `orders`
    let rule_orders = runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: charlie.id.clone(),
                all_databases: false,
                databases: vec!["orders".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("grant orders query");

    // Rule 2 on the SAME connection sr-prod: read-write (`query + dml`) on `sandbox`
    let rule_sandbox = runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: charlie.id.clone(),
                all_databases: false,
                databases: vec!["sandbox".to_string()],
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("grant sandbox query+dml");

    assert_ne!(rule_orders.id, rule_sandbox.id);
    let grants = runtime.iam.list_grants(Some("sr-prod")).expect("list grants");
    assert_eq!(grants.len(), 2);

    let charlie_principal = Arc::new(Principal {
        user_id: charlie.id.clone(),
        username: charlie.username.clone(),
        display_name: charlie.display_name.clone(),
        role: charlie.role,
        session_id: "charlie-sess".to_string(),
        client_ip: Some("10.10.2.8".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });
    let sr_cfg = sample_starrocks_config();

    with_principal(charlie_principal.clone(), async {
        // SELECT on `orders` is allowed
        let t1 = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "orders",
                None,
                "SELECT * FROM t_orders",
                "editor",
                "user",
                None,
            )
            .expect("select on orders allowed");
        runtime.finish_ticket(
            t1,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(5),
                duration_ms_override: Some(3),
            },
        );

        // DML on `orders` MUST be denied even though user has DML on `sandbox` on the same connection
        let err_orders_dml = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "orders",
                None,
                "DELETE FROM t_orders WHERE id = 1",
                "editor",
                "user",
                None,
            )
            .expect_err("dml on orders must be denied");
        assert!(err_orders_dml.contains("orders"));

        // DML on `sandbox` is allowed
        let t2 = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "sandbox",
                None,
                "DELETE FROM scratch WHERE id = 1",
                "editor",
                "user",
                None,
            )
            .expect("dml on sandbox allowed");
        runtime.finish_ticket(
            t2,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: Some(1),
                returned_rows: None,
                duration_ms_override: Some(4),
            },
        );

        // Cross-DB DML referencing `orders.t_orders` while connected to `sandbox` MUST be denied
        let err_cross_dml = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "sandbox",
                None,
                "DELETE FROM orders.t_orders WHERE id = 1",
                "editor",
                "user",
                None,
            )
            .expect_err("cross-db dml into read-only orders must be denied");
        assert!(err_cross_dml.contains("orders"));
    })
    .await;

    // Now adjust Rule 1 in-place by ID: add `analytics` database and enable `export`
    let adjusted = runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: Some(rule_orders.id.clone()),
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: charlie.id.clone(),
                all_databases: false,
                databases: vec!["orders".to_string(), "analytics".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: true, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("in-place adjust rule_orders");
    assert_eq!(adjusted.id, rule_orders.id);
    assert_eq!(runtime.iam.list_grants(Some("sr-prod")).expect("list after edit").len(), 2);

    with_principal(charlie_principal, async {
        runtime
            .authorize_and_record_export("sr-prod", Some(&sr_cfg), Some("analytics"), "CSV", "EXPORT analytics")
            .expect("export on newly added analytics db allowed");
        let export_denied_sandbox = runtime
            .authorize_and_record_export("sr-prod", Some(&sr_cfg), Some("sandbox"), "CSV", "EXPORT sandbox")
            .expect_err("export on sandbox without export perm must still be denied");
        assert!(export_denied_sandbox.contains("sandbox"));
    })
    .await;
}

#[tokio::test]
async fn legacy_unique_grants_table_migrates_seamlessly_preserving_existing_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let iam_path = dir.path().join("legacy_team.db");
    {
        let conn = rusqlite::Connection::open(&iam_path).expect("open legacy sqlite");
        conn.execute_batch(
            "CREATE TABLE team_connection_grants (
                 id TEXT PRIMARY KEY,
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 connection_id TEXT NOT NULL,
                 subject_type TEXT NOT NULL,
                 subject_id TEXT NOT NULL,
                 db_scope_json TEXT NOT NULL,
                 can_query INTEGER NOT NULL DEFAULT 1,
                 can_dml INTEGER NOT NULL DEFAULT 0,
                 can_ddl INTEGER NOT NULL DEFAULT 0,
                 can_export INTEGER NOT NULL DEFAULT 0,
                 can_admin INTEGER NOT NULL DEFAULT 0,
                 created_by TEXT NOT NULL DEFAULT '',
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 UNIQUE (connection_id, subject_type, subject_id)
             );
             INSERT INTO team_connection_grants (
                 id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                 can_query, can_dml, can_ddl, can_export, can_admin, created_by, created_at, updated_at
             ) VALUES (
                 'legacy-g1', 'default', 'mysql-1', 'user', 'u-1', '[\"db_a\"]',
                 1, 0, 0, 0, 0, 'admin', 1700000000, 1700000000
             );",
        )
        .expect("seed legacy schema");
    }

    let store = super::iam::TeamIamStore::open(&iam_path).await.expect("open and migrate TeamIamStore");
    let after_open = store.list_grants(Some("mysql-1")).expect("list migrated grants");
    assert_eq!(after_open.len(), 1);
    assert_eq!(after_open[0].id, "legacy-g1");
    assert_eq!(after_open[0].databases, vec!["db_a".to_string()]);

    // Adding a second rule on the same connection for `db_b` with DML now succeeds without UNIQUE violation
    store
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "mysql-1".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: "u-1".to_string(),
                all_databases: false,
                databases: vec!["db_b".to_string()],
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("insert second per-db rule after migration");
    assert_eq!(store.list_grants(Some("mysql-1")).expect("list two rules").len(), 2);
}

#[test]
fn canonical_db_type_and_extended_secret_redactor_cover_profiles_and_json_kv_secrets() {
    let sr_via_mysql: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id": "sr-profile",
        "name": "SR via MySQL Driver",
        "db_type": "mysql",
        "driver_profile": "starrocks",
        "host": "127.0.0.1",
        "port": 9030,
        "username": "root",
        "password": ""
    }))
    .unwrap();
    assert_eq!(super::canonical_team_db_type(&sr_via_mysql), "starrocks");

    let doris_via_mysql: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id": "doris-profile",
        "name": "Doris via MySQL Driver",
        "db_type": "mysql",
        "driver_profile": "doris",
        "host": "127.0.0.1",
        "port": 9030,
        "username": "root",
        "password": ""
    }))
    .unwrap();
    assert_eq!(super::canonical_team_db_type(&doris_via_mysql), "doris");

    let nacos_cfg: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id": "nacos-main",
        "name": "Nacos Main",
        "db_type": "nacos",
        "host": "127.0.0.1",
        "port": 8848,
        "username": "nacos",
        "password": ""
    }))
    .unwrap();
    assert_eq!(super::canonical_team_db_type(&nacos_cfg), "nacos");

    let json_stmt = r#"nacos.updatePassword({"username":"alice","newPassword":"S3cr3tNacos!","accessToken":"tok_abc123","secretKey":"sk_live_999"})"#;
    let redacted_json = redact_sensitive_statement(json_stmt);
    assert!(!redacted_json.contains("S3cr3tNacos!"));
    assert!(!redacted_json.contains("tok_abc123"));
    assert!(!redacted_json.contains("sk_live_999"));

    let kv_stmt = "consul.aclApply(acl_token=my-super-token, new_password=HiddenPass99)";
    let redacted_kv = redact_sensitive_statement(kv_stmt);
    assert!(!redacted_kv.contains("my-super-token"));
    assert!(!redacted_kv.contains("HiddenPass99"));
}

#[tokio::test]
async fn audit_facets_and_nacos_mq_core_gates_scope_by_user_and_block_ungranted_members() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = crate::persistence::test_storage::open(&dir.path().join("dbx.db")).await.expect("open test storage");
    let state = Arc::new(crate::connection::AppState::new(storage));
    let runtime = Arc::new(
        TeamRuntime::open(TeamRuntimeConfig {
            iam_db_path: dir.path().join("team.db"),
            audit_db_path: dir.path().join("audit.db"),
            audit_metadata: true,
            session_ttl_secs: 3600,
            session_idle_secs: 1800,
            cluster: None,
            object_store: None,
        })
        .await
        .expect("open team runtime"),
    );
    state.set_team_runtime(runtime.clone());

    let admin = runtime.iam.bootstrap_admin("admin", "AdminPass#2026").expect("bootstrap admin");
    let alice = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "alice".to_string(),
            display_name: Some("Alice".to_string()),
            password: "AlicePass#2026".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: None,
        })
        .expect("create alice");

    let nacos_cfg: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id": "nacos-prod",
        "name": "Prod Nacos",
        "db_type": "nacos",
        "host": "127.0.0.1",
        "port": 18848,
        "username": "nacos",
        "password": ""
    }))
    .unwrap();
    let kafka_cfg: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id": "kafka-legacy",
        "name": "Legacy Kafka",
        "db_type": "mq",
        "external_config": {
            "systemKind": "kafka",
            "adminUrl": ""
        },
        "host": "127.0.0.1",
        "port": 19092,
        "username": "",
        "password": ""
    }))
    .unwrap();
    let qdrant_cfg: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id": "qdrant-search",
        "name": "Search Qdrant",
        "db_type": "qdrant",
        "host": "127.0.0.1",
        "port": 6333,
        "username": "",
        "password": ""
    }))
    .unwrap();

    {
        let mut cfgs = state.configs.write().await;
        cfgs.insert("nacos-prod".to_string(), nacos_cfg.clone());
        cfgs.insert("kafka-legacy".to_string(), kafka_cfg.clone());
        cfgs.insert("qdrant-search".to_string(), qdrant_cfg.clone());
    }

    // Grant Alice ONLY query+export on qdrant-search (NO access to nacos-prod or kafka-legacy)
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "qdrant-search".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: true,
                databases: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: true, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("grant qdrant to alice");

    let alice_principal = Arc::new(Principal {
        user_id: alice.id.clone(),
        username: alice.username.clone(),
        display_name: alice.display_name.clone(),
        role: TeamRole::Member,
        session_id: "alice-sess".to_string(),
        client_ip: Some("10.0.0.2".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });
    let admin_principal = Arc::new(Principal {
        user_id: admin.id.clone(),
        username: admin.username.clone(),
        display_name: admin.display_name.clone(),
        role: TeamRole::Admin,
        session_id: "admin-sess".to_string(),
        client_ip: Some("10.0.0.1".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });

    // 1. Ungranted member Alice calling Nacos & MQ core endpoints is blocked BEFORE network I/O and audited as Denied
    with_principal(alice_principal.clone(), async {
        let nacos_err = crate::admin::nacos::service::nacos_test_connection_core(&state, "nacos-prod", false)
            .await
            .expect_err("ungranted member must be blocked from nacos_test_connection_core");
        assert!(nacos_err.contains("not authorized to access connection"), "unexpected err: {nacos_err}");

        let nacos_op_err = crate::admin::nacos::service::nacos_get_config_core(
            &state,
            "nacos-prod",
            crate::nacos::types::NacosConfigKey {
                namespace: None,
                data_id: "app.yaml".to_string(),
                group: "DEFAULT_GROUP".to_string(),
            },
        )
        .await
        .expect_err("ungranted member must be blocked and audited on nacos_get_config_core");
        assert!(nacos_op_err.contains("Permission denied"), "unexpected err: {nacos_op_err}");

        let mq_err = crate::admin::mq::service::mq_get_tenant_core(&state, "kafka-legacy", "default")
            .await
            .expect_err("ungranted member must be blocked and audited on mq_get_tenant_core");
        assert!(mq_err.contains("Permission denied"), "unexpected err: {mq_err}");

        // Granted operation on qdrant-search with Export perm records category="export"
        let export_ticket = runtime
            .authorize_and_begin_operation(
                "qdrant-search",
                Some(&qdrant_cfg),
                None,
                Some("embeddings"),
                ClassifiedOperation::new(OperationPerm::Export, "QDRANT:EXPORT"),
                "qdrant.exportCollection('embeddings')",
                "vector",
                "user",
                "qdrant",
            )
            .expect("alice export on qdrant allowed");
        runtime.finish_ticket(
            export_ticket,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(100),
                duration_ms_override: Some(8),
            },
        );
    })
    .await;

    // 2. Admin performs an audited user operation + a system_metadata probe on a historical connection
    with_principal(admin_principal, async {
        let etcd_cfg: ConnectionConfig = serde_json::from_value(serde_json::json!({
            "id": "etcd-deleted",
            "name": "Deleted Etcd Cluster",
            "db_type": "etcd",
            "host": "127.0.0.1",
            "port": 2379,
            "username": "",
            "password": ""
        }))
        .unwrap();

        let t1 = runtime
            .authorize_and_begin_operation(
                "etcd-deleted",
                Some(&etcd_cfg),
                None,
                None,
                ClassifiedOperation::new(OperationPerm::Dml, "ETCD:PUT"),
                "etcd.put('/config/feature', ...)",
                "etcd",
                "user",
                "etcd",
            )
            .expect("admin etcd put allowed");
        runtime.finish_ticket(
            t1,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: Some(1),
                returned_rows: None,
                duration_ms_override: Some(3),
            },
        );

        // system_metadata event on zookeeper must NOT pollute query_facets
        let zk_cfg: ConnectionConfig = serde_json::from_value(serde_json::json!({
            "id": "zk-meta-only",
            "name": "ZK Meta Only",
            "db_type": "zookeeper",
            "host": "127.0.0.1",
            "port": 2181,
            "username": "",
            "password": ""
        }))
        .unwrap();
        let t_meta = runtime
            .authorize_and_begin_operation(
                "zk-meta-only",
                Some(&zk_cfg),
                None,
                None,
                ClassifiedOperation::new(OperationPerm::Query, "ZOOKEEPER:CAPABILITIES"),
                "zookeeper.capabilities()",
                "zookeeper",
                "system_metadata",
                "zookeeper",
            )
            .expect("system_metadata allowed");
        runtime.finish_ticket(
            t_meta,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: None,
                duration_ms_override: Some(1),
            },
        );
    })
    .await;

    // 3. Global facets include nacos, kafka, qdrant, and etcd (excluding system_metadata zookeeper)
    let global_facets = runtime.audit.query_facets(None).expect("global facets");
    let global_types: Vec<&str> = global_facets.db_types.iter().map(|f| f.db_type.as_str()).collect();
    assert!(global_types.contains(&"nacos"));
    assert!(global_types.contains(&"kafka"));
    assert!(global_types.contains(&"qdrant"));
    assert!(global_types.contains(&"etcd"));
    assert!(!global_types.contains(&"zookeeper"), "system_metadata must not pollute facets");

    let etcd_conn_facet = global_facets
        .connections
        .iter()
        .find(|c| c.connection_id == "etcd-deleted")
        .expect("historical etcd connection facet");
    assert_eq!(etcd_conn_facet.connection_name, "Deleted Etcd Cluster");
    assert_eq!(etcd_conn_facet.db_type, "etcd");

    // 4. Alice-scoped facets include ONLY Alice's events (nacos, kafka denied attempts + qdrant allowed), NOT admin's etcd-deleted!
    let alice_facets = runtime.audit.query_facets(Some(&alice.id)).expect("alice facets");
    let alice_types: Vec<&str> = alice_facets.db_types.iter().map(|f| f.db_type.as_str()).collect();
    assert!(alice_types.contains(&"qdrant"));
    assert!(!alice_types.contains(&"etcd"), "member facets must never leak other users' connections");

    // 5. Verify Export category filter and hash-chain integrity
    let export_page = runtime
        .audit
        .query_events(&AuditQueryFilter { category: Some("export".to_string()), ..Default::default() })
        .expect("query export category");
    assert_eq!(export_page.total, 1);
    assert_eq!(export_page.items[0].db_type, "qdrant");

    let chain = runtime.audit.verify_hash_chain(None).expect("verify hash chain");
    assert!(chain.valid, "hash chain broken: {}", chain.message);
}

#[tokio::test]
async fn mcp_user_and_group_modes_token_revocation_and_readonly_ceiling_work_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = Arc::new(
        TeamRuntime::open(TeamRuntimeConfig {
            iam_db_path: dir.path().join("team.db"),
            audit_db_path: dir.path().join("audit.db"),
            audit_metadata: false,
            session_ttl_secs: 3600,
            session_idle_secs: 1800,
            cluster: None,
            object_store: None,
        })
        .await
        .expect("open team runtime"),
    );

    let admin = runtime.iam.bootstrap_admin("admin", "AdminPass#2026").expect("bootstrap admin");
    assert_eq!(admin.mcp_mode, TeamMcpMode::Inherit);
    assert_eq!(admin.effective_mcp_mode, TeamMcpMode::Inherit);

    // 1. Auditor cannot hold MCP permission even if passed in input
    let auditor = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "auditor_bob".to_string(),
            display_name: Some("Bob".to_string()),
            password: "AuditorPass#1".to_string(),
            role: TeamRole::Auditor,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: Some(TeamMcpMode::Inherit),
        })
        .expect("create auditor");
    assert_eq!(auditor.mcp_mode, TeamMcpMode::Disabled);
    assert_eq!(auditor.effective_mcp_mode, TeamMcpMode::Disabled);
    assert!(runtime.iam.issue_mcp_token(&auditor.id, Some("cli"), None).is_err());

    // 2. Member starts with Disabled MCP mode -> issuing token fails
    let dev = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "dev_dana".to_string(),
            display_name: Some("Dana".to_string()),
            password: "DanaPassword#1".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: None,
        })
        .expect("create dana");
    assert_eq!(dev.effective_mcp_mode, TeamMcpMode::Disabled);
    assert!(runtime.iam.issue_mcp_token(&dev.id, Some("cursor"), None).is_err());

    // Grant Dana Query + DML on `sandbox` and Query-only on `orders`
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: dev.id.clone(),
                all_databases: false,
                databases: vec!["sandbox".to_string()],
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("grant sandbox");
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: dev.id.clone(),
                all_databases: false,
                databases: vec!["orders".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("grant orders");

    // 3. Put Dana in a group with `ReadOnly` MCP mode -> effective_mcp_mode becomes ReadOnly!
    let mcp_readers_group = runtime
        .iam
        .create_group(SaveTeamGroupInput {
            name: "mcp-readers".to_string(),
            description: "Read-only AI MCP group".to_string(),
            member_user_ids: vec![dev.id.clone()],
            mcp_mode: TeamMcpMode::ReadOnly,
        })
        .expect("create mcp-readers group");
    assert_eq!(runtime.iam.effective_mcp_mode(&dev.id).unwrap(), TeamMcpMode::ReadOnly);

    let issued = runtime.iam.issue_mcp_token(&dev.id, Some("claude-code"), None).expect("issue token");
    assert!(issued.raw_token.starts_with("dbx_mcp_"));
    let (resolved_user, resolved_info) =
        runtime.iam.resolve_mcp_token(&issued.raw_token).expect("resolve").expect("valid token");
    assert_eq!(resolved_user.id, dev.id);
    assert_eq!(resolved_user.effective_mcp_mode, TeamMcpMode::ReadOnly);
    assert_eq!(resolved_info.name, "claude-code");

    let sr_cfg = sample_starrocks_config();

    // Under ReadOnly MCP mode, SELECT on `sandbox` succeeds, while INSERT on `sandbox` is DENIED even though Dana has can_dml=true!
    let dana_ro_mcp = Arc::new(Principal {
        user_id: dev.id.clone(),
        username: dev.username.clone(),
        display_name: dev.display_name.clone(),
        role: TeamRole::Member,
        session_id: format!("mcp:{}", resolved_info.id),
        client_ip: Some("10.0.0.9".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: Some(TeamMcpMode::ReadOnly),
    });
    with_principal(dana_ro_mcp, async {
        let t_ok = runtime
            .authorize_and_begin_sql("sr-prod", Some(&sr_cfg), "sandbox", None, "SELECT 1", "query", "user", None)
            .expect("readonly mcp allows SELECT");
        runtime.finish_ticket(
            t_ok,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(1),
                duration_ms_override: Some(1),
            },
        );
        let dml_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "sandbox",
                None,
                "INSERT INTO items VALUES (1)",
                "query",
                "user",
                None,
            )
            .expect_err("readonly mcp must block DML even on DML-granted DB");
        assert!(dml_err.contains("restricted to read-only"), "unexpected: {dml_err}");
    })
    .await;

    // Even an Admin with ReadOnly MCP mode is blocked from DML/DDL via MCP!
    let admin_ro_mcp = Arc::new(Principal {
        user_id: admin.id.clone(),
        username: admin.username.clone(),
        display_name: admin.display_name.clone(),
        role: TeamRole::Admin,
        session_id: "mcp:admin-tok".to_string(),
        client_ip: None,
        user_agent: None,
        is_system: false,
        mcp_mode: Some(TeamMcpMode::ReadOnly),
    });
    with_principal(admin_ro_mcp, async {
        let admin_ddl_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "sandbox",
                None,
                "DROP TABLE items",
                "query",
                "user",
                None,
            )
            .expect_err("admin readonly mcp must block DDL");
        assert!(admin_ddl_err.contains("restricted to read-only"));
    })
    .await;

    // 4. Upgrade Dana directly to `Inherit` ("跟随用户权限") -> overrides group `ReadOnly`!
    let (updated_dana, _) = runtime
        .iam
        .update_user(
            &dev.id,
            UpdateTeamUserInput {
                display_name: None,
                role: None,
                enabled: None,
                must_change_password: None,
                group_ids: None,
                mcp_mode: Some(TeamMcpMode::Inherit),
            },
        )
        .expect("upgrade dana mcp_mode");
    assert_eq!(updated_dana.effective_mcp_mode, TeamMcpMode::Inherit);

    let dana_inherit_mcp = Arc::new(Principal {
        user_id: dev.id.clone(),
        username: dev.username.clone(),
        display_name: dev.display_name.clone(),
        role: TeamRole::Member,
        session_id: format!("mcp:{}", resolved_info.id),
        client_ip: Some("10.0.0.9".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: Some(TeamMcpMode::Inherit),
    });
    with_principal(dana_inherit_mcp, async {
        // DML on `sandbox` now succeeds; DML on `orders` (query-only DB) and DDL on `sandbox` still fail!
        let t_dml = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "sandbox",
                None,
                "INSERT INTO items VALUES (1)",
                "query",
                "user",
                None,
            )
            .expect("inherit mcp allows granted DML");
        runtime.finish_ticket(
            t_dml,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: Some(1),
                returned_rows: None,
                duration_ms_override: Some(2),
            },
        );
        assert!(runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "orders",
                None,
                "DELETE FROM orders WHERE id = 1",
                "query",
                "user",
                None,
            )
            .is_err());
        assert!(runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "sandbox",
                None,
                "DROP TABLE items",
                "query",
                "user",
                None,
            )
            .is_err());
    })
    .await;

    // 5. Revoke MCP mode on both user and group -> existing token resolves to None immediately!
    runtime
        .iam
        .update_user(
            &dev.id,
            UpdateTeamUserInput {
                display_name: None,
                role: None,
                enabled: None,
                must_change_password: None,
                group_ids: None,
                mcp_mode: Some(TeamMcpMode::Disabled),
            },
        )
        .expect("disable user mcp");
    runtime
        .iam
        .update_group(
            &mcp_readers_group.id,
            SaveTeamGroupInput {
                name: mcp_readers_group.name.clone(),
                description: mcp_readers_group.description.clone(),
                member_user_ids: vec![dev.id.clone()],
                mcp_mode: TeamMcpMode::Disabled,
            },
        )
        .expect("disable group mcp");
    assert!(
        runtime.iam.resolve_mcp_token(&issued.raw_token).expect("resolve").is_none(),
        "token must stop authenticating immediately when MCP permission is revoked"
    );

    // Audit chain remains valid and records `mcp:*` sources
    let events = runtime.audit.query_events(&AuditQueryFilter::default()).expect("audit events");
    assert!(events.items.iter().all(|e| e.source.starts_with("mcp:")));
    assert!(runtime.audit.verify_hash_chain(None).expect("verify").valid);
}

#[test]
fn cluster_config_enforces_explicit_shared_secret_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = super::cluster::ClusterConfig {
        database_url: "postgres://dbx:secret@127.0.0.1:5432/dbx".to_string(),
        max_connections: 8,
        pod_id: "pod-0-a1b2c3d4".to_string(),
        lease_ttl_ms: 30_000,
        require_external_secret_key: true,
    };
    if std::env::var_os("DBX_SECRET_KEY").is_none() && std::env::var_os("DBX_SECRET_KEY_FILE").is_none() {
        let err = cfg
            .validate_secret_key_for_cluster(dir.path())
            .expect_err("cluster mode without DBX_SECRET_KEY must fail fast");
        assert!(err.contains("DBX_SECRET_KEY"));
    }
}

#[tokio::test]
async fn cluster_s3_object_store_uploads_downloads_and_deletes_artifacts() {
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Minimal HTTP/1.1 S3-compatible path-style mock speaking PUT, GET, HEAD, DELETE
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind mock s3");
    let addr = listener.local_addr().expect("addr");
    let objects: Arc<tokio::sync::Mutex<HashMap<String, Vec<u8>>>> = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let objects_srv = objects.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let store = objects_srv.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(8192);
                let mut chunk = [0u8; 4096];
                let header_end;
                loop {
                    let n = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let mut lines = head_str.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("/");
                let mut content_len = 0usize;
                let mut has_sigv4 = false;
                for line in lines {
                    let lower = line.to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                    if lower.starts_with("authorization:") && line.contains("AWS4-HMAC-SHA256") {
                        has_sigv4 = true;
                    }
                }
                if !has_sigv4 {
                    let _ = socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                    return;
                }
                while buf.len() < header_end + content_len {
                    let n = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = buf[header_end..header_end + content_len].to_vec();

                let resp = match method {
                    "HEAD" => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "PUT" => {
                        store.lock().await.insert(path.to_string(), body);
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    }
                    "GET" => match store.lock().await.get(path).cloned() {
                        Some(data) => {
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&data);
                            out
                        }
                        None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    },
                    "DELETE" => {
                        store.lock().await.remove(path);
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    }
                    _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                };
                let _ = socket.write_all(&resp).await;
            });
        }
    });

    let store = super::object_store::ClusterObjectStore::new(super::object_store::ClusterS3Settings {
        endpoint: Some(format!("http://{addr}")),
        region: "us-east-1".to_string(),
        bucket: "dbx-team".to_string(),
        access_key_id: "minioadmin".to_string(),
        secret_access_key: "minioadmin-secret".to_string(),
        key_prefix: "cluster-a".to_string(),
        force_path_style: true,
    })
    .expect("build object store");

    store.check_health().await.expect("S3 HEAD bucket check");

    let dir = tempfile::tempdir().expect("tempdir");
    let src_file = dir.path().join("export.sql");
    std::fs::write(&src_file, b"SELECT 'ha-s3-artifact';\n").expect("write local export");

    let full_key = store
        .upload_file("exports/exp-1/export.sql", &src_file, Some("application/sql"))
        .await
        .expect("upload export file");
    assert_eq!(full_key, "cluster-a/exports/exp-1/export.sql");

    let dst_file = dir.path().join("downloaded/export.sql");
    assert!(store.download_to_file(&full_key, &dst_file).await.expect("download to peer pod"));
    assert_eq!(std::fs::read(&dst_file).expect("read downloaded"), b"SELECT 'ha-s3-artifact';\n");

    store.delete_raw_key(&full_key).await.expect("delete artifact");
    assert_eq!(store.get_raw_key_bytes(&full_key).await.expect("get after delete"), None);

    srv.abort();
}

#[tokio::test]
async fn temporary_expiring_grants_enforce_instant_cutoff_union_algebra_and_cleanup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = super::iam::TeamIamStore::open(&dir.path().join("team.db")).await.expect("open iam store");
    store.bootstrap_admin("admin", "AdminPass#2026").expect("bootstrap admin");

    let alice = store
        .create_user(CreateTeamUserInput {
            username: "alice".to_string(),
            display_name: Some("Alice".to_string()),
            password: "AlicePassword#1".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: None,
        })
        .expect("create alice");

    let oncall_group = store
        .create_group(SaveTeamGroupInput {
            name: "oncall".to_string(),
            description: "On-call responders".to_string(),
            member_user_ids: vec![alice.id.clone()],
            mcp_mode: TeamMcpMode::Disabled,
        })
        .expect("create oncall group");

    let now = super::cluster::now_unix_secs();

    // 1. Past or non-future expiration timestamp must be rejected
    let past_err = store
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["orders".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                expires_at: Some(now - 10),
            },
            "admin",
        )
        .expect_err("past expires_at must be rejected");
    assert!(past_err.contains("future"), "unexpected error: {past_err}");

    // 2. Permanent read-only (`query`) + temporary 2h `dml` boost on the SAME database `orders` coexist cleanly
    let perm_orders = store
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["orders".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                expires_at: None,
            },
            "admin",
        )
        .expect("grant permanent query on orders");
    assert_eq!(perm_orders.expires_at, None);

    let temp_dml_orders = store
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["orders".to_string()],
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                expires_at: Some(now + 7200),
            },
            "admin",
        )
        .expect("grant temporary 2h dml on orders");
    assert_ne!(perm_orders.id, temp_dml_orders.id);
    assert_eq!(temp_dml_orders.expires_at, Some(now + 7200));

    // 3. Temporary 1h user grant + temporary 4h group grant on `audit_tmp` on a second connection `pg-logs`
    store
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "pg-logs".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["audit_tmp".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                expires_at: Some(now + 3600),
            },
            "admin",
        )
        .expect("1h user grant on pg-logs");
    store
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "pg-logs".to_string(),
                subject_type: GrantSubjectType::Group,
                subject_id: oncall_group.id.clone(),
                all_databases: false,
                databases: vec!["audit_tmp".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                expires_at: Some(now + 14400),
            },
            "admin",
        )
        .expect("4h group grant on pg-logs");

    // At `now + 100`: `sr-prod.orders` allows both Query and DML (`earliest_expires_at = now + 7200`);
    // `pg-logs.audit_tmp` union of 1h + 4h stays valid until `now + 14400`!
    let sr_before = store.effective_access_at(&alice.id, TeamRole::Member, "sr-prod", now + 100).unwrap();
    assert!(sr_before.allows_operation(Some("orders"), OperationPerm::Query));
    assert!(sr_before.allows_operation(Some("orders"), OperationPerm::Dml));
    assert_eq!(sr_before.earliest_expires_at, Some(now + 7200));

    let pg_before = store.effective_access_at(&alice.id, TeamRole::Member, "pg-logs", now + 100).unwrap();
    assert!(pg_before.allows_operation(Some("audit_tmp"), OperationPerm::Query));
    assert_eq!(pg_before.earliest_expires_at, Some(now + 14400));

    // At `now + 7200`: temporary DML on `sr-prod.orders` expires -> DML immediately denied, permanent Query remains!
    let sr_after_2h = store.effective_access_at(&alice.id, TeamRole::Member, "sr-prod", now + 7200).unwrap();
    assert!(sr_after_2h.allows_operation(Some("orders"), OperationPerm::Query));
    assert!(!sr_after_2h.allows_operation(Some("orders"), OperationPerm::Dml));
    assert_eq!(sr_after_2h.earliest_expires_at, None);

    // At `now + 14400`: 4h group grant on `pg-logs` also expires -> `pg-logs` disappears from `effective_access_map_at`!
    let pg_after_4h = store.effective_access_at(&alice.id, TeamRole::Member, "pg-logs", now + 14400).unwrap();
    assert!(!pg_after_4h.allowed);
    let map_after_4h = store.effective_access_map_at(&alice.id, TeamRole::Member, now + 14400).unwrap();
    assert!(!map_after_4h.contains_key("pg-logs"));
    assert!(map_after_4h.contains_key("sr-prod"));

    // Cleanup at `now + 7200` deletes expired 1h and 2h grants (2 rows), preserving 4h and permanent grants (2 rows)
    assert_eq!(store.list_grants(None).unwrap().len(), 4);
    let removed = store.delete_expired_grants_at(now + 7200).unwrap();
    assert_eq!(removed, 2);
    assert_eq!(store.list_grants(None).unwrap().len(), 2);
}

#[tokio::test]
async fn legacy_sqlite_databases_upgrade_cleanly_with_deferred_indexes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("dbx.db");

    // Seed a pre-v0.6.84-team.5 `dbx.db` where `task_runs`, `ai_conversations`,
    // `saved_sql_folders`, and `saved_sql_files` already exist WITHOUT the newly
    // added `actor_user_id`, `actor_username`, `owner_user_id`, or `pinned` columns.
    {
        let raw = rusqlite::Connection::open(&db_path).expect("seed legacy dbx.db");
        raw.execute_batch(
            "CREATE TABLE task_runs (
                run_id TEXT PRIMARY KEY NOT NULL,
                task_type TEXT NOT NULL,
                lifecycle_owner TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                owner_instance_id TEXT NOT NULL,
                error_code TEXT,
                safe_error_summary TEXT,
                history_complete INTEGER NOT NULL DEFAULT 0,
                source_connection_id TEXT NOT NULL,
                source_database_type TEXT NOT NULL,
                source_database TEXT NOT NULL,
                source_schema TEXT NOT NULL,
                source_catalog TEXT,
                target_connection_id TEXT NOT NULL,
                target_database_type TEXT NOT NULL,
                target_database TEXT NOT NULL,
                target_schema TEXT NOT NULL,
                target_catalog TEXT
            );
            INSERT INTO task_runs (
                run_id, task_type, lifecycle_owner, status, created_at, started_at,
                owner_instance_id, history_complete,
                source_connection_id, source_database_type, source_database, source_schema,
                target_connection_id, target_database_type, target_database, target_schema
            ) VALUES (
                'run-legacy-1', 'transfer', 'app', 'succeeded', '2026-12-21T00:00:00Z', '2026-12-21T00:00:00Z',
                'inst-1', 1,
                'conn-a', 'mysql', 'app', '',
                'conn-b', 'postgres', 'analytics', 'public'
            );

            CREATE TABLE ai_conversations (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                connection_name TEXT NOT NULL DEFAULT '',
                database TEXT NOT NULL DEFAULT '',
                messages_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO ai_conversations (id, title, connection_name, database, messages_json, created_at, updated_at)
            VALUES ('conv-legacy-1', 'Legacy Chat', 'Prod StarRocks', 'analytics', '[]', '2026-12-21T00:00:00Z', '2026-12-21T00:00:00Z');

            CREATE TABLE saved_sql_folders (
                id TEXT PRIMARY KEY,
                connection_id TEXT NOT NULL,
                name TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO saved_sql_folders (id, connection_id, name, created_at, updated_at)
            VALUES ('folder-legacy-1', 'sr-prod', 'Reports', '2026-12-21T00:00:00Z', '2026-12-21T00:00:00Z');

            CREATE TABLE saved_sql_files (
                id TEXT PRIMARY KEY,
                connection_id TEXT NOT NULL,
                folder_id TEXT,
                name TEXT NOT NULL DEFAULT '',
                database_name TEXT NOT NULL DEFAULT '',
                schema_name TEXT,
                sql_text TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO saved_sql_files (id, connection_id, folder_id, name, database_name, sql_text, created_at, updated_at)
            VALUES ('sql-legacy-1', 'sr-prod', 'folder-legacy-1', 'Daily KPI', 'analytics', 'SELECT 1;', '2026-12-21T00:00:00Z', '2026-12-21T00:00:00Z');",
        )
        .expect("create legacy tables");
    }

    let storage = crate::persistence::test_storage::open(&db_path)
        .await
        .expect("opening legacy pre-team.5 dbx.db must migrate columns before creating new indexes");

    storage
        .with_raw_sqlite_connection(|conn| {
            let (actor_id, actor_name): (String, String) = conn
                .query_row(
                    "SELECT actor_user_id, actor_username FROM task_runs WHERE run_id = 'run-legacy-1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(|e| e.to_string())?;
            assert_eq!(actor_id, "");
            assert_eq!(actor_name, "");

            let (conv_owner, conv_pinned): (String, i64) = conn
                .query_row("SELECT owner_user_id, pinned FROM ai_conversations WHERE id = 'conv-legacy-1'", [], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .map_err(|e| e.to_string())?;
            assert_eq!(conv_owner, "");
            assert_eq!(conv_pinned, 0);

            let folder_owner: String = conn
                .query_row("SELECT owner_user_id FROM saved_sql_folders WHERE id = 'folder-legacy-1'", [], |row| {
                    row.get(0)
                })
                .map_err(|e| e.to_string())?;
            assert_eq!(folder_owner, "");

            let file_owner: String = conn
                .query_row("SELECT owner_user_id FROM saved_sql_files WHERE id = 'sql-legacy-1'", [], |row| row.get(0))
                .map_err(|e| e.to_string())?;
            assert_eq!(file_owner, "");

            for idx_name in [
                "idx_task_runs_actor_created",
                "idx_ai_conversations_owner_updated",
                "idx_saved_sql_default_owner_scope",
                "idx_saved_sql_folders_owner",
                "idx_saved_sql_files_owner",
            ] {
                let present: i64 = conn
                    .query_row(
                        "SELECT COUNT(1) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                        [idx_name],
                        |row| row.get(0),
                    )
                    .map_err(|e| e.to_string())?;
                assert_eq!(present, 1, "expected migrated index {idx_name} to exist");
            }
            Ok(())
        })
        .expect("verify upgraded dbx.db schema and preserved rows");
}
