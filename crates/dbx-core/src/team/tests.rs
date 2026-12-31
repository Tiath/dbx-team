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
    CreateTeamUserInput, GrantSubjectType, MaskingAlgorithm, SaveConnectionGrantInput, SaveDataMaskingRuleInput,
    SaveTeamGroupInput, UpdateTeamUserInput,
};
use super::principal::{
    with_ai_masking_channel_active, with_principal, OperationPerm, PermSet, Principal, SensitivityLevel, TeamMcpMode,
    TeamRole,
};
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
        // The same tab pool can be used for different databases (#15).
        let storage = crate::persistence::test_storage::open(&dir.path().join("dbx.db")).await.unwrap();
        let state = crate::connection::AppState::new(storage);
        state.set_team_runtime(runtime.clone());
        let key = "sr-prod:session:tab1";
        use crate::query::check_read_only_for_database;
        check_read_only_for_database(&state, key, Some("analytics"), &["SELECT 1", "SELECT 2"]).await.unwrap();
        assert!(check_read_only_for_database(&state, key, None, &["SELECT 1"]).await.is_err());
        let denied = check_read_only_for_database(&state, key, Some("private"), &["SELECT 1"]).await.unwrap_err();
        assert!(denied.contains("database 'private'"), "{denied}");
        let denied = check_read_only_for_database(&state, key, Some("analytics"), &["SELECT 1", "DELETE FROM events"])
            .await
            .unwrap_err();
        assert!(denied.contains("permission is required"), "{denied}");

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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: true, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: true, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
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

#[tokio::test]
async fn dynamic_masking_jit_clearance_ai_mcp_ceiling_laundering_export_and_audit_chain_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.db");
    let runtime = Arc::new(
        TeamRuntime::open(TeamRuntimeConfig {
            iam_db_path: dir.path().join("team.db"),
            audit_db_path: audit_path.clone(),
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
    let alice = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "alice".to_string(),
            display_name: Some("Alice".to_string()),
            password: "AlicePassword#1".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: Some(TeamMcpMode::ReadOnly),
        })
        .expect("create alice");

    // Configure L2 (HMAC), L3 (Partial), and L4 (Redact) masking rules on `sr-prod.analytics.users`
    runtime
        .iam
        .upsert_masking_rule(
            SaveDataMaskingRuleInput {
                id: None,
                name: "User Code HMAC".to_string(),
                connection_id: "sr-prod".to_string(),
                database_pattern: "analytics".to_string(),
                schema_pattern: "*".to_string(),
                table_pattern: "users".to_string(),
                column_patterns: vec!["user_code".to_string()],
                target_user_ids: Vec::new(),
                sensitivity_level: SensitivityLevel::L2,
                algorithm: MaskingAlgorithm::Hmac,
                enabled: true,
            },
            "admin",
        )
        .expect("rule L2");
    runtime
        .iam
        .upsert_masking_rule(
            SaveDataMaskingRuleInput {
                id: None,
                name: "Phone Partial".to_string(),
                connection_id: "sr-prod".to_string(),
                database_pattern: "analytics".to_string(),
                schema_pattern: "*".to_string(),
                table_pattern: "users".to_string(),
                column_patterns: vec!["phone".to_string()],
                target_user_ids: Vec::new(),
                sensitivity_level: SensitivityLevel::L3,
                algorithm: MaskingAlgorithm::Partial,
                enabled: true,
            },
            "admin",
        )
        .expect("rule L3");
    runtime
        .iam
        .upsert_masking_rule(
            SaveDataMaskingRuleInput {
                id: None,
                name: "ID Card Redact".to_string(),
                connection_id: "sr-prod".to_string(),
                database_pattern: "analytics".to_string(),
                schema_pattern: "*".to_string(),
                table_pattern: "users".to_string(),
                column_patterns: vec!["id_card".to_string()],
                target_user_ids: Vec::new(),
                sensitivity_level: SensitivityLevel::L4,
                algorithm: MaskingAlgorithm::Redact,
                enabled: true,
            },
            "admin",
        )
        .expect("rule L4");
    runtime.reload_masking_engine().expect("reload masking engine");

    let now = super::cluster::now_unix_secs();

    // Permanent L1 query+dml+ddl+export grant + temporary 1h JIT L3 plaintext clearance boost
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["analytics".to_string()],
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: true, can_ddl: true, can_export: true, can_admin: false },
                clearance_level: SensitivityLevel::L1,
                expires_at: None,
            },
            "admin",
        )
        .expect("permanent L1 grant");
    let jit_grant = runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["analytics".to_string()],
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L3,
                expires_at: Some(now + 3600),
            },
            "admin",
        )
        .expect("temporary L3 JIT grant");

    // 1. Zero-lag JIT expiration check: L3 before `now + 3600`, instant fallback to L1 at `now + 3600`!
    assert_eq!(
        runtime.iam.effective_grant_clearance_at(&alice.id, "sr-prod", Some("analytics"), now + 10).unwrap(),
        SensitivityLevel::L3
    );
    assert_eq!(
        runtime.iam.effective_grant_clearance_at(&alice.id, "sr-prod", Some("analytics"), now + 3600).unwrap(),
        SensitivityLevel::L1
    );

    let alice_ui = Arc::new(Principal {
        user_id: alice.id.clone(),
        username: alice.username.clone(),
        display_name: alice.display_name.clone(),
        role: TeamRole::Member,
        session_id: "alice-ui".to_string(),
        client_ip: Some("10.0.0.12".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });
    let alice_mcp = Arc::new(Principal {
        user_id: alice.id.clone(),
        username: alice.username.clone(),
        display_name: alice.display_name.clone(),
        role: TeamRole::Member,
        session_id: "mcp:tok-1".to_string(),
        client_ip: Some("10.0.0.12".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: Some(TeamMcpMode::ReadOnly),
    });

    // 2. MCP and built-in AI channels BOTH cap effective clearance to L1 even while Alice holds active L3 JIT!
    assert_eq!(runtime.effective_clearance_for(&alice_ui, "sr-prod", Some("analytics")).unwrap(), SensitivityLevel::L3);
    assert_eq!(
        runtime.effective_clearance_for(&alice_mcp, "sr-prod", Some("analytics")).unwrap(),
        SensitivityLevel::L1
    );
    let ai_clearance = with_ai_masking_channel_active(async {
        runtime.effective_clearance_for(&alice_ui, "sr-prod", Some("analytics")).unwrap()
    })
    .await;
    assert_eq!(ai_clearance, SensitivityLevel::L1);

    let sr_cfg = sample_starrocks_config();

    with_principal(alice_ui.clone(), async {
        // 3. With L3 clearance:
        //    - `phone` (L3) & `user_code` (L2) are allowed in WHERE predicates and returned as plaintext;
        //    - `id_card` (L4) is STILL protected -> WHERE on `id_card` is blocked, CTAS/INSERT..SELECT on `users` is blocked,
        //      and full native `EXPORT:DATABASE` on `analytics` is blocked Fail-Closed!
        let blind_l4_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT phone FROM users WHERE id_card LIKE '110%'",
                "editor",
                "user",
                None,
            )
            .expect_err("L3 user must not filter on L4 id_card");
        assert!(blind_l4_err.contains("L4"), "unexpected: {blind_l4_err}");

        let laundering_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "CREATE TABLE shadow_users AS SELECT * FROM users",
                "editor",
                "user",
                None,
            )
            .expect_err("CTAS from table containing L4 column must be blocked for L3 user");
        assert!(laundering_err.contains("Data masking protection"), "unexpected: {laundering_err}");

        let dump_err = runtime
            .authorize_and_record_export(
                "sr-prod",
                Some(&sr_cfg),
                Some("analytics"),
                "EXPORT:DATABASE",
                "Full DB SQL export",
            )
            .expect_err("native database dump must fail-closed when L4 rules exceed L3 clearance");
        assert!(dump_err.contains("L4"), "unexpected: {dump_err}");

        // Normal SELECT succeeds; post-processing leaves L2/L3 plaintext, masks L4 to [REDACTED], and stamps audit tag!
        let ticket = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT user_code, phone, id_card FROM users WHERE phone = '13800138000'",
                "editor",
                "user",
                Some("exec-mask-1"),
            )
            .expect("L3 user can filter on L3 phone and SELECT from users");
        let engine = runtime.masking_engine();
        let plan = engine
            .analyze_and_plan_sql(
                "sr-prod",
                "analytics",
                None,
                DatabaseType::StarRocks,
                "SELECT user_code, phone, id_card FROM users WHERE phone = '13800138000'",
                classify_sql("SELECT user_code, phone, id_card FROM users", DatabaseType::StarRocks),
                "user",
                |_| SensitivityLevel::L3,
            )
            .expect("plan sql");
        let mut qr = dbx_types::types::QueryResult {
            raw_key_cells: Vec::new(),
            raw_blob_cells: None,
            columns: vec!["user_code".into(), "phone".into(), "id_card".into()],
            column_types: Vec::new(),
            deferred_large_value_cells: Vec::new(),
            column_sortables: Vec::new(),
            spatial_columns: Vec::new(),
            spatial_values: Vec::new(),
            rows: vec![vec![
                serde_json::json!("U-1001"),
                serde_json::json!("13800138000"),
                serde_json::json!("110101199001011234"),
            ]],
            affected_rows: 0,
            execution_time_ms: 4,
            server_execute_time_us: None,
            query_timings_ms: None,
            truncated: false,
            session_id: None,
            has_more: false,
            elasticsearch_raw_body: None,
            messages: Vec::new(),
        };
        let (summary, _) = plan.apply_to_query_result("analytics", &mut qr);
        assert_eq!(qr.rows[0][0], serde_json::json!("U-1001"));
        assert_eq!(qr.rows[0][1], serde_json::json!("13800138000"));
        assert_eq!(qr.rows[0][2], serde_json::json!("[REDACTED]"));
        assert_eq!(qr.masked_columns().len(), 1);
        assert_eq!(qr.masked_columns()[0].name, "id_card");

        let tag = summary.to_audit_tag().expect("audit tag present");
        assert_eq!(tag, "plaintext:2:L3,masked:1:L4");
        if let Some(ref t) = ticket {
            t.set_masking_tag(tag);
        }
        runtime.finish_ticket(
            ticket,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(1),
                duration_ms_override: Some(4),
            },
        );
    })
    .await;

    // Revoke JIT L3 grant -> immediate drop to L1 -> `WHERE phone = ...` is immediately blocked!
    runtime.iam.delete_grant(&jit_grant.id).expect("delete jit grant");
    with_principal(alice_ui, async {
        let after_revoke_err = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT phone FROM users WHERE phone = '13800138000'",
                "editor",
                "user",
                None,
            )
            .expect_err("revoking JIT L3 must immediately block WHERE on L3 phone");
        assert!(after_revoke_err.contains("L3"));
    })
    .await;

    // 4. Verify audit filters (`plaintext` & `masked`) and cryptographic SHA-256 hash-chain sealing of `masking_tag`!
    let pt_events = runtime
        .audit
        .query_events(&AuditQueryFilter { masking_mode: Some("plaintext".to_string()), ..Default::default() })
        .expect("query plaintext audit events");
    assert_eq!(pt_events.total, 1);
    assert_eq!(pt_events.items[0].masking_tag.as_deref(), Some("plaintext:2:L3,masked:1:L4"));

    let masked_events = runtime
        .audit
        .query_events(&AuditQueryFilter { masking_mode: Some("masked".to_string()), ..Default::default() })
        .expect("query masked audit events");
    assert_eq!(masked_events.total, 1);

    let chain_ok = runtime.audit.verify_hash_chain(None).expect("verify intact hash chain");
    assert!(chain_ok.valid, "intact hash chain must pass: {}", chain_ok.message);

    // Tamper `masking_tag` directly on disk -> `verify_hash_chain` MUST detect tampering!
    {
        let raw = rusqlite::Connection::open(&audit_path).expect("open raw audit.db");
        raw.execute("UPDATE audit_events SET masking_tag = 'masked:3:L4' WHERE masking_tag LIKE 'plaintext:%'", [])
            .expect("tamper masking_tag");
    }
    let chain_tampered = runtime.audit.verify_hash_chain(None).expect("verify tampered hash chain");
    assert!(!chain_tampered.valid, "tampering masking_tag must break SHA-256 audit hash chain!");
}

#[tokio::test]
async fn legacy_team_and_audit_databases_upgrade_preserving_users_grants_inflight_and_hash_chain() {
    let dir = tempfile::tempdir().expect("tempdir");
    let iam_path = dir.path().join("team.db");
    let audit_path = dir.path().join("audit.db");
    let now = super::cluster::now_unix_secs();

    // 1. Seed a pre-masking v0.6.84-team.5.2 `team.db` (NO `clearance_level` column, NO `team_masking_rules` / `team_kv_settings`)
    {
        let conn = rusqlite::Connection::open(&iam_path).expect("seed pre-masking team.db");
        let pwd_hash = super::iam::hash_password("AdminPass#2026").expect("hash");
        conn.execute_batch(
            "CREATE TABLE team_users (
                 id TEXT PRIMARY KEY,
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                 display_name TEXT NOT NULL,
                 password_hash TEXT NOT NULL,
                 role TEXT NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 must_change_password INTEGER NOT NULL DEFAULT 0,
                 mcp_mode TEXT NOT NULL DEFAULT 'disabled',
                 failed_attempts INTEGER NOT NULL DEFAULT 0,
                 locked_until INTEGER,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE team_groups (
                 id TEXT PRIMARY KEY,
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                 description TEXT NOT NULL DEFAULT '',
                 mcp_mode TEXT NOT NULL DEFAULT 'disabled',
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE team_group_members (
                 group_id TEXT NOT NULL REFERENCES team_groups(id) ON DELETE CASCADE,
                 user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                 added_at INTEGER NOT NULL,
                 PRIMARY KEY (group_id, user_id)
             );
             CREATE TABLE team_connection_grants (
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
                 expires_at INTEGER,
                 created_by TEXT NOT NULL DEFAULT '',
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE team_sessions (
                 token_hash TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL UNIQUE,
                 user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                 client_ip TEXT,
                 user_agent TEXT,
                 created_at INTEGER NOT NULL,
                 last_seen_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE team_mcp_tokens (
                 id TEXT PRIMARY KEY,
                 token_hash TEXT NOT NULL UNIQUE,
                 token_prefix TEXT NOT NULL,
                 user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                 name TEXT NOT NULL DEFAULT 'Default',
                 created_at INTEGER NOT NULL,
                 last_used_at INTEGER,
                 expires_at INTEGER
             );",
        )
        .expect("create legacy team.db tables");
        conn.execute(
            "INSERT INTO team_users (id, tenant_id, username, display_name, password_hash, role, enabled, must_change_password, mcp_mode, created_at, updated_at)
             VALUES ('u-admin', 'default', 'admin', 'Admin', ?1, 'admin', 1, 0, 'inherit', ?2, ?2),
                    ('u-alice', 'default', 'alice', 'Alice', ?1, 'member', 1, 0, 'read_only', ?2, ?2)",
            rusqlite::params![pwd_hash, now - 1000],
        )
        .expect("insert legacy users");
        conn.execute(
            "INSERT INTO team_connection_grants (
                 id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                 can_query, can_dml, can_ddl, can_export, can_admin, expires_at, created_by, created_at, updated_at
             ) VALUES (
                 'g-legacy-perm', 'default', 'sr-prod', 'user', 'u-alice', '[\"analytics\"]',
                 1, 0, 0, 1, 0, NULL, 'admin', ?1, ?1
             ), (
                 'g-legacy-temp', 'default', 'sr-prod', 'user', 'u-alice', '[\"sandbox\"]',
                 1, 1, 0, 0, 0, ?2, 'admin', ?1, ?1
             )",
            rusqlite::params![now - 500, now + 7200],
        )
        .expect("insert legacy grants");
    }

    // 2. Seed a pre-masking v0.6.84-team.5.2 `audit.db` (NO `masking_tag` column, with 2 historical chained events + 1 inflight row)
    {
        let conn = rusqlite::Connection::open(&audit_path).expect("seed pre-masking audit.db");
        conn.execute_batch(
            "CREATE TABLE audit_inflight (
                 ticket_id TEXT PRIMARY KEY,
                 ts_start_ms INTEGER NOT NULL,
                 user_id TEXT NOT NULL,
                 username TEXT NOT NULL,
                 role TEXT NOT NULL,
                 session_id TEXT NOT NULL,
                 client_ip TEXT,
                 category TEXT NOT NULL,
                 source TEXT NOT NULL,
                 origin TEXT NOT NULL,
                 connection_id TEXT NOT NULL,
                 connection_name TEXT NOT NULL,
                 db_type TEXT NOT NULL,
                 db_host TEXT NOT NULL,
                 database_name TEXT NOT NULL,
                 schema_name TEXT NOT NULL,
                 operation_perm TEXT NOT NULL,
                 statement_type TEXT NOT NULL,
                 statement_text TEXT NOT NULL,
                 statement_truncated INTEGER NOT NULL DEFAULT 0,
                 statement_hash TEXT NOT NULL,
                 execution_id TEXT
             );
             CREATE TABLE audit_events (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 event_id TEXT NOT NULL UNIQUE,
                 prev_hash TEXT NOT NULL,
                 event_hash TEXT NOT NULL,
                 ts_start_ms INTEGER NOT NULL,
                 ts_end_ms INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 user_id TEXT NOT NULL,
                 username TEXT NOT NULL,
                 role TEXT NOT NULL,
                 session_id TEXT NOT NULL,
                 client_ip TEXT,
                 category TEXT NOT NULL,
                 source TEXT NOT NULL,
                 origin TEXT NOT NULL,
                 connection_id TEXT NOT NULL,
                 connection_name TEXT NOT NULL,
                 db_type TEXT NOT NULL,
                 db_host TEXT NOT NULL,
                 database_name TEXT NOT NULL,
                 schema_name TEXT NOT NULL,
                 operation_perm TEXT NOT NULL,
                 statement_type TEXT NOT NULL,
                 statement_text TEXT NOT NULL,
                 statement_truncated INTEGER NOT NULL DEFAULT 0,
                 statement_hash TEXT NOT NULL,
                 decision TEXT NOT NULL,
                 deny_reason TEXT,
                 status TEXT NOT NULL,
                 error_message TEXT,
                 affected_rows INTEGER,
                 returned_rows INTEGER,
                 execution_id TEXT
             );",
        )
        .expect("create legacy audit.db tables");

        // Compute legacy 14-field event hashes (exact pre-masking format)
        let genesis = super::audit::GENESIS_HASH;
        let h1 = super::audit::compute_event_hash(
            genesis,
            "ev-legacy-1",
            1_700_000_000_000,
            1_700_000_000_005,
            "u-admin",
            "admin",
            "auth",
            "",
            "",
            "",
            "query",
            "stmt_hash_1",
            "allowed",
            "ok",
            "",
        );
        let h2 = super::audit::compute_event_hash(
            &h1,
            "ev-legacy-2",
            1_700_000_001_000,
            1_700_000_001_012,
            "u-alice",
            "alice",
            "execution",
            "sr-prod",
            "starrocks",
            "analytics",
            "query",
            "stmt_hash_2",
            "allowed",
            "ok",
            "",
        );
        conn.execute(
            "INSERT INTO audit_events (
                 event_id, prev_hash, event_hash, ts_start_ms, ts_end_ms, duration_ms,
                 user_id, username, role, session_id, client_ip, category, source, origin,
                 connection_id, connection_name, db_type, db_host, database_name, schema_name,
                 operation_perm, statement_type, statement_text, statement_truncated, statement_hash,
                 decision, deny_reason, status, error_message, affected_rows, returned_rows, execution_id
             ) VALUES
             ('ev-legacy-1', ?1, ?2, 1700000000000, 1700000000005, 5, 'u-admin', 'admin', 'admin', 's1', '10.0.0.1',
              'auth', 'auth', 'user', '', '', '', '', '', '', 'query', 'AUTH:LOGIN', 'User signed in', 0, 'stmt_hash_1',
              'allowed', NULL, 'ok', NULL, NULL, NULL, NULL),
             ('ev-legacy-2', ?2, ?3, 1700000001000, 1700000001012, 12, 'u-alice', 'alice', 'member', 's2', '10.0.0.2',
              'execution', 'editor', 'user', 'sr-prod', 'Prod StarRocks', 'starrocks', '10.0.0.10:9030', 'analytics', '',
              'query', 'SELECT', 'SELECT count(*) FROM events', 0, 'stmt_hash_2',
              'allowed', NULL, 'ok', NULL, NULL, 1, 'exec-legacy-2')",
            rusqlite::params![genesis, h1, h2],
        )
        .expect("insert legacy audit events");

        // Also seed an interrupted pre-upgrade `audit_inflight` ticket to verify crash-recovery during upgrade!
        conn.execute(
            "INSERT INTO audit_inflight (
                 ticket_id, ts_start_ms, user_id, username, role, session_id, client_ip,
                 category, source, origin, connection_id, connection_name, db_type, db_host,
                 database_name, schema_name, operation_perm, statement_type,
                 statement_text, statement_truncated, statement_hash, execution_id
             ) VALUES (
                 'inflight-legacy-3', 1700000002000, 'u-alice', 'alice', 'member', 's2', '10.0.0.2',
                 'execution', 'editor', 'user', 'sr-prod', 'Prod StarRocks', 'starrocks', '10.0.0.10:9030',
                 'analytics', '', 'query', 'SELECT', 'SELECT 1', 0, 'stmt_hash_3', 'exec-legacy-3'
             )",
            [],
        )
        .expect("insert legacy inflight ticket");
    }

    // 3. Upgrade: open full `TeamRuntime` on top of the legacy `team.db` and `audit.db`!
    let runtime = Arc::new(
        TeamRuntime::open(TeamRuntimeConfig {
            iam_db_path: iam_path,
            audit_db_path: audit_path,
            audit_metadata: false,
            session_ttl_secs: 3600,
            session_idle_secs: 1800,
            cluster: None,
            object_store: None,
        })
        .await
        .expect("TeamRuntime must upgrade legacy team.db and audit.db seamlessly"),
    );

    // Verify existing grants survived intact and received default `L1` clearance
    let migrated_grants = runtime.iam.list_grants(Some("sr-prod")).expect("list migrated grants");
    assert_eq!(migrated_grants.len(), 2);
    assert!(migrated_grants.iter().all(|g| g.clearance_level == SensitivityLevel::L1));
    let eff = runtime.iam.effective_access("u-alice", TeamRole::Member, "sr-prod").expect("effective access");
    assert!(eff.allows_operation(Some("analytics"), OperationPerm::Export));
    assert!(eff.allows_operation(Some("sandbox"), OperationPerm::Dml));
    assert_eq!(eff.clearance_for_database(Some("analytics")), SensitivityLevel::L1);

    // Verify historical SHA-256 hash chain + recovered inflight row (3 events total) verify 100% valid!
    let verify_before_new = runtime.audit.verify_hash_chain(None).expect("verify migrated chain");
    assert!(verify_before_new.valid, "legacy hash chain broken after upgrade: {}", verify_before_new.message);
    assert_eq!(verify_before_new.checked_count, 3);

    // 4. Add a post-upgrade masking rule and record a new masked execution event -> mixed chain stays 100% valid!
    runtime
        .iam
        .upsert_masking_rule(
            SaveDataMaskingRuleInput {
                id: None,
                name: "Global Phone".to_string(),
                connection_id: "*".to_string(),
                database_pattern: "*".to_string(),
                schema_pattern: "*".to_string(),
                table_pattern: "*".to_string(),
                column_patterns: vec!["phone".to_string()],
                target_user_ids: Vec::new(),
                sensitivity_level: SensitivityLevel::L3,
                algorithm: MaskingAlgorithm::Partial,
                enabled: true,
            },
            "admin",
        )
        .expect("upsert post-upgrade rule");
    runtime.reload_masking_engine().expect("reload engine");

    let alice_principal = Arc::new(Principal {
        user_id: "u-alice".to_string(),
        username: "alice".to_string(),
        display_name: "Alice".to_string(),
        role: TeamRole::Member,
        session_id: "s-post-upgrade".to_string(),
        client_ip: Some("10.0.0.2".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });
    let sr_cfg = sample_starrocks_config();
    with_principal(alice_principal, async {
        let ticket = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT phone FROM users",
                "editor",
                "user",
                None,
            )
            .expect("select allowed");
        if let Some(ref t) = ticket {
            t.set_masking_tag("masked:1:L3");
        }
        runtime.finish_ticket(
            ticket,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(10),
                duration_ms_override: Some(3),
            },
        );
    })
    .await;

    let verify_mixed = runtime.audit.verify_hash_chain(None).expect("verify mixed legacy + masked chain");
    assert!(verify_mixed.valid, "mixed legacy + post-upgrade hash chain must be valid: {}", verify_mixed.message);
    assert_eq!(verify_mixed.checked_count, 4);
}

#[tokio::test]
async fn masking_rule_multi_select_target_users_scopes_members_and_admins_and_migrates_old_rules_table() {
    let dir = tempfile::tempdir().expect("tempdir");
    let iam_path = dir.path().join("team.db");
    let audit_path = dir.path().join("audit.db");

    // Pre-create `team_masking_rules` WITHOUT `target_users_json` to verify live upgrade from first masking release
    {
        let conn = rusqlite::Connection::open(&iam_path).expect("open team.db");
        conn.execute_batch(
            "CREATE TABLE team_masking_rules (
                 id TEXT PRIMARY KEY,
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 connection_id TEXT NOT NULL DEFAULT '*',
                 database_name TEXT NOT NULL DEFAULT '*',
                 schema_name TEXT NOT NULL DEFAULT '*',
                 table_name TEXT NOT NULL DEFAULT '*',
                 column_expr TEXT NOT NULL,
                 sensitivity_level INTEGER NOT NULL DEFAULT 3,
                 algorithm TEXT NOT NULL DEFAULT 'partial',
                 enabled INTEGER NOT NULL DEFAULT 1,
                 description TEXT NOT NULL DEFAULT '',
                 created_by TEXT NOT NULL DEFAULT '',
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             INSERT INTO team_masking_rules (
                 id, tenant_id, connection_id, database_name, schema_name, table_name,
                 column_expr, sensitivity_level, algorithm, enabled, description, created_by, created_at, updated_at
             ) VALUES (
                 'r-legacy-all', 'default', '*', '*', '*', '*',
                 'email', 2, 'partial', 1, 'Legacy Email', 'admin', 1700000000, 1700000000
             );",
        )
        .expect("seed pre-target_users_json team_masking_rules");
    }

    let runtime = Arc::new(
        TeamRuntime::open(TeamRuntimeConfig {
            iam_db_path: iam_path,
            audit_db_path: audit_path,
            audit_metadata: false,
            session_ttl_secs: 3600,
            session_idle_secs: 1800,
            cluster: None,
            object_store: None,
        })
        .await
        .expect("upgrade team_masking_rules with target_users_json"),
    );

    let admin = runtime.iam.bootstrap_admin("admin", "AdminPass#2026").expect("bootstrap admin");
    let alice = runtime
        .iam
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
    let bob = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "bob".to_string(),
            display_name: Some("Bob".to_string()),
            password: "BobPassword#1".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: None,
        })
        .expect("create bob");

    for uid in [&alice.id, &bob.id] {
        runtime
            .iam
            .upsert_grant(
                SaveConnectionGrantInput {
                    id: None,
                    connection_id: "sr-prod".to_string(),
                    subject_type: GrantSubjectType::User,
                    subject_id: uid.clone(),
                    all_databases: false,
                    databases: vec!["analytics".to_string()],
                    all_schemas: true,
                    schemas: Vec::new(),
                    all_tables: true,
                    tables: Vec::new(),
                    perms: PermSet {
                        can_query: true,
                        can_dml: false,
                        can_ddl: false,
                        can_export: false,
                        can_admin: false,
                    },
                    clearance_level: SensitivityLevel::L1,
                    expires_at: None,
                },
                "admin",
            )
            .expect("grant query");
    }

    // Verify migrated legacy rule defaulted to `target_user_ids: []` (all users)
    let initial_rules = runtime.iam.list_masking_rules(None).expect("list rules");
    assert_eq!(initial_rules.len(), 1);
    assert!(initial_rules[0].target_user_ids.is_empty());

    // Add a user-scoped rule targeting ONLY `[alice, admin]` on `phone` (`Redact`)
    runtime
        .iam
        .upsert_masking_rule(
            SaveDataMaskingRuleInput {
                id: None,
                name: "Scoped Phone Redact".to_string(),
                connection_id: "sr-prod".to_string(),
                database_pattern: "analytics".to_string(),
                schema_pattern: "*".to_string(),
                table_pattern: "users".to_string(),
                column_patterns: vec!["phone".to_string()],
                target_user_ids: vec![alice.id.clone(), admin.id.clone()],
                sensitivity_level: SensitivityLevel::L3,
                algorithm: MaskingAlgorithm::Redact,
                enabled: true,
            },
            "admin",
        )
        .expect("upsert scoped rule");
    runtime.reload_masking_engine().expect("reload engine");

    let make_principal = |u: &super::iam::TeamUser| {
        Arc::new(Principal {
            user_id: u.id.clone(),
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            role: u.role,
            session_id: format!("sess-{}", u.username),
            client_ip: None,
            user_agent: None,
            is_system: false,
            mcp_mode: None,
        })
    };
    let alice_p = make_principal(&alice);
    let bob_p = make_principal(&bob);
    let admin_p = make_principal(&admin);
    let sr_cfg = sample_starrocks_config();

    // 1. Alice (selected): blocked from `WHERE phone = ...` AND `phone` is masked to `[REDACTED]`!
    with_principal(alice_p.clone(), async {
        assert!(runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT phone FROM users WHERE phone = '13800138000'",
                "editor",
                "user",
                None,
            )
            .is_err());
    })
    .await;

    // 2. Bob (NOT selected in `phone` rule): `WHERE phone = ...` is ALLOWED and `phone` stays plaintext,
    //    while global `email` rule still masks Bob's `email`!
    with_principal(bob_p.clone(), async {
        let _ = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT phone, email FROM users WHERE phone = '13800138000'",
                "editor",
                "user",
                None,
            )
            .expect("Bob is not targeted by phone rule so WHERE phone must succeed");
        let bob_engine = runtime.masking_engine_for(&bob_p);
        let masker = bob_engine.resolve_table_columns(
            "sr-prod",
            "analytics",
            None,
            "users",
            &["phone".to_string(), "email".to_string()],
            SensitivityLevel::L1,
        );
        let mut row = vec![serde_json::json!("13800138000"), serde_json::json!("bob@example.com")];
        masker.mask_row_in_place(&mut row);
        assert_eq!(row[0], serde_json::json!("13800138000"));
        assert_eq!(row[1], serde_json::json!("b***@example.com"));
    })
    .await;

    // 3. Admin (explicitly selected in `phone` rule, NOT in global `email` rule, `apply_to_admins == false`):
    //    `phone` IS masked to `[REDACTED]` for Admin, while global `email` stays plaintext for Admin!
    let admin_clr = runtime.effective_clearance_for(&admin_p, "sr-prod", Some("analytics")).unwrap();
    assert_eq!(admin_clr, SensitivityLevel::L1);
    let admin_engine = runtime.masking_engine_for(&admin_p);
    let admin_masker = admin_engine.resolve_table_columns(
        "sr-prod",
        "analytics",
        None,
        "users",
        &["phone".to_string(), "email".to_string()],
        admin_clr,
    );
    let mut admin_row = vec![serde_json::json!("13800138000"), serde_json::json!("admin@example.com")];
    admin_masker.mask_row_in_place(&mut admin_row);
    assert_eq!(admin_row[0], serde_json::json!("[REDACTED]"));
    assert_eq!(admin_row[1], serde_json::json!("admin@example.com"));
}

#[tokio::test]
async fn postgres_three_tier_schema_and_table_whitelist_rbac_enforces_search_path_read_write_split_and_catalog_gates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = crate::persistence::test_storage::open(&dir.path().join("dbx.db")).await.expect("open test storage");
    let state = Arc::new(crate::connection::AppState::new(storage));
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
    state.set_team_runtime(runtime.clone());

    let admin = runtime.iam.bootstrap_admin("admin", "AdminPass#2026").expect("bootstrap admin");
    let alice = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "alice".to_string(),
            display_name: Some("Alice PG".to_string()),
            password: "AlicePassword#1".to_string(),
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
            name: "pg-analysts".to_string(),
            description: "PG Sandbox Writers".to_string(),
            member_user_ids: vec![alice.id.clone()],
            mcp_mode: TeamMcpMode::Disabled,
        })
        .expect("create pg-analysts");

    let pg_cfg: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id": "pg-main",
        "name": "Core PostgreSQL",
        "db_type": "postgres",
        "host": "10.0.1.10",
        "port": 5432,
        "username": "app_svc",
        "password": "",
        "database": "app"
    }))
    .expect("valid pg config");
    state.configs.write().await.insert("pg-main".to_string(), pg_cfg.clone());

    // Whitelist union on `pg-main` database `app`:
    // 1) User rule: schema `bi`, all tables `*`, `query + export` (L1)
    // 2) Group rule: schema `sandbox`, tables `tmp_*` + `orders_stage`, `query + dml + ddl` (L2)
    // 3) User rule: schema `public`, table `users` ONLY, `query` (L1)
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "pg-main".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["app".to_string()],
                all_schemas: false,
                schemas: vec!["bi".to_string()],
                all_tables: true,
                tables: Vec::new(),
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: true, can_admin: false },
                clearance_level: SensitivityLevel::L1,
                expires_at: None,
            },
            "admin",
        )
        .expect("grant bi.* query+export");
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "pg-main".to_string(),
                subject_type: GrantSubjectType::Group,
                subject_id: analysts.id.clone(),
                all_databases: false,
                databases: vec!["app".to_string()],
                all_schemas: false,
                schemas: vec!["sandbox".to_string()],
                all_tables: false,
                tables: vec!["tmp_*".to_string(), "orders_stage".to_string()],
                perms: PermSet { can_query: true, can_dml: true, can_ddl: true, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L2,
                expires_at: None,
            },
            "admin",
        )
        .expect("grant sandbox.tmp_* query+dml+ddl");
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "pg-main".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: alice.id.clone(),
                all_databases: false,
                databases: vec!["app".to_string()],
                all_schemas: false,
                schemas: vec!["public".to_string()],
                all_tables: false,
                tables: vec!["users".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
                expires_at: None,
            },
            "admin",
        )
        .expect("grant public.users query");

    // Verify EffectiveConnectionAccess visibility, restrictions, and object clearance union
    let access = runtime.iam.effective_access(&alice.id, TeamRole::Member, "pg-main").expect("effective access");
    assert!(access.allowed);
    assert_eq!(access.databases, vec!["app".to_string()]);
    assert_eq!(access.object_rules.len(), 3);
    assert!(
        !access.allows_operation(Some("app"), OperationPerm::Query),
        "whole-DB query must NOT be implicitly granted"
    );
    assert!(access.allows_any_object_operation(Some("app"), OperationPerm::Query));
    assert!(access.has_object_restrictions_for_perm(Some("app"), OperationPerm::Query));
    assert!(access.allows_listed_schema("app", "bi"));
    assert!(access.allows_listed_schema("app", "sandbox"));
    assert!(access.allows_listed_schema("app", "public"));
    assert!(!access.allows_listed_schema("app", "pay"), "ungranted schema `pay` must be hidden from sidebar");
    assert!(access.allows_listed_object("app", Some("bi"), "any_fact_table", true));
    assert!(access.allows_listed_object("app", Some("public"), "users", true));
    assert!(!access.allows_listed_object("app", Some("public"), "payroll", true));
    assert!(access.allows_listed_object("app", Some("sandbox"), "tmp_2026_12", true));
    assert!(!access.allows_listed_object("app", Some("sandbox"), "core_ledger", true));
    assert_eq!(access.clearance_for_object(Some("app"), Some("sandbox"), "tmp_2026_12", true), SensitivityLevel::L2);
    assert_eq!(access.clearance_for_object(Some("app"), Some("public"), "users", true), SensitivityLevel::L1);

    let alice_p = Arc::new(Principal {
        user_id: alice.id.clone(),
        username: alice.username.clone(),
        display_name: alice.display_name.clone(),
        role: TeamRole::Member,
        session_id: "alice-pg-sess".to_string(),
        client_ip: Some("10.0.1.22".to_string()),
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });
    let admin_p = Arc::new(Principal {
        user_id: admin.id.clone(),
        username: admin.username.clone(),
        display_name: admin.display_name.clone(),
        role: TeamRole::Admin,
        session_id: "admin-pg-sess".to_string(),
        client_ip: None,
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });

    // Admin does not use strict single-schema search_path; restricted Alice DOES!
    with_principal(admin_p, async {
        assert_eq!(super::runtime::team_postgres_strict_schema_context(&state, "pg-main", "app", None), (None, false));
    })
    .await;

    with_principal(alice_p, async {
        assert_eq!(
            super::runtime::team_postgres_strict_schema_context(&state, "pg-main", "app", None),
            (Some("public".to_string()), true)
        );
        assert_eq!(
            super::runtime::team_postgres_strict_schema_context(&state, "pg-main", "app", Some("bi")),
            (Some("bi".to_string()), true)
        );

        let allow_sql = |active_schema: Option<&str>, sql: &str, origin: &str| {
            let ticket = runtime
                .authorize_and_begin_sql("pg-main", Some(&pg_cfg), "app", active_schema, sql, "editor", origin, None)
                .unwrap_or_else(|e| panic!("expected SQL to be ALLOWED (`{sql}`), got: {e}"));
            runtime.finish_ticket(
                ticket,
                AuditFinishInput {
                    status: AuditStatus::Ok,
                    error_message: None,
                    affected_rows: None,
                    returned_rows: Some(1),
                    duration_ms_override: Some(1),
                },
            );
        };
        let deny_sql = |active_schema: Option<&str>, sql: &str| -> String {
            runtime
                .authorize_and_begin_sql("pg-main", Some(&pg_cfg), "app", active_schema, sql, "editor", "user", None)
                .expect_err(&format!("expected SQL to be DENIED: `{sql}`"))
        };

        // 1. Schema qualification & active_schema resolution (defaulting to `public` when None)
        allow_sql(None, "SELECT * FROM bi.daily_revenue", "user");
        allow_sql(Some("bi"), "SELECT * FROM daily_revenue", "user");
        allow_sql(None, "SELECT id, username FROM users", "user"); // resolves to `public.users`
        assert!(deny_sql(None, "SELECT * FROM daily_revenue").contains("public.daily_revenue"));
        assert!(deny_sql(None, "SELECT * FROM pay.daily_revenue").contains("pay.daily_revenue"));
        assert!(deny_sql(None, "SELECT * FROM other_db.bi.daily_revenue").contains("other_db"));

        // 2. Mixed read-vs-write AST targets (Query on sources, DML/DDL on destinations)
        allow_sql(
            None,
            "INSERT INTO sandbox.tmp_report SELECT u.id, o.total FROM public.users u JOIN bi.orders o ON u.id = o.user_id",
            "user",
        );
        allow_sql(
            None,
            "UPDATE sandbox.tmp_report SET name = u.username FROM public.users u WHERE sandbox.tmp_report.id = u.id",
            "user",
        );
        allow_sql(
            None,
            "DELETE FROM sandbox.tmp_report USING public.users WHERE sandbox.tmp_report.id = public.users.id",
            "user",
        );
        allow_sql(None, "CREATE TABLE sandbox.tmp_ctas AS SELECT * FROM bi.kpi", "user");
        allow_sql(None, "COMMENT ON COLUMN sandbox.tmp_report.note IS 'verified'", "user");

        // Unauthorized write targets or unauthorized read sources inside mixed statements are DENIED
        assert!(deny_sql(None, "INSERT INTO public.users VALUES (1, 'eve')").contains("dml"));
        assert!(deny_sql(None, "INSERT INTO sandbox.tmp_leak SELECT * FROM pay.salaries").contains("pay.salaries"));
        assert!(
            deny_sql(None, "UPDATE public.users SET username = t.name FROM sandbox.tmp_report t WHERE public.users.id = t.id")
                .contains("public.users")
        );
        assert!(deny_sql(None, "WITH d AS (DELETE FROM public.users RETURNING *) SELECT * FROM d").contains("public.users"));
        assert!(deny_sql(None, "CREATE VIEW sandbox.tmp_view AS SELECT * FROM pay.salaries").contains("pay.salaries"));
        assert!(
            deny_sql(None, "CREATE TABLE sandbox.tmp_part PARTITION OF public.users DEFAULT").contains("public.users"),
            "attaching a partition to an ungranted parent table must require DDL on parent"
        );
        assert!(deny_sql(None, "COMMENT ON COLUMN public.users.username IS 'nope'").contains("public.users"));

        // 3. PostgreSQL search_path, dynamic SQL, procedural blocks, and catalog enumeration bypasses blocked fail-closed
        assert!(deny_sql(None, "SET search_path TO pay, public").contains("search_path"));
        assert!(deny_sql(None, "RESET search_path").contains("search_path"));
        assert!(deny_sql(None, "SELECT set_config('search_path', 'pay', true)").contains("search_path"));
        assert!(deny_sql(None, "DO $$ BEGIN DELETE FROM public.users; END $$").contains("database-level"));
        assert!(deny_sql(None, "PREPARE p1 AS SELECT * FROM public.users").contains("database-level"));
        assert!(deny_sql(None, "SELECT * FROM pg_catalog.pg_tables").contains("system catalog"));
        assert!(deny_sql(None, "SELECT * FROM pg_stats").contains("system catalog"));
        assert!(deny_sql(None, "SELECT * FROM information_schema.columns").contains("system catalog"));

        // DBX internal metadata driver queries (`origin = "system_metadata"`) remain permitted (filtered in Rust)
        allow_sql(None, "SELECT nspname FROM pg_catalog.pg_namespace", "system_metadata");

        // 4. Table-level vs Query-level vs Whole-Database Export gates
        runtime
            .authorize_and_record_table_export(
                "pg-main",
                Some(&pg_cfg),
                Some("app"),
                Some("bi"),
                "daily_revenue",
                "CSV",
                "EXPORT bi.daily_revenue",
            )
            .expect("bi.* has export permission");
        assert!(runtime
            .authorize_and_record_table_export(
                "pg-main",
                Some(&pg_cfg),
                Some("app"),
                Some("public"),
                "users",
                "CSV",
                "EXPORT public.users",
            )
            .is_err());
        assert!(
            runtime
                .authorize_and_record_export("pg-main", Some(&pg_cfg), Some("app"), "SQL", "DUMP app")
                .is_err(),
            "whole-database export must be denied when user only holds schema/table-scoped export"
        );
        runtime
            .authorize_and_record_query_export(
                "pg-main",
                Some(&pg_cfg),
                "app",
                Some("bi"),
                "SELECT * FROM daily_revenue",
                "CSV",
                "EXPORT QUERY bi.daily_revenue",
            )
            .expect("query export on bi.daily_revenue allowed");
        assert!(runtime
            .authorize_and_record_query_export(
                "pg-main",
                Some(&pg_cfg),
                "app",
                Some("bi"),
                "SELECT * FROM daily_revenue JOIN public.users ON true",
                "CSV",
                "EXPORT QUERY join public.users",
            )
            .is_err());
    })
    .await;

    let verify = runtime.audit.verify_hash_chain(None).expect("verify audit chain");
    assert!(verify.valid, "hash chain broken: {}", verify.message);
}

#[tokio::test]
async fn two_tier_mysql_starrocks_table_whitelist_enforces_cross_db_joins_and_show_commands() {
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
    let bob = runtime
        .iam
        .create_user(CreateTeamUserInput {
            username: "bob".to_string(),
            display_name: Some("Bob BI".to_string()),
            password: "BobPassword#1".to_string(),
            role: TeamRole::Member,
            enabled: true,
            must_change_password: false,
            group_ids: Vec::new(),
            mcp_mode: None,
        })
        .expect("create bob");

    // On 2-tier StarRocks/MySQL:
    // - `analytics`: tables `events`, `fact_*` (`query + export`)
    // - `staging`: tables `load_*` (`query + dml`)
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: bob.id.clone(),
                all_databases: false,
                databases: vec!["analytics".to_string()],
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: false,
                tables: vec!["events".to_string(), "fact_*".to_string()],
                perms: PermSet { can_query: true, can_dml: false, can_ddl: false, can_export: true, can_admin: false },
                clearance_level: SensitivityLevel::L1,
                expires_at: None,
            },
            "admin",
        )
        .expect("grant analytics tables");
    runtime
        .iam
        .upsert_grant(
            SaveConnectionGrantInput {
                id: None,
                connection_id: "sr-prod".to_string(),
                subject_type: GrantSubjectType::User,
                subject_id: bob.id.clone(),
                all_databases: false,
                databases: vec!["staging".to_string()],
                all_schemas: true,
                schemas: Vec::new(),
                all_tables: false,
                tables: vec!["load_*".to_string()],
                perms: PermSet { can_query: true, can_dml: true, can_ddl: false, can_export: false, can_admin: false },
                clearance_level: SensitivityLevel::L1,
                expires_at: None,
            },
            "admin",
        )
        .expect("grant staging tables");

    let sr_cfg = sample_starrocks_config();
    let bob_p = Arc::new(Principal {
        user_id: bob.id.clone(),
        username: bob.username.clone(),
        display_name: bob.display_name.clone(),
        role: TeamRole::Member,
        session_id: "bob-sr-sess".to_string(),
        client_ip: None,
        user_agent: None,
        is_system: false,
        mcp_mode: None,
    });

    with_principal(bob_p, async {
        // Cross-DB JOIN across two granted table patterns (`analytics.events` + `staging.load_2026`) succeeds!
        let t1 = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT e.id FROM events e JOIN staging.load_2026 s ON e.id = s.id",
                "editor",
                "user",
                None,
            )
            .expect("cross-db join on granted tables allowed");
        runtime.finish_ticket(
            t1,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(2),
                duration_ms_override: Some(2),
            },
        );

        // `SHOW CREATE TABLE` and `DESCRIBE` on granted tables succeed, while `SHOW TABLES` and ungranted tables fail!
        let t2 = runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SHOW CREATE TABLE fact_orders",
                "editor",
                "user",
                None,
            )
            .expect("SHOW CREATE TABLE on granted wildcard table allowed");
        runtime.finish_ticket(
            t2,
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows: None,
                returned_rows: Some(1),
                duration_ms_override: Some(1),
            },
        );

        assert!(runtime
            .authorize_and_begin_sql("sr-prod", Some(&sr_cfg), "analytics", None, "SHOW TABLES", "editor", "user", None)
            .is_err());
        assert!(runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SHOW CREATE TABLE secret_customers",
                "editor",
                "user",
                None,
            )
            .is_err());
        assert!(runtime
            .authorize_and_begin_sql(
                "sr-prod",
                Some(&sr_cfg),
                "analytics",
                None,
                "SELECT * FROM analytics.secret_customers",
                "editor",
                "user",
                None,
            )
            .is_err());
    })
    .await;
}
