// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::sync::Arc;

use crate::models::connection::{ConnectionConfig, DatabaseType};

use super::audit::{AuditFinishInput, AuditQueryFilter, AuditStatus};
use super::classifier::{
    classify_mongo_aggregate, classify_mongo_run_command, classify_redis_command, classify_sql,
    redact_sensitive_statement, ClassifiedOperation,
};
use super::iam::{CreateTeamUserInput, GrantSubjectType, SaveConnectionGrantInput, SaveTeamGroupInput};
use super::principal::{with_principal, OperationPerm, PermSet, Principal, TeamRole};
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
        })
        .expect("create alice");

    let analysts = runtime
        .iam
        .create_group(SaveTeamGroupInput {
            name: "analysts".to_string(),
            description: "BI Analysts".to_string(),
            member_user_ids: vec![alice.id.clone()],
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
