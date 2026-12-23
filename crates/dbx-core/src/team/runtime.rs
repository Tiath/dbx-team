// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::connection::AppState;
use crate::models::connection::{ConnectionConfig, DatabaseType};
use crate::query_execution_sql::strip_sql_comments_and_literals;

use super::audit::{
    AuditCategory, AuditDecision, AuditFinishInput, AuditStartInput, AuditStatus, AuditTicket, TeamAuditStore,
};
use super::classifier::{
    classify_mongo_aggregate, classify_mongo_run_command, classify_redis_command, classify_sql,
    extract_redis_select_db, ClassifiedOperation,
};
use super::cluster::{ClusterConfig, TeamClusterCoordinator};
use super::iam::{EffectiveConnectionAccess, TeamIamStore};
use super::object_store::ClusterObjectStore;
use super::principal::{current_principal, is_sql_audit_active, OperationPerm, Principal, TeamMcpMode, TeamRole};
use super::storage_sync::StorageReplicator;

const HANDLE_TTL_SECS: i64 = 24 * 3600;
const MAX_TRACKED_HANDLES: usize = 32_768;

pub struct TeamRuntimeConfig {
    pub iam_db_path: std::path::PathBuf,
    pub audit_db_path: std::path::PathBuf,
    pub audit_metadata: bool,
    pub session_ttl_secs: i64,
    pub session_idle_secs: i64,
    pub cluster: Option<ClusterConfig>,
    pub object_store: Option<ClusterObjectStore>,
}

impl TeamRuntimeConfig {
    pub fn from_data_dir(data_dir: &Path) -> Self {
        Self::from_data_dir_checked(data_dir).unwrap_or_else(|err| panic!("Invalid team runtime configuration: {err}"))
    }

    pub fn from_data_dir_checked(data_dir: &Path) -> Result<Self, String> {
        let audit_dir =
            std::env::var_os("DBX_AUDIT_DIR").map(std::path::PathBuf::from).unwrap_or_else(|| data_dir.to_path_buf());
        let audit_metadata =
            std::env::var("DBX_AUDIT_LEVEL").ok().is_some_and(|v| v.trim().eq_ignore_ascii_case("full"));
        let session_ttl_secs = std::env::var("DBX_SESSION_TTL_HOURS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&h| h > 0)
            .map(|h| h * 3600)
            .unwrap_or(12 * 3600);
        let session_idle_secs = std::env::var("DBX_SESSION_IDLE_MINUTES")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&m| m > 0)
            .map(|m| m * 60)
            .unwrap_or(60 * 60);
        let cluster = ClusterConfig::from_env()?;
        if let Some(ref cluster_cfg) = cluster {
            cluster_cfg.validate_secret_key_for_cluster(data_dir)?;
        }
        let object_store = ClusterObjectStore::from_env()?;
        Ok(Self {
            iam_db_path: data_dir.join("team.db"),
            audit_db_path: audit_dir.join("audit.db"),
            audit_metadata,
            session_ttl_secs,
            session_idle_secs,
            cluster,
            object_store,
        })
    }
}

pub struct TeamRuntime {
    pub iam: Arc<TeamIamStore>,
    pub audit: Arc<TeamAuditStore>,
    pub cluster: Option<Arc<TeamClusterCoordinator>>,
    pub storage_sync: Option<Arc<StorageReplicator>>,
    pub object_store: Option<ClusterObjectStore>,
    pub audit_metadata: bool,
    pub session_ttl_secs: i64,
    pub session_idle_secs: i64,
    draining: AtomicBool,
    handle_owners: Mutex<HashMap<String, (String, i64)>>,
}

impl TeamRuntime {
    pub async fn open(cfg: TeamRuntimeConfig) -> Result<Self, String> {
        let object_store = cfg.object_store.clone();
        if let Some(cluster_cfg) = cfg.cluster {
            let coordinator = TeamClusterCoordinator::open(cluster_cfg, object_store.clone()).await?;
            let iam = Arc::new(TeamIamStore::open_postgres(coordinator.pg.clone()).await?);
            let audit = Arc::new(
                TeamAuditStore::open_postgres(
                    coordinator.pg.clone(),
                    coordinator.pod_id.clone(),
                    coordinator.pod_prefix.clone(),
                    coordinator.lease_ttl_ms,
                )
                .await?,
            );
            let storage_sync = StorageReplicator::open(coordinator.pg.clone(), coordinator.pod_id.clone()).await?;
            return Ok(Self {
                iam,
                audit,
                cluster: Some(coordinator),
                storage_sync: Some(storage_sync),
                object_store,
                audit_metadata: cfg.audit_metadata,
                session_ttl_secs: cfg.session_ttl_secs,
                session_idle_secs: cfg.session_idle_secs,
                draining: AtomicBool::new(false),
                handle_owners: Mutex::new(HashMap::new()),
            });
        }

        let iam = Arc::new(TeamIamStore::open(&cfg.iam_db_path).await?);
        let audit = Arc::new(TeamAuditStore::open(&cfg.audit_db_path).await?);
        Ok(Self {
            iam,
            audit,
            cluster: None,
            storage_sync: None,
            object_store,
            audit_metadata: cfg.audit_metadata,
            session_ttl_secs: cfg.session_ttl_secs,
            session_idle_secs: cfg.session_idle_secs,
            draining: AtomicBool::new(false),
            handle_owners: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_cluster_mode(&self) -> bool {
        self.cluster.is_some()
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Release);
    }

    pub fn require_principal(&self) -> Result<Arc<Principal>, String> {
        current_principal().ok_or_else(|| "Permission denied: unauthenticated execution context".to_string())
    }

    pub fn claim_handle(&self, kind: &str, handle_id: &str) {
        if handle_id.is_empty() {
            return;
        }
        let Some(principal) = current_principal() else {
            return;
        };
        let key = format!("{kind}:{handle_id}");
        if let Some(ref cluster) = self.cluster {
            cluster.claim_handle(&key, &principal.user_id);
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        if let Ok(mut map) = self.handle_owners.lock() {
            if map.len() >= MAX_TRACKED_HANDLES {
                map.retain(|_, (_, ts)| now.saturating_sub(*ts) < HANDLE_TTL_SECS);
            }
            map.insert(key, (principal.user_id.clone(), now));
        }
    }

    pub fn verify_handle_owner(&self, kind: &str, handle_id: &str) -> Result<(), String> {
        let principal = self.require_principal()?;
        if principal.is_system || principal.role == TeamRole::Admin {
            return Ok(());
        }
        let key = format!("{kind}:{handle_id}");
        let local_matches = self
            .handle_owners
            .lock()
            .ok()
            .and_then(|map| map.get(&key).map(|(owner, _)| owner == &principal.user_id))
            .unwrap_or(false);
        if local_matches {
            return Ok(());
        }
        if let Some(ref cluster) = self.cluster {
            if cluster.verify_handle_owner(&key, &principal.user_id) {
                return Ok(());
            }
        }
        Err("Resource not found or not owned by current user".to_string())
    }

    pub fn release_handle(&self, kind: &str, handle_id: &str) {
        let key = format!("{kind}:{handle_id}");
        if let Ok(mut map) = self.handle_owners.lock() {
            map.remove(&key);
        }
        if let Some(ref cluster) = self.cluster {
            cluster.release_handle(&key);
        }
    }

    pub fn check_mcp_principal_operation(&self, principal: &Principal, perm: OperationPerm) -> Result<(), String> {
        if !principal.is_mcp() || principal.is_system {
            return Ok(());
        }
        let live_mode = self.iam.effective_mcp_mode(&principal.user_id)?;
        if !live_mode.is_enabled() {
            return Err(format!("Permission denied: MCP access has been revoked for user '{}'", principal.username));
        }
        let effective_mode = principal.mcp_mode.unwrap_or(live_mode).min(live_mode);
        if effective_mode == TeamMcpMode::ReadOnly && perm != OperationPerm::Query {
            return Err(format!(
                "Permission denied: user '{}' MCP access is restricted to read-only ('{}' operation is not allowed)",
                principal.username,
                perm.as_str()
            ));
        }
        Ok(())
    }

    pub fn check_connection_pool_access(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        database: Option<&str>,
    ) -> Result<(), String> {
        let base_id = base_connection_id(connection_id);
        let principal = self.require_principal()?;
        if principal.is_system {
            return Ok(());
        }
        if let Err(reason) = self.check_mcp_principal_operation(&principal, OperationPerm::Query) {
            let (conn_name, db_type_str, db_host) = describe_connection(base_id, config);
            let start = AuditStartInput {
                source: effective_audit_source(&principal, "pool_gate"),
                principal,
                category: AuditCategory::Execution,
                origin: "user".to_string(),
                connection_id: base_id.to_string(),
                connection_name: conn_name,
                db_type: db_type_str,
                db_host,
                database_name: database.unwrap_or("").to_string(),
                schema_name: String::new(),
                operation_perm: OperationPerm::Query,
                statement_type: "CONNECT".to_string(),
                statement_text: format!("CONNECT database={}", database.unwrap_or("*")),
                execution_id: None,
            };
            let _ = self.audit.record_immediate(
                start,
                AuditDecision::Denied,
                Some(&reason),
                AuditStatus::Denied,
                Some(&reason),
            );
            return Err(reason);
        }
        if principal.role == TeamRole::Admin {
            return Ok(());
        }
        let access = self.iam.effective_access(&principal.user_id, principal.role, base_id)?;
        if access.allows_database(database) {
            return Ok(());
        }
        let reason = if !access.allowed {
            format!("User '{}' is not authorized to access connection '{}'", principal.username, base_id)
        } else {
            format!(
                "User '{}' is not authorized to access database '{}' on connection '{}'",
                principal.username,
                database.unwrap_or(""),
                base_id
            )
        };
        let (conn_name, db_type_str, db_host) = describe_connection(base_id, config);
        let start = AuditStartInput {
            source: effective_audit_source(&principal, "pool_gate"),
            principal,
            category: AuditCategory::Execution,
            origin: "user".to_string(),
            connection_id: base_id.to_string(),
            connection_name: conn_name,
            db_type: db_type_str,
            db_host,
            database_name: database.unwrap_or("").to_string(),
            schema_name: String::new(),
            operation_perm: OperationPerm::Query,
            statement_type: "CONNECT".to_string(),
            statement_text: format!("CONNECT database={}", database.unwrap_or("*")),
            execution_id: None,
        };
        let _ = self.audit.record_immediate(
            start,
            AuditDecision::Denied,
            Some(&reason),
            AuditStatus::Denied,
            Some(&reason),
        );
        Err(reason)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_begin_sql(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        database: &str,
        schema: Option<&str>,
        sql: &str,
        source: &str,
        origin: &str,
        execution_id: Option<&str>,
    ) -> Result<Option<AuditTicket>, String> {
        let base_id = base_connection_id(connection_id);
        let principal = self.require_principal()?;
        let db_type = config.map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
        let classified = classify_sql(sql, db_type);
        let (conn_name, db_type_str, db_host) = describe_connection(base_id, config);

        let audit_source = effective_audit_source(&principal, source);
        let mut maybe_deny = self.check_mcp_principal_operation(&principal, classified.perm).err();
        if maybe_deny.is_none() && !principal.is_system && principal.role != TeamRole::Admin {
            let access = self.iam.effective_access(&principal.user_id, principal.role, base_id)?;
            maybe_deny = validate_sql_access(&principal, &access, config, database, sql, classified).err();
        }
        if let Some(deny_reason) = maybe_deny {
            let start = AuditStartInput {
                principal,
                category: AuditCategory::Execution,
                source: audit_source,
                origin: origin.to_string(),
                connection_id: base_id.to_string(),
                connection_name: conn_name,
                db_type: db_type_str,
                db_host,
                database_name: database.to_string(),
                schema_name: schema.unwrap_or("").to_string(),
                operation_perm: classified.perm,
                statement_type: classified.statement_type.to_string(),
                statement_text: sql.to_string(),
                execution_id: execution_id.map(str::to_string),
            };
            self.audit.record_immediate(
                start,
                AuditDecision::Denied,
                Some(&deny_reason),
                AuditStatus::Denied,
                Some(&deny_reason),
            )?;
            return Err(deny_reason);
        }

        if is_sql_audit_active() || principal.is_system {
            return Ok(None);
        }
        if origin == "system_metadata" && !self.audit_metadata && classified.perm == OperationPerm::Query {
            return Ok(None);
        }

        if let Some(exec_id) = execution_id {
            self.claim_handle("query", exec_id);
        }

        let start = AuditStartInput {
            principal,
            category: AuditCategory::Execution,
            source: audit_source,
            origin: origin.to_string(),
            connection_id: base_id.to_string(),
            connection_name: conn_name,
            db_type: db_type_str,
            db_host,
            database_name: database.to_string(),
            schema_name: schema.unwrap_or("").to_string(),
            operation_perm: classified.perm,
            statement_type: classified.statement_type.to_string(),
            statement_text: sql.to_string(),
            execution_id: execution_id.map(str::to_string),
        };
        self.audit.begin_execution(start).map(Some)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_begin_redis(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        db_index: Option<u32>,
        command_display: &str,
        classified_override: Option<ClassifiedOperation>,
        source: &str,
        origin: &str,
    ) -> Result<Option<AuditTicket>, String> {
        let base_id = base_connection_id(connection_id);
        let principal = self.require_principal()?;
        let classified = classified_override.unwrap_or_else(|| classify_redis_command(command_display));
        let db_str = db_index.map(|d| d.to_string()).unwrap_or_default();
        let (conn_name, db_type_str, db_host) = describe_connection_with_default(base_id, config, "redis");

        let audit_source = effective_audit_source(&principal, source);
        let mut deny_reason = self.check_mcp_principal_operation(&principal, classified.perm).err();
        if deny_reason.is_none() && !principal.is_system && principal.role != TeamRole::Admin {
            let access = self.iam.effective_access(&principal.user_id, principal.role, base_id)?;
            let target_db = if db_str.is_empty() { None } else { Some(db_str.as_str()) };
            if !access.allows_operation(target_db, classified.perm) {
                deny_reason = Some(format!(
                    "Permission denied: '{}' operation ({}) is not granted on Redis connection '{}' db '{}'",
                    classified.perm.as_str(),
                    classified.statement_type,
                    conn_name,
                    db_str
                ));
            } else if let Some(select_db) = extract_redis_select_db(command_display) {
                let sel_str = select_db.to_string();
                if !access.allows_database(Some(&sel_str)) {
                    deny_reason =
                        Some(format!("Permission denied: SELECT db '{sel_str}' is outside authorized database scope"));
                }
            }
        }
        if let Some(reason) = deny_reason {
            let start = AuditStartInput {
                principal,
                category: AuditCategory::Execution,
                source: audit_source,
                origin: origin.to_string(),
                connection_id: base_id.to_string(),
                connection_name: conn_name,
                db_type: db_type_str,
                db_host,
                database_name: db_str,
                schema_name: String::new(),
                operation_perm: classified.perm,
                statement_type: classified.statement_type.to_string(),
                statement_text: command_display.to_string(),
                execution_id: None,
            };
            self.audit.record_immediate(
                start,
                AuditDecision::Denied,
                Some(&reason),
                AuditStatus::Denied,
                Some(&reason),
            )?;
            return Err(reason);
        }

        if principal.is_system
            || (origin == "system_metadata" && !self.audit_metadata && classified.perm == OperationPerm::Query)
        {
            return Ok(None);
        }

        let start = AuditStartInput {
            principal,
            category: AuditCategory::Execution,
            source: audit_source,
            origin: origin.to_string(),
            connection_id: base_id.to_string(),
            connection_name: conn_name,
            db_type: db_type_str,
            db_host,
            database_name: db_str,
            schema_name: String::new(),
            operation_perm: classified.perm,
            statement_type: classified.statement_type.to_string(),
            statement_text: command_display.to_string(),
            execution_id: None,
        };
        self.audit.begin_execution(start).map(Some)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_begin_mongo(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        database: Option<&str>,
        classified: ClassifiedOperation,
        statement_display: &str,
        source: &str,
        origin: &str,
    ) -> Result<Option<AuditTicket>, String> {
        self.authorize_and_begin_operation(
            connection_id,
            config,
            database,
            database,
            classified,
            statement_display,
            source,
            origin,
            "mongodb",
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_begin_operation(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        auth_database: Option<&str>,
        display_database: Option<&str>,
        classified: ClassifiedOperation,
        statement_display: &str,
        source: &str,
        origin: &str,
        default_db_type: &str,
    ) -> Result<Option<AuditTicket>, String> {
        let base_id = base_connection_id(connection_id);
        let principal = self.require_principal()?;
        let auth_db_clean = auth_database.map(str::trim).filter(|s| !s.is_empty());
        let db_name = display_database.or(auth_db_clean).unwrap_or("").trim();
        let (conn_name, db_type_str, db_host) = describe_connection_with_default(base_id, config, default_db_type);
        let category =
            if classified.perm == OperationPerm::Export { AuditCategory::Export } else { AuditCategory::Execution };

        let audit_source = effective_audit_source(&principal, source);
        let mut maybe_deny = self.check_mcp_principal_operation(&principal, classified.perm).err();
        if maybe_deny.is_none() && !principal.is_system && principal.role != TeamRole::Admin {
            let access = self.iam.effective_access(&principal.user_id, principal.role, base_id)?;
            if !access.allows_operation(auth_db_clean, classified.perm) {
                maybe_deny = Some(if !access.allowed {
                    format!(
                        "Permission denied: user '{}' is not authorized to access connection '{}'",
                        principal.username, conn_name
                    )
                } else if !access.allows_database(auth_db_clean) {
                    format!(
                        "Permission denied: scope '{}' is outside authorized scope on connection '{}'",
                        auth_db_clean.unwrap_or("*"),
                        conn_name
                    )
                } else {
                    format!(
                        "Permission denied: '{}' operation ({}) is not granted on connection '{}' scope '{}'",
                        classified.perm.as_str(),
                        classified.statement_type,
                        conn_name,
                        db_name
                    )
                });
            }
        }
        if let Some(reason) = maybe_deny {
            let start = AuditStartInput {
                principal,
                category,
                source: audit_source,
                origin: origin.to_string(),
                connection_id: base_id.to_string(),
                connection_name: conn_name,
                db_type: db_type_str,
                db_host,
                database_name: db_name.to_string(),
                schema_name: String::new(),
                operation_perm: classified.perm,
                statement_type: classified.statement_type.to_string(),
                statement_text: statement_display.to_string(),
                execution_id: None,
            };
            self.audit.record_immediate(
                start,
                AuditDecision::Denied,
                Some(&reason),
                AuditStatus::Denied,
                Some(&reason),
            )?;
            return Err(reason);
        }

        if principal.is_system
            || (origin == "system_metadata" && !self.audit_metadata && classified.perm == OperationPerm::Query)
        {
            return Ok(None);
        }

        let start = AuditStartInput {
            principal,
            category,
            source: audit_source,
            origin: origin.to_string(),
            connection_id: base_id.to_string(),
            connection_name: conn_name,
            db_type: db_type_str,
            db_host,
            database_name: db_name.to_string(),
            schema_name: String::new(),
            operation_perm: classified.perm,
            statement_type: classified.statement_type.to_string(),
            statement_text: statement_display.to_string(),
            execution_id: None,
        };
        self.audit.begin_execution(start).map(Some)
    }

    pub fn authorize_and_record_export(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        database: Option<&str>,
        export_kind: &str,
        detail: &str,
    ) -> Result<(), String> {
        let base_id = base_connection_id(connection_id);
        let principal = self.require_principal()?;
        let (conn_name, db_type_str, db_host) = describe_connection(base_id, config);
        let db_name = database.unwrap_or("");

        let audit_source = effective_audit_source(&principal, "export");
        let mut maybe_deny = self.check_mcp_principal_operation(&principal, OperationPerm::Export).err();
        if maybe_deny.is_none() && !principal.is_system && principal.role != TeamRole::Admin {
            let access = self.iam.effective_access(&principal.user_id, principal.role, base_id)?;
            if !access.allows_operation(database, OperationPerm::Export) {
                maybe_deny = Some(format!(
                    "Permission denied: export permission is not granted on connection '{}' database '{}'",
                    conn_name, db_name
                ));
            }
        }
        if let Some(reason) = maybe_deny {
            let start = AuditStartInput {
                principal,
                category: AuditCategory::Export,
                source: audit_source,
                origin: "user".to_string(),
                connection_id: base_id.to_string(),
                connection_name: conn_name,
                db_type: db_type_str,
                db_host,
                database_name: db_name.to_string(),
                schema_name: String::new(),
                operation_perm: OperationPerm::Export,
                statement_type: export_kind.to_string(),
                statement_text: detail.to_string(),
                execution_id: None,
            };
            self.audit.record_immediate(
                start,
                AuditDecision::Denied,
                Some(&reason),
                AuditStatus::Denied,
                Some(&reason),
            )?;
            return Err(reason);
        }

        let start = AuditStartInput {
            principal,
            category: AuditCategory::Export,
            source: audit_source,
            origin: "user".to_string(),
            connection_id: base_id.to_string(),
            connection_name: conn_name,
            db_type: db_type_str,
            db_host,
            database_name: db_name.to_string(),
            schema_name: String::new(),
            operation_perm: OperationPerm::Export,
            statement_type: export_kind.to_string(),
            statement_text: detail.to_string(),
            execution_id: None,
        };
        self.audit.record_immediate(start, AuditDecision::Allowed, None, AuditStatus::Ok, None)
    }

    pub fn finish_ticket(&self, ticket: Option<AuditTicket>, finish: AuditFinishInput) {
        if let Some(ticket) = ticket {
            if let Err(err) = self.audit.finish_execution(ticket, finish) {
                log::error!("[team-audit] failed to finalize audit event: {err}");
            }
        }
    }
}

fn effective_audit_source(principal: &Principal, source: &str) -> String {
    if principal.is_mcp() && !source.starts_with("mcp") {
        format!("mcp:{source}")
    } else {
        source.to_string()
    }
}

pub fn base_connection_id(pool_or_conn_id: &str) -> &str {
    pool_or_conn_id.split(':').next().unwrap_or(pool_or_conn_id)
}

pub fn canonical_team_db_type(cfg: &ConnectionConfig) -> String {
    if cfg.is_starrocks() {
        "starrocks".to_string()
    } else if cfg.is_doris() {
        "doris".to_string()
    } else if cfg.db_type == DatabaseType::MessageQueue {
        let raw_kind = cfg
            .external_config
            .as_ref()
            .and_then(|v| v.get("systemKind").or_else(|| v.get("system_kind")).and_then(|s| s.as_str()))
            .or(cfg.driver_profile.as_deref())
            .map(|s| s.trim().to_ascii_lowercase());
        match raw_kind.as_deref() {
            Some("kafka") => "kafka".to_string(),
            Some("rocketmq" | "rocket_mq") => "rocketmq".to_string(),
            Some("rabbitmq" | "rabbit_mq") => "rabbitmq".to_string(),
            Some("pulsar") => "pulsar".to_string(),
            _ => "mq".to_string(),
        }
    } else {
        cfg.db_type.as_str().to_string()
    }
}

fn describe_connection(connection_id: &str, config: Option<&ConnectionConfig>) -> (String, String, String) {
    describe_connection_with_default(connection_id, config, "unknown")
}

fn describe_connection_with_default(
    connection_id: &str,
    config: Option<&ConnectionConfig>,
    default_db_type: &str,
) -> (String, String, String) {
    let Some(cfg) = config else {
        return (connection_id.to_string(), default_db_type.to_string(), String::new());
    };
    let db_type_str = canonical_team_db_type(cfg);
    let host_port = if cfg.host.is_empty() {
        String::new()
    } else if cfg.port > 0 {
        format!("{}:{}", cfg.host, cfg.port)
    } else {
        cfg.host.clone()
    };
    (cfg.name.clone(), db_type_str, host_port)
}

fn validate_sql_access(
    principal: &Principal,
    access: &EffectiveConnectionAccess,
    config: Option<&ConnectionConfig>,
    database: &str,
    sql: &str,
    classified: ClassifiedOperation,
) -> Result<(), String> {
    if !access.allowed {
        return Err(format!(
            "Permission denied: user '{}' has no access to connection '{}'",
            principal.username, access.connection_id
        ));
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    if !access.allows_database(db_opt) {
        return Err(format!(
            "Permission denied: database '{}' is not in the authorized scope for user '{}'",
            database, principal.username
        ));
    }
    if !access.allows_operation(db_opt, classified.perm) {
        return Err(format!(
            "Permission denied: '{}' permission is required for {} statement on database '{}'",
            classified.perm.as_str(),
            classified.statement_type,
            database
        ));
    }

    // For MySQL / StarRocks / Doris connections, validate every cross-database object reference
    // (`USE other_db`, `FROM other_db.tbl`, `JOIN other_db.tbl`, `UPDATE other_db.tbl`, etc.)
    // against both database visibility and per-database action permissions.
    let is_mysql_family = config.is_none_or(|cfg| {
        cfg.is_starrocks()
            || cfg.is_doris()
            || matches!(cfg.db_type, DatabaseType::Mysql | DatabaseType::StarRocks | DatabaseType::Doris)
    });
    if is_mysql_family && (!access.all_databases || !access.all_databases_perms.allows(classified.perm)) {
        for ref_db in extract_mysql_referenced_databases(sql) {
            if !access.allows_database(Some(&ref_db)) {
                return Err(format!("Permission denied: SQL references unauthorized database '{ref_db}'"));
            }
            if !access.allows_operation(Some(&ref_db), classified.perm) {
                return Err(format!(
                    "Permission denied: '{}' permission is not granted on referenced database '{ref_db}'",
                    classified.perm.as_str()
                ));
            }
        }
    }
    Ok(())
}

/// Extract database names referenced via `USE <db>` or two-part object qualifiers after
/// table-introducing keywords (`FROM db.tbl`, `JOIN db.tbl`, `INTO db.tbl`, `UPDATE db.tbl`, `TABLE db.tbl`).
pub fn extract_mysql_referenced_databases(sql: &str) -> Vec<String> {
    let stripped = strip_sql_comments_and_literals(sql);
    let mut out = Vec::new();
    let raw_tokens: Vec<&str> = stripped
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | '(' | ')' | ';'))
        .filter(|s| !s.is_empty())
        .collect();

    let unquote = |ident: &str| -> String { ident.trim_matches(|c| matches!(c, '`' | '"')).trim().to_string() };

    for idx in 0..raw_tokens.len() {
        let upper = raw_tokens[idx].to_ascii_uppercase();
        if upper == "USE" {
            if let Some(target) = raw_tokens.get(idx + 1) {
                let db = unquote(target);
                if !db.is_empty() {
                    out.push(db);
                }
            }
        } else if matches!(
            upper.as_str(),
            "FROM" | "JOIN" | "INTO" | "UPDATE" | "TABLE" | "TRUNCATE" | "DESC" | "DESCRIBE"
        ) {
            if let Some(mut next) = raw_tokens.get(idx + 1).copied() {
                if next.eq_ignore_ascii_case("TABLE") || next.eq_ignore_ascii_case("ONLY") {
                    if let Some(after) = raw_tokens.get(idx + 2).copied() {
                        next = after;
                    }
                }
                if let Some((first_part, rest)) = next.split_once('.') {
                    let db = unquote(first_part);
                    let obj = unquote(rest);
                    if !db.is_empty() && !obj.is_empty() {
                        out.push(db);
                    }
                }
            }
        }
    }
    out
}

/// Async helper used across `dbx-core` to resolve connection config and run a closure with it.
pub async fn lookup_connection_config(state: &AppState, connection_id: &str) -> Option<ConnectionConfig> {
    let base_id = base_connection_id(connection_id);
    let configs = state.configs.read().await;
    configs.get(base_id).cloned()
}

pub async fn team_begin_sql(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    sql: &str,
    source: &str,
    origin: &str,
    execution_id: Option<&str>,
) -> Result<Option<AuditTicket>, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(None);
    };
    let cfg = lookup_connection_config(state, connection_id).await;
    team.authorize_and_begin_sql(connection_id, cfg.as_ref(), database, schema, sql, source, origin, execution_id)
}

pub async fn team_begin_sql_batch(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    statements: &[impl AsRef<str>],
    source: &str,
    execution_id: Option<&str>,
) -> Result<Vec<Option<AuditTicket>>, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(Vec::new());
    };
    let cfg = lookup_connection_config(state, connection_id).await;
    let mut tickets = Vec::with_capacity(statements.len());
    for stmt in statements {
        match team.authorize_and_begin_sql(
            connection_id,
            cfg.as_ref(),
            database,
            schema,
            stmt.as_ref(),
            source,
            "user",
            execution_id,
        ) {
            Ok(ticket) => tickets.push(ticket),
            Err(err) => {
                for opened in tickets.into_iter().flatten() {
                    team.finish_ticket(
                        Some(opened),
                        AuditFinishInput {
                            status: AuditStatus::Cancelled,
                            error_message: Some(
                                "Aborted before execution because another statement in batch was rejected".to_string(),
                            ),
                            affected_rows: None,
                            returned_rows: None,
                            duration_ms_override: Some(0),
                        },
                    );
                }
                return Err(err);
            }
        }
    }
    Ok(tickets)
}

pub async fn team_check_sql_permission_only(state: &AppState, pool_or_conn_id: &str, sql: &str) -> Result<(), String> {
    let Some(team) = state.team_runtime() else {
        return Ok(());
    };
    let principal = team.require_principal()?;
    if principal.is_system {
        return Ok(());
    }
    let base_id = base_connection_id(pool_or_conn_id);
    let cfg = lookup_connection_config(state, base_id).await;
    let db_type = cfg.as_ref().map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
    let classified = classify_sql(sql, db_type);
    team.check_mcp_principal_operation(&principal, classified.perm)?;
    if principal.role == TeamRole::Admin {
        return Ok(());
    }
    let db_from_pool =
        pool_or_conn_id.split_once(':').map(|(_, rest)| rest.split(':').next().unwrap_or("")).unwrap_or("");
    let access = team.iam.effective_access(&principal.user_id, principal.role, base_id)?;
    validate_sql_access(&principal, &access, cfg.as_ref(), db_from_pool, sql, classified)
}

pub async fn team_begin_redis(
    state: &AppState,
    connection_id: &str,
    db_index: Option<u32>,
    command_display: &str,
    classified_override: Option<ClassifiedOperation>,
    source: &str,
    origin: &str,
) -> Result<Option<AuditTicket>, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(None);
    };
    let cfg = lookup_connection_config(state, connection_id).await;
    team.authorize_and_begin_redis(
        connection_id,
        cfg.as_ref(),
        db_index,
        command_display,
        classified_override,
        source,
        origin,
    )
}

pub async fn team_begin_mongo(
    state: &AppState,
    connection_id: &str,
    database: Option<&str>,
    classified: ClassifiedOperation,
    statement_display: &str,
    source: &str,
    origin: &str,
) -> Result<Option<AuditTicket>, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(None);
    };
    let cfg = lookup_connection_config(state, connection_id).await;
    team.authorize_and_begin_mongo(connection_id, cfg.as_ref(), database, classified, statement_display, source, origin)
}

pub async fn team_begin_mongo_aggregate(
    state: &AppState,
    connection_id: &str,
    database: &str,
    collection: &str,
    pipeline_json: &str,
) -> Result<Option<AuditTicket>, String> {
    let classified = classify_mongo_aggregate(pipeline_json);
    let stmt = format!("db.{collection}.aggregate({pipeline_json})");
    team_begin_mongo(state, connection_id, Some(database), classified, &stmt, "mongo", "user").await
}

pub async fn team_begin_mongo_run_command(
    state: &AppState,
    connection_id: &str,
    database: &str,
    command_json: &str,
) -> Result<Option<AuditTicket>, String> {
    let classified = classify_mongo_run_command(command_json);
    let stmt = format!("db.runCommand({command_json})");
    team_begin_mongo(state, connection_id, Some(database), classified, &stmt, "mongo", "user").await
}

#[allow(clippy::too_many_arguments)]
pub async fn team_begin_operation(
    state: &AppState,
    connection_id: &str,
    auth_database: Option<&str>,
    display_database: Option<&str>,
    classified: ClassifiedOperation,
    statement_display: &str,
    source: &str,
    origin: &str,
) -> Result<Option<AuditTicket>, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(None);
    };
    let cfg = lookup_connection_config(state, connection_id).await;
    team.authorize_and_begin_operation(
        connection_id,
        cfg.as_ref(),
        auth_database,
        display_database,
        classified,
        statement_display,
        source,
        origin,
        source,
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn team_audit_op<T, Fut>(
    state: &AppState,
    connection_id: &str,
    auth_database: Option<&str>,
    display_database: Option<&str>,
    perm: OperationPerm,
    statement_type: &'static str,
    statement_display: &str,
    source: &str,
    origin: &str,
    counts_fn: impl FnOnce(&T) -> (Option<u64>, Option<u64>),
    fut: Fut,
) -> Result<T, String>
where
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let ticket = team_begin_operation(
        state,
        connection_id,
        auth_database,
        display_database,
        ClassifiedOperation::new(perm, statement_type),
        statement_display,
        source,
        origin,
    )
    .await?;
    let res = fut.await;
    team_finish_result(state, ticket, &res, false, counts_fn);
    res
}

pub fn team_finish_ok(
    state: &AppState,
    ticket: Option<AuditTicket>,
    affected_rows: Option<u64>,
    returned_rows: Option<u64>,
) {
    if let (Some(team), Some(t)) = (state.team_runtime(), ticket) {
        team.finish_ticket(
            Some(t),
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows,
                returned_rows,
                duration_ms_override: None,
            },
        );
    }
}

pub fn team_finish_result<T, E: std::fmt::Display>(
    state: &AppState,
    ticket: Option<AuditTicket>,
    result: &Result<T, E>,
    cancelled: bool,
    counts_fn: impl FnOnce(&T) -> (Option<u64>, Option<u64>),
) {
    let Some(team) = state.team_runtime() else {
        return;
    };
    let Some(t) = ticket else {
        return;
    };
    let finish = match result {
        Ok(val) => {
            let (affected_rows, returned_rows) = counts_fn(val);
            AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows,
                returned_rows,
                duration_ms_override: None,
            }
        }
        Err(err) => AuditFinishInput {
            status: if cancelled { AuditStatus::Cancelled } else { AuditStatus::Error },
            error_message: Some(err.to_string()),
            affected_rows: None,
            returned_rows: None,
            duration_ms_override: None,
        },
    };
    team.finish_ticket(Some(t), finish);
}

pub fn team_finish_batch_tickets<E: std::fmt::Display>(
    state: &AppState,
    tickets: Vec<Option<AuditTicket>>,
    outcome: Result<(Option<u64>, Option<u64>), &E>,
    cancelled: bool,
) {
    let Some(team) = state.team_runtime() else {
        return;
    };
    for ticket in tickets.into_iter().flatten() {
        let finish = match outcome {
            Ok((affected_rows, returned_rows)) => AuditFinishInput {
                status: AuditStatus::Ok,
                error_message: None,
                affected_rows,
                returned_rows,
                duration_ms_override: None,
            },
            Err(err) => AuditFinishInput {
                status: if cancelled { AuditStatus::Cancelled } else { AuditStatus::Error },
                error_message: Some(err.to_string()),
                affected_rows: None,
                returned_rows: None,
                duration_ms_override: None,
            },
        };
        team.finish_ticket(Some(ticket), finish);
    }
}

pub fn backend_error_audit_text(err: &crate::backend_error::BackendError) -> String {
    err.detail().unwrap_or_else(|| err.code()).to_string()
}
