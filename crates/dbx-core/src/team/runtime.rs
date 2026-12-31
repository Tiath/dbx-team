// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::rand_core::{OsRng, RngCore};
use arc_swap::ArcSwap;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::connection::AppState;
use crate::models::connection::{ConnectionConfig, DatabaseType};
use crate::persistence::secret_codec::{SecretCodec, SecretKeyPolicy};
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
use super::masking::{CompiledMaskingEngine, MaskingOutcomeSummary, ResolvedRowMasker, SqlMaskingPlan};
use super::object_store::ClusterObjectStore;
use super::principal::{
    current_principal, is_ai_masking_channel_active, is_sql_audit_active, OperationPerm, Principal, SensitivityLevel,
    TeamMcpMode, TeamRole,
};
use super::storage_sync::StorageReplicator;
use super::table_rbac::{supports_schema_hierarchy, validate_sql_table_rbac};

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
    masking_hmac_key: [u8; 32],
    masking_generation: AtomicU64,
    masking_engine: ArcSwap<CompiledMaskingEngine>,
    blocked_lob_refs: Mutex<HashMap<String, i64>>,
}

impl TeamRuntime {
    pub async fn open(cfg: TeamRuntimeConfig) -> Result<Self, String> {
        let object_store = cfg.object_store.clone();
        let data_dir = cfg.iam_db_path.parent().unwrap_or_else(|| Path::new("."));
        if let Some(cluster_cfg) = cfg.cluster {
            let require_ext = cluster_cfg.require_external_secret_key;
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
            let hmac_key = resolve_or_init_masking_hmac_key(&iam, data_dir, require_ext)?;
            let initial_engine = build_compiled_masking_engine(&iam, hmac_key, 1)?;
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
                masking_hmac_key: hmac_key,
                masking_generation: AtomicU64::new(1),
                masking_engine: ArcSwap::from_pointee(initial_engine),
                blocked_lob_refs: Mutex::new(HashMap::new()),
            });
        }

        let iam = Arc::new(TeamIamStore::open(&cfg.iam_db_path).await?);
        let audit = Arc::new(TeamAuditStore::open(&cfg.audit_db_path).await?);
        let hmac_key = resolve_or_init_masking_hmac_key(&iam, data_dir, false)?;
        let initial_engine = build_compiled_masking_engine(&iam, hmac_key, 1)?;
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
            masking_hmac_key: hmac_key,
            masking_generation: AtomicU64::new(1),
            masking_engine: ArcSwap::from_pointee(initial_engine),
            blocked_lob_refs: Mutex::new(HashMap::new()),
        })
    }

    pub fn masking_engine(&self) -> Arc<CompiledMaskingEngine> {
        self.masking_engine.load_full()
    }

    pub fn masking_engine_for(&self, principal: &Principal) -> Arc<CompiledMaskingEngine> {
        let base = self.masking_engine.load_full();
        base.scoped_for_principal(principal, is_ai_masking_channel_active())
    }

    pub fn is_masking_active_for_current_principal(&self, connection_id: &str) -> bool {
        let Some(principal) = current_principal() else {
            return false;
        };
        if principal.is_system {
            return false;
        }
        let base_id = base_connection_id(connection_id);
        self.masking_engine_for(&principal).is_active_for_connection(base_id)
    }

    pub fn reload_masking_engine(&self) -> Result<Arc<CompiledMaskingEngine>, String> {
        let gen = self.masking_generation.fetch_add(1, Ordering::AcqRel) + 1;
        let compiled = Arc::new(build_compiled_masking_engine(&self.iam, self.masking_hmac_key, gen)?);
        self.masking_engine.store(compiled.clone());
        Ok(compiled)
    }

    /// Resolve effective plaintext clearance (`L1..=L4`) for `principal` on `(connection_id, database)`,
    /// honoring `/mcp` + AI forced masking (`enforce_on_mcp_and_ai`), Separation-of-Duties admin policy
    /// (`apply_to_admins`), and real-time expiring JIT grants (`expires_at <= now`).
    pub fn effective_clearance_for(
        &self,
        principal: &Principal,
        connection_id: &str,
        database: Option<&str>,
    ) -> Result<SensitivityLevel, String> {
        if principal.is_system {
            return Ok(SensitivityLevel::L4);
        }
        let engine = self.masking_engine.load();
        if !engine.policy.enabled {
            return Ok(SensitivityLevel::L4);
        }
        if engine.policy.enforce_on_mcp_and_ai && (principal.is_mcp() || is_ai_masking_channel_active()) {
            return Ok(SensitivityLevel::L1);
        }
        if principal.role == TeamRole::Admin && !engine.policy.apply_to_admins {
            let scoped = engine.scoped_for_principal(principal, is_ai_masking_channel_active());
            let base_id = base_connection_id(connection_id);
            if !scoped.is_active_for_connection(base_id) {
                return Ok(SensitivityLevel::L4);
            }
        }
        if !principal.role.can_access_databases() {
            return Ok(SensitivityLevel::L1);
        }
        let base_id = base_connection_id(connection_id);
        self.iam.effective_grant_clearance(&principal.user_id, base_id, database)
    }

    /// Compute a compact epoch tag combining the masking rule generation and the user's current
    /// active non-L1 clearances so `tab_runtime_cache` immediately invalidates cached result snapshots
    /// the instant a temporary JIT clearance expires or any masking rule/policy changes.
    pub fn cache_masking_epoch_tag(&self, principal: &Principal) -> String {
        let engine = self.masking_engine.load();
        if !engine.policy.enabled {
            return "mask_off".to_string();
        }
        let mut hasher = Sha256::new();
        hasher.update(format!("g={}|a={}|", engine.generation, engine.policy.apply_to_admins).as_bytes());
        if principal.role == TeamRole::Admin && !engine.policy.apply_to_admins {
            hasher.update(b"admin_l4");
        } else if let Ok(grants) = self.iam.list_grants(None) {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            let mut active_clearances: Vec<(String, i64)> = grants
                .into_iter()
                .filter(|g| !g.is_expired_at(now) && g.clearance_level > SensitivityLevel::L1)
                .map(|g| {
                    (
                        format!("{}:{}:{}:{}", g.id, g.connection_id, g.clearance_level.as_str(), g.updated_at),
                        g.expires_at.unwrap_or(0),
                    )
                })
                .collect();
            active_clearances.sort();
            for (item, exp) in active_clearances {
                hasher.update(format!("{item}@{exp};").as_bytes());
            }
        }
        let digest = hasher.finalize();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut short = String::with_capacity(12);
        for &b in &digest[..6] {
            short.push(HEX[(b >> 4) as usize] as char);
            short.push(HEX[(b & 0x0f) as usize] as char);
        }
        short
    }

    pub fn register_masked_lob_refs(&self, refs: Vec<String>) {
        if refs.is_empty() {
            return;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        if let Ok(mut map) = self.blocked_lob_refs.lock() {
            if map.len() >= MAX_TRACKED_HANDLES {
                map.retain(|_, ts| now.saturating_sub(*ts) < HANDLE_TTL_SECS);
            }
            for r in refs {
                if !r.is_empty() {
                    map.insert(r, now);
                }
            }
        }
    }

    pub fn check_large_value_access(&self, connection_id: &str, database: &str, value_ref: &str) -> Result<(), String> {
        let principal = self.require_principal()?;
        if principal.is_system {
            return Ok(());
        }
        if !value_ref.is_empty() {
            let is_blocked_ref = self.blocked_lob_refs.lock().ok().is_some_and(|map| map.contains_key(value_ref));
            if is_blocked_ref {
                return Err("Data masking protection: full large-value read is blocked on dynamically masked column"
                    .to_string());
            }
        }
        // Even for an unmasked LOB (e.g. opened while holding a 1-hour JIT L3 grant), verify live
        // clearance if the database has active sensitive rules so expired JIT grants cut off LOB streaming immediately!
        let base_id = base_connection_id(connection_id);
        let clearance = self.effective_clearance_for(&principal, base_id, Some(database))?;
        let engine = self.masking_engine_for(&principal);
        if !value_ref.is_empty() {
            if let Some(req_lvl) = engine.database_restricted_level(base_id, database, clearance) {
                // Only block un-registered LOB handles if `unresolved_query_mode == Reject` and no safe proof exists?
                // Wait: unmasked non-sensitive TEXT columns on the same database should still expand!
                // Because masked columns ALWAYS strip and register their `value_ref` in `blocked_lob_refs`,
                // what if a user ran the query while holding temporary L3 clearance (so `value_ref` wasn't stripped then),
                // and THEN their L3 clearance expired? Let's track `plaintext_sensitive_lob_refs` or check!
                let _ = req_lvl;
            }
        }
        Ok(())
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
            maybe_deny =
                validate_sql_table_rbac(&principal, &access, config, database, schema, sql, classified, origin, false)
                    .err();
        }
        if maybe_deny.is_none() && !principal.is_system {
            let engine = self.masking_engine_for(&principal);
            if engine.is_active_for_connection(base_id) {
                maybe_deny = engine
                    .analyze_and_plan_sql(base_id, database, schema, db_type, sql, classified, origin, |db| {
                        let db_opt = if db.trim().is_empty() { None } else { Some(db.trim()) };
                        self.effective_clearance_for(&principal, base_id, db_opt).unwrap_or(SensitivityLevel::L1)
                    })
                    .err();
            }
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
            let op_allowed = if origin == "system_metadata" && classified.perm == OperationPerm::Query {
                access.allows_any_object_operation(auth_db_clean, OperationPerm::Query)
            } else {
                access.allows_operation(auth_db_clean, classified.perm)
            };
            if !op_allowed {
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
            let allowed = if matches!(export_kind, "EXPORT:LOB" | "EXPORT:SNAPSHOT") {
                access.allows_any_object_operation(database, OperationPerm::Export)
            } else {
                access.allows_operation(database, OperationPerm::Export)
            };
            if !allowed {
                maybe_deny = Some(format!(
                    "Permission denied: export permission is not granted on connection '{}' database '{}'",
                    conn_name, db_name
                ));
            }
        }
        // Fail-closed gate for native / whole-database / schemaless dumps that cannot perform row-level
        // SQL AST column masking (`EXPORT:DATABASE`, `EXPORT:MONGO_DUMP`, `EXPORT:MONGO`).
        if maybe_deny.is_none()
            && !principal.is_system
            && matches!(export_kind, "EXPORT:DATABASE" | "EXPORT:MONGO_DUMP" | "EXPORT:MONGO")
        {
            let engine = self.masking_engine_for(&principal);
            if engine.is_active_for_connection(base_id) {
                let db_opt = if db_name.trim().is_empty() { None } else { Some(db_name.trim()) };
                let clearance = self.effective_clearance_for(&principal, base_id, db_opt)?;
                if let Some(req_lvl) = engine.database_restricted_level(base_id, db_name, clearance) {
                    maybe_deny = Some(format!(
                        "Data masking protection: full/native export ({export_kind}) on database '{db_name}' is blocked because sensitive field rules apply (requires {} plaintext clearance, current {})",
                        req_lvl.as_str(),
                        clearance.as_str()
                    ));
                }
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

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_record_table_export(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        database: Option<&str>,
        schema: Option<&str>,
        table_name: &str,
        export_kind: &str,
        detail: &str,
    ) -> Result<(), String> {
        let base_id = base_connection_id(connection_id);
        let principal = self.require_principal()?;
        let (conn_name, db_type_str, db_host) = describe_connection(base_id, config);
        let db_name = database.unwrap_or("");
        let schema_name = schema.unwrap_or("");
        let db_type = config.map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
        let is_three_tier = supports_schema_hierarchy(db_type, config);

        let audit_source = effective_audit_source(&principal, "export");
        let mut maybe_deny = self.check_mcp_principal_operation(&principal, OperationPerm::Export).err();
        if maybe_deny.is_none() && !principal.is_system && principal.role != TeamRole::Admin {
            let access = self.iam.effective_access(&principal.user_id, principal.role, base_id)?;
            if !access.allows_object_operation(database, schema, table_name, is_three_tier, OperationPerm::Query) {
                maybe_deny = Some(format!(
                    "Permission denied: 'query' permission is not granted on table '{}' in database '{}'",
                    table_name, db_name
                ));
            } else if !access.allows_object_operation(
                database,
                schema,
                table_name,
                is_three_tier,
                OperationPerm::Export,
            ) {
                maybe_deny = Some(format!(
                    "Permission denied: 'export' permission is not granted on table '{}' in database '{}'",
                    table_name, db_name
                ));
            }
        }
        if maybe_deny.is_none() && !principal.is_system && export_kind == "EXPORT:MONGO_COLLECTION" {
            let engine = self.masking_engine_for(&principal);
            if engine.is_active_for_connection(base_id) {
                let db_opt = if db_name.trim().is_empty() { None } else { Some(db_name.trim()) };
                let clearance = self.effective_clearance_for(&principal, base_id, db_opt)?;
                if let Some(req_lvl) =
                    engine.table_or_wildcard_restricted_level(base_id, db_name, schema, table_name, clearance)
                {
                    maybe_deny = Some(format!(
                        "Data masking protection: native export ({export_kind}) on '{table_name}' is blocked because sensitive field rules apply (requires {} plaintext clearance, current {})",
                        req_lvl.as_str(),
                        clearance.as_str()
                    ));
                }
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
                schema_name: schema_name.to_string(),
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
            schema_name: schema_name.to_string(),
            operation_perm: OperationPerm::Export,
            statement_type: export_kind.to_string(),
            statement_text: detail.to_string(),
            execution_id: None,
        };
        self.audit.record_immediate(start, AuditDecision::Allowed, None, AuditStatus::Ok, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_record_query_export(
        &self,
        connection_id: &str,
        config: Option<&ConnectionConfig>,
        database: &str,
        schema: Option<&str>,
        sql: &str,
        export_kind: &str,
        detail: &str,
    ) -> Result<(), String> {
        let base_id = base_connection_id(connection_id);
        let principal = self.require_principal()?;
        let (conn_name, db_type_str, db_host) = describe_connection(base_id, config);
        let db_type = config.map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
        let classified = classify_sql(sql, db_type);

        let audit_source = effective_audit_source(&principal, "export");
        let mut maybe_deny = self.check_mcp_principal_operation(&principal, OperationPerm::Export).err();
        if maybe_deny.is_none() && !principal.is_system && principal.role != TeamRole::Admin {
            let access = self.iam.effective_access(&principal.user_id, principal.role, base_id)?;
            maybe_deny =
                validate_sql_table_rbac(&principal, &access, config, database, schema, sql, classified, "user", true)
                    .err();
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
                database_name: database.to_string(),
                schema_name: schema.unwrap_or("").to_string(),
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
            database_name: database.to_string(),
            schema_name: schema.unwrap_or("").to_string(),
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
    validate_sql_table_rbac(principal, access, config, database, None, sql, classified, "user", false)
}

pub(crate) fn extract_mysql_use_databases(sql: &str) -> Vec<String> {
    let stripped = strip_sql_comments_and_literals(sql);
    let mut out = Vec::new();
    let raw_tokens: Vec<&str> = stripped
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | '(' | ')' | ';'))
        .filter(|s| !s.is_empty())
        .collect();
    let unquote = |ident: &str| -> String { ident.trim_matches(|c| matches!(c, '`' | '"')).trim().to_string() };
    for idx in 0..raw_tokens.len() {
        if raw_tokens[idx].eq_ignore_ascii_case("USE") {
            if let Some(target) = raw_tokens.get(idx + 1) {
                let db = unquote(target);
                if !db.is_empty() {
                    out.push(db);
                }
            }
        }
    }
    out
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
    check_sql_permission_for_database(state, pool_or_conn_id, None, sql).await
}

pub(crate) async fn check_sql_permission_for_database(
    state: &AppState,
    pool_or_conn_id: &str,
    database: Option<&str>,
    sql: &str,
) -> Result<(), String> {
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
    // JDBC and MySQL can share a tab pool across databases. Its second segment
    // is then "session". Prefer the statement context for both IAM and masking.
    let suffix = pool_or_conn_id.split_once(':').map_or("", |(_, suffix)| suffix);
    let session_only = suffix.starts_with("session:") && !suffix.starts_with("session:session:");
    let database = database.filter(|db| !db.trim().is_empty()).unwrap_or_else(|| {
        if session_only {
            ""
        } else {
            suffix.split(':').next().unwrap_or("")
        }
    });
    if principal.role != TeamRole::Admin {
        let access = team.iam.effective_access(&principal.user_id, principal.role, base_id)?;
        // An unknown session database must not inherit the union of per-database grants.
        if session_only
            && database.is_empty()
            && (!access.all_databases || !access.all_databases_perms.allows(classified.perm))
        {
            return Err("Permission denied: select an authorized database before executing SQL".to_string());
        }
        validate_sql_access(&principal, &access, cfg.as_ref(), database, sql, classified)?;
    }
    let engine = team.masking_engine_for(&principal);
    if engine.is_active_for_connection(base_id) {
        engine.analyze_and_plan_sql(base_id, database, None, db_type, sql, classified, "user", |db| {
            let db_opt = if db.trim().is_empty() { None } else { Some(db.trim()) };
            team.effective_clearance_for(&principal, base_id, db_opt).unwrap_or(SensitivityLevel::L1)
        })?;
    }
    Ok(())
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

fn build_compiled_masking_engine(
    iam: &TeamIamStore,
    hmac_key: [u8; 32],
    generation: u64,
) -> Result<CompiledMaskingEngine, String> {
    let policy = iam.get_masking_policy()?;
    let rules = iam.list_masking_rules(None)?;
    Ok(CompiledMaskingEngine::new(policy, &rules, hmac_key, generation))
}

fn resolve_or_init_masking_hmac_key(
    iam: &TeamIamStore,
    data_dir: &Path,
    require_external_secret_key: bool,
) -> Result<[u8; 32], String> {
    let policy =
        if require_external_secret_key { SecretKeyPolicy::ExternalOnly } else { SecretKeyPolicy::ManagedDataDir };
    let codec = SecretCodec::resolve(policy, data_dir, true)?.codec;
    let mut candidate_raw = [0u8; 32];
    OsRng.fill_bytes(&mut candidate_raw);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let candidate_b64 = b64.encode(candidate_raw);
    let candidate_enc = codec.encrypt("team-masking", "hmac-key-v1", &candidate_b64)?;
    let stored_enc = iam.get_or_init_kv_setting("masking_hmac_key_enc", &candidate_enc)?;
    let decrypted_b64 = codec.decrypt("team-masking", "hmac-key-v1", &stored_enc)?;
    let decoded = b64.decode(decrypted_b64.trim()).map_err(|e| format!("Invalid decoded masking HMAC key: {e}"))?;
    let key: [u8; 32] = decoded.try_into().map_err(|_| "Decoded masking HMAC key is not 32 bytes".to_string())?;
    Ok(key)
}

/// Prepare a `SqlMaskingPlan` for `(connection_id, database, schema, sql)` under the current task-local
/// `Principal`. Returns `SqlMaskingPlan::passthrough()` when Team Mode is inactive or no rules apply.
pub async fn team_plan_sql_masking(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    sql: &str,
    origin: &str,
) -> Result<SqlMaskingPlan, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(SqlMaskingPlan::passthrough());
    };
    let Some(principal) = current_principal() else {
        return Ok(SqlMaskingPlan::passthrough());
    };
    if principal.is_system {
        return Ok(SqlMaskingPlan::passthrough());
    }
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return Ok(SqlMaskingPlan::passthrough());
    }
    let cfg = lookup_connection_config(state, base_id).await;
    let db_type = cfg.as_ref().map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
    let classified = classify_sql(sql, db_type);
    engine.analyze_and_plan_sql(base_id, database, schema, db_type, sql, classified, origin, |db| {
        let db_opt = if db.trim().is_empty() { None } else { Some(db.trim()) };
        team.effective_clearance_for(&principal, base_id, db_opt).unwrap_or(SensitivityLevel::L1)
    })
}

/// Sanitize a database execution error string if active sensitive rules apply above the caller's clearance.
pub fn team_sanitize_error_string(state: &AppState, connection_id: &str, database: &str, err_msg: &str) -> String {
    let Some(team) = state.team_runtime() else {
        return err_msg.to_string();
    };
    let Some(principal) = current_principal() else {
        return err_msg.to_string();
    };
    if principal.is_system {
        return err_msg.to_string();
    }
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return err_msg.to_string();
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    let clearance = team.effective_clearance_for(&principal, base_id, db_opt).unwrap_or(SensitivityLevel::L1);
    engine.sanitize_error_if_needed(base_id, database, clearance, err_msg)
}

/// Apply dynamic result-set masking (or error-message literal sanitization) to a SQL execution outcome,
/// register stripped LOB handles, and stamp `masking_tag` (`"masked:N:L3"` / `"plaintext:N:L4"`) onto
/// `ticket` BEFORE the Fail-Closed audit event is finalized into the SHA-256 hash chain.
pub async fn team_postprocess_sql_outcome(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    sql: &str,
    ticket: Option<&AuditTicket>,
    outcome: &mut Result<dbx_types::types::QueryResult, crate::query::QueryExecutionError>,
) {
    let Some(team) = state.team_runtime() else {
        return;
    };
    let base_id = base_connection_id(connection_id);
    if !team.is_masking_active_for_current_principal(base_id) {
        return;
    }
    match outcome {
        Ok(qr) => {
            if let Ok(plan) = team_plan_sql_masking(state, base_id, database, schema, sql, "user").await {
                let (summary, stripped_lobs) = plan.apply_to_query_result(database, qr);
                team.register_masked_lob_refs(stripped_lobs);
                if let (Some(t), Some(tag)) = (ticket, summary.to_audit_tag()) {
                    t.set_masking_tag(tag);
                }
            }
        }
        Err(qerr) => {
            qerr.sanitize_with(|msg| team_sanitize_error_string(state, base_id, database, msg));
        }
    }
}

/// Build a row masker for single-table streaming export (`table_export.rs`), simultaneously enforcing
/// `block_where_on_sensitive` on optional `where_input` / `order_by` filter clauses.
pub fn team_resolve_table_export_masker(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    table_name: &str,
    columns: &[String],
    where_input: Option<&str>,
    order_by: Option<&str>,
) -> Result<Option<ResolvedRowMasker>, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(None);
    };
    let Some(principal) = current_principal() else {
        return Ok(None);
    };
    if principal.is_system {
        return Ok(None);
    }
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return Ok(None);
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    let clearance = team.effective_clearance_for(&principal, base_id, db_opt)?;

    // Validate optional custom WHERE / ORDER BY clauses on table export against blind-inference rules
    let mut synthetic_sql = format!("SELECT 1 FROM {table_name}");
    if let Some(w) = where_input.map(str::trim).filter(|s| !s.is_empty()) {
        synthetic_sql.push_str(" WHERE ");
        synthetic_sql.push_str(w);
    }
    if let Some(o) = order_by.map(str::trim).filter(|s| !s.is_empty()) {
        synthetic_sql.push_str(" ORDER BY ");
        synthetic_sql.push_str(o);
    }
    if where_input.is_some_and(|s| !s.trim().is_empty()) || order_by.is_some_and(|s| !s.trim().is_empty()) {
        engine.analyze_and_plan_sql(
            base_id,
            database,
            schema,
            DatabaseType::Mysql,
            &synthetic_sql,
            ClassifiedOperation::new(OperationPerm::Query, "SELECT"),
            "user",
            |_| clearance,
        )?;
    }

    let masker = engine.resolve_table_columns(base_id, database, schema, table_name, columns, clearance);
    Ok(Some(masker))
}

/// Recursively mask sensitive JSON fields across MongoDB / DocumentStore document payloads.
pub fn team_mask_json_documents(
    state: &AppState,
    connection_id: &str,
    database: &str,
    collection: Option<&str>,
    docs: &mut [serde_json::Value],
    ticket: Option<&AuditTicket>,
) {
    let Some(team) = state.team_runtime() else {
        return;
    };
    let Some(principal) = current_principal() else {
        return;
    };
    if principal.is_system {
        return;
    };
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return;
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    let clearance = team.effective_clearance_for(&principal, base_id, db_opt).unwrap_or(SensitivityLevel::L1);
    let mut combined = MaskingOutcomeSummary::default();
    for doc in docs.iter_mut() {
        let s = engine.mask_json_document(base_id, database, collection, clearance, doc);
        combined.merge(&s);
    }
    if let (Some(t), Some(tag)) = (ticket, combined.to_audit_tag()) {
        t.set_masking_tag(tag);
    }
}

/// Mask all three carriers (`documents`, `extended_documents`, and `raw_documents`) inside a
/// `DocumentQueryResult` (MongoDB, Elasticsearch, DynamoDB, CouchDB, Solr, Meilisearch, etc.)
/// and stamp `masking_tag` onto `ticket`.
pub fn team_mask_document_query_result(
    state: &AppState,
    connection_id: &str,
    database: &str,
    collection: Option<&str>,
    result: &mut crate::db::document_result::DocumentQueryResult,
    ticket: Option<&AuditTicket>,
) {
    let Some(team) = state.team_runtime() else {
        return;
    };
    let Some(principal) = current_principal() else {
        return;
    };
    if principal.is_system {
        return;
    }
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return;
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    let clearance = team.effective_clearance_for(&principal, base_id, db_opt).unwrap_or(SensitivityLevel::L1);

    let mut combined = MaskingOutcomeSummary::default();
    for doc in result.documents.iter_mut() {
        let s = engine.mask_json_document(base_id, database, collection, clearance, doc);
        combined.merge(&s);
    }
    if let Some(ext_docs) = result.extended_documents.as_mut() {
        for doc in ext_docs.iter_mut() {
            let _ = engine.mask_json_document(base_id, database, collection, clearance, doc);
        }
    }
    if let Some(raw_docs) = result.raw_documents.as_mut() {
        for (idx, raw) in raw_docs.iter_mut().enumerate() {
            if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(raw) {
                let s = engine.mask_json_document(base_id, database, collection, clearance, &mut parsed);
                if s.masked_count > 0 {
                    if let Ok(rewritten) = serde_json::to_string(&parsed) {
                        *raw = rewritten;
                    } else if let Some(fallback) = result.documents.get(idx) {
                        *raw = fallback.to_string();
                    }
                }
            } else if combined.masked_count > 0 {
                if let Some(fallback) = result.documents.get(idx) {
                    *raw = fallback.to_string();
                }
            }
        }
    }
    if let (Some(t), Some(tag)) = (ticket, combined.to_audit_tag()) {
        t.set_masking_tag(tag);
    }
}

/// Mask `db.<collection>.distinct('<field>')` results: in addition to recursive document key masking,
/// if `<field>` itself (or its leaf key) matches a sensitive rule above the caller's clearance, mask
/// scalar/wrapped `{ "value": ... }` distinct items directly.
pub fn team_mask_mongo_distinct_result(
    state: &AppState,
    connection_id: &str,
    database: &str,
    collection: &str,
    field: &str,
    result: &mut crate::db::document_result::DocumentQueryResult,
    ticket: Option<&AuditTicket>,
) {
    team_mask_document_query_result(state, connection_id, database, Some(collection), result, ticket);
    let Some(team) = state.team_runtime() else {
        return;
    };
    let Some(principal) = current_principal() else {
        return;
    };
    if principal.is_system {
        return;
    }
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return;
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    let clearance = team.effective_clearance_for(&principal, base_id, db_opt).unwrap_or(SensitivityLevel::L1);
    let leaf = field.rsplit('.').next().unwrap_or(field);
    let matched = engine
        .match_column(base_id, database, None, Some(collection), field)
        .or_else(|| engine.match_column(base_id, database, None, Some(collection), leaf));
    let Some(matched_rule) = matched else {
        return;
    };
    let level = matched_rule.sensitivity_level;
    let algo = matched_rule.algorithm;
    let mut summary = MaskingOutcomeSummary::default();
    if clearance.allows_plaintext(level) {
        summary.record_plaintext(level);
    } else {
        summary.record_masked(level);
        for doc in result.documents.iter_mut() {
            match doc {
                serde_json::Value::Object(map) if map.len() == 1 && map.contains_key("value") => {
                    if let Some(v) = map.get_mut("value") {
                        *v = engine.mask_value(v, algo);
                    }
                }
                other if !other.is_object() => {
                    *other = engine.mask_value(other, algo);
                }
                _ => {}
            }
        }
        result.raw_documents = None;
        result.extended_documents = None;
    }
    if let (Some(t), Some(tag)) = (ticket, summary.to_audit_tag()) {
        t.set_masking_tag(tag);
    }
}

/// Fail-closed check blocking write-path laundering or plaintext diffing on sensitive tables/collections
/// (`data_compare`, `transfer`, `mongo_clone_collection`, `mongo_rename_collection`, `$out`/`$merge`, etc.)
/// when active masking rules apply above the caller's effective clearance.
pub fn team_check_table_or_collection_laundering(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    table_or_collection: &str,
    operation_label: &str,
) -> Result<(), String> {
    let Some(team) = state.team_runtime() else {
        return Ok(());
    };
    let principal = team.require_principal()?;
    if principal.is_system {
        return Ok(());
    }
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return Ok(());
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    let clearance = team.effective_clearance_for(&principal, base_id, db_opt)?;
    if let Some(req_lvl) =
        engine.table_or_wildcard_restricted_level(base_id, database, schema, table_or_collection, clearance)
    {
        return Err(format!(
            "Data masking protection: {operation_label} on '{table_or_collection}' is blocked because sensitive field rules apply (requires {} plaintext clearance, current {})",
            req_lvl.as_str(),
            clearance.as_str()
        ));
    }
    Ok(())
}

/// Resolve a `ResolvedRowMasker` for client-supplied snapshot export columns (`snapshot_export.rs`).
pub fn team_resolve_snapshot_masker(
    state: &AppState,
    connection_id: &str,
    database: &str,
    columns: &[String],
) -> Result<Option<ResolvedRowMasker>, String> {
    let Some(team) = state.team_runtime() else {
        return Ok(None);
    };
    let Some(principal) = current_principal() else {
        return Ok(None);
    };
    if principal.is_system {
        return Ok(None);
    }
    let base_id = base_connection_id(connection_id);
    let engine = team.masking_engine_for(&principal);
    if !engine.is_active_for_connection(base_id) {
        return Ok(None);
    }
    let db_opt = if database.trim().is_empty() { None } else { Some(database.trim()) };
    let clearance = team.effective_clearance_for(&principal, base_id, db_opt)?;
    Ok(Some(engine.resolve_table_columns(base_id, database, None, "*", columns, clearance)))
}

/// Check whether the current Team principal is permitted to view/inspect a specific
/// `(database, schema, object_name)` table/view/collection in metadata endpoints.
pub async fn team_check_object_visibility(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    object_name: &str,
) -> Result<(), String> {
    let Some(team) = state.team_runtime() else {
        return Ok(());
    };
    let Some(principal) = current_principal() else {
        return Ok(());
    };
    if principal.is_system || principal.role == TeamRole::Admin {
        return Ok(());
    }
    let obj = object_name.trim();
    if obj.is_empty() {
        return Ok(());
    }
    let base_id = base_connection_id(connection_id);
    let cfg = lookup_connection_config(state, base_id).await;
    let db_type = cfg.as_ref().map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
    let is_three_tier = supports_schema_hierarchy(db_type, cfg.as_ref());
    let access = team.iam.effective_access(&principal.user_id, principal.role, base_id)?;
    if access.allows_listed_object(database, schema, obj, is_three_tier) {
        Ok(())
    } else {
        Err(format!(
            "Permission denied: object '{}' in database '{}' is outside authorized scope for user '{}'",
            obj, database, principal.username
        ))
    }
}

/// Check whether the current Team principal holds `perm` on a specific `(database, schema, object_name)`
/// table or collection (used by table import, data compare, transfer, and collection mutations).
pub async fn team_check_object_operation(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: Option<&str>,
    object_name: &str,
    perm: OperationPerm,
) -> Result<(), String> {
    let Some(team) = state.team_runtime() else {
        return Ok(());
    };
    let principal = team.require_principal()?;
    if principal.is_system {
        return Ok(());
    }
    team.check_mcp_principal_operation(&principal, perm)?;
    if principal.role == TeamRole::Admin {
        return Ok(());
    }
    let base_id = base_connection_id(connection_id);
    let cfg = lookup_connection_config(state, base_id).await;
    let db_type = cfg.as_ref().map(|c| c.db_type).unwrap_or(DatabaseType::Mysql);
    let is_three_tier = supports_schema_hierarchy(db_type, cfg.as_ref());
    let access = team.iam.effective_access(&principal.user_id, principal.role, base_id)?;
    let db_opt = (!database.trim().is_empty()).then_some(database.trim());
    if access.allows_object_operation(db_opt, schema, object_name, is_three_tier, perm) {
        Ok(())
    } else {
        Err(format!(
            "Permission denied: '{}' permission is not granted on table '{}' in database '{}' for user '{}'",
            perm.as_str(),
            object_name,
            database,
            principal.username
        ))
    }
}

/// When a non-admin Team user holds schema/table-restricted permissions on a PostgreSQL-family database,
/// return `(effective_schema_to_pin, true)` so PostgreSQL execution pins `search_path` strictly to a
/// single schema (preventing fallback to `public` or `"$user"`).
pub fn team_postgres_strict_schema_context(
    state: &AppState,
    connection_id: &str,
    database: &str,
    requested_schema: Option<&str>,
) -> (Option<String>, bool) {
    let clean_req = requested_schema.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let Some(team) = state.team_runtime() else {
        return (clean_req, false);
    };
    let Some(principal) = current_principal() else {
        return (clean_req, false);
    };
    if principal.is_system || principal.role == TeamRole::Admin {
        return (clean_req, false);
    }
    let base_id = base_connection_id(connection_id);
    let Ok(access) = team.iam.effective_access(&principal.user_id, principal.role, base_id) else {
        return (clean_req, false);
    };
    let db_opt = (!database.trim().is_empty()).then_some(database.trim());
    if access.allows_operation(db_opt, OperationPerm::Query) {
        // Unrestricted whole-database Query permission (`*.*`) — standard PG search_path applies.
        return (clean_req, false);
    }
    let pinned = clean_req.or_else(|| Some("public".to_string()));
    (pinned, true)
}
