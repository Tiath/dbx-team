// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL backend for `TeamIamStore` in L2 Kubernetes multi-replica cluster deployments.

use std::collections::HashMap;

use tokio_postgres::Transaction;
use uuid::Uuid;

use super::cluster::{now_unix_secs, ClusterPgBridge};
use super::iam::{
    decode_db_scope, decode_object_scope, decode_target_users_json, encode_db_scope, encode_object_scope,
    hash_password, hash_session_token, normalize_masking_rule_input, resolve_effective_mcp_mode, split_column_patterns,
    validate_username, verify_password_hash, AuthFailure, ConnectionGrant, CreateTeamUserInput, DataMaskingRule,
    EffectiveConnectionAccess, GrantSubjectType, IssuedTeamMcpToken, MaskingAlgorithm, SaveConnectionGrantInput,
    SaveDataMaskingRuleInput, SaveTeamGroupInput, ScopedAccessAccumulator, TeamGroup, TeamMaskingPolicy,
    TeamMcpTokenInfo, TeamSessionInfo, TeamUser, UpdateTeamUserInput, DEFAULT_TENANT_ID, LOGIN_LOCKOUT_SECS,
    MAX_LOGIN_ATTEMPTS, MAX_MCP_TOKENS_PER_USER,
};
use super::principal::{PermSet, SensitivityLevel, TeamMcpMode, TeamRole};

const PG_IAM_BOOTSTRAP_LOCK_ID: i64 = 728_194_001;
const PG_IAM_SCHEMA_MIGRATION_LOCK_ID: i64 = 728_194_002;

#[derive(Clone)]
pub struct PgTeamIamStore {
    pg: ClusterPgBridge,
}

impl PgTeamIamStore {
    pub async fn open(pg: ClusterPgBridge) -> Result<Self, String> {
        pg.run_async(|pool| async move {
            let mut client = pool.get().await.map_err(|e| format!("IAM PostgreSQL checkout failed: {e}"))?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| format!("Failed to start IAM PostgreSQL migration transaction: {e}"))?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&PG_IAM_SCHEMA_MIGRATION_LOCK_ID])
                .await
                .map_err(|e| format!("Failed to acquire IAM PostgreSQL migration lock: {e}"))?;
            tx.batch_execute(
                    "CREATE TABLE IF NOT EXISTS team_users (
                         id TEXT PRIMARY KEY,
                         tenant_id TEXT NOT NULL DEFAULT 'default',
                         username TEXT NOT NULL,
                         display_name TEXT NOT NULL,
                         password_hash TEXT NOT NULL,
                         role TEXT NOT NULL,
                         enabled BIGINT NOT NULL DEFAULT 1,
                         must_change_password BIGINT NOT NULL DEFAULT 0,
                         mcp_mode TEXT NOT NULL DEFAULT 'disabled',
                         failed_attempts BIGINT NOT NULL DEFAULT 0,
                         locked_until BIGINT,
                         created_at BIGINT NOT NULL,
                         updated_at BIGINT NOT NULL
                     );
                     ALTER TABLE team_users ADD COLUMN IF NOT EXISTS mcp_mode TEXT NOT NULL DEFAULT 'disabled';
                     CREATE UNIQUE INDEX IF NOT EXISTS idx_team_users_username_lower
                         ON team_users (LOWER(username));

                     CREATE TABLE IF NOT EXISTS team_groups (
                         id TEXT PRIMARY KEY,
                         tenant_id TEXT NOT NULL DEFAULT 'default',
                         name TEXT NOT NULL,
                         description TEXT NOT NULL DEFAULT '',
                         mcp_mode TEXT NOT NULL DEFAULT 'disabled',
                         created_at BIGINT NOT NULL,
                         updated_at BIGINT NOT NULL
                     );
                     ALTER TABLE team_groups ADD COLUMN IF NOT EXISTS mcp_mode TEXT NOT NULL DEFAULT 'disabled';
                     CREATE UNIQUE INDEX IF NOT EXISTS idx_team_groups_name_lower
                         ON team_groups (LOWER(name));

                     CREATE TABLE IF NOT EXISTS team_group_members (
                         group_id TEXT NOT NULL REFERENCES team_groups(id) ON DELETE CASCADE,
                         user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                         added_at BIGINT NOT NULL,
                         PRIMARY KEY (group_id, user_id)
                     );

                     CREATE TABLE IF NOT EXISTS team_connection_grants (
                         id TEXT PRIMARY KEY,
                         tenant_id TEXT NOT NULL DEFAULT 'default',
                         connection_id TEXT NOT NULL,
                         subject_type TEXT NOT NULL,
                         subject_id TEXT NOT NULL,
                         db_scope_json TEXT NOT NULL,
                         schema_scope_json TEXT NOT NULL DEFAULT '\"*\"',
                         table_scope_json TEXT NOT NULL DEFAULT '\"*\"',
                         can_query BIGINT NOT NULL DEFAULT 1,
                         can_dml BIGINT NOT NULL DEFAULT 0,
                         can_ddl BIGINT NOT NULL DEFAULT 0,
                         can_export BIGINT NOT NULL DEFAULT 0,
                         can_admin BIGINT NOT NULL DEFAULT 0,
                         clearance_level BIGINT NOT NULL DEFAULT 1,
                         expires_at BIGINT,
                         created_by TEXT NOT NULL DEFAULT '',
                         created_at BIGINT NOT NULL,
                         updated_at BIGINT NOT NULL
                     );
                     ALTER TABLE team_connection_grants ADD COLUMN IF NOT EXISTS expires_at BIGINT;
                     ALTER TABLE team_connection_grants ADD COLUMN IF NOT EXISTS clearance_level BIGINT NOT NULL DEFAULT 1;
                     ALTER TABLE team_connection_grants ADD COLUMN IF NOT EXISTS schema_scope_json TEXT NOT NULL DEFAULT '\"*\"';
                     ALTER TABLE team_connection_grants ADD COLUMN IF NOT EXISTS table_scope_json TEXT NOT NULL DEFAULT '\"*\"';
                     CREATE INDEX IF NOT EXISTS idx_team_grants_subject
                         ON team_connection_grants(subject_type, subject_id);
                     CREATE INDEX IF NOT EXISTS idx_team_grants_conn
                         ON team_connection_grants(connection_id);
                     CREATE INDEX IF NOT EXISTS idx_team_grants_expires_at
                         ON team_connection_grants(expires_at);

                     CREATE TABLE IF NOT EXISTS team_user_saved_sql (
                         id TEXT PRIMARY KEY,
                         user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                         name TEXT NOT NULL,
                         sql_text TEXT NOT NULL,
                         connection_id TEXT,
                         database_name TEXT,
                         updated_at BIGINT NOT NULL
                     );

                     CREATE TABLE IF NOT EXISTS team_sessions (
                         token_hash TEXT PRIMARY KEY,
                         session_id TEXT NOT NULL UNIQUE,
                         user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                         client_ip TEXT,
                         user_agent TEXT,
                         created_at BIGINT NOT NULL,
                         last_seen_at BIGINT NOT NULL,
                         expires_at BIGINT NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_team_sessions_user
                         ON team_sessions(user_id);

                     CREATE TABLE IF NOT EXISTS team_mcp_tokens (
                         id TEXT PRIMARY KEY,
                         token_hash TEXT NOT NULL UNIQUE,
                         token_prefix TEXT NOT NULL,
                         user_id TEXT NOT NULL REFERENCES team_users(id) ON DELETE CASCADE,
                         name TEXT NOT NULL DEFAULT 'Default',
                         created_at BIGINT NOT NULL,
                         last_used_at BIGINT,
                         expires_at BIGINT
                     );
                     CREATE INDEX IF NOT EXISTS idx_team_mcp_tokens_user
                         ON team_mcp_tokens(user_id);

                     CREATE TABLE IF NOT EXISTS team_masking_rules (
                         id TEXT PRIMARY KEY,
                         tenant_id TEXT NOT NULL DEFAULT 'default',
                         connection_id TEXT NOT NULL DEFAULT '*',
                         database_name TEXT NOT NULL DEFAULT '*',
                         schema_name TEXT NOT NULL DEFAULT '*',
                         table_name TEXT NOT NULL DEFAULT '*',
                         column_expr TEXT NOT NULL,
                         target_users_json TEXT NOT NULL DEFAULT '[]',
                         sensitivity_level BIGINT NOT NULL DEFAULT 3,
                         algorithm TEXT NOT NULL DEFAULT 'partial',
                         enabled BIGINT NOT NULL DEFAULT 1,
                         description TEXT NOT NULL DEFAULT '',
                         created_by TEXT NOT NULL DEFAULT '',
                         created_at BIGINT NOT NULL,
                         updated_at BIGINT NOT NULL
                     );
                     ALTER TABLE team_masking_rules
                         ADD COLUMN IF NOT EXISTS target_users_json TEXT NOT NULL DEFAULT '[]';
                     CREATE INDEX IF NOT EXISTS idx_team_masking_rules_conn
                         ON team_masking_rules(connection_id);

                     CREATE TABLE IF NOT EXISTS team_kv_settings (
                         key TEXT PRIMARY KEY,
                         value_text TEXT NOT NULL,
                         updated_at BIGINT NOT NULL
                     );",
                )
                .await
                .map_err(|e| format!("Failed to initialize PostgreSQL IAM schema: {e}"))?;
            tx.commit()
                .await
                .map_err(|e| format!("Failed to commit PostgreSQL IAM schema migration: {e}"))?;
            Ok(())
        })
        .await?;
        Ok(Self { pg })
    }

    pub fn has_any_users(&self) -> Result<bool, String> {
        self.pg.run_sync(|pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let row = client.query_one("SELECT COUNT(1) FROM team_users", &[]).await.map_err(|e| e.to_string())?;
            let count: i64 = row.get(0);
            Ok(count > 0)
        })
    }

    pub fn bootstrap_admin(&self, username: &str, password: &str) -> Result<TeamUser, String> {
        let username = validate_username(username)?;
        let password_hash = hash_password(password)?;
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&PG_IAM_BOOTSTRAP_LOCK_ID])
                .await
                .map_err(|e| e.to_string())?;
            let existing: i64 =
                tx.query_one("SELECT COUNT(1) FROM team_users", &[]).await.map_err(|e| e.to_string())?.get(0);
            if existing > 0 {
                return Err("Admin bootstrap denied: users already exist".to_string());
            }
            let id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO team_users
                 (id, tenant_id, username, display_name, password_hash, role, enabled, must_change_password, mcp_mode, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, 'admin', 1, 0, 'inherit', $6, $6)",
                &[&id, &DEFAULT_TENANT_ID, &username, &username, &password_hash, &now],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(TeamUser {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                username: username.clone(),
                display_name: username,
                role: TeamRole::Admin,
                enabled: true,
                must_change_password: false,
                created_at: now,
                updated_at: now,
                group_ids: Vec::new(),
                mcp_mode: TeamMcpMode::Inherit,
                effective_mcp_mode: TeamMcpMode::Inherit,
            })
        })
    }

    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        client_ip: Option<&str>,
        user_agent: Option<&str>,
        session_ttl_secs: i64,
    ) -> Result<(TeamUser, String, String), AuthFailure> {
        let trimmed_user = username.trim().to_string();
        let pwd = password.to_string();
        let cip = client_ip.map(str::to_string);
        let ua = user_agent.map(str::to_string);
        let now = now_unix_secs();

        self.pg
            .run_sync(move |pool| async move {
                let client = pool.get().await.map_err(|e| e.to_string())?;
                let total_users: i64 =
                    client.query_one("SELECT COUNT(1) FROM team_users", &[]).await.map_err(|e| e.to_string())?.get(0);
                if total_users == 0 {
                    return Ok(Err(AuthFailure::SetupRequired));
                }
                if trimmed_user.is_empty() {
                    return Ok(Err(AuthFailure::InvalidCredentials));
                }

                let row = client
                    .query_opt(
                        "SELECT id, tenant_id, username, display_name, password_hash, role, enabled, must_change_password,
                                failed_attempts, locked_until, created_at, updated_at, mcp_mode
                         FROM team_users
                         WHERE LOWER(username) = LOWER($1)",
                        &[&trimmed_user],
                    )
                    .await
                    .map_err(|e| e.to_string())?;

                let Some(row) = row else {
                    return Ok(Err(AuthFailure::InvalidCredentials));
                };

                let id: String = row.get(0);
                let tenant_id: String = row.get(1);
                let uname: String = row.get(2);
                let display_name: String = row.get(3);
                let pwd_hash: String = row.get(4);
                let role_str: String = row.get(5);
                let enabled = row.get::<_, i64>(6) != 0;
                let must_change_pwd = row.get::<_, i64>(7) != 0;
                let failed_attempts: i64 = row.get(8);
                let locked_until: Option<i64> = row.get(9);
                let created_at: i64 = row.get(10);
                let updated_at: i64 = row.get(11);
                let mcp_mode_str: String = row.get(12);

                if !enabled {
                    return Ok(Err(AuthFailure::Disabled));
                }
                if let Some(until) = locked_until {
                    if until > now {
                        return Ok(Err(AuthFailure::Locked { retry_after_secs: until - now }));
                    }
                }

                let valid = verify_password_hash(&pwd, &pwd_hash)?;
                if !valid {
                    let next_fails = failed_attempts + 1;
                    if next_fails >= MAX_LOGIN_ATTEMPTS {
                        let lock_until = now + LOGIN_LOCKOUT_SECS;
                        client
                            .execute(
                                "UPDATE team_users SET failed_attempts = 0, locked_until = $1 WHERE id = $2",
                                &[&lock_until, &id],
                            )
                            .await
                            .map_err(|e| e.to_string())?;
                    } else {
                        client
                            .execute(
                                "UPDATE team_users SET failed_attempts = $1 WHERE id = $2",
                                &[&next_fails, &id],
                            )
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    return Ok(Err(AuthFailure::InvalidCredentials));
                }

                client
                    .execute("UPDATE team_users SET failed_attempts = 0, locked_until = NULL WHERE id = $1", &[&id])
                    .await
                    .map_err(|e| e.to_string())?;

                let _ = client.execute("DELETE FROM team_sessions WHERE expires_at <= $1", &[&now]).await;

                let raw_token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
                let token_hash = hash_session_token(&raw_token);
                let session_id = Uuid::new_v4().to_string();
                let expires_at = now + session_ttl_secs.max(300);

                client
                    .execute(
                        "INSERT INTO team_sessions
                         (token_hash, session_id, user_id, client_ip, user_agent, created_at, last_seen_at, expires_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $6, $7)",
                        &[&token_hash, &session_id, &id, &cip, &ua, &now, &expires_at],
                    )
                    .await
                    .map_err(|e| e.to_string())?;

                let (group_ids, group_mcp) = load_user_groups_and_mcp_pg(&client, &id).await?;
                let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
                let mcp_mode = TeamMcpMode::from_str_name(&mcp_mode_str).unwrap_or(TeamMcpMode::Disabled);
                let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
                let user = TeamUser {
                    id,
                    tenant_id,
                    username: uname,
                    display_name,
                    role,
                    enabled,
                    must_change_password: must_change_pwd,
                    created_at,
                    updated_at,
                    group_ids,
                    mcp_mode,
                    effective_mcp_mode,
                };
                Ok(Ok((user, raw_token, session_id)))
            })
            .unwrap_or_else(|e| Err(AuthFailure::Internal(e)))
    }

    pub fn create_session_for_user(
        &self,
        user_id: &str,
        client_ip: Option<&str>,
        user_agent: Option<&str>,
        session_ttl_secs: i64,
    ) -> Result<(String, String), String> {
        let uid = user_id.to_string();
        let cip = client_ip.map(str::to_string);
        let ua = user_agent.map(str::to_string);
        let now = now_unix_secs();
        let raw_token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let token_hash = hash_session_token(&raw_token);
        let session_id = Uuid::new_v4().to_string();
        let expires_at = now + session_ttl_secs.max(300);

        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "INSERT INTO team_sessions
                     (token_hash, session_id, user_id, client_ip, user_agent, created_at, last_seen_at, expires_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $6, $7)",
                    &[&token_hash, &session_id, &uid, &cip, &ua, &now, &expires_at],
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok((raw_token, session_id))
        })
    }

    pub fn resolve_session(
        &self,
        raw_token: &str,
        idle_timeout_secs: i64,
    ) -> Result<Option<(TeamUser, TeamSessionInfo)>, String> {
        if raw_token.trim().is_empty() {
            return Ok(None);
        }
        let token_hash = hash_session_token(raw_token);
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let row = client
                .query_opt(
                    "SELECT s.session_id, s.user_id, s.client_ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at,
                            u.tenant_id, u.username, u.display_name, u.role, u.enabled, u.must_change_password,
                            u.created_at, u.updated_at, u.mcp_mode
                     FROM team_sessions s
                     JOIN team_users u ON u.id = s.user_id
                     WHERE s.token_hash = $1",
                    &[&token_hash],
                )
                .await
                .map_err(|e| e.to_string())?;

            let Some(row) = row else {
                return Ok(None);
            };

            let session_id: String = row.get(0);
            let user_id: String = row.get(1);
            let client_ip: Option<String> = row.get(2);
            let user_agent: Option<String> = row.get(3);
            let s_created: i64 = row.get(4);
            let last_seen: i64 = row.get(5);
            let expires_at: i64 = row.get(6);
            let tenant_id: String = row.get(7);
            let username: String = row.get(8);
            let display_name: String = row.get(9);
            let role_str: String = row.get(10);
            let enabled = row.get::<_, i64>(11) != 0;
            let must_change_password = row.get::<_, i64>(12) != 0;
            let u_created: i64 = row.get(13);
            let u_updated: i64 = row.get(14);
            let mcp_mode_str: String = row.get(15);

            let idle_expired = idle_timeout_secs > 0 && now.saturating_sub(last_seen) > idle_timeout_secs;
            if !enabled || expires_at <= now || idle_expired {
                let _ = client.execute("DELETE FROM team_sessions WHERE token_hash = $1", &[&token_hash]).await;
                return Ok(None);
            }

            let effective_last_seen = if now.saturating_sub(last_seen) >= 30 {
                let _ = client
                    .execute("UPDATE team_sessions SET last_seen_at = $1 WHERE token_hash = $2", &[&now, &token_hash])
                    .await;
                now
            } else {
                last_seen
            };

            let (group_ids, group_mcp) = load_user_groups_and_mcp_pg(&client, &user_id).await?;
            let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
            let mcp_mode = TeamMcpMode::from_str_name(&mcp_mode_str).unwrap_or(TeamMcpMode::Disabled);
            let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
            let user = TeamUser {
                id: user_id.clone(),
                tenant_id,
                username: username.clone(),
                display_name: display_name.clone(),
                role,
                enabled,
                must_change_password,
                created_at: u_created,
                updated_at: u_updated,
                group_ids,
                mcp_mode,
                effective_mcp_mode,
            };
            let session = TeamSessionInfo {
                session_id,
                user_id,
                username,
                display_name,
                role,
                client_ip,
                user_agent,
                created_at: s_created,
                last_seen_at: effective_last_seen,
                expires_at,
            };
            Ok(Some((user, session)))
        })
    }

    pub fn revoke_session_by_token(&self, raw_token: &str) -> Result<Option<String>, String> {
        let token_hash = hash_session_token(raw_token);
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let row = client
                .query_opt("DELETE FROM team_sessions WHERE token_hash = $1 RETURNING session_id", &[&token_hash])
                .await
                .map_err(|e| e.to_string())?;
            Ok(row.map(|r| r.get::<_, String>(0)))
        })
    }

    pub fn revoke_session_by_id(&self, session_id: &str) -> Result<bool, String> {
        let sid = session_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let changed = client
                .execute("DELETE FROM team_sessions WHERE session_id = $1", &[&sid])
                .await
                .map_err(|e| e.to_string())?;
            Ok(changed > 0)
        })
    }

    pub fn list_active_sessions(&self) -> Result<Vec<TeamSessionInfo>, String> {
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let _ = client.execute("DELETE FROM team_sessions WHERE expires_at <= $1", &[&now]).await;
            let rows = client
                .query(
                    "SELECT s.session_id, s.user_id, u.username, u.display_name, u.role,
                            s.client_ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at
                     FROM team_sessions s
                     JOIN team_users u ON u.id = s.user_id
                     ORDER BY s.last_seen_at DESC",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let role_str: String = row.get(4);
                out.push(TeamSessionInfo {
                    session_id: row.get(0),
                    user_id: row.get(1),
                    username: row.get(2),
                    display_name: row.get(3),
                    role: TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member),
                    client_ip: row.get(5),
                    user_agent: row.get(6),
                    created_at: row.get(7),
                    last_seen_at: row.get(8),
                    expires_at: row.get(9),
                });
            }
            Ok(out)
        })
    }

    pub fn change_own_password(
        &self,
        user_id: &str,
        old_password: &str,
        new_password: &str,
        keep_session_id: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let uid = user_id.to_string();
        let old_pwd = old_password.to_string();
        let new_hash = hash_password(new_password)?;
        let keep = keep_session_id.map(str::to_string);
        let now = now_unix_secs();

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let row = tx
                .query_opt("SELECT password_hash FROM team_users WHERE id = $1 FOR UPDATE", &[&uid])
                .await
                .map_err(|e| e.to_string())?;
            let Some(row) = row else {
                return Err("User not found".to_string());
            };
            let current_hash: String = row.get(0);
            if !verify_password_hash(&old_pwd, &current_hash)? {
                return Err("Incorrect current password".to_string());
            }
            tx.execute(
                "UPDATE team_users SET password_hash = $1, must_change_password = 0, updated_at = $2 WHERE id = $3",
                &[&new_hash, &now, &uid],
            )
            .await
            .map_err(|e| e.to_string())?;
            let revoked = revoke_user_sessions_pg_tx(&tx, &uid, keep.as_deref()).await?;
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(revoked)
        })
    }

    pub fn admin_reset_password(
        &self,
        user_id: &str,
        new_password: &str,
        must_change_password: bool,
    ) -> Result<Vec<String>, String> {
        let uid = user_id.to_string();
        let new_hash = hash_password(new_password)?;
        let must_flag = i64::from(must_change_password);
        let now = now_unix_secs();

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let updated = tx
                .execute(
                    "UPDATE team_users
                     SET password_hash = $1, must_change_password = $2, failed_attempts = 0, locked_until = NULL, updated_at = $3
                     WHERE id = $4",
                    &[&new_hash, &must_flag, &now, &uid],
                )
                .await
                .map_err(|e| e.to_string())?;
            if updated == 0 {
                return Err("User not found".to_string());
            }
            let revoked = revoke_user_sessions_pg_tx(&tx, &uid, None).await?;
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(revoked)
        })
    }

    pub fn list_users(&self) -> Result<Vec<TeamUser>, String> {
        self.pg.run_sync(|pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let mut memberships: HashMap<String, (Vec<String>, TeamMcpMode)> = HashMap::new();
            let m_rows = client
                .query(
                    "SELECT m.user_id, m.group_id, g.mcp_mode
                     FROM team_group_members m
                     JOIN team_groups g ON g.id = m.group_id
                     ORDER BY m.group_id",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
            for r in m_rows {
                let uid: String = r.get(0);
                let gid: String = r.get(1);
                let g_mcp_raw: String = r.get(2);
                let g_mcp = TeamMcpMode::from_str_name(&g_mcp_raw).unwrap_or(TeamMcpMode::Disabled);
                let entry = memberships.entry(uid).or_insert_with(|| (Vec::new(), TeamMcpMode::Disabled));
                entry.0.push(gid);
                entry.1 = entry.1.merge(g_mcp);
            }

            let rows = client
                .query(
                    "SELECT id, tenant_id, username, display_name, role, enabled, must_change_password, created_at, updated_at, mcp_mode
                     FROM team_users ORDER BY created_at ASC",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let id: String = row.get(0);
                let role_str: String = row.get(4);
                let enabled = row.get::<_, i64>(5) != 0;
                let mcp_raw: String = row.get(9);
                let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
                let mcp_mode = TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled);
                let (group_ids, group_mcp) = memberships.remove(&id).unwrap_or_default();
                let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
                out.push(TeamUser {
                    group_ids,
                    id,
                    tenant_id: row.get(1),
                    username: row.get(2),
                    display_name: row.get(3),
                    role,
                    enabled,
                    must_change_password: row.get::<_, i64>(6) != 0,
                    created_at: row.get(7),
                    updated_at: row.get(8),
                    mcp_mode,
                    effective_mcp_mode,
                });
            }
            Ok(out)
        })
    }

    pub fn get_user_by_id(&self, user_id: &str) -> Result<Option<TeamUser>, String> {
        let uid = user_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            load_user_by_id_pg(&client, &uid).await
        })
    }

    pub fn create_user(&self, input: CreateTeamUserInput) -> Result<TeamUser, String> {
        let username = validate_username(&input.username)?;
        let display_name =
            input.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&username).to_string();
        let password_hash = hash_password(&input.password)?;
        let mcp_mode = if input.role.can_access_databases() {
            input.mcp_mode.unwrap_or(TeamMcpMode::Disabled)
        } else {
            TeamMcpMode::Disabled
        };
        let now = now_unix_secs();
        let id = Uuid::new_v4().to_string();

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let exists = tx
                .query_opt("SELECT id FROM team_users WHERE LOWER(username) = LOWER($1)", &[&username])
                .await
                .map_err(|e| e.to_string())?;
            if exists.is_some() {
                return Err(format!("Username '{username}' already exists"));
            }
            let role_s = input.role.as_str();
            let enabled_i = i64::from(input.enabled);
            let must_i = i64::from(input.must_change_password);
            let mcp_s = mcp_mode.as_str();
            tx.execute(
                "INSERT INTO team_users
                 (id, tenant_id, username, display_name, password_hash, role, enabled, must_change_password, mcp_mode, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)",
                &[&id, &DEFAULT_TENANT_ID, &username, &display_name, &password_hash, &role_s, &enabled_i, &must_i, &mcp_s, &now],
            )
            .await
            .map_err(|e| e.to_string())?;

            for gid in &input.group_ids {
                tx.execute(
                    "INSERT INTO team_group_members (group_id, user_id, added_at)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (group_id, user_id) DO NOTHING",
                    &[gid, &id, &now],
                )
                .await
                .map_err(|e| format!("Invalid group '{gid}': {e}"))?;
            }
            tx.commit().await.map_err(|e| e.to_string())?;
            let (group_ids, group_mcp) = load_user_groups_and_mcp_pg(&client, &id).await?;
            let effective_mcp_mode = resolve_effective_mcp_mode(input.role, input.enabled, mcp_mode, group_mcp);
            Ok(TeamUser {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                username,
                display_name,
                role: input.role,
                enabled: input.enabled,
                must_change_password: input.must_change_password,
                created_at: now,
                updated_at: now,
                group_ids,
                mcp_mode,
                effective_mcp_mode,
            })
        })
    }

    pub fn update_user(&self, user_id: &str, input: UpdateTeamUserInput) -> Result<(TeamUser, Vec<String>), String> {
        let uid = user_id.to_string();
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let row = tx
                .query_opt(
                    "SELECT tenant_id, username, display_name, role, enabled, must_change_password, created_at, mcp_mode
                     FROM team_users WHERE id = $1 FOR UPDATE",
                    &[&uid],
                )
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User not found".to_string())?;

            let tenant_id: String = row.get(0);
            let username: String = row.get(1);
            let cur_display: String = row.get(2);
            let cur_role_str: String = row.get(3);
            let cur_enabled = row.get::<_, i64>(4) != 0;
            let cur_must_change = row.get::<_, i64>(5) != 0;
            let created_at: i64 = row.get(6);
            let cur_mcp_str: String = row.get(7);

            let cur_role = TeamRole::from_str_name(&cur_role_str).unwrap_or(TeamRole::Member);
            let cur_mcp = TeamMcpMode::from_str_name(&cur_mcp_str).unwrap_or(TeamMcpMode::Disabled);
            let next_role = input.role.unwrap_or(cur_role);
            let next_enabled = input.enabled.unwrap_or(cur_enabled);
            let next_display =
                input.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&cur_display).to_string();
            let next_must_change = input.must_change_password.unwrap_or(cur_must_change);
            let next_mcp = if next_role.can_access_databases() {
                input.mcp_mode.unwrap_or(cur_mcp)
            } else {
                TeamMcpMode::Disabled
            };

            if cur_role == TeamRole::Admin && cur_enabled && (next_role != TeamRole::Admin || !next_enabled) {
                let other_admins: i64 = tx
                    .query_one(
                        "SELECT COUNT(1) FROM team_users WHERE role = 'admin' AND enabled = 1 AND id != $1",
                        &[&uid],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    .get(0);
                if other_admins == 0 {
                    return Err("Cannot disable or demote the last active administrator".to_string());
                }
            }

            let role_s = next_role.as_str();
            let enabled_i = i64::from(next_enabled);
            let must_i = i64::from(next_must_change);
            let mcp_s = next_mcp.as_str();
            tx.execute(
                "UPDATE team_users
                 SET display_name = $1, role = $2, enabled = $3, must_change_password = $4, mcp_mode = $5, updated_at = $6
                 WHERE id = $7",
                &[&next_display, &role_s, &enabled_i, &must_i, &mcp_s, &now, &uid],
            )
            .await
            .map_err(|e| e.to_string())?;

            if let Some(ref group_ids) = input.group_ids {
                tx.execute("DELETE FROM team_group_members WHERE user_id = $1", &[&uid])
                    .await
                    .map_err(|e| e.to_string())?;
                for gid in group_ids {
                    tx.execute(
                        "INSERT INTO team_group_members (group_id, user_id, added_at)
                         VALUES ($1, $2, $3)
                         ON CONFLICT (group_id, user_id) DO NOTHING",
                        &[gid, &uid, &now],
                    )
                    .await
                    .map_err(|e| format!("Invalid group '{gid}': {e}"))?;
                }
            }

            let revoked = if !next_enabled || next_role != cur_role {
                revoke_user_sessions_pg_tx(&tx, &uid, None).await?
            } else {
                Vec::new()
            };

            tx.commit().await.map_err(|e| e.to_string())?;
            let (group_ids, group_mcp) = load_user_groups_and_mcp_pg(&client, &uid).await?;
            let effective_mcp_mode = resolve_effective_mcp_mode(next_role, next_enabled, next_mcp, group_mcp);
            Ok((
                TeamUser {
                    id: uid,
                    tenant_id,
                    username,
                    display_name: next_display,
                    role: next_role,
                    enabled: next_enabled,
                    must_change_password: next_must_change,
                    created_at,
                    updated_at: now,
                    group_ids,
                    mcp_mode: next_mcp,
                    effective_mcp_mode,
                },
                revoked,
            ))
        })
    }

    pub fn delete_user(&self, user_id: &str) -> Result<Vec<String>, String> {
        let uid = user_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let row = tx
                .query_opt("SELECT role, enabled FROM team_users WHERE id = $1 FOR UPDATE", &[&uid])
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User not found".to_string())?;
            let role_str: String = row.get(0);
            let enabled = row.get::<_, i64>(1) != 0;
            if role_str == "admin" && enabled {
                let other_admins: i64 = tx
                    .query_one(
                        "SELECT COUNT(1) FROM team_users WHERE role = 'admin' AND enabled = 1 AND id != $1",
                        &[&uid],
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    .get(0);
                if other_admins == 0 {
                    return Err("Cannot delete the last active administrator".to_string());
                }
            }
            let revoked = revoke_user_sessions_pg_tx(&tx, &uid, None).await?;
            tx.execute("DELETE FROM team_connection_grants WHERE subject_type = 'user' AND subject_id = $1", &[&uid])
                .await
                .map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM team_users WHERE id = $1", &[&uid]).await.map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(revoked)
        })
    }

    pub fn list_groups(&self) -> Result<Vec<TeamGroup>, String> {
        self.pg.run_sync(|pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let mut members_map: HashMap<String, Vec<String>> = HashMap::new();
            let m_rows = client
                .query("SELECT group_id, user_id FROM team_group_members ORDER BY added_at ASC", &[])
                .await
                .map_err(|e| e.to_string())?;
            for r in m_rows {
                members_map.entry(r.get::<_, String>(0)).or_default().push(r.get::<_, String>(1));
            }
            let rows = client
                .query(
                    "SELECT id, tenant_id, name, description, created_at, updated_at, mcp_mode
                     FROM team_groups ORDER BY name ASC",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let id: String = row.get(0);
                let mcp_raw: String = row.get(6);
                out.push(TeamGroup {
                    member_user_ids: members_map.remove(&id).unwrap_or_default(),
                    id,
                    tenant_id: row.get(1),
                    name: row.get(2),
                    description: row.get(3),
                    mcp_mode: TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled),
                    created_at: row.get(4),
                    updated_at: row.get(5),
                });
            }
            Ok(out)
        })
    }

    pub fn create_group(&self, input: SaveTeamGroupInput) -> Result<TeamGroup, String> {
        let name = input.name.trim().to_string();
        if name.is_empty() || name.len() > 64 {
            return Err("Group name must be between 1 and 64 characters".to_string());
        }
        let desc = input.description.trim().to_string();
        let mcp_mode = input.mcp_mode;
        let mcp_s = mcp_mode.as_str().to_string();
        let members = input.member_user_ids;
        let now = now_unix_secs();
        let id = Uuid::new_v4().to_string();

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO team_groups (id, tenant_id, name, description, mcp_mode, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $6)",
                &[&id, &DEFAULT_TENANT_ID, &name, &desc, &mcp_s, &now],
            )
            .await
            .map_err(|e| format!("Failed to create group: {e}"))?;
            let mut dedup = Vec::new();
            for uid in &members {
                if !dedup.contains(uid) {
                    tx.execute(
                        "INSERT INTO team_group_members (group_id, user_id, added_at) VALUES ($1, $2, $3)",
                        &[&id, uid, &now],
                    )
                    .await
                    .map_err(|e| format!("Invalid user '{uid}': {e}"))?;
                    dedup.push(uid.clone());
                }
            }
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(TeamGroup {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                name,
                description: desc,
                member_user_ids: dedup,
                mcp_mode,
                created_at: now,
                updated_at: now,
            })
        })
    }

    pub fn update_group(&self, group_id: &str, input: SaveTeamGroupInput) -> Result<TeamGroup, String> {
        let name = input.name.trim().to_string();
        if name.is_empty() || name.len() > 64 {
            return Err("Group name must be between 1 and 64 characters".to_string());
        }
        let gid = group_id.to_string();
        let desc = input.description.trim().to_string();
        let mcp_mode = input.mcp_mode;
        let mcp_s = mcp_mode.as_str().to_string();
        let members = input.member_user_ids;
        let now = now_unix_secs();

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let created_at: i64 = tx
                .query_opt("SELECT created_at FROM team_groups WHERE id = $1 FOR UPDATE", &[&gid])
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Group not found".to_string())?
                .get(0);
            tx.execute(
                "UPDATE team_groups SET name = $1, description = $2, mcp_mode = $3, updated_at = $4 WHERE id = $5",
                &[&name, &desc, &mcp_s, &now, &gid],
            )
            .await
            .map_err(|e| format!("Failed to update group: {e}"))?;
            tx.execute("DELETE FROM team_group_members WHERE group_id = $1", &[&gid])
                .await
                .map_err(|e| e.to_string())?;
            let mut dedup = Vec::new();
            for uid in &members {
                if !dedup.contains(uid) {
                    tx.execute(
                        "INSERT INTO team_group_members (group_id, user_id, added_at) VALUES ($1, $2, $3)",
                        &[&gid, uid, &now],
                    )
                    .await
                    .map_err(|e| format!("Invalid user '{uid}': {e}"))?;
                    dedup.push(uid.clone());
                }
            }
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(TeamGroup {
                id: gid,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                name,
                description: desc,
                member_user_ids: dedup,
                mcp_mode,
                created_at,
                updated_at: now,
            })
        })
    }

    pub fn delete_group(&self, group_id: &str) -> Result<(), String> {
        let gid = group_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM team_connection_grants WHERE subject_type = 'group' AND subject_id = $1", &[&gid])
                .await
                .map_err(|e| e.to_string())?;
            let deleted =
                tx.execute("DELETE FROM team_groups WHERE id = $1", &[&gid]).await.map_err(|e| e.to_string())?;
            if deleted == 0 {
                return Err("Group not found".to_string());
            }
            tx.commit().await.map_err(|e| e.to_string())
        })
    }

    pub fn list_grants(&self, connection_id: Option<&str>) -> Result<Vec<ConnectionGrant>, String> {
        let cid_opt = connection_id.map(str::to_string);
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let rows = if let Some(ref cid) = cid_opt {
                client
                    .query(
                        "SELECT id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                                can_query, can_dml, can_ddl, can_export, can_admin, created_by, created_at, updated_at, expires_at,
                                COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                         FROM team_connection_grants WHERE connection_id = $1 ORDER BY updated_at DESC",
                        &[cid],
                    )
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                client
                    .query(
                        "SELECT id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                                can_query, can_dml, can_ddl, can_export, can_admin, created_by, created_at, updated_at, expires_at,
                                COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                         FROM team_connection_grants ORDER BY updated_at DESC",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let st_raw: String = row.get(3);
                let scope_raw: String = row.get(5);
                let schema_raw: String = row.get(16);
                let table_raw: String = row.get(17);
                let (all_databases, databases) = decode_db_scope(&scope_raw);
                let (all_schemas, schemas) = decode_object_scope(&schema_raw);
                let (all_tables, tables) = decode_object_scope(&table_raw);
                out.push(ConnectionGrant {
                    id: row.get(0),
                    tenant_id: row.get(1),
                    connection_id: row.get(2),
                    subject_type: GrantSubjectType::from_str_name(&st_raw).unwrap_or(GrantSubjectType::User),
                    subject_id: row.get(4),
                    all_databases,
                    databases,
                    all_schemas,
                    schemas,
                    all_tables,
                    tables,
                    perms: PermSet {
                        can_query: row.get::<_, i64>(6) != 0,
                        can_dml: row.get::<_, i64>(7) != 0,
                        can_ddl: row.get::<_, i64>(8) != 0,
                        can_export: row.get::<_, i64>(9) != 0,
                        can_admin: row.get::<_, i64>(10) != 0,
                    },
                    clearance_level: SensitivityLevel::from_i64(row.get::<_, i64>(15)),
                    expires_at: row.get(14),
                    created_by: row.get(11),
                    created_at: row.get(12),
                    updated_at: row.get(13),
                });
            }
            Ok(out)
        })
    }

    pub fn upsert_grant(
        &self,
        input: SaveConnectionGrantInput,
        actor_username: &str,
    ) -> Result<ConnectionGrant, String> {
        let cid = input.connection_id.trim().to_string();
        let sid = input.subject_id.trim().to_string();
        if cid.is_empty() || sid.is_empty() {
            return Err("connection_id and subject_id are required".to_string());
        }
        if !input.perms.any() {
            return Err("At least one operation permission must be granted".to_string());
        }
        let scope_json = encode_db_scope(input.all_databases, &input.databases);
        let (all_databases, databases) = decode_db_scope(&scope_json);
        if !all_databases && databases.is_empty() {
            return Err("Select either all databases ('*') or at least one database name".to_string());
        }
        let schema_scope_json = encode_object_scope(input.all_schemas, &input.schemas);
        let (all_schemas, schemas) = decode_object_scope(&schema_scope_json);
        if !all_schemas && schemas.is_empty() {
            return Err("Select either all schemas ('*') or at least one schema name".to_string());
        }
        let table_scope_json = encode_object_scope(input.all_tables, &input.tables);
        let (all_tables, tables) = decode_object_scope(&table_scope_json);
        if !all_tables && tables.is_empty() {
            return Err("Select either all tables ('*') or at least one table name or pattern".to_string());
        }
        let explicit_id = input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        let actor = actor_username.to_string();
        let subject_type = input.subject_type;
        let subject_type_s = subject_type.as_str().to_string();
        let perms = input.perms;
        let clearance_level = input.clearance_level;
        let clearance_i64 = clearance_level.as_i64();
        let now = now_unix_secs();
        let expires_at = input.expires_at;
        if let Some(exp) = expires_at {
            if exp <= now {
                return Err("Grant expiration time must be in the future".to_string());
            }
        }
        let expires_key: i64 = expires_at.unwrap_or(-1);

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;

            let existing_by_id = if let Some(ref edit_id) = explicit_id {
                tx.query_opt("SELECT id, created_at FROM team_connection_grants WHERE id = $1 FOR UPDATE", &[edit_id])
                    .await
                    .map_err(|e| e.to_string())?
                    .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1)))
            } else {
                None
            };

            let target_row = if let Some(found) = existing_by_id {
                Some(found)
            } else {
                tx.query_opt(
                    "SELECT id, created_at FROM team_connection_grants
                     WHERE connection_id = $1 AND subject_type = $2 AND subject_id = $3
                       AND db_scope_json = $4 AND COALESCE(schema_scope_json, '\"*\"') = $5
                       AND COALESCE(table_scope_json, '\"*\"') = $6 AND COALESCE(expires_at, -1::BIGINT) = $7
                     FOR UPDATE",
                    &[&cid, &subject_type_s, &sid, &scope_json, &schema_scope_json, &table_scope_json, &expires_key],
                )
                .await
                .map_err(|e| e.to_string())?
                .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1)))
            };

            let pq = i64::from(perms.can_query);
            let pdm = i64::from(perms.can_dml);
            let pdd = i64::from(perms.can_ddl);
            let pex = i64::from(perms.can_export);
            let pad = i64::from(perms.can_admin);

            let (id, created_at) = match target_row {
                Some((existing_id, created)) => {
                    tx.execute(
                        "UPDATE team_connection_grants
                         SET connection_id = $1, subject_type = $2, subject_id = $3, db_scope_json = $4,
                             schema_scope_json = $5, table_scope_json = $6,
                             can_query = $7, can_dml = $8, can_ddl = $9, can_export = $10, can_admin = $11,
                             expires_at = $12, clearance_level = $13, updated_at = $14
                         WHERE id = $15",
                        &[
                            &cid,
                            &subject_type_s,
                            &sid,
                            &scope_json,
                            &schema_scope_json,
                            &table_scope_json,
                            &pq,
                            &pdm,
                            &pdd,
                            &pex,
                            &pad,
                            &expires_at,
                            &clearance_i64,
                            &now,
                            &existing_id,
                        ],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    tx.execute(
                        "DELETE FROM team_connection_grants
                         WHERE connection_id = $1 AND subject_type = $2 AND subject_id = $3
                           AND db_scope_json = $4 AND COALESCE(schema_scope_json, '\"*\"') = $5
                           AND COALESCE(table_scope_json, '\"*\"') = $6 AND COALESCE(expires_at, -1::BIGINT) = $7 AND id != $8",
                        &[
                            &cid,
                            &subject_type_s,
                            &sid,
                            &scope_json,
                            &schema_scope_json,
                            &table_scope_json,
                            &expires_key,
                            &existing_id,
                        ],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    (existing_id, created)
                }
                None => {
                    let new_id = explicit_id.unwrap_or_else(|| Uuid::new_v4().to_string());
                    tx.execute(
                        "INSERT INTO team_connection_grants
                         (id, tenant_id, connection_id, subject_type, subject_id, db_scope_json,
                          schema_scope_json, table_scope_json,
                          can_query, can_dml, can_ddl, can_export, can_admin, expires_at, clearance_level,
                          created_by, created_at, updated_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $17)",
                        &[
                            &new_id,
                            &DEFAULT_TENANT_ID,
                            &cid,
                            &subject_type_s,
                            &sid,
                            &scope_json,
                            &schema_scope_json,
                            &table_scope_json,
                            &pq,
                            &pdm,
                            &pdd,
                            &pex,
                            &pad,
                            &expires_at,
                            &clearance_i64,
                            &actor,
                            &now,
                        ],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    (new_id, now)
                }
            };

            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(ConnectionGrant {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                connection_id: cid,
                subject_type,
                subject_id: sid,
                all_databases,
                databases,
                all_schemas,
                schemas,
                all_tables,
                tables,
                perms,
                clearance_level,
                expires_at,
                created_by: actor,
                created_at,
                updated_at: now,
            })
        })
    }

    pub fn delete_grant(&self, grant_id: &str) -> Result<bool, String> {
        let gid = grant_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let deleted = client
                .execute("DELETE FROM team_connection_grants WHERE id = $1", &[&gid])
                .await
                .map_err(|e| e.to_string())?;
            Ok(deleted > 0)
        })
    }

    pub fn delete_expired_grants_at(&self, now_secs: i64) -> Result<usize, String> {
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let deleted = client
                .execute(
                    "DELETE FROM team_connection_grants WHERE expires_at IS NOT NULL AND expires_at <= $1",
                    &[&now_secs],
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(deleted as usize)
        })
    }

    pub fn effective_access_at(
        &self,
        user_id: &str,
        role: TeamRole,
        connection_id: &str,
        now_secs: i64,
    ) -> Result<EffectiveConnectionAccess, String> {
        if role == TeamRole::Admin {
            return Ok(EffectiveConnectionAccess::full_admin(connection_id));
        }
        if !role.can_access_databases() {
            return Ok(EffectiveConnectionAccess::denied(connection_id));
        }
        let uid = user_id.to_string();
        let cid = connection_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let rows = client
                .query(
                    "SELECT db_scope_json, can_query, can_dml, can_ddl, can_export, can_admin, expires_at,
                            COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                     FROM team_connection_grants
                     WHERE connection_id = $1
                       AND (expires_at IS NULL OR expires_at > $3)
                       AND ((subject_type = 'user' AND subject_id = $2)
                            OR (subject_type = 'group' AND subject_id IN (
                                SELECT group_id FROM team_group_members WHERE user_id = $2
                            )))",
                    &[&cid, &uid, &now_secs],
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut agg = ScopedAccessAccumulator::default();
            for row in rows {
                let scope_raw: String = row.get(0);
                let p = PermSet {
                    can_query: row.get::<_, i64>(1) != 0,
                    can_dml: row.get::<_, i64>(2) != 0,
                    can_ddl: row.get::<_, i64>(3) != 0,
                    can_export: row.get::<_, i64>(4) != 0,
                    can_admin: row.get::<_, i64>(5) != 0,
                };
                let exp: Option<i64> = row.get(6);
                let clearance = SensitivityLevel::from_i64(row.get::<_, i64>(7));
                let schema_raw: String = row.get(8);
                let table_raw: String = row.get(9);
                agg.ingest(&scope_raw, &schema_raw, &table_raw, p, clearance, exp);
            }
            Ok(agg.build(&cid))
        })
    }

    pub fn effective_grant_clearance_at(
        &self,
        user_id: &str,
        connection_id: &str,
        database: Option<&str>,
        now_secs: i64,
    ) -> Result<SensitivityLevel, String> {
        let uid = user_id.to_string();
        let cid = connection_id.to_string();
        let db_opt = database.map(str::to_string);
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let rows = client
                .query(
                    "SELECT db_scope_json, can_query, can_dml, can_ddl, can_export, can_admin, expires_at,
                            COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                     FROM team_connection_grants
                     WHERE connection_id = $1
                       AND (expires_at IS NULL OR expires_at > $3)
                       AND ((subject_type = 'user' AND subject_id = $2)
                            OR (subject_type = 'group' AND subject_id IN (
                                SELECT group_id FROM team_group_members WHERE user_id = $2
                            )))",
                    &[&cid, &uid, &now_secs],
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut agg = ScopedAccessAccumulator::default();
            for row in rows {
                let scope_raw: String = row.get(0);
                let p = PermSet {
                    can_query: row.get::<_, i64>(1) != 0,
                    can_dml: row.get::<_, i64>(2) != 0,
                    can_ddl: row.get::<_, i64>(3) != 0,
                    can_export: row.get::<_, i64>(4) != 0,
                    can_admin: row.get::<_, i64>(5) != 0,
                };
                let exp: Option<i64> = row.get(6);
                let clearance = SensitivityLevel::from_i64(row.get::<_, i64>(7));
                let schema_raw: String = row.get(8);
                let table_raw: String = row.get(9);
                agg.ingest(&scope_raw, &schema_raw, &table_raw, p, clearance, exp);
            }
            Ok(agg.build(&cid).clearance_for_database(db_opt.as_deref()))
        })
    }

    pub fn effective_access_map_at(
        &self,
        user_id: &str,
        role: TeamRole,
        now_secs: i64,
    ) -> Result<HashMap<String, EffectiveConnectionAccess>, String> {
        if !role.can_access_databases() || role == TeamRole::Admin {
            return Ok(HashMap::new());
        }
        let uid = user_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let rows = client
                .query(
                    "SELECT connection_id, db_scope_json, can_query, can_dml, can_ddl, can_export, can_admin, expires_at,
                            COALESCE(clearance_level, 1), COALESCE(schema_scope_json, '\"*\"'), COALESCE(table_scope_json, '\"*\"')
                     FROM team_connection_grants
                     WHERE (expires_at IS NULL OR expires_at > $2)
                       AND ((subject_type = 'user' AND subject_id = $1)
                            OR (subject_type = 'group' AND subject_id IN (
                                SELECT group_id FROM team_group_members WHERE user_id = $1
                            )))",
                    &[&uid, &now_secs],
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut acc: HashMap<String, ScopedAccessAccumulator> = HashMap::new();
            for row in rows {
                let cid: String = row.get(0);
                let scope_raw: String = row.get(1);
                let p = PermSet {
                    can_query: row.get::<_, i64>(2) != 0,
                    can_dml: row.get::<_, i64>(3) != 0,
                    can_ddl: row.get::<_, i64>(4) != 0,
                    can_export: row.get::<_, i64>(5) != 0,
                    can_admin: row.get::<_, i64>(6) != 0,
                };
                let exp: Option<i64> = row.get(7);
                let clearance = SensitivityLevel::from_i64(row.get::<_, i64>(8));
                let schema_raw: String = row.get(9);
                let table_raw: String = row.get(10);
                acc.entry(cid).or_default().ingest(&scope_raw, &schema_raw, &table_raw, p, clearance, exp);
            }
            let mut result = HashMap::new();
            for (cid, agg) in acc {
                let built = agg.build(&cid);
                if built.allowed {
                    result.insert(cid, built);
                }
            }
            Ok(result)
        })
    }

    pub fn issue_mcp_token(
        &self,
        user_id: &str,
        name: Option<&str>,
        ttl_secs: Option<i64>,
    ) -> Result<IssuedTeamMcpToken, String> {
        let token_name = name.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("Default").to_string();
        if token_name.len() > 64 {
            return Err("Token name must be at most 64 characters".to_string());
        }
        let uid = user_id.to_string();
        let now = now_unix_secs();
        let expires_at = ttl_secs.filter(|&s| s > 0).map(|s| now.saturating_add(s));
        let raw_token = format!("dbx_mcp_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let token_prefix: String = raw_token.chars().take(16).collect();
        let token_hash = hash_session_token(&raw_token);
        let id = Uuid::new_v4().to_string();

        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let _ = tx
                .execute("DELETE FROM team_mcp_tokens WHERE expires_at IS NOT NULL AND expires_at <= $1", &[&now])
                .await;

            let user = load_user_by_id_pg_tx(&tx, &uid).await?.ok_or_else(|| "User not found".to_string())?;
            if !user.enabled {
                return Err("Account is disabled".to_string());
            }
            if !user.effective_mcp_mode.is_enabled() {
                return Err("MCP permission is not granted for this user".to_string());
            }

            let count: i64 = tx
                .query_one("SELECT COUNT(1) FROM team_mcp_tokens WHERE user_id = $1", &[&uid])
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            if count >= MAX_MCP_TOKENS_PER_USER {
                return Err(format!(
                    "Maximum of {MAX_MCP_TOKENS_PER_USER} active MCP tokens reached; revoke an unused token first"
                ));
            }

            tx.execute(
                "INSERT INTO team_mcp_tokens
                 (id, token_hash, token_prefix, user_id, name, created_at, last_used_at, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, NULL, $7)",
                &[&id, &token_hash, &token_prefix, &uid, &token_name, &now, &expires_at],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;

            Ok(IssuedTeamMcpToken {
                token: TeamMcpTokenInfo {
                    id,
                    user_id: user.id,
                    username: user.username,
                    display_name: user.display_name,
                    name: token_name,
                    token_prefix,
                    created_at: now,
                    last_used_at: None,
                    expires_at,
                },
                raw_token,
            })
        })
    }

    pub fn list_mcp_tokens(&self, user_id: Option<&str>) -> Result<Vec<TeamMcpTokenInfo>, String> {
        let uid_opt = user_id.map(str::to_string);
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let _ = client
                .execute("DELETE FROM team_mcp_tokens WHERE expires_at IS NOT NULL AND expires_at <= $1", &[&now])
                .await;
            let rows = if let Some(ref uid) = uid_opt {
                client
                    .query(
                        "SELECT t.id, t.user_id, u.username, u.display_name, t.name, t.token_prefix, t.created_at, t.last_used_at, t.expires_at
                         FROM team_mcp_tokens t
                         JOIN team_users u ON u.id = t.user_id
                         WHERE t.user_id = $1
                         ORDER BY t.created_at DESC",
                        &[uid],
                    )
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                client
                    .query(
                        "SELECT t.id, t.user_id, u.username, u.display_name, t.name, t.token_prefix, t.created_at, t.last_used_at, t.expires_at
                         FROM team_mcp_tokens t
                         JOIN team_users u ON u.id = t.user_id
                         ORDER BY t.created_at DESC",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                out.push(TeamMcpTokenInfo {
                    id: row.get(0),
                    user_id: row.get(1),
                    username: row.get(2),
                    display_name: row.get(3),
                    name: row.get(4),
                    token_prefix: row.get(5),
                    created_at: row.get(6),
                    last_used_at: row.get(7),
                    expires_at: row.get(8),
                });
            }
            Ok(out)
        })
    }

    pub fn revoke_mcp_token(&self, token_id: &str, restrict_to_user_id: Option<&str>) -> Result<bool, String> {
        let tid = token_id.to_string();
        let uid_opt = restrict_to_user_id.map(str::to_string);
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let deleted = if let Some(ref uid) = uid_opt {
                client
                    .execute("DELETE FROM team_mcp_tokens WHERE id = $1 AND user_id = $2", &[&tid, uid])
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                client.execute("DELETE FROM team_mcp_tokens WHERE id = $1", &[&tid]).await.map_err(|e| e.to_string())?
            };
            Ok(deleted > 0)
        })
    }

    pub fn resolve_mcp_token(&self, raw_token: &str) -> Result<Option<(TeamUser, TeamMcpTokenInfo)>, String> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let token_hash = hash_session_token(trimmed);
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let row = client
                .query_opt(
                    "SELECT t.id, t.user_id, t.name, t.token_prefix, t.created_at, t.last_used_at, t.expires_at
                     FROM team_mcp_tokens t
                     WHERE t.token_hash = $1",
                    &[&token_hash],
                )
                .await
                .map_err(|e| e.to_string())?;

            let Some(row) = row else {
                return Ok(None);
            };
            let token_id: String = row.get(0);
            let user_id: String = row.get(1);
            let name: String = row.get(2);
            let token_prefix: String = row.get(3);
            let created_at: i64 = row.get(4);
            let last_used_at: Option<i64> = row.get(5);
            let expires_at: Option<i64> = row.get(6);

            if expires_at.is_some_and(|exp| exp <= now) {
                let _ = client.execute("DELETE FROM team_mcp_tokens WHERE id = $1", &[&token_id]).await;
                return Ok(None);
            }

            let Some(user) = load_user_by_id_pg(&client, &user_id).await? else {
                let _ = client.execute("DELETE FROM team_mcp_tokens WHERE id = $1", &[&token_id]).await;
                return Ok(None);
            };

            if !user.enabled || !user.effective_mcp_mode.is_enabled() {
                return Ok(None);
            }

            let effective_last_used = if last_used_at.is_none_or(|prev| now.saturating_sub(prev) >= 30) {
                let _ = client
                    .execute("UPDATE team_mcp_tokens SET last_used_at = $1 WHERE id = $2", &[&now, &token_id])
                    .await;
                Some(now)
            } else {
                last_used_at
            };

            let info = TeamMcpTokenInfo {
                id: token_id,
                user_id: user.id.clone(),
                username: user.username.clone(),
                display_name: user.display_name.clone(),
                name,
                token_prefix,
                created_at,
                last_used_at: effective_last_used,
                expires_at,
            };
            Ok(Some((user, info)))
        })
    }

    pub fn get_or_init_kv_setting(&self, key: &str, candidate_value: &str) -> Result<String, String> {
        let k = key.to_string();
        let val = candidate_value.to_string();
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "INSERT INTO team_kv_settings (key, value_text, updated_at)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (key) DO NOTHING",
                    &[&k, &val, &now],
                )
                .await
                .map_err(|e| e.to_string())?;
            let row = client
                .query_one("SELECT value_text FROM team_kv_settings WHERE key = $1", &[&k])
                .await
                .map_err(|e| e.to_string())?;
            Ok(row.get(0))
        })
    }

    pub fn get_masking_policy(&self) -> Result<TeamMaskingPolicy, String> {
        self.pg.run_sync(|pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let row = client
                .query_opt("SELECT value_text FROM team_kv_settings WHERE key = 'masking_policy'", &[])
                .await
                .map_err(|e| e.to_string())?;
            match row {
                Some(r) => {
                    let text: String = r.get(0);
                    serde_json::from_str(&text).map_err(|e| format!("Corrupted masking policy JSON: {e}"))
                }
                None => Ok(TeamMaskingPolicy::default()),
            }
        })
    }

    pub fn save_masking_policy(&self, policy: &TeamMaskingPolicy) -> Result<TeamMaskingPolicy, String> {
        let json = serde_json::to_string(policy).map_err(|e| e.to_string())?;
        let cloned = policy.clone();
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "INSERT INTO team_kv_settings (key, value_text, updated_at)
                     VALUES ('masking_policy', $1, $2)
                     ON CONFLICT (key) DO UPDATE SET value_text = EXCLUDED.value_text, updated_at = EXCLUDED.updated_at",
                    &[&json, &now],
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(cloned)
        })
    }

    pub fn list_masking_rules(&self, connection_id: Option<&str>) -> Result<Vec<DataMaskingRule>, String> {
        let cid_opt = connection_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let rows = if let Some(ref cid) = cid_opt {
                client
                    .query(
                        "SELECT id, tenant_id, connection_id, database_name, schema_name, table_name, column_expr,
                                sensitivity_level, algorithm, enabled, description, created_by, created_at, updated_at,
                                COALESCE(target_users_json, '[]')
                         FROM team_masking_rules
                         WHERE connection_id = $1
                         ORDER BY updated_at DESC, id ASC",
                        &[cid],
                    )
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                client
                    .query(
                        "SELECT id, tenant_id, connection_id, database_name, schema_name, table_name, column_expr,
                                sensitivity_level, algorithm, enabled, description, created_by, created_at, updated_at,
                                COALESCE(target_users_json, '[]')
                         FROM team_masking_rules
                         ORDER BY CASE WHEN connection_id = '*' THEN 0 ELSE 1 END, updated_at DESC, id ASC",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let col_expr_raw: String = row.get(6);
                let alg_raw: String = row.get(8);
                let desc_raw: String = row.get(10);
                let target_users_raw: String = row.get(14);
                let name = if desc_raw.trim().is_empty() { col_expr_raw.clone() } else { desc_raw };
                out.push(DataMaskingRule {
                    id: row.get(0),
                    tenant_id: row.get(1),
                    name,
                    connection_id: row.get(2),
                    database_pattern: row.get(3),
                    schema_pattern: row.get(4),
                    table_pattern: row.get(5),
                    column_patterns: split_column_patterns(&col_expr_raw),
                    target_user_ids: decode_target_users_json(&target_users_raw),
                    sensitivity_level: SensitivityLevel::from_i64(row.get::<_, i64>(7)).max(SensitivityLevel::L2),
                    algorithm: MaskingAlgorithm::from_str_name(&alg_raw).unwrap_or(MaskingAlgorithm::Partial),
                    enabled: row.get::<_, i64>(9) != 0,
                    created_by: row.get(11),
                    created_at: row.get(12),
                    updated_at: row.get(13),
                });
            }
            Ok(out)
        })
    }

    pub fn upsert_masking_rule(
        &self,
        input: SaveDataMaskingRuleInput,
        actor_username: &str,
    ) -> Result<DataMaskingRule, String> {
        let norm = normalize_masking_rule_input(input)?;
        let actor = actor_username.to_string();
        let now = now_unix_secs();
        self.pg.run_sync(move |pool| async move {
            let mut client = pool.get().await.map_err(|e| e.to_string())?;
            let tx = client.transaction().await.map_err(|e| e.to_string())?;

            let existing = if let Some(ref edit_id) = norm.id {
                tx.query_opt(
                    "SELECT id, created_by, created_at FROM team_masking_rules WHERE id = $1 FOR UPDATE",
                    &[edit_id],
                )
                .await
                .map_err(|e| e.to_string())?
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1), r.get::<_, i64>(2)))
            } else {
                tx.query_opt(
                    "SELECT id, created_by, created_at FROM team_masking_rules
                     WHERE connection_id = $1
                       AND LOWER(database_name) = LOWER($2)
                       AND LOWER(schema_name) = LOWER($3)
                       AND LOWER(table_name) = LOWER($4)
                       AND LOWER(column_expr) = LOWER($5)
                       AND COALESCE(target_users_json, '[]') = $6
                     FOR UPDATE",
                    &[
                        &norm.connection_id,
                        &norm.database_pattern,
                        &norm.schema_pattern,
                        &norm.table_pattern,
                        &norm.column_expr,
                        &norm.target_users_json,
                    ],
                )
                .await
                .map_err(|e| e.to_string())?
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1), r.get::<_, i64>(2)))
            };

            let level_i64 = norm.sensitivity_level.as_i64();
            let alg_s = norm.algorithm.as_str();
            let enabled_i64 = i64::from(norm.enabled);

            let (id, created_by, created_at) = match existing {
                Some((existing_id, orig_creator, orig_created_at)) => {
                    tx.execute(
                        "UPDATE team_masking_rules
                         SET connection_id = $1, database_name = $2, schema_name = $3, table_name = $4,
                             column_expr = $5, target_users_json = $6, sensitivity_level = $7, algorithm = $8,
                             enabled = $9, description = $10, updated_at = $11
                         WHERE id = $12",
                        &[
                            &norm.connection_id,
                            &norm.database_pattern,
                            &norm.schema_pattern,
                            &norm.table_pattern,
                            &norm.column_expr,
                            &norm.target_users_json,
                            &level_i64,
                            &alg_s,
                            &enabled_i64,
                            &norm.name,
                            &now,
                            &existing_id,
                        ],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    (existing_id, orig_creator, orig_created_at)
                }
                None => {
                    let new_id = norm.id.unwrap_or_else(|| Uuid::new_v4().to_string());
                    tx.execute(
                        "INSERT INTO team_masking_rules
                         (id, tenant_id, connection_id, database_name, schema_name, table_name, column_expr,
                          target_users_json, sensitivity_level, algorithm, enabled, description, created_by, created_at, updated_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14)",
                        &[
                            &new_id,
                            &DEFAULT_TENANT_ID,
                            &norm.connection_id,
                            &norm.database_pattern,
                            &norm.schema_pattern,
                            &norm.table_pattern,
                            &norm.column_expr,
                            &norm.target_users_json,
                            &level_i64,
                            &alg_s,
                            &enabled_i64,
                            &norm.name,
                            &actor,
                            &now,
                        ],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    (new_id, actor, now)
                }
            };
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(DataMaskingRule {
                id,
                tenant_id: DEFAULT_TENANT_ID.to_string(),
                name: norm.name,
                connection_id: norm.connection_id,
                database_pattern: norm.database_pattern,
                schema_pattern: norm.schema_pattern,
                table_pattern: norm.table_pattern,
                column_patterns: norm.column_patterns,
                target_user_ids: norm.target_user_ids,
                sensitivity_level: norm.sensitivity_level,
                algorithm: norm.algorithm,
                enabled: norm.enabled,
                created_by,
                created_at,
                updated_at: now,
            })
        })
    }

    pub fn delete_masking_rule(&self, rule_id: &str) -> Result<bool, String> {
        let rid = rule_id.to_string();
        self.pg.run_sync(move |pool| async move {
            let client = pool.get().await.map_err(|e| e.to_string())?;
            let deleted = client
                .execute("DELETE FROM team_masking_rules WHERE id = $1", &[&rid])
                .await
                .map_err(|e| e.to_string())?;
            Ok(deleted > 0)
        })
    }
}

async fn load_user_groups_and_mcp_pg(
    client: &deadpool_postgres::Client,
    user_id: &str,
) -> Result<(Vec<String>, TeamMcpMode), String> {
    let rows = client
        .query(
            "SELECT m.group_id, g.mcp_mode
             FROM team_group_members m
             JOIN team_groups g ON g.id = m.group_id
             WHERE m.user_id = $1
             ORDER BY m.group_id",
            &[&user_id],
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(rows.len());
    let mut max_mcp = TeamMcpMode::Disabled;
    for r in rows {
        out.push(r.get::<_, String>(0));
        let mcp_raw: String = r.get(1);
        max_mcp = max_mcp.merge(TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled));
    }
    Ok((out, max_mcp))
}

async fn load_user_by_id_pg(client: &deadpool_postgres::Client, user_id: &str) -> Result<Option<TeamUser>, String> {
    let row = client
        .query_opt(
            "SELECT id, tenant_id, username, display_name, role, enabled, must_change_password, created_at, updated_at, mcp_mode
             FROM team_users WHERE id = $1",
            &[&user_id],
        )
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: String = row.get(0);
    let tenant_id: String = row.get(1);
    let username: String = row.get(2);
    let display_name: String = row.get(3);
    let role_str: String = row.get(4);
    let enabled = row.get::<_, i64>(5) != 0;
    let must_change_password = row.get::<_, i64>(6) != 0;
    let created_at: i64 = row.get(7);
    let updated_at: i64 = row.get(8);
    let mcp_raw: String = row.get(9);
    let (group_ids, group_mcp) = load_user_groups_and_mcp_pg(client, &id).await?;
    let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
    let mcp_mode = TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled);
    let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
    Ok(Some(TeamUser {
        id,
        tenant_id,
        username,
        display_name,
        role,
        enabled,
        must_change_password,
        created_at,
        updated_at,
        group_ids,
        mcp_mode,
        effective_mcp_mode,
    }))
}

async fn load_user_by_id_pg_tx(tx: &Transaction<'_>, user_id: &str) -> Result<Option<TeamUser>, String> {
    let row = tx
        .query_opt(
            "SELECT id, tenant_id, username, display_name, role, enabled, must_change_password, created_at, updated_at, mcp_mode
             FROM team_users WHERE id = $1 FOR UPDATE",
            &[&user_id],
        )
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: String = row.get(0);
    let tenant_id: String = row.get(1);
    let username: String = row.get(2);
    let display_name: String = row.get(3);
    let role_str: String = row.get(4);
    let enabled = row.get::<_, i64>(5) != 0;
    let must_change_password = row.get::<_, i64>(6) != 0;
    let created_at: i64 = row.get(7);
    let updated_at: i64 = row.get(8);
    let mcp_raw: String = row.get(9);

    let g_rows = tx
        .query(
            "SELECT m.group_id, g.mcp_mode
             FROM team_group_members m
             JOIN team_groups g ON g.id = m.group_id
             WHERE m.user_id = $1
             ORDER BY m.group_id",
            &[&id],
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut group_ids = Vec::with_capacity(g_rows.len());
    let mut group_mcp = TeamMcpMode::Disabled;
    for r in g_rows {
        group_ids.push(r.get::<_, String>(0));
        let raw: String = r.get(1);
        group_mcp = group_mcp.merge(TeamMcpMode::from_str_name(&raw).unwrap_or(TeamMcpMode::Disabled));
    }

    let role = TeamRole::from_str_name(&role_str).unwrap_or(TeamRole::Member);
    let mcp_mode = TeamMcpMode::from_str_name(&mcp_raw).unwrap_or(TeamMcpMode::Disabled);
    let effective_mcp_mode = resolve_effective_mcp_mode(role, enabled, mcp_mode, group_mcp);
    Ok(Some(TeamUser {
        id,
        tenant_id,
        username,
        display_name,
        role,
        enabled,
        must_change_password,
        created_at,
        updated_at,
        group_ids,
        mcp_mode,
        effective_mcp_mode,
    }))
}

async fn revoke_user_sessions_pg_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    keep_session_id: Option<&str>,
) -> Result<Vec<String>, String> {
    let rows = if let Some(keep) = keep_session_id {
        tx.query(
            "DELETE FROM team_sessions WHERE user_id = $1 AND session_id != $2 RETURNING session_id",
            &[&user_id, &keep],
        )
        .await
        .map_err(|e| e.to_string())?
    } else {
        tx.query("DELETE FROM team_sessions WHERE user_id = $1 RETURNING session_id", &[&user_id])
            .await
            .map_err(|e| e.to_string())?
    };
    Ok(rows.into_iter().map(|r| r.get::<_, String>(0)).collect())
}
