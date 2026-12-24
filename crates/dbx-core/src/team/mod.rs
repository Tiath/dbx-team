// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
pub mod audit;
mod audit_pg;
pub mod classifier;
pub mod cluster;
pub mod iam;
mod iam_pg;
pub mod object_store;
pub mod principal;
pub mod runtime;
pub mod storage_sync;

#[cfg(test)]
mod tests;

pub use audit::{
    anonymous_principal, AuditCategory, AuditChainVerifyResult, AuditConnectionFacet, AuditDbTypeFacet, AuditDecision,
    AuditEvent, AuditFacetsResponse, AuditFinishInput, AuditQueryFilter, AuditQueryPage, AuditStartInput, AuditStatus,
    AuditTicket, TeamAuditStore,
};
pub use classifier::{
    classify_mongo_aggregate, classify_mongo_run_command, classify_redis_command, classify_sql,
    redact_sensitive_statement, ClassifiedOperation,
};
pub use cluster::{
    ClusterConfig, ClusterEvent, ClusterExportArtifact, ClusterPgBridge, TeamClusterCoordinator,
    BACKUP_LEADER_LEASE_KEY, CLUSTER_NOTIFY_CHANNEL, DEFAULT_POD_LEASE_TTL_MS,
};
pub use iam::{
    AuthFailure, ConnectionGrant, CreateTeamUserInput, DatabaseScopedPerm, EffectiveConnectionAccess, GrantSubjectType,
    IssuedTeamMcpToken, SaveConnectionGrantInput, SaveTeamGroupInput, TeamGroup, TeamIamStore, TeamMcpTokenInfo,
    TeamSessionInfo, TeamUser, TeamWatermarkSettings, UpdateTeamUserInput,
};
pub use object_store::{ClusterObjectStore, ClusterS3Settings};
pub use principal::{
    current_principal, inherit_current_principal, is_sql_audit_active, mark_mcp_audit_recorded, with_mcp_audit_capture,
    with_principal, with_sql_audit_active, with_system_principal, OperationPerm, PermSet, Principal, TeamMcpMode,
    TeamRole,
};
pub use runtime::{
    backend_error_audit_text, base_connection_id, canonical_team_db_type, lookup_connection_config, team_audit_op,
    team_begin_mongo, team_begin_mongo_aggregate, team_begin_mongo_run_command, team_begin_operation, team_begin_redis,
    team_begin_sql, team_begin_sql_batch, team_check_sql_permission_only, team_finish_batch_tickets, team_finish_ok,
    team_finish_result, TeamRuntime, TeamRuntimeConfig,
};
pub use storage_sync::{StoragePullReport, StorageReplicator, REPLICATED_STORAGE_TABLES};

pub fn gunzip_bytes(data: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}
