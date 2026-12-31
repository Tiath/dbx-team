// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
pub mod audit;
mod audit_pg;
pub mod classifier;
pub mod cluster;
pub mod iam;
mod iam_pg;
pub mod masking;
pub mod object_store;
pub mod principal;
pub mod runtime;
pub mod storage_sync;
pub mod table_rbac;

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
    wildcard_pattern_matches, AuthFailure, ConnectionGrant, CreateTeamUserInput, DataMaskingRule, DatabaseScopedPerm,
    EffectiveConnectionAccess, GrantSubjectType, IssuedTeamMcpToken, MaskingAlgorithm, SaveConnectionGrantInput,
    SaveDataMaskingRuleInput, SaveTeamGroupInput, ScopedObjectPermRule, TeamGroup, TeamIamStore, TeamMaskingPolicy,
    TeamMcpTokenInfo, TeamSessionInfo, TeamUser, TeamWatermarkSettings, UnresolvedQueryMode, UpdateTeamUserInput,
};
pub use masking::{
    apply_partial_mask, sanitize_sensitive_error_text, CompiledMaskingEngine, MaskingOutcomeSummary, ResolvedRowMasker,
    SqlMaskingPlan,
};
pub use object_store::{ClusterObjectStore, ClusterS3Settings};
pub use principal::{
    current_principal, inherit_current_principal, is_ai_masking_channel_active, is_sql_audit_active,
    mark_mcp_audit_recorded, with_ai_masking_channel_active, with_mcp_audit_capture, with_principal,
    with_sql_audit_active, with_system_principal, OperationPerm, PermSet, Principal, SensitivityLevel, TeamMcpMode,
    TeamRole,
};
pub use runtime::{
    backend_error_audit_text, base_connection_id, canonical_team_db_type, lookup_connection_config, team_audit_op,
    team_begin_mongo, team_begin_mongo_aggregate, team_begin_mongo_run_command, team_begin_operation, team_begin_redis,
    team_begin_sql, team_begin_sql_batch, team_check_object_operation, team_check_object_visibility,
    team_check_sql_permission_only, team_check_table_or_collection_laundering, team_finish_batch_tickets,
    team_finish_ok, team_finish_result, team_mask_document_query_result, team_mask_json_documents,
    team_mask_mongo_distinct_result, team_plan_sql_masking, team_postgres_strict_schema_context,
    team_postprocess_sql_outcome, team_resolve_snapshot_masker, team_resolve_table_export_masker,
    team_sanitize_error_string, TeamRuntime, TeamRuntimeConfig,
};
pub use storage_sync::{StoragePullReport, StorageReplicator, REPLICATED_STORAGE_TABLES};
pub use table_rbac::{
    resolve_namespace_model, resolve_parts_to_table_ref, supports_schema_hierarchy, validate_sql_table_rbac,
    ResolvedTableRef, SchemaNamespaceModel,
};

pub fn gunzip_bytes(data: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}
