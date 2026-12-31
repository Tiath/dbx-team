// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { apiUrl } from "@/lib/common/webPath";
import type { TeamRole, TeamWatermarkSettings, WatermarkDensity } from "@/lib/startup/startupAuthentication";

export type { TeamWatermarkSettings, WatermarkDensity };

export type GrantSubjectType = "user" | "group";
export type TeamMcpMode = "disabled" | "read_only" | "inherit";
export type SensitivityLevel = "L1" | "L2" | "L3" | "L4";
export type MaskingAlgorithm = "partial" | "redact" | "hmac";
export type UnresolvedQueryMode = "reject" | "mask_all";

export interface TeamMaskingPolicy {
  enabled: boolean;
  enforceOnMcpAndAi: boolean;
  applyToAdmins: boolean;
  blockWhereOnSensitive: boolean;
  unresolvedQueryMode: UnresolvedQueryMode;
}

export interface DataMaskingRule {
  id: string;
  tenantId: string;
  name: string;
  connectionId: string;
  databasePattern: string;
  schemaPattern: string;
  tablePattern: string;
  columnPatterns: string[];
  targetUserIds: string[];
  sensitivityLevel: SensitivityLevel;
  algorithm: MaskingAlgorithm;
  enabled: boolean;
  createdBy: string;
  createdAt: number;
  updatedAt: number;
}

export interface SaveDataMaskingRuleInput {
  id?: string;
  name: string;
  connectionId: string;
  databasePattern: string;
  schemaPattern?: string;
  tablePattern: string;
  columnPatterns: string[];
  targetUserIds?: string[];
  sensitivityLevel: SensitivityLevel;
  algorithm: MaskingAlgorithm;
  enabled?: boolean;
}

export interface PermSet {
  canQuery: boolean;
  canDml: boolean;
  canDdl: boolean;
  canExport: boolean;
  canAdmin: boolean;
}

export interface TeamMeResponse {
  teamMode: boolean;
  user?: {
    id: string;
    username: string;
    displayName: string;
    role: TeamRole;
    mcpMode?: TeamMcpMode;
    effectiveMcpMode?: TeamMcpMode;
  } | null;
  clientIp?: string | null;
  watermark?: TeamWatermarkSettings | null;
}

export interface AdminConnectionSummary {
  id: string;
  name: string;
  dbType: string;
  database?: string | null;
}

export interface TeamUser {
  id: string;
  tenantId: string;
  username: string;
  displayName: string;
  role: TeamRole;
  enabled: boolean;
  mustChangePassword: boolean;
  createdAt: number;
  updatedAt: number;
  groupIds: string[];
  mcpMode: TeamMcpMode;
  effectiveMcpMode: TeamMcpMode;
}

export interface CreateTeamUserInput {
  username: string;
  displayName?: string;
  password: string;
  role: TeamRole;
  enabled?: boolean;
  mustChangePassword?: boolean;
  groupIds?: string[];
  mcpMode?: TeamMcpMode;
}

export interface UpdateTeamUserInput {
  displayName?: string;
  role?: TeamRole;
  enabled?: boolean;
  mustChangePassword?: boolean;
  groupIds?: string[];
  mcpMode?: TeamMcpMode;
}

export interface TeamGroup {
  id: string;
  tenantId: string;
  name: string;
  description: string;
  memberUserIds: string[];
  mcpMode: TeamMcpMode;
  createdAt: number;
  updatedAt: number;
}

export interface SaveTeamGroupInput {
  name: string;
  description: string;
  memberUserIds: string[];
  mcpMode?: TeamMcpMode;
}

export interface TeamMcpTokenInfo {
  id: string;
  userId: string;
  username: string;
  displayName: string;
  name: string;
  tokenPrefix: string;
  createdAt: number;
  lastUsedAt?: number | null;
  expiresAt?: number | null;
}

export interface IssuedTeamMcpToken {
  token: TeamMcpTokenInfo;
  rawToken: string;
}

export interface MyMcpTokensResponse {
  endpointEnabled: boolean;
  endpointPath: string;
  mcpMode: TeamMcpMode;
  effectiveMcpMode: TeamMcpMode;
  tokens: TeamMcpTokenInfo[];
}

export interface ConnectionGrant {
  id: string;
  tenantId: string;
  connectionId: string;
  subjectType: GrantSubjectType;
  subjectId: string;
  allDatabases: boolean;
  databases: string[];
  allSchemas?: boolean;
  schemas?: string[];
  allTables?: boolean;
  tables?: string[];
  perms: PermSet;
  clearanceLevel?: SensitivityLevel;
  expiresAt?: number | null;
  createdBy: string;
  createdAt: number;
  updatedAt: number;
}

export interface SaveConnectionGrantInput {
  id?: string;
  connectionId: string;
  subjectType: GrantSubjectType;
  subjectId: string;
  allDatabases: boolean;
  databases: string[];
  allSchemas?: boolean;
  schemas?: string[];
  allTables?: boolean;
  tables?: string[];
  perms: PermSet;
  clearanceLevel?: SensitivityLevel;
  expiresAt?: number | null;
}

export interface DatabaseScopedPerm {
  database: string;
  perms: PermSet;
  clearanceLevel?: SensitivityLevel;
  expiresAt?: number | null;
}

export interface ScopedObjectPermRule {
  allDatabases: boolean;
  databases: string[];
  allSchemas: boolean;
  schemas: string[];
  allTables: boolean;
  tables: string[];
  perms: PermSet;
  clearanceLevel?: SensitivityLevel;
  expiresAt?: number | null;
}

export interface EffectiveConnectionAccess {
  connectionId: string;
  allowed: boolean;
  allDatabases: boolean;
  databases: string[];
  perms: PermSet;
  allDatabasesPerms?: PermSet;
  allDatabasesClearance?: SensitivityLevel;
  databasePerms?: DatabaseScopedPerm[];
  objectRules?: ScopedObjectPermRule[];
  earliestExpiresAt?: number | null;
  allDatabasesExpiresAt?: number | null;
}

export interface ConnectionDatabasesResponse {
  connectionId: string;
  databases: string[];
}

export interface ConnectionDatabaseObjectsResponse {
  connectionId: string;
  database: string;
  supportsSchemas: boolean;
  schemas: string[];
  activeSchema?: string | null;
  tables: string[];
}

export interface TeamSessionInfo {
  sessionId: string;
  userId: string;
  username: string;
  displayName: string;
  role: TeamRole;
  clientIp?: string | null;
  userAgent?: string | null;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
}

export interface AuditEvent {
  seq: number;
  eventId: string;
  prevHash: string;
  eventHash: string;
  tsStartMs: number;
  tsEndMs: number;
  durationMs: number;
  userId: string;
  username: string;
  role: string;
  sessionId: string;
  clientIp?: string | null;
  category: string;
  source: string;
  origin: string;
  connectionId: string;
  connectionName: string;
  dbType: string;
  dbHost: string;
  databaseName: string;
  schemaName: string;
  operationPerm: string;
  statementType: string;
  statementText: string;
  statementTruncated: boolean;
  statementHash: string;
  decision: string;
  denyReason?: string | null;
  status: string;
  errorMessage?: string | null;
  affectedRows?: number | null;
  returnedRows?: number | null;
  executionId?: string | null;
  maskingTag?: string | null;
}

export interface AuditQueryFilter {
  username?: string;
  userId?: string;
  connectionId?: string;
  dbType?: string;
  databaseName?: string;
  category?: string;
  operationPerm?: string;
  decision?: string;
  status?: string;
  maskingMode?: "plaintext" | "masked" | "any";
  keyword?: string;
  fromTsMs?: number;
  toTsMs?: number;
  includeMetadata?: boolean;
  limit?: number;
  offset?: number;
}

export interface AuditQueryPage {
  items: AuditEvent[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditChainVerifyResult {
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number | null;
  message: string;
}

export interface AuditDbTypeFacet {
  dbType: string;
  eventCount: number;
  lastTsMs: number;
}

export interface AuditConnectionFacet {
  connectionId: string;
  connectionName: string;
  dbType: string;
  eventCount: number;
  lastTsMs: number;
}

export interface AuditFacetsResponse {
  dbTypes: AuditDbTypeFacet[];
  connections: AuditConnectionFacet[];
}

async function readErrorMessage(response: Response): Promise<string> {
  const raw = (await response.text()).trim();
  if (!raw) return `HTTP ${response.status}`;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (typeof parsed.message === "string" && parsed.message) return parsed.message;
    if (typeof parsed.detail === "string" && parsed.detail) return parsed.detail;
    if (typeof parsed.error === "string" && parsed.error) return parsed.error;
  } catch {
    // Plain text error body
  }
  return raw;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(apiUrl(path), {
    credentials: "same-origin",
    ...init,
    headers,
  });
  if (!response.ok) {
    throw new Error(await readErrorMessage(response));
  }
  return (await response.json()) as T;
}

export function fetchTeamMe(): Promise<TeamMeResponse> {
  return requestJson<TeamMeResponse>("/api/team/me");
}

export function fetchMyGrants(): Promise<EffectiveConnectionAccess[]> {
  return requestJson<EffectiveConnectionAccess[]>("/api/team/my-grants");
}

export function fetchConnectionsSummary(): Promise<AdminConnectionSummary[]> {
  return requestJson<AdminConnectionSummary[]>("/api/team/connections-summary");
}

export function fetchConnectionDatabases(connectionId: string): Promise<ConnectionDatabasesResponse> {
  return requestJson<ConnectionDatabasesResponse>(`/api/team/connections/${encodeURIComponent(connectionId)}/databases`);
}

export function fetchConnectionObjects(connectionId: string, database: string, schema?: string): Promise<ConnectionDatabaseObjectsResponse> {
  const params = new URLSearchParams({ database });
  if (schema && schema.trim()) {
    params.set("schema", schema.trim());
  }
  return requestJson<ConnectionDatabaseObjectsResponse>(`/api/team/connections/${encodeURIComponent(connectionId)}/objects?${params.toString()}`);
}

export function fetchTeamUsers(): Promise<TeamUser[]> {
  return requestJson<TeamUser[]>("/api/team/users");
}

export function createTeamUser(input: CreateTeamUserInput): Promise<TeamUser> {
  return requestJson<TeamUser>("/api/team/users", { method: "POST", body: JSON.stringify(input) });
}

export function updateTeamUser(userId: string, input: UpdateTeamUserInput): Promise<TeamUser> {
  return requestJson<TeamUser>(`/api/team/users/${encodeURIComponent(userId)}`, { method: "PUT", body: JSON.stringify(input) });
}

export function resetTeamUserPassword(userId: string, newPassword: string, mustChangePassword = false): Promise<{ ok: boolean; revokedSessions: number }> {
  return requestJson<{ ok: boolean; revokedSessions: number }>(`/api/team/users/${encodeURIComponent(userId)}/password`, {
    method: "POST",
    body: JSON.stringify({ newPassword, mustChangePassword }),
  });
}

export function deleteTeamUser(userId: string): Promise<{ ok: boolean }> {
  return requestJson<{ ok: boolean }>(`/api/team/users/${encodeURIComponent(userId)}`, { method: "DELETE" });
}

export function fetchTeamGroups(): Promise<TeamGroup[]> {
  return requestJson<TeamGroup[]>("/api/team/groups");
}

export function createTeamGroup(input: SaveTeamGroupInput): Promise<TeamGroup> {
  return requestJson<TeamGroup>("/api/team/groups", { method: "POST", body: JSON.stringify(input) });
}

export function updateTeamGroup(groupId: string, input: SaveTeamGroupInput): Promise<TeamGroup> {
  return requestJson<TeamGroup>(`/api/team/groups/${encodeURIComponent(groupId)}`, { method: "PUT", body: JSON.stringify(input) });
}

export function deleteTeamGroup(groupId: string): Promise<{ ok: boolean }> {
  return requestJson<{ ok: boolean }>(`/api/team/groups/${encodeURIComponent(groupId)}`, { method: "DELETE" });
}

export function fetchConnectionGrants(connectionId?: string): Promise<ConnectionGrant[]> {
  const suffix = connectionId ? `?connection_id=${encodeURIComponent(connectionId)}` : "";
  return requestJson<ConnectionGrant[]>(`/api/team/grants${suffix}`);
}

export function upsertConnectionGrant(input: SaveConnectionGrantInput): Promise<ConnectionGrant> {
  return requestJson<ConnectionGrant>("/api/team/grants", { method: "POST", body: JSON.stringify(input) });
}

export function deleteConnectionGrant(grantId: string): Promise<{ ok: boolean; removed: boolean }> {
  return requestJson<{ ok: boolean; removed: boolean }>(`/api/team/grants/${encodeURIComponent(grantId)}`, { method: "DELETE" });
}

export function deleteExpiredConnectionGrants(): Promise<{ ok: boolean; removedCount: number }> {
  return requestJson<{ ok: boolean; removedCount: number }>("/api/team/grants/expired", { method: "DELETE" });
}

export function fetchTeamWatermarkSettings(): Promise<TeamWatermarkSettings> {
  return requestJson<TeamWatermarkSettings>("/api/team/watermark");
}

export function saveTeamWatermarkSettings(input: TeamWatermarkSettings): Promise<TeamWatermarkSettings> {
  return requestJson<TeamWatermarkSettings>("/api/team/watermark", { method: "PUT", body: JSON.stringify(input) });
}

export function fetchTeamMaskingPolicy(): Promise<TeamMaskingPolicy> {
  return requestJson<TeamMaskingPolicy>("/api/team/masking/policy");
}

export function saveTeamMaskingPolicy(input: TeamMaskingPolicy): Promise<TeamMaskingPolicy> {
  return requestJson<TeamMaskingPolicy>("/api/team/masking/policy", { method: "PUT", body: JSON.stringify(input) });
}

export function fetchTeamMaskingRules(connectionId?: string): Promise<DataMaskingRule[]> {
  const suffix = connectionId ? `?connection_id=${encodeURIComponent(connectionId)}` : "";
  return requestJson<DataMaskingRule[]>(`/api/team/masking/rules${suffix}`);
}

export function upsertTeamMaskingRule(input: SaveDataMaskingRuleInput): Promise<DataMaskingRule> {
  return requestJson<DataMaskingRule>("/api/team/masking/rules", { method: "POST", body: JSON.stringify(input) });
}

export function deleteTeamMaskingRule(ruleId: string): Promise<{ ok: boolean; removed: boolean }> {
  return requestJson<{ ok: boolean; removed: boolean }>(`/api/team/masking/rules/${encodeURIComponent(ruleId)}`, { method: "DELETE" });
}

export function fetchTeamSessions(): Promise<TeamSessionInfo[]> {
  return requestJson<TeamSessionInfo[]>("/api/team/sessions");
}

export function revokeTeamSession(sessionId: string): Promise<{ ok: boolean; removed: boolean }> {
  return requestJson<{ ok: boolean; removed: boolean }>(`/api/team/sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE" });
}

export function fetchMyMcpTokens(): Promise<MyMcpTokensResponse> {
  return requestJson<MyMcpTokensResponse>("/api/team/mcp/my-tokens");
}

export function issueMyMcpToken(name?: string, ttlSecs?: number | null): Promise<IssuedTeamMcpToken> {
  return requestJson<IssuedTeamMcpToken>("/api/team/mcp/my-tokens", {
    method: "POST",
    body: JSON.stringify({ name: name?.trim() || undefined, ttlSecs: ttlSecs ?? undefined }),
  });
}

export function revokeMyMcpToken(tokenId: string): Promise<{ ok: boolean; removed: boolean }> {
  return requestJson<{ ok: boolean; removed: boolean }>(`/api/team/mcp/my-tokens/${encodeURIComponent(tokenId)}`, {
    method: "DELETE",
  });
}

export function fetchAdminMcpTokens(userId?: string): Promise<TeamMcpTokenInfo[]> {
  const suffix = userId ? `?user_id=${encodeURIComponent(userId)}` : "";
  return requestJson<TeamMcpTokenInfo[]>(`/api/team/mcp/tokens${suffix}`);
}

export function adminRevokeMcpToken(tokenId: string): Promise<{ ok: boolean; removed: boolean }> {
  return requestJson<{ ok: boolean; removed: boolean }>(`/api/team/mcp/tokens/${encodeURIComponent(tokenId)}`, {
    method: "DELETE",
  });
}

export function queryAuditEvents(filter: AuditQueryFilter): Promise<AuditQueryPage> {
  return requestJson<AuditQueryPage>("/api/team/audit/events", { method: "POST", body: JSON.stringify(filter) });
}

export function fetchAuditFacets(): Promise<AuditFacetsResponse> {
  return requestJson<AuditFacetsResponse>("/api/team/audit/facets");
}

export function verifyAuditHashChain(): Promise<AuditChainVerifyResult> {
  return requestJson<AuditChainVerifyResult>("/api/team/audit/verify");
}

export async function exportAuditCsv(filter: AuditQueryFilter): Promise<void> {
  const response = await fetch(apiUrl("/api/team/audit/export"), {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(filter),
  });
  if (!response.ok) {
    throw new Error(await readErrorMessage(response));
  }
  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = `dbx-audit-events-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export async function changeOwnPassword(oldPassword: string, newPassword: string): Promise<void> {
  const response = await fetch(apiUrl("/api/auth/change-password"), {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
  });
  if (!response.ok) {
    throw new Error(await readErrorMessage(response));
  }
}
