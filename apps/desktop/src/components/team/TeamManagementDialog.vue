<script setup lang="ts">
// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { ArrowRight, CalendarClock, Check, CheckCircle2, ChevronDown, ChevronRight, Clock, Copy, Database, Download, Eye, EyeOff, History, KeyRound, Loader2, Maximize2, Minimize2, Pencil, Plus, RefreshCw, Shield, ShieldAlert, ShieldCheck, Sparkles, Trash2, UserCheck, Users } from "@lucide/vue";
import DangerConfirmDialog from "@/components/editor/DangerConfirmDialog.vue";
import DatabaseIcon from "@/components/icons/DatabaseIcon.vue";
import McpHttpClientConfigPanel from "@/components/settings/McpHttpClientConfigPanel.vue";
import TeamGrantDeadlinePicker from "@/components/team/TeamGrantDeadlinePicker.vue";
import TeamScreenWatermark from "@/components/team/TeamScreenWatermark.vue";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import ErrorBanner from "@/components/ui/ErrorBanner.vue";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import LightTooltip from "@/components/ui/LightTooltip.vue";
import PasswordInput from "@/components/ui/PasswordInput.vue";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { SearchableSelect } from "@/components/ui/searchable-select";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import TruncatedTextTooltip from "@/components/ui/TruncatedTextTooltip.vue";
import { useSqlHighlighter } from "@/composables/useSqlHighlighter";
import { useToast } from "@/composables/useToast";
import { loadWebMcpHttpStatus, saveWebMcpHttpSettings, type WebMcpHttpStatus } from "@/lib/backend/api";
import { copyToClipboard } from "@/lib/common/clipboard";
import type { McpHttpClientTab } from "@/lib/mcp/mcpConfigTemplates";
import { defaultTeamWatermarkSettings, type AuthenticatedTeamUser, type TeamRole, type TeamWatermarkSettings, type WatermarkDensity } from "@/lib/startup/startupAuthentication";
import {
  clampAuditDetailPaneWidth,
  createAuditAutoRefreshController,
  DEFAULT_AUDIT_AUTO_REFRESH_SEC,
  DEFAULT_AUDIT_DETAIL_PANE_RATIO,
  formatAuditRefreshClock,
  hasUnseenAuditFacetInEvents,
  normalizeAuditAutoRefreshSec,
  reconcileAuditDetailState,
  resolveAuditRowClick,
  shouldRunAuditAutoRefresh,
  WIDE_AUDIT_DETAIL_PANE_RATIO,
  type AuditAutoRefreshIntervalSec,
} from "@/lib/team/auditAutoRefresh";
import { buildAuditConnectionOptions, buildAuditEngineOptions, normalizeAuditDbType, resolveAuditEngineLabel, type AuditConnectionOption, type AuditEngineOption } from "@/lib/team/auditFilterOptions";
import { buildEffectiveConnectionGrantItems, defaultCustomGrantExpirySec, formatGrantDeadlineMinute, mergeSensitivityLevels, normalizeSensitivityLevel } from "@/lib/team/grantValidity";
import {
  adminRevokeMcpToken,
  changeOwnPassword,
  createTeamGroup,
  createTeamUser,
  deleteConnectionGrant,
  deleteExpiredConnectionGrants,
  deleteTeamGroup,
  deleteTeamMaskingRule,
  deleteTeamUser,
  exportAuditCsv,
  fetchAdminMcpTokens,
  fetchAuditFacets,
  fetchConnectionDatabases,
  fetchConnectionGrants,
  fetchConnectionObjects,
  fetchConnectionsSummary,
  fetchMyGrants,
  fetchMyMcpTokens,
  fetchTeamGroups,
  fetchTeamMaskingPolicy,
  fetchTeamMaskingRules,
  fetchTeamSessions,
  fetchTeamUsers,
  fetchTeamWatermarkSettings,
  issueMyMcpToken,
  queryAuditEvents,
  resetTeamUserPassword,
  revokeMyMcpToken,
  revokeTeamSession,
  saveTeamMaskingPolicy,
  saveTeamWatermarkSettings,
  updateTeamGroup,
  updateTeamUser,
  upsertConnectionGrant,
  upsertTeamMaskingRule,
  verifyAuditHashChain,
  type AdminConnectionSummary,
  type AuditChainVerifyResult,
  type AuditEvent,
  type AuditFacetsResponse,
  type AuditQueryFilter,
  type ConnectionGrant,
  type DataMaskingRule,
  type EffectiveConnectionAccess,
  type GrantSubjectType,
  type IssuedTeamMcpToken,
  type MaskingAlgorithm,
  type MyMcpTokensResponse,
  type PermSet,
  type SensitivityLevel,
  type TeamGroup,
  type TeamMaskingPolicy,
  type TeamMcpMode,
  type TeamMcpTokenInfo,
  type TeamSessionInfo,
  type TeamUser,
  type UnresolvedQueryMode,
} from "@/lib/team/teamApi";

type TeamTabId = "audit" | "users" | "groups" | "grants" | "sessions" | "security" | "profile";
type PermFieldKey = keyof PermSet;
type MatrixValidityPreset = "permanent" | "1h" | "4h" | "24h" | "7d" | "custom";
type MatrixRowValidity = { kind: "preset"; preset: MatrixValidityPreset } | { kind: "timestamp"; expiresAt: number };
interface MatrixObjectRuleDraft {
  uid: string;
  database: string;
  schemaInput: string;
  tablesInput: string;
  perms: PermSet;
  clearanceLevel: SensitivityLevel;
  validity: MatrixRowValidity;
  touched: boolean;
}
type PendingDangerAction =
  | { kind: "delete-user"; user: TeamUser }
  | { kind: "delete-group"; group: TeamGroup }
  | { kind: "delete-grant"; grant: ConnectionGrant }
  | { kind: "cleanup-expired-grants"; count: number }
  | { kind: "delete-masking-rule"; rule: DataMaskingRule }
  | { kind: "revoke-session"; session: TeamSessionInfo }
  | { kind: "revoke-my-mcp-token"; token: TeamMcpTokenInfo }
  | { kind: "admin-revoke-mcp-token"; token: TeamMcpTokenInfo };

const props = defineProps<{
  open: boolean;
  active?: boolean;
  currentUser?: AuthenticatedTeamUser;
  clientIp?: string;
  watermarkSettings?: TeamWatermarkSettings;
}>();

const emit = defineEmits<{
  "grants-changed": [];
  "password-changed": [];
  "watermark-changed": [settings: TeamWatermarkSettings];
}>();

const ALL_SELECT_VALUE = "__all__";
const teamSelectTriggerClass = "cursor-pointer gap-2 pr-2.5 text-xs [&>svg]:size-3.5 [&[data-state=open]>svg]:rotate-180 [&>svg]:transition-transform [&>svg]:duration-150";
const teamSearchableTriggerClass = "cursor-pointer gap-2 pr-2.5 text-xs [&[data-state=open]>svg]:rotate-180 [&>svg]:transition-transform [&>svg]:duration-150";

const { locale } = useI18n();
const { toast } = useToast();
const { highlight: highlightSql } = useSqlHighlighter();
const isZh = computed(() => String(locale.value).toLowerCase().startsWith("zh"));
const isAdmin = computed(() => props.currentUser?.role === "admin");
const canViewGlobalAudit = computed(() => props.currentUser?.role === "admin" || props.currentUser?.role === "auditor");

const activeTab = ref<TeamTabId>("audit");
const loading = ref(false);
const errorMsg = ref("");
const auditStatementCopied = ref(false);
const confirmDialogOpen = ref(false);
const pendingDangerAction = ref<PendingDangerAction | null>(null);

// Core IAM data
const users = ref<TeamUser[]>([]);
const groups = ref<TeamGroup[]>([]);
const connections = ref<AdminConnectionSummary[]>([]);
const grants = ref<ConnectionGrant[]>([]);
const sessions = ref<TeamSessionInfo[]>([]);
const myGrants = ref<EffectiveConnectionAccess[]>([]);

// Live database discovery cache & error state per connection
const connectionDatabasesMap = ref<Record<string, string[]>>({});
const connectionDiscoveryErrorsMap = ref<Record<string, string>>({});
const loadingDatabasesConnIds = ref<Record<string, boolean>>({});
let discoveryRequestSeq = 0;
const latestDiscoverySeqByConn: Record<string, number> = {};

// Master-Detail Users Workbench state
const userSearchQuery = ref("");
const userPanelMode = ref<"detail" | "create">("detail");
const selectedUserId = ref("");
const showResetPwdBar = ref(false);
const resetPwdValue = ref("");
const resetPwdMustChange = ref(false);

// Create User form state
const newUsername = ref("");
const newDisplayName = ref("");
const newUserPassword = ref("");
const newUserRole = ref<TeamRole>("member");
const newUserMcpMode = ref<TeamMcpMode>("disabled");
const newUserMustChangePwd = ref(false);
const newUserGroupIds = ref<string[]>([]);

// Master-Detail Groups Workbench state
const groupSearchQuery = ref("");
const groupPanelMode = ref<"detail" | "create">("detail");
const selectedGroupId = ref("");
const groupSubView = ref<"matrix" | "members">("matrix");
const editGroupName = ref("");
const editGroupDescription = ref("");
const editGroupMemberIds = ref<string[]>([]);
const editGroupMcpMode = ref<TeamMcpMode>("disabled");
const newGroupName = ref("");
const newGroupDescription = ref("");
const newGroupMemberIds = ref<string[]>([]);
const newGroupMcpMode = ref<TeamMcpMode>("disabled");

// Team MCP HTTP endpoint & personal/admin MCP tokens state
const teamWebMcpStatus = ref<WebMcpHttpStatus | null>(null);
const showTeamMcpEndpointConfig = ref(false);
const teamMcpEnabledDraft = ref(false);
const teamMcpAllowedHostsText = ref("");
const teamMcpAllowedOriginsText = ref("");
const teamMcpSaving = ref(false);
const adminMcpTokens = ref<TeamMcpTokenInfo[]>([]);
const showSelectedUserTokens = ref(false);
const myMcpState = ref<MyMcpTokensResponse | null>(null);
const newMcpTokenName = ref("");
const newlyIssuedMcpToken = ref<IssuedTeamMcpToken | null>(null);
const rawMcpTokenCopied = ref(false);
const showMcpClientConfig = ref(false);
const mcpClientConfigTab = ref<McpHttpClientTab>("claude");
const mcpClientConfigCopiedTab = ref<McpHttpClientTab | "">("");

// Shared Connection x Database Permission Matrix state (used in Users & Groups workbenches)
const matrixConnectionId = ref("");
const matrixDbSearch = ref("");
const matrixCustomDbInput = ref("");
const matrixExtraDbs = ref<string[]>([]);
const matrixWildcardPerms = ref<PermSet>(emptyPermSet());
const matrixDbPerms = ref<Record<string, PermSet>>({});
const matrixWildcardClearance = ref<SensitivityLevel>("L1");
const matrixDbClearance = ref<Record<string, SensitivityLevel>>({});
const matrixDefaultPreset = ref<MatrixValidityPreset>("permanent");
const matrixCustomExpiresSec = ref<number>(defaultCustomGrantExpirySec(Math.floor(Date.now() / 1000)));
const matrixCustomPickerOpen = ref(false);
const matrixWildcardValidity = ref<MatrixRowValidity>({ kind: "preset", preset: "permanent" });
const matrixDbValidity = ref<Record<string, MatrixRowValidity>>({});
const matrixObjectRules = ref<MatrixObjectRuleDraft[]>([]);
const matrixExpandedObjectDbs = ref<Record<string, boolean>>({});
const discoveredDbSchemasMap = ref<Record<string, string[]>>({});
const discoveredDbTablesMap = ref<Record<string, string[]>>({});
const loadingDbObjectsMap = ref<Record<string, boolean>>({});
const objectTablePickerSearch = ref("");
let matrixObjectRuleUidSeq = 0;
const matrixTouchedRowKeys = ref<string[]>([]);
const matrixDirty = ref(false);

const THREE_TIER_SCHEMA_ENGINES = new Set([
  "postgres",
  "opengauss",
  "kingbase",
  "highgo",
  "uxdb",
  "vastbase",
  "gaussdb",
  "gbase8c",
  "redshift",
  "kwdb",
  "duckdb",
  "sqlserver",
  "oracle",
  "oceanbase-oracle",
  "dameng",
  "yashandb",
  "db2",
  "saphana",
  "vertica",
  "exasol",
  "h2",
  "snowflake",
  "trino",
  "prestosql",
  "kyuubi",
  "databricks",
  "xugu",
  "oscar",
  "iris",
]);
const NON_TABLE_ENGINES = new Set(["redis", "etcd", "zookeeper", "nacos", "consul", "mq", "mqtt"]);

// Live clock for countdown badges & real-time grant expiry filtering
const nowUnixSec = ref(Math.floor(Date.now() / 1000));
let expiryClockTimer: ReturnType<typeof setInterval> | undefined;

// Global Grants Registry filters
const grantFilterSubjectKey = ref("");
const grantFilterConnectionId = ref("");
const grantFilterSubjectKind = ref("");
const grantFilterValidity = ref<"" | "active" | "temporary" | "expired">("");

// Team Security sub-view: Dynamic Data Masking (default) + Anti-Screenshot Watermark (Admin)
const securitySubView = ref<"masking" | "watermark">("masking");
const defaultMaskingPolicy = (): TeamMaskingPolicy => ({
  enabled: true,
  enforceOnMcpAndAi: true,
  applyToAdmins: false,
  blockWhereOnSensitive: true,
  unresolvedQueryMode: "reject",
});
const maskingPolicy = ref<TeamMaskingPolicy>(defaultMaskingPolicy());
const maskingPolicyDraft = ref<TeamMaskingPolicy>(defaultMaskingPolicy());
const maskingPolicySaving = ref(false);
const maskingRules = ref<DataMaskingRule[]>([]);
const maskingRuleSaving = ref(false);
const maskingFilterConnectionId = ref("");
const maskingFilterKeyword = ref("");
const editingMaskingRuleId = ref<string | null>(null);
const ruleDraftName = ref("");
const ruleDraftConnectionId = ref("*");
const ruleDraftDatabasePattern = ref("*");
const ruleDraftTablePattern = ref("*");
const ruleDraftColumnsInput = ref("");
const ruleDraftTargetUserIds = ref<string[]>([]);
const ruleTargetUserPopoverOpen = ref(false);
const ruleTargetUserSearch = ref("");
const ruleDraftLevel = ref<SensitivityLevel>("L3");
const ruleDraftAlgorithm = ref<MaskingAlgorithm>("partial");
const ruleDraftEnabled = ref(true);

// Team Screen Watermark policy state (Admin)
const watermarkDraft = ref<TeamWatermarkSettings>(props.watermarkSettings ? { ...props.watermarkSettings } : defaultTeamWatermarkSettings());
const watermarkSaving = ref(false);

// Audit Gateway state
const auditItems = ref<AuditEvent[]>([]);
const auditTotal = ref(0);
const auditOffset = ref(0);
const auditLimit = 50;
const selectedAuditEvent = ref<AuditEvent | null>(null);
const auditDetailExpanded = ref(false);
const auditDetailWideMode = ref(false);
const auditSplitContainerRef = ref<HTMLElement | null>(null);
const auditDetailWidthPx = ref<number | null>(null);
const isResizingAuditDetail = ref(false);
let auditResizeStartX = 0;
let auditResizeStartWidth = 0;
const auditAutoRefreshSec = ref<AuditAutoRefreshIntervalSec>(DEFAULT_AUDIT_AUTO_REFRESH_SEC);
const auditSilentRefreshing = ref(false);
const auditLastRefreshedAtMs = ref(0);
const isDocumentHidden = ref(typeof document !== "undefined" ? document.visibilityState === "hidden" : false);
let auditQuerySeq = 0;
let lastCommittedAuditFilter: AuditQueryFilter | null = null;
const verifyResult = ref<AuditChainVerifyResult | null>(null);
const auditFacets = ref<AuditFacetsResponse>({ dbTypes: [], connections: [] });
const auditFilterUsername = ref("");
const auditFilterCategory = ref("");
const auditFilterDbType = ref("");
const auditFilterConnectionId = ref("");
const auditFilterPerm = ref("");
const auditFilterDecision = ref("");
const auditFilterStatus = ref("");
const auditFilterMaskingMode = ref<"" | "plaintext" | "masked">("");
const auditFilterKeyword = ref("");

// Profile self password change & effective authorizations filter
const oldPassword = ref("");
const newOwnPassword = ref("");
const confirmOwnPassword = ref("");
const myGrantsSearchQuery = ref("");
const refreshingMyGrants = ref(false);

function emptyPermSet(): PermSet {
  return {
    canQuery: false,
    canDml: false,
    canDdl: false,
    canExport: false,
    canAdmin: false,
  };
}

function hasAnyPerm(perms?: PermSet | null): boolean {
  if (!perms) return false;
  return perms.canQuery || perms.canDml || perms.canDdl || perms.canExport || perms.canAdmin;
}

function mergePermSets(a: PermSet, b: PermSet): PermSet {
  return {
    canQuery: a.canQuery || b.canQuery,
    canDml: a.canDml || b.canDml,
    canDdl: a.canDdl || b.canDdl,
    canExport: a.canExport || b.canExport,
    canAdmin: a.canAdmin || b.canAdmin,
  };
}

function permSignature(p: PermSet): string {
  return `${Number(p.canQuery)}-${Number(p.canDml)}-${Number(p.canDdl)}-${Number(p.canExport)}-${Number(p.canAdmin)}`;
}

const availableTabs = computed<Array<{ id: TeamTabId; label: string }>>(() => {
  const list: Array<{ id: TeamTabId; label: string }> = [
    {
      id: "audit",
      label: canViewGlobalAudit.value ? (isZh.value ? "统一审计网关" : "Unified Audit Gateway") : isZh.value ? "我的执行审计" : "My Execution Audit",
    },
  ];
  if (isAdmin.value) {
    list.push(
      { id: "users", label: isZh.value ? "用户管理" : "Users" },
      { id: "groups", label: isZh.value ? "用户组管理" : "Groups" },
      { id: "grants", label: isZh.value ? "数据库与操作授权" : "Global Grants" },
      { id: "sessions", label: isZh.value ? "在线会话" : "Active Sessions" },
      { id: "security", label: isZh.value ? "安全与数据脱敏" : "Security & Masking" },
    );
  }
  list.push({ id: "profile", label: isZh.value ? "我的权限与密码" : "My Access & Password" });
  return list;
});

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function isGrantExpired(grant: { expiresAt?: number | null }): boolean {
  return grant.expiresAt != null && grant.expiresAt <= nowUnixSec.value;
}

function isGrantExpiringSoon(expiresAt?: number | null): boolean {
  if (expiresAt == null) return false;
  const diff = expiresAt - nowUnixSec.value;
  return diff > 0 && diff <= 1800;
}

function formatShortDeadline(unixSec?: number | null): string {
  if (!unixSec) return "";
  const d = new Date(unixSec * 1000);
  const now = new Date(nowUnixSec.value * 1000);
  const mdHm = `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  return d.getFullYear() === now.getFullYear() ? mdHm : `${d.getFullYear()}-${mdHm}`;
}

function formatGrantRemaining(expiresAt?: number | null): string {
  if (expiresAt == null) return isZh.value ? "长期有效" : "Permanent";
  const diff = expiresAt - nowUnixSec.value;
  if (diff <= 0) return isZh.value ? "已到期" : "Expired";
  if (diff < 60) return isZh.value ? "剩 <1分钟" : "<1m left";
  if (diff < 3600) {
    const mins = Math.ceil(diff / 60);
    return isZh.value ? `剩 ${mins}分钟` : `${mins}m left`;
  }
  if (diff < 86400) {
    const hours = Math.floor(diff / 3600);
    const mins = Math.floor((diff % 3600) / 60);
    if (isZh.value) return mins > 0 ? `剩 ${hours}小时${mins}分` : `剩 ${hours}小时`;
    return mins > 0 ? `${hours}h ${mins}m left` : `${hours}h left`;
  }
  const days = Math.floor(diff / 86400);
  const hours = Math.floor((diff % 86400) / 3600);
  if (isZh.value) return hours > 0 ? `剩 ${days}天${hours}小时` : `剩 ${days}天`;
  return hours > 0 ? `${days}d ${hours}h left` : `${days}d left`;
}

function grantValidityBadgeClass(expiresAt?: number | null): string {
  if (expiresAt == null) return "bg-muted text-muted-foreground";
  if (expiresAt <= nowUnixSec.value) return "bg-destructive/15 text-destructive";
  if (isGrantExpiringSoon(expiresAt)) return "bg-amber-500/15 text-amber-600 dark:text-amber-400";
  return "bg-sky-500/15 text-sky-600 dark:text-sky-400";
}

const matrixValidityPresetOptions = computed<Array<{ id: MatrixValidityPreset; label: string; shortLabel: string }>>(() => [
  { id: "permanent", label: isZh.value ? "长期有效" : "Permanent", shortLabel: isZh.value ? "长期有效" : "Permanent" },
  { id: "1h", label: isZh.value ? "1 小时" : "1 Hour", shortLabel: isZh.value ? "⏱ 1 小时" : "⏱ 1h" },
  { id: "4h", label: isZh.value ? "4 小时" : "4 Hours", shortLabel: isZh.value ? "⏱ 4 小时" : "⏱ 4h" },
  { id: "24h", label: isZh.value ? "24 小时" : "24 Hours", shortLabel: isZh.value ? "⏱ 24 小时" : "⏱ 24h" },
  { id: "7d", label: isZh.value ? "7 天" : "7 Days", shortLabel: isZh.value ? "⏱ 7 天" : "⏱ 7d" },
  { id: "custom", label: isZh.value ? "自定义时间" : "Custom", shortLabel: isZh.value ? "⏱ 自定义" : "⏱ Custom" },
]);

const matrixPermColumns = computed<Array<{ key: PermFieldKey; label: string; code: string }>>(() => [
  { key: "canQuery", label: isZh.value ? "查询" : "Query", code: "query" },
  { key: "canDml", label: isZh.value ? "变更" : "DML", code: "dml" },
  { key: "canDdl", label: isZh.value ? "结构" : "DDL", code: "ddl" },
  { key: "canExport", label: isZh.value ? "导出" : "Export", code: "export" },
  { key: "canAdmin", label: isZh.value ? "运维" : "Admin", code: "admin" },
]);

const activeConnectionMap = computed(() => new Map(connections.value.map((c) => [c.id, c])));
const grantFilterSubjectValues = computed<string[]>(() => ["", ...users.value.map((u) => `user:${u.id}`), ...groups.value.map((g) => `group:${g.id}`)]);
const grantFilterConnectionValues = computed<string[]>(() => ["", ...connections.value.map((c) => c.id)]);

const auditEngineOptions = computed<AuditEngineOption[]>(() => buildAuditEngineOptions(connections.value, auditFacets.value));
const auditEngineMap = computed(() => new Map(auditEngineOptions.value.map((item) => [item.dbType, item])));
const auditEngineSelectValues = computed<string[]>(() => ["", ...auditEngineOptions.value.map((item) => item.dbType)]);

const auditConnectionOptions = computed<AuditConnectionOption[]>(() => buildAuditConnectionOptions(connections.value, auditFacets.value, auditFilterDbType.value));
const allAuditConnectionMap = computed(() => new Map(buildAuditConnectionOptions(connections.value, auditFacets.value, "").map((item) => [item.id, item])));
const auditConnectionSelectValues = computed<string[]>(() => ["", ...auditConnectionOptions.value.map((item) => item.id)]);
const isNonDbAuditCategory = computed(() => auditFilterCategory.value === "auth" || auditFilterCategory.value === "management");

const filteredUsers = computed<TeamUser[]>(() => {
  const q = userSearchQuery.value.trim().toLowerCase();
  if (!q) return users.value;
  return users.value.filter((u) => u.username.toLowerCase().includes(q) || (u.displayName || "").toLowerCase().includes(q) || u.role.toLowerCase().includes(q));
});

const selectedUser = computed<TeamUser | null>(() => users.value.find((u) => u.id === selectedUserId.value) ?? null);

const filteredGroups = computed<TeamGroup[]>(() => {
  const q = groupSearchQuery.value.trim().toLowerCase();
  if (!q) return groups.value;
  return groups.value.filter((g) => g.name.toLowerCase().includes(q) || g.description.toLowerCase().includes(q));
});

const selectedGroup = computed<TeamGroup | null>(() => groups.value.find((g) => g.id === selectedGroupId.value) ?? null);

const activeMatrixSubject = computed<{ subjectType: GrantSubjectType; subjectId: string } | null>(() => {
  if (activeTab.value === "users" && userPanelMode.value === "detail" && selectedUser.value?.role === "member") {
    return { subjectType: "user", subjectId: selectedUser.value.id };
  }
  if (activeTab.value === "groups" && groupPanelMode.value === "detail" && selectedGroup.value && groupSubView.value === "matrix") {
    return { subjectType: "group", subjectId: selectedGroup.value.id };
  }
  return null;
});

const isMatrixDiscoveryLoading = computed<boolean>(() => Boolean(matrixConnectionId.value && loadingDatabasesConnIds.value[matrixConnectionId.value]));

const databaseDiscoveryError = computed<string>(() => {
  if (!matrixConnectionId.value) return "";
  return connectionDiscoveryErrorsMap.value[matrixConnectionId.value] ?? "";
});

const expiredGrantsCount = computed<number>(() => grants.value.filter((item) => isGrantExpired(item)).length);

const filteredGrants = computed<ConnectionGrant[]>(() => {
  return grants.value.filter((item) => {
    if (grantFilterConnectionId.value && item.connectionId !== grantFilterConnectionId.value) {
      return false;
    }
    if (grantFilterSubjectKind.value && item.subjectType !== grantFilterSubjectKind.value) {
      return false;
    }
    if (grantFilterSubjectKey.value && `${item.subjectType}:${item.subjectId}` !== grantFilterSubjectKey.value) {
      return false;
    }
    if (grantFilterValidity.value === "active" && isGrantExpired(item)) {
      return false;
    }
    if (grantFilterValidity.value === "temporary" && (item.expiresAt == null || isGrantExpired(item))) {
      return false;
    }
    if (grantFilterValidity.value === "expired" && !isGrantExpired(item)) {
      return false;
    }
    return true;
  });
});

const highlightedSelectedStatement = computed<string>(() => (auditDetailExpanded.value && selectedAuditEvent.value ? highlightSql(selectedAuditEvent.value.statementText) : ""));
const auditLastRefreshedClock = computed<string>(() => formatAuditRefreshClock(auditLastRefreshedAtMs.value));
const auditDetailPaneStyle = computed<Record<string, string>>(() => {
  if (auditDetailWidthPx.value !== null) {
    return { "--audit-detail-w": `${auditDetailWidthPx.value}px` };
  }
  const pct = auditDetailWideMode.value ? Math.round(WIDE_AUDIT_DETAIL_PANE_RATIO * 100) : Math.round(DEFAULT_AUDIT_DETAIL_PANE_RATIO * 100);
  return { "--audit-detail-w": `${pct}%` };
});

const confirmDialogMeta = computed(() => {
  const action = pendingDangerAction.value;
  if (!action) {
    return { title: "", message: "", detailsText: "", confirmLabel: "" };
  }
  if (action.kind === "delete-user") {
    const u = action.user;
    return {
      title: isZh.value ? "删除团队用户" : "Delete Team User",
      message: isZh.value ? `确认删除用户 ${u.displayName || u.username} (@${u.username})？该用户的在线会话与个人直授规则将被一并清理，历史审计记录保留。` : `Delete user ${u.displayName || u.username} (@${u.username})? Active sessions and direct grants will be removed; audit logs remain intact.`,
      detailsText: isZh.value ? `账号：@${u.username}\n角色：${roleLabel(u.role)}` : `Username: @${u.username}\nRole: ${roleLabel(u.role)}`,
      confirmLabel: isZh.value ? "确认删除" : "Delete User",
    };
  }
  if (action.kind === "delete-group") {
    const g = action.group;
    return {
      title: isZh.value ? "删除用户组" : "Delete User Group",
      message: isZh.value ? `确认删除用户组「${g.name}」？关联到该用户组的数据库授权规则将一并失效。` : `Delete user group "${g.name}"? Database grants assigned to this group will also be removed.`,
      detailsText: isZh.value ? `分组名称：${g.name}\n包含成员：${g.memberUserIds.length} 人` : `Group: ${g.name}\nMembers: ${g.memberUserIds.length}`,
      confirmLabel: isZh.value ? "确认删除" : "Delete Group",
    };
  }
  if (action.kind === "delete-grant") {
    const g = action.grant;
    return {
      title: isZh.value ? "撤销数据库授权规则" : "Revoke Authorization Grant",
      message: isZh.value ? "确认撤销该条数据库与操作授权规则？撤销后目标用户或用户组将立即失去对应访问权限。" : "Revoke this database & operation grant? Access will be removed immediately.",
      detailsText: isZh.value
        ? `授权对象：${subjectLabel(g.subjectType, g.subjectId)}\n数据库连接：${connectionLabel(g.connectionId)}\n数据库范围：${g.allDatabases ? "*" : g.databases.join(", ")}\n操作许可：${shortPermCodes(g.perms)}\n授权时效：${g.expiresAt ? `${formatGrantRemaining(g.expiresAt)} (${formatTimeSec(g.expiresAt)})` : "长期有效"}`
        : `Subject: ${subjectLabel(g.subjectType, g.subjectId)}\nConnection: ${connectionLabel(g.connectionId)}\nDatabases: ${g.allDatabases ? "*" : g.databases.join(", ")}\nActions: ${shortPermCodes(g.perms)}`,
      confirmLabel: isZh.value ? "确认撤销" : "Revoke Grant",
    };
  }
  if (action.kind === "cleanup-expired-grants") {
    return {
      title: isZh.value ? "一键清理已到期授权记录" : "Clean Up Expired Grants",
      message: isZh.value ? `确认清理全部 ${action.count} 条已到期的历史临时授权规则？所有当前生效中的长期授权与未到期临时授权均不受影响。` : `Remove all ${action.count} expired temporary grant records? Active permanent and temporary grants remain untouched.`,
      detailsText: isZh.value ? `待清理过期规则数：${action.count} 条` : `Expired rules to clean up: ${action.count}`,
      confirmLabel: isZh.value ? "确认清理" : "Clean Up",
    };
  }
  if (action.kind === "delete-masking-rule") {
    const r = action.rule;
    return {
      title: isZh.value ? "删除敏感数据脱敏规则" : "Delete Data Masking Rule",
      message: isZh.value ? `确认删除脱敏规则「${r.name}」？删除后匹配的字段将恢复按原值返回（除非被其他规则覆盖）。` : `Delete masking rule "${r.name}"? Matching columns will no longer be masked by this rule.`,
      detailsText: isZh.value
        ? `规则名称：${r.name}\n生效范围：${r.connectionId === "*" ? "全局所有连接 (*)" : connectionLabel(r.connectionId)} / ${r.databasePattern} / ${r.tablePattern}\n匹配字段：${r.columnPatterns.join(", ")}\n敏感分级：${r.sensitivityLevel} · ${maskingAlgorithmLabel(r.algorithm)}`
        : `Rule: ${r.name}\nScope: ${r.connectionId} / ${r.databasePattern} / ${r.tablePattern}\nColumns: ${r.columnPatterns.join(", ")}`,
      confirmLabel: isZh.value ? "确认删除" : "Delete Rule",
    };
  }
  if (action.kind === "revoke-my-mcp-token") {
    const tok = action.token;
    return {
      title: isZh.value ? "吊销个人 MCP Token" : "Revoke Personal MCP Token",
      message: isZh.value ? `确认吊销个人 MCP Token「${tok.name}」？使用该 Token 的 AI 客户端将立即无法连接 /mcp。` : `Revoke personal MCP token "${tok.name}"? AI clients using it will lose /mcp access immediately.`,
      detailsText: isZh.value ? `名称：${tok.name}\n前缀：${tok.tokenPrefix}...` : `Name: ${tok.name}\nPrefix: ${tok.tokenPrefix}...`,
      confirmLabel: isZh.value ? "确认吊销" : "Revoke Token",
    };
  }
  if (action.kind === "admin-revoke-mcp-token") {
    const tok = action.token;
    return {
      title: isZh.value ? "强制吊销成员 MCP Token" : "Force Revoke User MCP Token",
      message: isZh.value ? `确认强制吊销用户 @${tok.username} 的 MCP Token「${tok.name}」？` : `Force revoke @${tok.username}'s MCP token "${tok.name}"?`,
      detailsText: isZh.value ? `用户：@${tok.username}\nToken 名称：${tok.name}\n前缀：${tok.tokenPrefix}...` : `User: @${tok.username}\nName: ${tok.name}\nPrefix: ${tok.tokenPrefix}...`,
      confirmLabel: isZh.value ? "强制吊销" : "Revoke Token",
    };
  }
  const s = action.session;
  return {
    title: isZh.value ? "强制下线在线会话" : "Revoke Active Session",
    message: isZh.value ? `确认强制踢出用户 @${s.username} 的当前在线会话？该会话将立即失效并需重新登录。` : `Force sign-out this active session for @${s.username}?`,
    detailsText: isZh.value ? `用户：${s.displayName || s.username} (@${s.username})\n客户端 IP：${s.clientIp || "-"}` : `User: ${s.displayName || s.username} (@${s.username})\nClient IP: ${s.clientIp || "-"}`,
    confirmLabel: isZh.value ? "强制下线" : "Revoke Session",
  };
});

function clearMessages() {
  errorMsg.value = "";
}

function notifySuccess(msg: string) {
  toast(msg, 3000);
}

function roleLabel(role: string): string {
  if (role === "admin") return isZh.value ? "管理员 (admin)" : "Admin";
  if (role === "auditor") return isZh.value ? "审计员 (auditor)" : "Auditor";
  return isZh.value ? "成员 (member)" : "Member";
}

function shortRoleBadge(role: string): string {
  if (role === "admin") return isZh.value ? "管理员" : "admin";
  if (role === "auditor") return isZh.value ? "审计员" : "auditor";
  return "member";
}

function roleBadgeClass(role: string): string {
  if (role === "admin") return "bg-primary/15 text-primary";
  if (role === "auditor") return "bg-amber-500/15 text-amber-600 dark:text-amber-400";
  return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
}

function mcpModeRank(mode?: TeamMcpMode | null): number {
  if (mode === "inherit") return 2;
  if (mode === "read_only") return 1;
  return 0;
}

function mcpModeLabel(mode?: TeamMcpMode | null): string {
  if (mode === "inherit") return isZh.value ? "跟随用户权限" : "Follow User Perms";
  if (mode === "read_only") return isZh.value ? "仅只读 (Read-only)" : "Read-only";
  return isZh.value ? "未授权 (关闭)" : "Disabled";
}

function shortMcpBadge(mode?: TeamMcpMode | null): string {
  if (mode === "inherit") return isZh.value ? "MCP 跟随" : "MCP";
  if (mode === "read_only") return isZh.value ? "MCP 只读" : "MCP RO";
  return "";
}

function mcpBadgeClass(mode?: TeamMcpMode | null): string {
  if (mode === "inherit") return "bg-violet-500/15 text-violet-600 dark:text-violet-400";
  if (mode === "read_only") return "bg-sky-500/15 text-sky-600 dark:text-sky-400";
  return "bg-muted text-muted-foreground";
}

function inheritedGroupMcpForUser(user: TeamUser): { mode: TeamMcpMode; groupNames: string[] } {
  let maxMode: TeamMcpMode = "disabled";
  const groupNames: string[] = [];
  for (const gid of user.groupIds) {
    const grp = groups.value.find((g) => g.id === gid);
    if (!grp) continue;
    const mode = grp.mcpMode ?? "disabled";
    if (mode !== "disabled") {
      groupNames.push(`${grp.name}(${mcpModeLabel(mode)})`);
      if (mcpModeRank(mode) > mcpModeRank(maxMode)) {
        maxMode = mode;
      }
    }
  }
  return { mode: maxMode, groupNames };
}

const selectedUserMcpTokens = computed<TeamMcpTokenInfo[]>(() => {
  const uid = selectedUser.value?.id;
  if (!uid) return [];
  return adminMcpTokens.value.filter((tok) => tok.userId === uid);
});

const myMcpEndpointUrl = computed<string>(() => {
  const path = myMcpState.value?.endpointPath || teamWebMcpStatus.value?.endpointPath || "/mcp";
  if (typeof window === "undefined") return path;
  return `${window.location.origin}${path}`;
});

function isMcpAuditEvent(ev: AuditEvent): boolean {
  return Boolean(ev.source && ev.source.startsWith("mcp:"));
}

function formatAuditChannel(ev: AuditEvent): string {
  if (!ev.source) return "-";
  if (ev.source.startsWith("mcp:")) {
    return `MCP (${ev.source.slice(4)})`;
  }
  return `Web (${ev.source})`;
}

function auditDecisionBadgeClass(ev: AuditEvent): string {
  if (ev.decision === "denied") return "bg-destructive/15 text-destructive";
  if (ev.status === "error") return "bg-amber-500/15 text-amber-600 dark:text-amber-400";
  return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
}

function formatTimeSec(unixSec: number): string {
  if (!unixSec) return "-";
  return new Date(unixSec * 1000).toLocaleString();
}

function formatTimeMs(unixMs: number): string {
  if (!unixMs) return "-";
  return new Date(unixMs).toLocaleString();
}

function engineLabel(dbType?: string | null): string {
  return resolveAuditEngineLabel(dbType);
}

function categoryLabel(category: string): string {
  if (category === "auth") return isZh.value ? "登录认证" : "Auth";
  if (category === "management") return isZh.value ? "权限管理" : "IAM";
  if (category === "export") return isZh.value ? "数据导出" : "Export";
  if (category === "execution") return isZh.value ? "数据库执行" : "Execution";
  return category;
}

function isHistoricalConnection(connectionId?: string | null): boolean {
  if (!connectionId) return false;
  return allAuditConnectionMap.value.get(connectionId)?.isHistorical ?? false;
}

function connectionLabel(connectionId: string): string {
  const found = connections.value.find((c) => c.id === connectionId);
  if (found) return `${found.name} (${engineLabel(found.dbType)})`;
  const historical = allAuditConnectionMap.value.get(connectionId);
  if (historical) {
    const tag = isZh.value ? "历史" : "Historical";
    return historical.engineLabel ? `${historical.name} (${historical.engineLabel} · ${tag})` : `${historical.name} (${tag})`;
  }
  return connectionId;
}

function subjectLabel(subjectType: GrantSubjectType, subjectId: string): string {
  if (subjectType === "user") {
    const u = users.value.find((item) => item.id === subjectId);
    return u ? `${u.displayName || u.username} (@${u.username})` : subjectId;
  }
  const g = groups.value.find((item) => item.id === subjectId);
  return g ? g.name : subjectId;
}

function permLabels(perms: PermSet): string[] {
  const labels: string[] = [];
  if (perms.canQuery) labels.push(isZh.value ? "查询(query)" : "query");
  if (perms.canDml) labels.push(isZh.value ? "变更(dml)" : "dml");
  if (perms.canDdl) labels.push(isZh.value ? "结构(ddl)" : "ddl");
  if (perms.canExport) labels.push(isZh.value ? "导出(export)" : "export");
  if (perms.canAdmin) labels.push(isZh.value ? "高危运维(admin)" : "admin");
  return labels;
}

function shortPermCodes(perms: PermSet): string {
  const codes: string[] = [];
  if (perms.canQuery) codes.push("query");
  if (perms.canDml) codes.push("dml");
  if (perms.canDdl) codes.push("ddl");
  if (perms.canExport) codes.push("export");
  if (perms.canAdmin) codes.push("admin");
  return codes.join("/");
}

function clearanceShortLabel(level?: SensitivityLevel | null): string {
  const lv = normalizeSensitivityLevel(level);
  if (lv === "L4") return isZh.value ? "L4 机密明文" : "L4 Secret";
  if (lv === "L3") return isZh.value ? "L3 敏感明文" : "L3 Sensitive";
  if (lv === "L2") return isZh.value ? "L2 内部明文" : "L2 Internal";
  return isZh.value ? "L1 仅脱敏" : "L1 Masked";
}

function clearanceBadgeClass(level?: SensitivityLevel | null): string {
  const lv = normalizeSensitivityLevel(level);
  if (lv === "L4") return "bg-rose-500/15 text-rose-600 dark:text-rose-400";
  if (lv === "L3") return "bg-amber-500/15 text-amber-700 dark:text-amber-300";
  if (lv === "L2") return "bg-sky-500/15 text-sky-700 dark:text-sky-300";
  return "bg-muted text-muted-foreground";
}

function sensitivityLevelBadgeClass(level: SensitivityLevel): string {
  if (level === "L4") return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
  if (level === "L3") return "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30";
  return "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30";
}

function sensitivityLevelLabel(level: SensitivityLevel): string {
  if (level === "L4") return isZh.value ? "L4 机密" : "L4 Secret";
  if (level === "L3") return isZh.value ? "L3 敏感" : "L3 Sensitive";
  return isZh.value ? "L2 内部" : "L2 Internal";
}

function maskingAlgorithmLabel(algo: MaskingAlgorithm): string {
  if (algo === "redact") return isZh.value ? "完全隐藏" : "Redact";
  if (algo === "hmac") return isZh.value ? "关联哈希 (HMAC)" : "HMAC Hash";
  return isZh.value ? "部分掩码" : "Partial Mask";
}

function maskingAlgorithmPreview(algo: MaskingAlgorithm): string {
  if (algo === "redact") return "[REDACTED]";
  if (algo === "hmac") return "hmac_9f82c1a4e03b";
  return "138****5678";
}

interface ParsedAuditMaskingBadge {
  kind: "plaintext" | "masked";
  count: number;
  level: string;
  label: string;
}

function parseAuditMaskingBadges(tag?: string | null): ParsedAuditMaskingBadge[] {
  if (!tag) return [];
  const out: ParsedAuditMaskingBadge[] = [];
  for (const part of tag.split(",")) {
    const [kind, countStr, level] = part.trim().split(":");
    const count = Number(countStr || "0");
    if (!count || !level) continue;
    if (kind === "plaintext") {
      out.push({
        kind: "plaintext",
        count,
        level,
        label: isZh.value ? `明文 ${count}列 (${level})` : `Plain ${count} (${level})`,
      });
    } else if (kind === "masked") {
      out.push({
        kind: "masked",
        count,
        level,
        label: isZh.value ? `已脱敏 ${count}列 (${level})` : `Masked ${count} (${level})`,
      });
    }
  }
  return out;
}

interface MaskingQuickPreset {
  id: string;
  labelZh: string;
  labelEn: string;
  nameZh: string;
  nameEn: string;
  columns: string;
  level: SensitivityLevel;
  algorithm: MaskingAlgorithm;
}

const MASKING_QUICK_PRESETS: MaskingQuickPreset[] = [
  { id: "phone", labelZh: "手机号", labelEn: "Phone", nameZh: "手机号脱敏", nameEn: "Phone Masking", columns: "phone, mobile, tel, user_phone, contact_phone", level: "L3", algorithm: "partial" },
  { id: "id_card", labelZh: "身份证/证件", labelEn: "ID / SSN", nameZh: "证件号脱敏", nameEn: "ID Number Masking", columns: "id_card, id_no, cert_no, ssn, passport", level: "L4", algorithm: "partial" },
  { id: "email", labelZh: "电子邮箱", labelEn: "Email", nameZh: "邮箱脱敏", nameEn: "Email Masking", columns: "email, user_email, mail", level: "L2", algorithm: "partial" },
  { id: "bank_card", labelZh: "银行卡号", labelEn: "Bank Card", nameZh: "银行卡脱敏", nameEn: "Bank Card Masking", columns: "bank_card, card_no, account_no, iban", level: "L4", algorithm: "partial" },
  { id: "real_name", labelZh: "真实姓名", labelEn: "Full Name", nameZh: "姓名脱敏", nameEn: "Full Name Masking", columns: "real_name, full_name, customer_name, id_name", level: "L2", algorithm: "partial" },
  { id: "secret", labelZh: "密钥/口令", labelEn: "Secrets & Keys", nameZh: "密钥与口令隐藏", nameEn: "Secret & Token Redaction", columns: "password, passwd, secret, api_key, access_token, private_key", level: "L4", algorithm: "redact" },
];

function applyMaskingQuickPreset(preset: MaskingQuickPreset) {
  if (!editingMaskingRuleId.value || !ruleDraftName.value.trim()) {
    ruleDraftName.value = isZh.value ? preset.nameZh : preset.nameEn;
  }
  ruleDraftColumnsInput.value = preset.columns;
  ruleDraftLevel.value = preset.level;
  ruleDraftAlgorithm.value = preset.algorithm;
}

const isMaskingPolicyDirty = computed<boolean>(() => {
  const a = maskingPolicy.value;
  const b = maskingPolicyDraft.value;
  return a.enabled !== b.enabled || a.enforceOnMcpAndAi !== b.enforceOnMcpAndAi || a.applyToAdmins !== b.applyToAdmins || a.blockWhereOnSensitive !== b.blockWhereOnSensitive || a.unresolvedQueryMode !== b.unresolvedQueryMode;
});

const activeMaskingRulesCount = computed<number>(() => maskingRules.value.filter((r) => r.enabled).length);

const ruleDraftDiscoveredDbs = computed<string[]>(() => {
  const cid = ruleDraftConnectionId.value;
  if (!cid || cid === "*") return [];
  return connectionDatabasesMap.value[cid] ?? [];
});

const teamUserByIdMap = computed<Map<string, TeamUser>>(() => new Map(users.value.map((u) => [u.id, u])));

const selectableMaskingUsers = computed<TeamUser[]>(() => {
  const selectedSet = new Set(ruleDraftTargetUserIds.value);
  return [...users.value]
    .filter((u) => u.role !== "auditor" || selectedSet.has(u.id))
    .sort((a, b) => {
      if (a.role !== b.role) return a.role === "member" ? -1 : 1;
      return a.username.localeCompare(b.username);
    });
});

const filteredSelectableMaskingUsers = computed<TeamUser[]>(() => {
  const kw = ruleTargetUserSearch.value.trim().toLowerCase();
  if (!kw) return selectableMaskingUsers.value;
  return selectableMaskingUsers.value.filter((u) => `${u.username} ${u.displayName} ${u.role}`.toLowerCase().includes(kw));
});

function formatMaskingTargetUserShort(userId: string): string {
  const u = teamUserByIdMap.value.get(userId);
  return u ? `@${u.username}` : isZh.value ? `已删除(${userId.slice(0, 6)})` : `Deleted(${userId.slice(0, 6)})`;
}

function formatRuleTargetUsersTooltip(userIds?: string[]): string {
  if (!userIds || userIds.length === 0) {
    return isZh.value ? "对全部受控用户生效（默认）" : "Applies to all governed users (default)";
  }
  return userIds
    .map((uid) => {
      const u = teamUserByIdMap.value.get(uid);
      if (!u) return formatMaskingTargetUserShort(uid);
      return u.displayName && u.displayName !== u.username ? `@${u.username} (${u.displayName})` : `@${u.username}`;
    })
    .join(", ");
}

const ruleDraftTargetUsersSummary = computed<string>(() => {
  const ids = ruleDraftTargetUserIds.value;
  if (ids.length === 0) {
    return isZh.value ? "* 全部用户 (默认)" : "* All Users (Default)";
  }
  const head = ids.slice(0, 2).map(formatMaskingTargetUserShort).join(", ");
  if (ids.length <= 2) return head;
  return isZh.value ? `${head} 等 ${ids.length} 人` : `${head} +${ids.length - 2}`;
});

function toggleRuleDraftTargetUser(userId: string) {
  const idx = ruleDraftTargetUserIds.value.indexOf(userId);
  if (idx >= 0) {
    ruleDraftTargetUserIds.value = ruleDraftTargetUserIds.value.filter((id) => id !== userId);
  } else {
    ruleDraftTargetUserIds.value = [...ruleDraftTargetUserIds.value, userId];
  }
}

function selectAllMemberUsersForRuleDraft() {
  ruleDraftTargetUserIds.value = selectableMaskingUsers.value.filter((u) => u.role === "member").map((u) => u.id);
}

function isGroupFullySelectedInRuleDraft(grp: TeamGroup): boolean {
  const validIds = grp.memberUserIds.filter((uid) => teamUserByIdMap.value.get(uid)?.role !== "auditor");
  if (validIds.length === 0) return false;
  const set = new Set(ruleDraftTargetUserIds.value);
  return validIds.every((uid) => set.has(uid));
}

function toggleGroupInRuleDraft(grp: TeamGroup) {
  const validIds = grp.memberUserIds.filter((uid) => teamUserByIdMap.value.get(uid)?.role !== "auditor");
  if (validIds.length === 0) return;
  if (isGroupFullySelectedInRuleDraft(grp)) {
    const removeSet = new Set(validIds);
    ruleDraftTargetUserIds.value = ruleDraftTargetUserIds.value.filter((uid) => !removeSet.has(uid));
  } else {
    const merged = new Set([...ruleDraftTargetUserIds.value, ...validIds]);
    ruleDraftTargetUserIds.value = [...merged];
  }
}

const maskingTargetUsersTriggerClass = "flex h-8 w-full items-center justify-between gap-1.5 rounded-md border border-input bg-transparent px-2.5 py-1 text-xs shadow-xs transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring cursor-pointer";

function maskingAllUsersOptionClass(): string {
  const base = "flex w-full items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-left transition-colors cursor-pointer";
  return ruleDraftTargetUserIds.value.length === 0 ? `${base} dbx-choice-selected font-medium` : `${base} bg-muted/15 text-muted-foreground hover:bg-muted/40 hover:text-foreground`;
}

function maskingGroupChipClass(grp: TeamGroup): string {
  const base = "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] cursor-pointer transition-colors";
  return isGroupFullySelectedInRuleDraft(grp) ? `${base} dbx-choice-selected font-medium` : `${base} bg-muted/20 text-muted-foreground hover:bg-muted/50`;
}

function maskingUserRowClass(userId: string): string {
  const base = "flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left transition-colors hover:bg-muted/45 cursor-pointer";
  return ruleDraftTargetUserIds.value.includes(userId) ? `${base} bg-primary/8` : base;
}

function maskingUserCheckboxClass(userId: string): string {
  const base = "flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-xs border transition-colors";
  return ruleDraftTargetUserIds.value.includes(userId) ? `${base} border-primary bg-primary text-primary-foreground` : `${base} border-muted-foreground/40`;
}

const filteredMaskingRules = computed<DataMaskingRule[]>(() => {
  const connFilter = maskingFilterConnectionId.value;
  const kw = maskingFilterKeyword.value.trim().toLowerCase();
  return maskingRules.value.filter((r) => {
    if (connFilter && r.connectionId !== connFilter) return false;
    if (kw) {
      const userNames = (r.targetUserIds ?? []).map(formatMaskingTargetUserShort).join(" ");
      const hay = `${r.name} ${r.connectionId} ${r.databasePattern} ${r.tablePattern} ${r.columnPatterns.join(" ")} ${userNames}`.toLowerCase();
      if (!hay.includes(kw)) return false;
    }
    return true;
  });
});

function resetMaskingRuleDraft() {
  editingMaskingRuleId.value = null;
  ruleDraftName.value = "";
  ruleDraftConnectionId.value = "*";
  ruleDraftDatabasePattern.value = "*";
  ruleDraftTablePattern.value = "*";
  ruleDraftColumnsInput.value = "";
  ruleDraftTargetUserIds.value = [];
  ruleTargetUserSearch.value = "";
  ruleDraftLevel.value = "L3";
  ruleDraftAlgorithm.value = "partial";
  ruleDraftEnabled.value = true;
}

function startEditMaskingRule(rule: DataMaskingRule) {
  editingMaskingRuleId.value = rule.id;
  ruleDraftName.value = rule.name;
  ruleDraftConnectionId.value = rule.connectionId || "*";
  ruleDraftDatabasePattern.value = rule.databasePattern || "*";
  ruleDraftTablePattern.value = rule.tablePattern || "*";
  ruleDraftColumnsInput.value = rule.columnPatterns.join(", ");
  ruleDraftTargetUserIds.value = [...(rule.targetUserIds ?? [])];
  ruleTargetUserSearch.value = "";
  ruleDraftLevel.value = normalizeSensitivityLevel(rule.sensitivityLevel) === "L1" ? "L3" : normalizeSensitivityLevel(rule.sensitivityLevel);
  ruleDraftAlgorithm.value = rule.algorithm;
  ruleDraftEnabled.value = rule.enabled;
  if (rule.connectionId && rule.connectionId !== "*") {
    void loadConnectionDatabases(rule.connectionId, false);
  }
}

function onSelectRuleDraftConnection(val: unknown) {
  const next = String(val || "*");
  ruleDraftConnectionId.value = next;
  if (next === "*") {
    ruleDraftDatabasePattern.value = "*";
  } else {
    void loadConnectionDatabases(next, false);
  }
}

async function handleSaveMaskingPolicy() {
  if (!isAdmin.value || maskingPolicySaving.value) return;
  maskingPolicySaving.value = true;
  clearMessages();
  try {
    const saved = await saveTeamMaskingPolicy(maskingPolicyDraft.value);
    maskingPolicy.value = { ...saved };
    maskingPolicyDraft.value = { ...saved };
    notifySuccess(saved.enabled ? (isZh.value ? "动态数据脱敏全局策略已保存并即时生效" : "Dynamic masking policy saved") : isZh.value ? "动态数据脱敏已全局暂停" : "Dynamic masking paused");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    maskingPolicySaving.value = false;
  }
}

async function handleSubmitMaskingRule() {
  if (!isAdmin.value || maskingRuleSaving.value) return;
  const cols = ruleDraftColumnsInput.value
    .split(/[,，\n]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (cols.length === 0) {
    errorMsg.value = isZh.value ? "请至少输入一个需要脱敏的字段名（多个字段用逗号分隔，支持 * 通配）" : "Enter at least one column name or pattern";
    return;
  }
  const autoName = ruleDraftName.value.trim() || (isZh.value ? `${cols.slice(0, 2).join("/")}${cols.length > 2 ? "等" : ""}脱敏` : `Mask ${cols.slice(0, 2).join(", ")}`);
  maskingRuleSaving.value = true;
  clearMessages();
  try {
    await upsertTeamMaskingRule({
      id: editingMaskingRuleId.value ?? undefined,
      name: autoName,
      connectionId: ruleDraftConnectionId.value.trim() || "*",
      databasePattern: ruleDraftDatabasePattern.value.trim() || "*",
      schemaPattern: "*",
      tablePattern: ruleDraftTablePattern.value.trim() || "*",
      columnPatterns: cols,
      targetUserIds: ruleDraftTargetUserIds.value,
      sensitivityLevel: ruleDraftLevel.value,
      algorithm: ruleDraftAlgorithm.value,
      enabled: ruleDraftEnabled.value,
    });
    const wasEdit = Boolean(editingMaskingRuleId.value);
    resetMaskingRuleDraft();
    maskingRules.value = await fetchTeamMaskingRules();
    notifySuccess(wasEdit ? (isZh.value ? "脱敏规则已更新并即时生效" : "Masking rule updated") : isZh.value ? "脱敏规则已添加并即时生效" : "Masking rule added");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    maskingRuleSaving.value = false;
  }
}

async function handleToggleMaskingRuleEnabled(rule: DataMaskingRule, enabled: boolean) {
  if (!isAdmin.value) return;
  clearMessages();
  try {
    await upsertTeamMaskingRule({
      id: rule.id,
      name: rule.name,
      connectionId: rule.connectionId,
      databasePattern: rule.databasePattern,
      schemaPattern: rule.schemaPattern,
      tablePattern: rule.tablePattern,
      columnPatterns: rule.columnPatterns,
      targetUserIds: rule.targetUserIds ?? [],
      sensitivityLevel: rule.sensitivityLevel,
      algorithm: rule.algorithm,
      enabled,
    });
    maskingRules.value = await fetchTeamMaskingRules();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  }
}

function requestDeleteMaskingRule(rule: DataMaskingRule) {
  pendingDangerAction.value = { kind: "delete-masking-rule", rule };
  confirmDialogOpen.value = true;
}

function toggleArrayItem(target: string[], id: string): string[] {
  return target.includes(id) ? target.filter((item) => item !== id) : [...target, id];
}

function parseDatabaseTokens(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0 && item !== "*");
}

// Directory summaries for Left Pane (excluding expired temporary grants from active counts)
function userDirectorySubtitle(user: TeamUser): string {
  if (!user.enabled) return isZh.value ? "账号已禁用" : "Disabled";
  if (user.role === "admin") return isZh.value ? "全部连接与数据库" : "All connections & DBs";
  if (user.role === "auditor") return isZh.value ? "全局审计只读" : "Audit read-only";
  const matchingAll = grants.value.filter((g) => (g.subjectType === "user" && g.subjectId === user.id) || (g.subjectType === "group" && user.groupIds.includes(g.subjectId)));
  const all = matchingAll.filter((g) => !isGrantExpired(g));
  if (all.length === 0) {
    if (matchingAll.length > 0) return isZh.value ? "临时授权已到期" : "Temp grants expired";
    return isZh.value ? "未分配库权限" : "No DB grants";
  }
  const connSet = new Set(all.map((g) => g.connectionId));
  const tempSuffix = all.some((g) => g.expiresAt != null) ? (isZh.value ? " · 含限时" : " · temp") : "";
  const hasWildcard = all.some((g) => g.allDatabases);
  if (hasWildcard) {
    return isZh.value ? `${connSet.size} 个连接 · 含全部库${tempSuffix}` : `${connSet.size} conn · wildcard${tempSuffix}`;
  }
  const dbSet = new Set<string>();
  for (const g of all) {
    for (const db of g.databases) dbSet.add(`${g.connectionId}:${db.toLowerCase()}`);
  }
  return isZh.value ? `${connSet.size} 个连接 · ${dbSet.size} 库权限${tempSuffix}` : `${connSet.size} conn · ${dbSet.size} DBs${tempSuffix}`;
}

function groupDirectorySubtitle(group: TeamGroup): string {
  const grpAll = grants.value.filter((g) => g.subjectType === "group" && g.subjectId === group.id);
  const grpGrants = grpAll.filter((g) => !isGrantExpired(g));
  const connCount = new Set(grpGrants.map((g) => g.connectionId)).size;
  if (connCount === 0) {
    if (grpAll.length > 0) return isZh.value ? `${group.memberUserIds.length} 名成员 · 临时授权已到期` : `${group.memberUserIds.length} members · expired`;
    return isZh.value ? `${group.memberUserIds.length} 名成员 · 未配库权限` : `${group.memberUserIds.length} members · no grants`;
  }
  const tempSuffix = grpGrants.some((g) => g.expiresAt != null) ? (isZh.value ? " · 含限时" : " · temp") : "";
  return isZh.value ? `${group.memberUserIds.length} 名成员 · 已授 ${connCount} 个连接${tempSuffix}` : `${group.memberUserIds.length} members · ${connCount} conns${tempSuffix}`;
}

function connectionGrantBadgeForSubject(subjectType: GrantSubjectType, subjectId: string, connectionId: string): string {
  const direct = grants.value.filter((g) => g.subjectType === subjectType && g.subjectId === subjectId && g.connectionId === connectionId && !isGrantExpired(g));
  const tempPrefix = direct.some((g) => g.expiresAt != null) ? "⏱ " : "";
  if (direct.some((g) => g.allDatabases)) return `${tempPrefix}*`;
  const dbSet = new Set<string>();
  for (const g of direct) {
    for (const db of g.databases) dbSet.add(db.toLowerCase());
  }
  if (dbSet.size > 0) return isZh.value ? `${tempPrefix}${dbSet.size}库` : `${tempPrefix}${dbSet.size}`;
  if (subjectType === "user") {
    const u = users.value.find((item) => item.id === subjectId);
    if (u && grants.value.some((g) => g.subjectType === "group" && u.groupIds.includes(g.subjectId) && g.connectionId === connectionId && !isGrantExpired(g))) {
      return isZh.value ? "组" : "Grp";
    }
  }
  return "";
}

const matrixExpiredHistoryOnConnCount = computed<number>(() => {
  const subj = activeMatrixSubject.value;
  const connId = matrixConnectionId.value;
  if (!subj || !connId) return 0;
  return grants.value.filter((g) => g.subjectType === subj.subjectType && g.subjectId === subj.subjectId && g.connectionId === connId && isGrantExpired(g)).length;
});

// Group-inherited lookup on current matrix connection (when viewing a User)
const userInheritedOnMatrixConn = computed(() => {
  const out = {
    wildcardGroups: [] as Array<{ groupName: string; perms: PermSet; scopeSuffix: string; expiresAt?: number | null }>,
    byDbLower: new Map<string, Array<{ groupName: string; perms: PermSet; rawName: string; scopeSuffix: string; expiresAt?: number | null }>>(),
  };
  const subj = activeMatrixSubject.value;
  if (!subj || subj.subjectType !== "user" || !matrixConnectionId.value) return out;
  const user = users.value.find((u) => u.id === subj.subjectId);
  if (!user || user.groupIds.length === 0) return out;
  for (const gid of user.groupIds) {
    const groupName = groups.value.find((g) => g.id === gid)?.name ?? gid;
    for (const g of grants.value) {
      if (g.subjectType === "group" && g.subjectId === gid && g.connectionId === matrixConnectionId.value && !isGrantExpired(g)) {
        const hasSchemas = !(g.allSchemas ?? true) && (g.schemas?.length ?? 0) > 0;
        const hasTables = !(g.allTables ?? true) && (g.tables?.length ?? 0) > 0;
        const scopeSuffix = hasSchemas && hasTables ? `(${g.schemas!.join(",")}.${g.tables!.join(",")})` : hasSchemas ? `(${g.schemas!.join(",")}.*)` : hasTables ? `(${g.tables!.join(",")})` : "";
        if (g.allDatabases) {
          out.wildcardGroups.push({ groupName, perms: g.perms, scopeSuffix, expiresAt: g.expiresAt });
        } else {
          for (const db of g.databases) {
            const key = db.toLowerCase();
            const list = out.byDbLower.get(key) ?? [];
            list.push({ groupName, perms: g.perms, rawName: db, scopeSuffix, expiresAt: g.expiresAt });
            out.byDbLower.set(key, list);
          }
        }
      }
    }
  }
  return out;
});

function inheritedTooltipForWildcard(): string {
  const items = userInheritedOnMatrixConn.value.wildcardGroups;
  if (items.length === 0) return "";
  return items.map((item) => `${item.groupName}${item.scopeSuffix}: [${shortPermCodes(item.perms)}]`).join(" | ");
}

function inheritedTooltipForDb(dbName: string): string {
  const parts: string[] = [];
  for (const wg of userInheritedOnMatrixConn.value.wildcardGroups) {
    parts.push(`${wg.groupName}(*${wg.scopeSuffix}): [${shortPermCodes(wg.perms)}]`);
  }
  const dbItems = userInheritedOnMatrixConn.value.byDbLower.get(dbName.toLowerCase()) ?? [];
  for (const item of dbItems) {
    parts.push(`${item.groupName}${item.scopeSuffix}: [${shortPermCodes(item.perms)}]`);
  }
  return parts.join(" | ");
}

const matrixConnectionDbType = computed<string>(() => normalizeAuditDbType(activeConnectionMap.value.get(matrixConnectionId.value)?.dbType ?? ""));
const matrixSupportsTableRules = computed<boolean>(() => Boolean(matrixConnectionId.value) && !NON_TABLE_ENGINES.has(matrixConnectionDbType.value));
const matrixSupportsSchemas = computed<boolean>(() => THREE_TIER_SCHEMA_ENGINES.has(matrixConnectionDbType.value));

function defaultSchemaForMatrixEngine(): string {
  const dt = matrixConnectionDbType.value;
  if (!matrixSupportsSchemas.value) return "*";
  if (dt === "sqlserver") return "dbo";
  if (dt === "duckdb") return "main";
  if (["postgres", "opengauss", "kingbase", "highgo", "uxdb", "vastbase", "gaussdb", "gbase8c", "redshift", "kwdb"].includes(dt)) {
    return "public";
  }
  return "*";
}

function parseScopeTokens(raw: string): { all: boolean; items: string[] } {
  const pieces = raw
    .split(/[,;\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (pieces.some((p) => p === "*")) {
    return { all: true, items: [] };
  }
  const unique: string[] = [];
  for (const tok of pieces) {
    if (!unique.some((e) => e.toLowerCase() === tok.toLowerCase())) {
      unique.push(tok);
    }
  }
  return { all: false, items: unique };
}

function formatGrantObjectScopeLabel(g: Pick<ConnectionGrant, "allSchemas" | "schemas" | "allTables" | "tables">): string {
  const hasSchemas = !(g.allSchemas ?? true) && Boolean(g.schemas && g.schemas.length > 0);
  const hasTables = !(g.allTables ?? true) && Boolean(g.tables && g.tables.length > 0);
  if (!hasSchemas && !hasTables) return "";
  if (hasSchemas && !hasTables) return `Schema: ${g.schemas!.join(", ")} · *`;
  if (!hasSchemas && hasTables) return `${isZh.value ? "表" : "Tables"}: ${g.tables!.join(", ")}`;
  return `${g.schemas!.join(", ")} · ${g.tables!.join(", ")}`;
}

function dbObjectsSchemaCacheKey(connId: string, dbName: string): string {
  return `${connId}::${dbName.toLowerCase()}`;
}

function dbObjectsTableCacheKey(connId: string, dbName: string, schemaName?: string): string {
  const sch = (schemaName?.trim() || "*").toLowerCase();
  return `${connId}::${dbName.toLowerCase()}::${sch}`;
}

async function ensureDbObjectsLoaded(connId: string, dbName: string, schemaName?: string, force = false) {
  if (!connId || !dbName || dbName === "*" || !matrixSupportsTableRules.value) return;
  const primarySchema = schemaName ? parseScopeTokens(schemaName).items[0] : undefined;
  const tblKey = dbObjectsTableCacheKey(connId, dbName, primarySchema);
  if (!force && discoveredDbTablesMap.value[tblKey]) return;
  if (loadingDbObjectsMap.value[tblKey]) return;
  loadingDbObjectsMap.value = { ...loadingDbObjectsMap.value, [tblKey]: true };
  try {
    const resp = await fetchConnectionObjects(connId, dbName, primarySchema);
    const schKey = dbObjectsSchemaCacheKey(connId, dbName);
    if (resp.supportsSchemas && resp.schemas.length > 0) {
      discoveredDbSchemasMap.value = { ...discoveredDbSchemasMap.value, [schKey]: resp.schemas };
    }
    const resolvedKey = dbObjectsTableCacheKey(connId, dbName, resp.activeSchema ?? primarySchema);
    discoveredDbTablesMap.value = {
      ...discoveredDbTablesMap.value,
      [tblKey]: resp.tables,
      [resolvedKey]: resp.tables,
    };
  } catch {
    // Silent fallback: admin can still enter schema / table names or wildcards manually
  } finally {
    loadingDbObjectsMap.value = { ...loadingDbObjectsMap.value, [tblKey]: false };
  }
}

function discoveredSchemasForDb(dbName: string): string[] {
  return discoveredDbSchemasMap.value[dbObjectsSchemaCacheKey(matrixConnectionId.value, dbName)] ?? [];
}

function discoveredTablesForRule(rule: MatrixObjectRuleDraft): string[] {
  const primarySchema = matrixSupportsSchemas.value ? parseScopeTokens(rule.schemaInput).items[0] : undefined;
  const raw = discoveredDbTablesMap.value[dbObjectsTableCacheKey(matrixConnectionId.value, rule.database, primarySchema)] ?? [];
  const q = objectTablePickerSearch.value.trim().toLowerCase();
  if (!q) return raw;
  return raw.filter((t) => t.toLowerCase().includes(q));
}

function isLoadingTablesForRule(rule: MatrixObjectRuleDraft): boolean {
  const primarySchema = matrixSupportsSchemas.value ? parseScopeTokens(rule.schemaInput).items[0] : undefined;
  return Boolean(loadingDbObjectsMap.value[dbObjectsTableCacheKey(matrixConnectionId.value, rule.database, primarySchema)]);
}

function objectRulesForDb(dbName: string): MatrixObjectRuleDraft[] {
  const lower = dbName.toLowerCase();
  return matrixObjectRules.value.filter((r) => r.database.toLowerCase() === lower);
}

function isDbObjectRulesExpanded(dbName: string): boolean {
  return Boolean(matrixExpandedObjectDbs.value[dbName.toLowerCase()]);
}

function toggleDbObjectRulesExpanded(dbName: string) {
  const key = dbName.toLowerCase();
  const next = !matrixExpandedObjectDbs.value[key];
  matrixExpandedObjectDbs.value = { ...matrixExpandedObjectDbs.value, [key]: next };
  if (next) {
    const existing = objectRulesForDb(dbName);
    if (existing.length === 0) {
      addMatrixObjectRule(dbName);
    } else {
      void ensureDbObjectsLoaded(matrixConnectionId.value, dbName, existing[0]?.schemaInput);
    }
  }
}

function addMatrixObjectRule(dbName: string) {
  const key = dbName.toLowerCase();
  const defaultSchema = defaultSchemaForMatrixEngine();
  matrixObjectRuleUidSeq += 1;
  const draft: MatrixObjectRuleDraft = {
    uid: `obj-rule-${matrixObjectRuleUidSeq}`,
    database: dbName,
    schemaInput: defaultSchema,
    tablesInput: "",
    perms: { canQuery: true, canDml: false, canDdl: false, canExport: false, canAdmin: false },
    clearanceLevel: "L1",
    validity: defaultValidityForNewRow(),
    touched: true,
  };
  matrixObjectRules.value = [...matrixObjectRules.value, draft];
  matrixExpandedObjectDbs.value = { ...matrixExpandedObjectDbs.value, [key]: true };
  matrixDirty.value = true;
  void ensureDbObjectsLoaded(matrixConnectionId.value, dbName, defaultSchema === "*" ? undefined : defaultSchema);
}

function removeMatrixObjectRule(uid: string) {
  matrixObjectRules.value = matrixObjectRules.value.filter((r) => r.uid !== uid);
  matrixDirty.value = true;
}

function updateMatrixObjectRuleSchema(uid: string, nextSchema: string) {
  matrixObjectRules.value = matrixObjectRules.value.map((r) => (r.uid === uid ? { ...r, schemaInput: nextSchema, touched: true } : r));
  matrixDirty.value = true;
  const found = matrixObjectRules.value.find((r) => r.uid === uid);
  if (found) {
    void ensureDbObjectsLoaded(matrixConnectionId.value, found.database, nextSchema);
  }
}

function updateMatrixObjectRuleTables(uid: string, nextTables: string) {
  matrixObjectRules.value = matrixObjectRules.value.map((r) => (r.uid === uid ? { ...r, tablesInput: nextTables, touched: true } : r));
  matrixDirty.value = true;
}

function isRuleTableSelected(rule: MatrixObjectRuleDraft, tableName: string): boolean {
  const parsed = parseScopeTokens(rule.tablesInput);
  if (parsed.all) return tableName === "*";
  return parsed.items.some((t) => t.toLowerCase() === tableName.toLowerCase());
}

function toggleMatrixObjectRuleTableChoice(rule: MatrixObjectRuleDraft, tableName: string) {
  if (tableName === "*") {
    updateMatrixObjectRuleTables(rule.uid, "*");
    return;
  }
  const parsed = parseScopeTokens(rule.tablesInput);
  const current = parsed.all ? [] : [...parsed.items];
  const idx = current.findIndex((t) => t.toLowerCase() === tableName.toLowerCase());
  if (idx >= 0) {
    current.splice(idx, 1);
  } else {
    current.push(tableName);
  }
  updateMatrixObjectRuleTables(rule.uid, current.join(", "));
}

function setMatrixObjectRuleCell(uid: string, permKey: PermFieldKey, checked: boolean) {
  matrixObjectRules.value = matrixObjectRules.value.map((r) => {
    if (r.uid !== uid) return r;
    const wasActive = hasAnyPerm(r.perms);
    const nextPerms = { ...r.perms, [permKey]: checked };
    return {
      ...r,
      perms: nextPerms,
      validity: !wasActive && hasAnyPerm(nextPerms) ? defaultValidityForNewRow() : r.validity,
      touched: true,
    };
  });
  matrixDirty.value = true;
}

function setMatrixObjectRuleClearance(uid: string, val: unknown) {
  const next = normalizeSensitivityLevel(String(val || "L1"));
  matrixObjectRules.value = matrixObjectRules.value.map((r) => (r.uid === uid ? { ...r, clearanceLevel: next, touched: true } : r));
  matrixDirty.value = true;
}

function setMatrixObjectRulePreset(uid: string, preset: "permanent" | "1h" | "4h" | "24h" | "7d") {
  matrixObjectRules.value = matrixObjectRules.value.map((r) => (r.uid === uid ? { ...r, validity: { kind: "preset", preset }, touched: true } : r));
  matrixDirty.value = true;
}

function extendMatrixObjectRuleValidity(uid: string, addSecs: number) {
  matrixObjectRules.value = matrixObjectRules.value.map((r) => {
    if (r.uid !== uid) return r;
    const currentTs = rowValidityCurrentExpiresAt(r.validity);
    const base = currentTs && currentTs > nowUnixSec.value ? currentTs : nowUnixSec.value;
    return { ...r, validity: { kind: "timestamp", expiresAt: base + addSecs }, touched: true };
  });
  matrixDirty.value = true;
}

function setMatrixObjectRuleCustomTimestamp(uid: string, expiresAt: number) {
  matrixObjectRules.value = matrixObjectRules.value.map((r) => (r.uid === uid ? { ...r, validity: { kind: "timestamp", expiresAt }, touched: true } : r));
  matrixDirty.value = true;
}

function applyObjectRuleActionPreset(uid: string, preset: "readonly" | "readwrite") {
  const next: PermSet = preset === "readonly" ? { canQuery: true, canDml: false, canDdl: false, canExport: false, canAdmin: false } : { canQuery: true, canDml: true, canDdl: false, canExport: true, canAdmin: false };
  matrixObjectRules.value = matrixObjectRules.value.map((r) => (r.uid === uid ? { ...r, perms: next, touched: true } : r));
  matrixDirty.value = true;
}

const allMatrixDatabases = computed<string[]>(() => {
  const connId = matrixConnectionId.value;
  if (!connId) return [];
  const discovered = connectionDatabasesMap.value[connId] ?? [];
  const directKeys = Object.keys(matrixDbPerms.value);
  const objectRuleDbs = matrixObjectRules.value.map((r) => r.database);
  const inheritedNames = Array.from(userInheritedOnMatrixConn.value.byDbLower.values()).flatMap((items) => items.map((i) => i.rawName));
  const seen = new Set<string>();
  const merged: string[] = [];
  for (const raw of [...discovered, ...directKeys, ...objectRuleDbs, ...inheritedNames, ...matrixExtraDbs.value]) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed === "*") continue;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(trimmed);
    }
  }
  return merged;
});

const visibleMatrixDatabases = computed<string[]>(() => {
  const q = matrixDbSearch.value.trim().toLowerCase();
  if (!q) return allMatrixDatabases.value;
  return allMatrixDatabases.value.filter((db) => db.toLowerCase().includes(q));
});

function resolveCanonicalDbKey(dbName: string): string {
  const lower = dbName.toLowerCase();
  const existingKey = Object.keys(matrixDbPerms.value).find((k) => k.toLowerCase() === lower);
  return existingKey ?? dbName;
}

function markMatrixRowTouched(rowKey: string) {
  const normalized = rowKey === "*" ? "*" : rowKey.toLowerCase();
  if (!matrixTouchedRowKeys.value.includes(normalized)) {
    matrixTouchedRowKeys.value = [...matrixTouchedRowKeys.value, normalized];
  }
}

function ensureValidMatrixCustomExpiresSec(): number {
  if (!Number.isFinite(matrixCustomExpiresSec.value) || matrixCustomExpiresSec.value <= nowUnixSec.value) {
    matrixCustomExpiresSec.value = defaultCustomGrantExpirySec(nowUnixSec.value);
  }
  return matrixCustomExpiresSec.value;
}

function defaultValidityForNewRow(): MatrixRowValidity {
  if (matrixDefaultPreset.value === "custom") {
    ensureValidMatrixCustomExpiresSec();
  }
  return { kind: "preset", preset: matrixDefaultPreset.value };
}

function rowValidityActivePreset(val?: MatrixRowValidity): MatrixValidityPreset | "timestamp" {
  if (!val) return "permanent";
  if (val.kind === "timestamp") return "timestamp";
  return val.preset;
}

function rowValidityCurrentExpiresAt(val?: MatrixRowValidity): number | null {
  if (!val) return null;
  if (val.kind === "timestamp") return val.expiresAt;
  if (val.preset === "custom") return matrixCustomExpiresSec.value;
  return null;
}

function rowValidityDisplayText(val?: MatrixRowValidity): string {
  if (!val) return isZh.value ? "长期有效" : "Permanent";
  if (val.kind === "timestamp") {
    return `⏱ ${formatGrantRemaining(val.expiresAt)} (${formatShortDeadline(val.expiresAt)})`;
  }
  if (val.preset === "permanent") return isZh.value ? "长期有效" : "Permanent";
  if (val.preset === "custom") {
    const ts = matrixCustomExpiresSec.value;
    return ts > 0 ? `⏱ ${formatGrantRemaining(ts)} (${formatShortDeadline(ts)})` : isZh.value ? "⏱ 自定义时间" : "⏱ Custom";
  }
  const found = matrixValidityPresetOptions.value.find((opt) => opt.id === val.preset);
  return found ? found.shortLabel : val.preset;
}

function isRowValidityTemporary(val?: MatrixRowValidity): boolean {
  if (!val) return false;
  return val.kind === "timestamp" || val.preset !== "permanent";
}

function getMatrixDbValidity(dbName: string): MatrixRowValidity {
  const key = resolveCanonicalDbKey(dbName);
  return matrixDbValidity.value[key] ?? { kind: "preset", preset: "permanent" };
}

function assignMatrixRowValidity(target: "wildcard" | string, next: MatrixRowValidity) {
  if (target === "wildcard") {
    matrixWildcardValidity.value = next;
    markMatrixRowTouched("*");
  } else {
    const key = resolveCanonicalDbKey(target);
    matrixDbValidity.value = {
      ...matrixDbValidity.value,
      [key]: next,
    };
    markMatrixRowTouched(key);
  }
  matrixDirty.value = true;
}

function setMatrixRowPreset(target: "wildcard" | string, preset: "permanent" | "1h" | "4h" | "24h" | "7d") {
  assignMatrixRowValidity(target, { kind: "preset", preset });
}

function extendMatrixRowValidity(target: "wildcard" | string, addSecs: number) {
  const current = target === "wildcard" ? matrixWildcardValidity.value : getMatrixDbValidity(target);
  const currentTs = rowValidityCurrentExpiresAt(current);
  const base = currentTs && currentTs > nowUnixSec.value ? currentTs : nowUnixSec.value;
  assignMatrixRowValidity(target, { kind: "timestamp", expiresAt: base + addSecs });
}

function setMatrixRowCustomTimestamp(target: "wildcard" | string, expiresAt: number) {
  assignMatrixRowValidity(target, { kind: "timestamp", expiresAt });
}

const activeMatrixRowCount = computed<number>(() => {
  let count = hasAnyPerm(matrixWildcardPerms.value) ? 1 : 0;
  for (const perms of Object.values(matrixDbPerms.value)) {
    if (hasAnyPerm(perms)) count += 1;
  }
  for (const rule of matrixObjectRules.value) {
    if (hasAnyPerm(rule.perms)) count += 1;
  }
  return count;
});

function rowMatchesDefaultPreset(v: MatrixRowValidity): boolean {
  const targetPreset = matrixDefaultPreset.value;
  if (targetPreset === "custom") {
    if (v.kind === "preset" && v.preset === "custom") return true;
    return v.kind === "timestamp" && v.expiresAt === matrixCustomExpiresSec.value;
  }
  return v.kind === "preset" && v.preset === targetPreset;
}

const activeRowsDifferFromDefaultPreset = computed<boolean>(() => {
  if (hasAnyPerm(matrixWildcardPerms.value) && !rowMatchesDefaultPreset(matrixWildcardValidity.value)) {
    return true;
  }
  for (const [dbName, perms] of Object.entries(matrixDbPerms.value)) {
    if (!hasAnyPerm(perms)) continue;
    const v = matrixDbValidity.value[dbName] ?? { kind: "preset", preset: "permanent" };
    if (!rowMatchesDefaultPreset(v)) return true;
  }
  for (const rule of matrixObjectRules.value) {
    if (hasAnyPerm(rule.perms) && !rowMatchesDefaultPreset(rule.validity)) {
      return true;
    }
  }
  return false;
});

function selectMatrixDefaultPreset(preset: MatrixValidityPreset) {
  const wasCustom = matrixDefaultPreset.value === "custom";
  matrixDefaultPreset.value = preset;
  if (preset === "custom") {
    ensureValidMatrixCustomExpiresSec();
    if (!wasCustom) {
      matrixCustomPickerOpen.value = true;
    }
  } else {
    matrixCustomPickerOpen.value = false;
  }
  // Automatically apply to any rows newly toggled or edited during this unsaved session!
  let updatedAny = false;
  if (matrixTouchedRowKeys.value.includes("*") && hasAnyPerm(matrixWildcardPerms.value)) {
    matrixWildcardValidity.value = { kind: "preset", preset };
    updatedAny = true;
  }
  const nextDbVal = { ...matrixDbValidity.value };
  for (const [dbName, perms] of Object.entries(matrixDbPerms.value)) {
    if (hasAnyPerm(perms) && matrixTouchedRowKeys.value.includes(dbName.toLowerCase())) {
      nextDbVal[dbName] = { kind: "preset", preset };
      updatedAny = true;
    }
  }
  const nextObjRules = matrixObjectRules.value.map((r) => {
    if (r.touched && hasAnyPerm(r.perms)) {
      updatedAny = true;
      return { ...r, validity: { kind: "preset" as const, preset } };
    }
    return r;
  });
  if (updatedAny) {
    matrixDbValidity.value = nextDbVal;
    matrixObjectRules.value = nextObjRules;
    matrixDirty.value = true;
  }
}

function applyDefaultPresetToAllActiveMatrixRows() {
  const preset = matrixDefaultPreset.value;
  if (preset === "custom") {
    ensureValidMatrixCustomExpiresSec();
  }
  if (hasAnyPerm(matrixWildcardPerms.value)) {
    matrixWildcardValidity.value = { kind: "preset", preset };
    markMatrixRowTouched("*");
  }
  const nextDbVal = { ...matrixDbValidity.value };
  for (const [dbName, perms] of Object.entries(matrixDbPerms.value)) {
    if (!hasAnyPerm(perms)) continue;
    nextDbVal[dbName] = { kind: "preset", preset };
    markMatrixRowTouched(dbName);
  }
  matrixDbValidity.value = nextDbVal;
  matrixObjectRules.value = matrixObjectRules.value.map((r) => (hasAnyPerm(r.perms) ? { ...r, validity: { kind: "preset", preset }, touched: true } : r));
  matrixDirty.value = true;
}

function onMatrixCustomExpiresApply(nextUnixSec: number) {
  matrixCustomExpiresSec.value = nextUnixSec;
  if (hasAnyPerm(matrixWildcardPerms.value) && matrixWildcardValidity.value.kind === "preset" && matrixWildcardValidity.value.preset === "custom") {
    matrixDirty.value = true;
  }
  for (const [dbName, perms] of Object.entries(matrixDbPerms.value)) {
    const v = matrixDbValidity.value[dbName];
    if (hasAnyPerm(perms) && v?.kind === "preset" && v.preset === "custom") {
      matrixDirty.value = true;
    }
  }
  for (const rule of matrixObjectRules.value) {
    if (hasAnyPerm(rule.perms) && rule.validity.kind === "preset" && rule.validity.preset === "custom") {
      matrixDirty.value = true;
    }
  }
}

function getMatrixDbCell(dbName: string, permKey: PermFieldKey): boolean {
  const key = resolveCanonicalDbKey(dbName);
  return Boolean(matrixDbPerms.value[key]?.[permKey]);
}

function getMatrixDbClearance(dbName: string): SensitivityLevel {
  const key = resolveCanonicalDbKey(dbName);
  return normalizeSensitivityLevel(matrixDbClearance.value[key]);
}

function setMatrixRowClearance(target: "wildcard" | string, val: unknown) {
  const next = normalizeSensitivityLevel(String(val || "L1"));
  if (target === "wildcard") {
    matrixWildcardClearance.value = next;
    markMatrixRowTouched("*");
  } else {
    const key = resolveCanonicalDbKey(target);
    matrixDbClearance.value = {
      ...matrixDbClearance.value,
      [key]: next,
    };
    markMatrixRowTouched(key);
  }
  matrixDirty.value = true;
}

function setMatrixDbCell(dbName: string, permKey: PermFieldKey, checked: boolean) {
  const key = resolveCanonicalDbKey(dbName);
  const current = matrixDbPerms.value[key] ?? emptyPermSet();
  const wasActive = hasAnyPerm(current);
  const nextPerms = {
    ...current,
    [permKey]: checked,
  };
  matrixDbPerms.value = {
    ...matrixDbPerms.value,
    [key]: nextPerms,
  };
  if (!wasActive && hasAnyPerm(nextPerms)) {
    matrixDbValidity.value = {
      ...matrixDbValidity.value,
      [key]: defaultValidityForNewRow(),
    };
  }
  markMatrixRowTouched(key);
  matrixDirty.value = true;
}

function setMatrixWildcardCell(permKey: PermFieldKey, checked: boolean) {
  const wasActive = hasAnyPerm(matrixWildcardPerms.value);
  const nextPerms = {
    ...matrixWildcardPerms.value,
    [permKey]: checked,
  };
  matrixWildcardPerms.value = nextPerms;
  if (!wasActive && hasAnyPerm(nextPerms)) {
    matrixWildcardValidity.value = defaultValidityForNewRow();
  }
  markMatrixRowTouched("*");
  matrixDirty.value = true;
}

function applyRowPreset(target: "wildcard" | string, preset: "readonly" | "readwrite" | "clear") {
  const next: PermSet = preset === "readonly" ? { canQuery: true, canDml: false, canDdl: false, canExport: false, canAdmin: false } : preset === "readwrite" ? { canQuery: true, canDml: true, canDdl: false, canExport: true, canAdmin: false } : emptyPermSet();
  if (target === "wildcard") {
    const wasActive = hasAnyPerm(matrixWildcardPerms.value);
    matrixWildcardPerms.value = next;
    if (!wasActive && hasAnyPerm(next)) {
      matrixWildcardValidity.value = defaultValidityForNewRow();
    }
    markMatrixRowTouched("*");
  } else {
    const key = resolveCanonicalDbKey(target);
    const wasActive = hasAnyPerm(matrixDbPerms.value[key]);
    matrixDbPerms.value = {
      ...matrixDbPerms.value,
      [key]: next,
    };
    if (!wasActive && hasAnyPerm(next)) {
      matrixDbValidity.value = {
        ...matrixDbValidity.value,
        [key]: defaultValidityForNewRow(),
      };
    }
    markMatrixRowTouched(key);
  }
  matrixDirty.value = true;
}

function mergeHydratedRowValidity(existing: MatrixRowValidity | undefined, incomingExpiresAt?: number | null): MatrixRowValidity {
  const incoming: MatrixRowValidity = incomingExpiresAt != null ? { kind: "timestamp", expiresAt: incomingExpiresAt } : { kind: "preset", preset: "permanent" };
  if (!existing) return incoming;
  // If any active rule on this row is permanent, keep permanent; if both are temporary, keep the later deadline.
  if ((existing.kind === "preset" && existing.preset === "permanent") || (incoming.kind === "preset" && incoming.preset === "permanent")) {
    return { kind: "preset", preset: "permanent" };
  }
  if (existing.kind === "timestamp" && incoming.kind === "timestamp") {
    return { kind: "timestamp", expiresAt: Math.max(existing.expiresAt, incoming.expiresAt) };
  }
  return incoming;
}

function hydrateMatrixDraft() {
  const subj = activeMatrixSubject.value;
  const connId = matrixConnectionId.value;
  matrixDirty.value = false;
  matrixDbSearch.value = "";
  matrixCustomDbInput.value = "";
  matrixExtraDbs.value = [];
  matrixTouchedRowKeys.value = [];
  matrixDefaultPreset.value = "permanent";
  matrixCustomPickerOpen.value = false;
  matrixCustomExpiresSec.value = defaultCustomGrantExpirySec(nowUnixSec.value);
  if (!subj || !connId) {
    matrixWildcardPerms.value = emptyPermSet();
    matrixDbPerms.value = {};
    matrixWildcardClearance.value = "L1";
    matrixDbClearance.value = {};
    matrixWildcardValidity.value = { kind: "preset", preset: "permanent" };
    matrixDbValidity.value = {};
    matrixObjectRules.value = [];
    matrixExpandedObjectDbs.value = {};
    return;
  }
  const matchingActive = grants.value.filter((g) => g.subjectType === subj.subjectType && g.subjectId === subj.subjectId && g.connectionId === connId && !isGrantExpired(g));
  let wildcard = emptyPermSet();
  let wildcardClearance: SensitivityLevel = "L1";
  let wildcardVal: MatrixRowValidity | undefined;
  const perDb: Record<string, PermSet> = {};
  const perDbClearance: Record<string, SensitivityLevel> = {};
  const perDbVal: Record<string, MatrixRowValidity> = {};
  const hydratedObjRules: MatrixObjectRuleDraft[] = [];
  const hydratedExpanded: Record<string, boolean> = {};
  const discovered = connectionDatabasesMap.value[connId] ?? [];
  for (const g of matchingActive) {
    const isWholeDb = (g.allSchemas ?? true) && (g.allTables ?? true);
    if (isWholeDb) {
      if (g.allDatabases) {
        wildcard = mergePermSets(wildcard, g.perms);
        wildcardClearance = mergeSensitivityLevels(wildcardClearance, g.clearanceLevel);
        wildcardVal = mergeHydratedRowValidity(wildcardVal, g.expiresAt);
      } else {
        for (const rawDb of g.databases) {
          const canonical = discovered.find((d) => d.toLowerCase() === rawDb.toLowerCase()) ?? Object.keys(perDb).find((k) => k.toLowerCase() === rawDb.toLowerCase()) ?? rawDb;
          perDb[canonical] = mergePermSets(perDb[canonical] ?? emptyPermSet(), g.perms);
          perDbClearance[canonical] = mergeSensitivityLevels(perDbClearance[canonical], g.clearanceLevel);
          perDbVal[canonical] = mergeHydratedRowValidity(perDbVal[canonical], g.expiresAt);
        }
      }
    } else {
      const schemaInput = (g.allSchemas ?? true) ? "*" : (g.schemas ?? []).join(", ") || "*";
      const tablesInput = (g.allTables ?? true) ? "*" : (g.tables ?? []).join(", ") || "*";
      const targetDbs = g.allDatabases ? ["*"] : g.databases;
      for (const rawDb of targetDbs) {
        const canonical = rawDb === "*" ? "*" : (discovered.find((d) => d.toLowerCase() === rawDb.toLowerCase()) ?? Object.keys(perDb).find((k) => k.toLowerCase() === rawDb.toLowerCase()) ?? rawDb);
        matrixObjectRuleUidSeq += 1;
        hydratedObjRules.push({
          uid: `obj-rule-${matrixObjectRuleUidSeq}`,
          database: canonical,
          schemaInput,
          tablesInput,
          perms: { ...g.perms },
          clearanceLevel: normalizeSensitivityLevel(g.clearanceLevel),
          validity: mergeHydratedRowValidity(undefined, g.expiresAt),
          touched: false,
        });
        if (canonical !== "*") {
          hydratedExpanded[canonical.toLowerCase()] = true;
        } else {
          hydratedExpanded["*"] = true;
        }
      }
    }
  }
  matrixWildcardPerms.value = wildcard;
  matrixWildcardClearance.value = wildcardClearance;
  matrixWildcardValidity.value = wildcardVal ?? { kind: "preset", preset: "permanent" };
  matrixDbPerms.value = perDb;
  matrixDbClearance.value = perDbClearance;
  matrixDbValidity.value = perDbVal;
  matrixObjectRules.value = hydratedObjRules;
  matrixExpandedObjectDbs.value = hydratedExpanded;
  void loadConnectionDatabases(connId, false);
}

function selectMatrixConnection(connectionId: string) {
  if (matrixConnectionId.value === connectionId) return;
  matrixConnectionId.value = connectionId;
  hydrateMatrixDraft();
}

function appendMatrixCustomDb() {
  const additions = parseDatabaseTokens(matrixCustomDbInput.value);
  if (additions.length === 0) return;
  const nextExtra = [...matrixExtraDbs.value];
  const nextPerms = { ...matrixDbPerms.value };
  const nextVal = { ...matrixDbValidity.value };
  for (const db of additions) {
    if (!allMatrixDatabases.value.some((existing) => existing.toLowerCase() === db.toLowerCase()) && !nextExtra.some((e) => e.toLowerCase() === db.toLowerCase())) {
      nextExtra.push(db);
    }
    const key = Object.keys(nextPerms).find((k) => k.toLowerCase() === db.toLowerCase()) ?? db;
    if (!hasAnyPerm(nextPerms[key])) {
      nextPerms[key] = { canQuery: true, canDml: false, canDdl: false, canExport: false, canAdmin: false };
      nextVal[key] = defaultValidityForNewRow();
    }
    markMatrixRowTouched(key);
  }
  matrixExtraDbs.value = nextExtra;
  matrixDbPerms.value = nextPerms;
  matrixDbValidity.value = nextVal;
  matrixCustomDbInput.value = "";
  matrixDirty.value = true;
}

function resolveRowValidityToUnixSec(val: MatrixRowValidity, baseNowSec: number): { ok: true; expiresAt: number | null } | { ok: false; error: string } {
  if (val.kind === "timestamp") {
    if (val.expiresAt <= baseNowSec) {
      return {
        ok: false,
        error: isZh.value ? "部分临时授权在编辑期间已到期，请点击「重置」或为其重新选择新的有效期" : "A temporary grant expired while editing; pick a new validity preset",
      };
    }
    return { ok: true, expiresAt: val.expiresAt };
  }
  switch (val.preset) {
    case "permanent":
      return { ok: true, expiresAt: null };
    case "1h":
      return { ok: true, expiresAt: baseNowSec + 3600 };
    case "4h":
      return { ok: true, expiresAt: baseNowSec + 4 * 3600 };
    case "24h":
      return { ok: true, expiresAt: baseNowSec + 24 * 3600 };
    case "7d":
      return { ok: true, expiresAt: baseNowSec + 7 * 86400 };
    case "custom": {
      const parsedSec = matrixCustomExpiresSec.value;
      if (!Number.isFinite(parsedSec) || parsedSec <= baseNowSec) {
        return {
          ok: false,
          error: isZh.value ? "自定义授权截止时间无效，请选择晚于当前时间的日期与时刻" : "Custom expiration time must be a valid future date & time",
        };
      }
      return { ok: true, expiresAt: parsedSec };
    }
  }
}

async function handleSaveMatrixGrants() {
  const subj = activeMatrixSubject.value;
  const connId = matrixConnectionId.value;
  if (!subj || !connId) return;

  const saveNowSec = Math.floor(Date.now() / 1000);
  const desiredRules: Array<{
    allDatabases: boolean;
    databases: string[];
    allSchemas: boolean;
    schemas: string[];
    allTables: boolean;
    tables: string[];
    perms: PermSet;
    clearanceLevel: SensitivityLevel;
    expiresAt: number | null;
  }> = [];
  if (hasAnyPerm(matrixWildcardPerms.value)) {
    const resolved = resolveRowValidityToUnixSec(matrixWildcardValidity.value, saveNowSec);
    if (!resolved.ok) {
      errorMsg.value = resolved.error;
      return;
    }
    desiredRules.push({
      allDatabases: true,
      databases: [],
      allSchemas: true,
      schemas: [],
      allTables: true,
      tables: [],
      perms: { ...matrixWildcardPerms.value },
      clearanceLevel: normalizeSensitivityLevel(matrixWildcardClearance.value),
      expiresAt: resolved.expiresAt,
    });
  }

  const groupedByPermAndExpiry = new Map<string, { perms: PermSet; clearanceLevel: SensitivityLevel; databases: string[]; expiresAt: number | null }>();
  for (const [dbName, perms] of Object.entries(matrixDbPerms.value)) {
    const trimmed = dbName.trim();
    if (!trimmed || trimmed === "*" || !hasAnyPerm(perms)) continue;
    const rowVal = matrixDbValidity.value[dbName] ?? { kind: "preset", preset: "permanent" };
    const resolved = resolveRowValidityToUnixSec(rowVal, saveNowSec);
    if (!resolved.ok) {
      errorMsg.value = resolved.error;
      return;
    }
    const rowClearance = normalizeSensitivityLevel(matrixDbClearance.value[dbName]);
    const bucketKey = `${permSignature(perms)}@${rowClearance}@${resolved.expiresAt ?? "perm"}`;
    const bucket = groupedByPermAndExpiry.get(bucketKey);
    if (bucket) {
      if (!bucket.databases.some((d) => d.toLowerCase() === trimmed.toLowerCase())) {
        bucket.databases.push(trimmed);
      }
    } else {
      groupedByPermAndExpiry.set(bucketKey, {
        perms: { ...perms },
        clearanceLevel: rowClearance,
        databases: [trimmed],
        expiresAt: resolved.expiresAt,
      });
    }
  }

  for (const bucket of groupedByPermAndExpiry.values()) {
    bucket.databases.sort((a, b) => a.localeCompare(b));
    desiredRules.push({
      allDatabases: false,
      databases: bucket.databases,
      allSchemas: true,
      schemas: [],
      allTables: true,
      tables: [],
      perms: bucket.perms,
      clearanceLevel: bucket.clearanceLevel,
      expiresAt: bucket.expiresAt,
    });
  }

  for (const objRule of matrixObjectRules.value) {
    if (!hasAnyPerm(objRule.perms)) continue;
    const parsedSchemas = matrixSupportsSchemas.value ? parseScopeTokens(objRule.schemaInput || "*") : { all: true, items: [] };
    if (!parsedSchemas.all && parsedSchemas.items.length === 0) {
      errorMsg.value = isZh.value ? `请为库 "${objRule.database}" 的表级规则填写 Schema 名称（或填 * 代表全部 Schema）` : `Specify at least one schema name or '*' for table rule on '${objRule.database}'`;
      return;
    }
    const parsedTables = parseScopeTokens(objRule.tablesInput);
    if (!parsedTables.all && parsedTables.items.length === 0) {
      errorMsg.value = isZh.value ? `请为库 "${objRule.database}" 的细分规则选择表名、输入通配符（如 tmp_*），或填 * 授权整个 Schema` : `Specify at least one table name, wildcard (e.g. tmp_*), or '*' for table rule on '${objRule.database}'`;
      return;
    }
    const resolved = resolveRowValidityToUnixSec(objRule.validity, saveNowSec);
    if (!resolved.ok) {
      errorMsg.value = resolved.error;
      return;
    }
    const isWildcardDb = objRule.database.trim() === "*";
    desiredRules.push({
      allDatabases: isWildcardDb,
      databases: isWildcardDb ? [] : [objRule.database.trim()],
      allSchemas: parsedSchemas.all,
      schemas: parsedSchemas.items,
      allTables: parsedTables.all,
      tables: parsedTables.items,
      perms: { ...objRule.perms },
      clearanceLevel: normalizeSensitivityLevel(objRule.clearanceLevel),
      expiresAt: resolved.expiresAt,
    });
  }

  const activeExisting = grants.value.filter((g) => g.subjectType === subj.subjectType && g.subjectId === subj.subjectId && g.connectionId === connId && !isGrantExpired(g));

  loading.value = true;
  clearMessages();
  try {
    for (let i = 0; i < desiredRules.length; i++) {
      const rule = desiredRules[i]!;
      const reuseId = activeExisting[i]?.id;
      await upsertConnectionGrant({
        id: reuseId,
        connectionId: connId,
        subjectType: subj.subjectType,
        subjectId: subj.subjectId,
        allDatabases: rule.allDatabases,
        databases: rule.databases,
        allSchemas: rule.allSchemas,
        schemas: rule.schemas,
        allTables: rule.allTables,
        tables: rule.tables,
        perms: rule.perms,
        clearanceLevel: rule.clearanceLevel,
        expiresAt: rule.expiresAt,
      });
    }
    for (let i = desiredRules.length; i < activeExisting.length; i++) {
      await deleteConnectionGrant(activeExisting[i]!.id);
    }
    nowUnixSec.value = Math.floor(Date.now() / 1000);
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    hydrateMatrixDraft();
    emit("grants-changed");
    const hasTemp = desiredRules.some((r) => r.expiresAt != null);
    notifySuccess(hasTemp ? (isZh.value ? "数据库权限与临时时效规则已保存（到期将自动阻断）" : "Permissions & temporary expiration saved") : isZh.value ? "数据库连接与库级操作权限已保存" : "Database & operation permissions saved");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleQuickExtendGrant(grant: ConnectionGrant, addSeconds: number) {
  loading.value = true;
  clearMessages();
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    const baseSec = grant.expiresAt && grant.expiresAt > nowSec ? grant.expiresAt : nowSec;
    const nextExpiresAt = baseSec + addSeconds;
    await upsertConnectionGrant({
      id: grant.id,
      connectionId: grant.connectionId,
      subjectType: grant.subjectType,
      subjectId: grant.subjectId,
      allDatabases: grant.allDatabases,
      databases: grant.databases,
      allSchemas: grant.allSchemas ?? true,
      schemas: grant.schemas ?? [],
      allTables: grant.allTables ?? true,
      tables: grant.tables ?? [],
      perms: grant.perms,
      clearanceLevel: grant.clearanceLevel ?? "L1",
      expiresAt: nextExpiresAt,
    });
    nowUnixSec.value = Math.floor(Date.now() / 1000);
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    hydrateMatrixDraft();
    emit("grants-changed");
    notifySuccess(isZh.value ? `授权已顺延至 ${formatTimeSec(nextExpiresAt)}` : `Extended grant until ${formatTimeSec(nextExpiresAt)}`);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleSetGrantCustomExpiry(grant: ConnectionGrant, nextExpiresAt: number) {
  loading.value = true;
  clearMessages();
  try {
    await upsertConnectionGrant({
      id: grant.id,
      connectionId: grant.connectionId,
      subjectType: grant.subjectType,
      subjectId: grant.subjectId,
      allDatabases: grant.allDatabases,
      databases: grant.databases,
      allSchemas: grant.allSchemas ?? true,
      schemas: grant.schemas ?? [],
      allTables: grant.allTables ?? true,
      tables: grant.tables ?? [],
      perms: grant.perms,
      clearanceLevel: grant.clearanceLevel ?? "L1",
      expiresAt: nextExpiresAt,
    });
    nowUnixSec.value = Math.floor(Date.now() / 1000);
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    hydrateMatrixDraft();
    emit("grants-changed");
    notifySuccess(isZh.value ? `授权截止时间已更新为 ${formatTimeSec(nextExpiresAt)}` : `Updated grant deadline to ${formatTimeSec(nextExpiresAt)}`);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleConvertGrantPermanent(grant: ConnectionGrant) {
  loading.value = true;
  clearMessages();
  try {
    await upsertConnectionGrant({
      id: grant.id,
      connectionId: grant.connectionId,
      subjectType: grant.subjectType,
      subjectId: grant.subjectId,
      allDatabases: grant.allDatabases,
      databases: grant.databases,
      allSchemas: grant.allSchemas ?? true,
      schemas: grant.schemas ?? [],
      allTables: grant.allTables ?? true,
      tables: grant.tables ?? [],
      perms: grant.perms,
      clearanceLevel: grant.clearanceLevel ?? "L1",
      expiresAt: null,
    });
    nowUnixSec.value = Math.floor(Date.now() / 1000);
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    hydrateMatrixDraft();
    emit("grants-changed");
    notifySuccess(isZh.value ? "已将该授权规则转为长期有效" : "Converted grant to permanent");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function requestCleanupExpiredGrants() {
  const count = expiredGrantsCount.value;
  if (count <= 0) return;
  pendingDangerAction.value = { kind: "cleanup-expired-grants", count };
  confirmDialogOpen.value = true;
}

function jumpToExpiredGrantsOnMatrixConn() {
  const subj = activeMatrixSubject.value;
  grantFilterConnectionId.value = matrixConnectionId.value;
  grantFilterSubjectKey.value = subj ? `${subj.subjectType}:${subj.subjectId}` : "";
  grantFilterValidity.value = "expired";
  activeTab.value = "grants";
}

function resetDatabaseDiscoveryState() {
  discoveryRequestSeq += 1;
  for (const key of Object.keys(latestDiscoverySeqByConn)) {
    delete latestDiscoverySeqByConn[key];
  }
  connectionDatabasesMap.value = {};
  connectionDiscoveryErrorsMap.value = {};
  loadingDatabasesConnIds.value = {};
}

function setConnectionDiscoveryError(connectionId: string, message: string) {
  if (!message) {
    if (!(connectionId in connectionDiscoveryErrorsMap.value)) return;
    const next = { ...connectionDiscoveryErrorsMap.value };
    delete next[connectionId];
    connectionDiscoveryErrorsMap.value = next;
    return;
  }
  connectionDiscoveryErrorsMap.value = {
    ...connectionDiscoveryErrorsMap.value,
    [connectionId]: message,
  };
}

function setConnectionDiscoveryLoading(connectionId: string, isLoading: boolean) {
  if (!isLoading) {
    if (!loadingDatabasesConnIds.value[connectionId]) return;
    const next = { ...loadingDatabasesConnIds.value };
    delete next[connectionId];
    loadingDatabasesConnIds.value = next;
    return;
  }
  loadingDatabasesConnIds.value = {
    ...loadingDatabasesConnIds.value,
    [connectionId]: true,
  };
}

async function loadConnectionDatabases(connectionId: string, force = false) {
  if (!connectionId || !isAdmin.value) return;
  if (!force && connectionDatabasesMap.value[connectionId] && !connectionDiscoveryErrorsMap.value[connectionId]) {
    return;
  }
  if (!force && loadingDatabasesConnIds.value[connectionId]) {
    return;
  }
  const requestSeq = ++discoveryRequestSeq;
  latestDiscoverySeqByConn[connectionId] = requestSeq;
  setConnectionDiscoveryLoading(connectionId, true);
  setConnectionDiscoveryError(connectionId, "");
  try {
    const res = await fetchConnectionDatabases(connectionId);
    if (latestDiscoverySeqByConn[connectionId] !== requestSeq) return;
    connectionDatabasesMap.value = {
      ...connectionDatabasesMap.value,
      [connectionId]: res.databases,
    };
    setConnectionDiscoveryError(connectionId, "");
  } catch (err) {
    if (latestDiscoverySeqByConn[connectionId] !== requestSeq) return;
    setConnectionDiscoveryError(connectionId, err instanceof Error ? err.message : String(err));
  } finally {
    if (latestDiscoverySeqByConn[connectionId] === requestSeq) {
      setConnectionDiscoveryLoading(connectionId, false);
    }
  }
}

function selectUserInDirectory(user: TeamUser) {
  userPanelMode.value = "detail";
  selectedUserId.value = user.id;
  showResetPwdBar.value = false;
  showSelectedUserTokens.value = false;
  resetPwdValue.value = "";
  resetPwdMustChange.value = false;
  if (!matrixConnectionId.value && connections.value.length > 0) {
    matrixConnectionId.value = connections.value[0]!.id;
  }
  hydrateMatrixDraft();
}

function openCreateUserPanel() {
  clearMessages();
  userPanelMode.value = "create";
  showResetPwdBar.value = false;
}

function onSelectNewUserRole(val: unknown) {
  const role = String(val) as TeamRole;
  newUserRole.value = role;
  if (role === "admin") {
    newUserMcpMode.value = "inherit";
  } else if (role === "auditor") {
    newUserMcpMode.value = "disabled";
  } else if (newUserMcpMode.value === "inherit") {
    newUserMcpMode.value = "disabled";
  }
}

function syncSelectedGroupFields(group: TeamGroup | null) {
  if (!group) return;
  editGroupName.value = group.name;
  editGroupDescription.value = group.description;
  editGroupMemberIds.value = [...group.memberUserIds];
  editGroupMcpMode.value = group.mcpMode ?? "disabled";
}

function selectGroupInDirectory(group: TeamGroup) {
  groupPanelMode.value = "detail";
  selectedGroupId.value = group.id;
  syncSelectedGroupFields(group);
  if (!matrixConnectionId.value && connections.value.length > 0) {
    matrixConnectionId.value = connections.value[0]!.id;
  }
  hydrateMatrixDraft();
}

function openCreateGroupPanel() {
  clearMessages();
  newGroupName.value = "";
  newGroupDescription.value = "";
  newGroupMemberIds.value = [];
  newGroupMcpMode.value = "disabled";
  groupPanelMode.value = "create";
}

function switchGroupSubView(nextView: "matrix" | "members") {
  groupSubView.value = nextView;
  if (nextView === "matrix") {
    hydrateMatrixDraft();
  }
}

function jumpToConfigureGrant(grant: ConnectionGrant) {
  clearMessages();
  matrixConnectionId.value = grant.connectionId;
  if (grant.subjectType === "user") {
    selectedUserId.value = grant.subjectId;
    userPanelMode.value = "detail";
    activeTab.value = "users";
  } else {
    selectedGroupId.value = grant.subjectId;
    groupPanelMode.value = "detail";
    groupSubView.value = "matrix";
    syncSelectedGroupFields(groups.value.find((g) => g.id === grant.subjectId) ?? null);
    activeTab.value = "groups";
  }
  hydrateMatrixDraft();
}

function handleSwitchMainTab(nextTab: TeamTabId) {
  activeTab.value = nextTab;
  clearMessages();
  if ((nextTab === "users" || nextTab === "groups") && connections.value.length > 0 && !matrixConnectionId.value) {
    matrixConnectionId.value = connections.value[0]!.id;
  }
  if (nextTab === "users" || nextTab === "groups") {
    hydrateMatrixDraft();
  }
}

// Audit helpers
function auditEngineOptionText(value: string): string {
  if (!value) return isZh.value ? "全部引擎" : "All Engines";
  const opt = auditEngineMap.value.get(value);
  if (!opt) return engineLabel(value);
  if (opt.isHistorical) {
    return `${opt.label} (${isZh.value ? "历史" : "Historical"})`;
  }
  return `${opt.label} (${opt.activeConnectionCount})`;
}

function auditConnectionOptionText(value: string): string {
  if (!value) return isZh.value ? "全部连接" : "All Connections";
  const opt = allAuditConnectionMap.value.get(value);
  if (!opt) return value;
  const suffix = opt.isHistorical ? ` · ${isZh.value ? "历史" : "Historical"}` : "";
  return opt.engineLabel ? `${opt.name} [${opt.engineLabel}${suffix}]` : `${opt.name}${suffix}`;
}

function activeConnectionOptionText(id: string): string {
  if (!id) return isZh.value ? "请选择数据库连接" : "Select connection";
  const conn = activeConnectionMap.value.get(id);
  return conn ? `${conn.name} [${engineLabel(conn.dbType)}]` : id;
}

function grantFilterSubjectText(key: string): string {
  if (!key) return isZh.value ? "全部用户与分组" : "All Users & Groups";
  if (key.startsWith("user:")) return subjectLabel("user", key.slice(5));
  if (key.startsWith("group:")) return subjectLabel("group", key.slice(6));
  return key;
}

function grantFilterConnectionText(id: string): string {
  if (!id) return isZh.value ? "全部数据库连接" : "All Connections";
  return activeConnectionOptionText(id);
}

function clearGrantFilters() {
  grantFilterSubjectKey.value = "";
  grantFilterConnectionId.value = "";
  grantFilterSubjectKind.value = "";
  grantFilterValidity.value = "";
}

function onSelectGrantFilterKind(val: unknown) {
  const next = String(val ?? "");
  grantFilterSubjectKind.value = next === ALL_SELECT_VALUE ? "" : next;
}

function onSelectGrantFilterValidity(val: unknown) {
  const next = String(val ?? "");
  grantFilterValidity.value = next === ALL_SELECT_VALUE ? "" : (next as "" | "active" | "temporary" | "expired");
}

function handleAuditEngineChange(nextDbType: string) {
  auditFilterDbType.value = nextDbType;
  if (nextDbType && isNonDbAuditCategory.value) {
    auditFilterCategory.value = "";
  }
  if (nextDbType && auditFilterConnectionId.value) {
    const selectedConn = allAuditConnectionMap.value.get(auditFilterConnectionId.value);
    if (selectedConn && selectedConn.dbType && selectedConn.dbType !== normalizeAuditDbType(nextDbType)) {
      auditFilterConnectionId.value = "";
    }
  }
  void loadAuditPage(true);
}

function handleAuditConnectionChange(nextConnectionId: string) {
  auditFilterConnectionId.value = nextConnectionId;
  if (nextConnectionId && isNonDbAuditCategory.value) {
    auditFilterCategory.value = "";
  }
  void loadAuditPage(true);
}

function handleAuditCategoryChange() {
  if (isNonDbAuditCategory.value) {
    auditFilterDbType.value = "";
    auditFilterConnectionId.value = "";
  }
  void loadAuditPage(true);
}

function onSelectAuditCategory(val: unknown) {
  const next = String(val ?? "");
  auditFilterCategory.value = next === ALL_SELECT_VALUE ? "" : next;
  handleAuditCategoryChange();
}

function onSelectAuditPerm(val: unknown) {
  const next = String(val ?? "");
  auditFilterPerm.value = next === ALL_SELECT_VALUE ? "" : next;
  void loadAuditPage(true);
}

function onSelectAuditDecision(val: unknown) {
  const next = String(val ?? "");
  auditFilterDecision.value = next === ALL_SELECT_VALUE ? "" : next;
  void loadAuditPage(true);
}

function onSelectAuditStatus(val: unknown) {
  const next = String(val ?? "");
  auditFilterStatus.value = next === ALL_SELECT_VALUE ? "" : next;
  void loadAuditPage(true);
}

function onSelectAuditMaskingMode(val: unknown) {
  const next = String(val ?? "");
  auditFilterMaskingMode.value = next === ALL_SELECT_VALUE ? "" : (next as "" | "plaintext" | "masked");
  void loadAuditPage(true);
}

function buildAuditFilter(): AuditQueryFilter {
  return {
    username: canViewGlobalAudit.value && auditFilterUsername.value.trim() ? auditFilterUsername.value.trim() : undefined,
    category: auditFilterCategory.value || undefined,
    dbType: auditFilterDbType.value || undefined,
    connectionId: auditFilterConnectionId.value || undefined,
    operationPerm: auditFilterPerm.value || undefined,
    decision: auditFilterDecision.value || undefined,
    status: auditFilterStatus.value || undefined,
    maskingMode: auditFilterMaskingMode.value || undefined,
    keyword: auditFilterKeyword.value.trim() || undefined,
    limit: auditLimit,
    offset: auditOffset.value,
  };
}

async function loadAuditFilterContext() {
  const [loadedConns, loadedFacets] = await Promise.all([fetchConnectionsSummary().catch(() => [] as AdminConnectionSummary[]), fetchAuditFacets().catch(() => ({ dbTypes: [], connections: [] }) as AuditFacetsResponse)]);
  connections.value = loadedConns;
  auditFacets.value = loadedFacets;
  if (isAdmin.value && !matrixConnectionId.value && loadedConns.length > 0) {
    matrixConnectionId.value = loadedConns[0]!.id;
  }
}

async function loadAuditPage(resetOffset = false) {
  if (resetOffset) auditOffset.value = 0;
  const filter = buildAuditFilter();
  lastCommittedAuditFilter = { ...filter };
  const requestSeq = ++auditQuerySeq;
  auditAutoRefreshController.resetTimer();
  loading.value = true;
  clearMessages();
  try {
    const page = await queryAuditEvents(filter);
    if (requestSeq !== auditQuerySeq) return;
    auditItems.value = page.items;
    auditTotal.value = page.total;
    auditLastRefreshedAtMs.value = Date.now();
    const reconciled = reconcileAuditDetailState(selectedAuditEvent.value, auditDetailExpanded.value, page.items, { silent: false });
    selectedAuditEvent.value = reconciled.selected;
    auditDetailExpanded.value = reconciled.expanded;
  } catch (err) {
    if (requestSeq !== auditQuerySeq) return;
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    if (requestSeq === auditQuerySeq) {
      loading.value = false;
    }
  }
}

async function refreshAuditSilently(options?: { forceFacets?: boolean }) {
  if (loading.value) return;
  const filter = lastCommittedAuditFilter ? { ...lastCommittedAuditFilter } : buildAuditFilter();
  const requestSeq = ++auditQuerySeq;
  auditSilentRefreshing.value = true;
  try {
    const page = await queryAuditEvents(filter);
    if (requestSeq !== auditQuerySeq) return;
    auditItems.value = page.items;
    auditTotal.value = page.total;
    auditLastRefreshedAtMs.value = Date.now();
    const reconciled = reconcileAuditDetailState(selectedAuditEvent.value, auditDetailExpanded.value, page.items, { silent: true });
    selectedAuditEvent.value = reconciled.selected;
    auditDetailExpanded.value = reconciled.expanded;

    const knownDbTypes = new Set(auditEngineOptions.value.map((opt) => opt.dbType));
    const knownConnectionIds = new Set(allAuditConnectionMap.value.keys());
    if (options?.forceFacets || hasUnseenAuditFacetInEvents(page.items, knownDbTypes, knownConnectionIds)) {
      await loadAuditFilterContext();
    }
  } catch {
    /* keep current audit list on transient background refresh error */
  } finally {
    if (requestSeq === auditQuerySeq) {
      auditSilentRefreshing.value = false;
    }
  }
}

function canAutoRefreshAudit(): boolean {
  return shouldRunAuditAutoRefresh({
    open: props.open,
    active: props.active,
    activeTab: activeTab.value,
    initialized: initializedOnce.value,
    intervalSec: auditAutoRefreshSec.value,
    documentHidden: isDocumentHidden.value,
  });
}

const auditAutoRefreshController = createAuditAutoRefreshController({
  canRefresh: canAutoRefreshAudit,
  getIntervalMs: () => auditAutoRefreshSec.value * 1000,
  isBusy: () => loading.value || auditSilentRefreshing.value,
  onRefresh: () => refreshAuditSilently(),
});

function onSelectAuditAutoRefresh(val: unknown) {
  auditAutoRefreshSec.value = normalizeAuditAutoRefreshSec(val);
}

function handleAuditRowClick(ev: AuditEvent) {
  const next = resolveAuditRowClick(selectedAuditEvent.value, auditDetailExpanded.value, ev);
  selectedAuditEvent.value = next.selected;
  auditDetailExpanded.value = next.expanded;
}

function collapseAuditDetailPane() {
  auditDetailExpanded.value = false;
}

function expandLastSelectedAuditDetail() {
  const target = selectedAuditEvent.value ?? auditItems.value[0] ?? null;
  if (!target) return;
  selectedAuditEvent.value = target;
  auditDetailExpanded.value = true;
}

function auditSplitContainerWidth(): number {
  return auditSplitContainerRef.value?.getBoundingClientRect().width ?? 0;
}

function toggleAuditDetailWideMode() {
  auditDetailWideMode.value = !auditDetailWideMode.value;
  const containerWidth = auditSplitContainerWidth();
  if (containerWidth > 0) {
    const ratio = auditDetailWideMode.value ? WIDE_AUDIT_DETAIL_PANE_RATIO : DEFAULT_AUDIT_DETAIL_PANE_RATIO;
    auditDetailWidthPx.value = clampAuditDetailPaneWidth(containerWidth, null, ratio);
  } else {
    auditDetailWidthPx.value = null;
  }
}

function startAuditDetailResize(event: MouseEvent) {
  const containerWidth = auditSplitContainerWidth();
  if (containerWidth <= 0) return;
  event.preventDefault();
  const fallbackRatio = auditDetailWideMode.value ? WIDE_AUDIT_DETAIL_PANE_RATIO : DEFAULT_AUDIT_DETAIL_PANE_RATIO;
  isResizingAuditDetail.value = true;
  auditResizeStartX = event.clientX;
  auditResizeStartWidth = clampAuditDetailPaneWidth(containerWidth, auditDetailWidthPx.value, fallbackRatio);
  auditDetailWidthPx.value = auditResizeStartWidth;
  document.body.classList.add("select-none", "cursor-col-resize");
  window.addEventListener("mousemove", moveAuditDetailResize);
  window.addEventListener("mouseup", endAuditDetailResize);
}

function moveAuditDetailResize(event: MouseEvent) {
  if (!isResizingAuditDetail.value) return;
  const containerWidth = auditSplitContainerWidth();
  if (containerWidth <= 0) return;
  const deltaLeft = auditResizeStartX - event.clientX;
  auditDetailWidthPx.value = clampAuditDetailPaneWidth(containerWidth, auditResizeStartWidth + deltaLeft);
}

function endAuditDetailResize() {
  if (!isResizingAuditDetail.value) return;
  isResizingAuditDetail.value = false;
  if (typeof document !== "undefined") {
    document.body.classList.remove("select-none", "cursor-col-resize");
  }
  if (typeof window !== "undefined") {
    window.removeEventListener("mousemove", moveAuditDetailResize);
    window.removeEventListener("mouseup", endAuditDetailResize);
  }
}

function resetAuditDetailWidth() {
  auditDetailWideMode.value = false;
  auditDetailWidthPx.value = null;
}

function handleDocumentVisibilityChange() {
  if (typeof document === "undefined") return;
  isDocumentHidden.value = document.visibilityState === "hidden";
}

async function loadAdminData() {
  if (!isAdmin.value) return;
  loading.value = true;
  clearMessages();
  try {
    const [loadedUsers, loadedGroups, loadedConns, loadedGrants, loadedSessions, loadedMcpTokens, loadedWebMcpStatus, loadedWatermark, loadedMaskingPolicy, loadedMaskingRules] = await Promise.all([
      fetchTeamUsers(),
      fetchTeamGroups(),
      fetchConnectionsSummary(),
      fetchConnectionGrants(),
      fetchTeamSessions(),
      fetchAdminMcpTokens().catch(() => [] as TeamMcpTokenInfo[]),
      loadWebMcpHttpStatus().catch(() => null),
      fetchTeamWatermarkSettings().catch(() => null),
      fetchTeamMaskingPolicy().catch(() => null),
      fetchTeamMaskingRules().catch(() => [] as DataMaskingRule[]),
    ]);
    nowUnixSec.value = Math.floor(Date.now() / 1000);
    users.value = loadedUsers;
    groups.value = loadedGroups;
    connections.value = loadedConns;
    grants.value = loadedGrants;
    sessions.value = loadedSessions;
    adminMcpTokens.value = loadedMcpTokens;
    maskingRules.value = loadedMaskingRules;
    if (loadedMaskingPolicy) {
      maskingPolicy.value = { ...loadedMaskingPolicy };
      if (!isMaskingPolicyDirty.value) {
        maskingPolicyDraft.value = { ...loadedMaskingPolicy };
      }
    }
    if (loadedWatermark) {
      watermarkDraft.value = { ...loadedWatermark };
      emit("watermark-changed", loadedWatermark);
    }
    if (loadedWebMcpStatus) {
      teamWebMcpStatus.value = loadedWebMcpStatus;
      teamMcpEnabledDraft.value = loadedWebMcpStatus.enabled;
      teamMcpAllowedHostsText.value = loadedWebMcpStatus.allowedHosts.join(", ");
      teamMcpAllowedOriginsText.value = loadedWebMcpStatus.allowedOrigins.join(", ");
    }

    if (!matrixConnectionId.value || !loadedConns.some((c) => c.id === matrixConnectionId.value)) {
      matrixConnectionId.value = loadedConns[0]?.id ?? "";
    }
    if (!selectedUserId.value || !loadedUsers.some((u) => u.id === selectedUserId.value)) {
      const firstMember = loadedUsers.find((u) => u.role === "member");
      selectedUserId.value = firstMember?.id ?? loadedUsers[0]?.id ?? "";
    }
    if (loadedGroups.length === 0) {
      selectedGroupId.value = "";
      groupPanelMode.value = "create";
    } else if (!selectedGroupId.value || !loadedGroups.some((g) => g.id === selectedGroupId.value)) {
      selectedGroupId.value = loadedGroups[0]!.id;
      groupPanelMode.value = "detail";
      syncSelectedGroupFields(loadedGroups[0]!);
    } else {
      syncSelectedGroupFields(loadedGroups.find((g) => g.id === selectedGroupId.value) ?? null);
    }
    if (!matrixDirty.value) {
      hydrateMatrixDraft();
    } else if (matrixConnectionId.value) {
      void loadConnectionDatabases(matrixConnectionId.value, false);
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function loadProfileGrants() {
  try {
    const [grantsRes, mcpRes] = await Promise.all([fetchMyGrants(), fetchMyMcpTokens().catch(() => null)]);
    myGrants.value = grantsRes;
    if (mcpRes) {
      myMcpState.value = mcpRes;
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  }
}

watch(
  () => props.watermarkSettings,
  (next) => {
    if (next && !watermarkSaving.value) {
      watermarkDraft.value = { ...next };
    }
  },
);

onMounted(() => {
  expiryClockTimer = setInterval(() => {
    nowUnixSec.value = Math.floor(Date.now() / 1000);
  }, 15_000);
  if (typeof document !== "undefined") {
    isDocumentHidden.value = document.visibilityState === "hidden";
    document.addEventListener("visibilitychange", handleDocumentVisibilityChange);
  }
});

onBeforeUnmount(() => {
  if (expiryClockTimer) clearInterval(expiryClockTimer);
  auditAutoRefreshController.stop();
  endAuditDetailResize();
  if (typeof document !== "undefined") {
    document.removeEventListener("visibilitychange", handleDocumentVisibilityChange);
  }
});

async function handleSaveWatermarkSettings() {
  if (!isAdmin.value || watermarkSaving.value) return;
  watermarkSaving.value = true;
  clearMessages();
  try {
    const saved = await saveTeamWatermarkSettings(watermarkDraft.value);
    watermarkDraft.value = { ...saved };
    emit("watermark-changed", saved);
    notifySuccess(saved.enabled ? (isZh.value ? "全局防截屏明水印策略已启用并即时生效" : "Screen watermark policy saved and applied") : isZh.value ? "全局防截屏明水印已关闭" : "Screen watermark disabled");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    watermarkSaving.value = false;
  }
}

function setWatermarkDensity(density: WatermarkDensity) {
  watermarkDraft.value = {
    ...watermarkDraft.value,
    density,
  };
}

function applyWatermarkCustomPreset(text: string) {
  watermarkDraft.value = {
    ...watermarkDraft.value,
    customText: text,
  };
}

const initializedOnce = ref(false);

watch(
  () => props.open,
  async (open) => {
    if (!open) {
      initializedOnce.value = false;
      auditDetailExpanded.value = false;
      selectedAuditEvent.value = null;
      auditAutoRefreshController.stop();
      endAuditDetailResize();
      return;
    }
    clearMessages();
    resetDatabaseDiscoveryState();
    verifyResult.value = null;
    auditDetailExpanded.value = false;
    selectedAuditEvent.value = null;
    if (props.currentUser?.mustChangePassword) {
      activeTab.value = "profile";
    } else if (!availableTabs.value.some((tab) => tab.id === activeTab.value)) {
      activeTab.value = "audit";
    }
    await Promise.all([loadAuditFilterContext(), loadAuditPage(true), loadProfileGrants(), isAdmin.value ? loadAdminData() : Promise.resolve()]);
    initializedOnce.value = true;
    auditAutoRefreshController.resetTimer();
  },
  { immediate: true },
);

watch(
  () => props.active,
  async (active) => {
    if (!props.open || !initializedOnce.value) return;
    if (!active) {
      auditAutoRefreshController.sync();
      return;
    }
    auditAutoRefreshController.resetTimer();
    if (activeTab.value === "audit") {
      await refreshAuditSilently({ forceFacets: true });
    } else {
      await loadAuditFilterContext();
    }
  },
);

watch([activeTab, auditAutoRefreshSec, isDocumentHidden], () => {
  if (!props.open || !initializedOnce.value) return;
  auditAutoRefreshController.sync({ refreshOnResume: true });
});

async function copySelectedAuditStatement() {
  if (!selectedAuditEvent.value) return;
  try {
    await copyToClipboard(selectedAuditEvent.value.statementText);
    auditStatementCopied.value = true;
    notifySuccess(isZh.value ? "执行语句已复制到剪贴板" : "Statement copied to clipboard");
    window.setTimeout(() => {
      auditStatementCopied.value = false;
    }, 1500);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  }
}

async function handleVerifyChain() {
  loading.value = true;
  clearMessages();
  try {
    verifyResult.value = await verifyAuditHashChain();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleExportAuditCsv() {
  loading.value = true;
  clearMessages();
  try {
    await exportAuditCsv(buildAuditFilter());
    notifySuccess(isZh.value ? "审计日志 CSV 已导出" : "Audit CSV exported");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function resetAuditFilters() {
  auditFilterUsername.value = "";
  auditFilterCategory.value = "";
  auditFilterDbType.value = "";
  auditFilterConnectionId.value = "";
  auditFilterPerm.value = "";
  auditFilterDecision.value = "";
  auditFilterStatus.value = "";
  auditFilterMaskingMode.value = "";
  auditFilterKeyword.value = "";
  void loadAuditPage(true);
}

// User actions
async function handleCreateUser() {
  if (!newUsername.value.trim() || !newUserPassword.value) return;
  loading.value = true;
  clearMessages();
  try {
    const created = await createTeamUser({
      username: newUsername.value.trim(),
      displayName: newDisplayName.value.trim() || newUsername.value.trim(),
      password: newUserPassword.value,
      role: newUserRole.value,
      enabled: true,
      mustChangePassword: newUserMustChangePwd.value,
      groupIds: newUserGroupIds.value,
      mcpMode: newUserRole.value === "auditor" ? "disabled" : newUserMcpMode.value,
    });
    newUsername.value = "";
    newDisplayName.value = "";
    newUserPassword.value = "";
    newUserRole.value = "member";
    newUserMcpMode.value = "disabled";
    newUserMustChangePwd.value = false;
    newUserGroupIds.value = [];
    selectedUserId.value = created.id;
    userPanelMode.value = "detail";
    await loadAdminData();
    hydrateMatrixDraft();
    notifySuccess(created.role === "member" ? (isZh.value ? `用户 ${created.username} 已创建，可直接在下方矩阵开关数据库权限` : `User ${created.username} created. Toggle database permissions below.`) : isZh.value ? "用户创建成功" : "User created");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleToggleUserEnabled(user: TeamUser, nextEnabled: boolean) {
  loading.value = true;
  clearMessages();
  try {
    await updateTeamUser(user.id, { enabled: nextEnabled });
    await loadAdminData();
    notifySuccess(nextEnabled ? (isZh.value ? `已启用用户 ${user.username}` : `Enabled ${user.username}`) : isZh.value ? `已禁用用户 ${user.username}` : `Disabled ${user.username}`);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleChangeUserRole(user: TeamUser, nextRole: string) {
  if (nextRole !== "admin" && nextRole !== "auditor" && nextRole !== "member") return;
  loading.value = true;
  clearMessages();
  try {
    await updateTeamUser(user.id, { role: nextRole });
    await loadAdminData();
    hydrateMatrixDraft();
    emit("grants-changed");
    notifySuccess(isZh.value ? `已更新 ${user.username} 的角色` : `Updated role for ${user.username}`);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleToggleUserGroupMembership(user: TeamUser, groupId: string) {
  const nextGroupIds = toggleArrayItem(user.groupIds, groupId);
  loading.value = true;
  clearMessages();
  try {
    await updateTeamUser(user.id, { groupIds: nextGroupIds });
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    emit("grants-changed");
    notifySuccess(isZh.value ? "用户所属分组已更新" : "User groups updated");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleChangeUserMcpMode(user: TeamUser, nextMode: string) {
  if (nextMode !== "disabled" && nextMode !== "read_only" && nextMode !== "inherit") return;
  loading.value = true;
  clearMessages();
  try {
    await updateTeamUser(user.id, { mcpMode: nextMode });
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    notifySuccess(isZh.value ? `已将 ${user.username} 的 MCP 权限设为「${mcpModeLabel(nextMode)}」` : `Updated MCP mode for ${user.username}`);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleConfirmResetPassword(userId: string) {
  if (!resetPwdValue.value) return;
  loading.value = true;
  clearMessages();
  try {
    await resetTeamUserPassword(userId, resetPwdValue.value, resetPwdMustChange.value);
    showResetPwdBar.value = false;
    resetPwdValue.value = "";
    resetPwdMustChange.value = false;
    await loadAdminData();
    notifySuccess(isZh.value ? "密码已重置并踢出该用户旧会话" : "Password reset and active sessions revoked");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

// Group actions
async function handleCreateGroup() {
  if (!newGroupName.value.trim()) return;
  loading.value = true;
  clearMessages();
  try {
    const created = await createTeamGroup({
      name: newGroupName.value.trim(),
      description: newGroupDescription.value.trim(),
      memberUserIds: newGroupMemberIds.value,
      mcpMode: newGroupMcpMode.value,
    });
    newGroupName.value = "";
    newGroupDescription.value = "";
    newGroupMemberIds.value = [];
    newGroupMcpMode.value = "disabled";
    selectedGroupId.value = created.id;
    groupPanelMode.value = "detail";
    groupSubView.value = "matrix";
    await loadAdminData();
    hydrateMatrixDraft();
    emit("grants-changed");
    notifySuccess(isZh.value ? `用户组「${created.name}」已创建` : `Group "${created.name}" created`);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleUpdateSelectedGroup() {
  if (!selectedGroup.value || !editGroupName.value.trim()) return;
  loading.value = true;
  clearMessages();
  try {
    await updateTeamGroup(selectedGroup.value.id, {
      name: editGroupName.value.trim(),
      description: editGroupDescription.value.trim(),
      memberUserIds: editGroupMemberIds.value,
      mcpMode: editGroupMcpMode.value,
    });
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    emit("grants-changed");
    notifySuccess(isZh.value ? "用户组信息与 MCP/成员设置已更新" : "Group updated");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleChangeSelectedGroupMcpMode(nextMode: string) {
  if (!selectedGroup.value) return;
  if (nextMode !== "disabled" && nextMode !== "read_only" && nextMode !== "inherit") return;
  editGroupMcpMode.value = nextMode;
  await handleUpdateSelectedGroup();
}

function parseHostOrOriginList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

async function quickEnableTeamMcpEndpoint() {
  const currentHost = typeof window !== "undefined" ? window.location.host : "";
  const existingHosts = parseHostOrOriginList(teamMcpAllowedHostsText.value);
  const nextHosts = existingHosts.length > 0 ? existingHosts : currentHost ? [currentHost] : [];
  teamMcpEnabledDraft.value = true;
  teamMcpAllowedHostsText.value = nextHosts.join(", ");
  await handleSaveTeamMcpEndpoint();
}

async function handleSaveTeamMcpEndpoint() {
  if (teamMcpSaving.value || teamWebMcpStatus.value?.deploymentManaged) return;
  const hosts = parseHostOrOriginList(teamMcpAllowedHostsText.value);
  if (teamMcpEnabledDraft.value && hosts.length === 0) {
    errorMsg.value = isZh.value ? "启用 /mcp 接入点必须至少配置一个允许的 Host（如当前访问域名:端口）" : "At least one Allowed Host is required when enabling /mcp";
    return;
  }
  teamMcpSaving.value = true;
  clearMessages();
  try {
    const status = await saveWebMcpHttpSettings({
      enabled: teamMcpEnabledDraft.value,
      allowedHosts: hosts,
      allowedOrigins: parseHostOrOriginList(teamMcpAllowedOriginsText.value),
    });
    teamWebMcpStatus.value = status;
    teamMcpEnabledDraft.value = status.enabled;
    teamMcpAllowedHostsText.value = status.allowedHosts.join(", ");
    teamMcpAllowedOriginsText.value = status.allowedOrigins.join(", ");
    showTeamMcpEndpointConfig.value = false;
    await loadProfileGrants();
    notifySuccess(status.enabled ? (isZh.value ? "团队 /mcp HTTP 接入点已开启" : "Team /mcp endpoint enabled") : isZh.value ? "团队 /mcp HTTP 接入点已关闭" : "Team /mcp endpoint disabled");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    teamMcpSaving.value = false;
  }
}

async function handleIssueMyMcpToken() {
  loading.value = true;
  clearMessages();
  try {
    const issued = await issueMyMcpToken(newMcpTokenName.value.trim() || undefined);
    newlyIssuedMcpToken.value = issued;
    newMcpTokenName.value = "";
    showMcpClientConfig.value = true;
    await Promise.all([loadProfileGrants(), isAdmin.value ? loadAdminData() : Promise.resolve()]);
    notifySuccess(isZh.value ? "个人 MCP Token 已生成，请立即复制保存" : "Personal MCP token generated. Copy it now.");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function copyNewlyIssuedMcpToken() {
  if (!newlyIssuedMcpToken.value) return;
  try {
    await copyToClipboard(newlyIssuedMcpToken.value.rawToken);
    rawMcpTokenCopied.value = true;
    notifySuccess(isZh.value ? "MCP Token 已复制到剪贴板" : "MCP token copied");
    window.setTimeout(() => {
      rawMcpTokenCopied.value = false;
    }, 1800);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  }
}

async function onCopyMcpClientConfig(payload: { tab: McpHttpClientTab; text: string }) {
  try {
    await copyToClipboard(payload.text);
    mcpClientConfigCopiedTab.value = payload.tab;
    notifySuccess(isZh.value ? "客户端 MCP 配置已复制" : "Client MCP config copied");
    window.setTimeout(() => {
      if (mcpClientConfigCopiedTab.value === payload.tab) {
        mcpClientConfigCopiedTab.value = "";
      }
    }, 1800);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  }
}

// Unified Destructive Confirmation handlers (DangerConfirmDialog)
function requestDeleteUser(user: TeamUser) {
  pendingDangerAction.value = { kind: "delete-user", user };
  confirmDialogOpen.value = true;
}

function requestDeleteGroup(group: TeamGroup) {
  pendingDangerAction.value = { kind: "delete-group", group };
  confirmDialogOpen.value = true;
}

function requestDeleteGrant(grant: ConnectionGrant) {
  pendingDangerAction.value = { kind: "delete-grant", grant };
  confirmDialogOpen.value = true;
}

function requestRevokeSession(session: TeamSessionInfo) {
  pendingDangerAction.value = { kind: "revoke-session", session };
  confirmDialogOpen.value = true;
}

function requestRevokeMyMcpToken(token: TeamMcpTokenInfo) {
  pendingDangerAction.value = { kind: "revoke-my-mcp-token", token };
  confirmDialogOpen.value = true;
}

function requestAdminRevokeMcpToken(token: TeamMcpTokenInfo) {
  pendingDangerAction.value = { kind: "admin-revoke-mcp-token", token };
  confirmDialogOpen.value = true;
}

async function executeConfirmedDangerAction() {
  const action = pendingDangerAction.value;
  if (!action) return;
  loading.value = true;
  clearMessages();
  try {
    if (action.kind === "delete-user") {
      await deleteTeamUser(action.user.id);
      if (selectedUserId.value === action.user.id) selectedUserId.value = "";
      await loadAdminData();
      hydrateMatrixDraft();
      notifySuccess(isZh.value ? `已删除用户 ${action.user.username}` : `Deleted user ${action.user.username}`);
    } else if (action.kind === "delete-group") {
      await deleteTeamGroup(action.group.id);
      if (selectedGroupId.value === action.group.id) selectedGroupId.value = "";
      await loadAdminData();
      hydrateMatrixDraft();
      emit("grants-changed");
      notifySuccess(isZh.value ? `已删除用户组 ${action.group.name}` : `Deleted group ${action.group.name}`);
    } else if (action.kind === "delete-grant") {
      await deleteConnectionGrant(action.grant.id);
      await Promise.all([loadAdminData(), loadProfileGrants()]);
      hydrateMatrixDraft();
      emit("grants-changed");
      notifySuccess(isZh.value ? "授权规则已撤销" : "Authorization grant revoked");
    } else if (action.kind === "cleanup-expired-grants") {
      const res = await deleteExpiredConnectionGrants();
      nowUnixSec.value = Math.floor(Date.now() / 1000);
      await Promise.all([loadAdminData(), loadProfileGrants()]);
      hydrateMatrixDraft();
      notifySuccess(isZh.value ? `已清理 ${res.removedCount} 条已到期的历史授权记录` : `Cleaned up ${res.removedCount} expired grant records`);
    } else if (action.kind === "delete-masking-rule") {
      await deleteTeamMaskingRule(action.rule.id);
      if (editingMaskingRuleId.value === action.rule.id) {
        resetMaskingRuleDraft();
      }
      maskingRules.value = await fetchTeamMaskingRules();
      notifySuccess(isZh.value ? `已删除脱敏规则「${action.rule.name}」` : `Deleted masking rule "${action.rule.name}"`);
    } else if (action.kind === "revoke-my-mcp-token") {
      await revokeMyMcpToken(action.token.id);
      if (newlyIssuedMcpToken.value?.token.id === action.token.id) {
        newlyIssuedMcpToken.value = null;
      }
      await Promise.all([loadProfileGrants(), isAdmin.value ? loadAdminData() : Promise.resolve()]);
      notifySuccess(isZh.value ? "个人 MCP Token 已吊销" : "Personal MCP token revoked");
    } else if (action.kind === "admin-revoke-mcp-token") {
      await adminRevokeMcpToken(action.token.id);
      await Promise.all([loadAdminData(), loadProfileGrants()]);
      notifySuccess(isZh.value ? "已强制吊销该成员的 MCP Token" : "User MCP token revoked");
    } else {
      await revokeTeamSession(action.session.sessionId);
      sessions.value = await fetchTeamSessions();
      notifySuccess(isZh.value ? "会话已强制下线" : "Session revoked");
    }
    confirmDialogOpen.value = false;
    pendingDangerAction.value = null;
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
    confirmDialogOpen.value = false;
  } finally {
    loading.value = false;
  }
}

const ownPasswordValidationMsg = computed<string>(() => {
  if (newOwnPassword.value && newOwnPassword.value.length < 8) {
    return isZh.value ? "新密码长度需至少 8 位字符" : "New password must be at least 8 characters";
  }
  if (confirmOwnPassword.value && newOwnPassword.value !== confirmOwnPassword.value) {
    return isZh.value ? "两次输入的新密码不一致" : "New passwords do not match";
  }
  return "";
});

const allEffectiveGrantItems = computed(() => buildEffectiveConnectionGrantItems(myGrants.value, connections.value, allAuditConnectionMap.value, isZh.value, "", engineLabel));
const filteredEffectiveGrantItems = computed(() => buildEffectiveConnectionGrantItems(myGrants.value, connections.value, allAuditConnectionMap.value, isZh.value, myGrantsSearchQuery.value, engineLabel));
const totalEffectiveScopeCount = computed<number>(() => allEffectiveGrantItems.value.reduce((sum, item) => sum + item.scopes.length, 0));
const hasTemporaryMyGrants = computed<boolean>(() => allEffectiveGrantItems.value.some((item) => item.earliestExpiresAt != null || item.scopes.some((s) => s.expiresAt != null)));

async function handleRefreshMyAccess() {
  if (refreshingMyGrants.value) return;
  refreshingMyGrants.value = true;
  clearMessages();
  try {
    nowUnixSec.value = Math.floor(Date.now() / 1000);
    await Promise.all([loadAuditFilterContext(), loadProfileGrants()]);
    emit("grants-changed");
    notifySuccess(isZh.value ? "已刷新当前有效授权与 MCP 状态" : "Refreshed effective authorizations");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    refreshingMyGrants.value = false;
  }
}

async function handleChangeOwnPassword() {
  if (!oldPassword.value || !newOwnPassword.value) return;
  if (newOwnPassword.value.length < 8) {
    errorMsg.value = isZh.value ? "新密码长度需至少 8 位字符" : "New password must be at least 8 characters";
    return;
  }
  if (newOwnPassword.value !== confirmOwnPassword.value) {
    errorMsg.value = isZh.value ? "两次输入的新密码不一致" : "New passwords do not match";
    return;
  }
  loading.value = true;
  clearMessages();
  try {
    await changeOwnPassword(oldPassword.value, newOwnPassword.value);
    oldPassword.value = "";
    newOwnPassword.value = "";
    confirmOwnPassword.value = "";
    emit("password-changed");
    notifySuccess(isZh.value ? "密码修改成功" : "Password updated successfully");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <div class="h-full min-h-0 overflow-hidden bg-background">
    <div class="flex h-full min-h-0 flex-col gap-4 overflow-hidden bg-background p-4">
      <div class="flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div class="flex items-center gap-2.5">
          <h2 class="flex items-center gap-2 text-base leading-none font-medium cn-font-heading">
            <Shield class="h-4 w-4 text-primary shrink-0" />
            {{ isZh ? "团队多用户权限与统一审计网关" : "Team Access & Unified Execution Audit Gateway" }}
          </h2>
          <span class="hidden text-xs text-muted-foreground xl:inline">
            {{ isZh ? "平台内置账号体系 · 管理员统一维护连接与库级操作许可 · 全引擎 Fail-Closed 防篡改执行审计" : "Built-in Team IAM · Admin-managed connections & action grants · Fail-closed hash-chained audit gateway" }}
          </span>
        </div>
        <div v-if="currentUser" class="flex items-center gap-2 text-xs">
          <Badge variant="outline" class="rounded-md bg-muted/50 px-2.5 py-1 text-xs font-medium">{{ currentUser.displayName || currentUser.username }} (@{{ currentUser.username }})</Badge>
          <Badge variant="secondary" class="rounded-md px-2 py-1 text-xs font-semibold" :class="roleBadgeClass(currentUser.role)">{{ roleLabel(currentUser.role) }}</Badge>
        </div>
      </div>

      <div class="settings-layout flex min-h-0 flex-1 flex-col gap-4 overflow-hidden lg:flex-row">
        <nav class="settingsCategoryNav settings-category-nav flex min-h-0 shrink-0 gap-1 overflow-x-auto border-b pb-3 lg:w-48 lg:flex-col lg:overflow-x-hidden lg:overflow-y-auto lg:border-b-0 lg:border-r lg:pb-0 lg:pr-3">
          <button
            v-for="tab in availableTabs"
            :key="tab.id"
            type="button"
            class="settings-category-button w-auto shrink-0 whitespace-nowrap rounded-md px-3 py-2 text-left text-sm transition-colors lg:w-full"
            :class="activeTab === tab.id ? 'settings-category-button--active bg-primary text-primary-foreground shadow-sm' : 'text-muted-foreground hover:bg-muted hover:text-foreground'"
            @click="handleSwitchMainTab(tab.id)"
          >
            {{ tab.label }}
          </button>
        </nav>

        <div class="min-w-0 min-h-0 flex-1 flex flex-col gap-3 overflow-hidden">
          <ErrorBanner v-if="errorMsg" variant="card" :title="isZh ? '操作失败' : 'Operation Failed'" :message="errorMsg" dismissible class="rounded-md border border-destructive/30" @dismiss="errorMsg = ''" />

          <!-- TAB 1: UNIFIED AUDIT GATEWAY -->
          <div v-if="activeTab === 'audit'" class="flex-1 min-h-0 flex flex-col gap-3 overflow-hidden">
            <div class="flex flex-wrap items-center gap-2 shrink-0">
              <Input v-if="canViewGlobalAudit" v-model="auditFilterUsername" :placeholder="isZh ? '按用户名过滤' : 'Username'" class="h-8 w-32 text-xs" @keydown.enter="loadAuditPage(true)" />
              <div class="w-44 shrink-0">
                <SearchableSelect
                  :model-value="auditFilterDbType"
                  :options="auditEngineSelectValues"
                  :placeholder="isZh ? '全部引擎' : 'All Engines'"
                  :search-placeholder="isZh ? '搜索已创建连接的引擎...' : 'Search configured engines...'"
                  :empty-text="isZh ? '暂无匹配的已配置引擎' : 'No configured engines'"
                  :display-name="auditEngineOptionText"
                  :disabled="isNonDbAuditCategory || auditEngineOptions.length === 0"
                  clearable
                  clear-selected-option
                  :trigger-class="`h-8 ${teamSearchableTriggerClass}`"
                  trigger-icon-class="size-3.5 text-muted-foreground"
                  list-class="w-60"
                  item-class="text-xs"
                  @update:model-value="handleAuditEngineChange"
                >
                  <template #trigger-label="{ value }">
                    <span v-if="!value" class="truncate text-left flex-1">{{ auditEngineOptions.length === 0 ? (isZh ? "全部引擎 (暂无连接)" : "All Engines (None)") : isZh ? "全部引擎" : "All Engines" }}</span>
                    <span v-else class="flex items-center gap-1.5 min-w-0 flex-1">
                      <span class="flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                        <DatabaseIcon :dbType="value" class="h-3.5 w-3.5" />
                      </span>
                      <span class="truncate">{{ auditEngineMap.get(value)?.label || engineLabel(value) }}</span>
                      <span v-if="auditEngineMap.get(value)?.isHistorical" class="rounded bg-amber-500/15 px-1 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400 shrink-0">{{ isZh ? "历史" : "Hist" }}</span>
                    </span>
                  </template>
                  <template #option-label="{ option }">
                    <span v-if="!option" class="block truncate font-medium">{{ isZh ? "全部引擎" : "All Engines" }}</span>
                    <span v-else class="flex items-center justify-between gap-2 min-w-0">
                      <span class="flex items-center gap-1.5 min-w-0">
                        <span class="flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                          <DatabaseIcon :dbType="option" class="h-3.5 w-3.5" :class="{ 'opacity-70': auditEngineMap.get(option)?.isHistorical }" />
                        </span>
                        <span class="truncate">{{ auditEngineMap.get(option)?.label || engineLabel(option) }}</span>
                      </span>
                      <span v-if="auditEngineMap.get(option)?.isHistorical" class="inline-flex items-center gap-0.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400 shrink-0">
                        <History class="h-2.5 w-2.5" />
                        {{ isZh ? "历史" : "Historical" }}
                      </span>
                      <span v-else class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground shrink-0">{{ auditEngineMap.get(option)?.activeConnectionCount ?? 0 }}</span>
                    </span>
                  </template>
                </SearchableSelect>
              </div>
              <div class="w-48 shrink-0">
                <SearchableSelect
                  :model-value="auditFilterConnectionId"
                  :options="auditConnectionSelectValues"
                  :placeholder="isZh ? '全部连接' : 'All Connections'"
                  :search-placeholder="isZh ? '搜索数据库连接...' : 'Search connections...'"
                  :empty-text="isZh ? '暂无匹配的数据库连接' : 'No matching connections'"
                  :display-name="auditConnectionOptionText"
                  :disabled="isNonDbAuditCategory || auditConnectionOptions.length === 0"
                  clearable
                  clear-selected-option
                  :trigger-class="`h-8 ${teamSearchableTriggerClass}`"
                  trigger-icon-class="size-3.5 text-muted-foreground"
                  list-class="w-72"
                  item-class="text-xs"
                  @update:model-value="handleAuditConnectionChange"
                >
                  <template #trigger-label="{ value }">
                    <span v-if="!value" class="truncate text-left flex-1">{{ isZh ? "全部连接" : "All Connections" }}</span>
                    <span v-else class="flex items-center gap-1.5 min-w-0 flex-1">
                      <span v-if="allAuditConnectionMap.get(value)?.dbType" class="flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                        <DatabaseIcon :dbType="allAuditConnectionMap.get(value)?.dbType" class="h-3.5 w-3.5" />
                      </span>
                      <span class="truncate">{{ allAuditConnectionMap.get(value)?.name || value }}</span>
                      <span v-if="allAuditConnectionMap.get(value)?.isHistorical" class="rounded bg-amber-500/15 px-1 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400 shrink-0">{{ isZh ? "历史" : "Hist" }}</span>
                    </span>
                  </template>
                  <template #option-label="{ option }">
                    <span v-if="!option" class="block truncate font-medium">{{ isZh ? "全部连接" : "All Connections" }}</span>
                    <span v-else class="flex items-center justify-between gap-2 min-w-0">
                      <span class="flex items-center gap-1.5 min-w-0">
                        <span v-if="allAuditConnectionMap.get(option)?.dbType" class="flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                          <DatabaseIcon :dbType="allAuditConnectionMap.get(option)?.dbType" class="h-3.5 w-3.5" :class="{ 'opacity-70': allAuditConnectionMap.get(option)?.isHistorical }" />
                        </span>
                        <span class="truncate">{{ allAuditConnectionMap.get(option)?.name || option }}</span>
                      </span>
                      <span class="flex items-center gap-1 shrink-0">
                        <span v-if="!auditFilterDbType && allAuditConnectionMap.get(option)?.engineLabel" class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">{{ allAuditConnectionMap.get(option)?.engineLabel }}</span>
                        <span v-if="allAuditConnectionMap.get(option)?.isHistorical" class="inline-flex items-center gap-0.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400">
                          <History class="h-2.5 w-2.5" />
                          {{ isZh ? "历史" : "Historical" }}
                        </span>
                      </span>
                    </span>
                  </template>
                </SearchableSelect>
              </div>
              <Select :model-value="auditFilterCategory || ALL_SELECT_VALUE" @update:model-value="onSelectAuditCategory">
                <SelectTrigger :class="`h-8 min-w-[120px] ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部事件类别" : "All Categories" }}</SelectItem>
                  <SelectItem value="execution" class="text-xs">{{ isZh ? "数据库执行" : "DB Execution" }}</SelectItem>
                  <SelectItem value="export" class="text-xs">{{ isZh ? "数据导出" : "Data Export" }}</SelectItem>
                  <SelectItem value="auth" class="text-xs">{{ isZh ? "登录认证" : "Auth" }}</SelectItem>
                  <SelectItem value="management" class="text-xs">{{ isZh ? "权限管理" : "IAM Admin" }}</SelectItem>
                </SelectContent>
              </Select>
              <Select :model-value="auditFilterPerm || ALL_SELECT_VALUE" @update:model-value="onSelectAuditPerm">
                <SelectTrigger :class="`h-8 min-w-[132px] ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部操作类型" : "All Actions" }}</SelectItem>
                  <SelectItem value="query" class="text-xs">{{ isZh ? "数据查询 (query)" : "Query" }}</SelectItem>
                  <SelectItem value="dml" class="text-xs">{{ isZh ? "数据变更 (dml)" : "DML" }}</SelectItem>
                  <SelectItem value="ddl" class="text-xs">{{ isZh ? "结构变更 (ddl)" : "DDL" }}</SelectItem>
                  <SelectItem value="export" class="text-xs">{{ isZh ? "数据导出 (export)" : "Export" }}</SelectItem>
                  <SelectItem value="admin" class="text-xs">{{ isZh ? "高危运维 (admin)" : "Admin" }}</SelectItem>
                </SelectContent>
              </Select>
              <Select :model-value="auditFilterDecision || ALL_SELECT_VALUE" @update:model-value="onSelectAuditDecision">
                <SelectTrigger :class="`h-8 min-w-[108px] ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部决策" : "All Decisions" }}</SelectItem>
                  <SelectItem value="allowed" class="text-xs">{{ isZh ? "放行 (allowed)" : "Allowed" }}</SelectItem>
                  <SelectItem value="denied" class="text-xs">{{ isZh ? "拒绝执行 (denied)" : "Denied" }}</SelectItem>
                </SelectContent>
              </Select>
              <Select :model-value="auditFilterStatus || ALL_SELECT_VALUE" @update:model-value="onSelectAuditStatus">
                <SelectTrigger :class="`h-8 min-w-[104px] ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部状态" : "All Status" }}</SelectItem>
                  <SelectItem value="ok" class="text-xs">OK</SelectItem>
                  <SelectItem value="error" class="text-xs">Error</SelectItem>
                  <SelectItem value="denied" class="text-xs">Denied</SelectItem>
                  <SelectItem value="cancelled" class="text-xs">Cancelled</SelectItem>
                </SelectContent>
              </Select>
              <Select :model-value="auditFilterMaskingMode || ALL_SELECT_VALUE" @update:model-value="onSelectAuditMaskingMode">
                <SelectTrigger :class="`h-8 min-w-[132px] ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部敏感访问" : "All Sensitivity" }}</SelectItem>
                  <SelectItem value="plaintext" class="text-xs">{{ isZh ? "含敏感明文查看" : "Plaintext Sensitive" }}</SelectItem>
                  <SelectItem value="masked" class="text-xs">{{ isZh ? "已动态脱敏保护" : "Dynamically Masked" }}</SelectItem>
                </SelectContent>
              </Select>
              <Input data-team-audit-search v-model="auditFilterKeyword" :placeholder="isZh ? '检索 SQL / 命令关键字...' : 'Search SQL / command...'" class="h-8 w-52 text-xs" @keydown.enter="loadAuditPage(true)" />
              <Button size="sm" class="h-8 text-xs" :disabled="loading" @click="loadAuditPage(true)">
                <RefreshCw class="h-3.5 w-3.5 mr-1" :class="{ 'animate-spin': loading }" />
                {{ isZh ? "查询" : "Search" }}
              </Button>
              <Button size="sm" variant="ghost" class="h-8 text-xs" :disabled="loading" @click="resetAuditFilters">{{ isZh ? "重置" : "Reset" }}</Button>

              <div class="ml-auto flex flex-wrap items-center gap-2">
                <Select :model-value="String(auditAutoRefreshSec)" @update:model-value="onSelectAuditAutoRefresh">
                  <SelectTrigger data-team-audit-auto-refresh :class="`h-8 w-auto min-w-[132px] ${teamSelectTriggerClass}`">
                    <RefreshCw v-if="auditSilentRefreshing" class="size-3.5 shrink-0 animate-spin text-primary" />
                    <span v-else-if="auditAutoRefreshSec > 0" class="relative flex h-2 w-2 shrink-0">
                      <span class="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                      <span class="relative inline-flex h-2 w-2 rounded-full bg-emerald-500" />
                    </span>
                    <Clock v-else class="size-3.5 shrink-0 text-muted-foreground" />
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="0" class="text-xs">{{ isZh ? "自动刷新：关闭" : "Auto: Off" }}</SelectItem>
                    <SelectItem value="3" class="text-xs">{{ isZh ? "自动刷新：3 秒" : "Auto: 3s" }}</SelectItem>
                    <SelectItem value="5" class="text-xs">{{ isZh ? "自动刷新：5 秒" : "Auto: 5s" }}</SelectItem>
                    <SelectItem value="10" class="text-xs">{{ isZh ? "自动刷新：10 秒" : "Auto: 10s" }}</SelectItem>
                    <SelectItem value="30" class="text-xs">{{ isZh ? "自动刷新：30 秒" : "Auto: 30s" }}</SelectItem>
                  </SelectContent>
                </Select>
                <template v-if="canViewGlobalAudit">
                  <Button size="sm" variant="outline" class="h-8 text-xs" :disabled="loading" @click="handleVerifyChain">
                    <ShieldCheck class="h-3.5 w-3.5 mr-1" />
                    {{ isZh ? "校验哈希链" : "Verify Hash Chain" }}
                  </Button>
                  <Button size="sm" variant="outline" class="h-8 text-xs" :disabled="loading" @click="handleExportAuditCsv">
                    <Download class="h-3.5 w-3.5 mr-1" />
                    {{ isZh ? "导出 CSV" : "Export CSV" }}
                  </Button>
                </template>
              </div>
            </div>

            <div v-if="verifyResult" class="rounded-md border px-3 py-2 text-xs flex items-center gap-2 shrink-0" :class="verifyResult.valid ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300' : 'border-destructive/40 bg-destructive/10 text-destructive'">
              <CheckCircle2 v-if="verifyResult.valid" class="h-4 w-4 shrink-0" />
              <ShieldAlert v-else class="h-4 w-4 shrink-0" />
              <span>{{ verifyResult.message }} ({{ isZh ? `已校验 ${verifyResult.checkedCount} 条审计记录` : `Verified ${verifyResult.checkedCount} events` }})</span>
            </div>

            <div ref="auditSplitContainerRef" class="flex-1 min-h-0 flex flex-col lg:flex-row overflow-hidden" :class="auditDetailExpanded ? 'gap-2 lg:gap-0' : ''" :style="auditDetailPaneStyle">
              <div class="flex-1 min-w-0 border rounded-lg flex flex-col min-h-0 overflow-hidden">
                <div class="flex-1 overflow-auto">
                  <table class="w-full text-xs">
                    <thead class="sticky top-0 z-10 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                      <tr>
                        <th class="px-2.5 py-2 font-medium whitespace-nowrap">#</th>
                        <th class="px-2.5 py-2 font-medium whitespace-nowrap">{{ isZh ? "时间" : "Time" }}</th>
                        <th class="px-2.5 py-2 font-medium whitespace-nowrap">{{ isZh ? "用户" : "User" }}</th>
                        <th class="px-2.5 py-2 font-medium whitespace-nowrap">{{ isZh ? "引擎 / 库" : "Engine / DB" }}</th>
                        <th class="px-2.5 py-2 font-medium whitespace-nowrap">{{ isZh ? "操作" : "Action" }}</th>
                        <th class="px-2.5 py-2 font-medium whitespace-nowrap">{{ isZh ? "决策 / 状态" : "Decision" }}</th>
                        <th class="px-2.5 py-2 font-medium whitespace-nowrap">
                          <div class="flex items-center justify-between gap-2">
                            <span>{{ isZh ? "语句摘要" : "Statement" }}</span>
                            <span v-if="!auditDetailExpanded && auditItems.length > 0" class="text-[11px] font-normal text-muted-foreground/80">{{ isZh ? "点击具体日志语句展开详情" : "Click statement to expand details" }}</span>
                          </div>
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-if="auditItems.length === 0">
                        <td colspan="7" class="px-4 py-10 text-center text-muted-foreground">{{ isZh ? "暂无匹配的审计记录" : "No matching audit events" }}</td>
                      </tr>
                      <tr
                        v-for="ev in auditItems"
                        :key="ev.eventId"
                        data-team-audit-row
                        class="group/row border-b last:border-b-0 cursor-pointer transition-colors hover:bg-muted/50"
                        :class="{ 'bg-primary/10': auditDetailExpanded && selectedAuditEvent?.eventId === ev.eventId }"
                        @click="handleAuditRowClick(ev)"
                      >
                        <td class="px-2.5 py-2 font-mono text-muted-foreground whitespace-nowrap">{{ ev.seq }}</td>
                        <td class="px-2.5 py-2 whitespace-nowrap">{{ formatTimeMs(ev.tsStartMs) }}</td>
                        <td class="px-2.5 py-2 font-medium whitespace-nowrap">
                          <span>{{ ev.username }}</span>
                          <Badge v-if="isMcpAuditEvent(ev)" variant="secondary" class="ml-1.5 rounded bg-violet-500/15 text-violet-600 dark:text-violet-400 px-1 py-0 text-[10px] font-semibold">MCP</Badge>
                        </td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <span v-if="ev.dbType" class="inline-flex items-center gap-1.5">
                            <span class="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                              <DatabaseIcon :dbType="ev.dbType" class="h-3.5 w-3.5" />
                            </span>
                            <span class="font-medium">{{ engineLabel(ev.dbType) }}</span>
                            <span v-if="ev.databaseName" class="text-muted-foreground">/ {{ ev.databaseName }}</span>
                            <span v-if="isHistoricalConnection(ev.connectionId)" class="rounded bg-amber-500/15 px-1 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400">{{ isZh ? "历史" : "Hist" }}</span>
                          </span>
                          <Badge v-else variant="secondary" class="rounded px-1.5 py-0 text-[11px] font-medium text-muted-foreground">{{ categoryLabel(ev.category) }}</Badge>
                        </td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <Badge variant="secondary" class="rounded font-mono text-[11px] px-1.5 py-0">{{ ev.operationPerm }}</Badge>
                        </td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <div class="inline-flex flex-wrap items-center gap-1">
                            <Badge variant="secondary" class="rounded font-medium text-[11px] px-1.5 py-0" :class="auditDecisionBadgeClass(ev)">{{ ev.decision === "denied" ? (isZh ? "拒绝" : "denied") : ev.status }}</Badge>
                            <Badge
                              v-for="(mb, mbIdx) in parseAuditMaskingBadges(ev.maskingTag)"
                              :key="`${ev.eventId}-mb-${mbIdx}`"
                              variant="secondary"
                              class="rounded px-1.5 py-0 text-[10px] font-medium"
                              :class="mb.kind === 'plaintext' ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300' : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'"
                            >
                              {{ mb.label }}
                            </Badge>
                          </div>
                        </td>
                        <td class="px-2.5 py-2 w-full max-w-0 min-w-[200px]">
                          <div class="flex items-center gap-1.5 min-w-0">
                            <TruncatedTextTooltip :text="ev.statementText" class="block flex-1 min-w-0 font-mono text-[11px] transition-colors group-hover/row:text-primary" />
                            <ChevronRight
                              class="h-3.5 w-3.5 shrink-0 text-muted-foreground/60 transition-all duration-150 group-hover/row:text-primary"
                              :class="auditDetailExpanded && selectedAuditEvent?.eventId === ev.eventId ? 'rotate-180 text-primary opacity-100' : 'opacity-0 group-hover/row:opacity-100'"
                            />
                          </div>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <div class="border-t px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs bg-muted/20 shrink-0">
                  <div class="flex flex-wrap items-center gap-2 text-muted-foreground">
                    <span>{{ isZh ? `共 ${auditTotal} 条记录` : `Total ${auditTotal} events` }}</span>
                    <span v-if="auditLastRefreshedClock" class="text-[11px] text-muted-foreground/80">· {{ isZh ? `最后更新 ${auditLastRefreshedClock}` : `Updated ${auditLastRefreshedClock}` }}</span>
                    <button v-if="!auditDetailExpanded && (selectedAuditEvent || auditItems.length > 0)" type="button" class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-primary hover:bg-primary/10 transition-colors cursor-pointer" @click="expandLastSelectedAuditDetail">
                      <Eye class="h-3 w-3" />
                      <span>{{ selectedAuditEvent ? (isZh ? `展开详情 (#${selectedAuditEvent.seq})` : `Show Detail (#${selectedAuditEvent.seq})`) : isZh ? "展开最新详情" : "Show Latest Detail" }}</span>
                    </button>
                  </div>
                  <div class="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      class="h-7 text-xs px-2.5"
                      :disabled="auditOffset === 0 || loading"
                      @click="
                        auditOffset = Math.max(0, auditOffset - auditLimit);
                        loadAuditPage(false);
                      "
                    >
                      {{ isZh ? "上一页" : "Prev" }}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      class="h-7 text-xs px-2.5"
                      :disabled="auditOffset + auditLimit >= auditTotal || loading"
                      @click="
                        auditOffset = auditOffset + auditLimit;
                        loadAuditPage(false);
                      "
                    >
                      {{ isZh ? "下一页" : "Next" }}
                    </Button>
                  </div>
                </div>
              </div>

              <button
                v-if="auditDetailExpanded"
                type="button"
                class="group hidden lg:flex w-3 shrink-0 cursor-col-resize items-center justify-center focus-visible:outline-none"
                :aria-label="isZh ? '拖拽调整审计详情栏宽度（双击还原默认宽度）' : 'Drag to resize audit detail pane (double-click to reset)'"
                :title="isZh ? '拖拽调整宽度 · 双击还原' : 'Drag to resize · Double-click to reset'"
                @mousedown="startAuditDetailResize"
                @dblclick.stop="resetAuditDetailWidth"
              >
                <span class="h-8 w-1 rounded-full transition-colors" :class="isResizingAuditDetail ? 'bg-primary' : 'bg-border group-hover:bg-primary/60'" />
              </button>

              <div v-if="auditDetailExpanded" data-team-audit-detail-pane class="w-full lg:w-[var(--audit-detail-w)] lg:min-w-[320px] lg:max-w-[68%] lg:shrink-0 border rounded-lg p-3.5 overflow-auto flex flex-col gap-2.5 bg-muted/10">
                <div class="text-xs font-semibold flex items-center justify-between gap-2 border-b pb-2">
                  <div class="flex items-center gap-2 min-w-0">
                    <span class="truncate">{{ isZh ? "执行审计详情 (脱敏语句 · 不记录结果集)" : "Audit Event Detail (Redacted · No Result Set)" }}</span>
                    <span v-if="selectedAuditEvent" class="font-mono text-muted-foreground shrink-0">#{{ selectedAuditEvent.seq }}</span>
                  </div>
                  <div class="flex items-center gap-1 shrink-0">
                    <LightTooltip :text="auditDetailWideMode ? (isZh ? '还原标准宽度' : 'Standard width') : isZh ? '加宽详情栏' : 'Widen detail pane'">
                      <Button variant="ghost" size="icon-xs" class="hidden lg:inline-flex h-6 w-6 text-muted-foreground hover:text-foreground" @click="toggleAuditDetailWideMode">
                        <Minimize2 v-if="auditDetailWideMode" class="h-3.5 w-3.5" />
                        <Maximize2 v-else class="h-3.5 w-3.5" />
                      </Button>
                    </LightTooltip>
                    <Button variant="ghost" size="sm" data-team-audit-detail-collapse class="h-6 px-2 text-xs font-normal text-muted-foreground hover:text-foreground" @click="collapseAuditDetailPane">
                      <ChevronRight class="h-3.5 w-3.5 mr-0.5" />
                      {{ isZh ? "收起" : "Collapse" }}
                    </Button>
                  </div>
                </div>
                <div v-if="!selectedAuditEvent" class="flex-1 flex items-center justify-center text-xs text-muted-foreground">
                  {{ isZh ? "点击左侧任意审计记录查看完整执行 SQL / 命令详情" : "Select an audit event on the left to inspect full statement details" }}
                </div>
                <template v-else>
                  <div class="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "执行账号：" : "User: " }}</span>
                      <span class="font-medium">{{ selectedAuditEvent.username }} ({{ selectedAuditEvent.role }})</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "客户端 IP：" : "Client IP: " }}</span>
                      <span class="font-mono">{{ selectedAuditEvent.clientIp || "-" }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "执行通道：" : "Channel: " }}</span>
                      <span class="font-mono" :class="{ 'font-semibold text-violet-600 dark:text-violet-400': isMcpAuditEvent(selectedAuditEvent) }">{{ formatAuditChannel(selectedAuditEvent) }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "目标连接：" : "Connection: " }}</span>
                      <span class="font-medium">{{ selectedAuditEvent.connectionName || selectedAuditEvent.connectionId || "-" }}</span>
                      <span v-if="isHistoricalConnection(selectedAuditEvent.connectionId)" class="ml-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600 dark:text-amber-400">{{ isZh ? "历史" : "Historical" }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "引擎 / 库：" : "Engine / DB: " }}</span>
                      <span>{{ selectedAuditEvent.dbType ? engineLabel(selectedAuditEvent.dbType) : categoryLabel(selectedAuditEvent.category) }} / {{ selectedAuditEvent.databaseName || "*" }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "操作类型：" : "Operation: " }}</span>
                      <span class="font-mono">{{ selectedAuditEvent.operationPerm }} ({{ selectedAuditEvent.statementType }})</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "耗时：" : "Duration: " }}</span>
                      <span class="font-mono">{{ selectedAuditEvent.durationMs }} ms</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "影响行数：" : "Affected Rows: " }}</span>
                      <span class="font-mono">{{ selectedAuditEvent.affectedRows ?? "-" }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "返回行数：" : "Returned Rows: " }}</span>
                      <span class="font-mono">{{ selectedAuditEvent.returnedRows ?? "-" }}</span>
                    </div>
                    <div v-if="selectedAuditEvent.maskingTag" class="col-span-2 flex flex-wrap items-center gap-1.5 pt-0.5">
                      <span class="text-muted-foreground">{{ isZh ? "敏感数据标记：" : "Data Masking: " }}</span>
                      <Badge
                        v-for="(mb, mbIdx) in parseAuditMaskingBadges(selectedAuditEvent.maskingTag)"
                        :key="`detail-mb-${mbIdx}`"
                        variant="secondary"
                        class="rounded px-1.5 py-0.5 text-[11px] font-medium"
                        :class="mb.kind === 'plaintext' ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300' : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'"
                      >
                        {{ mb.label }}
                      </Badge>
                    </div>
                  </div>
                  <div v-if="selectedAuditEvent.denyReason" class="rounded border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">{{ isZh ? "拦截原因：" : "Denied Reason: " }}{{ selectedAuditEvent.denyReason }}</div>
                  <div v-if="selectedAuditEvent.errorMessage && selectedAuditEvent.errorMessage !== selectedAuditEvent.denyReason" class="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-700 dark:text-amber-300 break-all">
                    {{ isZh ? "错误信息：" : "Error: " }}{{ selectedAuditEvent.errorMessage }}
                  </div>
                  <div class="space-y-1 flex-1 flex flex-col min-h-[140px]">
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-xs font-medium text-muted-foreground">{{ isZh ? "完整执行语句（敏感口令已自动脱敏）：" : "Executed Statement (Secrets Redacted):" }}</span>
                      <LightTooltip :text="isZh ? '复制执行语句' : 'Copy statement'">
                        <Button variant="ghost" size="icon-xs" class="h-6 w-6 text-muted-foreground hover:text-foreground" @click="copySelectedAuditStatement">
                          <Check v-if="auditStatementCopied" class="h-3.5 w-3.5 text-emerald-600" />
                          <Copy v-else class="h-3.5 w-3.5" />
                        </Button>
                      </LightTooltip>
                    </div>
                    <div data-native-clipboard class="flex-1 rounded-md border bg-background p-2.5 text-xs font-mono overflow-auto">
                      <pre class="font-inherit whitespace-pre-wrap break-all" v-html="highlightedSelectedStatement" />
                    </div>
                  </div>
                  <div class="text-[11px] font-mono text-muted-foreground space-y-0.5 border-t pt-2 break-all">
                    <div>prevHash: {{ selectedAuditEvent.prevHash }}</div>
                    <div>eventHash: {{ selectedAuditEvent.eventHash }}</div>
                  </div>
                </template>
              </div>
            </div>
          </div>

          <!-- TAB 2: USERS MASTER-DETAIL WORKBENCH + DB PERMISSION MATRIX (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'users' && isAdmin" class="flex-1 min-h-0 flex flex-col gap-2.5 overflow-hidden">
            <!-- Compact Team MCP HTTP Endpoint Status Bar -->
            <div v-if="teamWebMcpStatus" class="rounded-lg border bg-muted/15 px-3 py-2 text-xs shrink-0 space-y-2">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-semibold">{{ isZh ? "团队 MCP HTTP 服务 (/mcp)：" : "Team MCP HTTP (/mcp):" }}</span>
                  <Badge variant="secondary" class="rounded px-1.5 py-0 text-[11px]" :class="teamWebMcpStatus.enabled ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-muted text-muted-foreground'">
                    {{ teamWebMcpStatus.enabled ? (isZh ? "已启用" : "Enabled") : isZh ? "未启用" : "Disabled" }}
                  </Badge>
                  <code v-if="teamWebMcpStatus.enabled" class="rounded border bg-background px-1.5 py-0.5 font-mono text-[11px]">{{ myMcpEndpointUrl }}</code>
                  <span v-if="teamWebMcpStatus.allowedHosts.length > 0" class="text-muted-foreground">Hosts: {{ teamWebMcpStatus.allowedHosts.join(", ") }}</span>
                  <span class="text-muted-foreground hidden xl:inline">{{ isZh ? "· 成员使用个人 Token 接入，可见库范围与下方权限矩阵完全一致" : "· Users authenticate with personal tokens; DB scope matches grants below" }}</span>
                </div>
                <div v-if="!teamWebMcpStatus.deploymentManaged" class="flex items-center gap-1.5">
                  <Button v-if="!teamWebMcpStatus.enabled" size="sm" variant="default" class="h-7 px-2.5 text-xs" :disabled="teamMcpSaving" @click="quickEnableTeamMcpEndpoint">
                    {{ isZh ? "一键开启当前域名 /mcp" : "Quick Enable /mcp" }}
                  </Button>
                  <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs" @click="showTeamMcpEndpointConfig = !showTeamMcpEndpointConfig">
                    {{ showTeamMcpEndpointConfig ? (isZh ? "收起配置" : "Close") : isZh ? "接入点设置" : "Endpoint Settings" }}
                  </Button>
                </div>
              </div>
              <div v-if="showTeamMcpEndpointConfig && !teamWebMcpStatus.deploymentManaged" class="flex flex-wrap items-center gap-2.5 border-t pt-2">
                <div class="inline-flex items-center gap-1.5">
                  <Switch id="team-mcp-http-enabled" v-model="teamMcpEnabledDraft" size="sm" :disabled="teamMcpSaving" />
                  <Label for="team-mcp-http-enabled" class="text-xs font-normal cursor-pointer">{{ isZh ? "启用 /mcp" : "Enable /mcp" }}</Label>
                </div>
                <Input v-model="teamMcpAllowedHostsText" class="h-7 w-64 font-mono text-xs bg-background" :placeholder="isZh ? '允许的 Host，逗号分隔 (如 dbx.company.com:4224)' : 'Allowed Hosts (comma-separated)'" />
                <Input v-model="teamMcpAllowedOriginsText" class="h-7 w-60 font-mono text-xs bg-background" :placeholder="isZh ? '允许的浏览器 Origin (可选)' : 'Allowed Origins (optional)'" />
                <Button size="sm" class="h-7 px-3 text-xs" :disabled="teamMcpSaving" @click="handleSaveTeamMcpEndpoint">{{ isZh ? "保存" : "Save" }}</Button>
              </div>
            </div>

            <div class="flex-1 min-h-0 flex gap-4 overflow-hidden">
              <!-- Left Master Directory -->
              <div class="w-64 shrink-0 border rounded-lg bg-muted/10 flex flex-col min-h-0 overflow-hidden">
                <div class="p-2.5 border-b flex items-center gap-1.5 shrink-0">
                  <Input v-model="userSearchQuery" :placeholder="isZh ? '搜索成员...' : 'Search users...'" class="h-8 text-xs flex-1 bg-background" />
                  <Button size="sm" :variant="userPanelMode === 'create' ? 'default' : 'outline'" class="h-8 px-2.5 text-xs shrink-0" @click="openCreateUserPanel">
                    <Plus class="h-3.5 w-3.5 mr-1" />
                    {{ isZh ? "新建" : "New" }}
                  </Button>
                </div>
                <div class="flex-1 overflow-y-auto p-2 space-y-1">
                  <div v-if="filteredUsers.length === 0" class="py-8 text-center text-xs text-muted-foreground">{{ isZh ? "无匹配成员" : "No matching users" }}</div>
                  <button
                    v-for="u in filteredUsers"
                    :key="u.id"
                    type="button"
                    class="w-full rounded-md border px-2.5 py-2 text-left transition-colors cursor-pointer"
                    :class="userPanelMode === 'detail' && selectedUserId === u.id ? 'dbx-choice-selected shadow-xs' : 'border-transparent hover:bg-muted/60'"
                    @click="selectUserInDirectory(u)"
                  >
                    <div class="flex items-center justify-between gap-2">
                      <span class="flex items-center gap-1.5 min-w-0">
                        <span class="h-2 w-2 rounded-full shrink-0" :class="u.enabled ? 'bg-emerald-500' : 'bg-muted-foreground/40'" />
                        <span class="truncate text-xs font-semibold text-foreground">{{ u.displayName || u.username }}</span>
                      </span>
                      <div class="flex items-center gap-1 shrink-0">
                        <Badge v-if="shortMcpBadge(u.effectiveMcpMode)" variant="secondary" class="rounded px-1.5 py-0 text-[10px]" :class="mcpBadgeClass(u.effectiveMcpMode)">{{ shortMcpBadge(u.effectiveMcpMode) }}</Badge>
                        <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px]" :class="roleBadgeClass(u.role)">{{ shortRoleBadge(u.role) }}</Badge>
                      </div>
                    </div>
                    <div class="mt-1 flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span class="truncate font-mono">@{{ u.username }}</span>
                      <span class="truncate shrink-0">{{ userDirectorySubtitle(u) }}</span>
                    </div>
                  </button>
                </div>
              </div>

              <!-- Right Detail / Create Workbench -->
              <div class="flex-1 min-w-0 border rounded-lg bg-background flex flex-col min-h-0 overflow-hidden">
                <!-- Create User Mode -->
                <div v-if="userPanelMode === 'create'" class="flex-1 overflow-auto p-5">
                  <div class="max-w-lg space-y-4">
                    <div class="flex items-center justify-between border-b pb-3">
                      <div class="flex items-center gap-2 text-sm font-semibold">
                        <Plus class="h-4 w-4 text-primary" />
                        <span>{{ isZh ? "创建团队内置账号" : "Create Built-in Team Account" }}</span>
                      </div>
                      <Button v-if="selectedUser" size="sm" variant="ghost" class="h-7 text-xs" @click="userPanelMode = 'detail'">{{ isZh ? "返回成员详情" : "Back" }}</Button>
                    </div>

                    <div class="grid grid-cols-2 gap-3">
                      <div class="space-y-1.5">
                        <Label class="text-xs text-muted-foreground">{{ isZh ? "登录用户名" : "Username" }}</Label>
                        <Input v-model="newUsername" :placeholder="isZh ? '如 zhangsan' : 'e.g. alice'" class="h-8 text-xs" />
                      </div>
                      <div class="space-y-1.5">
                        <Label class="text-xs text-muted-foreground">{{ isZh ? "显示名称" : "Display Name" }}</Label>
                        <Input v-model="newDisplayName" :placeholder="isZh ? '如 张三' : 'e.g. Alice'" class="h-8 text-xs" />
                      </div>
                    </div>

                    <div class="grid grid-cols-2 gap-3">
                      <div class="space-y-1.5">
                        <Label class="text-xs text-muted-foreground">{{ isZh ? "初始密码 (至少 8 位)" : "Initial Password (min 8 chars)" }}</Label>
                        <PasswordInput v-model="newUserPassword" :placeholder="isZh ? '输入初始密码' : 'Initial password'" inputClass="h-8 text-xs" />
                      </div>
                      <div class="space-y-1.5">
                        <Label class="text-xs text-muted-foreground">{{ isZh ? "平台角色" : "Platform Role" }}</Label>
                        <Select :model-value="newUserRole" @update:model-value="onSelectNewUserRole">
                          <SelectTrigger :class="`h-8 w-full ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="member" class="text-xs">{{ isZh ? "普通成员 (member - 按授权访问数据库)" : "Member (access granted DBs)" }}</SelectItem>
                            <SelectItem value="auditor" class="text-xs">{{ isZh ? "审计员 (auditor - 仅查看全量审计)" : "Auditor (audit view only)" }}</SelectItem>
                            <SelectItem value="admin" class="text-xs">{{ isZh ? "管理员 (admin - 配置连接与分配权限)" : "Admin (manage connections & IAM)" }}</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                    </div>

                    <div v-if="newUserRole !== 'auditor'" class="space-y-1.5">
                      <Label class="text-xs text-muted-foreground">{{ isZh ? "MCP 接入权限（数据库可见范围跟随用户本身权限）" : "MCP Access Permission (DB scope follows user's DB grants)" }}</Label>
                      <Select :model-value="newUserMcpMode" @update:model-value="(val) => (newUserMcpMode = String(val) as TeamMcpMode)">
                        <SelectTrigger :class="`h-8 w-full ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="disabled" class="text-xs">{{ isZh ? "未授权 (关闭 MCP 访问)" : "Disabled (no MCP access)" }}</SelectItem>
                          <SelectItem value="read_only" class="text-xs">{{ isZh ? "仅只读 (允许 MCP 连接已授权库，但强制仅允许查询)" : "Read-only (restrict MCP to read queries on granted DBs)" }}</SelectItem>
                          <SelectItem value="inherit" class="text-xs">{{ isZh ? "跟随用户权限 (与该用户的库级查询/变更/结构权限一致)" : "Follow User Perms (match user's effective DB grants)" }}</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <div v-if="groups.length > 0" class="space-y-1.5">
                      <Label class="text-xs text-muted-foreground">{{ isZh ? "加入用户组（可选，继承组权限）" : "Assign Groups (optional)" }}</Label>
                      <div class="rounded-md border bg-muted/10 p-2 flex flex-wrap gap-1.5">
                        <button
                          v-for="grp in groups"
                          :key="grp.id"
                          type="button"
                          role="checkbox"
                          :aria-checked="newUserGroupIds.includes(grp.id)"
                          class="inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs cursor-pointer transition-colors"
                          :class="newUserGroupIds.includes(grp.id) ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                          @click="newUserGroupIds = toggleArrayItem(newUserGroupIds, grp.id)"
                        >
                          <Check v-if="newUserGroupIds.includes(grp.id)" class="h-3 w-3 shrink-0" />
                          <span>{{ grp.name }}</span>
                        </button>
                      </div>
                    </div>

                    <div class="settings-item flex items-center justify-between gap-2 rounded-md border bg-muted/15 px-3 py-2">
                      <Label for="team-new-user-must-change-pwd" class="text-xs font-normal cursor-pointer">{{ isZh ? "首次登录强制要求修改初始密码" : "Require password change on first login" }}</Label>
                      <Switch id="team-new-user-must-change-pwd" v-model="newUserMustChangePwd" size="sm" />
                    </div>

                    <div class="flex items-center gap-2 pt-1">
                      <Button class="h-8 px-4 text-xs" :disabled="loading || !newUsername.trim() || !newUserPassword" @click="handleCreateUser">
                        <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1.5" />
                        {{ newUserRole === "member" ? (isZh ? "创建并进入数据库权限矩阵" : "Create & Configure DB Permissions") : isZh ? "创建用户" : "Create User" }}
                      </Button>
                      <Button v-if="selectedUser" variant="outline" class="h-8 px-3 text-xs" @click="userPanelMode = 'detail'">{{ isZh ? "取消" : "Cancel" }}</Button>
                    </div>
                  </div>
                </div>

                <!-- Selected User Detail & Permission Matrix -->
                <div v-else-if="selectedUser" class="flex-1 min-h-0 flex flex-col overflow-hidden">
                  <!-- User Header & Account Controls -->
                  <div class="border-b p-3.5 space-y-2.5 shrink-0 bg-muted/5">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <div class="flex items-center gap-2 min-w-0">
                        <span class="text-sm font-semibold truncate">{{ selectedUser.displayName || selectedUser.username }}</span>
                        <span class="text-xs font-mono text-muted-foreground">@{{ selectedUser.username }}</span>
                        <Badge variant="secondary" class="rounded px-1.5 py-0 text-[11px] font-medium" :class="selectedUser.enabled ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-destructive/15 text-destructive'">
                          {{ selectedUser.enabled ? (isZh ? "已启用" : "Active") : isZh ? "已禁用" : "Disabled" }}
                        </Badge>
                      </div>
                      <div class="flex items-center gap-1.5 shrink-0">
                        <Button size="sm" :variant="showResetPwdBar ? 'secondary' : 'outline'" class="h-7 px-2.5 text-xs" :disabled="loading" @click="showResetPwdBar = !showResetPwdBar">
                          <KeyRound class="h-3.5 w-3.5 mr-1" />
                          {{ isZh ? "重置密码" : "Reset Password" }}
                        </Button>
                        <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs text-destructive hover:text-destructive" :disabled="selectedUser.id === currentUser?.id || loading" @click="requestDeleteUser(selectedUser)">
                          <Trash2 class="h-3.5 w-3.5 mr-1" />
                          {{ isZh ? "删除" : "Delete" }}
                        </Button>
                      </div>
                    </div>

                    <!-- Inline Reset Password Bar -->
                    <div v-if="showResetPwdBar" class="flex flex-wrap items-center gap-2.5 rounded-md border bg-background px-3 py-2">
                      <PasswordInput v-model="resetPwdValue" :placeholder="isZh ? '输入新密码 (至少 8 位)' : 'New password (min 8 chars)'" inputClass="h-7 text-xs w-52" />
                      <div class="inline-flex items-center gap-1.5">
                        <Switch id="team-reset-pwd-must-change" v-model="resetPwdMustChange" size="sm" />
                        <Label for="team-reset-pwd-must-change" class="text-xs font-normal cursor-pointer">{{ isZh ? "下次登录改密" : "Must change on login" }}</Label>
                      </div>
                      <Button size="sm" class="h-7 px-3 text-xs" :disabled="!resetPwdValue || loading" @click="handleConfirmResetPassword(selectedUser.id)">{{ isZh ? "确认重置" : "Confirm" }}</Button>
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="showResetPwdBar = false">{{ isZh ? "取消" : "Cancel" }}</Button>
                    </div>

                    <!-- Role, Enabled Switch & Groups Strip -->
                    <div class="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border bg-background px-3 py-2 text-xs">
                      <div class="inline-flex items-center gap-2">
                        <span class="text-muted-foreground">{{ isZh ? "角色：" : "Role:" }}</span>
                        <Select :model-value="selectedUser.role" :disabled="selectedUser.id === currentUser?.id || loading" @update:model-value="(val) => handleChangeUserRole(selectedUser!, String(val))">
                          <SelectTrigger size="sm" :class="`h-7 w-28 ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="member" class="text-xs">member</SelectItem>
                            <SelectItem value="auditor" class="text-xs">auditor</SelectItem>
                            <SelectItem value="admin" class="text-xs">admin</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>

                      <div class="inline-flex items-center gap-2">
                        <Label for="team-selected-user-enabled" class="text-xs font-normal text-muted-foreground cursor-pointer">{{ isZh ? "启用状态：" : "Active:" }}</Label>
                        <Switch id="team-selected-user-enabled" :model-value="selectedUser.enabled" :disabled="selectedUser.id === currentUser?.id || loading" size="sm" @update:model-value="(val) => handleToggleUserEnabled(selectedUser!, Boolean(val))" />
                      </div>

                      <div v-if="selectedUser.role !== 'auditor'" class="inline-flex flex-wrap items-center gap-1.5">
                        <span class="text-muted-foreground">{{ isZh ? "MCP 权限：" : "MCP:" }}</span>
                        <Select :model-value="selectedUser.mcpMode ?? 'disabled'" :disabled="loading" @update:model-value="(val) => handleChangeUserMcpMode(selectedUser!, String(val))">
                          <SelectTrigger size="sm" :class="`h-7 w-40 ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="disabled" class="text-xs">{{ isZh ? "未授权 (关闭)" : "Disabled" }}</SelectItem>
                            <SelectItem value="read_only" class="text-xs">{{ isZh ? "仅只读 (Read-only)" : "Read-only" }}</SelectItem>
                            <SelectItem value="inherit" class="text-xs">{{ isZh ? "跟随用户权限" : "Follow User Perms" }}</SelectItem>
                          </SelectContent>
                        </Select>
                        <LightTooltip
                          v-if="inheritedGroupMcpForUser(selectedUser).mode !== 'disabled'"
                          :text="isZh ? `所在用户组已授予 MCP: ${inheritedGroupMcpForUser(selectedUser).groupNames.join(', ')}；最终生效档位取直授与组权限的最高档（${mcpModeLabel(selectedUser.effectiveMcpMode)}）` : `Group MCP grant: ${inheritedGroupMcpForUser(selectedUser).groupNames.join(', ')}`"
                        >
                          <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px]" :class="mcpBadgeClass(selectedUser.effectiveMcpMode)">
                            {{ isZh ? `生效: ${mcpModeLabel(selectedUser.effectiveMcpMode)}` : `Effective: ${mcpModeLabel(selectedUser.effectiveMcpMode)}` }}
                          </Badge>
                        </LightTooltip>
                        <Button v-if="selectedUserMcpTokens.length > 0" size="sm" :variant="showSelectedUserTokens ? 'secondary' : 'outline'" class="h-7 px-2 text-[11px]" @click="showSelectedUserTokens = !showSelectedUserTokens"> MCP Token ({{ selectedUserMcpTokens.length }}) </Button>
                      </div>

                      <div class="flex flex-wrap items-center gap-1.5 min-w-0">
                        <span class="text-muted-foreground">{{ isZh ? "所属分组：" : "Groups:" }}</span>
                        <span v-if="groups.length === 0" class="text-muted-foreground">{{ isZh ? "暂无分组" : "No groups" }}</span>
                        <button
                          v-for="grp in groups"
                          :key="grp.id"
                          type="button"
                          role="checkbox"
                          :disabled="loading"
                          :aria-checked="selectedUser.groupIds.includes(grp.id)"
                          class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] cursor-pointer transition-colors disabled:opacity-50"
                          :class="selectedUser.groupIds.includes(grp.id) ? 'dbx-choice-selected font-medium' : 'bg-muted/20 text-muted-foreground hover:bg-muted/50'"
                          @click="handleToggleUserGroupMembership(selectedUser, grp.id)"
                        >
                          <Check v-if="selectedUser.groupIds.includes(grp.id)" class="h-3 w-3 shrink-0" />
                          <span>{{ grp.name }}</span>
                        </button>
                      </div>
                    </div>

                    <!-- Selected User Active MCP Tokens Drawer -->
                    <div v-if="showSelectedUserTokens && selectedUserMcpTokens.length > 0" class="rounded-md border bg-background px-3 py-2 text-xs space-y-1.5">
                      <div class="font-medium text-muted-foreground">{{ isZh ? `@${selectedUser.username} 已签发的个人 MCP Token：` : `Active MCP tokens for @${selectedUser.username}:` }}</div>
                      <div v-for="tok in selectedUserMcpTokens" :key="tok.id" class="flex flex-wrap items-center justify-between gap-2 border-t pt-1.5">
                        <div class="flex flex-wrap items-center gap-2">
                          <span class="font-medium">{{ tok.name }}</span>
                          <code class="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{{ tok.tokenPrefix }}...</code>
                          <span class="text-muted-foreground">{{ isZh ? `最近使用：${tok.lastUsedAt ? formatTimeSec(tok.lastUsedAt) : "未使用"}` : `Last used: ${tok.lastUsedAt ? formatTimeSec(tok.lastUsedAt) : "never"}` }}</span>
                        </div>
                        <Button size="sm" variant="ghost" class="h-6 px-2 text-xs text-destructive hover:text-destructive" :disabled="loading" @click="requestAdminRevokeMcpToken(tok)">
                          {{ isZh ? "强制吊销" : "Revoke" }}
                        </Button>
                      </div>
                    </div>
                  </div>

                  <!-- Non-member Role Info Banner -->
                  <div v-if="selectedUser.role === 'admin'" class="flex-1 flex items-center justify-center p-6">
                    <div class="max-w-md rounded-lg border bg-muted/20 p-5 text-center space-y-2">
                      <Shield class="h-6 w-6 text-primary mx-auto" />
                      <div class="text-sm font-semibold">{{ isZh ? "管理员拥有全部连接与数据库权限" : "Administrator Has Full Access" }}</div>
                      <p class="text-xs text-muted-foreground leading-relaxed">
                        {{ isZh ? "管理员 (admin) 默认可管理所有数据库连接并访问全部数据库，无需单独配置库级权限矩阵。若需按库隔离权限，请将该账号角色切换为 member。" : "Admin accounts automatically access all connections and databases. Switch role to member for per-database isolation." }}
                      </p>
                    </div>
                  </div>

                  <div v-else-if="selectedUser.role === 'auditor'" class="flex-1 flex items-center justify-center p-6">
                    <div class="max-w-md rounded-lg border bg-muted/20 p-5 text-center space-y-2">
                      <ShieldCheck class="h-6 w-6 text-amber-500 mx-auto" />
                      <div class="text-sm font-semibold">{{ isZh ? "独立审计员（仅审计只读，无业务库执行权限）" : "Auditor Role (Audit Read-Only)" }}</div>
                      <p class="text-xs text-muted-foreground leading-relaxed">
                        {{ isZh ? "审计员 (auditor) 仅可查看全团队统一审计网关日志、校验防篡改哈希链与导出审计报表，无法查看或操作任何业务数据库连接。" : "Auditors can inspect team audit logs and verify hash chains, with zero access to business database connections." }}
                      </p>
                    </div>
                  </div>

                  <!-- Member Database x 5-Action Switch Matrix -->
                  <div v-else class="flex-1 min-h-0 flex flex-col p-3.5 gap-2.5 overflow-hidden">
                    <div v-if="connections.length === 0" class="flex-1 flex items-center justify-center text-xs text-muted-foreground">
                      {{ isZh ? "当前尚未创建任何数据库连接，请先在主界面左侧新建数据库连接后再为用户授权。" : "No database connections configured yet." }}
                    </div>
                    <template v-else>
                      <!-- Connection Tabs Strip -->
                      <div class="flex items-center gap-1.5 overflow-x-auto pb-1 shrink-0">
                        <button
                          v-for="conn in connections"
                          :key="conn.id"
                          type="button"
                          class="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs whitespace-nowrap cursor-pointer transition-colors shrink-0"
                          :class="matrixConnectionId === conn.id ? 'dbx-choice-selected font-semibold shadow-xs' : 'bg-muted/15 text-muted-foreground hover:bg-muted/50 hover:text-foreground'"
                          @click="selectMatrixConnection(conn.id)"
                        >
                          <DatabaseIcon :dbType="conn.dbType" class="h-3.5 w-3.5 shrink-0" />
                          <span>{{ conn.name }}</span>
                          <Badge v-if="connectionGrantBadgeForSubject('user', selectedUser.id, conn.id)" variant="secondary" class="rounded px-1.5 py-0 text-[10px]">
                            {{ connectionGrantBadgeForSubject("user", selectedUser.id, conn.id) }}
                          </Badge>
                        </button>
                      </div>

                      <!-- Matrix Action Toolbar -->
                      <div class="flex flex-wrap items-center gap-2 shrink-0">
                        <Input v-model="matrixDbSearch" :placeholder="isZh ? '过滤库名...' : 'Filter DBs...'" class="h-7 w-36 text-xs" />
                        <div class="flex items-center gap-1">
                          <Input v-model="matrixCustomDbInput" :placeholder="isZh ? '手动添加库名 (逗号分隔)...' : 'Add DB name...'" class="h-7 w-44 text-xs" @keydown.enter.prevent="appendMatrixCustomDb" />
                          <Button size="sm" variant="outline" class="h-7 px-2 text-xs" :disabled="!matrixCustomDbInput.trim()" @click="appendMatrixCustomDb">
                            <Plus class="h-3 w-3 mr-0.5" />
                            {{ isZh ? "添加行" : "Add" }}
                          </Button>
                        </div>
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="isMatrixDiscoveryLoading" @click="loadConnectionDatabases(matrixConnectionId, true)">
                          <RefreshCw class="h-3 w-3 mr-1" :class="{ 'animate-spin': isMatrixDiscoveryLoading }" />
                          {{ isZh ? "刷新库列表" : "Refresh DBs" }}
                        </Button>

                        <div class="ml-auto flex items-center gap-2">
                          <Badge v-if="matrixDirty" variant="secondary" class="rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 px-2 py-0.5 text-[11px]">{{ isZh ? "有未保存更改" : "Unsaved changes" }}</Badge>
                          <Button v-if="matrixDirty" size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="loading" @click="hydrateMatrixDraft">{{ isZh ? "重置" : "Reset" }}</Button>
                          <Button size="sm" class="h-7 px-3 text-xs" :disabled="loading || !matrixDirty" @click="handleSaveMatrixGrants">
                            <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1" />
                            {{ isZh ? "保存当前连接权限" : "Save Permissions" }}
                          </Button>
                        </div>
                      </div>

                      <!-- Matrix Validity Quick-Select Bar -->
                      <div class="flex flex-wrap items-center gap-1.5 rounded-md border bg-muted/20 px-2.5 py-1.5 text-xs shrink-0">
                        <span class="inline-flex items-center gap-1 text-muted-foreground font-medium mr-0.5">
                          <Clock class="h-3.5 w-3.5 text-primary shrink-0" />
                          {{ isZh ? "授权有效期：" : "Grant Validity:" }}
                        </span>
                        <button
                          v-for="opt in matrixValidityPresetOptions"
                          :key="`usr-vp-${opt.id}`"
                          type="button"
                          class="h-6 rounded px-2 text-[11px] font-medium cursor-pointer transition-colors"
                          :class="matrixDefaultPreset === opt.id ? 'bg-primary text-primary-foreground shadow-xs' : 'bg-background border text-muted-foreground hover:bg-muted hover:text-foreground'"
                          @click="selectMatrixDefaultPreset(opt.id)"
                        >
                          {{ opt.label }}
                        </button>
                        <TeamGrantDeadlinePicker
                          v-if="matrixDefaultPreset === 'custom'"
                          v-model="matrixCustomExpiresSec"
                          v-model:open="matrixCustomPickerOpen"
                          :now-unix-sec="nowUnixSec"
                          :is-zh="isZh"
                          :locale="String(locale)"
                          :trigger-text="`${formatGrantDeadlineMinute(matrixCustomExpiresSec)} · ${formatGrantRemaining(matrixCustomExpiresSec)}`"
                          @apply="onMatrixCustomExpiresApply"
                        />
                        <button v-if="activeMatrixRowCount > 0 && activeRowsDifferFromDefaultPreset" type="button" class="ml-auto text-[11px] font-medium text-primary hover:underline cursor-pointer" @click="applyDefaultPresetToAllActiveMatrixRows">
                          {{ isZh ? `应用到本连接全部已开权限 (${activeMatrixRowCount})` : `Apply to all enabled (${activeMatrixRowCount})` }}
                        </button>
                        <span v-else class="ml-auto hidden xl:inline text-[11px] text-muted-foreground">
                          {{ isZh ? "新开启行默认套用上方时效，也可在行内单独调整每个库的有效期" : "Newly toggled rows inherit this validity; override per row below" }}
                        </span>
                      </div>

                      <div v-if="matrixExpiredHistoryOnConnCount > 0" class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300 shrink-0">
                        <span>{{ isZh ? `提示：该用户在当前连接有 ${matrixExpiredHistoryOnConnCount} 条已到期的历史临时授权（已自动失效，未计入下方生效开关）。` : `${matrixExpiredHistoryOnConnCount} expired temporary grant(s) exist on this connection (inactive).` }}</span>
                        <div class="flex items-center gap-2 shrink-0">
                          <button type="button" class="font-medium underline cursor-pointer" @click="jumpToExpiredGrantsOnMatrixConn">{{ isZh ? "去查看 / 一键续期" : "View / Renew" }}</button>
                        </div>
                      </div>

                      <div v-if="databaseDiscoveryError" class="text-[11px] text-amber-600 dark:text-amber-400 shrink-0">
                        {{ isZh ? `提示：自动枚举目标连接库列表失败（${databaseDiscoveryError}），您仍可在上方手动输入库名添加授权行。` : `Auto-discovery unavailable (${databaseDiscoveryError}); add database names manually above.` }}
                      </div>

                      <!-- Matrix Table -->
                      <div class="flex-1 min-h-0 border rounded-lg overflow-auto [scrollbar-gutter:stable]">
                        <table class="w-full min-w-[880px] table-fixed text-xs">
                          <colgroup>
                            <col />
                            <col v-for="col in matrixPermColumns" :key="`usr-col-${col.key}`" class="w-[58px]" />
                            <col class="w-[122px]" />
                            <col class="w-[180px]" />
                            <col class="w-[114px]" />
                          </colgroup>
                          <thead class="sticky top-0 z-10 bg-muted/90 backdrop-blur border-b text-muted-foreground">
                            <tr>
                              <th class="px-3 py-2 text-left font-medium whitespace-nowrap">
                                <div class="truncate" :title="isZh ? `数据库 (${activeConnectionMap.get(matrixConnectionId)?.name || ''})` : 'Database'">{{ isZh ? `数据库 (${activeConnectionMap.get(matrixConnectionId)?.name || ""})` : "Database" }}</div>
                              </th>
                              <th v-for="col in matrixPermColumns" :key="col.key" class="px-1.5 py-2 text-center font-medium whitespace-nowrap">
                                <div>{{ col.label }}</div>
                                <div class="font-mono text-[10px] font-normal opacity-75">{{ col.code }}</div>
                              </th>
                              <th class="px-2 py-2 text-center font-medium whitespace-nowrap">
                                <LightTooltip :text="isZh ? '敏感字段访问等级：默认 L1 仅看动态脱敏值；临时排障可搭配右侧限时有效期授予 L2~L4 明文许可，到期秒级自动回落 L1' : 'Plaintext clearance for masked columns (L1 = masked only; L2~L4 = plaintext up to level)'">
                                  <span class="underline decoration-dotted cursor-help">{{ isZh ? "明文许可" : "Clearance" }}</span>
                                </LightTooltip>
                              </th>
                              <th class="px-2 py-2 text-center font-medium whitespace-nowrap">{{ isZh ? "有效期" : "Validity" }}</th>
                              <th class="px-3 py-2 text-right font-medium whitespace-nowrap">{{ isZh ? "快捷预设" : "Presets" }}</th>
                            </tr>
                          </thead>
                          <tbody>
                            <!-- Wildcard (*) Row -->
                            <tr class="border-b bg-muted/30">
                              <td class="px-3 py-2 align-middle">
                                <div class="flex h-6 min-w-0 items-center gap-1.5">
                                  <span class="truncate font-semibold" :title="isZh ? '* 全部数据库 (连接级通配)' : '* All Databases (Wildcard)'">{{ isZh ? "* 全部数据库 (连接级通配)" : "* All Databases (Wildcard)" }}</span>
                                  <LightTooltip v-if="inheritedTooltipForWildcard()" :text="isZh ? `用户组已继承: ${inheritedTooltipForWildcard()}` : `Inherited from group: ${inheritedTooltipForWildcard()}`">
                                    <Badge variant="outline" class="shrink-0 rounded px-1.5 py-0 text-[10px] text-muted-foreground">{{ isZh ? "含组继承" : "Group" }}</Badge>
                                  </LightTooltip>
                                  <button
                                    v-if="matrixSupportsTableRules"
                                    type="button"
                                    class="ml-auto inline-flex h-5 shrink-0 items-center gap-0.5 rounded border px-1.5 text-[10px] font-medium transition-colors cursor-pointer"
                                    :class="objectRulesForDb('*').length > 0 ? 'border-primary/40 bg-primary/10 text-primary hover:bg-primary/15' : 'border-border/70 bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground'"
                                    :title="isZh ? '跨全部库按 Schema / 表名细化白名单授权' : 'Configure wildcard-DB Schema / Table whitelist rules'"
                                    @click="toggleDbObjectRulesExpanded('*')"
                                  >
                                    <ChevronDown v-if="isDbObjectRulesExpanded('*')" class="h-2.5 w-2.5 shrink-0" />
                                    <ChevronRight v-else class="h-2.5 w-2.5 shrink-0" />
                                    <span>{{
                                      objectRulesForDb("*").length > 0 ? (isZh ? `${matrixSupportsSchemas ? "Schema/表" : "表规则"} (${objectRulesForDb("*").length})` : `Tables (${objectRulesForDb("*").length})`) : isZh ? (matrixSupportsSchemas ? "+ Schema/表" : "+ 按表") : "+ Tables"
                                    }}</span>
                                  </button>
                                  <button
                                    v-if="matrixSupportsTableRules && isDbObjectRulesExpanded('*')"
                                    type="button"
                                    class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground cursor-pointer"
                                    :title="isZh ? '新增跨库表级白名单规则' : 'Add wildcard-DB table rule'"
                                    @click="addMatrixObjectRule('*')"
                                  >
                                    <Plus class="h-2.5 w-2.5" />
                                  </button>
                                </div>
                              </td>
                              <td v-for="col in matrixPermColumns" :key="`wc-${col.key}`" class="px-1.5 py-2 text-center align-middle">
                                <div class="flex h-6 items-center justify-center">
                                  <Switch :model-value="matrixWildcardPerms[col.key]" size="sm" @update:model-value="(val) => setMatrixWildcardCell(col.key, Boolean(val))" />
                                </div>
                              </td>
                              <td class="px-2 py-2 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <Select v-if="hasAnyPerm(matrixWildcardPerms)" :model-value="matrixWildcardClearance" @update:model-value="(val) => setMatrixRowClearance('wildcard', val)">
                                    <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                      <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                      <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                      <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                    </SelectContent>
                                  </Select>
                                  <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-2 py-2 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <TeamGrantDeadlinePicker
                                    v-if="hasAnyPerm(matrixWildcardPerms)"
                                    :now-unix-sec="nowUnixSec"
                                    :is-zh="isZh"
                                    :locale="String(locale)"
                                    align="center"
                                    show-preset-bar
                                    :active-preset="rowValidityActivePreset(matrixWildcardValidity)"
                                    :current-expires-at="rowValidityCurrentExpiresAt(matrixWildcardValidity)"
                                    :model-value="rowValidityCurrentExpiresAt(matrixWildcardValidity)"
                                    @select-preset="(preset) => setMatrixRowPreset('wildcard', preset)"
                                    @extend="(secs) => extendMatrixRowValidity('wildcard', secs)"
                                    @apply="(ts) => setMatrixRowCustomTimestamp('wildcard', ts)"
                                  >
                                    <template #trigger="{ open }">
                                      <button
                                        type="button"
                                        :title="rowValidityDisplayText(matrixWildcardValidity)"
                                        class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                        :class="isRowValidityTemporary(matrixWildcardValidity) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                      >
                                        <span class="truncate">{{ rowValidityDisplayText(matrixWildcardValidity) }}</span>
                                        <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                      </button>
                                    </template>
                                  </TeamGrantDeadlinePicker>
                                  <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-3 py-2 text-right align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-end gap-1">
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset('wildcard', 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset('wildcard', 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-muted-foreground hover:text-foreground hover:underline cursor-pointer" @click="applyRowPreset('wildcard', 'clear')">{{ isZh ? "清空" : "Clear" }}</button>
                                </div>
                              </td>
                            </tr>
                            <tr v-for="objRule in matrixSupportsTableRules && isDbObjectRulesExpanded('*') ? objectRulesForDb('*') : []" :key="objRule.uid" class="border-b bg-primary/[0.03] hover:bg-primary/[0.06]">
                              <td class="px-3 py-1 align-middle">
                                <div class="flex h-6 min-w-0 items-center gap-1 pl-1">
                                  <span class="text-muted-foreground/60 select-none text-[11px] shrink-0">↳</span>
                                  <template v-if="matrixSupportsSchemas">
                                    <Input
                                      :model-value="objRule.schemaInput"
                                      class="h-6 w-[66px] shrink-0 px-1.5 font-mono text-[11px] bg-background"
                                      :placeholder="isZh ? 'Schema/*' : 'Schema/*'"
                                      :title="isZh ? 'Schema 白名单（逗号分隔多个，或填 * 代表全部 Schema）' : 'Schema whitelist (comma-separated or * for all)'"
                                      @update:model-value="(val) => updateMatrixObjectRuleSchema(objRule.uid, String(val))"
                                    />
                                    <span class="text-muted-foreground/60 font-mono text-[11px] shrink-0">.</span>
                                  </template>
                                  <Input
                                    :model-value="objRule.tablesInput"
                                    class="h-6 min-w-[64px] flex-1 px-1.5 font-mono text-[11px] bg-background"
                                    :placeholder="isZh ? '表名, tmp_* 或 *' : 'tables, tmp_* or *'"
                                    :title="isZh ? '表 / 视图白名单（逗号分隔，支持 * 与 ? 通配符，如 orders, tmp_*）' : 'Table/view whitelist (comma-separated, supports * and ? wildcards)'"
                                    @update:model-value="(val) => updateMatrixObjectRuleTables(objRule.uid, String(val))"
                                  />
                                </div>
                              </td>
                              <td v-for="col in matrixPermColumns" :key="`${objRule.uid}-${col.key}`" class="px-1.5 py-1 text-center align-middle">
                                <div class="flex h-6 items-center justify-center">
                                  <Switch :model-value="objRule.perms[col.key]" size="sm" @update:model-value="(val) => setMatrixObjectRuleCell(objRule.uid, col.key, Boolean(val))" />
                                </div>
                              </td>
                              <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <Select v-if="hasAnyPerm(objRule.perms)" :model-value="objRule.clearanceLevel" @update:model-value="(val) => setMatrixObjectRuleClearance(objRule.uid, val)">
                                    <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                      <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                      <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                      <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                    </SelectContent>
                                  </Select>
                                  <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <TeamGrantDeadlinePicker
                                    v-if="hasAnyPerm(objRule.perms)"
                                    :now-unix-sec="nowUnixSec"
                                    :is-zh="isZh"
                                    :locale="String(locale)"
                                    align="center"
                                    show-preset-bar
                                    :active-preset="rowValidityActivePreset(objRule.validity)"
                                    :current-expires-at="rowValidityCurrentExpiresAt(objRule.validity)"
                                    :model-value="rowValidityCurrentExpiresAt(objRule.validity)"
                                    @select-preset="(preset) => setMatrixObjectRulePreset(objRule.uid, preset)"
                                    @extend="(secs) => extendMatrixObjectRuleValidity(objRule.uid, secs)"
                                    @apply="(ts) => setMatrixObjectRuleCustomTimestamp(objRule.uid, ts)"
                                  >
                                    <template #trigger="{ open }">
                                      <button
                                        type="button"
                                        :title="rowValidityDisplayText(objRule.validity)"
                                        class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                        :class="isRowValidityTemporary(objRule.validity) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                      >
                                        <span class="truncate">{{ rowValidityDisplayText(objRule.validity) }}</span>
                                        <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                      </button>
                                    </template>
                                  </TeamGrantDeadlinePicker>
                                  <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-3 py-1 text-right align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-end gap-1">
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-destructive/85 hover:text-destructive hover:underline cursor-pointer" @click="removeMatrixObjectRule(objRule.uid)">{{ isZh ? "移除" : "Del" }}</button>
                                </div>
                              </td>
                            </tr>

                            <tr v-if="isMatrixDiscoveryLoading && visibleMatrixDatabases.length === 0">
                              <td colspan="9" class="px-4 py-8 text-center text-muted-foreground">
                                <Loader2 class="h-4 w-4 animate-spin inline mr-1.5" />
                                <span>{{ isZh ? "正在从目标连接读取数据库列表..." : "Discovering databases from connection..." }}</span>
                              </td>
                            </tr>
                            <tr v-else-if="visibleMatrixDatabases.length === 0">
                              <td colspan="9" class="px-4 py-8 text-center text-muted-foreground">
                                {{ isZh ? "暂无具体数据库行，可开启上方「* 全部数据库」或在输入框手动添加库名" : "No specific databases listed. Toggle Wildcard (*) above or add a database name manually." }}
                              </td>
                            </tr>

                            <template v-for="dbName in visibleMatrixDatabases" :key="dbName">
                              <tr class="border-b last:border-b-0 hover:bg-muted/30">
                                <td class="px-3 py-1.5 align-middle">
                                  <div class="flex h-6 min-w-0 items-center gap-1.5">
                                    <span class="truncate font-mono font-medium" :title="dbName">{{ dbName }}</span>
                                    <LightTooltip v-if="inheritedTooltipForDb(dbName)" :text="isZh ? `用户组继承权限: ${inheritedTooltipForDb(dbName)}` : `Group inherited: ${inheritedTooltipForDb(dbName)}`">
                                      <Badge variant="outline" class="shrink-0 rounded px-1.5 py-0 text-[10px] text-muted-foreground">{{ isZh ? "组继承" : "Group" }}</Badge>
                                    </LightTooltip>
                                    <button
                                      v-if="matrixSupportsTableRules"
                                      type="button"
                                      class="ml-auto inline-flex h-5 shrink-0 items-center gap-0.5 rounded border px-1.5 text-[10px] font-medium transition-colors cursor-pointer"
                                      :class="objectRulesForDb(dbName).length > 0 ? 'border-primary/40 bg-primary/10 text-primary hover:bg-primary/15' : 'border-border/70 bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground'"
                                      :title="isZh ? '按 Schema / 表细化白名单授权（多规则并集叠加）' : 'Configure fine-grained Schema / Table whitelist rules (union)'"
                                      @click="toggleDbObjectRulesExpanded(dbName)"
                                    >
                                      <ChevronDown v-if="isDbObjectRulesExpanded(dbName)" class="h-2.5 w-2.5 shrink-0" />
                                      <ChevronRight v-else class="h-2.5 w-2.5 shrink-0" />
                                      <span>{{
                                        objectRulesForDb(dbName).length > 0 ? (isZh ? `${matrixSupportsSchemas ? "Schema/表" : "表规则"} (${objectRulesForDb(dbName).length})` : `Tables (${objectRulesForDb(dbName).length})`) : isZh ? (matrixSupportsSchemas ? "+ Schema/表" : "+ 按表") : "+ Tables"
                                      }}</span>
                                    </button>
                                    <button
                                      v-if="matrixSupportsTableRules && isDbObjectRulesExpanded(dbName)"
                                      type="button"
                                      class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground cursor-pointer"
                                      :title="isZh ? '新增一条表级白名单规则' : 'Add another table rule'"
                                      @click="addMatrixObjectRule(dbName)"
                                    >
                                      <Plus class="h-2.5 w-2.5" />
                                    </button>
                                  </div>
                                </td>
                                <td v-for="col in matrixPermColumns" :key="`${dbName}-${col.key}`" class="px-1.5 py-1.5 text-center align-middle">
                                  <div class="flex h-6 items-center justify-center">
                                    <Switch :model-value="getMatrixDbCell(dbName, col.key)" size="sm" @update:model-value="(val) => setMatrixDbCell(dbName, col.key, Boolean(val))" />
                                  </div>
                                </td>
                                <td class="px-2 py-1.5 text-center align-middle whitespace-nowrap">
                                  <div class="flex h-6 items-center justify-center">
                                    <Select v-if="hasAnyPerm(matrixDbPerms[resolveCanonicalDbKey(dbName)])" :model-value="getMatrixDbClearance(dbName)" @update:model-value="(val) => setMatrixRowClearance(dbName, val)">
                                      <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                      <SelectContent>
                                        <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                        <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                        <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                        <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                      </SelectContent>
                                    </Select>
                                    <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                  </div>
                                </td>
                                <td class="px-2 py-1.5 text-center align-middle whitespace-nowrap">
                                  <div class="flex h-6 items-center justify-center">
                                    <TeamGrantDeadlinePicker
                                      v-if="hasAnyPerm(matrixDbPerms[resolveCanonicalDbKey(dbName)])"
                                      :now-unix-sec="nowUnixSec"
                                      :is-zh="isZh"
                                      :locale="String(locale)"
                                      align="center"
                                      show-preset-bar
                                      :active-preset="rowValidityActivePreset(getMatrixDbValidity(dbName))"
                                      :current-expires-at="rowValidityCurrentExpiresAt(getMatrixDbValidity(dbName))"
                                      :model-value="rowValidityCurrentExpiresAt(getMatrixDbValidity(dbName))"
                                      @select-preset="(preset) => setMatrixRowPreset(dbName, preset)"
                                      @extend="(secs) => extendMatrixRowValidity(dbName, secs)"
                                      @apply="(ts) => setMatrixRowCustomTimestamp(dbName, ts)"
                                    >
                                      <template #trigger="{ open }">
                                        <button
                                          type="button"
                                          :title="rowValidityDisplayText(getMatrixDbValidity(dbName))"
                                          class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                          :class="isRowValidityTemporary(getMatrixDbValidity(dbName)) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                        >
                                          <span class="truncate">{{ rowValidityDisplayText(getMatrixDbValidity(dbName)) }}</span>
                                          <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                        </button>
                                      </template>
                                    </TeamGrantDeadlinePicker>
                                    <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                  </div>
                                </td>
                                <td class="px-3 py-1.5 text-right align-middle whitespace-nowrap">
                                  <div class="flex h-6 items-center justify-end gap-1">
                                    <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset(dbName, 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                    <span class="text-muted-foreground/40">·</span>
                                    <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset(dbName, 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                    <span class="text-muted-foreground/40">·</span>
                                    <button type="button" class="text-[11px] text-muted-foreground hover:text-foreground hover:underline cursor-pointer" @click="applyRowPreset(dbName, 'clear')">{{ isZh ? "清空" : "Clear" }}</button>
                                  </div>
                                </td>
                              </tr>
                              <tr v-for="objRule in matrixSupportsTableRules && isDbObjectRulesExpanded(dbName) ? objectRulesForDb(dbName) : []" :key="objRule.uid" class="border-b last:border-b-0 bg-primary/[0.03] hover:bg-primary/[0.06]">
                                <td class="px-3 py-1 align-middle">
                                  <div class="flex h-6 min-w-0 items-center gap-1 pl-1">
                                    <span class="text-muted-foreground/60 select-none text-[11px] shrink-0">↳</span>
                                    <template v-if="matrixSupportsSchemas">
                                      <Input
                                        :model-value="objRule.schemaInput"
                                        class="h-6 w-[66px] shrink-0 px-1.5 font-mono text-[11px] bg-background"
                                        :placeholder="isZh ? 'Schema/*' : 'Schema/*'"
                                        :title="isZh ? 'Schema 白名单（逗号分隔多个，或填 * 代表全部 Schema）' : 'Schema whitelist (comma-separated or * for all)'"
                                        @update:model-value="(val) => updateMatrixObjectRuleSchema(objRule.uid, String(val))"
                                      />
                                      <span class="text-muted-foreground/60 font-mono text-[11px] shrink-0">.</span>
                                    </template>
                                    <Input
                                      :model-value="objRule.tablesInput"
                                      class="h-6 min-w-[60px] flex-1 px-1.5 font-mono text-[11px] bg-background"
                                      :placeholder="isZh ? '表名, tmp_* 或 *' : 'tables, tmp_* or *'"
                                      :title="isZh ? '表 / 视图白名单（逗号分隔，支持 * 与 ? 通配符，如 orders, tmp_*）' : 'Table/view whitelist (comma-separated, supports * and ? wildcards)'"
                                      @update:model-value="(val) => updateMatrixObjectRuleTables(objRule.uid, String(val))"
                                    />
                                    <Popover
                                      @update:open="
                                        (open) => {
                                          if (open) {
                                            objectTablePickerSearch = '';
                                            ensureDbObjectsLoaded(matrixConnectionId, dbName, objRule.schemaInput);
                                          }
                                        }
                                      "
                                    >
                                      <PopoverTrigger as-child>
                                        <button
                                          type="button"
                                          class="inline-flex h-6 w-5 shrink-0 items-center justify-center rounded border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground cursor-pointer"
                                          :title="isZh ? '从数据库勾选 Schema / 表' : 'Pick Schema / Tables from database'"
                                        >
                                          <ChevronDown class="h-3 w-3" />
                                        </button>
                                      </PopoverTrigger>
                                      <PopoverContent align="start" class="w-72 p-2.5 space-y-2 text-xs">
                                        <div class="flex items-center justify-between gap-1.5">
                                          <span class="font-semibold truncate">{{ isZh ? `选择对象 (${dbName})` : `Pick Objects (${dbName})` }}</span>
                                          <button
                                            type="button"
                                            class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                                            :disabled="isLoadingTablesForRule(objRule)"
                                            @click="ensureDbObjectsLoaded(matrixConnectionId, dbName, objRule.schemaInput, true)"
                                          >
                                            <RefreshCw class="h-3 w-3" :class="{ 'animate-spin': isLoadingTablesForRule(objRule) }" />
                                            <span>{{ isZh ? "刷新" : "Refresh" }}</span>
                                          </button>
                                        </div>

                                        <div v-if="matrixSupportsSchemas" class="space-y-1">
                                          <div class="text-[11px] text-muted-foreground">{{ isZh ? "Schema 范围（点击切换）：" : "Schema scope:" }}</div>
                                          <div class="flex flex-wrap gap-1 max-h-20 overflow-y-auto">
                                            <button
                                              v-for="sch in ['*', ...discoveredSchemasForDb(dbName)]"
                                              :key="`${objRule.uid}-sch-${sch}`"
                                              type="button"
                                              class="rounded border px-1.5 py-0.5 font-mono text-[11px] cursor-pointer transition-colors"
                                              :class="objRule.schemaInput.trim().toLowerCase() === sch.toLowerCase() ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                                              @click="updateMatrixObjectRuleSchema(objRule.uid, sch)"
                                            >
                                              {{ sch === "*" ? (isZh ? "* 全部Schema" : "* All") : sch }}
                                            </button>
                                          </div>
                                        </div>

                                        <Input v-model="objectTablePickerSearch" class="h-7 text-xs font-mono" :placeholder="isZh ? '搜索表或视图名...' : 'Filter tables / views...'" />

                                        <button
                                          type="button"
                                          class="flex w-full items-center justify-between rounded-md border px-2.5 py-1.5 text-left font-mono text-[11px] cursor-pointer transition-colors"
                                          :class="isRuleTableSelected(objRule, '*') ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                                          @click="toggleMatrixObjectRuleTableChoice(objRule, '*')"
                                        >
                                          <span>{{ isZh ? "* 全部表与视图 (整 Schema)" : "* All Tables & Views" }}</span>
                                          <Check v-if="isRuleTableSelected(objRule, '*')" class="h-3.5 w-3.5 shrink-0 text-primary" />
                                        </button>

                                        <div class="max-h-48 overflow-y-auto divide-y rounded-md border">
                                          <div v-if="isLoadingTablesForRule(objRule)" class="px-3 py-4 text-center text-muted-foreground">
                                            <Loader2 class="h-3.5 w-3.5 animate-spin inline mr-1" />
                                            <span>{{ isZh ? "正在读取表清单..." : "Loading tables..." }}</span>
                                          </div>
                                          <div v-else-if="discoveredTablesForRule(objRule).length === 0" class="px-3 py-4 text-center text-muted-foreground">
                                            {{ isZh ? "暂无枚举结果，可直接在输入框填写表名或 tmp_* 通配符" : "No tables listed; enter names or tmp_* wildcards directly" }}
                                          </div>
                                          <button
                                            v-for="tbl in discoveredTablesForRule(objRule)"
                                            :key="`${objRule.uid}-tbl-${tbl}`"
                                            type="button"
                                            class="flex w-full items-center justify-between px-2.5 py-1.5 text-left font-mono text-[11px] cursor-pointer transition-colors"
                                            :class="isRuleTableSelected(objRule, tbl) ? 'bg-primary/10 text-primary font-medium' : 'hover:bg-muted/40'"
                                            @click="toggleMatrixObjectRuleTableChoice(objRule, tbl)"
                                          >
                                            <span class="truncate">{{ tbl }}</span>
                                            <Check v-if="isRuleTableSelected(objRule, tbl)" class="h-3.5 w-3.5 shrink-0 text-primary" />
                                          </button>
                                        </div>

                                        <p class="text-[11px] text-muted-foreground leading-snug">
                                          {{ isZh ? "支持多选表名或手动输入 * 通配符（如 tmp_*），多条规则按白名单并集生效。" : "Multi-select tables or type * wildcards (e.g. tmp_*); rules combine via union." }}
                                        </p>
                                      </PopoverContent>
                                    </Popover>
                                  </div>
                                </td>
                                <td v-for="col in matrixPermColumns" :key="`${objRule.uid}-${col.key}`" class="px-1.5 py-1 text-center align-middle">
                                  <div class="flex h-6 items-center justify-center">
                                    <Switch :model-value="objRule.perms[col.key]" size="sm" @update:model-value="(val) => setMatrixObjectRuleCell(objRule.uid, col.key, Boolean(val))" />
                                  </div>
                                </td>
                                <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                                  <div class="flex h-6 items-center justify-center">
                                    <Select v-if="hasAnyPerm(objRule.perms)" :model-value="objRule.clearanceLevel" @update:model-value="(val) => setMatrixObjectRuleClearance(objRule.uid, val)">
                                      <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                      <SelectContent>
                                        <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                        <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                        <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                        <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                      </SelectContent>
                                    </Select>
                                    <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                  </div>
                                </td>
                                <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                                  <div class="flex h-6 items-center justify-center">
                                    <TeamGrantDeadlinePicker
                                      v-if="hasAnyPerm(objRule.perms)"
                                      :now-unix-sec="nowUnixSec"
                                      :is-zh="isZh"
                                      :locale="String(locale)"
                                      align="center"
                                      show-preset-bar
                                      :active-preset="rowValidityActivePreset(objRule.validity)"
                                      :current-expires-at="rowValidityCurrentExpiresAt(objRule.validity)"
                                      :model-value="rowValidityCurrentExpiresAt(objRule.validity)"
                                      @select-preset="(preset) => setMatrixObjectRulePreset(objRule.uid, preset)"
                                      @extend="(secs) => extendMatrixObjectRuleValidity(objRule.uid, secs)"
                                      @apply="(ts) => setMatrixObjectRuleCustomTimestamp(objRule.uid, ts)"
                                    >
                                      <template #trigger="{ open }">
                                        <button
                                          type="button"
                                          :title="rowValidityDisplayText(objRule.validity)"
                                          class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                          :class="isRowValidityTemporary(objRule.validity) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                        >
                                          <span class="truncate">{{ rowValidityDisplayText(objRule.validity) }}</span>
                                          <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                        </button>
                                      </template>
                                    </TeamGrantDeadlinePicker>
                                    <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                  </div>
                                </td>
                                <td class="px-3 py-1 text-right align-middle whitespace-nowrap">
                                  <div class="flex h-6 items-center justify-end gap-1">
                                    <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                    <span class="text-muted-foreground/40">·</span>
                                    <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                    <span class="text-muted-foreground/40">·</span>
                                    <button type="button" class="text-[11px] text-destructive/85 hover:text-destructive hover:underline cursor-pointer" @click="removeMatrixObjectRule(objRule.uid)">{{ isZh ? "移除" : "Del" }}</button>
                                  </div>
                                </td>
                              </tr>
                            </template>
                          </tbody>
                        </table>
                      </div>
                    </template>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <!-- TAB 3: GROUPS MASTER-DETAIL WORKBENCH + DB PERMISSION MATRIX (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'groups' && isAdmin" class="flex-1 min-h-0 flex gap-4 overflow-hidden">
            <!-- Left Group Directory -->
            <div class="w-64 shrink-0 border rounded-lg bg-muted/10 flex flex-col min-h-0 overflow-hidden">
              <div class="p-2.5 border-b flex items-center gap-1.5 shrink-0">
                <Input v-model="groupSearchQuery" :placeholder="isZh ? '搜索用户组...' : 'Search groups...'" class="h-8 text-xs flex-1 bg-background" />
                <Button size="sm" :variant="groupPanelMode === 'create' ? 'default' : 'outline'" class="h-8 px-2.5 text-xs shrink-0" @click="openCreateGroupPanel">
                  <Plus class="h-3.5 w-3.5 mr-1" />
                  {{ isZh ? "新建" : "New" }}
                </Button>
              </div>
              <div class="flex-1 overflow-y-auto p-2 space-y-1">
                <div v-if="filteredGroups.length === 0" class="py-8 text-center text-xs text-muted-foreground">{{ isZh ? "暂无用户组" : "No user groups" }}</div>
                <button
                  v-for="grp in filteredGroups"
                  :key="grp.id"
                  type="button"
                  class="w-full rounded-md border px-2.5 py-2 text-left transition-colors cursor-pointer"
                  :class="groupPanelMode === 'detail' && selectedGroupId === grp.id ? 'dbx-choice-selected shadow-xs' : 'border-transparent hover:bg-muted/60'"
                  @click="selectGroupInDirectory(grp)"
                >
                  <div class="flex items-center justify-between gap-2">
                    <span class="truncate text-xs font-semibold text-foreground">{{ grp.name }}</span>
                    <div class="flex items-center gap-1 shrink-0">
                      <Badge v-if="shortMcpBadge(grp.mcpMode)" variant="secondary" class="rounded px-1.5 py-0 text-[10px]" :class="mcpBadgeClass(grp.mcpMode)">{{ shortMcpBadge(grp.mcpMode) }}</Badge>
                      <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px]">{{ grp.memberUserIds.length }}</Badge>
                    </div>
                  </div>
                  <div class="mt-1 truncate text-[11px] text-muted-foreground">{{ groupDirectorySubtitle(grp) }}</div>
                </button>
              </div>
            </div>

            <!-- Right Group Detail / Create Workbench -->
            <div class="flex-1 min-w-0 border rounded-lg bg-background flex flex-col min-h-0 overflow-hidden">
              <div v-if="groupPanelMode === 'create' || !selectedGroup" class="flex-1 overflow-auto p-5">
                <div class="max-w-lg space-y-4">
                  <div class="flex items-center justify-between border-b pb-3">
                    <div class="flex items-center gap-2 text-sm font-semibold">
                      <Users class="h-4 w-4 text-primary" />
                      <span>{{ isZh ? "新建用户组" : "Create User Group" }}</span>
                    </div>
                    <Button v-if="selectedGroup" size="sm" variant="ghost" class="h-7 text-xs" @click="groupPanelMode = 'detail'">{{ isZh ? "返回分组详情" : "Back" }}</Button>
                  </div>

                  <div class="space-y-1.5">
                    <Label class="text-xs text-muted-foreground">{{ isZh ? "分组名称" : "Group Name" }}</Label>
                    <Input v-model="newGroupName" :placeholder="isZh ? '如 数据分析组 / 后端研发组' : 'e.g. Data Analysts'" class="h-8 text-xs" />
                  </div>
                  <div class="space-y-1.5">
                    <Label class="text-xs text-muted-foreground">{{ isZh ? "备注说明" : "Description" }}</Label>
                    <Input v-model="newGroupDescription" :placeholder="isZh ? '分组职责说明（可选）' : 'Group description'" class="h-8 text-xs" />
                  </div>
                  <div class="space-y-1.5">
                    <Label class="text-xs text-muted-foreground">{{ isZh ? "组 MCP 权限（组内成员自动继承，数据库范围跟随成员有效库权限）" : "Group MCP Permission (inherited by group members)" }}</Label>
                    <Select :model-value="newGroupMcpMode" @update:model-value="(val) => (newGroupMcpMode = String(val) as TeamMcpMode)">
                      <SelectTrigger :class="`h-8 w-full ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="disabled" class="text-xs">{{ isZh ? "未授权 (不通过本组赋予 MCP 权限)" : "Disabled" }}</SelectItem>
                        <SelectItem value="read_only" class="text-xs">{{ isZh ? "仅只读 (组内成员可使用 MCP 查询已授权库)" : "Read-only" }}</SelectItem>
                        <SelectItem value="inherit" class="text-xs">{{ isZh ? "跟随用户权限 (组内成员 MCP 权限与各自有效库权限一致)" : "Follow User Perms" }}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div class="space-y-1.5">
                    <Label class="text-xs text-muted-foreground">{{ isZh ? "初始包含成员" : "Initial Members" }}</Label>
                    <div class="max-h-48 overflow-auto rounded-md border bg-muted/10 p-2 flex flex-wrap gap-1.5">
                      <button
                        v-for="u in users"
                        :key="u.id"
                        type="button"
                        role="checkbox"
                        :aria-checked="newGroupMemberIds.includes(u.id)"
                        class="inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs cursor-pointer transition-colors"
                        :class="newGroupMemberIds.includes(u.id) ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                        @click="newGroupMemberIds = toggleArrayItem(newGroupMemberIds, u.id)"
                      >
                        <Check v-if="newGroupMemberIds.includes(u.id)" class="h-3 w-3 shrink-0" />
                        <span>{{ u.displayName || u.username }} (@{{ u.username }})</span>
                      </button>
                    </div>
                  </div>
                  <Button class="h-8 px-4 text-xs" :disabled="loading || !newGroupName.trim()" @click="handleCreateGroup">
                    <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1.5" />
                    {{ isZh ? "创建分组并配置库权限" : "Create Group & Configure Permissions" }}
                  </Button>
                </div>
              </div>

              <div v-else class="flex-1 min-h-0 flex flex-col overflow-hidden">
                <!-- Group Header -->
                <div class="border-b p-3.5 space-y-2.5 shrink-0 bg-muted/5">
                  <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="flex flex-wrap items-center gap-2 flex-1 min-w-0">
                      <Input v-model="editGroupName" class="h-7 w-40 text-xs font-semibold bg-background" :placeholder="isZh ? '分组名称' : 'Group name'" />
                      <Input v-model="editGroupDescription" class="h-7 w-52 text-xs bg-background" :placeholder="isZh ? '备注说明...' : 'Description...'" />
                      <div class="inline-flex items-center gap-1.5 text-xs">
                        <span class="text-muted-foreground">{{ isZh ? "组 MCP：" : "Group MCP:" }}</span>
                        <Select :model-value="editGroupMcpMode" :disabled="loading" @update:model-value="(val) => handleChangeSelectedGroupMcpMode(String(val))">
                          <SelectTrigger size="sm" :class="`h-7 w-40 bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="disabled" class="text-xs">{{ isZh ? "未授权 (关闭)" : "Disabled" }}</SelectItem>
                            <SelectItem value="read_only" class="text-xs">{{ isZh ? "仅只读 (Read-only)" : "Read-only" }}</SelectItem>
                            <SelectItem value="inherit" class="text-xs">{{ isZh ? "跟随用户权限" : "Follow User Perms" }}</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs" :disabled="loading || !editGroupName.trim()" @click="handleUpdateSelectedGroup">{{ isZh ? "保存基本信息" : "Save Info" }}</Button>
                    </div>
                    <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs text-destructive hover:text-destructive" :disabled="loading" @click="requestDeleteGroup(selectedGroup)">
                      <Trash2 class="h-3.5 w-3.5 mr-1" />
                      {{ isZh ? "删除分组" : "Delete Group" }}
                    </Button>
                  </div>

                  <div class="flex items-center gap-1.5">
                    <button type="button" class="rounded-md border px-3 py-1 text-xs font-medium cursor-pointer transition-colors" :class="groupSubView === 'matrix' ? 'dbx-choice-selected' : 'bg-background text-muted-foreground hover:bg-muted/50'" @click="switchGroupSubView('matrix')">
                      <Database class="h-3.5 w-3.5 inline mr-1" />
                      {{ isZh ? "组数据库权限矩阵" : "Group DB Permission Matrix" }}
                    </button>
                    <button type="button" class="rounded-md border px-3 py-1 text-xs font-medium cursor-pointer transition-colors" :class="groupSubView === 'members' ? 'dbx-choice-selected' : 'bg-background text-muted-foreground hover:bg-muted/50'" @click="switchGroupSubView('members')">
                      <Users class="h-3.5 w-3.5 inline mr-1" />
                      {{ isZh ? `包含成员 (${editGroupMemberIds.length})` : `Members (${editGroupMemberIds.length})` }}
                    </button>
                  </div>
                </div>

                <!-- Group Subview 1: Members Picker -->
                <div v-if="groupSubView === 'members'" class="flex-1 overflow-auto p-4 space-y-3">
                  <div class="flex items-center justify-between">
                    <span class="text-xs text-muted-foreground">{{ isZh ? "点击勾选属于该用户组的成员（组内成员自动叠加继承该组的全部数据库授权）：" : "Select members belonging to this group:" }}</span>
                    <Button size="sm" class="h-7 px-3 text-xs" :disabled="loading" @click="handleUpdateSelectedGroup">{{ isZh ? "保存成员变更" : "Save Members" }}</Button>
                  </div>
                  <div class="grid grid-cols-2 xl:grid-cols-3 gap-2">
                    <button
                      v-for="u in users"
                      :key="u.id"
                      type="button"
                      role="checkbox"
                      :aria-checked="editGroupMemberIds.includes(u.id)"
                      class="flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-left text-xs cursor-pointer transition-colors"
                      :class="editGroupMemberIds.includes(u.id) ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/40'"
                      @click="editGroupMemberIds = toggleArrayItem(editGroupMemberIds, u.id)"
                    >
                      <span class="truncate"
                        >{{ u.displayName || u.username }} <span class="font-mono text-muted-foreground">(@{{ u.username }})</span></span
                      >
                      <Check v-if="editGroupMemberIds.includes(u.id)" class="h-3.5 w-3.5 shrink-0" />
                    </button>
                  </div>
                </div>

                <!-- Group Subview 2: Shared Database x 5-Action Matrix -->
                <div v-else class="flex-1 min-h-0 flex flex-col p-3.5 gap-2.5 overflow-hidden">
                  <div v-if="connections.length === 0" class="flex-1 flex items-center justify-center text-xs text-muted-foreground">
                    {{ isZh ? "当前尚未创建任何数据库连接。" : "No database connections configured yet." }}
                  </div>
                  <template v-else>
                    <div class="flex items-center gap-1.5 overflow-x-auto pb-1 shrink-0">
                      <button
                        v-for="conn in connections"
                        :key="conn.id"
                        type="button"
                        class="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs whitespace-nowrap cursor-pointer transition-colors shrink-0"
                        :class="matrixConnectionId === conn.id ? 'dbx-choice-selected font-semibold shadow-xs' : 'bg-muted/15 text-muted-foreground hover:bg-muted/50 hover:text-foreground'"
                        @click="selectMatrixConnection(conn.id)"
                      >
                        <DatabaseIcon :dbType="conn.dbType" class="h-3.5 w-3.5 shrink-0" />
                        <span>{{ conn.name }}</span>
                        <Badge v-if="connectionGrantBadgeForSubject('group', selectedGroup.id, conn.id)" variant="secondary" class="rounded px-1.5 py-0 text-[10px]">
                          {{ connectionGrantBadgeForSubject("group", selectedGroup.id, conn.id) }}
                        </Badge>
                      </button>
                    </div>

                    <div class="flex flex-wrap items-center gap-2 shrink-0">
                      <Input v-model="matrixDbSearch" :placeholder="isZh ? '过滤库名...' : 'Filter DBs...'" class="h-7 w-36 text-xs" />
                      <div class="flex items-center gap-1">
                        <Input v-model="matrixCustomDbInput" :placeholder="isZh ? '手动添加库名 (逗号分隔)...' : 'Add DB name...'" class="h-7 w-44 text-xs" @keydown.enter.prevent="appendMatrixCustomDb" />
                        <Button size="sm" variant="outline" class="h-7 px-2 text-xs" :disabled="!matrixCustomDbInput.trim()" @click="appendMatrixCustomDb">
                          <Plus class="h-3 w-3 mr-0.5" />
                          {{ isZh ? "添加行" : "Add" }}
                        </Button>
                      </div>
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="isMatrixDiscoveryLoading" @click="loadConnectionDatabases(matrixConnectionId, true)">
                        <RefreshCw class="h-3 w-3 mr-1" :class="{ 'animate-spin': isMatrixDiscoveryLoading }" />
                        {{ isZh ? "刷新库列表" : "Refresh DBs" }}
                      </Button>

                      <div class="ml-auto flex items-center gap-2">
                        <Badge v-if="matrixDirty" variant="secondary" class="rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 px-2 py-0.5 text-[11px]">{{ isZh ? "有未保存更改" : "Unsaved changes" }}</Badge>
                        <Button v-if="matrixDirty" size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="loading" @click="hydrateMatrixDraft">{{ isZh ? "重置" : "Reset" }}</Button>
                        <Button size="sm" class="h-7 px-3 text-xs" :disabled="loading || !matrixDirty" @click="handleSaveMatrixGrants">
                          <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1" />
                          {{ isZh ? "保存当前连接权限" : "Save Permissions" }}
                        </Button>
                      </div>
                    </div>

                    <!-- Group Matrix Validity Quick-Select Bar -->
                    <div class="flex flex-wrap items-center gap-1.5 rounded-md border bg-muted/20 px-2.5 py-1.5 text-xs shrink-0">
                      <span class="inline-flex items-center gap-1 text-muted-foreground font-medium mr-0.5">
                        <Clock class="h-3.5 w-3.5 text-primary shrink-0" />
                        {{ isZh ? "授权有效期：" : "Grant Validity:" }}
                      </span>
                      <button
                        v-for="opt in matrixValidityPresetOptions"
                        :key="`grp-vp-${opt.id}`"
                        type="button"
                        class="h-6 rounded px-2 text-[11px] font-medium cursor-pointer transition-colors"
                        :class="matrixDefaultPreset === opt.id ? 'bg-primary text-primary-foreground shadow-xs' : 'bg-background border text-muted-foreground hover:bg-muted hover:text-foreground'"
                        @click="selectMatrixDefaultPreset(opt.id)"
                      >
                        {{ opt.label }}
                      </button>
                      <TeamGrantDeadlinePicker
                        v-if="matrixDefaultPreset === 'custom'"
                        v-model="matrixCustomExpiresSec"
                        v-model:open="matrixCustomPickerOpen"
                        :now-unix-sec="nowUnixSec"
                        :is-zh="isZh"
                        :locale="String(locale)"
                        :trigger-text="`${formatGrantDeadlineMinute(matrixCustomExpiresSec)} · ${formatGrantRemaining(matrixCustomExpiresSec)}`"
                        @apply="onMatrixCustomExpiresApply"
                      />
                      <button v-if="activeMatrixRowCount > 0 && activeRowsDifferFromDefaultPreset" type="button" class="ml-auto text-[11px] font-medium text-primary hover:underline cursor-pointer" @click="applyDefaultPresetToAllActiveMatrixRows">
                        {{ isZh ? `应用到本连接全部已开权限 (${activeMatrixRowCount})` : `Apply to all enabled (${activeMatrixRowCount})` }}
                      </button>
                      <span v-else class="ml-auto hidden xl:inline text-[11px] text-muted-foreground">
                        {{ isZh ? "新开启行默认套用上方时效，也可在行内单独调整每个库的有效期" : "Newly toggled rows inherit this validity; override per row below" }}
                      </span>
                    </div>

                    <div v-if="matrixExpiredHistoryOnConnCount > 0" class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300 shrink-0">
                      <span>{{ isZh ? `提示：该用户组在当前连接有 ${matrixExpiredHistoryOnConnCount} 条已到期的历史临时授权（已自动失效，未计入下方生效开关）。` : `${matrixExpiredHistoryOnConnCount} expired temporary grant(s) exist on this connection (inactive).` }}</span>
                      <button type="button" class="font-medium underline cursor-pointer shrink-0" @click="jumpToExpiredGrantsOnMatrixConn">{{ isZh ? "去查看 / 一键续期" : "View / Renew" }}</button>
                    </div>

                    <div v-if="databaseDiscoveryError" class="text-[11px] text-amber-600 dark:text-amber-400 shrink-0">
                      {{ isZh ? `提示：自动枚举目标连接库列表失败（${databaseDiscoveryError}），您仍可在上方手动输入库名添加授权行。` : `Auto-discovery unavailable (${databaseDiscoveryError}); add database names manually above.` }}
                    </div>

                    <div class="flex-1 min-h-0 border rounded-lg overflow-auto [scrollbar-gutter:stable]">
                      <table class="w-full min-w-[880px] table-fixed text-xs">
                        <colgroup>
                          <col />
                          <col v-for="col in matrixPermColumns" :key="`grp-col-${col.key}`" class="w-[58px]" />
                          <col class="w-[122px]" />
                          <col class="w-[180px]" />
                          <col class="w-[114px]" />
                        </colgroup>
                        <thead class="sticky top-0 z-10 bg-muted/90 backdrop-blur border-b text-muted-foreground">
                          <tr>
                            <th class="px-3 py-2 text-left font-medium whitespace-nowrap">
                              <div class="truncate" :title="isZh ? `数据库 (${activeConnectionMap.get(matrixConnectionId)?.name || ''})` : 'Database'">{{ isZh ? `数据库 (${activeConnectionMap.get(matrixConnectionId)?.name || ""})` : "Database" }}</div>
                            </th>
                            <th v-for="col in matrixPermColumns" :key="col.key" class="px-1.5 py-2 text-center font-medium whitespace-nowrap">
                              <div>{{ col.label }}</div>
                              <div class="font-mono text-[10px] font-normal opacity-75">{{ col.code }}</div>
                            </th>
                            <th class="px-2 py-2 text-center font-medium whitespace-nowrap">
                              <LightTooltip :text="isZh ? '敏感字段访问等级：默认 L1 仅看动态脱敏值；临时排障可搭配右侧限时有效期授予 L2~L4 明文许可，到期秒级自动回落 L1' : 'Plaintext clearance for masked columns (L1 = masked only; L2~L4 = plaintext up to level)'">
                                <span class="underline decoration-dotted cursor-help">{{ isZh ? "明文许可" : "Clearance" }}</span>
                              </LightTooltip>
                            </th>
                            <th class="px-2 py-2 text-center font-medium whitespace-nowrap">{{ isZh ? "有效期" : "Validity" }}</th>
                            <th class="px-3 py-2 text-right font-medium whitespace-nowrap">{{ isZh ? "快捷预设" : "Presets" }}</th>
                          </tr>
                        </thead>
                        <tbody>
                          <tr class="border-b bg-muted/30">
                            <td class="px-3 py-2 align-middle">
                              <div class="flex h-6 min-w-0 items-center gap-1.5">
                                <span class="truncate font-semibold" :title="isZh ? '* 全部数据库 (连接级通配)' : '* All Databases (Wildcard)'">{{ isZh ? "* 全部数据库 (连接级通配)" : "* All Databases (Wildcard)" }}</span>
                                <button
                                  v-if="matrixSupportsTableRules"
                                  type="button"
                                  class="ml-auto inline-flex h-5 shrink-0 items-center gap-0.5 rounded border px-1.5 text-[10px] font-medium transition-colors cursor-pointer"
                                  :class="objectRulesForDb('*').length > 0 ? 'border-primary/40 bg-primary/10 text-primary hover:bg-primary/15' : 'border-border/70 bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground'"
                                  :title="isZh ? '跨全部库按 Schema / 表名细化白名单授权' : 'Configure wildcard-DB Schema / Table whitelist rules'"
                                  @click="toggleDbObjectRulesExpanded('*')"
                                >
                                  <ChevronDown v-if="isDbObjectRulesExpanded('*')" class="h-2.5 w-2.5 shrink-0" />
                                  <ChevronRight v-else class="h-2.5 w-2.5 shrink-0" />
                                  <span>{{ objectRulesForDb("*").length > 0 ? (isZh ? `${matrixSupportsSchemas ? "Schema/表" : "表规则"} (${objectRulesForDb("*").length})` : `Tables (${objectRulesForDb("*").length})`) : isZh ? (matrixSupportsSchemas ? "+ Schema/表" : "+ 按表") : "+ Tables" }}</span>
                                </button>
                                <button
                                  v-if="matrixSupportsTableRules && isDbObjectRulesExpanded('*')"
                                  type="button"
                                  class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground cursor-pointer"
                                  :title="isZh ? '新增跨库表级白名单规则' : 'Add wildcard-DB table rule'"
                                  @click="addMatrixObjectRule('*')"
                                >
                                  <Plus class="h-2.5 w-2.5" />
                                </button>
                              </div>
                            </td>
                            <td v-for="col in matrixPermColumns" :key="`gwc-${col.key}`" class="px-1.5 py-2 text-center align-middle">
                              <div class="flex h-6 items-center justify-center">
                                <Switch :model-value="matrixWildcardPerms[col.key]" size="sm" @update:model-value="(val) => setMatrixWildcardCell(col.key, Boolean(val))" />
                              </div>
                            </td>
                            <td class="px-2 py-2 text-center align-middle whitespace-nowrap">
                              <div class="flex h-6 items-center justify-center">
                                <Select v-if="hasAnyPerm(matrixWildcardPerms)" :model-value="matrixWildcardClearance" @update:model-value="(val) => setMatrixRowClearance('wildcard', val)">
                                  <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                  <SelectContent>
                                    <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                    <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                    <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                    <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                  </SelectContent>
                                </Select>
                                <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                              </div>
                            </td>
                            <td class="px-2 py-2 text-center align-middle whitespace-nowrap">
                              <div class="flex h-6 items-center justify-center">
                                <TeamGrantDeadlinePicker
                                  v-if="hasAnyPerm(matrixWildcardPerms)"
                                  :now-unix-sec="nowUnixSec"
                                  :is-zh="isZh"
                                  :locale="String(locale)"
                                  align="center"
                                  show-preset-bar
                                  :active-preset="rowValidityActivePreset(matrixWildcardValidity)"
                                  :current-expires-at="rowValidityCurrentExpiresAt(matrixWildcardValidity)"
                                  :model-value="rowValidityCurrentExpiresAt(matrixWildcardValidity)"
                                  @select-preset="(preset) => setMatrixRowPreset('wildcard', preset)"
                                  @extend="(secs) => extendMatrixRowValidity('wildcard', secs)"
                                  @apply="(ts) => setMatrixRowCustomTimestamp('wildcard', ts)"
                                >
                                  <template #trigger="{ open }">
                                    <button
                                      type="button"
                                      :title="rowValidityDisplayText(matrixWildcardValidity)"
                                      class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                      :class="isRowValidityTemporary(matrixWildcardValidity) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                    >
                                      <span class="truncate">{{ rowValidityDisplayText(matrixWildcardValidity) }}</span>
                                      <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                    </button>
                                  </template>
                                </TeamGrantDeadlinePicker>
                                <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                              </div>
                            </td>
                            <td class="px-3 py-2 text-right align-middle whitespace-nowrap">
                              <div class="flex h-6 items-center justify-end gap-1">
                                <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset('wildcard', 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                <span class="text-muted-foreground/40">·</span>
                                <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset('wildcard', 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                <span class="text-muted-foreground/40">·</span>
                                <button type="button" class="text-[11px] text-muted-foreground hover:text-foreground hover:underline cursor-pointer" @click="applyRowPreset('wildcard', 'clear')">{{ isZh ? "清空" : "Clear" }}</button>
                              </div>
                            </td>
                          </tr>
                          <tr v-for="objRule in matrixSupportsTableRules && isDbObjectRulesExpanded('*') ? objectRulesForDb('*') : []" :key="`grp-${objRule.uid}`" class="border-b bg-primary/[0.03] hover:bg-primary/[0.06]">
                            <td class="px-3 py-1 align-middle">
                              <div class="flex h-6 min-w-0 items-center gap-1 pl-1">
                                <span class="text-muted-foreground/60 select-none text-[11px] shrink-0">↳</span>
                                <template v-if="matrixSupportsSchemas">
                                  <Input
                                    :model-value="objRule.schemaInput"
                                    class="h-6 w-[66px] shrink-0 px-1.5 font-mono text-[11px] bg-background"
                                    :placeholder="isZh ? 'Schema/*' : 'Schema/*'"
                                    :title="isZh ? 'Schema 白名单（逗号分隔多个，或填 * 代表全部 Schema）' : 'Schema whitelist (comma-separated or * for all)'"
                                    @update:model-value="(val) => updateMatrixObjectRuleSchema(objRule.uid, String(val))"
                                  />
                                  <span class="text-muted-foreground/60 font-mono text-[11px] shrink-0">.</span>
                                </template>
                                <Input
                                  :model-value="objRule.tablesInput"
                                  class="h-6 min-w-[64px] flex-1 px-1.5 font-mono text-[11px] bg-background"
                                  :placeholder="isZh ? '表名, tmp_* 或 *' : 'tables, tmp_* or *'"
                                  :title="isZh ? '表 / 视图白名单（逗号分隔，支持 * 与 ? 通配符，如 orders, tmp_*）' : 'Table/view whitelist (comma-separated, supports * and ? wildcards)'"
                                  @update:model-value="(val) => updateMatrixObjectRuleTables(objRule.uid, String(val))"
                                />
                              </div>
                            </td>
                            <td v-for="col in matrixPermColumns" :key="`grp-${objRule.uid}-${col.key}`" class="px-1.5 py-1 text-center align-middle">
                              <div class="flex h-6 items-center justify-center">
                                <Switch :model-value="objRule.perms[col.key]" size="sm" @update:model-value="(val) => setMatrixObjectRuleCell(objRule.uid, col.key, Boolean(val))" />
                              </div>
                            </td>
                            <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                              <div class="flex h-6 items-center justify-center">
                                <Select v-if="hasAnyPerm(objRule.perms)" :model-value="objRule.clearanceLevel" @update:model-value="(val) => setMatrixObjectRuleClearance(objRule.uid, val)">
                                  <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                  <SelectContent>
                                    <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                    <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                    <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                    <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                  </SelectContent>
                                </Select>
                                <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                              </div>
                            </td>
                            <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                              <div class="flex h-6 items-center justify-center">
                                <TeamGrantDeadlinePicker
                                  v-if="hasAnyPerm(objRule.perms)"
                                  :now-unix-sec="nowUnixSec"
                                  :is-zh="isZh"
                                  :locale="String(locale)"
                                  align="center"
                                  show-preset-bar
                                  :active-preset="rowValidityActivePreset(objRule.validity)"
                                  :current-expires-at="rowValidityCurrentExpiresAt(objRule.validity)"
                                  :model-value="rowValidityCurrentExpiresAt(objRule.validity)"
                                  @select-preset="(preset) => setMatrixObjectRulePreset(objRule.uid, preset)"
                                  @extend="(secs) => extendMatrixObjectRuleValidity(objRule.uid, secs)"
                                  @apply="(ts) => setMatrixObjectRuleCustomTimestamp(objRule.uid, ts)"
                                >
                                  <template #trigger="{ open }">
                                    <button
                                      type="button"
                                      :title="rowValidityDisplayText(objRule.validity)"
                                      class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                      :class="isRowValidityTemporary(objRule.validity) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                    >
                                      <span class="truncate">{{ rowValidityDisplayText(objRule.validity) }}</span>
                                      <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                    </button>
                                  </template>
                                </TeamGrantDeadlinePicker>
                                <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                              </div>
                            </td>
                            <td class="px-3 py-1 text-right align-middle whitespace-nowrap">
                              <div class="flex h-6 items-center justify-end gap-1">
                                <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                <span class="text-muted-foreground/40">·</span>
                                <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                <span class="text-muted-foreground/40">·</span>
                                <button type="button" class="text-[11px] text-destructive/85 hover:text-destructive hover:underline cursor-pointer" @click="removeMatrixObjectRule(objRule.uid)">{{ isZh ? "移除" : "Del" }}</button>
                              </div>
                            </td>
                          </tr>

                          <tr v-if="isMatrixDiscoveryLoading && visibleMatrixDatabases.length === 0">
                            <td colspan="9" class="px-4 py-8 text-center text-muted-foreground">
                              <Loader2 class="h-4 w-4 animate-spin inline mr-1.5" />
                              <span>{{ isZh ? "正在从目标连接读取数据库列表..." : "Discovering databases from connection..." }}</span>
                            </td>
                          </tr>
                          <tr v-else-if="visibleMatrixDatabases.length === 0">
                            <td colspan="9" class="px-4 py-8 text-center text-muted-foreground">
                              {{ isZh ? "暂无具体数据库行，可开启上方「* 全部数据库」或在输入框手动添加库名" : "No specific databases listed." }}
                            </td>
                          </tr>

                          <template v-for="dbName in visibleMatrixDatabases" :key="`grp-${dbName}`">
                            <tr class="border-b last:border-b-0 hover:bg-muted/30">
                              <td class="px-3 py-1.5 align-middle">
                                <div class="flex h-6 min-w-0 items-center gap-1.5">
                                  <span class="truncate font-mono font-medium" :title="dbName">{{ dbName }}</span>
                                  <button
                                    v-if="matrixSupportsTableRules"
                                    type="button"
                                    class="ml-auto inline-flex h-5 shrink-0 items-center gap-0.5 rounded border px-1.5 text-[10px] font-medium transition-colors cursor-pointer"
                                    :class="objectRulesForDb(dbName).length > 0 ? 'border-primary/40 bg-primary/10 text-primary hover:bg-primary/15' : 'border-border/70 bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground'"
                                    :title="isZh ? '按 Schema / 表细化白名单授权（多规则并集叠加）' : 'Configure fine-grained Schema / Table whitelist rules (union)'"
                                    @click="toggleDbObjectRulesExpanded(dbName)"
                                  >
                                    <ChevronDown v-if="isDbObjectRulesExpanded(dbName)" class="h-2.5 w-2.5 shrink-0" />
                                    <ChevronRight v-else class="h-2.5 w-2.5 shrink-0" />
                                    <span>{{
                                      objectRulesForDb(dbName).length > 0 ? (isZh ? `${matrixSupportsSchemas ? "Schema/表" : "表规则"} (${objectRulesForDb(dbName).length})` : `Tables (${objectRulesForDb(dbName).length})`) : isZh ? (matrixSupportsSchemas ? "+ Schema/表" : "+ 按表") : "+ Tables"
                                    }}</span>
                                  </button>
                                  <button
                                    v-if="matrixSupportsTableRules && isDbObjectRulesExpanded(dbName)"
                                    type="button"
                                    class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground cursor-pointer"
                                    :title="isZh ? '新增一条表级白名单规则' : 'Add another table rule'"
                                    @click="addMatrixObjectRule(dbName)"
                                  >
                                    <Plus class="h-2.5 w-2.5" />
                                  </button>
                                </div>
                              </td>
                              <td v-for="col in matrixPermColumns" :key="`grp-${dbName}-${col.key}`" class="px-1.5 py-1.5 text-center align-middle">
                                <div class="flex h-6 items-center justify-center">
                                  <Switch :model-value="getMatrixDbCell(dbName, col.key)" size="sm" @update:model-value="(val) => setMatrixDbCell(dbName, col.key, Boolean(val))" />
                                </div>
                              </td>
                              <td class="px-2 py-1.5 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <Select v-if="hasAnyPerm(matrixDbPerms[resolveCanonicalDbKey(dbName)])" :model-value="getMatrixDbClearance(dbName)" @update:model-value="(val) => setMatrixRowClearance(dbName, val)">
                                    <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                      <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                      <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                      <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                    </SelectContent>
                                  </Select>
                                  <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-2 py-1.5 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <TeamGrantDeadlinePicker
                                    v-if="hasAnyPerm(matrixDbPerms[resolveCanonicalDbKey(dbName)])"
                                    :now-unix-sec="nowUnixSec"
                                    :is-zh="isZh"
                                    :locale="String(locale)"
                                    align="center"
                                    show-preset-bar
                                    :active-preset="rowValidityActivePreset(getMatrixDbValidity(dbName))"
                                    :current-expires-at="rowValidityCurrentExpiresAt(getMatrixDbValidity(dbName))"
                                    :model-value="rowValidityCurrentExpiresAt(getMatrixDbValidity(dbName))"
                                    @select-preset="(preset) => setMatrixRowPreset(dbName, preset)"
                                    @extend="(secs) => extendMatrixRowValidity(dbName, secs)"
                                    @apply="(ts) => setMatrixRowCustomTimestamp(dbName, ts)"
                                  >
                                    <template #trigger="{ open }">
                                      <button
                                        type="button"
                                        :title="rowValidityDisplayText(getMatrixDbValidity(dbName))"
                                        class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                        :class="isRowValidityTemporary(getMatrixDbValidity(dbName)) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                      >
                                        <span class="truncate">{{ rowValidityDisplayText(getMatrixDbValidity(dbName)) }}</span>
                                        <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                      </button>
                                    </template>
                                  </TeamGrantDeadlinePicker>
                                  <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-3 py-1.5 text-right align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-end gap-1">
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset(dbName, 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyRowPreset(dbName, 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-muted-foreground hover:text-foreground hover:underline cursor-pointer" @click="applyRowPreset(dbName, 'clear')">{{ isZh ? "清空" : "Clear" }}</button>
                                </div>
                              </td>
                            </tr>
                            <tr v-for="objRule in matrixSupportsTableRules && isDbObjectRulesExpanded(dbName) ? objectRulesForDb(dbName) : []" :key="`grp-${objRule.uid}`" class="border-b last:border-b-0 bg-primary/[0.03] hover:bg-primary/[0.06]">
                              <td class="px-3 py-1 align-middle">
                                <div class="flex h-6 min-w-0 items-center gap-1 pl-1">
                                  <span class="text-muted-foreground/60 select-none text-[11px] shrink-0">↳</span>
                                  <template v-if="matrixSupportsSchemas">
                                    <Input
                                      :model-value="objRule.schemaInput"
                                      class="h-6 w-[66px] shrink-0 px-1.5 font-mono text-[11px] bg-background"
                                      :placeholder="isZh ? 'Schema/*' : 'Schema/*'"
                                      :title="isZh ? 'Schema 白名单（逗号分隔多个，或填 * 代表全部 Schema）' : 'Schema whitelist (comma-separated or * for all)'"
                                      @update:model-value="(val) => updateMatrixObjectRuleSchema(objRule.uid, String(val))"
                                    />
                                    <span class="text-muted-foreground/60 font-mono text-[11px] shrink-0">.</span>
                                  </template>
                                  <Input
                                    :model-value="objRule.tablesInput"
                                    class="h-6 min-w-[60px] flex-1 px-1.5 font-mono text-[11px] bg-background"
                                    :placeholder="isZh ? '表名, tmp_* 或 *' : 'tables, tmp_* or *'"
                                    :title="isZh ? '表 / 视图白名单（逗号分隔，支持 * 与 ? 通配符，如 orders, tmp_*）' : 'Table/view whitelist (comma-separated, supports * and ? wildcards)'"
                                    @update:model-value="(val) => updateMatrixObjectRuleTables(objRule.uid, String(val))"
                                  />
                                  <Popover
                                    @update:open="
                                      (open) => {
                                        if (open) {
                                          objectTablePickerSearch = '';
                                          ensureDbObjectsLoaded(matrixConnectionId, dbName, objRule.schemaInput);
                                        }
                                      }
                                    "
                                  >
                                    <PopoverTrigger as-child>
                                      <button
                                        type="button"
                                        class="inline-flex h-6 w-5 shrink-0 items-center justify-center rounded border bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground cursor-pointer"
                                        :title="isZh ? '从数据库勾选 Schema / 表' : 'Pick Schema / Tables from database'"
                                      >
                                        <ChevronDown class="h-3 w-3" />
                                      </button>
                                    </PopoverTrigger>
                                    <PopoverContent align="start" class="w-72 p-2.5 space-y-2 text-xs">
                                      <div class="flex items-center justify-between gap-1.5">
                                        <span class="font-semibold truncate">{{ isZh ? `选择对象 (${dbName})` : `Pick Objects (${dbName})` }}</span>
                                        <button
                                          type="button"
                                          class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                                          :disabled="isLoadingTablesForRule(objRule)"
                                          @click="ensureDbObjectsLoaded(matrixConnectionId, dbName, objRule.schemaInput, true)"
                                        >
                                          <RefreshCw class="h-3 w-3" :class="{ 'animate-spin': isLoadingTablesForRule(objRule) }" />
                                          <span>{{ isZh ? "刷新" : "Refresh" }}</span>
                                        </button>
                                      </div>

                                      <div v-if="matrixSupportsSchemas" class="space-y-1">
                                        <div class="text-[11px] text-muted-foreground">{{ isZh ? "Schema 范围（点击切换）：" : "Schema scope:" }}</div>
                                        <div class="flex flex-wrap gap-1 max-h-20 overflow-y-auto">
                                          <button
                                            v-for="sch in ['*', ...discoveredSchemasForDb(dbName)]"
                                            :key="`grp-${objRule.uid}-sch-${sch}`"
                                            type="button"
                                            class="rounded border px-1.5 py-0.5 font-mono text-[11px] cursor-pointer transition-colors"
                                            :class="objRule.schemaInput.trim().toLowerCase() === sch.toLowerCase() ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                                            @click="updateMatrixObjectRuleSchema(objRule.uid, sch)"
                                          >
                                            {{ sch === "*" ? (isZh ? "* 全部Schema" : "* All") : sch }}
                                          </button>
                                        </div>
                                      </div>

                                      <Input v-model="objectTablePickerSearch" class="h-7 text-xs font-mono" :placeholder="isZh ? '搜索表或视图名...' : 'Filter tables / views...'" />

                                      <button
                                        type="button"
                                        class="flex w-full items-center justify-between rounded-md border px-2.5 py-1.5 text-left font-mono text-[11px] cursor-pointer transition-colors"
                                        :class="isRuleTableSelected(objRule, '*') ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                                        @click="toggleMatrixObjectRuleTableChoice(objRule, '*')"
                                      >
                                        <span>{{ isZh ? "* 全部表与视图 (整 Schema)" : "* All Tables & Views" }}</span>
                                        <Check v-if="isRuleTableSelected(objRule, '*')" class="h-3.5 w-3.5 shrink-0 text-primary" />
                                      </button>

                                      <div class="max-h-48 overflow-y-auto divide-y rounded-md border">
                                        <div v-if="isLoadingTablesForRule(objRule)" class="px-3 py-4 text-center text-muted-foreground">
                                          <Loader2 class="h-3.5 w-3.5 animate-spin inline mr-1" />
                                          <span>{{ isZh ? "正在读取表清单..." : "Loading tables..." }}</span>
                                        </div>
                                        <div v-else-if="discoveredTablesForRule(objRule).length === 0" class="px-3 py-4 text-center text-muted-foreground">
                                          {{ isZh ? "暂无枚举结果，可直接在输入框填写表名或 tmp_* 通配符" : "No tables listed; enter names or tmp_* wildcards directly" }}
                                        </div>
                                        <button
                                          v-for="tbl in discoveredTablesForRule(objRule)"
                                          :key="`grp-${objRule.uid}-tbl-${tbl}`"
                                          type="button"
                                          class="flex w-full items-center justify-between px-2.5 py-1.5 text-left font-mono text-[11px] cursor-pointer transition-colors"
                                          :class="isRuleTableSelected(objRule, tbl) ? 'bg-primary/10 text-primary font-medium' : 'hover:bg-muted/40'"
                                          @click="toggleMatrixObjectRuleTableChoice(objRule, tbl)"
                                        >
                                          <span class="truncate">{{ tbl }}</span>
                                          <Check v-if="isRuleTableSelected(objRule, tbl)" class="h-3.5 w-3.5 shrink-0 text-primary" />
                                        </button>
                                      </div>

                                      <p class="text-[11px] text-muted-foreground leading-snug">
                                        {{ isZh ? "支持多选表名或手动输入 * 通配符（如 tmp_*），多条规则按白名单并集生效。" : "Multi-select tables or type * wildcards (e.g. tmp_*); rules combine via union." }}
                                      </p>
                                    </PopoverContent>
                                  </Popover>
                                </div>
                              </td>
                              <td v-for="col in matrixPermColumns" :key="`grp-${objRule.uid}-${col.key}`" class="px-1.5 py-1 text-center align-middle">
                                <div class="flex h-6 items-center justify-center">
                                  <Switch :model-value="objRule.perms[col.key]" size="sm" @update:model-value="(val) => setMatrixObjectRuleCell(objRule.uid, col.key, Boolean(val))" />
                                </div>
                              </td>
                              <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <Select v-if="hasAnyPerm(objRule.perms)" :model-value="objRule.clearanceLevel" @update:model-value="(val) => setMatrixObjectRuleClearance(objRule.uid, val)">
                                    <SelectTrigger size="sm" :class="`h-6 data-[size=sm]:h-6 w-[106px] py-0 px-2 text-[11px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="L1" class="text-xs">{{ isZh ? "L1 仅脱敏" : "L1 Masked" }}</SelectItem>
                                      <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部明文" : "L2 Internal" }}</SelectItem>
                                      <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感明文" : "L3 Sensitive" }}</SelectItem>
                                      <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密明文" : "L4 Secret" }}</SelectItem>
                                    </SelectContent>
                                  </Select>
                                  <span v-else class="inline-flex h-6 w-[106px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-2 py-1 text-center align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-center">
                                  <TeamGrantDeadlinePicker
                                    v-if="hasAnyPerm(objRule.perms)"
                                    :now-unix-sec="nowUnixSec"
                                    :is-zh="isZh"
                                    :locale="String(locale)"
                                    align="center"
                                    show-preset-bar
                                    :active-preset="rowValidityActivePreset(objRule.validity)"
                                    :current-expires-at="rowValidityCurrentExpiresAt(objRule.validity)"
                                    :model-value="rowValidityCurrentExpiresAt(objRule.validity)"
                                    @select-preset="(preset) => setMatrixObjectRulePreset(objRule.uid, preset)"
                                    @extend="(secs) => extendMatrixObjectRuleValidity(objRule.uid, secs)"
                                    @apply="(ts) => setMatrixObjectRuleCustomTimestamp(objRule.uid, ts)"
                                  >
                                    <template #trigger="{ open }">
                                      <button
                                        type="button"
                                        :title="rowValidityDisplayText(objRule.validity)"
                                        class="inline-flex h-6 w-[164px] items-center justify-between gap-1.5 rounded-md border px-2 text-[11px] tabular-nums transition-colors cursor-pointer"
                                        :class="isRowValidityTemporary(objRule.validity) ? 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/15' : 'bg-background text-foreground hover:bg-muted/60'"
                                      >
                                        <span class="truncate">{{ rowValidityDisplayText(objRule.validity) }}</span>
                                        <ChevronDown class="h-3 w-3 shrink-0 opacity-65 transition-transform duration-150" :class="{ 'rotate-180': open }" />
                                      </button>
                                    </template>
                                  </TeamGrantDeadlinePicker>
                                  <span v-else class="inline-flex h-6 w-[164px] items-center justify-center text-muted-foreground/50 select-none">-</span>
                                </div>
                              </td>
                              <td class="px-3 py-1 text-right align-middle whitespace-nowrap">
                                <div class="flex h-6 items-center justify-end gap-1">
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readonly')">{{ isZh ? "只读" : "Read" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-primary hover:underline cursor-pointer" @click="applyObjectRuleActionPreset(objRule.uid, 'readwrite')">{{ isZh ? "读写" : "R/W" }}</button>
                                  <span class="text-muted-foreground/40">·</span>
                                  <button type="button" class="text-[11px] text-destructive/85 hover:text-destructive hover:underline cursor-pointer" @click="removeMatrixObjectRule(objRule.uid)">{{ isZh ? "移除" : "Del" }}</button>
                                </div>
                              </td>
                            </tr>
                          </template>
                        </tbody>
                      </table>
                    </div>
                  </template>
                </div>
              </div>
            </div>
          </div>

          <!-- TAB 4: FULL-WIDTH GLOBAL AUTHORIZATION REGISTRY (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'grants' && isAdmin" class="flex-1 min-h-0 border rounded-lg flex flex-col overflow-hidden">
            <div class="flex flex-wrap items-center gap-2 border-b bg-muted/30 px-3 py-2.5 shrink-0 text-xs">
              <div class="w-56 shrink-0">
                <SearchableSelect
                  v-model="grantFilterConnectionId"
                  :options="grantFilterConnectionValues"
                  :placeholder="isZh ? '全部数据库连接' : 'All Connections'"
                  :search-placeholder="isZh ? '搜索数据库连接或引擎...' : 'Search connection or engine...'"
                  :empty-text="isZh ? '暂无匹配的数据库连接' : 'No matching connections'"
                  :display-name="grantFilterConnectionText"
                  clear-selected-option
                  :trigger-class="`h-8 w-full ${teamSearchableTriggerClass}`"
                  trigger-icon-class="size-3.5 text-muted-foreground"
                  list-class="w-72"
                  item-class="text-xs"
                >
                  <template #trigger-label="{ value, label }">
                    <span v-if="!value || !activeConnectionMap.get(value)" class="truncate text-left flex-1">{{ label }}</span>
                    <span v-else class="flex items-center gap-1.5 min-w-0 flex-1">
                      <span class="flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                        <DatabaseIcon :dbType="activeConnectionMap.get(value)?.dbType" class="h-3.5 w-3.5" />
                      </span>
                      <span class="truncate">{{ activeConnectionMap.get(value)?.name }}</span>
                    </span>
                  </template>
                  <template #option-label="{ option }">
                    <span v-if="!option" class="block truncate font-medium">{{ isZh ? "全部数据库连接" : "All Connections" }}</span>
                    <span v-else class="flex items-center justify-between gap-2 min-w-0">
                      <span class="flex items-center gap-1.5 min-w-0">
                        <span class="flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                          <DatabaseIcon :dbType="activeConnectionMap.get(option)?.dbType" class="h-3.5 w-3.5" />
                        </span>
                        <span class="truncate">{{ activeConnectionMap.get(option)?.name || option }}</span>
                      </span>
                      <span class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground shrink-0">{{ engineLabel(activeConnectionMap.get(option)?.dbType) }}</span>
                    </span>
                  </template>
                </SearchableSelect>
              </div>

              <div class="w-56 shrink-0">
                <SearchableSelect
                  v-model="grantFilterSubjectKey"
                  :options="grantFilterSubjectValues"
                  :placeholder="isZh ? '全部用户与分组' : 'All Users & Groups'"
                  :search-placeholder="isZh ? '搜索用户或分组...' : 'Search user or group...'"
                  :empty-text="isZh ? '暂无匹配的用户或分组' : 'No matching users or groups'"
                  :display-name="grantFilterSubjectText"
                  clear-selected-option
                  :trigger-class="`h-8 w-full ${teamSearchableTriggerClass}`"
                  trigger-icon-class="size-3.5 text-muted-foreground"
                  list-class="w-64"
                  item-class="text-xs"
                >
                  <template #option-label="{ option, label }">
                    <span v-if="!option" class="block truncate font-medium">{{ isZh ? "全部用户与分组" : "All Users & Groups" }}</span>
                    <span v-else class="flex items-center justify-between gap-2 min-w-0">
                      <span class="truncate">{{ label }}</span>
                      <span class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground shrink-0">{{ option.startsWith("user:") ? (isZh ? "用户" : "User") : isZh ? "分组" : "Group" }}</span>
                    </span>
                  </template>
                </SearchableSelect>
              </div>

              <Select :model-value="grantFilterSubjectKind || ALL_SELECT_VALUE" @update:model-value="onSelectGrantFilterKind">
                <SelectTrigger :class="`h-8 min-w-[120px] ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部授权来源" : "All Subject Types" }}</SelectItem>
                  <SelectItem value="user" class="text-xs">{{ isZh ? "个人直授" : "Direct User" }}</SelectItem>
                  <SelectItem value="group" class="text-xs">{{ isZh ? "用户组授权" : "User Group" }}</SelectItem>
                </SelectContent>
              </Select>

              <Select :model-value="grantFilterValidity || ALL_SELECT_VALUE" @update:model-value="onSelectGrantFilterValidity">
                <SelectTrigger :class="`h-8 min-w-[126px] ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部时效状态" : "All Validity" }}</SelectItem>
                  <SelectItem value="active" class="text-xs">{{ isZh ? "当前生效中" : "Active Only" }}</SelectItem>
                  <SelectItem value="temporary" class="text-xs">{{ isZh ? "限时授权 (未到期)" : "Temporary (Active)" }}</SelectItem>
                  <SelectItem value="expired" class="text-xs">{{ isZh ? "已到期失效" : "Expired" }}</SelectItem>
                </SelectContent>
              </Select>

              <Button v-if="grantFilterSubjectKey || grantFilterConnectionId || grantFilterSubjectKind || grantFilterValidity" size="sm" variant="ghost" class="h-8 px-2.5 text-xs" @click="clearGrantFilters">
                {{ isZh ? "清除筛选" : "Clear" }}
              </Button>

              <div class="ml-auto flex items-center gap-2">
                <Button v-if="expiredGrantsCount > 0" size="sm" variant="outline" class="h-8 text-xs text-destructive hover:text-destructive" :disabled="loading" @click="requestCleanupExpiredGrants">
                  <Trash2 class="h-3.5 w-3.5 mr-1" />
                  {{ isZh ? `清理已到期 (${expiredGrantsCount})` : `Clean Expired (${expiredGrantsCount})` }}
                </Button>
                <span class="text-muted-foreground">{{ isZh ? `共 ${filteredGrants.length} 条授权规则` : `${filteredGrants.length} rules` }}</span>
                <Button size="sm" variant="outline" class="h-8 text-xs" @click="handleSwitchMainTab('users')">
                  {{ isZh ? "前往用户权限矩阵配置" : "Configure in Users Matrix" }}
                  <ArrowRight class="h-3.5 w-3.5 ml-1" />
                </Button>
              </div>
            </div>

            <div class="flex-1 overflow-auto">
              <table class="w-full min-w-[860px] text-xs">
                <thead class="sticky top-0 z-10 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                  <tr>
                    <th class="px-3.5 py-2.5 font-medium whitespace-nowrap">{{ isZh ? "授权对象" : "Subject" }}</th>
                    <th class="px-3.5 py-2.5 font-medium whitespace-nowrap">{{ isZh ? "数据库连接" : "Connection" }}</th>
                    <th class="px-3.5 py-2.5 font-medium whitespace-nowrap">{{ isZh ? "数据库范围" : "Databases" }}</th>
                    <th class="px-3.5 py-2.5 font-medium whitespace-nowrap">{{ isZh ? "操作行为许可" : "Allowed Actions" }}</th>
                    <th class="px-3.5 py-2.5 font-medium whitespace-nowrap">{{ isZh ? "授权时效" : "Validity" }}</th>
                    <th class="px-3.5 py-2.5 font-medium whitespace-nowrap">{{ isZh ? "更新时间" : "Updated" }}</th>
                    <th class="px-3.5 py-2.5 font-medium text-right whitespace-nowrap">{{ isZh ? "管理与一键续期" : "Actions" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-if="filteredGrants.length === 0">
                    <td colspan="7" class="px-4 py-12 text-center text-muted-foreground">
                      {{ isZh ? "暂无匹配的授权规则。日常授权请在「用户管理」或「用户组管理」右侧矩阵中直接开关配置。" : "No matching grant rules. Configure permissions in Users or Groups matrix." }}
                    </td>
                  </tr>
                  <tr v-for="g in filteredGrants" :key="g.id" class="border-b last:border-b-0 hover:bg-muted/40" :class="{ 'opacity-65 bg-muted/15': isGrantExpired(g) }">
                    <td class="px-3.5 py-2.5 whitespace-nowrap">
                      <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px] mr-1.5 whitespace-nowrap">{{ g.subjectType === "user" ? (isZh ? "用户" : "User") : isZh ? "分组" : "Group" }}</Badge>
                      <span class="font-medium">{{ subjectLabel(g.subjectType, g.subjectId) }}</span>
                    </td>
                    <td class="px-3.5 py-2.5 whitespace-nowrap">
                      <span class="inline-flex items-center gap-1.5 font-medium">
                        <DatabaseIcon v-if="activeConnectionMap.get(g.connectionId)?.dbType" :dbType="activeConnectionMap.get(g.connectionId)?.dbType" class="h-3.5 w-3.5 shrink-0" />
                        <span>{{ connectionLabel(g.connectionId) }}</span>
                      </span>
                    </td>
                    <td class="px-3.5 py-2.5 max-w-[240px]">
                      <Badge v-if="g.allDatabases" variant="outline" class="rounded font-mono text-[11px] px-1.5 py-0">* ({{ isZh ? "全部库" : "All DBs" }})</Badge>
                      <TruncatedTextTooltip v-else :text="g.databases.join(', ')" class="block max-w-[240px] font-mono" />
                      <div v-if="formatGrantObjectScopeLabel(g)" class="mt-0.5 truncate font-mono text-[10px] text-primary/85" :title="formatGrantObjectScopeLabel(g)">↳ {{ formatGrantObjectScopeLabel(g) }}</div>
                    </td>
                    <td class="px-3.5 py-2.5">
                      <div class="flex flex-wrap items-center gap-1">
                        <Badge v-for="perm in permLabels(g.perms)" :key="perm" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[11px] whitespace-nowrap">{{ perm }}</Badge>
                        <Badge v-if="normalizeSensitivityLevel(g.clearanceLevel) !== 'L1'" variant="secondary" class="rounded px-1.5 py-0 text-[11px] font-medium whitespace-nowrap" :class="clearanceBadgeClass(g.clearanceLevel)">
                          {{ clearanceShortLabel(g.clearanceLevel) }}
                        </Badge>
                      </div>
                    </td>
                    <td class="px-3.5 py-2.5 whitespace-nowrap">
                      <div class="flex flex-col items-start gap-0.5">
                        <Badge variant="secondary" class="rounded px-1.5 py-0 text-[11px] font-medium" :class="grantValidityBadgeClass(g.expiresAt)">
                          <Clock v-if="g.expiresAt != null" class="h-3 w-3 inline mr-1" />
                          {{ formatGrantRemaining(g.expiresAt) }}
                        </Badge>
                        <span v-if="g.expiresAt != null" class="font-mono text-[10px] text-muted-foreground">
                          {{ isGrantExpired(g) ? (isZh ? `于 ${formatShortDeadline(g.expiresAt)} 到期` : `Ended ${formatShortDeadline(g.expiresAt)}`) : isZh ? `至 ${formatShortDeadline(g.expiresAt)}` : `Until ${formatShortDeadline(g.expiresAt)}` }}
                        </span>
                      </div>
                    </td>
                    <td class="px-3.5 py-2.5 text-muted-foreground whitespace-nowrap">{{ formatTimeSec(g.updatedAt) }}</td>
                    <td class="px-3.5 py-2.5 text-right whitespace-nowrap space-x-1">
                      <TeamGrantDeadlinePicker :now-unix-sec="nowUnixSec" :is-zh="isZh" :locale="String(locale)" align="end" :disabled="loading" :current-expires-at="g.expiresAt" :model-value="g.expiresAt" @apply="(ts) => handleSetGrantCustomExpiry(g, ts)">
                        <template #trigger>
                          <Button size="sm" variant="outline" class="h-6 px-1.5 text-[11px]" :disabled="loading" :title="isZh ? '指定自定义截止日期与时间' : 'Set custom expiration date & time'">
                            <CalendarClock class="h-3 w-3 mr-1 text-primary" />
                            {{ isZh ? "定时" : "Expiry" }}
                          </Button>
                        </template>
                      </TeamGrantDeadlinePicker>
                      <template v-if="g.expiresAt != null">
                        <LightTooltip :text="isGrantExpired(g) ? (isZh ? '重新激活并授权 2 小时' : 'Re-activate for 2 hours') : isZh ? '在当前截止时间上顺延 2 小时' : 'Extend deadline by 2 hours'">
                          <Button size="sm" variant="outline" class="h-6 px-1.5 text-[11px]" :disabled="loading" @click="handleQuickExtendGrant(g, 7200)">+2h</Button>
                        </LightTooltip>
                        <LightTooltip :text="isGrantExpired(g) ? (isZh ? '重新激活并授权 24 小时' : 'Re-activate for 24 hours') : isZh ? '在当前截止时间上顺延 24 小时' : 'Extend deadline by 24 hours'">
                          <Button size="sm" variant="outline" class="h-6 px-1.5 text-[11px]" :disabled="loading" @click="handleQuickExtendGrant(g, 86400)">+24h</Button>
                        </LightTooltip>
                        <Button size="sm" variant="ghost" class="h-6 px-1.5 text-[11px]" :disabled="loading" @click="handleConvertGrantPermanent(g)">{{ isZh ? "转长期" : "Make Perm" }}</Button>
                      </template>
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="jumpToConfigureGrant(g)">{{ isZh ? "去配置" : "Configure" }}</Button>
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" @click="requestDeleteGrant(g)">{{ isZh ? "撤销" : "Revoke" }}</Button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- TAB 5: ACTIVE SESSIONS (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'sessions' && isAdmin" class="flex-1 min-h-0 flex flex-col gap-3 overflow-hidden">
            <div class="flex items-center justify-between">
              <span class="text-xs text-muted-foreground">{{ isZh ? `当前在线会话数：${sessions.length}` : `Active sessions: ${sessions.length}` }}</span>
              <Button size="sm" variant="outline" class="h-8 text-xs" :disabled="loading" @click="loadAdminData">
                <RefreshCw class="h-3.5 w-3.5 mr-1" />
                {{ isZh ? "刷新会话" : "Refresh" }}
              </Button>
            </div>
            <div class="flex-1 border rounded-lg overflow-auto">
              <table class="w-full min-w-[640px] text-xs">
                <thead class="sticky top-0 z-10 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                  <tr>
                    <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "用户" : "User" }}</th>
                    <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "角色" : "Role" }}</th>
                    <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "客户端 IP" : "Client IP" }}</th>
                    <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "登录时间" : "Created" }}</th>
                    <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "最近活跃" : "Last Active" }}</th>
                    <th class="px-3 py-2 font-medium text-right whitespace-nowrap">{{ isZh ? "操作" : "Action" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="sess in sessions" :key="sess.sessionId" class="border-b last:border-b-0 hover:bg-muted/40">
                    <td class="px-3 py-2.5 font-medium whitespace-nowrap">{{ sess.displayName || sess.username }} (@{{ sess.username }})</td>
                    <td class="px-3 py-2.5 whitespace-nowrap">
                      <Badge variant="secondary" class="rounded px-1.5 py-0 text-[11px]" :class="roleBadgeClass(sess.role)">{{ sess.role }}</Badge>
                    </td>
                    <td class="px-3 py-2.5 font-mono whitespace-nowrap">{{ sess.clientIp || "-" }}</td>
                    <td class="px-3 py-2.5 whitespace-nowrap">{{ formatTimeSec(sess.createdAt) }}</td>
                    <td class="px-3 py-2.5 whitespace-nowrap">{{ formatTimeSec(sess.lastSeenAt) }}</td>
                    <td class="px-3 py-2.5 text-right whitespace-nowrap">
                      <Button size="sm" variant="ghost" class="h-7 px-2.5 text-xs text-destructive hover:text-destructive" :disabled="loading" @click="requestRevokeSession(sess)">
                        {{ isZh ? "强制下线" : "Revoke" }}
                      </Button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- TAB 6: TEAM SECURITY — DYNAMIC DATA MASKING & SCREEN WATERMARK (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'security' && isAdmin" class="flex-1 min-h-0 flex flex-col gap-3 overflow-hidden">
            <!-- Clean 2-Pill Sub-View Switcher (Zero Top-Level Menu Bloat) -->
            <div class="flex flex-wrap items-center justify-between gap-2 shrink-0">
              <div class="inline-flex items-center gap-1 rounded-lg border bg-muted/30 p-1 text-xs">
                <button
                  type="button"
                  class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer transition-colors"
                  :class="securitySubView === 'masking' ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'"
                  @click="securitySubView = 'masking'"
                >
                  <EyeOff class="h-3.5 w-3.5 text-primary" />
                  <span>{{ isZh ? "敏感字段动态脱敏" : "Dynamic Data Masking" }}</span>
                  <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px]" :class="maskingPolicy.enabled ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-muted text-muted-foreground'">
                    {{ maskingPolicy.enabled ? (isZh ? `${activeMaskingRulesCount} 条生效` : `${activeMaskingRulesCount} active`) : isZh ? "已暂停" : "Off" }}
                  </Badge>
                </button>
                <button
                  type="button"
                  class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer transition-colors"
                  :class="securitySubView === 'watermark' ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'"
                  @click="securitySubView = 'watermark'"
                >
                  <Eye class="h-3.5 w-3.5 text-primary" />
                  <span>{{ isZh ? "防截屏溯源明水印" : "Anti-Screenshot Watermark" }}</span>
                  <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px]" :class="watermarkDraft.enabled ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-muted text-muted-foreground'">
                    {{ watermarkDraft.enabled ? (isZh ? "已开启" : "On") : isZh ? "已关闭" : "Off" }}
                  </Badge>
                </button>
              </div>
              <span v-if="securitySubView === 'masking'" class="text-xs text-muted-foreground hidden xl:inline">
                {{ isZh ? "在结果集出口自动掩码敏感列（无需改写 SQL），自动覆盖查询、流式导出、MCP / AI 与表格只读保护" : "Post-query result masking across SQL, exports, MCP/AI, and read-only grid protection" }}
              </span>
            </div>

            <!-- SUB-VIEW 1: DYNAMIC DATA MASKING -->
            <div v-if="securitySubView === 'masking'" class="flex-1 min-h-0 flex flex-col gap-3 overflow-y-auto">
              <!-- Section 1: Compact Global Masking Policy Strip -->
              <div class="rounded-lg border bg-muted/10 p-3 space-y-2.5 shrink-0">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="flex items-center gap-2.5">
                    <Switch id="team-masking-master-enabled" v-model="maskingPolicyDraft.enabled" />
                    <Label for="team-masking-master-enabled" class="text-xs font-semibold cursor-pointer">
                      {{ isZh ? "启用团队敏感字段动态脱敏引擎" : "Enable Dynamic Data Masking Engine" }}
                    </Label>
                    <span class="text-[11px] text-muted-foreground hidden md:inline">
                      {{ isZh ? "（成员默认按 L1 仅看脱敏值；可在「用户/用户组权限矩阵 → 明文许可」按库授予限时 L2~L4 明文权限）" : "(Members default to L1 masked view; grant JIT L2~L4 plaintext clearance in Users/Groups matrix)" }}
                    </span>
                  </div>
                  <div class="flex items-center gap-2">
                    <Badge v-if="isMaskingPolicyDirty" variant="secondary" class="rounded bg-amber-500/15 text-amber-700 dark:text-amber-300 px-2 py-0.5 text-[11px]">
                      {{ isZh ? "策略待保存" : "Unsaved" }}
                    </Badge>
                    <Button size="sm" class="h-7 px-3 text-xs" :variant="isMaskingPolicyDirty ? 'default' : 'outline'" :disabled="maskingPolicySaving || !isMaskingPolicyDirty" @click="handleSaveMaskingPolicy">
                      <Loader2 v-if="maskingPolicySaving" class="h-3 w-3 animate-spin mr-1" />
                      {{ isZh ? "保存全局策略" : "Save Policy" }}
                    </Button>
                  </div>
                </div>

                <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2 text-xs" :class="{ 'opacity-55 pointer-events-none': !maskingPolicyDraft.enabled }">
                  <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1.5">
                    <LightTooltip :text="isZh ? '开启后，无论用户本人拥有多高明文许可，通过 /mcp 或内置 AI 助手发起的查询一律强制按 L1 脱敏，防止敏感明文外发大模型' : 'Cap /mcp and AI Agent tool queries at L1 masked-only so plaintext PII never reaches external LLMs'">
                      <Label for="team-masking-mcp-ai" class="text-xs font-normal cursor-pointer underline decoration-dotted">{{ isZh ? "MCP / AI 通道强制脱敏" : "Force Mask on MCP & AI" }}</Label>
                    </LightTooltip>
                    <Switch id="team-masking-mcp-ai" v-model="maskingPolicyDraft.enforceOnMcpAndAi" size="sm" />
                  </div>

                  <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1.5">
                    <LightTooltip :text="isZh ? '默认关闭（管理员直看明文）；开启职责分离后，管理员也受脱敏规则约束，需在权限矩阵显式授予明文许可' : 'Separation of Duties: when enabled, administrators also receive masked values unless granted explicit clearance'">
                      <Label for="team-masking-admins" class="text-xs font-normal cursor-pointer underline decoration-dotted">{{ isZh ? "管理员同样受脱敏约束" : "Apply Masking to Admins" }}</Label>
                    </LightTooltip>
                    <Switch id="team-masking-admins" v-model="maskingPolicyDraft.applyToAdmins" size="sm" />
                  </div>

                  <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1.5">
                    <LightTooltip :text="isZh ? '拦截低许可成员在 WHERE / HAVING / JOIN / ORDER BY 中对敏感列做值比对或正则枚举探测（仍允许 IS NULL / IS NOT NULL）' : 'Block WHERE/JOIN/ORDER BY value comparisons on sensitive columns above user clearance to prevent blind inference'">
                      <Label for="team-masking-block-where" class="text-xs font-normal cursor-pointer underline decoration-dotted">{{ isZh ? "敏感列条件防盲注探测" : "Block Sensitive WHERE" }}</Label>
                    </LightTooltip>
                    <Switch id="team-masking-block-where" v-model="maskingPolicyDraft.blockWhereOnSensitive" size="sm" />
                  </div>

                  <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1">
                    <LightTooltip :text="isZh ? '当复杂 SQL（如多层 UNION / 标量子查询）涉及敏感表且无法静态追踪单列来源时的兜底策略' : 'Fallback behavior when complex SQL (e.g. UNION / opaque subquery) touches sensitive tables'">
                      <span class="text-xs text-muted-foreground underline decoration-dotted cursor-help shrink-0">{{ isZh ? "未解析复杂SQL：" : "Complex SQL:" }}</span>
                    </LightTooltip>
                    <Select :model-value="maskingPolicyDraft.unresolvedQueryMode" @update:model-value="(val) => (maskingPolicyDraft.unresolvedQueryMode = String(val) as UnresolvedQueryMode)">
                      <SelectTrigger size="sm" :class="`h-6 w-[132px] px-2 text-[11px] border-0 shadow-none ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="reject" class="text-xs">{{ isZh ? "严格拦截 (推荐)" : "Reject (Strict)" }}</SelectItem>
                        <SelectItem value="mask_all" class="text-xs">{{ isZh ? "降级全列遮蔽" : "Mask All Columns" }}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              </div>

              <!-- Section 2: Quick Preset Chips + Clean 1-Card Rule Builder -->
              <div class="rounded-lg border bg-background p-3 space-y-2.5 shrink-0">
                <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <span class="font-semibold mr-1">{{ editingMaskingRuleId ? (isZh ? "编辑脱敏规则" : "Edit Masking Rule") : isZh ? "快速添加脱敏规则" : "Quick Add Masking Rule" }}</span>
                    <span class="text-muted-foreground">{{ isZh ? "一键填入常用模板：" : "Templates:" }}</span>
                    <button v-for="preset in MASKING_QUICK_PRESETS" :key="preset.id" type="button" class="rounded-md border bg-muted/25 px-2 py-0.5 text-[11px] hover:bg-muted hover:text-foreground cursor-pointer transition-colors" @click="applyMaskingQuickPreset(preset)">
                      {{ isZh ? preset.labelZh : preset.labelEn }}
                    </button>
                  </div>
                  <span class="text-[11px] text-muted-foreground font-mono">
                    {{ isZh ? `实时效果示例：${maskingAlgorithmPreview(ruleDraftAlgorithm)}` : `Preview: ${maskingAlgorithmPreview(ruleDraftAlgorithm)}` }}
                  </span>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-12 gap-2 items-end text-xs">
                  <div class="md:col-span-3 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "生效连接" : "Connection Scope" }}</Label>
                    <Select :model-value="ruleDraftConnectionId" @update:model-value="onSelectRuleDraftConnection">
                      <SelectTrigger :class="`h-8 w-full ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="*" class="text-xs font-medium">{{ isZh ? "* 全部连接 (全局通用)" : "* All Connections (Global)" }}</SelectItem>
                        <SelectItem v-for="conn in connections" :key="`mr-conn-${conn.id}`" :value="conn.id" class="text-xs"> {{ conn.name }} ({{ engineLabel(conn.dbType) }}) </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div class="md:col-span-2 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "库名 (* 为全部库)" : "Database (* = all)" }}</Label>
                    <Input v-model="ruleDraftDatabasePattern" list="team-masking-discovered-dbs" class="h-8 text-xs font-mono" :placeholder="isZh ? '* 或库名' : '* or db'" />
                    <datalist v-if="ruleDraftDiscoveredDbs.length > 0" id="team-masking-discovered-dbs">
                      <option value="*" />
                      <option v-for="db in ruleDraftDiscoveredDbs" :key="`dl-${db}`" :value="db" />
                    </datalist>
                  </div>

                  <div class="md:col-span-2 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "表/集合 (* 为全部表)" : "Table (* = all)" }}</Label>
                    <Input v-model="ruleDraftTablePattern" class="h-8 text-xs font-mono" :placeholder="isZh ? '* 或 users' : '* or users'" />
                  </div>

                  <div class="md:col-span-5 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "敏感字段名 (逗号分隔，支持 * 通配，如 phone, *_mobile)" : "Sensitive Column Names (comma-separated, * wildcard)" }}</Label>
                    <Input v-model="ruleDraftColumnsInput" class="h-8 text-xs font-mono" :placeholder="isZh ? 'phone, mobile, user_phone' : 'phone, mobile, email'" @keydown.enter.prevent="handleSubmitMaskingRule" />
                  </div>

                  <div class="md:col-span-3 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "生效用户 (可多选，默认全部)" : "Effective Users (multi-select)" }}</Label>
                    <Popover v-model:open="ruleTargetUserPopoverOpen">
                      <PopoverTrigger as-child>
                        <button type="button" data-team-masking-target-users :class="maskingTargetUsersTriggerClass">
                          <span class="flex items-center gap-1.5 min-w-0 truncate">
                            <Users class="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                            <span class="truncate" :class="ruleDraftTargetUserIds.length > 0 ? 'font-medium text-primary' : ''">{{ ruleDraftTargetUsersSummary }}</span>
                          </span>
                          <ChevronDown class="h-3.5 w-3.5 shrink-0 opacity-60" />
                        </button>
                      </PopoverTrigger>
                      <PopoverContent align="start" class="w-76 p-2.5 space-y-2 text-xs">
                        <div class="flex items-center justify-between gap-1.5">
                          <span class="font-semibold">{{ isZh ? "选择规则生效用户" : "Select Effective Users" }}</span>
                          <div class="flex items-center gap-1">
                            <button v-if="selectableMaskingUsers.some((u) => u.role === 'member')" type="button" class="rounded px-1.5 py-0.5 text-[11px] text-primary hover:bg-primary/10 cursor-pointer" @click="selectAllMemberUsersForRuleDraft">{{ isZh ? "全选成员" : "All Members" }}</button>
                            <button v-if="ruleDraftTargetUserIds.length > 0" type="button" class="rounded px-1.5 py-0.5 text-[11px] text-muted-foreground hover:bg-muted cursor-pointer" @click="ruleDraftTargetUserIds = []">{{ isZh ? "恢复全部" : "Reset All" }}</button>
                          </div>
                        </div>

                        <button type="button" :class="maskingAllUsersOptionClass()" @click="ruleDraftTargetUserIds = []">
                          <span>{{ isZh ? "* 全部受控用户 (默认，不限特定账号)" : "* All Governed Users (Default)" }}</span>
                          <Check v-if="ruleDraftTargetUserIds.length === 0" class="h-3.5 w-3.5 shrink-0 text-primary" />
                        </button>

                        <div v-if="groups.length > 0" class="flex flex-wrap items-center gap-1 pt-0.5">
                          <span class="text-[11px] text-muted-foreground">{{ isZh ? "按组快选：" : "Groups:" }}</span>
                          <button v-for="grp in groups" :key="`mr-grp-${grp.id}`" type="button" :class="maskingGroupChipClass(grp)" @click="toggleGroupInRuleDraft(grp)">
                            <Check v-if="isGroupFullySelectedInRuleDraft(grp)" class="h-3 w-3 shrink-0" />
                            <span>{{ grp.name }}</span>
                          </button>
                        </div>

                        <Input v-if="selectableMaskingUsers.length > 4" v-model="ruleTargetUserSearch" class="h-7 text-xs" :placeholder="isZh ? '搜索用户名 / 姓名...' : 'Search username / name...'" />

                        <div class="max-h-52 overflow-y-auto divide-y rounded-md border">
                          <div v-if="filteredSelectableMaskingUsers.length === 0" class="px-3 py-4 text-center text-muted-foreground">{{ isZh ? "无匹配用户" : "No matching users" }}</div>
                          <button v-for="u in filteredSelectableMaskingUsers" :key="`mr-usr-${u.id}`" type="button" role="checkbox" :aria-checked="ruleDraftTargetUserIds.includes(u.id)" :class="maskingUserRowClass(u.id)" @click="toggleRuleDraftTargetUser(u.id)">
                            <div class="flex items-center gap-2 min-w-0">
                              <span :class="maskingUserCheckboxClass(u.id)">
                                <Check v-if="ruleDraftTargetUserIds.includes(u.id)" class="h-2.5 w-2.5" />
                              </span>
                              <span class="font-medium truncate">@{{ u.username }}</span>
                              <span v-if="u.displayName && u.displayName !== u.username" class="text-muted-foreground truncate">({{ u.displayName }})</span>
                            </div>
                            <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px] shrink-0" :class="u.role === 'admin' ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300' : ''">{{ u.role }}</Badge>
                          </button>
                        </div>

                        <p class="text-[11px] text-muted-foreground leading-snug">
                          {{ isZh ? "勾选具体用户后，本条规则仅对所选用户生效（未勾选用户不受限制；勾选管理员也会对该管理员生效）。" : "When specific users are checked, this rule applies only to them (including explicitly checked admins)." }}
                        </p>
                      </PopoverContent>
                    </Popover>
                  </div>

                  <div class="md:col-span-2 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "敏感分级" : "Sensitivity Level" }}</Label>
                    <Select :model-value="ruleDraftLevel" @update:model-value="(val) => (ruleDraftLevel = String(val) as SensitivityLevel)">
                      <SelectTrigger :class="`h-8 w-full ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="L2" class="text-xs">{{ isZh ? "L2 内部 (需 L2+ 许可)" : "L2 Internal (needs L2+)" }}</SelectItem>
                        <SelectItem value="L3" class="text-xs">{{ isZh ? "L3 敏感 (需 L3+ 许可)" : "L3 Sensitive (needs L3+)" }}</SelectItem>
                        <SelectItem value="L4" class="text-xs">{{ isZh ? "L4 机密 (仅 L4 许可)" : "L4 Secret (needs L4)" }}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div class="md:col-span-3 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "脱敏展示方式" : "Masking Algorithm" }}</Label>
                    <Select :model-value="ruleDraftAlgorithm" @update:model-value="(val) => (ruleDraftAlgorithm = String(val) as MaskingAlgorithm)">
                      <SelectTrigger :class="`h-8 w-full ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="partial" class="text-xs">{{ isZh ? "部分掩码 (138****5678)" : "Partial Mask (138****5678)" }}</SelectItem>
                        <SelectItem value="redact" class="text-xs">{{ isZh ? "完全隐藏 ([REDACTED])" : "Full Redact ([REDACTED])" }}</SelectItem>
                        <SelectItem value="hmac" class="text-xs">{{ isZh ? "关联哈希 (同值同码可核对)" : "HMAC Pseudonym (Deterministic)" }}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div class="md:col-span-2 space-y-1">
                    <Label class="text-[11px] text-muted-foreground">{{ isZh ? "规则名称 (可选)" : "Rule Name (optional)" }}</Label>
                    <Input v-model="ruleDraftName" class="h-8 text-xs" :placeholder="isZh ? '如：手机号脱敏' : 'e.g. Phone Masking'" @keydown.enter.prevent="handleSubmitMaskingRule" />
                  </div>

                  <div class="md:col-span-2 flex items-center justify-end gap-1.5">
                    <Button v-if="editingMaskingRuleId" size="sm" variant="ghost" class="h-8 px-2 text-xs" :disabled="maskingRuleSaving" @click="resetMaskingRuleDraft">
                      {{ isZh ? "取消" : "Cancel" }}
                    </Button>
                    <Button size="sm" class="h-8 px-3 text-xs flex-1" :disabled="maskingRuleSaving || !ruleDraftColumnsInput.trim()" @click="handleSubmitMaskingRule">
                      <Loader2 v-if="maskingRuleSaving" class="h-3.5 w-3.5 animate-spin mr-1" />
                      <Plus v-else-if="!editingMaskingRuleId" class="h-3.5 w-3.5 mr-1" />
                      {{ editingMaskingRuleId ? (isZh ? "保存修改" : "Update") : isZh ? "添加规则" : "Add Rule" }}
                    </Button>
                  </div>
                </div>
              </div>

              <!-- Section 3: Configured Masking Rules Table -->
              <div class="flex-1 min-h-[200px] rounded-lg border bg-background flex flex-col overflow-hidden">
                <div class="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-3 py-2 text-xs shrink-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="font-semibold">{{ isZh ? "已配置脱敏规则清单" : "Configured Masking Rules" }}</span>
                    <Select :model-value="maskingFilterConnectionId || ALL_SELECT_VALUE" @update:model-value="(val) => (maskingFilterConnectionId = String(val) === ALL_SELECT_VALUE ? '' : String(val))">
                      <SelectTrigger size="sm" :class="`h-7 min-w-[148px] bg-background ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem :value="ALL_SELECT_VALUE" class="text-xs">{{ isZh ? "全部生效范围" : "All Scopes" }}</SelectItem>
                        <SelectItem value="*" class="text-xs">{{ isZh ? "* 全局通用规则" : "* Global Rules" }}</SelectItem>
                        <SelectItem v-for="conn in connections" :key="`flt-mr-${conn.id}`" :value="conn.id" class="text-xs">
                          {{ conn.name }}
                        </SelectItem>
                      </SelectContent>
                    </Select>
                    <Input v-model="maskingFilterKeyword" class="h-7 w-48 text-xs bg-background" :placeholder="isZh ? '搜索规则名 / 表名 / 字段...' : 'Filter rule / table / column...'" />
                  </div>
                  <span class="text-muted-foreground">{{ isZh ? `共 ${filteredMaskingRules.length} 条规则（精确连接/库/表优先于 * 通配，同范围取最高敏感等级）` : `${filteredMaskingRules.length} rule(s)` }}</span>
                </div>

                <div class="flex-1 overflow-auto">
                  <table class="w-full min-w-[760px] text-xs">
                    <thead class="sticky top-0 z-10 bg-muted/85 backdrop-blur border-b text-left text-muted-foreground">
                      <tr>
                        <th class="px-3 py-2 font-medium whitespace-nowrap w-16">{{ isZh ? "启用" : "Active" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "规则名称" : "Rule Name" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "生效范围 (连接 / 库 / 表)" : "Scope (Conn / DB / Table)" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "生效用户" : "Effective Users" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "匹配敏感字段" : "Column Patterns" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "敏感分级" : "Level" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "脱敏方式" : "Algorithm" }}</th>
                        <th class="px-3 py-2 font-medium text-right whitespace-nowrap">{{ isZh ? "操作" : "Actions" }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-if="filteredMaskingRules.length === 0">
                        <td colspan="8" class="px-4 py-10 text-center text-muted-foreground">
                          {{ isZh ? "暂无脱敏规则。点击上方「手机号 / 身份证 / 邮箱 / 密钥」模板可一键创建全局或指定连接的动态脱敏规则。" : "No masking rules configured yet. Click any template chip above to create your first rule." }}
                        </td>
                      </tr>
                      <tr v-for="rule in filteredMaskingRules" :key="rule.id" class="border-b last:border-b-0 hover:bg-muted/35" :class="{ 'opacity-60': !rule.enabled, 'bg-primary/5': editingMaskingRuleId === rule.id }">
                        <td class="px-3 py-2 whitespace-nowrap">
                          <Switch :model-value="rule.enabled" size="sm" @update:model-value="(val) => handleToggleMaskingRuleEnabled(rule, Boolean(val))" />
                        </td>
                        <td class="px-3 py-2 font-medium whitespace-nowrap">{{ rule.name }}</td>
                        <td class="px-3 py-2 whitespace-nowrap">
                          <div class="inline-flex items-center gap-1 font-mono text-[11px]">
                            <Badge v-if="rule.connectionId === '*'" variant="outline" class="rounded px-1.5 py-0 text-[10px] font-sans">{{ isZh ? "* 全部连接" : "* Global" }}</Badge>
                            <span v-else class="font-sans font-medium">{{ connectionLabel(rule.connectionId) }}</span>
                            <span class="text-muted-foreground">/</span>
                            <span>{{ rule.databasePattern }}</span>
                            <span class="text-muted-foreground">/</span>
                            <span>{{ rule.tablePattern }}</span>
                          </div>
                        </td>
                        <td class="px-3 py-2 whitespace-nowrap">
                          <Badge v-if="!rule.targetUserIds || rule.targetUserIds.length === 0" variant="outline" class="rounded px-1.5 py-0 text-[10px] text-muted-foreground">{{ isZh ? "* 全部用户" : "* All Users" }}</Badge>
                          <LightTooltip v-else :text="formatRuleTargetUsersTooltip(rule.targetUserIds)">
                            <div class="inline-flex flex-wrap items-center gap-1">
                              <Badge v-for="uid in rule.targetUserIds.slice(0, 2)" :key="`${rule.id}-u-${uid}`" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[10px] font-medium">{{ formatMaskingTargetUserShort(uid) }}</Badge>
                              <Badge v-if="rule.targetUserIds.length > 2" variant="secondary" class="rounded px-1.5 py-0 text-[10px] text-muted-foreground">+{{ rule.targetUserIds.length - 2 }}</Badge>
                            </div>
                          </LightTooltip>
                        </td>
                        <td class="px-3 py-2 max-w-[260px]">
                          <div class="flex flex-wrap gap-1">
                            <code v-for="pat in rule.columnPatterns" :key="`${rule.id}-${pat}`" class="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px]">{{ pat }}</code>
                          </div>
                        </td>
                        <td class="px-3 py-2 whitespace-nowrap">
                          <Badge variant="outline" class="rounded px-1.5 py-0 text-[11px] font-semibold" :class="sensitivityLevelBadgeClass(rule.sensitivityLevel)">
                            {{ sensitivityLevelLabel(rule.sensitivityLevel) }}
                          </Badge>
                        </td>
                        <td class="px-3 py-2 whitespace-nowrap">
                          <span class="font-medium">{{ maskingAlgorithmLabel(rule.algorithm) }}</span>
                          <code class="ml-1.5 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">{{ maskingAlgorithmPreview(rule.algorithm) }}</code>
                        </td>
                        <td class="px-3 py-2 text-right whitespace-nowrap space-x-1">
                          <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="startEditMaskingRule(rule)">
                            <Pencil class="h-3 w-3 mr-1" />
                            {{ isZh ? "编辑" : "Edit" }}
                          </Button>
                          <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" @click="requestDeleteMaskingRule(rule)">
                            <Trash2 class="h-3 w-3 mr-1" />
                            {{ isZh ? "删除" : "Delete" }}
                          </Button>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <!-- SUB-VIEW 2: SCREEN WATERMARK -->
            <div v-else class="flex-1 min-h-0 grid grid-cols-12 gap-4 overflow-auto">
              <div class="col-span-12 lg:col-span-6 border rounded-lg p-4 space-y-4 bg-muted/10">
                <div class="flex items-start justify-between gap-3 border-b pb-3">
                  <div class="space-y-1">
                    <div class="text-sm font-semibold flex items-center gap-1.5">
                      <Eye class="h-4 w-4 text-primary" />
                      <span>{{ isZh ? "全局防截屏溯源明水印" : "Anti-Screenshot Screen Watermark" }}</span>
                    </div>
                    <p class="text-xs text-muted-foreground leading-relaxed">
                      {{
                        isZh
                          ? "开启后，在所有已登录成员的 SQL 工作台、查询结果集与弹窗之上叠加防篡改身份明水印（内置 MutationObserver 抵抗浏览器 DevTools 节点删除与样式隐藏），降低拍照与截屏外泄风险。"
                          : "Overlays a tamper-resistant identity watermark across editors, result grids, and dialogs for all signed-in team members."
                      }}
                    </p>
                  </div>
                  <Switch id="team-watermark-enabled" v-model="watermarkDraft.enabled" />
                </div>

                <div class="space-y-3" :class="{ 'opacity-55 pointer-events-none': !watermarkDraft.enabled }">
                  <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                      <Label for="team-watermark-show-ip" class="text-xs font-normal cursor-pointer">{{ isZh ? "包含客户端来源 IP" : "Include Client IP" }}</Label>
                      <Switch id="team-watermark-show-ip" v-model="watermarkDraft.showIp" size="sm" />
                    </div>
                    <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                      <Label for="team-watermark-show-time" class="text-xs font-normal cursor-pointer">{{ isZh ? "包含实时分钟时间戳" : "Include Live Timestamp" }}</Label>
                      <Switch id="team-watermark-show-time" v-model="watermarkDraft.showTime" size="sm" />
                    </div>
                  </div>

                  <div class="space-y-1.5">
                    <Label class="text-xs text-muted-foreground">{{ isZh ? "附加企业安全警示文案（可选，最多 64 字）" : "Custom Warning Text (optional, max 64 chars)" }}</Label>
                    <Input v-model="watermarkDraft.customText" maxlength="64" class="h-8 text-xs bg-background" :placeholder="isZh ? '如：内部敏感数据 严禁外传' : 'e.g. Confidential - Internal Use Only'" />
                    <div class="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px]">
                      <span class="text-muted-foreground">{{ isZh ? "快捷填入：" : "Quick fill:" }}</span>
                      <button type="button" class="rounded border bg-background px-2 py-0.5 hover:bg-muted cursor-pointer" @click="applyWatermarkCustomPreset(isZh ? '内部敏感数据 严禁外传' : 'Confidential · Do Not Distribute')">
                        {{ isZh ? "内部敏感数据 严禁外传" : "Confidential" }}
                      </button>
                      <button type="button" class="rounded border bg-background px-2 py-0.5 hover:bg-muted cursor-pointer" @click="applyWatermarkCustomPreset(isZh ? '生产环境 严禁截屏拍照' : 'Prod Data · No Screenshots')">
                        {{ isZh ? "生产环境 严禁截屏拍照" : "No Screenshots" }}
                      </button>
                      <button v-if="watermarkDraft.customText" type="button" class="text-muted-foreground hover:text-foreground hover:underline cursor-pointer ml-1" @click="applyWatermarkCustomPreset('')">
                        {{ isZh ? "清空" : "Clear" }}
                      </button>
                    </div>
                  </div>

                  <div class="space-y-1.5">
                    <Label class="text-xs text-muted-foreground">{{ isZh ? "水印浓度与间距档位（自动适配深色/浅色主题）" : "Watermark Intensity & Density" }}</Label>
                    <div class="grid grid-cols-3 gap-1.5 rounded-md border bg-muted/40 p-1 text-xs">
                      <button type="button" class="h-7 rounded px-2 font-medium cursor-pointer transition-colors" :class="watermarkDraft.density === 'subtle' ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'" @click="setWatermarkDensity('subtle')">
                        {{ isZh ? "轻量 (推荐)" : "Subtle" }}
                      </button>
                      <button type="button" class="h-7 rounded px-2 font-medium cursor-pointer transition-colors" :class="watermarkDraft.density === 'medium' ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'" @click="setWatermarkDensity('medium')">
                        {{ isZh ? "标准" : "Medium" }}
                      </button>
                      <button type="button" class="h-7 rounded px-2 font-medium cursor-pointer transition-colors" :class="watermarkDraft.density === 'strong' ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'" @click="setWatermarkDensity('strong')">
                        {{ isZh ? "醒目" : "Strong" }}
                      </button>
                    </div>
                  </div>
                </div>

                <div class="pt-1 flex items-center justify-end gap-2 border-t">
                  <Button size="sm" class="h-8 px-4 text-xs" :disabled="watermarkSaving" @click="handleSaveWatermarkSettings">
                    <Loader2 v-if="watermarkSaving" class="h-3.5 w-3.5 animate-spin mr-1.5" />
                    <Sparkles v-else class="h-3.5 w-3.5 mr-1.5" />
                    {{ isZh ? "保存并应用水印策略" : "Save Watermark Policy" }}
                  </Button>
                </div>
              </div>

              <div class="col-span-12 lg:col-span-6 border rounded-lg p-4 flex flex-col gap-2.5 bg-background">
                <div class="flex items-center justify-between text-xs">
                  <span class="font-semibold">{{ isZh ? "实时效果预览" : "Live Watermark Preview" }}</span>
                  <Badge variant="secondary" class="rounded px-2 py-0.5 text-[11px]" :class="watermarkDraft.enabled ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-muted text-muted-foreground'">
                    {{ watermarkDraft.enabled ? (isZh ? "水印开启中" : "Watermark Active") : isZh ? "水印已关闭" : "Watermark Off" }}
                  </Badge>
                </div>
                <div class="relative flex-1 min-h-[240px] overflow-hidden rounded-md border bg-background p-3.5 font-mono text-xs space-y-3">
                  <div class="space-y-1 text-[11px]">
                    <div class="text-sky-600 dark:text-sky-400">SELECT user_id, phone, total_amount, created_at</div>
                    <div class="text-sky-600 dark:text-sky-400">FROM prod_orders.t_payment_records LIMIT 3;</div>
                  </div>
                  <table class="w-full border-collapse border text-[11px]">
                    <thead class="bg-muted/60 text-left text-muted-foreground">
                      <tr>
                        <th class="border px-2 py-1">user_id</th>
                        <th class="border px-2 py-1">phone</th>
                        <th class="border px-2 py-1">total_amount</th>
                        <th class="border px-2 py-1">created_at</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td class="border px-2 py-1">104920</td>
                        <td class="border px-2 py-1">13810928841</td>
                        <td class="border px-2 py-1">12,480.00</td>
                        <td class="border px-2 py-1">2026-12-24 09:42:11</td>
                      </tr>
                      <tr>
                        <td class="border px-2 py-1">104921</td>
                        <td class="border px-2 py-1">13900157723</td>
                        <td class="border px-2 py-1">5,960.00</td>
                        <td class="border px-2 py-1">2026-12-24 09:45:03</td>
                      </tr>
                      <tr>
                        <td class="border px-2 py-1">104922</td>
                        <td class="border px-2 py-1">18621049918</td>
                        <td class="border px-2 py-1">39,200.00</td>
                        <td class="border px-2 py-1">2026-12-24 09:51:47</td>
                      </tr>
                    </tbody>
                  </table>
                  <TeamScreenWatermark preview-only :user="currentUser" :client-ip="clientIp || '10.24.8.15'" :settings="watermarkDraft" />
                </div>
              </div>
            </div>
          </div>

          <!-- TAB 7: MY ACCESS & PASSWORD (ALL ROLES) -->
          <div v-else-if="activeTab === 'profile'" class="flex-1 min-h-0 flex flex-col lg:flex-row lg:items-start gap-4 overflow-y-auto lg:overflow-hidden">
            <!-- Compact Left Account & Password Rail -->
            <div class="w-full lg:w-64 xl:w-[272px] shrink-0 lg:max-h-full lg:overflow-y-auto rounded-lg border bg-muted/10 p-3.5 space-y-3" :class="currentUser?.mustChangePassword ? 'border-amber-500/45 ring-1 ring-amber-500/20' : ''">
              <div v-if="currentUser" class="space-y-1.5 border-b pb-3">
                <div class="flex items-center justify-between gap-2">
                  <span class="truncate text-xs font-semibold text-foreground">{{ currentUser.displayName || currentUser.username }}</span>
                  <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px] font-semibold shrink-0" :class="roleBadgeClass(currentUser.role)">{{ shortRoleBadge(currentUser.role) }}</Badge>
                </div>
                <div class="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-[11px] text-muted-foreground">
                  <span class="truncate font-mono">@{{ currentUser.username }}</span>
                  <span v-if="clientIp" class="font-mono">IP: {{ clientIp }}</span>
                </div>
              </div>

              <div v-if="currentUser?.mustChangePassword" class="rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-700 dark:text-amber-300 leading-relaxed">
                {{ isZh ? "管理员已要求您在本次登录后修改初始密码。" : "Administrator requires you to change your password." }}
              </div>

              <div class="space-y-2.5">
                <div class="text-xs font-semibold flex items-center gap-1.5 text-foreground">
                  <KeyRound class="h-3.5 w-3.5 text-primary shrink-0" />
                  <span>{{ isZh ? "修改我的登录密码" : "Change My Password" }}</span>
                </div>
                <div class="space-y-1">
                  <Label class="text-xs text-muted-foreground">{{ isZh ? "当前密码" : "Current Password" }}</Label>
                  <PasswordInput v-model="oldPassword" :placeholder="isZh ? '输入当前密码' : 'Current password'" inputClass="h-8 text-xs bg-background" />
                </div>
                <div class="space-y-1">
                  <Label class="text-xs text-muted-foreground">{{ isZh ? "新密码 (至少 8 位)" : "New Password (min 8 chars)" }}</Label>
                  <PasswordInput v-model="newOwnPassword" :placeholder="isZh ? '输入新密码' : 'New password'" inputClass="h-8 text-xs bg-background" />
                </div>
                <div class="space-y-1">
                  <Label class="text-xs text-muted-foreground">{{ isZh ? "确认新密码" : "Confirm New Password" }}</Label>
                  <PasswordInput v-model="confirmOwnPassword" :placeholder="isZh ? '再次输入新密码' : 'Confirm new password'" inputClass="h-8 text-xs bg-background" @keydown.enter.prevent="handleChangeOwnPassword" />
                </div>
                <p v-if="ownPasswordValidationMsg" class="text-[11px] text-destructive">{{ ownPasswordValidationMsg }}</p>
                <Button class="w-full h-8 text-xs" :disabled="loading || !oldPassword || newOwnPassword.length < 8 || newOwnPassword !== confirmOwnPassword" @click="handleChangeOwnPassword">
                  <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1.5" />
                  {{ isZh ? "更新密码" : "Update Password" }}
                </Button>
              </div>
            </div>

            <!-- Spacious Right Main Pane: Effective DB Authorizations + Personal MCP Access -->
            <div class="flex-1 min-w-0 lg:h-full lg:min-h-0 flex flex-col gap-3.5 lg:overflow-y-auto">
              <!-- Card 1: My Effective Database Authorizations -->
              <div class="rounded-lg border bg-background overflow-hidden shrink-0">
                <div class="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-3.5 py-2.5">
                  <div class="flex flex-wrap items-center gap-2">
                    <div class="text-sm font-semibold flex items-center gap-1.5">
                      <UserCheck class="h-4 w-4 text-primary shrink-0" />
                      <span>{{ isZh ? "我当前的有效数据库授权" : "My Effective Database Authorizations" }}</span>
                    </div>
                    <template v-if="currentUser?.role !== 'auditor' && allEffectiveGrantItems.length > 0">
                      <Badge variant="secondary" class="rounded px-2 py-0.5 text-[11px] font-normal">
                        {{ isZh ? `${allEffectiveGrantItems.length} 个连接 · ${totalEffectiveScopeCount} 项范围` : `${allEffectiveGrantItems.length} Connections · ${totalEffectiveScopeCount} Scopes` }}
                      </Badge>
                      <Badge v-if="currentUser?.role === 'admin'" variant="outline" class="rounded border-primary/35 bg-primary/5 px-2 py-0.5 text-[11px] text-primary">
                        {{ isZh ? "管理员全局权限" : "Admin Full Access" }}
                      </Badge>
                      <Badge v-if="hasTemporaryMyGrants" variant="secondary" class="rounded bg-sky-500/15 text-sky-600 dark:text-sky-400 px-2 py-0.5 text-[11px]">
                        <Clock class="h-3 w-3 inline mr-1" />
                        {{ isZh ? "含限时授权" : "Includes Temp Grants" }}
                      </Badge>
                    </template>
                  </div>

                  <div v-if="currentUser?.role !== 'auditor'" class="flex items-center gap-2">
                    <Input v-if="allEffectiveGrantItems.length > 3" v-model="myGrantsSearchQuery" :placeholder="isZh ? '过滤连接或数据库...' : 'Filter connection or DB...'" class="h-7 w-44 text-xs bg-background" />
                    <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs" :disabled="refreshingMyGrants || loading" @click="handleRefreshMyAccess">
                      <RefreshCw class="h-3 w-3 mr-1" :class="{ 'animate-spin': refreshingMyGrants }" />
                      {{ isZh ? "刷新" : "Refresh" }}
                    </Button>
                  </div>
                </div>

                <div v-if="currentUser?.role === 'auditor'" class="p-4 text-xs text-muted-foreground">
                  {{ isZh ? "当前账号为独立审计员 (auditor)，仅查看全团队执行审计与校验哈希链，不分配业务库执行权限。" : "Auditor role has read-only access to team audit logs and hash-chain verification." }}
                </div>
                <div v-else-if="allEffectiveGrantItems.length === 0" class="p-4 text-xs text-muted-foreground">
                  {{ isZh ? "当前暂无已分配的数据库连接权限，请联系管理员为您或所在用户组分配权限。" : "No database connections granted yet. Contact your administrator." }}
                </div>
                <div v-else-if="filteredEffectiveGrantItems.length === 0" class="p-6 text-center text-xs text-muted-foreground">
                  {{ isZh ? "未找到匹配的连接或数据库授权范围" : "No matching connection or database scopes" }}
                </div>
                <div v-else class="overflow-x-auto">
                  <table class="w-full min-w-[600px] text-xs">
                    <thead class="bg-muted/50 border-b text-left text-muted-foreground">
                      <tr>
                        <th class="px-3.5 py-2 font-medium whitespace-nowrap w-[27%]">{{ isZh ? "数据库连接" : "Connection" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap w-[21%]">{{ isZh ? "授权库范围" : "Database Scope" }}</th>
                        <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "允许的操作许可" : "Allowed Actions" }}</th>
                        <th class="px-3.5 py-2 font-medium text-right whitespace-nowrap w-[148px]">{{ isZh ? "授权时效" : "Validity" }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <template v-for="item in filteredEffectiveGrantItems" :key="item.connectionId">
                        <tr v-for="(scope, scopeIdx) in item.scopes" :key="`${item.connectionId}-${scope.key}`" class="border-b last:border-b-0 hover:bg-muted/30">
                          <td v-if="scopeIdx === 0" :rowspan="item.scopes.length" class="px-3.5 py-2.5 align-top" :class="item.scopes.length > 1 ? 'border-r bg-muted/5' : ''">
                            <div class="flex items-start gap-2 min-w-0">
                              <span v-if="item.dbType" class="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center overflow-hidden">
                                <DatabaseIcon :dbType="item.dbType" class="h-4 w-4" />
                              </span>
                              <div class="min-w-0 flex-1 space-y-1">
                                <TruncatedTextTooltip :text="item.connectionName" class="block max-w-[230px] xl:max-w-[300px] font-medium text-foreground" />
                                <div v-if="item.engineLabel || item.isHistorical" class="flex flex-wrap items-center gap-1">
                                  <span v-if="item.engineLabel" class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground whitespace-nowrap">{{ item.engineLabel }}</span>
                                  <span v-if="item.isHistorical" class="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400 whitespace-nowrap">{{ isZh ? "历史连接" : "Historical" }}</span>
                                </div>
                              </div>
                            </div>
                          </td>
                          <td class="px-3 py-2.5 align-middle">
                            <Badge v-if="scope.isWildcard" variant="outline" class="rounded border-primary/30 bg-primary/5 px-2 py-0.5 font-mono text-[11px] font-medium text-foreground whitespace-nowrap"> * {{ isZh ? "全部数据库" : "All Databases" }} </Badge>
                            <TruncatedTextTooltip v-else :text="scope.database" class="block max-w-[180px] xl:max-w-[240px] font-mono font-medium text-foreground" />
                            <div v-if="scope.objectScopeLabel" class="mt-0.5 max-w-[240px] truncate font-mono text-[10px] text-primary/85" :title="scope.objectScopeLabel">↳ {{ scope.objectScopeLabel }}</div>
                          </td>
                          <td class="px-3 py-2.5 align-middle">
                            <div class="flex flex-wrap items-center gap-1.5">
                              <Badge
                                v-for="act in scope.actions"
                                :key="`${scope.key}-${act.key}`"
                                variant="secondary"
                                class="rounded px-2 py-0.5 text-[11px] font-medium whitespace-nowrap"
                                :class="act.tone === 'elevated' ? 'bg-amber-500/12 text-amber-700 dark:text-amber-300' : 'bg-primary/10 text-primary'"
                              >
                                <span>{{ act.label }}</span>
                                <span class="ml-1 font-mono text-[10px] opacity-75">{{ act.code }}</span>
                              </Badge>
                              <Badge variant="secondary" class="rounded px-2 py-0.5 text-[11px] font-medium whitespace-nowrap" :class="clearanceBadgeClass(scope.clearanceLevel)">
                                {{ clearanceShortLabel(scope.clearanceLevel) }}
                              </Badge>
                            </div>
                          </td>
                          <td class="px-3.5 py-2.5 text-right align-middle whitespace-nowrap">
                            <template v-if="scope.expiresAt != null">
                              <div class="inline-flex flex-col items-end gap-0.5">
                                <Badge variant="secondary" class="rounded px-2 py-0.5 text-[11px] font-medium whitespace-nowrap" :class="grantValidityBadgeClass(scope.expiresAt)">
                                  <Clock class="h-3 w-3 inline mr-1" />
                                  {{ formatGrantRemaining(scope.expiresAt) }}
                                </Badge>
                                <span class="font-mono text-[10px] text-muted-foreground">{{ isZh ? `至 ${formatShortDeadline(scope.expiresAt)}` : `Until ${formatShortDeadline(scope.expiresAt)}` }}</span>
                              </div>
                            </template>
                            <Badge v-else variant="secondary" class="rounded bg-muted text-muted-foreground px-2 py-0.5 text-[11px] font-normal whitespace-nowrap">
                              {{ isZh ? "长期有效" : "Permanent" }}
                            </Badge>
                          </td>
                        </tr>
                      </template>
                    </tbody>
                  </table>
                </div>
              </div>

              <!-- Card 2: Personal MCP Access & Tokens -->
              <div v-if="currentUser?.role !== 'auditor'" class="rounded-lg border bg-muted/10 p-3.5 space-y-3 shrink-0">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="text-sm font-semibold">{{ isZh ? "我的 MCP 访问权限与个人 Token" : "My MCP Access & Personal Tokens" }}</span>
                    <Badge variant="secondary" class="rounded px-2 py-0.5 text-[11px] font-medium" :class="mcpBadgeClass(myMcpState?.effectiveMcpMode ?? 'disabled')">
                      {{ mcpModeLabel(myMcpState?.effectiveMcpMode ?? "disabled") }}
                    </Badge>
                  </div>
                  <Badge v-if="myMcpState" variant="outline" class="rounded px-2 py-0.5 text-[11px]" :class="myMcpState.endpointEnabled ? 'border-emerald-500/40 text-emerald-600 dark:text-emerald-400' : 'text-muted-foreground'">
                    {{ myMcpState.endpointEnabled ? (isZh ? "/mcp 服务已启用" : "/mcp Enabled") : isZh ? "管理员未启用 /mcp" : "/mcp Disabled" }}
                  </Badge>
                </div>

                <p class="text-xs text-muted-foreground leading-relaxed">
                  {{
                    myMcpState?.effectiveMcpMode === "disabled" || !myMcpState
                      ? isZh
                        ? "当前账号尚未开通 MCP 权限。如需使用 Claude Code / Cursor 等 AI 客户端连接团队数据库，请联系管理员为您或所在用户组授权 MCP 权限。"
                        : "MCP access is not enabled for your account. Contact an administrator to grant MCP permission to your user or group."
                      : myMcpState.effectiveMcpMode === "read_only"
                        ? isZh
                          ? "当前档位为「仅只读」：MCP 可见的连接与数据库范围与上方有效授权完全一致，且所有通过 MCP 发起的操作均强制限制为只读查询，并纳入统一审计。"
                          : "Read-only MCP mode: visible connections and databases match your effective grants above, and all MCP operations are restricted to read-only queries and audited."
                        : isZh
                          ? "当前档位为「跟随用户权限」：MCP 可见的连接、数据库与允许的操作（查询 / 变更 / 结构）与您上方的有效数据库授权完全一致，所有 SQL 与命令均纳入统一审计。"
                          : "Follow User Perms mode: MCP visible connections, databases, and allowed actions match your effective grants above, with full execution auditing."
                  }}
                </p>

                <template v-if="myMcpState && myMcpState.effectiveMcpMode !== 'disabled'">
                  <div class="flex flex-wrap items-center gap-2">
                    <Input v-model="newMcpTokenName" class="h-8 w-56 text-xs bg-background" :placeholder="isZh ? 'Token 备注（如 Claude Code / Cursor）' : 'Token label (e.g. Claude Code)'" @keydown.enter.prevent="handleIssueMyMcpToken" />
                    <Button size="sm" class="h-8 px-3 text-xs" :disabled="loading" @click="handleIssueMyMcpToken">
                      <Plus class="h-3.5 w-3.5 mr-1" />
                      {{ isZh ? "生成个人 Token" : "Generate Personal Token" }}
                    </Button>
                    <Button size="sm" variant="outline" class="h-8 px-2.5 text-xs ml-auto" @click="showMcpClientConfig = !showMcpClientConfig">
                      {{ showMcpClientConfig ? (isZh ? "收起客户端配置" : "Hide Client Config") : isZh ? "查看客户端接入配置" : "Client Setup Config" }}
                    </Button>
                  </div>

                  <div v-if="newlyIssuedMcpToken" class="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-2.5 space-y-1.5 text-xs">
                    <div class="font-medium text-emerald-800 dark:text-emerald-200">
                      {{ isZh ? "新生成的个人 MCP Token（仅本次明文展示，请立即复制保存）：" : "Newly generated personal MCP token (shown only once — copy it now):" }}
                    </div>
                    <div class="flex items-center gap-2">
                      <code class="min-w-0 flex-1 overflow-x-auto rounded border bg-background px-2 py-1 font-mono text-xs">{{ newlyIssuedMcpToken.rawToken }}</code>
                      <Button type="button" size="sm" variant="outline" class="h-7 px-2.5 text-xs shrink-0" @click="copyNewlyIssuedMcpToken">
                        <Check v-if="rawMcpTokenCopied" class="h-3.5 w-3.5 mr-1 text-emerald-600" />
                        <Copy v-else class="h-3.5 w-3.5 mr-1" />
                        {{ isZh ? "复制" : "Copy" }}
                      </Button>
                    </div>
                  </div>

                  <McpHttpClientConfigPanel v-if="showMcpClientConfig" v-model:tab="mcpClientConfigTab" :endpoint="myMcpEndpointUrl" :access-token="newlyIssuedMcpToken?.rawToken ?? null" :copied-tab="mcpClientConfigCopiedTab" @copy="onCopyMcpClientConfig" />

                  <div v-if="myMcpState.tokens.length > 0" class="rounded-md border bg-background overflow-x-auto">
                    <table class="w-full min-w-[520px] text-xs">
                      <thead class="bg-muted/70 border-b text-left text-muted-foreground">
                        <tr>
                          <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "名称" : "Name" }}</th>
                          <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "Token 前缀" : "Prefix" }}</th>
                          <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "创建时间" : "Created" }}</th>
                          <th class="px-3 py-2 font-medium whitespace-nowrap">{{ isZh ? "最近使用" : "Last Used" }}</th>
                          <th class="px-3 py-2 font-medium text-right whitespace-nowrap">{{ isZh ? "操作" : "Action" }}</th>
                        </tr>
                      </thead>
                      <tbody>
                        <tr v-for="tok in myMcpState.tokens" :key="tok.id" class="border-b last:border-b-0">
                          <td class="px-3 py-2 font-medium">{{ tok.name }}</td>
                          <td class="px-3 py-2 font-mono text-muted-foreground whitespace-nowrap">{{ tok.tokenPrefix }}...</td>
                          <td class="px-3 py-2 text-muted-foreground whitespace-nowrap">{{ formatTimeSec(tok.createdAt) }}</td>
                          <td class="px-3 py-2 text-muted-foreground whitespace-nowrap">{{ tok.lastUsedAt ? formatTimeSec(tok.lastUsedAt) : isZh ? "未使用" : "Never" }}</td>
                          <td class="px-3 py-2 text-right whitespace-nowrap">
                            <Button size="sm" variant="ghost" class="h-6 px-2 text-xs text-destructive hover:text-destructive" :disabled="loading" @click="requestRevokeMyMcpToken(tok)">
                              {{ isZh ? "吊销" : "Revoke" }}
                            </Button>
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </template>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <DangerConfirmDialog
      v-model:open="confirmDialogOpen"
      :title="confirmDialogMeta.title"
      :message="confirmDialogMeta.message"
      :details-text="confirmDialogMeta.detailsText"
      :confirm-label="confirmDialogMeta.confirmLabel"
      :loading="loading"
      :close-on-confirm="false"
      @confirm="executeConfirmedDangerAction"
    />
  </div>
</template>
