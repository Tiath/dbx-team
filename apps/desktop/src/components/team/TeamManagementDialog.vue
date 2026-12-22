<script setup lang="ts">
// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { Check, CheckCircle2, Copy, Database, Download, History, KeyRound, Loader2, Pencil, Plus, RefreshCw, Shield, ShieldAlert, ShieldCheck, Trash2, UserCheck, Users } from "@lucide/vue";
import DangerConfirmDialog from "@/components/editor/DangerConfirmDialog.vue";
import DatabaseIcon from "@/components/icons/DatabaseIcon.vue";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import ErrorBanner from "@/components/ui/ErrorBanner.vue";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import LightTooltip from "@/components/ui/LightTooltip.vue";
import PasswordInput from "@/components/ui/PasswordInput.vue";
import { SearchableSelect } from "@/components/ui/searchable-select";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import TruncatedTextTooltip from "@/components/ui/TruncatedTextTooltip.vue";
import { useSqlHighlighter } from "@/composables/useSqlHighlighter";
import { useToast } from "@/composables/useToast";
import { copyToClipboard } from "@/lib/common/clipboard";
import type { AuthenticatedTeamUser, TeamRole } from "@/lib/startup/startupAuthentication";
import { buildAuditConnectionOptions, buildAuditEngineOptions, normalizeAuditDbType, resolveAuditEngineLabel, type AuditConnectionOption, type AuditEngineOption } from "@/lib/team/auditFilterOptions";
import {
  changeOwnPassword,
  createTeamGroup,
  createTeamUser,
  deleteConnectionGrant,
  deleteTeamGroup,
  deleteTeamUser,
  exportAuditCsv,
  fetchAuditFacets,
  fetchConnectionDatabases,
  fetchConnectionGrants,
  fetchConnectionsSummary,
  fetchMyGrants,
  fetchTeamGroups,
  fetchTeamSessions,
  fetchTeamUsers,
  queryAuditEvents,
  resetTeamUserPassword,
  revokeTeamSession,
  updateTeamGroup,
  updateTeamUser,
  upsertConnectionGrant,
  verifyAuditHashChain,
  type AdminConnectionSummary,
  type AuditChainVerifyResult,
  type AuditEvent,
  type AuditFacetsResponse,
  type AuditQueryFilter,
  type ConnectionGrant,
  type EffectiveConnectionAccess,
  type GrantSubjectType,
  type PermSet,
  type TeamGroup,
  type TeamSessionInfo,
  type TeamUser,
} from "@/lib/team/teamApi";

type TeamTabId = "audit" | "grants" | "users" | "groups" | "sessions" | "profile";

const props = defineProps<{
  open: boolean;
  active?: boolean;
  currentUser?: AuthenticatedTeamUser;
}>();

const emit = defineEmits<{
  "grants-changed": [];
  "password-changed": [];
}>();

type PendingDangerAction = { kind: "delete-user"; user: TeamUser } | { kind: "delete-group"; group: TeamGroup } | { kind: "delete-grant"; grant: ConnectionGrant } | { kind: "revoke-session"; session: TeamSessionInfo };

type PermFieldKey = keyof PermSet;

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

// IAM state
const users = ref<TeamUser[]>([]);
const groups = ref<TeamGroup[]>([]);
const connections = ref<AdminConnectionSummary[]>([]);
const grants = ref<ConnectionGrant[]>([]);
const sessions = ref<TeamSessionInfo[]>([]);
const myGrants = ref<EffectiveConnectionAccess[]>([]);

// Live database discovery cache per connection
const connectionDatabasesMap = ref<Record<string, string[]>>({});
const loadingDatabasesConnId = ref<string | null>(null);
const databaseDiscoveryError = ref("");

// Create User form
const newUsername = ref("");
const newDisplayName = ref("");
const newUserPassword = ref("");
const newUserRole = ref<TeamRole>("member");
const newUserMustChangePwd = ref(false);
const newUserGroupIds = ref<string[]>([]);
const openGrantAfterCreateUser = ref(true);

// Edit / Reset User Password & Inline User DB Permission Manager state
const resetPwdUserId = ref<string | null>(null);
const resetPwdValue = ref("");
const resetPwdMustChange = ref(false);
const editingUserGroupsId = ref<string | null>(null);
const editingUserGroupIds = ref<string[]>([]);

const managingPermsUserId = ref<string | null>(null);
const userEditingGrantId = ref<string | undefined>(undefined);
const userGrantConnectionId = ref("");
const userGrantAllDatabases = ref(false);
const userGrantSelectedDbs = ref<string[]>([]);
const userGrantCustomDbText = ref("");
const userGrantPerms = ref<PermSet>({
  canQuery: true,
  canDml: false,
  canDdl: false,
  canExport: false,
  canAdmin: false,
});

// Group form
const editingGroupId = ref<string | null>(null);
const groupName = ref("");
const groupDescription = ref("");
const groupMemberIds = ref<string[]>([]);

// Global Grant tab form & filters
const editingGrantId = ref<string | undefined>(undefined);
const grantSubjectType = ref<GrantSubjectType>("user");
const grantSubjectId = ref("");
const grantConnectionId = ref("");
const grantAllDatabases = ref(true);
const grantSelectedDbs = ref<string[]>([]);
const grantCustomDbText = ref("");
const grantPerms = ref<PermSet>({
  canQuery: true,
  canDml: false,
  canDdl: false,
  canExport: false,
  canAdmin: false,
});
const grantFilterSubjectKey = ref("");
const grantFilterConnectionId = ref("");

// Audit state
const auditItems = ref<AuditEvent[]>([]);
const auditTotal = ref(0);
const auditOffset = ref(0);
const auditLimit = 50;
const selectedAuditEvent = ref<AuditEvent | null>(null);
const verifyResult = ref<AuditChainVerifyResult | null>(null);
const auditFacets = ref<AuditFacetsResponse>({ dbTypes: [], connections: [] });
const auditFilterUsername = ref("");
const auditFilterCategory = ref("");
const auditFilterDbType = ref("");
const auditFilterConnectionId = ref("");
const auditFilterPerm = ref("");
const auditFilterDecision = ref("");
const auditFilterStatus = ref("");
const auditFilterKeyword = ref("");

const auditEngineOptions = computed<AuditEngineOption[]>(() => buildAuditEngineOptions(connections.value, auditFacets.value));
const auditEngineMap = computed(() => new Map(auditEngineOptions.value.map((item) => [item.dbType, item])));
const auditEngineSelectValues = computed<string[]>(() => ["", ...auditEngineOptions.value.map((item) => item.dbType)]);

const auditConnectionOptions = computed<AuditConnectionOption[]>(() => buildAuditConnectionOptions(connections.value, auditFacets.value, auditFilterDbType.value));
const allAuditConnectionMap = computed(() => new Map(buildAuditConnectionOptions(connections.value, auditFacets.value, "").map((item) => [item.id, item])));
const auditConnectionSelectValues = computed<string[]>(() => ["", ...auditConnectionOptions.value.map((item) => item.id)]);
const isNonDbAuditCategory = computed(() => auditFilterCategory.value === "auth" || auditFilterCategory.value === "management");

// Profile self password change
const oldPassword = ref("");
const newOwnPassword = ref("");
const confirmOwnPassword = ref("");

const availableTabs = computed<Array<{ id: TeamTabId; label: string }>>(() => {
  const list: Array<{ id: TeamTabId; label: string }> = [
    {
      id: "audit",
      label: canViewGlobalAudit.value ? (isZh.value ? "统一审计网关" : "Unified Audit Gateway") : isZh.value ? "我的执行审计" : "My Execution Audit",
    },
  ];
  if (isAdmin.value) {
    list.push({ id: "grants", label: isZh.value ? "数据库与操作授权" : "DB & Action Grants" }, { id: "users", label: isZh.value ? "用户管理" : "Users" }, { id: "groups", label: isZh.value ? "用户组管理" : "Groups" }, { id: "sessions", label: isZh.value ? "在线会话" : "Active Sessions" });
  }
  list.push({ id: "profile", label: isZh.value ? "我的权限与密码" : "My Access & Password" });
  return list;
});

const filteredGrants = computed<ConnectionGrant[]>(() => {
  return grants.value.filter((item) => {
    if (grantFilterConnectionId.value && item.connectionId !== grantFilterConnectionId.value) {
      return false;
    }
    if (grantFilterSubjectKey.value && `${item.subjectType}:${item.subjectId}` !== grantFilterSubjectKey.value) {
      return false;
    }
    return true;
  });
});

function clearMessages() {
  errorMsg.value = "";
}

function notifySuccess(msg: string) {
  toast(msg, 3000);
}

const grantPermItems = computed<Array<{ key: PermFieldKey; shortLabel: string; title: string; desc: string }>>(() => [
  {
    key: "canQuery",
    shortLabel: isZh.value ? "查询 (query)" : "Query",
    title: isZh.value ? "数据查询 (query)" : "Query",
    desc: isZh.value ? "SELECT / EXPLAIN / 浏览表与键值" : "SELECT / EXPLAIN / browse data",
  },
  {
    key: "canDml",
    shortLabel: isZh.value ? "变更 (dml)" : "DML",
    title: isZh.value ? "数据变更 (dml)" : "DML",
    desc: isZh.value ? "INSERT / UPDATE / DELETE / 数据导入与写入" : "INSERT / UPDATE / DELETE / import",
  },
  {
    key: "canDdl",
    shortLabel: isZh.value ? "结构 (ddl)" : "DDL",
    title: isZh.value ? "结构变更 (ddl)" : "DDL",
    desc: isZh.value ? "CREATE / ALTER / DROP / TRUNCATE / 索引" : "CREATE / ALTER / DROP / TRUNCATE",
  },
  {
    key: "canExport",
    shortLabel: isZh.value ? "导出 (export)" : "Export",
    title: isZh.value ? "数据导出 (export)" : "Export",
    desc: isZh.value ? "结果集导出 / 整表导出 / 库备份下载" : "Export & download files",
  },
  {
    key: "canAdmin",
    shortLabel: isZh.value ? "高危运维 (admin)" : "Admin",
    title: isZh.value ? "高危与运维 (admin)" : "Admin Ops",
    desc: isZh.value ? "GRANT / KILL / FLUSHDB / CONFIG / runCommand" : "GRANT / KILL / FLUSHDB / runCommand",
  },
]);

const highlightedSelectedStatement = computed<string>(() => (selectedAuditEvent.value ? highlightSql(selectedAuditEvent.value.statementText) : ""));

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
        ? `授权对象：${subjectLabel(g.subjectType, g.subjectId)}\n数据库连接：${connectionLabel(g.connectionId)}\n数据库范围：${g.allDatabases ? "*" : g.databases.join(", ")}\n操作许可：${shortPermCodes(g.perms)}`
        : `Subject: ${subjectLabel(g.subjectType, g.subjectId)}\nConnection: ${connectionLabel(g.connectionId)}\nDatabases: ${g.allDatabases ? "*" : g.databases.join(", ")}\nActions: ${shortPermCodes(g.perms)}`,
      confirmLabel: isZh.value ? "确认撤销" : "Revoke Grant",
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

function roleLabel(role: string): string {
  if (role === "admin") return isZh.value ? "管理员 (admin)" : "Admin";
  if (role === "auditor") return isZh.value ? "审计员 (auditor)" : "Auditor";
  return isZh.value ? "成员 (member)" : "Member";
}

function roleBadgeClass(role: string): string {
  if (role === "admin") return "bg-primary/15 text-primary";
  if (role === "auditor") return "bg-amber-500/15 text-amber-600 dark:text-amber-400";
  return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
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

const ALL_SELECT_VALUE = "__all__";
const teamSelectTriggerClass = "cursor-pointer gap-2 pr-2.5 text-xs [&>svg]:size-3.5 [&[data-state=open]>svg]:rotate-180 [&>svg]:transition-transform [&>svg]:duration-150";
const teamSearchableTriggerClass = "cursor-pointer gap-2 pr-2.5 text-xs [&[data-state=open]>svg]:rotate-180 [&>svg]:transition-transform [&>svg]:duration-150";

const activeConnectionMap = computed(() => new Map(connections.value.map((c) => [c.id, c])));
const activeConnectionOptionValues = computed<string[]>(() => connections.value.map((c) => c.id));
const grantSubjectOptionValues = computed<string[]>(() => (grantSubjectType.value === "user" ? users.value.map((u) => u.id) : groups.value.map((g) => g.id)));
const grantFilterSubjectValues = computed<string[]>(() => ["", ...users.value.map((u) => `user:${u.id}`), ...groups.value.map((g) => `group:${g.id}`)]);
const grantFilterConnectionValues = computed<string[]>(() => ["", ...connections.value.map((c) => c.id)]);

function activeConnectionOptionText(id: string): string {
  if (!id) return isZh.value ? "请选择数据库连接" : "Select connection";
  const conn = activeConnectionMap.value.get(id);
  return conn ? `${conn.name} [${engineLabel(conn.dbType)}]` : id;
}

function grantSubjectOptionText(id: string): string {
  if (!id) return grantSubjectType.value === "user" ? (isZh.value ? "请选择团队用户" : "Select user") : isZh.value ? "请选择用户组" : "Select group";
  if (grantSubjectType.value === "user") {
    const u = users.value.find((item) => item.id === id);
    return u ? `${u.displayName || u.username} (@${u.username} · ${u.role})` : id;
  }
  const g = groups.value.find((item) => item.id === id);
  return g ? `${g.name} (${g.memberUserIds.length})` : id;
}

function grantFilterSubjectText(key: string): string {
  if (!key) return isZh.value ? "全部用户与分组" : "All Users & Groups";
  if (key.startsWith("user:")) {
    return subjectLabel("user", key.slice(5));
  }
  if (key.startsWith("group:")) {
    return subjectLabel("group", key.slice(6));
  }
  return key;
}

function grantFilterConnectionText(id: string): string {
  if (!id) return isZh.value ? "全部数据库连接" : "All Connections";
  return activeConnectionOptionText(id);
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

function shortConnectionName(connectionId: string): string {
  return connections.value.find((c) => c.id === connectionId)?.name ?? connectionId;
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

function directGrantsForUser(userId: string): ConnectionGrant[] {
  return grants.value.filter((g) => g.subjectType === "user" && g.subjectId === userId);
}

function inheritedGroupGrantsForUser(user: TeamUser): Array<{ groupName: string; grant: ConnectionGrant }> {
  if (!user.groupIds.length) return [];
  const out: Array<{ groupName: string; grant: ConnectionGrant }> = [];
  for (const gid of user.groupIds) {
    const grp = groups.value.find((g) => g.id === gid);
    const groupName = grp?.name ?? gid;
    for (const g of grants.value) {
      if (g.subjectType === "group" && g.subjectId === gid) {
        out.push({ groupName, grant: g });
      }
    }
  }
  return out;
}

function parseDatabaseTokens(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0 && item !== "*");
}

function mergeDatabaseCandidates(connectionId: string, selected: string[]): string[] {
  const discovered = connectionDatabasesMap.value[connectionId] ?? [];
  const seen = new Set<string>();
  const merged: string[] = [];
  for (const name of [...discovered, ...selected]) {
    const trimmed = name.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(trimmed);
    }
  }
  return merged;
}

async function loadConnectionDatabases(connectionId: string, force = false) {
  if (!connectionId || !isAdmin.value) return;
  if (!force && connectionDatabasesMap.value[connectionId]) return;
  loadingDatabasesConnId.value = connectionId;
  databaseDiscoveryError.value = "";
  try {
    const res = await fetchConnectionDatabases(connectionId);
    connectionDatabasesMap.value = {
      ...connectionDatabasesMap.value,
      [connectionId]: res.databases,
    };
  } catch (err) {
    databaseDiscoveryError.value = err instanceof Error ? err.message : String(err);
  } finally {
    if (loadingDatabasesConnId.value === connectionId) {
      loadingDatabasesConnId.value = null;
    }
  }
}

function addCustomDatabasesToList(target: string[], rawInput: string): string[] {
  const additions = parseDatabaseTokens(rawInput);
  if (additions.length === 0) return target;
  const next = [...target];
  for (const db of additions) {
    if (!next.some((existing) => existing.toLowerCase() === db.toLowerCase())) {
      next.push(db);
    }
  }
  return next;
}

function appendGrantCustomDbs() {
  grantSelectedDbs.value = addCustomDatabasesToList(grantSelectedDbs.value, grantCustomDbText.value);
  grantCustomDbText.value = "";
}

function appendUserGrantCustomDbs() {
  userGrantSelectedDbs.value = addCustomDatabasesToList(userGrantSelectedDbs.value, userGrantCustomDbText.value);
  userGrantCustomDbText.value = "";
}

const grantCandidateDbs = computed<string[]>(() => mergeDatabaseCandidates(grantConnectionId.value, grantSelectedDbs.value));
const userCandidateDbs = computed<string[]>(() => mergeDatabaseCandidates(userGrantConnectionId.value, userGrantSelectedDbs.value));

function selectAllGrantCandidates() {
  grantSelectedDbs.value = [...grantCandidateDbs.value];
}

function selectAllUserGrantCandidates() {
  userGrantSelectedDbs.value = [...userCandidateDbs.value];
}

function clearGrantFilters() {
  grantFilterSubjectKey.value = "";
  grantFilterConnectionId.value = "";
}

function openAndEditUserDirectGrant(user: TeamUser, grant: ConnectionGrant) {
  resetPwdUserId.value = null;
  managingPermsUserId.value = user.id;
  startEditUserInlineGrant(grant);
}

watch([grantConnectionId, grantAllDatabases], ([cid, isAll]) => {
  if (cid && !isAll) {
    void loadConnectionDatabases(cid, false);
  }
});

watch([userGrantConnectionId, userGrantAllDatabases, managingPermsUserId], ([cid, isAll, uid]) => {
  if (uid && cid && !isAll) {
    void loadConnectionDatabases(cid, false);
  }
});

function buildAuditFilter(): AuditQueryFilter {
  return {
    username: canViewGlobalAudit.value && auditFilterUsername.value.trim() ? auditFilterUsername.value.trim() : undefined,
    category: auditFilterCategory.value || undefined,
    dbType: auditFilterDbType.value || undefined,
    connectionId: auditFilterConnectionId.value || undefined,
    operationPerm: auditFilterPerm.value || undefined,
    decision: auditFilterDecision.value || undefined,
    status: auditFilterStatus.value || undefined,
    keyword: auditFilterKeyword.value.trim() || undefined,
    limit: auditLimit,
    offset: auditOffset.value,
  };
}

async function loadAuditFilterContext() {
  const [loadedConns, loadedFacets] = await Promise.all([fetchConnectionsSummary().catch(() => [] as AdminConnectionSummary[]), fetchAuditFacets().catch(() => ({ dbTypes: [], connections: [] }) as AuditFacetsResponse)]);
  connections.value = loadedConns;
  auditFacets.value = loadedFacets;
  if (isAdmin.value && !grantConnectionId.value && loadedConns.length > 0) {
    grantConnectionId.value = loadedConns[0]!.id;
  }
}

async function loadAuditPage(resetOffset = false) {
  if (resetOffset) auditOffset.value = 0;
  loading.value = true;
  clearMessages();
  try {
    const page = await queryAuditEvents(buildAuditFilter());
    auditItems.value = page.items;
    auditTotal.value = page.total;
    if (selectedAuditEvent.value) {
      selectedAuditEvent.value = page.items.find((item) => item.eventId === selectedAuditEvent.value?.eventId) ?? page.items[0] ?? null;
    } else {
      selectedAuditEvent.value = page.items[0] ?? null;
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function loadAdminData() {
  if (!isAdmin.value) return;
  loading.value = true;
  clearMessages();
  try {
    const [loadedUsers, loadedGroups, loadedConns, loadedGrants, loadedSessions] = await Promise.all([fetchTeamUsers(), fetchTeamGroups(), fetchConnectionsSummary(), fetchConnectionGrants(), fetchTeamSessions()]);
    users.value = loadedUsers;
    groups.value = loadedGroups;
    connections.value = loadedConns;
    grants.value = loadedGrants;
    sessions.value = loadedSessions;
    if (!grantConnectionId.value && loadedConns.length > 0) {
      grantConnectionId.value = loadedConns[0]!.id;
    }
    if (!userGrantConnectionId.value && loadedConns.length > 0) {
      userGrantConnectionId.value = loadedConns[0]!.id;
    }
    syncDefaultGrantSubject();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function loadProfileGrants() {
  try {
    myGrants.value = await fetchMyGrants();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  }
}

function syncDefaultGrantSubject() {
  if (grantSubjectType.value === "user") {
    const nonAdminUsers = users.value.filter((u) => u.role === "member");
    if (!grantSubjectId.value || !users.value.some((u) => u.id === grantSubjectId.value)) {
      grantSubjectId.value = nonAdminUsers[0]?.id ?? users.value[0]?.id ?? "";
    }
  } else if (!grantSubjectId.value || !groups.value.some((g) => g.id === grantSubjectId.value)) {
    grantSubjectId.value = groups.value[0]?.id ?? "";
  }
}

function handleSwitchGrantSubjectType(nextType: GrantSubjectType) {
  if (grantSubjectType.value === nextType) return;
  grantSubjectType.value = nextType;
  grantSubjectId.value = "";
  syncDefaultGrantSubject();
}

const initializedOnce = ref(false);

watch(
  () => props.open,
  async (open) => {
    if (!open) {
      initializedOnce.value = false;
      return;
    }
    clearMessages();
    verifyResult.value = null;
    if (props.currentUser?.mustChangePassword) {
      activeTab.value = "profile";
    } else if (!availableTabs.value.some((tab) => tab.id === activeTab.value)) {
      activeTab.value = "audit";
    }
    await Promise.all([loadAuditFilterContext(), loadAuditPage(true), loadProfileGrants(), isAdmin.value ? loadAdminData() : Promise.resolve()]);
    initializedOnce.value = true;
  },
  { immediate: true },
);

watch(
  () => props.active,
  async (active) => {
    if (!active || !props.open || !initializedOnce.value) return;
    try {
      const [, page] = await Promise.all([loadAuditFilterContext(), queryAuditEvents(buildAuditFilter())]);
      auditItems.value = page.items;
      auditTotal.value = page.total;
      if (selectedAuditEvent.value) {
        selectedAuditEvent.value = page.items.find((item) => item.eventId === selectedAuditEvent.value?.eventId) ?? page.items[0] ?? null;
      } else {
        selectedAuditEvent.value = page.items[0] ?? null;
      }
    } catch {
      /* keep current audit list on transient background refresh error */
    }
  },
);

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
  auditFilterKeyword.value = "";
  void loadAuditPage(true);
}

function toggleArrayItem(target: string[], id: string): string[] {
  return target.includes(id) ? target.filter((item) => item !== id) : [...target, id];
}

async function handleCreateUser() {
  if (!newUsername.value.trim() || !newUserPassword.value) return;
  const createdRole = newUserRole.value;
  const shouldOpenPerms = openGrantAfterCreateUser.value && createdRole === "member";
  loading.value = true;
  clearMessages();
  try {
    const created = await createTeamUser({
      username: newUsername.value.trim(),
      displayName: newDisplayName.value.trim() || newUsername.value.trim(),
      password: newUserPassword.value,
      role: createdRole,
      enabled: true,
      mustChangePassword: newUserMustChangePwd.value,
      groupIds: newUserGroupIds.value,
    });
    newUsername.value = "";
    newDisplayName.value = "";
    newUserPassword.value = "";
    newUserRole.value = "member";
    newUserMustChangePwd.value = false;
    newUserGroupIds.value = [];
    await loadAdminData();
    if (shouldOpenPerms) {
      openUserPermsDrawer(created);
      notifySuccess(isZh.value ? `用户 ${created.username} 创建成功，请在展开面板配置具体数据库权限` : `User ${created.username} created. Configure database permissions below.`);
    } else {
      notifySuccess(isZh.value ? "用户创建成功" : "User created");
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleToggleUserEnabled(user: TeamUser) {
  loading.value = true;
  clearMessages();
  try {
    await updateTeamUser(user.id, { enabled: !user.enabled });
    await loadAdminData();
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
    if (nextRole !== "member" && managingPermsUserId.value === user.id) {
      managingPermsUserId.value = null;
    }
    await loadAdminData();
    emit("grants-changed");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function startEditUserGroups(user: TeamUser) {
  editingUserGroupsId.value = user.id;
  editingUserGroupIds.value = [...user.groupIds];
}

async function saveEditUserGroups(userId: string) {
  loading.value = true;
  clearMessages();
  try {
    await updateTeamUser(userId, { groupIds: editingUserGroupIds.value });
    editingUserGroupsId.value = null;
    await loadAdminData();
    emit("grants-changed");
    notifySuccess(isZh.value ? "用户分组已更新" : "User groups updated");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function resetUserInlineGrantForm(defaultConnId?: string) {
  userEditingGrantId.value = undefined;
  userGrantConnectionId.value = defaultConnId ?? connections.value[0]?.id ?? "";
  userGrantAllDatabases.value = false;
  userGrantSelectedDbs.value = [];
  userGrantCustomDbText.value = "";
  userGrantPerms.value = {
    canQuery: true,
    canDml: false,
    canDdl: false,
    canExport: false,
    canAdmin: false,
  };
}

function openUserPermsDrawer(user: TeamUser) {
  if (managingPermsUserId.value === user.id) {
    managingPermsUserId.value = null;
    return;
  }
  resetPwdUserId.value = null;
  managingPermsUserId.value = user.id;
  const userDirect = directGrantsForUser(user.id);
  if (userDirect.length > 0) {
    startEditUserInlineGrant(userDirect[0]!);
  } else {
    resetUserInlineGrantForm();
  }
}

function startEditUserInlineGrant(grant: ConnectionGrant) {
  userEditingGrantId.value = grant.id;
  userGrantConnectionId.value = grant.connectionId;
  userGrantAllDatabases.value = grant.allDatabases;
  userGrantSelectedDbs.value = [...grant.databases];
  userGrantCustomDbText.value = "";
  userGrantPerms.value = { ...grant.perms };
  if (!grant.allDatabases && grant.connectionId) {
    void loadConnectionDatabases(grant.connectionId, false);
  }
}

async function handleSaveUserInlineGrant(user: TeamUser) {
  if (!userGrantConnectionId.value) {
    errorMsg.value = isZh.value ? "请先选择一个数据库连接" : "Please select a database connection";
    return;
  }
  const databases = userGrantAllDatabases.value ? [] : addCustomDatabasesToList(userGrantSelectedDbs.value, userGrantCustomDbText.value);
  if (!userGrantAllDatabases.value && databases.length === 0) {
    errorMsg.value = isZh.value ? "请勾选或输入至少一个具体数据库（或开启全部数据库 *）" : "Select or enter at least one database, or enable All Databases (*)";
    return;
  }
  if (!userGrantPerms.value.canQuery && !userGrantPerms.value.canDml && !userGrantPerms.value.canDdl && !userGrantPerms.value.canExport && !userGrantPerms.value.canAdmin) {
    errorMsg.value = isZh.value ? "请至少勾选一项操作行为许可" : "Select at least one operation permission";
    return;
  }
  loading.value = true;
  clearMessages();
  try {
    const saved = await upsertConnectionGrant({
      id: userEditingGrantId.value,
      connectionId: userGrantConnectionId.value,
      subjectType: "user",
      subjectId: user.id,
      allDatabases: userGrantAllDatabases.value,
      databases,
      perms: { ...userGrantPerms.value },
    });
    userGrantCustomDbText.value = "";
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    startEditUserInlineGrant(saved);
    emit("grants-changed");
    notifySuccess(isZh.value ? `已更新用户 ${user.username} 的数据库权限` : `Updated database permissions for ${user.username}`);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function jumpToGrantsTabForUser(user: TeamUser) {
  grantFilterSubjectKey.value = `user:${user.id}`;
  grantFilterConnectionId.value = "";
  grantSubjectType.value = "user";
  grantSubjectId.value = user.id;
  activeTab.value = "grants";
  clearMessages();
}

async function handleConfirmResetPassword(userId: string) {
  if (!resetPwdValue.value) return;
  loading.value = true;
  clearMessages();
  try {
    await resetTeamUserPassword(userId, resetPwdValue.value, resetPwdMustChange.value);
    resetPwdUserId.value = null;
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

async function executeConfirmedDangerAction() {
  const action = pendingDangerAction.value;
  if (!action) return;
  loading.value = true;
  clearMessages();
  try {
    if (action.kind === "delete-user") {
      await deleteTeamUser(action.user.id);
      if (managingPermsUserId.value === action.user.id) managingPermsUserId.value = null;
      await loadAdminData();
      notifySuccess(isZh.value ? `已删除用户 ${action.user.username}` : `Deleted user ${action.user.username}`);
    } else if (action.kind === "delete-group") {
      await deleteTeamGroup(action.group.id);
      if (editingGroupId.value === action.group.id) resetGroupForm();
      await loadAdminData();
      emit("grants-changed");
      notifySuccess(isZh.value ? `已删除用户组 ${action.group.name}` : `Deleted group ${action.group.name}`);
    } else if (action.kind === "delete-grant") {
      const grantId = action.grant.id;
      await deleteConnectionGrant(grantId);
      if (editingGrantId.value === grantId) resetGrantForm();
      if (userEditingGrantId.value === grantId) resetUserInlineGrantForm(userGrantConnectionId.value);
      await Promise.all([loadAdminData(), loadProfileGrants()]);
      emit("grants-changed");
      notifySuccess(isZh.value ? "授权规则已撤销" : "Authorization grant revoked");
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

function startEditGroup(group: TeamGroup) {
  editingGroupId.value = group.id;
  groupName.value = group.name;
  groupDescription.value = group.description;
  groupMemberIds.value = [...group.memberUserIds];
}

function resetGroupForm() {
  editingGroupId.value = null;
  groupName.value = "";
  groupDescription.value = "";
  groupMemberIds.value = [];
}

async function handleSaveGroup() {
  if (!groupName.value.trim()) return;
  loading.value = true;
  clearMessages();
  try {
    const payload = {
      name: groupName.value.trim(),
      description: groupDescription.value.trim(),
      memberUserIds: groupMemberIds.value,
    };
    if (editingGroupId.value) {
      await updateTeamGroup(editingGroupId.value, payload);
    } else {
      await createTeamGroup(payload);
    }
    resetGroupForm();
    await loadAdminData();
    emit("grants-changed");
    notifySuccess(isZh.value ? "用户组已保存" : "Group saved");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function startEditGrant(grant: ConnectionGrant) {
  clearMessages();
  editingGrantId.value = grant.id;
  grantSubjectType.value = grant.subjectType;
  grantSubjectId.value = grant.subjectId;
  grantConnectionId.value = grant.connectionId;
  grantAllDatabases.value = grant.allDatabases;
  grantSelectedDbs.value = [...grant.databases];
  grantCustomDbText.value = "";
  grantPerms.value = { ...grant.perms };
  if (!grant.allDatabases && grant.connectionId) {
    void loadConnectionDatabases(grant.connectionId, false);
  }
}

function resetGrantForm() {
  editingGrantId.value = undefined;
  grantAllDatabases.value = true;
  grantSelectedDbs.value = [];
  grantCustomDbText.value = "";
  grantPerms.value = { canQuery: true, canDml: false, canDdl: false, canExport: false, canAdmin: false };
}

async function handleSaveGrant() {
  if (!grantConnectionId.value || !grantSubjectId.value) {
    errorMsg.value = isZh.value ? "请选择授权连接与目标用户/用户组" : "Please select a connection and user/group";
    return;
  }
  const databases = grantAllDatabases.value ? [] : addCustomDatabasesToList(grantSelectedDbs.value, grantCustomDbText.value);
  if (!grantAllDatabases.value && databases.length === 0) {
    errorMsg.value = isZh.value ? "请勾选或输入至少一个授权数据库名称（或勾选全部数据库 *）" : "Select or enter at least one database name, or check All Databases (*)";
    return;
  }
  if (!grantPerms.value.canQuery && !grantPerms.value.canDml && !grantPerms.value.canDdl && !grantPerms.value.canExport && !grantPerms.value.canAdmin) {
    errorMsg.value = isZh.value ? "请至少勾选一项操作行为许可" : "Select at least one operation permission";
    return;
  }
  loading.value = true;
  clearMessages();
  try {
    await upsertConnectionGrant({
      id: editingGrantId.value,
      connectionId: grantConnectionId.value,
      subjectType: grantSubjectType.value,
      subjectId: grantSubjectId.value,
      allDatabases: grantAllDatabases.value,
      databases,
      perms: { ...grantPerms.value },
    });
    resetGrantForm();
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    emit("grants-changed");
    notifySuccess(isZh.value ? "数据库与操作授权已生效" : "Database & operation grant saved");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleChangeOwnPassword() {
  if (!oldPassword.value || !newOwnPassword.value) return;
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
        <nav class="settingsCategoryNav settings-category-nav flex min-h-0 shrink-0 gap-1 overflow-x-auto border-b pb-3 lg:w-52 lg:flex-col lg:overflow-x-hidden lg:overflow-y-auto lg:border-b-0 lg:border-r lg:pb-0 lg:pr-3">
          <button
            v-for="tab in availableTabs"
            :key="tab.id"
            type="button"
            class="settings-category-button w-auto shrink-0 whitespace-nowrap rounded-md px-3 py-2 text-left text-sm transition-colors lg:w-full"
            :class="activeTab === tab.id ? 'settings-category-button--active bg-primary text-primary-foreground shadow-sm' : 'text-muted-foreground hover:bg-muted hover:text-foreground'"
            @click="
              activeTab = tab.id;
              clearMessages();
            "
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
                    <span v-if="!value" class="truncate text-left flex-1">
                      {{ auditEngineOptions.length === 0 ? (isZh ? "全部引擎 (暂无连接)" : "All Engines (None)") : isZh ? "全部引擎" : "All Engines" }}
                    </span>
                    <span v-else class="flex items-center gap-1.5 min-w-0 flex-1">
                      <span class="flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                        <DatabaseIcon :dbType="value" class="h-3.5 w-3.5" />
                      </span>
                      <span class="truncate">{{ auditEngineMap.get(value)?.label || engineLabel(value) }}</span>
                      <span v-if="auditEngineMap.get(value)?.isHistorical" class="rounded bg-amber-500/15 px-1 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400 shrink-0">
                        {{ isZh ? "历史" : "Hist" }}
                      </span>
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
                      <span v-else class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground shrink-0">
                        {{ auditEngineMap.get(option)?.activeConnectionCount ?? 0 }}
                      </span>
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
                      <span v-if="allAuditConnectionMap.get(value)?.isHistorical" class="rounded bg-amber-500/15 px-1 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400 shrink-0">
                        {{ isZh ? "历史" : "Hist" }}
                      </span>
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
                        <span v-if="!auditFilterDbType && allAuditConnectionMap.get(option)?.engineLabel" class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
                          {{ allAuditConnectionMap.get(option)?.engineLabel }}
                        </span>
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
              <Input data-team-audit-search v-model="auditFilterKeyword" :placeholder="isZh ? '检索 SQL / 命令关键字...' : 'Search SQL / command...'" class="h-8 w-52 text-xs" @keydown.enter="loadAuditPage(true)" />
              <Button size="sm" class="h-8 text-xs" :disabled="loading" @click="loadAuditPage(true)">
                <RefreshCw class="h-3.5 w-3.5 mr-1" :class="{ 'animate-spin': loading }" />
                {{ isZh ? "查询" : "Search" }}
              </Button>
              <Button size="sm" variant="ghost" class="h-8 text-xs" :disabled="loading" @click="resetAuditFilters">{{ isZh ? "重置" : "Reset" }}</Button>

              <div v-if="canViewGlobalAudit" class="ml-auto flex items-center gap-2">
                <Button size="sm" variant="outline" class="h-8 text-xs" :disabled="loading" @click="handleVerifyChain">
                  <ShieldCheck class="h-3.5 w-3.5 mr-1" />
                  {{ isZh ? "校验哈希链" : "Verify Hash Chain" }}
                </Button>
                <Button size="sm" variant="outline" class="h-8 text-xs" :disabled="loading" @click="handleExportAuditCsv">
                  <Download class="h-3.5 w-3.5 mr-1" />
                  {{ isZh ? "导出 CSV" : "Export CSV" }}
                </Button>
              </div>
            </div>

            <div v-if="verifyResult" class="rounded-md border px-3 py-2 text-xs flex items-center gap-2 shrink-0" :class="verifyResult.valid ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300' : 'border-destructive/40 bg-destructive/10 text-destructive'">
              <CheckCircle2 v-if="verifyResult.valid" class="h-4 w-4 shrink-0" />
              <ShieldAlert v-else class="h-4 w-4 shrink-0" />
              <span>{{ verifyResult.message }} ({{ isZh ? `已校验 ${verifyResult.checkedCount} 条审计记录` : `Verified ${verifyResult.checkedCount} events` }})</span>
            </div>

            <div class="flex-1 min-h-0 grid grid-cols-12 gap-3 overflow-hidden">
              <div class="col-span-7 border rounded-lg flex flex-col min-h-0 overflow-hidden">
                <div class="flex-1 overflow-auto">
                  <table class="w-full text-xs">
                    <thead class="sticky top-0 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                      <tr>
                        <th class="px-2.5 py-2 font-medium">#</th>
                        <th class="px-2.5 py-2 font-medium">{{ isZh ? "时间" : "Time" }}</th>
                        <th class="px-2.5 py-2 font-medium">{{ isZh ? "用户" : "User" }}</th>
                        <th class="px-2.5 py-2 font-medium">{{ isZh ? "引擎 / 库" : "Engine / DB" }}</th>
                        <th class="px-2.5 py-2 font-medium">{{ isZh ? "操作" : "Action" }}</th>
                        <th class="px-2.5 py-2 font-medium">{{ isZh ? "决策 / 状态" : "Decision" }}</th>
                        <th class="px-2.5 py-2 font-medium">{{ isZh ? "语句摘要" : "Statement" }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-if="auditItems.length === 0">
                        <td colspan="7" class="px-4 py-10 text-center text-muted-foreground">{{ isZh ? "暂无匹配的审计记录" : "No matching audit events" }}</td>
                      </tr>
                      <tr v-for="ev in auditItems" :key="ev.eventId" class="border-b last:border-b-0 cursor-pointer transition-colors hover:bg-muted/50" :class="{ 'bg-primary/10': selectedAuditEvent?.eventId === ev.eventId }" @click="selectedAuditEvent = ev">
                        <td class="px-2.5 py-2 font-mono text-muted-foreground">{{ ev.seq }}</td>
                        <td class="px-2.5 py-2 whitespace-nowrap">{{ formatTimeMs(ev.tsStartMs) }}</td>
                        <td class="px-2.5 py-2 font-medium">{{ ev.username }}</td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <span v-if="ev.dbType" class="inline-flex items-center gap-1.5">
                            <span class="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center overflow-hidden">
                              <DatabaseIcon :dbType="ev.dbType" class="h-3.5 w-3.5" />
                            </span>
                            <span class="font-medium">{{ engineLabel(ev.dbType) }}</span>
                            <span v-if="ev.databaseName" class="text-muted-foreground">/ {{ ev.databaseName }}</span>
                            <span v-if="isHistoricalConnection(ev.connectionId)" class="rounded bg-amber-500/15 px-1 py-0.5 text-[10px] leading-none text-amber-600 dark:text-amber-400">
                              {{ isZh ? "历史" : "Hist" }}
                            </span>
                          </span>
                          <span v-else class="rounded bg-muted/70 px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground">
                            {{ categoryLabel(ev.category) }}
                          </span>
                        </td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <Badge variant="secondary" class="rounded font-mono text-[11px] px-1.5 py-0">{{ ev.operationPerm }}</Badge>
                        </td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <Badge variant="secondary" class="rounded font-medium text-[11px] px-1.5 py-0" :class="auditDecisionBadgeClass(ev)">{{ ev.decision === "denied" ? (isZh ? "拒绝" : "denied") : ev.status }}</Badge>
                        </td>
                        <td class="px-2.5 py-2 max-w-[220px]">
                          <TruncatedTextTooltip :text="ev.statementText" class="block max-w-[220px] font-mono text-[11px]" />
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <div class="border-t px-3 py-2 flex items-center justify-between text-xs bg-muted/20 shrink-0">
                  <span class="text-muted-foreground">{{ isZh ? `共 ${auditTotal} 条记录` : `Total ${auditTotal} events` }}</span>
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

              <div class="col-span-5 border rounded-lg p-3.5 overflow-auto flex flex-col gap-2.5 bg-muted/10">
                <div class="text-xs font-semibold flex items-center justify-between border-b pb-2">
                  <span>{{ isZh ? "执行审计详情 (脱敏语句 · 不记录结果集)" : "Audit Event Detail (Redacted · No Result Set)" }}</span>
                  <span v-if="selectedAuditEvent" class="font-mono text-muted-foreground">#{{ selectedAuditEvent.seq }}</span>
                </div>
                <div v-if="!selectedAuditEvent" class="flex-1 flex items-center justify-center text-xs text-muted-foreground">
                  {{ isZh ? "点击左侧任意审计记录查看完整执行 SQL / 命令详情" : "Select an audit event on the left to inspect full statement details" }}
                </div>
                <template v-else>
                  <div class="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "执行账号：" : "User: " }}</span
                      ><span class="font-medium">{{ selectedAuditEvent.username }} ({{ selectedAuditEvent.role }})</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "客户端 IP：" : "Client IP: " }}</span
                      ><span class="font-mono">{{ selectedAuditEvent.clientIp || "-" }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "目标连接：" : "Connection: " }}</span
                      ><span class="font-medium">{{ selectedAuditEvent.connectionName || selectedAuditEvent.connectionId || "-" }}</span>
                      <span v-if="isHistoricalConnection(selectedAuditEvent.connectionId)" class="ml-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600 dark:text-amber-400">
                        {{ isZh ? "历史" : "Historical" }}
                      </span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "引擎 / 库：" : "Engine / DB: " }}</span
                      ><span>{{ selectedAuditEvent.dbType ? engineLabel(selectedAuditEvent.dbType) : categoryLabel(selectedAuditEvent.category) }} / {{ selectedAuditEvent.databaseName || "*" }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "操作类型：" : "Operation: " }}</span
                      ><span class="font-mono">{{ selectedAuditEvent.operationPerm }} ({{ selectedAuditEvent.statementType }})</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "耗时：" : "Duration: " }}</span
                      ><span class="font-mono">{{ selectedAuditEvent.durationMs }} ms</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "影响行数：" : "Affected Rows: " }}</span
                      ><span class="font-mono">{{ selectedAuditEvent.affectedRows ?? "-" }}</span>
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "返回行数：" : "Returned Rows: " }}</span
                      ><span class="font-mono">{{ selectedAuditEvent.returnedRows ?? "-" }}</span>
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

          <!-- TAB 2: DATABASE & OPERATION GRANTS (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'grants' && isAdmin" class="flex-1 min-h-0 grid grid-cols-12 gap-4 overflow-hidden">
            <div class="col-span-5 border rounded-lg p-4 overflow-auto space-y-3.5 bg-muted/10" :class="editingGrantId ? 'border-primary/60 ring-1 ring-primary/20' : ''">
              <div class="text-sm font-semibold flex items-center justify-between">
                <span>{{ editingGrantId ? (isZh ? "编辑数据库与操作授权" : "Edit Authorization Grant") : isZh ? "新增数据库与操作授权" : "Grant Database & Operation Permissions" }}</span>
                <Button v-if="editingGrantId" size="sm" variant="ghost" class="h-7 text-xs" @click="resetGrantForm">{{ isZh ? "取消编辑" : "Cancel Edit" }}</Button>
              </div>

              <div class="space-y-1.5">
                <Label class="text-xs font-medium text-muted-foreground">{{ isZh ? "1. 授权对象类型" : "1. Subject Type" }}</Label>
                <div class="grid grid-cols-2 gap-2">
                  <button type="button" class="h-8 rounded-md border text-xs font-medium transition-colors" :class="grantSubjectType === 'user' ? 'dbx-choice-selected' : 'bg-background hover:bg-muted/40'" @click="handleSwitchGrantSubjectType('user')">
                    {{ isZh ? "按用户授权" : "User" }}
                  </button>
                  <button type="button" class="h-8 rounded-md border text-xs font-medium transition-colors" :class="grantSubjectType === 'group' ? 'dbx-choice-selected' : 'bg-background hover:bg-muted/40'" @click="handleSwitchGrantSubjectType('group')">
                    {{ isZh ? "按用户组授权" : "User Group" }}
                  </button>
                </div>
              </div>

              <div class="space-y-1.5">
                <Label class="text-xs font-medium text-muted-foreground">{{ grantSubjectType === "user" ? (isZh ? "选择团队用户" : "Select User") : isZh ? "选择用户组" : "Select Group" }}</Label>
                <SearchableSelect
                  v-model="grantSubjectId"
                  :options="grantSubjectOptionValues"
                  :placeholder="grantSubjectType === 'user' ? (isZh ? '请选择团队用户' : 'Select user') : isZh ? '请选择用户组' : 'Select group'"
                  :search-placeholder="grantSubjectType === 'user' ? (isZh ? '搜索用户名或姓名...' : 'Search user...') : isZh ? '搜索用户组名称...' : 'Search group...'"
                  :empty-text="grantSubjectType === 'user' ? (isZh ? '暂无匹配的团队用户' : 'No matching users') : isZh ? '暂无用户组，请先在「用户组管理」创建' : 'No user groups yet'"
                  :display-name="grantSubjectOptionText"
                  :disabled="grantSubjectOptionValues.length === 0"
                  :trigger-class="`h-8 w-full ${teamSearchableTriggerClass}`"
                  trigger-icon-class="size-3.5 text-muted-foreground"
                  list-class="w-72"
                  item-class="text-xs"
                />
              </div>

              <div class="space-y-1.5">
                <Label class="text-xs font-medium text-muted-foreground">{{ isZh ? "2. 选择管理员已配置的数据库连接" : "2. Select Admin-Configured Connection" }}</Label>
                <SearchableSelect
                  v-model="grantConnectionId"
                  :options="activeConnectionOptionValues"
                  :placeholder="connections.length === 0 ? (isZh ? '暂无连接，请先以管理员身份新建连接' : 'No connections configured yet') : isZh ? '请选择数据库连接' : 'Select connection'"
                  :search-placeholder="isZh ? '搜索数据库连接或引擎...' : 'Search connection or engine...'"
                  :empty-text="isZh ? '暂无匹配的数据库连接' : 'No matching connections'"
                  :display-name="activeConnectionOptionText"
                  :disabled="connections.length === 0"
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
                      <span class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground shrink-0">{{ engineLabel(activeConnectionMap.get(value)?.dbType) }}</span>
                    </span>
                  </template>
                  <template #option-label="{ option }">
                    <span class="flex items-center justify-between gap-2 min-w-0">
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

              <div class="space-y-2">
                <div class="flex items-center justify-between">
                  <Label class="text-xs font-medium text-muted-foreground">{{ isZh ? "3. 授权数据库范围（同一连接可分库配置不同权限）" : "3. Database Scope (supports per-DB rules)" }}</Label>
                  <button v-if="!grantAllDatabases && grantConnectionId" type="button" class="inline-flex items-center gap-1 text-[11px] text-primary hover:underline" :disabled="loadingDatabasesConnId === grantConnectionId" @click="loadConnectionDatabases(grantConnectionId, true)">
                    <RefreshCw class="h-3 w-3" :class="{ 'animate-spin': loadingDatabasesConnId === grantConnectionId }" />
                    {{ isZh ? "刷新库列表" : "Refresh DBs" }}
                  </button>
                </div>
                <div class="settings-item flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-2">
                  <Label for="team-grant-all-dbs" class="text-xs font-normal cursor-pointer">{{ isZh ? "授权该连接下的全部数据库 (*)" : "All databases on this connection (*)" }}</Label>
                  <Switch id="team-grant-all-dbs" v-model="grantAllDatabases" size="sm" />
                </div>

                <div v-if="!grantAllDatabases" class="space-y-2 rounded-md border bg-background p-2.5">
                  <div v-if="loadingDatabasesConnId === grantConnectionId" class="flex items-center gap-1.5 text-xs text-muted-foreground py-1">
                    <Loader2 class="h-3.5 w-3.5 animate-spin" />
                    <span>{{ isZh ? "正在从目标连接读取数据库列表..." : "Discovering databases from connection..." }}</span>
                  </div>
                  <div v-else-if="grantCandidateDbs.length > 0" class="space-y-1.5">
                    <div class="flex items-center justify-between text-[11px] text-muted-foreground">
                      <span>{{ isZh ? `已选 ${grantSelectedDbs.length} 个数据库` : `${grantSelectedDbs.length} selected` }}</span>
                      <div class="space-x-2">
                        <button type="button" class="text-primary hover:underline" @click="selectAllGrantCandidates">{{ isZh ? "全选" : "Select all" }}</button>
                        <button type="button" class="text-muted-foreground hover:underline" @click="grantSelectedDbs = []">{{ isZh ? "清空" : "Clear" }}</button>
                      </div>
                    </div>
                    <div class="max-h-36 overflow-auto flex flex-wrap gap-1.5 pt-0.5">
                      <button
                        v-for="dbName in grantCandidateDbs"
                        :key="dbName"
                        type="button"
                        role="checkbox"
                        :aria-checked="grantSelectedDbs.includes(dbName)"
                        class="inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs cursor-pointer transition-colors"
                        :class="grantSelectedDbs.includes(dbName) ? 'dbx-choice-selected font-medium' : 'bg-muted/20 hover:bg-muted/50'"
                        @click="grantSelectedDbs = toggleArrayItem(grantSelectedDbs, dbName)"
                      >
                        <Check v-if="grantSelectedDbs.includes(dbName)" class="h-3 w-3 shrink-0" />
                        <span class="font-mono">{{ dbName }}</span>
                      </button>
                    </div>
                  </div>
                  <div v-else-if="databaseDiscoveryError" class="text-[11px] text-amber-600 dark:text-amber-400">
                    {{ isZh ? "自动读取库列表失败，可直接在下方输入具体库名：" : "Auto-discovery unavailable; enter database names below:" }}
                  </div>

                  <div class="flex items-center gap-1.5">
                    <Input v-model="grantCustomDbText" :placeholder="isZh ? '手动输入库名（多个用逗号分隔，如 analytics, ods）' : 'Enter DB names (comma-separated)'" class="h-7 text-xs flex-1" @keydown.enter.prevent="appendGrantCustomDbs" />
                    <Button type="button" size="sm" variant="outline" class="h-7 px-2.5 text-xs shrink-0" :disabled="!grantCustomDbText.trim()" @click="appendGrantCustomDbs">
                      {{ isZh ? "添加" : "Add" }}
                    </Button>
                  </div>
                </div>
              </div>

              <div class="space-y-2">
                <Label class="text-xs font-medium text-muted-foreground">{{ isZh ? "4. 授权操作行为许可" : "4. Allowed Operation Actions" }}</Label>
                <div class="space-y-1.5">
                  <div v-for="permItem in grantPermItems" :key="permItem.key" class="settings-item flex items-center justify-between gap-3 rounded-md border bg-background px-2.5 py-1.5 text-xs">
                    <Label :for="`grant-perm-${permItem.key}`" class="flex-1 min-w-0 text-xs font-normal leading-snug cursor-pointer">
                      <span><strong class="font-semibold">{{ permItem.title }}</strong> — <span class="text-muted-foreground">{{ permItem.desc }}</span></span>
                    </Label>
                    <Switch :id="`grant-perm-${permItem.key}`" v-model="grantPerms[permItem.key]" size="sm" />
                  </div>
                </div>
              </div>

              <Button class="w-full h-9 text-xs" :disabled="loading || connections.length === 0" @click="handleSaveGrant">
                <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1.5" />
                {{ editingGrantId ? (isZh ? "更新授权规则" : "Update Grant") : isZh ? "保存授权规则" : "Save Authorization Grant" }}
              </Button>
            </div>

            <div class="col-span-7 border rounded-lg flex flex-col min-h-0 overflow-hidden">
              <div class="flex flex-wrap items-center gap-2 border-b bg-muted/30 px-3 py-2 shrink-0 text-xs">
                <div class="w-52 shrink-0">
                  <SearchableSelect
                    v-model="grantFilterSubjectKey"
                    :options="grantFilterSubjectValues"
                    :placeholder="isZh ? '全部用户与分组' : 'All Users & Groups'"
                    :search-placeholder="isZh ? '搜索用户或分组...' : 'Search user or group...'"
                    :empty-text="isZh ? '暂无匹配的用户或分组' : 'No matching users or groups'"
                    :display-name="grantFilterSubjectText"
                    clear-selected-option
                    :trigger-class="`h-7 w-full ${teamSearchableTriggerClass}`"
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
                <div class="w-52 shrink-0">
                  <SearchableSelect
                    v-model="grantFilterConnectionId"
                    :options="grantFilterConnectionValues"
                    :placeholder="isZh ? '全部数据库连接' : 'All Connections'"
                    :search-placeholder="isZh ? '搜索数据库连接或引擎...' : 'Search connection or engine...'"
                    :empty-text="isZh ? '暂无匹配的数据库连接' : 'No matching connections'"
                    :display-name="grantFilterConnectionText"
                    clear-selected-option
                    :trigger-class="`h-7 w-full ${teamSearchableTriggerClass}`"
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
                <Button v-if="grantFilterSubjectKey || grantFilterConnectionId" size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="clearGrantFilters">
                  {{ isZh ? "清除筛选" : "Clear" }}
                </Button>
                <span class="ml-auto text-muted-foreground">{{ isZh ? `共 ${filteredGrants.length} 条规则` : `${filteredGrants.length} rules` }}</span>
              </div>

              <div class="flex-1 overflow-auto">
                <table class="w-full text-xs">
                  <thead class="sticky top-0 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                    <tr>
                      <th class="px-3 py-2 font-medium">{{ isZh ? "授权对象" : "Subject" }}</th>
                      <th class="px-3 py-2 font-medium">{{ isZh ? "数据库连接" : "Connection" }}</th>
                      <th class="px-3 py-2 font-medium">{{ isZh ? "数据库范围" : "Databases" }}</th>
                      <th class="px-3 py-2 font-medium">{{ isZh ? "操作行为许可" : "Allowed Actions" }}</th>
                      <th class="px-3 py-2 font-medium text-right">{{ isZh ? "操作" : "Manage" }}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-if="filteredGrants.length === 0">
                      <td colspan="5" class="px-4 py-10 text-center text-muted-foreground">{{ isZh ? "暂无匹配的授权规则，普通成员默认无法看到或访问任何数据库连接" : "No matching grant rules." }}</td>
                    </tr>
                    <tr v-for="g in filteredGrants" :key="g.id" class="border-b last:border-b-0 hover:bg-muted/40" :class="{ 'bg-primary/10': editingGrantId === g.id }">
                      <td class="px-3 py-2.5">
                        <Badge variant="secondary" class="rounded px-1.5 py-0 text-[10px] mr-1.5">{{ g.subjectType === "user" ? (isZh ? "用户" : "User") : isZh ? "分组" : "Group" }}</Badge>
                        <span class="font-medium">{{ subjectLabel(g.subjectType, g.subjectId) }}</span>
                      </td>
                      <td class="px-3 py-2.5 font-medium">{{ connectionLabel(g.connectionId) }}</td>
                      <td class="px-3 py-2.5 font-mono">{{ g.allDatabases ? "*" : g.databases.join(", ") }}</td>
                      <td class="px-3 py-2.5">
                        <div class="flex flex-wrap gap-1">
                          <Badge v-for="perm in permLabels(g.perms)" :key="perm" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[11px]">{{ perm }}</Badge>
                        </div>
                      </td>
                      <td class="px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="startEditGrant(g)">{{ isZh ? "编辑" : "Edit" }}</Button>
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" @click="requestDeleteGrant(g)">{{ isZh ? "撤销" : "Revoke" }}</Button>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <!-- TAB 3: USERS (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'users' && isAdmin" class="flex-1 min-h-0 grid grid-cols-12 gap-4 overflow-hidden">
            <div class="col-span-3 border rounded-lg p-4 overflow-auto space-y-3 bg-muted/10">
              <div class="text-sm font-semibold flex items-center gap-1.5">
                <Plus class="h-4 w-4" />
                <span>{{ isZh ? "创建团队内置账号" : "Create Built-in Team User" }}</span>
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "登录用户名" : "Username" }}</Label>
                <Input v-model="newUsername" :placeholder="isZh ? '如 zhangsan' : 'e.g. alice'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "显示名称" : "Display Name" }}</Label>
                <Input v-model="newDisplayName" :placeholder="isZh ? '如 张三' : 'e.g. Alice'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "初始密码 (至少 8 位)" : "Initial Password (min 8 chars)" }}</Label>
                <PasswordInput v-model="newUserPassword" :placeholder="isZh ? '输入初始密码' : 'Initial password'" inputClass="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "平台角色" : "Platform Role" }}</Label>
                <Select :model-value="newUserRole" @update:model-value="(val) => (newUserRole = String(val) as TeamRole)">
                  <SelectTrigger :class="`h-8 w-full ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="member" class="text-xs">{{ isZh ? "普通成员 (member - 按授权访问数据库)" : "Member (access granted DBs)" }}</SelectItem>
                    <SelectItem value="auditor" class="text-xs">{{ isZh ? "审计员 (auditor - 仅查看全量审计，无库权限)" : "Auditor (audit view only)" }}</SelectItem>
                    <SelectItem value="admin" class="text-xs">{{ isZh ? "管理员 (admin - 配置连接与分配权限)" : "Admin (manage connections & IAM)" }}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div v-if="groups.length > 0" class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "加入用户组" : "Assign Groups" }}</Label>
                <div class="max-h-28 overflow-auto rounded-md border bg-background p-1.5 flex flex-wrap gap-1.5">
                  <button
                    v-for="grp in groups"
                    :key="grp.id"
                    type="button"
                    role="checkbox"
                    :aria-checked="newUserGroupIds.includes(grp.id)"
                    class="inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs cursor-pointer transition-colors"
                    :class="newUserGroupIds.includes(grp.id) ? 'dbx-choice-selected font-medium' : 'bg-muted/20 hover:bg-muted/50'"
                    @click="newUserGroupIds = toggleArrayItem(newUserGroupIds, grp.id)"
                  >
                    <Check v-if="newUserGroupIds.includes(grp.id)" class="h-3 w-3 shrink-0" />
                    <span>{{ grp.name }}</span>
                  </button>
                </div>
              </div>
              <div class="settings-item flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-2">
                <Label for="team-new-user-must-change-pwd" class="text-xs font-normal cursor-pointer">{{ isZh ? "首次登录提示修改密码" : "Prompt password change on next login" }}</Label>
                <Switch id="team-new-user-must-change-pwd" v-model="newUserMustChangePwd" size="sm" />
              </div>
              <div v-if="newUserRole === 'member'" class="settings-item flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-2">
                <Label for="team-new-user-open-grant" class="text-xs font-normal cursor-pointer">{{ isZh ? "创建后立即展开配置数据库权限" : "Configure DB permissions right after creation" }}</Label>
                <Switch id="team-new-user-open-grant" v-model="openGrantAfterCreateUser" size="sm" />
              </div>
              <Button class="w-full h-8 text-xs" :disabled="loading || !newUsername.trim() || !newUserPassword" @click="handleCreateUser">
                {{ isZh ? "创建用户" : "Create User" }}
              </Button>
            </div>

            <div class="col-span-9 border rounded-lg overflow-auto">
              <table class="w-full text-xs">
                <thead class="sticky top-0 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                  <tr>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "用户名 / 姓名" : "User" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "角色" : "Role" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "所属分组" : "Groups" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "数据库权限概览" : "Database Access" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "状态" : "Status" }}</th>
                    <th class="px-3 py-2 font-medium text-right">{{ isZh ? "管理" : "Actions" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <template v-for="u in users" :key="u.id">
                    <tr class="border-b hover:bg-muted/40" :class="{ 'bg-primary/5': managingPermsUserId === u.id }">
                      <td class="px-3 py-2.5">
                        <div class="font-medium">{{ u.displayName || u.username }}</div>
                        <div class="text-muted-foreground font-mono">@{{ u.username }}</div>
                      </td>
                      <td class="px-3 py-2.5">
                        <Select :model-value="u.role" :disabled="u.id === currentUser?.id || loading" @update:model-value="(val) => handleChangeUserRole(u, String(val))">
                          <SelectTrigger size="sm" :class="`h-7 w-28 ${teamSelectTriggerClass}`"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="member" class="text-xs">member</SelectItem>
                            <SelectItem value="auditor" class="text-xs">auditor</SelectItem>
                            <SelectItem value="admin" class="text-xs">admin</SelectItem>
                          </SelectContent>
                        </Select>
                      </td>
                      <td class="px-3 py-2.5">
                        <div v-if="editingUserGroupsId === u.id" class="space-y-1.5">
                          <div class="flex flex-wrap gap-1.5">
                            <button
                              v-for="grp in groups"
                              :key="grp.id"
                              type="button"
                              role="checkbox"
                              :aria-checked="editingUserGroupIds.includes(grp.id)"
                              class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs cursor-pointer transition-colors"
                              :class="editingUserGroupIds.includes(grp.id) ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                              @click="editingUserGroupIds = toggleArrayItem(editingUserGroupIds, grp.id)"
                            >
                              <Check v-if="editingUserGroupIds.includes(grp.id)" class="h-3 w-3 shrink-0" />
                              <span>{{ grp.name }}</span>
                            </button>
                          </div>
                          <div class="flex gap-1">
                            <Button size="sm" class="h-6 px-2 text-[11px]" @click="saveEditUserGroups(u.id)">{{ isZh ? "保存" : "Save" }}</Button>
                            <Button size="sm" variant="ghost" class="h-6 px-2 text-[11px]" @click="editingUserGroupsId = null">{{ isZh ? "取消" : "Cancel" }}</Button>
                          </div>
                        </div>
                        <div v-else class="flex flex-wrap items-center gap-1">
                          <Badge v-for="gid in u.groupIds" :key="gid" variant="secondary" class="rounded px-1.5 py-0 text-[11px]">{{ groups.find((g) => g.id === gid)?.name || gid }}</Badge>
                          <button type="button" class="text-[11px] text-primary hover:underline ml-1" @click="startEditUserGroups(u)">{{ isZh ? "分配分组" : "Groups" }}</button>
                        </div>
                      </td>
                      <td class="px-3 py-2.5 max-w-[280px]">
                        <Badge v-if="u.role === 'admin'" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[11px] font-medium">{{ isZh ? "全部连接与数据库 (管理员)" : "All connections & DBs" }}</Badge>
                        <Badge v-else-if="u.role === 'auditor'" variant="secondary" class="rounded bg-amber-500/10 text-amber-600 dark:text-amber-400 px-1.5 py-0 text-[11px]">{{ isZh ? "仅审计只读 (无库权限)" : "Audit read-only" }}</Badge>
                        <div v-else class="flex flex-wrap items-center gap-1">
                          <LightTooltip v-for="dg in directGrantsForUser(u.id)" :key="dg.id" :text="isZh ? '点击展开并调整该条数据库权限' : 'Click to edit this database grant'">
                            <button type="button" class="inline-flex items-center gap-1 rounded border border-primary/30 bg-primary/10 text-primary px-1.5 py-0.5 text-[11px] hover:bg-primary/20" @click="openAndEditUserDirectGrant(u, dg)">
                              <span class="font-medium">{{ shortConnectionName(dg.connectionId) }}:</span>
                              <span class="font-mono">{{ dg.allDatabases ? "*" : dg.databases.join(",") }}</span>
                              <span class="opacity-80">[{{ shortPermCodes(dg.perms) }}]</span>
                            </button>
                          </LightTooltip>
                          <LightTooltip v-for="ig in inheritedGroupGrantsForUser(u)" :key="`${ig.groupName}-${ig.grant.id}`" :text="isZh ? `继承自用户组：${ig.groupName}` : `Inherited from group: ${ig.groupName}`">
                            <span class="inline-flex items-center gap-1 rounded border bg-muted/60 text-muted-foreground px-1.5 py-0.5 text-[11px]">
                              <span>[{{ ig.groupName }}]</span>
                              <span>{{ shortConnectionName(ig.grant.connectionId) }}:{{ ig.grant.allDatabases ? "*" : ig.grant.databases.join(",") }}</span>
                            </span>
                          </LightTooltip>
                          <span v-if="directGrantsForUser(u.id).length === 0 && inheritedGroupGrantsForUser(u).length === 0" class="text-muted-foreground text-[11px]">{{ isZh ? "未分配库权限" : "No DB grants" }}</span>
                        </div>
                      </td>
                      <td class="px-3 py-2.5">
                        <Badge variant="secondary" class="rounded px-1.5 py-0 text-[11px] font-medium" :class="u.enabled ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-destructive/15 text-destructive'">
                          {{ u.enabled ? (isZh ? "启用" : "Active") : isZh ? "已禁用" : "Disabled" }}
                        </Badge>
                      </td>
                      <td class="px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                        <Button v-if="u.role === 'member'" size="sm" :variant="managingPermsUserId === u.id ? 'default' : 'outline'" class="h-7 px-2 text-xs" :disabled="loading" @click="openUserPermsDrawer(u)">
                          <Database class="h-3.5 w-3.5 mr-1" />
                          {{ isZh ? "配置库权限" : "DB Grants" }}
                        </Button>
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="loading" @click="resetPwdUserId = resetPwdUserId === u.id ? null : u.id">
                          <KeyRound class="h-3.5 w-3.5 mr-1" />
                          {{ isZh ? "重置密码" : "Reset Pwd" }}
                        </Button>
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="u.id === currentUser?.id || loading" @click="handleToggleUserEnabled(u)">
                          {{ u.enabled ? (isZh ? "禁用" : "Disable") : isZh ? "启用" : "Enable" }}
                        </Button>
                        <LightTooltip :text="isZh ? '删除用户' : 'Delete user'">
                          <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" :disabled="u.id === currentUser?.id || loading" @click="requestDeleteUser(u)">
                            <Trash2 class="h-3.5 w-3.5" />
                          </Button>
                        </LightTooltip>
                      </td>
                    </tr>

                    <!-- INLINE USER DATABASE PERMISSIONS DRAWER -->
                    <tr v-if="managingPermsUserId === u.id && u.role === 'member'" class="border-b bg-muted/20">
                      <td colspan="6" class="p-3.5">
                        <div class="rounded-lg border bg-background p-3.5 space-y-3 shadow-xs">
                          <div class="flex flex-wrap items-center justify-between gap-2 border-b pb-2.5">
                            <div class="flex items-center gap-2 text-xs font-semibold">
                              <Database class="h-4 w-4 text-primary" />
                              <span>{{ isZh ? `管理用户 ${u.displayName || u.username} (@${u.username}) 的具体数据库与操作权限` : `Manage Database & Operation Permissions for @${u.username}` }}</span>
                            </div>
                            <div class="flex items-center gap-2">
                              <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs" @click="resetUserInlineGrantForm()">
                                <Plus class="h-3.5 w-3.5 mr-1" />
                                {{ isZh ? "新增一条库权限" : "New DB Rule" }}
                              </Button>
                              <Button size="sm" variant="ghost" class="h-7 px-2.5 text-xs" @click="jumpToGrantsTabForUser(u)">
                                {{ isZh ? "在授权总表查看" : "View in Grants Tab" }}
                              </Button>
                              <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="managingPermsUserId = null">
                                {{ isZh ? "收起" : "Close" }}
                              </Button>
                            </div>
                          </div>

                          <div class="grid grid-cols-12 gap-3.5">
                            <!-- Existing direct & inherited grants for this user -->
                            <div class="col-span-5 space-y-2 border-r pr-3.5">
                              <div class="text-xs font-medium text-muted-foreground">
                                {{ isZh ? "已配置的直授数据库规则（点击可修改具体库与权限）" : "Direct Database Rules (click to adjust)" }}
                              </div>
                              <div v-if="directGrantsForUser(u.id).length === 0" class="rounded border border-dashed p-3 text-xs text-muted-foreground">
                                {{ isZh ? "该用户暂无个人直授规则，请在右侧选择连接与具体数据库保存授权。" : "No direct rules yet. Add one on the right." }}
                              </div>
                              <div v-else class="space-y-1.5 max-h-60 overflow-auto">
                                <div
                                  v-for="dg in directGrantsForUser(u.id)"
                                  :key="dg.id"
                                  class="rounded-md border p-2.5 text-xs transition-colors cursor-pointer"
                                  :class="userEditingGrantId === dg.id ? 'border-primary bg-primary/5 ring-1 ring-primary/20' : 'hover:bg-muted/40'"
                                  @click="startEditUserInlineGrant(dg)"
                                >
                                  <div class="flex items-center justify-between gap-2">
                                    <span class="font-semibold">{{ connectionLabel(dg.connectionId) }}</span>
                                    <div class="flex items-center gap-1 shrink-0" @click.stop>
                                      <Button size="sm" variant="ghost" class="h-6 px-1.5 text-[11px]" @click="startEditUserInlineGrant(dg)">
                                        <Pencil class="h-3 w-3 mr-0.5" />
                                        {{ isZh ? "调整" : "Edit" }}
                                      </Button>
                                      <Button size="sm" variant="ghost" class="h-6 px-1.5 text-[11px] text-destructive hover:text-destructive" @click="requestDeleteGrant(dg)">
                                        {{ isZh ? "撤销" : "Revoke" }}
                                      </Button>
                                    </div>
                                  </div>
                                  <div class="mt-1 font-mono text-[11px] text-foreground/90">{{ isZh ? "数据库：" : "DBs: " }}{{ dg.allDatabases ? (isZh ? "全部数据库 (*)" : "All (*)") : dg.databases.join(", ") }}</div>
                                  <div class="mt-1.5 flex flex-wrap gap-1">
                                    <Badge v-for="perm in permLabels(dg.perms)" :key="perm" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[10px]">{{ perm }}</Badge>
                                  </div>
                                </div>
                              </div>

                              <div v-if="inheritedGroupGrantsForUser(u).length > 0" class="pt-2 space-y-1.5 border-t">
                                <div class="text-xs font-medium text-muted-foreground">
                                  {{ isZh ? "所属用户组继承权限（叠加生效）" : "Group-Inherited Grants (additive)" }}
                                </div>
                                <div v-for="ig in inheritedGroupGrantsForUser(u)" :key="`inh-${ig.groupName}-${ig.grant.id}`" class="rounded border bg-muted/30 px-2.5 py-1.5 text-[11px] space-y-0.5">
                                  <div class="font-medium">[{{ ig.groupName }}] {{ connectionLabel(ig.grant.connectionId) }}</div>
                                  <div class="font-mono text-muted-foreground">{{ ig.grant.allDatabases ? "*" : ig.grant.databases.join(", ") }} · {{ shortPermCodes(ig.grant.perms) }}</div>
                                </div>
                              </div>
                            </div>

                            <!-- Inline Grant Editor for this user -->
                            <div class="col-span-7 space-y-3">
                              <div class="flex items-center justify-between text-xs font-semibold">
                                <span>{{ userEditingGrantId ? (isZh ? "正在调整选中的数据库授权规则" : "Adjusting Selected Database Rule") : isZh ? "为该用户新增数据库授权规则（同一连接可按不同库分别建规则）" : "Add New Database Rule for User" }}</span>
                                <button v-if="userEditingGrantId" type="button" class="text-[11px] font-normal text-primary hover:underline" @click="resetUserInlineGrantForm(userGrantConnectionId)">
                                  {{ isZh ? "切换为新增另一条库规则" : "Switch to New Rule" }}
                                </button>
                              </div>

                              <div class="grid grid-cols-12 gap-3">
                                <div class="col-span-6 space-y-1">
                                  <Label class="text-[11px] font-medium text-muted-foreground">{{ isZh ? "数据库连接" : "Database Connection" }}</Label>
                                  <SearchableSelect
                                    v-model="userGrantConnectionId"
                                    :options="activeConnectionOptionValues"
                                    :placeholder="connections.length === 0 ? (isZh ? '暂无连接，请先新建连接' : 'No connections configured') : isZh ? '请选择数据库连接' : 'Select connection'"
                                    :search-placeholder="isZh ? '搜索数据库连接或引擎...' : 'Search connection or engine...'"
                                    :empty-text="isZh ? '暂无匹配的数据库连接' : 'No matching connections'"
                                    :display-name="activeConnectionOptionText"
                                    :disabled="connections.length === 0"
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
                                        <span class="rounded bg-muted px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground shrink-0">{{ engineLabel(activeConnectionMap.get(value)?.dbType) }}</span>
                                      </span>
                                    </template>
                                    <template #option-label="{ option }">
                                      <span class="flex items-center justify-between gap-2 min-w-0">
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
                                <div class="col-span-6 flex items-end">
                                  <div class="settings-item flex h-8 w-full items-center justify-between gap-2 rounded-md border bg-muted/15 px-2.5">
                                    <Label :for="`team-user-grant-all-dbs-${u.id}`" class="text-xs font-normal cursor-pointer">{{ isZh ? "授权该连接下全部数据库 (*)" : "All databases on connection (*)" }}</Label>
                                    <Switch :id="`team-user-grant-all-dbs-${u.id}`" v-model="userGrantAllDatabases" size="sm" />
                                  </div>
                                </div>
                              </div>

                              <div v-if="!userGrantAllDatabases" class="space-y-2 rounded-md border bg-muted/15 p-2.5">
                                <div class="flex items-center justify-between text-[11px]">
                                  <span class="font-medium text-muted-foreground">{{ isZh ? "勾选具体数据库（或手动补充库名）" : "Select Specific Databases" }}</span>
                                  <div class="flex items-center gap-2.5">
                                    <button v-if="userGrantConnectionId" type="button" class="inline-flex items-center gap-1 text-primary hover:underline" :disabled="loadingDatabasesConnId === userGrantConnectionId" @click="loadConnectionDatabases(userGrantConnectionId, true)">
                                      <RefreshCw class="h-3 w-3" :class="{ 'animate-spin': loadingDatabasesConnId === userGrantConnectionId }" />
                                      {{ isZh ? "刷新库列表" : "Refresh" }}
                                    </button>
                                    <button v-if="userCandidateDbs.length > 0" type="button" class="text-primary hover:underline" @click="selectAllUserGrantCandidates">{{ isZh ? "全选" : "All" }}</button>
                                    <button v-if="userGrantSelectedDbs.length > 0" type="button" class="text-muted-foreground hover:underline" @click="userGrantSelectedDbs = []">{{ isZh ? "清空" : "Clear" }}</button>
                                  </div>
                                </div>

                                <div v-if="loadingDatabasesConnId === userGrantConnectionId" class="flex items-center gap-1.5 text-xs text-muted-foreground py-1">
                                  <Loader2 class="h-3.5 w-3.5 animate-spin" />
                                  <span>{{ isZh ? "正在读取该连接下的数据库..." : "Loading databases..." }}</span>
                                </div>
                                <div v-else-if="userCandidateDbs.length > 0" class="max-h-32 overflow-auto flex flex-wrap gap-1.5">
                                  <button
                                    v-for="dbName in userCandidateDbs"
                                    :key="`u-db-${dbName}`"
                                    type="button"
                                    role="checkbox"
                                    :aria-checked="userGrantSelectedDbs.includes(dbName)"
                                    class="inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs cursor-pointer transition-colors"
                                    :class="userGrantSelectedDbs.includes(dbName) ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                                    @click="userGrantSelectedDbs = toggleArrayItem(userGrantSelectedDbs, dbName)"
                                  >
                                    <Check v-if="userGrantSelectedDbs.includes(dbName)" class="h-3 w-3 shrink-0" />
                                    <span class="font-mono">{{ dbName }}</span>
                                  </button>
                                </div>

                                <div class="flex items-center gap-1.5">
                                  <Input v-model="userGrantCustomDbText" :placeholder="isZh ? '输入库名后回车或点添加（多个用逗号分隔）' : 'Type DB names (comma-separated) and press Enter'" class="h-7 text-xs flex-1 bg-background" @keydown.enter.prevent="appendUserGrantCustomDbs" />
                                  <Button type="button" size="sm" variant="outline" class="h-7 px-2.5 text-xs shrink-0" :disabled="!userGrantCustomDbText.trim()" @click="appendUserGrantCustomDbs">
                                    {{ isZh ? "添加" : "Add" }}
                                  </Button>
                                </div>
                              </div>

                              <div class="space-y-1.5">
                                <Label class="text-[11px] font-medium text-muted-foreground">{{ isZh ? "允许在该库范围执行的操作许可" : "Allowed Operations on Selected Databases" }}</Label>
                                <div class="flex flex-wrap gap-2 rounded-md border bg-muted/10 p-2 text-xs">
                                  <button
                                    v-for="permItem in grantPermItems"
                                    :key="`inline-${permItem.key}`"
                                    type="button"
                                    role="checkbox"
                                    :aria-checked="userGrantPerms[permItem.key]"
                                    class="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs cursor-pointer transition-colors"
                                    :class="userGrantPerms[permItem.key] ? 'dbx-choice-selected font-medium' : 'bg-background hover:bg-muted/50'"
                                    @click="userGrantPerms[permItem.key] = !userGrantPerms[permItem.key]"
                                  >
                                    <Check v-if="userGrantPerms[permItem.key]" class="h-3 w-3 shrink-0" />
                                    <span>{{ permItem.shortLabel }}</span>
                                  </button>
                                </div>
                              </div>

                              <div class="flex justify-end gap-2">
                                <Button size="sm" class="h-8 px-4 text-xs" :disabled="loading || connections.length === 0" @click="handleSaveUserInlineGrant(u)">
                                  <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1.5" />
                                  {{ userEditingGrantId ? (isZh ? "保存数据库权限调整" : "Save Permission Changes") : isZh ? "新增该数据库权限" : "Add Database Permission" }}
                                </Button>
                              </div>
                            </div>
                          </div>
                        </div>
                      </td>
                    </tr>

                    <tr v-if="resetPwdUserId === u.id" class="border-b bg-muted/30">
                      <td colspan="6" class="px-3 py-2">
                        <div class="flex items-center gap-2.5">
                          <PasswordInput v-model="resetPwdValue" :placeholder="isZh ? '输入新密码 (至少 8 位)' : 'New password (min 8 chars)'" inputClass="h-7 text-xs w-56" />
                          <div class="inline-flex items-center gap-1.5">
                            <Switch :id="`team-reset-pwd-must-${u.id}`" v-model="resetPwdMustChange" size="sm" />
                            <Label :for="`team-reset-pwd-must-${u.id}`" class="text-xs font-normal cursor-pointer">{{ isZh ? "下次登录改密" : "Must change" }}</Label>
                          </div>
                          <Button size="sm" class="h-7 text-xs" :disabled="!resetPwdValue || loading" @click="handleConfirmResetPassword(u.id)">{{ isZh ? "确认重置" : "Confirm" }}</Button>
                          <Button size="sm" variant="ghost" class="h-7 text-xs" @click="resetPwdUserId = null">{{ isZh ? "取消" : "Cancel" }}</Button>
                        </div>
                      </td>
                    </tr>
                  </template>
                </tbody>
              </table>
            </div>
          </div>

          <!-- TAB 4: GROUPS (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'groups' && isAdmin" class="flex-1 min-h-0 grid grid-cols-12 gap-4 overflow-hidden">
            <div class="col-span-4 border rounded-lg p-4 overflow-auto space-y-3 bg-muted/10">
              <div class="text-sm font-semibold flex items-center justify-between">
                <span class="flex items-center gap-1.5"><Users class="h-4 w-4" />{{ editingGroupId ? (isZh ? "编辑用户组" : "Edit Group") : isZh ? "新建用户组" : "Create Group" }}</span>
                <Button v-if="editingGroupId" size="sm" variant="ghost" class="h-7 text-xs" @click="resetGroupForm">{{ isZh ? "取消" : "Cancel" }}</Button>
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "分组名称" : "Group Name" }}</Label>
                <Input v-model="groupName" :placeholder="isZh ? '如 数据分析组 / 后端研发组' : 'e.g. Data Analysts'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "备注说明" : "Description" }}</Label>
                <Input v-model="groupDescription" :placeholder="isZh ? '分组职责说明' : 'Group description'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "包含成员" : "Group Members" }}</Label>
                <div class="max-h-52 overflow-auto rounded-md border bg-background p-1.5 space-y-1">
                  <button
                    v-for="u in users"
                    :key="u.id"
                    type="button"
                    role="checkbox"
                    :aria-checked="groupMemberIds.includes(u.id)"
                    class="flex w-full items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-left text-xs cursor-pointer transition-colors"
                    :class="groupMemberIds.includes(u.id) ? 'dbx-choice-selected font-medium' : 'border-transparent hover:bg-muted/50'"
                    @click="groupMemberIds = toggleArrayItem(groupMemberIds, u.id)"
                  >
                    <span class="truncate">{{ u.displayName || u.username }} (@{{ u.username }})</span>
                    <Check v-if="groupMemberIds.includes(u.id)" class="h-3.5 w-3.5 shrink-0" />
                  </button>
                </div>
              </div>
              <Button class="w-full h-8 text-xs" :disabled="loading || !groupName.trim()" @click="handleSaveGroup">
                {{ editingGroupId ? (isZh ? "更新分组" : "Update Group") : isZh ? "创建分组" : "Create Group" }}
              </Button>
            </div>

            <div class="col-span-8 border rounded-lg overflow-auto">
              <table class="w-full text-xs">
                <thead class="sticky top-0 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                  <tr>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "分组名称" : "Group" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "说明" : "Description" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "成员列表" : "Members" }}</th>
                    <th class="px-3 py-2 font-medium text-right">{{ isZh ? "操作" : "Manage" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-if="groups.length === 0">
                    <td colspan="4" class="px-4 py-10 text-center text-muted-foreground">{{ isZh ? "暂无用户组，创建分组后可按组批量授权数据库连接与操作许可" : "No user groups yet." }}</td>
                  </tr>
                  <tr v-for="grp in groups" :key="grp.id" class="border-b last:border-b-0 hover:bg-muted/40">
                    <td class="px-3 py-2.5 font-medium">{{ grp.name }}</td>
                    <td class="px-3 py-2.5 text-muted-foreground">{{ grp.description || "-" }}</td>
                    <td class="px-3 py-2.5">
                      <div class="flex flex-wrap gap-1">
                        <Badge v-for="uid in grp.memberUserIds" :key="uid" variant="secondary" class="rounded px-1.5 py-0 text-[11px]">{{ users.find((u) => u.id === uid)?.username || uid }}</Badge>
                        <span v-if="grp.memberUserIds.length === 0" class="text-muted-foreground">-</span>
                      </div>
                    </td>
                    <td class="px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="startEditGroup(grp)">{{ isZh ? "编辑" : "Edit" }}</Button>
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" @click="requestDeleteGroup(grp)">{{ isZh ? "删除" : "Delete" }}</Button>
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
              <table class="w-full text-xs">
                <thead class="sticky top-0 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                  <tr>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "用户" : "User" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "角色" : "Role" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "客户端 IP" : "Client IP" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "登录时间" : "Created" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "最近活跃" : "Last Active" }}</th>
                    <th class="px-3 py-2 font-medium text-right">{{ isZh ? "操作" : "Action" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="sess in sessions" :key="sess.sessionId" class="border-b last:border-b-0 hover:bg-muted/40">
                    <td class="px-3 py-2.5 font-medium">{{ sess.displayName || sess.username }} (@{{ sess.username }})</td>
                    <td class="px-3 py-2.5">{{ sess.role }}</td>
                    <td class="px-3 py-2.5 font-mono">{{ sess.clientIp || "-" }}</td>
                    <td class="px-3 py-2.5">{{ formatTimeSec(sess.createdAt) }}</td>
                    <td class="px-3 py-2.5">{{ formatTimeSec(sess.lastSeenAt) }}</td>
                    <td class="px-3 py-2.5 text-right">
                      <Button size="sm" variant="ghost" class="h-7 px-2.5 text-xs text-destructive hover:text-destructive" :disabled="loading" @click="requestRevokeSession(sess)">
                        {{ isZh ? "强制下线" : "Revoke" }}
                      </Button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- TAB 6: MY ACCESS & PASSWORD (ALL ROLES) -->
          <div v-else-if="activeTab === 'profile'" class="flex-1 min-h-0 grid grid-cols-12 gap-4 overflow-hidden">
            <div class="col-span-5 border rounded-lg p-4 space-y-3 bg-muted/10 overflow-auto">
              <div v-if="currentUser?.mustChangePassword" class="rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-700 dark:text-amber-300">
                {{ isZh ? "管理员已要求您在本次登录后修改初始密码。" : "Administrator requires you to change your password." }}
              </div>
              <div class="text-sm font-semibold flex items-center gap-1.5">
                <KeyRound class="h-4 w-4" />
                <span>{{ isZh ? "修改我的登录密码" : "Change My Password" }}</span>
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "当前密码" : "Current Password" }}</Label>
                <PasswordInput v-model="oldPassword" :placeholder="isZh ? '输入当前密码' : 'Current password'" inputClass="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "新密码 (至少 8 位)" : "New Password (min 8 chars)" }}</Label>
                <PasswordInput v-model="newOwnPassword" :placeholder="isZh ? '输入新密码' : 'New password'" inputClass="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <Label class="text-xs text-muted-foreground">{{ isZh ? "确认新密码" : "Confirm New Password" }}</Label>
                <PasswordInput v-model="confirmOwnPassword" :placeholder="isZh ? '再次输入新密码' : 'Confirm new password'" inputClass="h-8 text-xs" />
              </div>
              <Button class="w-full h-8 text-xs" :disabled="loading || !oldPassword || !newOwnPassword || !confirmOwnPassword" @click="handleChangeOwnPassword">
                {{ isZh ? "更新密码" : "Update Password" }}
              </Button>
            </div>

            <div class="col-span-7 border rounded-lg p-4 overflow-auto flex flex-col gap-3">
              <div class="text-sm font-semibold flex items-center gap-1.5">
                <UserCheck class="h-4 w-4" />
                <span>{{ isZh ? "我当前的有效数据库授权" : "My Effective Database Authorizations" }}</span>
              </div>
              <div v-if="currentUser?.role === 'auditor'" class="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
                {{ isZh ? "当前账号为独立审计员 (auditor)，仅查看全团队执行审计与校验哈希链，不分配业务库执行权限。" : "Auditor role has read-only access to team audit logs and hash-chain verification." }}
              </div>
              <div v-else-if="myGrants.length === 0" class="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
                {{ isZh ? "当前暂无已分配的数据库连接权限，请联系管理员在「数据库与操作授权」中为您或所在用户组分配权限。" : "No database connections granted yet. Contact your administrator." }}
              </div>
              <table v-else class="w-full text-xs border rounded-md">
                <thead class="bg-muted/80 border-b text-left text-muted-foreground">
                  <tr>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "连接" : "Connection" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "授权库范围与操作许可" : "Database Scope & Allowed Actions" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="acc in myGrants" :key="acc.connectionId" class="border-b last:border-b-0">
                    <td class="px-3 py-2 font-mono align-top">{{ connectionLabel(acc.connectionId) }}</td>
                    <td class="px-3 py-2 space-y-1.5">
                      <div v-if="acc.allDatabases" class="flex flex-wrap items-center gap-1">
                        <span class="font-mono font-medium mr-1">* ({{ isZh ? "全部库" : "All DBs" }}):</span>
                        <Badge v-for="perm in permLabels(acc.allDatabasesPerms ?? acc.perms)" :key="`all-${perm}`" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[11px]">{{ perm }}</Badge>
                      </div>
                      <div v-for="dbPerm in acc.databasePerms ?? []" :key="dbPerm.database" class="flex flex-wrap items-center gap-1">
                        <span class="font-mono font-medium mr-1">{{ dbPerm.database }}:</span>
                        <Badge v-for="perm in permLabels(dbPerm.perms)" :key="`${dbPerm.database}-${perm}`" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[11px]">{{ perm }}</Badge>
                      </div>
                      <div v-if="!acc.allDatabases && (!acc.databasePerms || acc.databasePerms.length === 0)" class="flex flex-wrap items-center gap-1">
                        <span class="font-mono font-medium mr-1">{{ acc.databases.join(", ") }}:</span>
                        <Badge v-for="perm in permLabels(acc.perms)" :key="perm" variant="secondary" class="rounded bg-primary/10 text-primary px-1.5 py-0 text-[11px]">{{ perm }}</Badge>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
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
