<script setup lang="ts">
// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { CheckCircle2, Download, KeyRound, Loader2, Plus, RefreshCw, Shield, ShieldAlert, ShieldCheck, Trash2, UserCheck, Users } from "@lucide/vue";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import PasswordInput from "@/components/ui/PasswordInput.vue";
import type { AuthenticatedTeamUser, TeamRole } from "@/lib/startup/startupAuthentication";
import {
  changeOwnPassword,
  createTeamGroup,
  createTeamUser,
  deleteConnectionGrant,
  deleteTeamGroup,
  deleteTeamUser,
  exportAuditCsv,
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

const { locale } = useI18n();
const isZh = computed(() => String(locale.value).toLowerCase().startsWith("zh"));
const isAdmin = computed(() => props.currentUser?.role === "admin");
const canViewGlobalAudit = computed(() => props.currentUser?.role === "admin" || props.currentUser?.role === "auditor");

const activeTab = ref<TeamTabId>("audit");
const loading = ref(false);
const errorMsg = ref("");
const successMsg = ref("");

// IAM state
const users = ref<TeamUser[]>([]);
const groups = ref<TeamGroup[]>([]);
const connections = ref<AdminConnectionSummary[]>([]);
const grants = ref<ConnectionGrant[]>([]);
const sessions = ref<TeamSessionInfo[]>([]);
const myGrants = ref<EffectiveConnectionAccess[]>([]);

// Create User form
const newUsername = ref("");
const newDisplayName = ref("");
const newUserPassword = ref("");
const newUserRole = ref<TeamRole>("member");
const newUserMustChangePwd = ref(false);
const newUserGroupIds = ref<string[]>([]);

// Edit / Reset User Password state
const resetPwdUserId = ref<string | null>(null);
const resetPwdValue = ref("");
const resetPwdMustChange = ref(false);
const editingUserGroupsId = ref<string | null>(null);
const editingUserGroupIds = ref<string[]>([]);

// Group form
const editingGroupId = ref<string | null>(null);
const groupName = ref("");
const groupDescription = ref("");
const groupMemberIds = ref<string[]>([]);

// Grant form
const editingGrantId = ref<string | undefined>(undefined);
const grantSubjectType = ref<GrantSubjectType>("user");
const grantSubjectId = ref("");
const grantConnectionId = ref("");
const grantAllDatabases = ref(true);
const grantDatabasesText = ref("");
const grantPerms = ref<PermSet>({
  canQuery: true,
  canDml: false,
  canDdl: false,
  canExport: false,
  canAdmin: false,
});

// Audit state
const auditItems = ref<AuditEvent[]>([]);
const auditTotal = ref(0);
const auditOffset = ref(0);
const auditLimit = 50;
const selectedAuditEvent = ref<AuditEvent | null>(null);
const verifyResult = ref<AuditChainVerifyResult | null>(null);
const auditFilterUsername = ref("");
const auditFilterDbType = ref("");
const auditFilterPerm = ref("");
const auditFilterDecision = ref("");
const auditFilterStatus = ref("");
const auditFilterKeyword = ref("");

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

function clearMessages() {
  errorMsg.value = "";
  successMsg.value = "";
}

function roleLabel(role: string): string {
  if (role === "admin") return isZh.value ? "管理员 (admin)" : "Admin";
  if (role === "auditor") return isZh.value ? "审计员 (auditor)" : "Auditor";
  return isZh.value ? "成员 (member)" : "Member";
}

function formatTimeSec(unixSec: number): string {
  if (!unixSec) return "-";
  return new Date(unixSec * 1000).toLocaleString();
}

function formatTimeMs(unixMs: number): string {
  if (!unixMs) return "-";
  return new Date(unixMs).toLocaleString();
}

function connectionLabel(connectionId: string): string {
  const found = connections.value.find((c) => c.id === connectionId);
  return found ? `${found.name} (${found.dbType})` : connectionId;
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

function buildAuditFilter(): AuditQueryFilter {
  return {
    username: canViewGlobalAudit.value && auditFilterUsername.value.trim() ? auditFilterUsername.value.trim() : undefined,
    dbType: auditFilterDbType.value || undefined,
    operationPerm: auditFilterPerm.value || undefined,
    decision: auditFilterDecision.value || undefined,
    status: auditFilterStatus.value || undefined,
    keyword: auditFilterKeyword.value.trim() || undefined,
    limit: auditLimit,
    offset: auditOffset.value,
  };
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

watch(grantSubjectType, () => {
  grantSubjectId.value = "";
  syncDefaultGrantSubject();
});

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
    await Promise.all([loadAuditPage(true), loadProfileGrants(), isAdmin.value ? loadAdminData() : Promise.resolve()]);
    initializedOnce.value = true;
  },
  { immediate: true },
);

watch(
  () => props.active,
  async (active) => {
    if (!active || !props.open || !initializedOnce.value) return;
    try {
      const page = await queryAuditEvents(buildAuditFilter());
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
    successMsg.value = isZh.value ? "审计日志 CSV 已导出" : "Audit CSV exported";
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function resetAuditFilters() {
  auditFilterUsername.value = "";
  auditFilterDbType.value = "";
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
  loading.value = true;
  clearMessages();
  try {
    await createTeamUser({
      username: newUsername.value.trim(),
      displayName: newDisplayName.value.trim() || newUsername.value.trim(),
      password: newUserPassword.value,
      role: newUserRole.value,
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
    successMsg.value = isZh.value ? "用户创建成功" : "User created";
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
    await loadAdminData();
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
    successMsg.value = isZh.value ? "用户分组已更新" : "User groups updated";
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
    resetPwdUserId.value = null;
    resetPwdValue.value = "";
    resetPwdMustChange.value = false;
    await loadAdminData();
    successMsg.value = isZh.value ? "密码已重置并踢出该用户旧会话" : "Password reset and active sessions revoked";
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleDeleteUser(user: TeamUser) {
  if (!window.confirm(isZh.value ? `确认删除用户 ${user.username}？` : `Delete user ${user.username}?`)) return;
  loading.value = true;
  clearMessages();
  try {
    await deleteTeamUser(user.id);
    await loadAdminData();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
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
    successMsg.value = isZh.value ? "用户组已保存" : "Group saved";
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleDeleteGroup(group: TeamGroup) {
  if (!window.confirm(isZh.value ? `确认删除用户组 ${group.name}？` : `Delete group ${group.name}?`)) return;
  loading.value = true;
  clearMessages();
  try {
    await deleteTeamGroup(group.id);
    if (editingGroupId.value === group.id) resetGroupForm();
    await loadAdminData();
    emit("grants-changed");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function startEditGrant(grant: ConnectionGrant) {
  editingGrantId.value = grant.id;
  grantSubjectType.value = grant.subjectType;
  grantSubjectId.value = grant.subjectId;
  grantConnectionId.value = grant.connectionId;
  grantAllDatabases.value = grant.allDatabases;
  grantDatabasesText.value = grant.databases.join(", ");
  grantPerms.value = { ...grant.perms };
}

function resetGrantForm() {
  editingGrantId.value = undefined;
  grantAllDatabases.value = true;
  grantDatabasesText.value = "";
  grantPerms.value = { canQuery: true, canDml: false, canDdl: false, canExport: false, canAdmin: false };
}

async function handleSaveGrant() {
  if (!grantConnectionId.value || !grantSubjectId.value) {
    errorMsg.value = isZh.value ? "请选择授权连接与目标用户/用户组" : "Please select a connection and user/group";
    return;
  }
  const databases = grantAllDatabases.value
    ? []
    : grantDatabasesText.value
        .split(",")
        .map((item) => item.trim())
        .filter((item) => item.length > 0);
  if (!grantAllDatabases.value && databases.length === 0) {
    errorMsg.value = isZh.value ? "请填写至少一个授权数据库名称（或勾选全部数据库 *）" : "Enter at least one database name or check All Databases (*)";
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
    successMsg.value = isZh.value ? "数据库与操作授权已生效" : "Database & operation grant saved";
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleDeleteGrant(grantId: string) {
  if (!window.confirm(isZh.value ? "确认撤销该条授权规则？" : "Revoke this authorization grant?")) return;
  loading.value = true;
  clearMessages();
  try {
    await deleteConnectionGrant(grantId);
    if (editingGrantId.value === grantId) resetGrantForm();
    await Promise.all([loadAdminData(), loadProfileGrants()]);
    emit("grants-changed");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function handleRevokeSession(sessionId: string) {
  loading.value = true;
  clearMessages();
  try {
    await revokeTeamSession(sessionId);
    sessions.value = await fetchTeamSessions();
    successMsg.value = isZh.value ? "会话已强制下线" : "Session revoked";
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
    successMsg.value = isZh.value ? "密码修改成功" : "Password updated successfully";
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
          <span class="rounded-md border bg-muted/50 px-2.5 py-1 font-medium">{{ currentUser.displayName || currentUser.username }} (@{{ currentUser.username }})</span>
          <span class="rounded-md px-2 py-1 font-semibold" :class="currentUser.role === 'admin' ? 'bg-primary/15 text-primary' : currentUser.role === 'auditor' ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400' : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'">
            {{ roleLabel(currentUser.role) }}
          </span>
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
          <div v-if="errorMsg || successMsg" class="rounded-md border px-3 py-2 shrink-0 text-xs" :class="errorMsg ? 'border-destructive/40 bg-destructive/10 text-destructive' : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'">
            {{ errorMsg || successMsg }}
          </div>

          <!-- TAB 1: UNIFIED AUDIT GATEWAY -->
          <div v-if="activeTab === 'audit'" class="flex-1 min-h-0 flex flex-col gap-3 overflow-hidden">
            <div class="flex flex-wrap items-center gap-2 shrink-0">
              <Input v-if="canViewGlobalAudit" v-model="auditFilterUsername" :placeholder="isZh ? '按用户名过滤' : 'Username'" class="h-8 w-36 text-xs" @keydown.enter="loadAuditPage(true)" />
              <select v-model="auditFilterDbType" class="h-8 rounded-md border border-input bg-background px-2 text-xs" @change="loadAuditPage(true)">
                <option value="">{{ isZh ? "全部引擎" : "All Engines" }}</option>
                <option value="starrocks">StarRocks</option>
                <option value="mysql">MySQL</option>
                <option value="postgres">PostgreSQL</option>
                <option value="redis">Redis</option>
                <option value="mongodb">MongoDB</option>
              </select>
              <select v-model="auditFilterPerm" class="h-8 rounded-md border border-input bg-background px-2 text-xs" @change="loadAuditPage(true)">
                <option value="">{{ isZh ? "全部操作类型" : "All Actions" }}</option>
                <option value="query">{{ isZh ? "数据查询 (query)" : "Query" }}</option>
                <option value="dml">{{ isZh ? "数据变更 (dml)" : "DML" }}</option>
                <option value="ddl">{{ isZh ? "结构变更 (ddl)" : "DDL" }}</option>
                <option value="export">{{ isZh ? "数据导出 (export)" : "Export" }}</option>
                <option value="admin">{{ isZh ? "高危运维 (admin)" : "Admin" }}</option>
              </select>
              <select v-model="auditFilterDecision" class="h-8 rounded-md border border-input bg-background px-2 text-xs" @change="loadAuditPage(true)">
                <option value="">{{ isZh ? "全部决策" : "All Decisions" }}</option>
                <option value="allowed">{{ isZh ? "放行 (allowed)" : "Allowed" }}</option>
                <option value="denied">{{ isZh ? "拒绝执行 (denied)" : "Denied" }}</option>
              </select>
              <select v-model="auditFilterStatus" class="h-8 rounded-md border border-input bg-background px-2 text-xs" @change="loadAuditPage(true)">
                <option value="">{{ isZh ? "全部状态" : "All Status" }}</option>
                <option value="ok">OK</option>
                <option value="error">Error</option>
                <option value="denied">Denied</option>
                <option value="cancelled">Cancelled</option>
              </select>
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
                          <span class="font-medium">{{ ev.dbType || ev.category }}</span>
                          <span v-if="ev.databaseName" class="text-muted-foreground"> / {{ ev.databaseName }}</span>
                        </td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{{ ev.operationPerm }}</span>
                        </td>
                        <td class="px-2.5 py-2 whitespace-nowrap">
                          <span class="rounded px-1.5 py-0.5 font-medium text-[11px]" :class="ev.decision === 'denied' ? 'bg-destructive/15 text-destructive' : ev.status === 'error' ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400' : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'">
                            {{ ev.decision === "denied" ? (isZh ? "拒绝" : "denied") : ev.status }}
                          </span>
                        </td>
                        <td class="px-2.5 py-2 max-w-[220px] truncate font-mono text-[11px]">{{ ev.statementText }}</td>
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
                    </div>
                    <div>
                      <span class="text-muted-foreground">{{ isZh ? "引擎 / 库：" : "Engine / DB: " }}</span
                      ><span>{{ selectedAuditEvent.dbType || "-" }} / {{ selectedAuditEvent.databaseName || "*" }}</span>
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
                    <span class="text-xs font-medium text-muted-foreground">{{ isZh ? "完整执行语句（敏感口令已自动脱敏）：" : "Executed Statement (Secrets Redacted):" }}</span>
                    <pre class="flex-1 rounded-md border bg-background p-2.5 text-xs font-mono whitespace-pre-wrap break-all overflow-auto">{{ selectedAuditEvent.statementText }}</pre>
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
            <div class="col-span-5 border rounded-lg p-4 overflow-auto space-y-3.5 bg-muted/10">
              <div class="text-sm font-semibold flex items-center justify-between">
                <span>{{ editingGrantId ? (isZh ? "编辑数据库与操作授权" : "Edit Authorization Grant") : isZh ? "新增数据库与操作授权" : "Grant Database & Operation Permissions" }}</span>
                <Button v-if="editingGrantId" size="sm" variant="ghost" class="h-7 text-xs" @click="resetGrantForm">{{ isZh ? "取消编辑" : "Cancel Edit" }}</Button>
              </div>

              <div class="space-y-1.5">
                <label class="text-xs font-medium text-muted-foreground">{{ isZh ? "1. 授权对象类型" : "1. Subject Type" }}</label>
                <div class="grid grid-cols-2 gap-2">
                  <button type="button" class="h-8 rounded-md border text-xs font-medium" :class="grantSubjectType === 'user' ? 'border-primary bg-primary/10 text-primary' : 'bg-background'" @click="grantSubjectType = 'user'">
                    {{ isZh ? "按用户授权" : "User" }}
                  </button>
                  <button type="button" class="h-8 rounded-md border text-xs font-medium" :class="grantSubjectType === 'group' ? 'border-primary bg-primary/10 text-primary' : 'bg-background'" @click="grantSubjectType = 'group'">
                    {{ isZh ? "按用户组授权" : "User Group" }}
                  </button>
                </div>
              </div>

              <div class="space-y-1.5">
                <label class="text-xs font-medium text-muted-foreground">{{ grantSubjectType === "user" ? (isZh ? "选择团队用户" : "Select User") : isZh ? "选择用户组" : "Select Group" }}</label>
                <select v-model="grantSubjectId" class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs">
                  <template v-if="grantSubjectType === 'user'">
                    <option v-for="u in users" :key="u.id" :value="u.id">{{ u.displayName || u.username }} (@{{ u.username }} · {{ u.role }})</option>
                  </template>
                  <template v-else>
                    <option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }} ({{ g.memberUserIds.length }})</option>
                  </template>
                </select>
              </div>

              <div class="space-y-1.5">
                <label class="text-xs font-medium text-muted-foreground">{{ isZh ? "2. 选择管理员已配置的数据库连接" : "2. Select Admin-Configured Connection" }}</label>
                <select v-model="grantConnectionId" class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs">
                  <option v-if="connections.length === 0" value="">{{ isZh ? "暂无连接，请先以管理员身份新建连接" : "No connections configured yet" }}</option>
                  <option v-for="conn in connections" :key="conn.id" :value="conn.id">{{ conn.name }} [{{ conn.dbType }}]</option>
                </select>
              </div>

              <div class="space-y-1.5">
                <label class="text-xs font-medium text-muted-foreground">{{ isZh ? "3. 授权数据库范围" : "3. Authorized Database Scope" }}</label>
                <label class="flex items-center gap-2 text-xs cursor-pointer">
                  <input v-model="grantAllDatabases" type="checkbox" class="rounded border-input" />
                  <span>{{ isZh ? "授权该连接下的全部数据库 (*)" : "All databases on this connection (*)" }}</span>
                </label>
                <Input v-if="!grantAllDatabases" v-model="grantDatabasesText" :placeholder="isZh ? '指定库名，多个用逗号分隔（如 analytics, ods 或 Redis 0, 1）' : 'Comma-separated DB names (e.g. analytics, ods or Redis 0, 1)'" class="h-8 text-xs" />
              </div>

              <div class="space-y-2">
                <label class="text-xs font-medium text-muted-foreground">{{ isZh ? "4. 授权操作行为许可" : "4. Allowed Operation Actions" }}</label>
                <div class="space-y-1.5 rounded-md border bg-background p-2.5 text-xs">
                  <label class="flex items-center gap-2 cursor-pointer">
                    <input v-model="grantPerms.canQuery" type="checkbox" class="rounded border-input" />
                    <span
                      ><strong>{{ isZh ? "数据查询 (query)" : "Query" }}</strong> — {{ isZh ? "SELECT / EXPLAIN / 浏览表与键值" : "SELECT / EXPLAIN / browse data" }}</span
                    >
                  </label>
                  <label class="flex items-center gap-2 cursor-pointer">
                    <input v-model="grantPerms.canDml" type="checkbox" class="rounded border-input" />
                    <span
                      ><strong>{{ isZh ? "数据变更 (dml)" : "DML" }}</strong> — {{ isZh ? "INSERT / UPDATE / DELETE / 数据导入与写入" : "INSERT / UPDATE / DELETE / import" }}</span
                    >
                  </label>
                  <label class="flex items-center gap-2 cursor-pointer">
                    <input v-model="grantPerms.canDdl" type="checkbox" class="rounded border-input" />
                    <span
                      ><strong>{{ isZh ? "结构变更 (ddl)" : "DDL" }}</strong> — {{ isZh ? "CREATE / ALTER / DROP / TRUNCATE / 索引" : "CREATE / ALTER / DROP / TRUNCATE" }}</span
                    >
                  </label>
                  <label class="flex items-center gap-2 cursor-pointer">
                    <input v-model="grantPerms.canExport" type="checkbox" class="rounded border-input" />
                    <span
                      ><strong>{{ isZh ? "数据导出 (export)" : "Export" }}</strong> — {{ isZh ? "结果集导出 / 整表导出 / 库备份下载" : "Export & download files" }}</span
                    >
                  </label>
                  <label class="flex items-center gap-2 cursor-pointer">
                    <input v-model="grantPerms.canAdmin" type="checkbox" class="rounded border-input" />
                    <span
                      ><strong>{{ isZh ? "高危与运维 (admin)" : "Admin Ops" }}</strong> — {{ isZh ? "GRANT / KILL / FLUSHDB / CONFIG / runCommand" : "GRANT / KILL / FLUSHDB / runCommand" }}</span
                    >
                  </label>
                </div>
              </div>

              <Button class="w-full h-9 text-xs" :disabled="loading || connections.length === 0" @click="handleSaveGrant">
                <Loader2 v-if="loading" class="h-3.5 w-3.5 animate-spin mr-1.5" />
                {{ editingGrantId ? (isZh ? "更新授权规则" : "Update Grant") : isZh ? "保存授权规则" : "Save Authorization Grant" }}
              </Button>
            </div>

            <div class="col-span-7 border rounded-lg overflow-auto">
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
                  <tr v-if="grants.length === 0">
                    <td colspan="5" class="px-4 py-10 text-center text-muted-foreground">{{ isZh ? "暂无授权记录，普通成员默认无法看到或访问任何数据库连接" : "No grants configured yet. Members see zero connections by default." }}</td>
                  </tr>
                  <tr v-for="g in grants" :key="g.id" class="border-b last:border-b-0 hover:bg-muted/40">
                    <td class="px-3 py-2.5">
                      <span class="rounded bg-muted px-1.5 py-0.5 text-[10px] mr-1">{{ g.subjectType === "user" ? (isZh ? "用户" : "User") : isZh ? "分组" : "Group" }}</span>
                      <span class="font-medium">{{ subjectLabel(g.subjectType, g.subjectId) }}</span>
                    </td>
                    <td class="px-3 py-2.5 font-medium">{{ connectionLabel(g.connectionId) }}</td>
                    <td class="px-3 py-2.5 font-mono">{{ g.allDatabases ? "*" : g.databases.join(", ") }}</td>
                    <td class="px-3 py-2.5">
                      <div class="flex flex-wrap gap-1">
                        <span v-for="perm in permLabels(g.perms)" :key="perm" class="rounded bg-primary/10 text-primary px-1.5 py-0.5 text-[11px]">{{ perm }}</span>
                      </div>
                    </td>
                    <td class="px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="startEditGrant(g)">{{ isZh ? "编辑" : "Edit" }}</Button>
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" @click="handleDeleteGrant(g.id)">{{ isZh ? "撤销" : "Revoke" }}</Button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- TAB 3: USERS (ADMIN ONLY) -->
          <div v-else-if="activeTab === 'users' && isAdmin" class="flex-1 min-h-0 grid grid-cols-12 gap-4 overflow-hidden">
            <div class="col-span-4 border rounded-lg p-4 overflow-auto space-y-3 bg-muted/10">
              <div class="text-sm font-semibold flex items-center gap-1.5">
                <Plus class="h-4 w-4" />
                <span>{{ isZh ? "创建团队内置账号" : "Create Built-in Team User" }}</span>
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "登录用户名" : "Username" }}</label>
                <Input v-model="newUsername" :placeholder="isZh ? '如 zhangsan' : 'e.g. alice'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "显示名称" : "Display Name" }}</label>
                <Input v-model="newDisplayName" :placeholder="isZh ? '如 张三' : 'e.g. Alice'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "初始密码 (至少 8 位)" : "Initial Password (min 8 chars)" }}</label>
                <PasswordInput v-model="newUserPassword" :placeholder="isZh ? '输入初始密码' : 'Initial password'" inputClass="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "平台角色" : "Platform Role" }}</label>
                <select v-model="newUserRole" class="h-8 w-full rounded-md border border-input bg-background px-2 text-xs">
                  <option value="member">{{ isZh ? "普通成员 (member - 按授权访问数据库)" : "Member (access granted DBs)" }}</option>
                  <option value="auditor">{{ isZh ? "审计员 (auditor - 仅查看全量审计，无库权限)" : "Auditor (audit view only)" }}</option>
                  <option value="admin">{{ isZh ? "管理员 (admin - 配置连接与分配权限)" : "Admin (manage connections & IAM)" }}</option>
                </select>
              </div>
              <div v-if="groups.length > 0" class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "加入用户组" : "Assign Groups" }}</label>
                <div class="max-h-28 overflow-auto rounded border bg-background p-2 space-y-1">
                  <label v-for="grp in groups" :key="grp.id" class="flex items-center gap-2 text-xs cursor-pointer">
                    <input type="checkbox" :checked="newUserGroupIds.includes(grp.id)" @change="newUserGroupIds = toggleArrayItem(newUserGroupIds, grp.id)" />
                    <span>{{ grp.name }}</span>
                  </label>
                </div>
              </div>
              <label class="flex items-center gap-2 text-xs cursor-pointer">
                <input v-model="newUserMustChangePwd" type="checkbox" />
                <span>{{ isZh ? "首次登录提示修改密码" : "Prompt password change on next login" }}</span>
              </label>
              <Button class="w-full h-8 text-xs" :disabled="loading || !newUsername.trim() || !newUserPassword" @click="handleCreateUser">
                {{ isZh ? "创建用户" : "Create User" }}
              </Button>
            </div>

            <div class="col-span-8 border rounded-lg overflow-auto">
              <table class="w-full text-xs">
                <thead class="sticky top-0 bg-muted/90 backdrop-blur border-b text-left text-muted-foreground">
                  <tr>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "用户名 / 姓名" : "User" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "角色" : "Role" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "所属分组" : "Groups" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "状态" : "Status" }}</th>
                    <th class="px-3 py-2 font-medium text-right">{{ isZh ? "管理" : "Actions" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <template v-for="u in users" :key="u.id">
                    <tr class="border-b hover:bg-muted/40">
                      <td class="px-3 py-2.5">
                        <div class="font-medium">{{ u.displayName || u.username }}</div>
                        <div class="text-muted-foreground font-mono">@{{ u.username }}</div>
                      </td>
                      <td class="px-3 py-2.5">
                        <select class="h-7 rounded border border-input bg-background px-1.5 text-xs" :value="u.role" :disabled="u.id === currentUser?.id || loading" @change="handleChangeUserRole(u, ($event.target as HTMLSelectElement).value)">
                          <option value="member">member</option>
                          <option value="auditor">auditor</option>
                          <option value="admin">admin</option>
                        </select>
                      </td>
                      <td class="px-3 py-2.5">
                        <div v-if="editingUserGroupsId === u.id" class="space-y-1.5">
                          <div class="flex flex-wrap gap-2">
                            <label v-for="grp in groups" :key="grp.id" class="inline-flex items-center gap-1 text-xs">
                              <input type="checkbox" :checked="editingUserGroupIds.includes(grp.id)" @change="editingUserGroupIds = toggleArrayItem(editingUserGroupIds, grp.id)" />
                              <span>{{ grp.name }}</span>
                            </label>
                          </div>
                          <div class="flex gap-1">
                            <Button size="sm" class="h-6 px-2 text-[11px]" @click="saveEditUserGroups(u.id)">{{ isZh ? "保存" : "Save" }}</Button>
                            <Button size="sm" variant="ghost" class="h-6 px-2 text-[11px]" @click="editingUserGroupsId = null">{{ isZh ? "取消" : "Cancel" }}</Button>
                          </div>
                        </div>
                        <div v-else class="flex flex-wrap items-center gap-1">
                          <span v-for="gid in u.groupIds" :key="gid" class="rounded bg-muted px-1.5 py-0.5 text-[11px]">{{ groups.find((g) => g.id === gid)?.name || gid }}</span>
                          <button type="button" class="text-[11px] text-primary hover:underline ml-1" @click="startEditUserGroups(u)">{{ isZh ? "分配分组" : "Groups" }}</button>
                        </div>
                      </td>
                      <td class="px-3 py-2.5">
                        <span class="rounded px-1.5 py-0.5 text-[11px] font-medium" :class="u.enabled ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-destructive/15 text-destructive'">
                          {{ u.enabled ? (isZh ? "启用" : "Active") : isZh ? "已禁用" : "Disabled" }}
                        </span>
                      </td>
                      <td class="px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="loading" @click="resetPwdUserId = resetPwdUserId === u.id ? null : u.id">
                          <KeyRound class="h-3.5 w-3.5 mr-1" />
                          {{ isZh ? "重置密码" : "Reset Pwd" }}
                        </Button>
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" :disabled="u.id === currentUser?.id || loading" @click="handleToggleUserEnabled(u)">
                          {{ u.enabled ? (isZh ? "禁用" : "Disable") : isZh ? "启用" : "Enable" }}
                        </Button>
                        <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" :disabled="u.id === currentUser?.id || loading" @click="handleDeleteUser(u)">
                          <Trash2 class="h-3.5 w-3.5" />
                        </Button>
                      </td>
                    </tr>
                    <tr v-if="resetPwdUserId === u.id" class="border-b bg-muted/30">
                      <td colspan="5" class="px-3 py-2">
                        <div class="flex items-center gap-2">
                          <PasswordInput v-model="resetPwdValue" :placeholder="isZh ? '输入新密码 (至少 8 位)' : 'New password (min 8 chars)'" inputClass="h-7 text-xs w-56" />
                          <label class="flex items-center gap-1 text-xs">
                            <input v-model="resetPwdMustChange" type="checkbox" />
                            <span>{{ isZh ? "下次登录改密" : "Must change" }}</span>
                          </label>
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
                <label class="text-xs text-muted-foreground">{{ isZh ? "分组名称" : "Group Name" }}</label>
                <Input v-model="groupName" :placeholder="isZh ? '如 数据分析组 / 后端研发组' : 'e.g. Data Analysts'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "备注说明" : "Description" }}</label>
                <Input v-model="groupDescription" :placeholder="isZh ? '分组职责说明' : 'Group description'" class="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "包含成员" : "Group Members" }}</label>
                <div class="max-h-52 overflow-auto rounded border bg-background p-2 space-y-1.5">
                  <label v-for="u in users" :key="u.id" class="flex items-center gap-2 text-xs cursor-pointer">
                    <input type="checkbox" :checked="groupMemberIds.includes(u.id)" @change="groupMemberIds = toggleArrayItem(groupMemberIds, u.id)" />
                    <span>{{ u.displayName || u.username }} (@{{ u.username }})</span>
                  </label>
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
                        <span v-for="uid in grp.memberUserIds" :key="uid" class="rounded bg-muted px-1.5 py-0.5 text-[11px]">
                          {{ users.find((u) => u.id === uid)?.username || uid }}
                        </span>
                        <span v-if="grp.memberUserIds.length === 0" class="text-muted-foreground">-</span>
                      </div>
                    </td>
                    <td class="px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="startEditGroup(grp)">{{ isZh ? "编辑" : "Edit" }}</Button>
                      <Button size="sm" variant="ghost" class="h-7 px-2 text-xs text-destructive hover:text-destructive" @click="handleDeleteGroup(grp)">{{ isZh ? "删除" : "Delete" }}</Button>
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
                      <Button size="sm" variant="ghost" class="h-7 px-2.5 text-xs text-destructive hover:text-destructive" :disabled="loading" @click="handleRevokeSession(sess.sessionId)">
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
                <label class="text-xs text-muted-foreground">{{ isZh ? "当前密码" : "Current Password" }}</label>
                <PasswordInput v-model="oldPassword" :placeholder="isZh ? '输入当前密码' : 'Current password'" inputClass="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "新密码 (至少 8 位)" : "New Password (min 8 chars)" }}</label>
                <PasswordInput v-model="newOwnPassword" :placeholder="isZh ? '输入新密码' : 'New password'" inputClass="h-8 text-xs" />
              </div>
              <div class="space-y-1">
                <label class="text-xs text-muted-foreground">{{ isZh ? "确认新密码" : "Confirm New Password" }}</label>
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
                    <th class="px-3 py-2 font-medium">{{ isZh ? "连接 ID" : "Connection" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "授权库范围" : "Databases" }}</th>
                    <th class="px-3 py-2 font-medium">{{ isZh ? "允许操作" : "Allowed Actions" }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="acc in myGrants" :key="acc.connectionId" class="border-b last:border-b-0">
                    <td class="px-3 py-2 font-mono">{{ connectionLabel(acc.connectionId) }}</td>
                    <td class="px-3 py-2 font-mono">{{ acc.allDatabases ? "*" : acc.databases.join(", ") }}</td>
                    <td class="px-3 py-2">
                      <div class="flex flex-wrap gap-1">
                        <span v-for="perm in permLabels(acc.perms)" :key="perm" class="rounded bg-primary/10 text-primary px-1.5 py-0.5 text-[11px]">{{ perm }}</span>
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
  </div>
</template>
