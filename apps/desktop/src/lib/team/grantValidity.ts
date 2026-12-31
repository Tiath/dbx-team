// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { calendarDateTimeToUnixSeconds, isValidLocalDateTime, parseLocalDateTime, unixSecondsToCalendarDateTime, type CalendarDateTimeLike } from "@/components/ui/date-time-picker";
import { normalizeAuditDbType, resolveAuditEngineLabel, type AuditConnectionOption } from "@/lib/team/auditFilterOptions";
import type { AdminConnectionSummary, EffectiveConnectionAccess, PermSet, ScopedObjectPermRule, SensitivityLevel } from "@/lib/team/teamApi";

export interface GrantDeadlineQuickChip {
  id: string;
  label: string;
  expiresAt: number;
}

export interface EffectiveGrantActionTag {
  key: keyof PermSet;
  label: string;
  code: string;
  tone: "default" | "elevated";
}

export interface EffectiveGrantScopeRow {
  key: string;
  isWildcard: boolean;
  database: string;
  objectScopeLabel?: string;
  perms: PermSet;
  clearanceLevel: SensitivityLevel;
  actions: EffectiveGrantActionTag[];
  expiresAt: number | null;
}

export function formatObjectScopeSummary(rule: Pick<ScopedObjectPermRule, "allSchemas" | "schemas" | "allTables" | "tables">, isZh: boolean): string {
  const hasSchemas = !rule.allSchemas && rule.schemas.length > 0;
  const hasTables = !rule.allTables && rule.tables.length > 0;
  if (!hasSchemas && !hasTables) return "";
  if (hasSchemas && !hasTables) {
    return `Schema: ${rule.schemas.join(", ")} · *`;
  }
  if (!hasSchemas && hasTables) {
    return `${isZh ? "表" : "Tables"}: ${rule.tables.join(", ")}`;
  }
  return `${rule.schemas.join(", ")} · ${rule.tables.join(", ")}`;
}

export interface EffectiveConnectionGrantItem {
  connectionId: string;
  connectionName: string;
  dbType: string;
  engineLabel: string;
  isHistorical: boolean;
  earliestExpiresAt: number | null;
  scopes: EffectiveGrantScopeRow[];
}

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

function hasAnyPerm(perms?: PermSet | null): boolean {
  if (!perms) return false;
  return Boolean(perms.canQuery || perms.canDml || perms.canDdl || perms.canExport || perms.canAdmin);
}

const SENSITIVITY_RANK: Record<SensitivityLevel, number> = { L1: 1, L2: 2, L3: 3, L4: 4 };

export function normalizeSensitivityLevel(raw?: string | null): SensitivityLevel {
  if (raw === "L2" || raw === "L3" || raw === "L4") return raw;
  return "L1";
}

export function mergeSensitivityLevels(a?: SensitivityLevel | null, b?: SensitivityLevel | null): SensitivityLevel {
  const na = normalizeSensitivityLevel(a);
  const nb = normalizeSensitivityLevel(b);
  return SENSITIVITY_RANK[na] >= SENSITIVITY_RANK[nb] ? na : nb;
}

/**
 * Computes a clean default custom expiration timestamp (~4 hours from `nowUnixSec`,
 * rounded up to the next 15-minute boundary with zero seconds).
 */
export function defaultCustomGrantExpirySec(nowUnixSec: number): number {
  const rawTarget = Math.trunc(nowUnixSec) + 4 * 3600;
  const step = 15 * 60;
  return Math.ceil(rawTarget / step) * step;
}

/** Formats a CalendarDateTimeLike at minute precision (`YYYY-MM-DD HH:mm`). */
export function formatCalendarDateTimeMinute(value: CalendarDateTimeLike): string {
  return `${String(value.year).padStart(4, "0")}-${pad2(value.month)}-${pad2(value.day)} ${pad2(value.hour)}:${pad2(value.minute)}`;
}

/** Formats Unix seconds as local `YYYY-MM-DD HH:mm`. */
export function formatGrantDeadlineMinute(unixSec: number): string {
  if (!Number.isFinite(unixSec) || unixSec <= 0) return "";
  return formatCalendarDateTimeMinute(unixSecondsToCalendarDateTime(unixSec));
}

/**
 * Parses a local date-time string (`YYYY-MM-DD HH:mm`, `YYYY-MM-DDTHH:mm`, or with `:ss`)
 * into Unix seconds in the local timezone, returning `null` if malformed or invalid.
 */
export function parseGrantDeadlineInput(raw: string): number | null {
  const parsed = parseLocalDateTime(raw);
  if (!parsed || !isValidLocalDateTime(parsed)) return null;
  try {
    return calendarDateTimeToUnixSeconds(parsed);
  } catch {
    return null;
  }
}

function tryToUnixSeconds(value: CalendarDateTimeLike): number | null {
  try {
    return calendarDateTimeToUnixSeconds(value);
  } catch {
    return null;
  }
}

/**
 * Builds context-aware quick deadline chips for temporary database grants
 * (e.g. +2h, Today 18:00, Today 23:59, Tomorrow 18:00, +3d, +7d, +30d).
 */
export function buildGrantDeadlineQuickChips(nowUnixSec: number, isZh: boolean): GrantDeadlineQuickChip[] {
  const chips: GrantDeadlineQuickChip[] = [];
  const seenTs = new Set<number>();
  const pushChip = (id: string, label: string, expiresAt: number | null) => {
    if (expiresAt === null || expiresAt <= nowUnixSec + 60 || seenTs.has(expiresAt)) return;
    seenTs.add(expiresAt);
    chips.push({ id, label, expiresAt });
  };

  const nowLocal = unixSecondsToCalendarDateTime(nowUnixSec);
  const plus2hRounded = Math.ceil((nowUnixSec + 2 * 3600) / (5 * 60)) * (5 * 60);
  pushChip("plus-2h", isZh ? "+2 小时" : "+2h", plus2hRounded);

  const today18 = tryToUnixSeconds(nowLocal.set({ hour: 18, minute: 0, second: 0, millisecond: 0 }));
  if (today18 !== null && today18 > nowUnixSec + 900) {
    pushChip("today-18", isZh ? "今日 18:00" : "Today 18:00", today18);
  }

  const todayEnd = tryToUnixSeconds(nowLocal.set({ hour: 23, minute: 59, second: 59, millisecond: 0 }));
  if (todayEnd !== null && todayEnd > nowUnixSec + 600) {
    pushChip("today-end", isZh ? "今日 23:59" : "Today 23:59", todayEnd);
  }

  const tomorrow18 = tryToUnixSeconds(nowLocal.add({ days: 1 }).set({ hour: 18, minute: 0, second: 0, millisecond: 0 }));
  pushChip("tomorrow-18", isZh ? "明日 18:00" : "Tomorrow 18:00", tomorrow18);

  const plus3d18 = tryToUnixSeconds(nowLocal.add({ days: 3 }).set({ hour: 18, minute: 0, second: 0, millisecond: 0 }));
  pushChip("plus-3d", isZh ? "3 天后" : "+3 Days", plus3d18);

  const plus7d18 = tryToUnixSeconds(nowLocal.add({ days: 7 }).set({ hour: 18, minute: 0, second: 0, millisecond: 0 }));
  pushChip("plus-7d", isZh ? "7 天后" : "+7 Days", plus7d18);

  const plus30d18 = tryToUnixSeconds(nowLocal.add({ days: 30 }).set({ hour: 18, minute: 0, second: 0, millisecond: 0 }));
  pushChip("plus-30d", isZh ? "30 天后" : "+30 Days", plus30d18);

  return chips;
}

export function buildEffectiveActionTags(perms: PermSet, isZh: boolean): EffectiveGrantActionTag[] {
  const tags: EffectiveGrantActionTag[] = [];
  if (perms.canQuery) tags.push({ key: "canQuery", label: isZh ? "查询" : "Query", code: "query", tone: "default" });
  if (perms.canDml) tags.push({ key: "canDml", label: isZh ? "变更" : "DML", code: "dml", tone: "default" });
  if (perms.canDdl) tags.push({ key: "canDdl", label: isZh ? "结构" : "DDL", code: "ddl", tone: "elevated" });
  if (perms.canExport) tags.push({ key: "canExport", label: isZh ? "导出" : "Export", code: "export", tone: "default" });
  if (perms.canAdmin) tags.push({ key: "canAdmin", label: isZh ? "运维" : "Admin", code: "admin", tone: "elevated" });
  return tags;
}

/**
 * Normalizes and deterministically sorts `EffectiveConnectionAccess[]` for the
 * "My Effective Database Authorizations" table so connection names, database scopes,
 * operation badges, and expiration metadata align in dedicated columns without jagged wrapping.
 */
export function buildEffectiveConnectionGrantItems(
  myGrants: readonly EffectiveConnectionAccess[],
  connections: readonly AdminConnectionSummary[],
  historicalConnectionMap: ReadonlyMap<string, AuditConnectionOption>,
  isZh: boolean,
  searchQuery = "",
  labelResolver: (dbType?: string | null) => string = resolveAuditEngineLabel,
): EffectiveConnectionGrantItem[] {
  const activeMap = new Map(connections.map((c) => [c.id, c]));
  const needle = searchQuery.trim().toLowerCase();
  const items: EffectiveConnectionGrantItem[] = [];

  for (const acc of myGrants) {
    if (acc.allowed === false) continue;

    const liveConn = activeMap.get(acc.connectionId);
    const histConn = liveConn ? undefined : historicalConnectionMap.get(acc.connectionId);
    const rawDbType = liveConn?.dbType ?? histConn?.dbType ?? "";
    const dbType = normalizeAuditDbType(rawDbType);
    const engineLabel = dbType ? labelResolver(dbType) : (histConn?.engineLabel ?? "");
    const connectionName = liveConn?.name || histConn?.name || acc.connectionId;
    const isHistorical = Boolean(!liveConn && histConn?.isHistorical);

    const scopes: EffectiveGrantScopeRow[] = [];
    const hasObjectRules = Boolean(acc.objectRules && acc.objectRules.length > 0);
    if (acc.allDatabases) {
      const wildcardPerms = hasAnyPerm(acc.allDatabasesPerms) ? acc.allDatabasesPerms! : hasObjectRules ? undefined : acc.perms;
      if (wildcardPerms && hasAnyPerm(wildcardPerms)) {
        scopes.push({
          key: "*",
          isWildcard: true,
          database: "*",
          perms: wildcardPerms,
          clearanceLevel: normalizeSensitivityLevel(acc.allDatabasesClearance),
          actions: buildEffectiveActionTags(wildcardPerms, isZh),
          expiresAt: acc.allDatabasesExpiresAt ?? null,
        });
      }
    }

    if (acc.databasePerms && acc.databasePerms.length > 0) {
      const sortedDbPerms = [...acc.databasePerms].sort((a, b) => a.database.localeCompare(b.database, "zh-CN"));
      for (const dbPerm of sortedDbPerms) {
        if (!hasAnyPerm(dbPerm.perms)) continue;
        scopes.push({
          key: `db:${dbPerm.database}`,
          isWildcard: false,
          database: dbPerm.database,
          perms: dbPerm.perms,
          clearanceLevel: mergeSensitivityLevels(acc.allDatabasesClearance, dbPerm.clearanceLevel),
          actions: buildEffectiveActionTags(dbPerm.perms, isZh),
          expiresAt: dbPerm.expiresAt ?? null,
        });
      }
    } else if (!acc.allDatabases && !hasObjectRules && acc.databases.length > 0) {
      const sortedDbs = [...acc.databases].sort((a, b) => a.localeCompare(b, "zh-CN"));
      const actions = buildEffectiveActionTags(acc.perms, isZh);
      for (const dbName of sortedDbs) {
        scopes.push({
          key: `db:${dbName}`,
          isWildcard: false,
          database: dbName,
          perms: acc.perms,
          clearanceLevel: normalizeSensitivityLevel(acc.allDatabasesClearance),
          actions,
          expiresAt: acc.earliestExpiresAt ?? null,
        });
      }
    }

    if (acc.objectRules && acc.objectRules.length > 0) {
      const sortedObjRules = [...acc.objectRules].sort((a, b) => {
        const dbA = a.allDatabases ? "*" : (a.databases[0] ?? "");
        const dbB = b.allDatabases ? "*" : (b.databases[0] ?? "");
        return dbA.localeCompare(dbB, "zh-CN");
      });
      sortedObjRules.forEach((rule, idx) => {
        if (!hasAnyPerm(rule.perms)) return;
        const dbLabel = rule.allDatabases ? "*" : rule.databases.join(", ");
        const objSummary = formatObjectScopeSummary(rule, isZh);
        scopes.push({
          key: `obj:${idx}:${dbLabel}:${objSummary}`,
          isWildcard: rule.allDatabases,
          database: dbLabel,
          objectScopeLabel: objSummary || undefined,
          perms: rule.perms,
          clearanceLevel: mergeSensitivityLevels(acc.allDatabasesClearance, rule.clearanceLevel),
          actions: buildEffectiveActionTags(rule.perms, isZh),
          expiresAt: rule.expiresAt ?? null,
        });
      });
    }

    if (scopes.length === 0) continue;

    const filteredScopes = needle
      ? connectionName.toLowerCase().includes(needle) || engineLabel.toLowerCase().includes(needle) || dbType.includes(needle)
        ? scopes
        : scopes.filter((scope) => scope.database.toLowerCase().includes(needle) || Boolean(scope.objectScopeLabel && scope.objectScopeLabel.toLowerCase().includes(needle)) || (scope.isWildcard && (isZh ? "全部数据库" : "all databases").includes(needle)))
      : scopes;

    if (filteredScopes.length === 0) continue;

    items.push({
      connectionId: acc.connectionId,
      connectionName,
      dbType,
      engineLabel,
      isHistorical,
      earliestExpiresAt: acc.earliestExpiresAt ?? null,
      scopes: filteredScopes,
    });
  }

  return items.sort((a, b) => a.connectionName.localeCompare(b.connectionName, "zh-CN"));
}
