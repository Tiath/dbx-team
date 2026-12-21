// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { databaseManifestEntry } from "@/lib/database/databaseDriverManifest";
import type { AdminConnectionSummary, AuditFacetsResponse } from "@/lib/team/teamApi";
import type { DatabaseType } from "@/types/database";

export interface AuditEngineOption {
  dbType: string;
  label: string;
  activeConnectionCount: number;
  historicalEventCount: number;
  lastTsMs: number;
  isHistorical: boolean;
}

export interface AuditConnectionOption {
  id: string;
  name: string;
  dbType: string;
  engineLabel: string;
  database?: string | null;
  historicalEventCount: number;
  lastTsMs: number;
  isHistorical: boolean;
}

export function normalizeAuditDbType(raw?: string | null): string {
  const trimmed = (raw ?? "").trim().toLowerCase();
  if (!trimmed || trimmed === "unknown") return "";
  return trimmed;
}

const SUB_ENGINE_LABELS: Readonly<Record<string, string>> = {
  kafka: "Apache Kafka",
  rocketmq: "Apache RocketMQ",
  rabbitmq: "RabbitMQ",
  pulsar: "Apache Pulsar",
};

export function resolveAuditEngineLabel(dbType?: string | null): string {
  const normalized = normalizeAuditDbType(dbType);
  if (!normalized) return "";
  return databaseManifestEntry(normalized as DatabaseType)?.label ?? SUB_ENGINE_LABELS[normalized] ?? normalized;
}

/**
 * Build the dynamic engine selector options for the Team Audit Log view.
 *
 * Rules:
 * 1. Active created connections come first (deduplicated by `dbType`, showing connection counts).
 * 2. Engines that no longer have an active connection in `connections`, but do exist in `audit_events`
 *    facets, are appended with `isHistorical = true` so historical logs of deleted connections remain filterable.
 * 3. Engines with neither a created connection nor historical audit logs are excluded completely.
 */
export function buildAuditEngineOptions(connections: readonly AdminConnectionSummary[], facets?: AuditFacetsResponse | null, labelResolver: (dbType: string) => string = resolveAuditEngineLabel): AuditEngineOption[] {
  const byType = new Map<string, AuditEngineOption>();

  for (const conn of connections) {
    const dbType = normalizeAuditDbType(conn.dbType);
    if (!dbType) continue;
    const existing = byType.get(dbType);
    if (existing) {
      existing.activeConnectionCount += 1;
    } else {
      byType.set(dbType, {
        dbType,
        label: labelResolver(dbType),
        activeConnectionCount: 1,
        historicalEventCount: 0,
        lastTsMs: 0,
        isHistorical: false,
      });
    }
  }

  for (const facet of facets?.dbTypes ?? []) {
    const dbType = normalizeAuditDbType(facet.dbType);
    if (!dbType || facet.eventCount <= 0) continue;
    const existing = byType.get(dbType);
    if (existing) {
      existing.historicalEventCount += facet.eventCount;
      existing.lastTsMs = Math.max(existing.lastTsMs, facet.lastTsMs);
    } else {
      byType.set(dbType, {
        dbType,
        label: labelResolver(dbType),
        activeConnectionCount: 0,
        historicalEventCount: facet.eventCount,
        lastTsMs: facet.lastTsMs,
        isHistorical: true,
      });
    }
  }

  return Array.from(byType.values()).sort((a, b) => {
    if (a.isHistorical !== b.isHistorical) return a.isHistorical ? 1 : -1;
    if (!a.isHistorical) {
      if (b.activeConnectionCount !== a.activeConnectionCount) {
        return b.activeConnectionCount - a.activeConnectionCount;
      }
      return a.label.localeCompare(b.label, "zh-CN");
    }
    if (b.lastTsMs !== a.lastTsMs) return b.lastTsMs - a.lastTsMs;
    return a.label.localeCompare(b.label, "zh-CN");
  });
}

/**
 * Build the linked connection selector options, filtered by `selectedDbType` when set.
 * Includes active connections first and appends deleted connections from historical audit facets
 * marked with `isHistorical = true`.
 */
export function buildAuditConnectionOptions(connections: readonly AdminConnectionSummary[], facets?: AuditFacetsResponse | null, selectedDbType = "", labelResolver: (dbType: string) => string = resolveAuditEngineLabel): AuditConnectionOption[] {
  const filterType = normalizeAuditDbType(selectedDbType);
  const byId = new Map<string, AuditConnectionOption>();

  for (const conn of connections) {
    const id = conn.id.trim();
    if (!id) continue;
    const dbType = normalizeAuditDbType(conn.dbType);
    byId.set(id, {
      id,
      name: conn.name || id,
      dbType,
      engineLabel: dbType ? labelResolver(dbType) : "",
      database: conn.database,
      historicalEventCount: 0,
      lastTsMs: 0,
      isHistorical: false,
    });
  }

  for (const facet of facets?.connections ?? []) {
    const id = facet.connectionId.trim();
    if (!id || facet.eventCount <= 0) continue;
    const existing = byId.get(id);
    if (existing) {
      existing.historicalEventCount += facet.eventCount;
      existing.lastTsMs = Math.max(existing.lastTsMs, facet.lastTsMs);
      if (!existing.dbType) {
        const dbType = normalizeAuditDbType(facet.dbType);
        existing.dbType = dbType;
        existing.engineLabel = dbType ? labelResolver(dbType) : "";
      }
    } else {
      const dbType = normalizeAuditDbType(facet.dbType);
      byId.set(id, {
        id,
        name: facet.connectionName?.trim() || id,
        dbType,
        engineLabel: dbType ? labelResolver(dbType) : "",
        database: null,
        historicalEventCount: facet.eventCount,
        lastTsMs: facet.lastTsMs,
        isHistorical: true,
      });
    }
  }

  return Array.from(byId.values())
    .filter((item) => !filterType || item.dbType === filterType)
    .sort((a, b) => {
      if (a.isHistorical !== b.isHistorical) return a.isHistorical ? 1 : -1;
      if (!a.isHistorical) {
        return a.name.localeCompare(b.name, "zh-CN");
      }
      if (b.lastTsMs !== a.lastTsMs) return b.lastTsMs - a.lastTsMs;
      return a.name.localeCompare(b.name, "zh-CN");
    });
}
