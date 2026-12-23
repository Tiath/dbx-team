// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { buildAuditConnectionOptions, buildAuditEngineOptions, normalizeAuditDbType, resolveAuditEngineLabel } from "./auditFilterOptions";
import type { AdminConnectionSummary, AuditFacetsResponse } from "./teamApi";

const TEST_LABELS: Record<string, string> = {
  starrocks: "StarRocks",
  nacos: "Nacos",
  kafka: "Apache Kafka",
  qdrant: "Qdrant",
  redis: "Redis",
  mysql: "MySQL",
};

const labelResolver = (dbType: string) => TEST_LABELS[dbType] ?? dbType;

describe("auditFilterOptions", () => {
  it("normalizes dbType and resolves official manifest and MQ sub-engine labels", () => {
    expect(normalizeAuditDbType("  StarRocks ")).toBe("starrocks");
    expect(normalizeAuditDbType("UNKNOWN")).toBe("");
    expect(normalizeAuditDbType("")).toBe("");
    expect(normalizeAuditDbType(null)).toBe("");

    expect(resolveAuditEngineLabel("starrocks")).toBe("StarRocks");
    expect(resolveAuditEngineLabel("nacos")).toBe("Nacos");
    expect(resolveAuditEngineLabel("qdrant")).toBe("Qdrant");
    expect(resolveAuditEngineLabel("kafka")).toBe("Apache Kafka");
    expect(resolveAuditEngineLabel("rabbitmq")).toBe("RabbitMQ");
    expect(resolveAuditEngineLabel("rocketmq")).toBe("Apache RocketMQ");
    expect(resolveAuditEngineLabel("pulsar")).toBe("Apache Pulsar");
    expect(resolveAuditEngineLabel("etcd")).toBe("etcd");
  });

  it("excludes unconfigured engines when neither connections nor audit facets exist", () => {
    expect(buildAuditEngineOptions([], null, labelResolver)).toEqual([]);
    expect(buildAuditConnectionOptions([], null, "", labelResolver)).toEqual([]);
  });

  it("aggregates active connections across any engine and appends deleted historical engines after active ones", () => {
    const connections: AdminConnectionSummary[] = [
      { id: "nacos-1", name: "Prod Nacos", dbType: "nacos", database: "public" },
      { id: "sr-1", name: "SR Cluster A", dbType: "starrocks", database: "analytics" },
      { id: "sr-2", name: "SR Cluster B", dbType: "starrocks", database: "ods" },
      { id: "qdrant-1", name: "Vector Search", dbType: "qdrant", database: null },
    ];
    const facets: AuditFacetsResponse = {
      dbTypes: [
        { dbType: "starrocks", eventCount: 42, lastTsMs: 2000 },
        { dbType: "kafka", eventCount: 15, lastTsMs: 5000 },
        { dbType: "redis", eventCount: 7, lastTsMs: 3000 },
        { dbType: "unknown", eventCount: 3, lastTsMs: 9000 },
      ],
      connections: [],
    };

    const options = buildAuditEngineOptions(connections, facets, labelResolver);
    expect(
      options.map((item) => ({
        dbType: item.dbType,
        label: item.label,
        active: item.activeConnectionCount,
        events: item.historicalEventCount,
        isHistorical: item.isHistorical,
      })),
    ).toEqual([
      { dbType: "starrocks", label: "StarRocks", active: 2, events: 42, isHistorical: false },
      { dbType: "nacos", label: "Nacos", active: 1, events: 0, isHistorical: false },
      { dbType: "qdrant", label: "Qdrant", active: 1, events: 0, isHistorical: false },
      { dbType: "kafka", label: "Apache Kafka", active: 0, events: 15, isHistorical: true },
      { dbType: "redis", label: "Redis", active: 0, events: 7, isHistorical: true },
    ]);
  });

  it("links connection options to selectedDbType and preserves deleted historical connections with badges", () => {
    const connections: AdminConnectionSummary[] = [
      { id: "sr-live", name: "Live StarRocks", dbType: "starrocks", database: "analytics" },
      { id: "nacos-live", name: "Live Nacos", dbType: "nacos", database: "public" },
    ];
    const facets: AuditFacetsResponse = {
      dbTypes: [
        { dbType: "starrocks", eventCount: 30, lastTsMs: 4000 },
        { dbType: "kafka", eventCount: 12, lastTsMs: 6000 },
      ],
      connections: [
        {
          connectionId: "sr-live",
          connectionName: "Old SR Name",
          dbType: "starrocks",
          eventCount: 20,
          lastTsMs: 4000,
        },
        {
          connectionId: "sr-deleted",
          connectionName: "Decommissioned SR",
          dbType: "starrocks",
          eventCount: 10,
          lastTsMs: 3500,
        },
        {
          connectionId: "kafka-deleted",
          connectionName: "Legacy Kafka",
          dbType: "kafka",
          eventCount: 12,
          lastTsMs: 6000,
        },
      ],
    };

    const allConns = buildAuditConnectionOptions(connections, facets, "", labelResolver);
    expect(allConns.map((c) => ({ id: c.id, name: c.name, isHistorical: c.isHistorical }))).toEqual([
      { id: "nacos-live", name: "Live Nacos", isHistorical: false },
      { id: "sr-live", name: "Live StarRocks", isHistorical: false },
      { id: "kafka-deleted", name: "Legacy Kafka", isHistorical: true },
      { id: "sr-deleted", name: "Decommissioned SR", isHistorical: true },
    ]);

    const srOnly = buildAuditConnectionOptions(connections, facets, "starrocks", labelResolver);
    expect(srOnly.map((c) => ({ id: c.id, isHistorical: c.isHistorical, events: c.historicalEventCount }))).toEqual([
      { id: "sr-live", isHistorical: false, events: 20 },
      { id: "sr-deleted", isHistorical: true, events: 10 },
    ]);

    const kafkaOnly = buildAuditConnectionOptions(connections, facets, "kafka", labelResolver);
    expect(kafkaOnly.map((c) => ({ id: c.id, name: c.name, isHistorical: c.isHistorical }))).toEqual([{ id: "kafka-deleted", name: "Legacy Kafka", isHistorical: true }]);
  });
});
