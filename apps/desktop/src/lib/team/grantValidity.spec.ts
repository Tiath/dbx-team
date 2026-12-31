// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { resetLocalTimeZone, setLocalTimeZone } from "@internationalized/date";
import { afterEach, describe, expect, it } from "vitest";
import { buildEffectiveConnectionGrantItems, buildGrantDeadlineQuickChips, defaultCustomGrantExpirySec, formatGrantDeadlineMinute, parseGrantDeadlineInput } from "./grantValidity";
import type { AdminConnectionSummary, EffectiveConnectionAccess, PermSet } from "./teamApi";

const READ_ONLY_PERMS: PermSet = {
  canQuery: true,
  canDml: false,
  canDdl: false,
  canExport: false,
  canAdmin: false,
};

const READ_WRITE_PERMS: PermSet = {
  canQuery: true,
  canDml: true,
  canDdl: false,
  canExport: true,
  canAdmin: false,
};

afterEach(() => {
  resetLocalTimeZone();
});

describe("grantValidity helpers", () => {
  it("rounds default custom expiry up to the next 15-minute boundary ~4 hours ahead", () => {
    setLocalTimeZone("Asia/Shanghai");
    const nowSec = parseGrantDeadlineInput("2026-12-24 12:51")!;
    const defaultSec = defaultCustomGrantExpirySec(nowSec);

    expect(defaultSec % (15 * 60)).toBe(0);
    expect(formatGrantDeadlineMinute(defaultSec)).toBe("2026-12-24 17:00");
  });

  it("formats and parses minute-precision local deadlines symmetrically", () => {
    setLocalTimeZone("Asia/Shanghai");
    const ts = parseGrantDeadlineInput("2026-12-31 18:30");
    expect(ts).not.toBeNull();
    expect(formatGrantDeadlineMinute(ts!)).toBe("2026-12-31 18:30");
    expect(parseGrantDeadlineInput("2026-12-31T18:30")).toBe(ts);
    expect(parseGrantDeadlineInput("not-a-date")).toBeNull();
  });

  it("builds context-aware future deadline quick chips", () => {
    setLocalTimeZone("Asia/Shanghai");
    const morningNow = parseGrantDeadlineInput("2026-12-24 10:15")!;
    const morningChips = buildGrantDeadlineQuickChips(morningNow, true);
    expect(morningChips.map((c) => c.id)).toContain("today-18");
    expect(morningChips.map((c) => c.id)).toContain("today-end");
    expect(morningChips.map((c) => c.id)).toContain("tomorrow-18");
    expect(morningChips.every((c) => c.expiresAt > morningNow)).toBe(true);

    const lateNightNow = parseGrantDeadlineInput("2026-12-24 22:30")!;
    const lateChips = buildGrantDeadlineQuickChips(lateNightNow, false);
    expect(lateChips.map((c) => c.id)).not.toContain("today-18");
    expect(lateChips.map((c) => c.id)).toContain("today-end");
    expect(lateChips.map((c) => c.id)).toContain("tomorrow-18");
  });

  it("normalizes, sorts, and filters effective connection authorizations deterministically", () => {
    const connections: AdminConnectionSummary[] = [
      { id: "conn-b", name: "User Analytics PG", dbType: "postgres", database: "analytics" },
      { id: "conn-a", name: "Core Order MySQL", dbType: "mysql", database: "orders" },
    ];
    const myGrants: EffectiveConnectionAccess[] = [
      {
        connectionId: "conn-b",
        allowed: true,
        allDatabases: true,
        databases: [],
        perms: READ_ONLY_PERMS,
        allDatabasesPerms: READ_ONLY_PERMS,
        databasePerms: [{ database: "sandbox", perms: READ_WRITE_PERMS, expiresAt: 1800000000 }],
        earliestExpiresAt: 1800000000,
        allDatabasesExpiresAt: null,
      },
      {
        connectionId: "conn-a",
        allowed: true,
        allDatabases: false,
        databases: ["zebra_db", "alpha_db"],
        perms: READ_WRITE_PERMS,
        databasePerms: [
          { database: "zebra_db", perms: READ_ONLY_PERMS, expiresAt: null },
          { database: "alpha_db", perms: READ_WRITE_PERMS, expiresAt: 1799000000 },
        ],
        earliestExpiresAt: 1799000000,
      },
    ];

    const items = buildEffectiveConnectionGrantItems(myGrants, connections, new Map(), true, "", (t) => (t === "mysql" ? "MySQL" : "PostgreSQL"));
    expect(items.map((i) => i.connectionName)).toEqual(["Core Order MySQL", "User Analytics PG"]);
    expect(items[0]!.scopes.map((s) => s.database)).toEqual(["alpha_db", "zebra_db"]);
    expect(items[0]!.scopes[0]!.actions.map((a) => a.code)).toEqual(["query", "dml", "export"]);
    expect(items[1]!.scopes.map((s) => s.key)).toEqual(["*", "db:sandbox"]);

    const filtered = buildEffectiveConnectionGrantItems(myGrants, connections, new Map(), true, "sandbox", (t) => (t === "mysql" ? "MySQL" : "PostgreSQL"));
    expect(filtered).toHaveLength(1);
    expect(filtered[0]!.connectionId).toBe("conn-b");
    expect(filtered[0]!.scopes.map((s) => s.database)).toEqual(["sandbox"]);
  });

  it("renders fine-grained schema and table objectRules in effective connection items", () => {
    const connections: AdminConnectionSummary[] = [
      { id: "pg-main", name: "Core PG", dbType: "postgres", database: "app" },
      { id: "my-main", name: "Order MySQL", dbType: "mysql", database: "shop" },
    ];
    const myGrants: EffectiveConnectionAccess[] = [
      {
        connectionId: "pg-main",
        allowed: true,
        allDatabases: false,
        databases: ["app"],
        perms: READ_WRITE_PERMS,
        databasePerms: [],
        objectRules: [
          {
            allDatabases: false,
            databases: ["app"],
            allSchemas: false,
            schemas: ["bi"],
            allTables: true,
            tables: [],
            perms: READ_ONLY_PERMS,
            clearanceLevel: "L1",
            expiresAt: null,
          },
          {
            allDatabases: false,
            databases: ["app"],
            allSchemas: false,
            schemas: ["sandbox"],
            allTables: false,
            tables: ["tmp_*", "orders"],
            perms: READ_WRITE_PERMS,
            clearanceLevel: "L2",
            expiresAt: 1800000000,
          },
        ],
        earliestExpiresAt: 1800000000,
      },
      {
        connectionId: "my-main",
        allowed: true,
        allDatabases: false,
        databases: ["shop"],
        perms: READ_ONLY_PERMS,
        databasePerms: [],
        objectRules: [
          {
            allDatabases: false,
            databases: ["shop"],
            allSchemas: true,
            schemas: [],
            allTables: false,
            tables: ["orders"],
            perms: READ_ONLY_PERMS,
            clearanceLevel: "L1",
            expiresAt: null,
          },
        ],
        earliestExpiresAt: null,
      },
    ];

    const items = buildEffectiveConnectionGrantItems(myGrants, connections, new Map(), true, "", (t) => (t === "mysql" ? "MySQL" : "PostgreSQL"));
    expect(items).toHaveLength(2);
    expect(items[0]!.scopes.map((s) => s.objectScopeLabel)).toEqual(["Schema: bi · *", "sandbox · tmp_*, orders"]);
    expect(items[1]!.scopes.map((s) => s.objectScopeLabel)).toEqual(["表: orders"]);

    // Search filters by schema/table objectScopeLabel too
    const filteredByTable = buildEffectiveConnectionGrantItems(myGrants, connections, new Map(), true, "tmp_*", (t) => (t === "mysql" ? "MySQL" : "PostgreSQL"));
    expect(filteredByTable).toHaveLength(1);
    expect(filteredByTable[0]!.connectionId).toBe("pg-main");
    expect(filteredByTable[0]!.scopes).toHaveLength(1);
    expect(filteredByTable[0]!.scopes[0]!.objectScopeLabel).toBe("sandbox · tmp_*, orders");
  });
});
