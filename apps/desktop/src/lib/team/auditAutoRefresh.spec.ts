// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import {
  clampAuditDetailPaneWidth,
  createAuditAutoRefreshController,
  DEFAULT_AUDIT_AUTO_REFRESH_SEC,
  formatAuditRefreshClock,
  hasUnseenAuditFacetInEvents,
  normalizeAuditAutoRefreshSec,
  reconcileAuditDetailState,
  reconcileSelectedAuditEvent,
  resolveAuditRowClick,
  shouldRunAuditAutoRefresh,
} from "./auditAutoRefresh";
import type { AuditEvent } from "./teamApi";

function makeAuditEvent(seq: number, overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    seq,
    eventId: `ev-${seq}`,
    prevHash: `hash-${seq - 1}`,
    eventHash: `hash-${seq}`,
    tsStartMs: 1700000000000 + seq * 1000,
    tsEndMs: 1700000000010 + seq * 1000,
    durationMs: 10,
    userId: "u-1",
    username: "alice",
    role: "member",
    sessionId: "s-1",
    clientIp: "127.0.0.1",
    category: "execution",
    source: "web",
    origin: "user",
    connectionId: "conn-pg",
    connectionName: "Orders PG",
    dbType: "postgres",
    dbHost: "10.0.0.10",
    databaseName: "orders",
    schemaName: "public",
    operationPerm: "query",
    statementType: "SELECT",
    statementText: `SELECT * FROM orders WHERE id = ${seq}`,
    statementTruncated: false,
    statementHash: `stmt-${seq}`,
    decision: "allowed",
    denyReason: null,
    status: "ok",
    errorMessage: null,
    affectedRows: null,
    returnedRows: 1,
    executionId: `exec-${seq}`,
    ...overrides,
  };
}

describe("auditAutoRefresh helpers", () => {
  it("defaults to 5 seconds and normalizes supported interval presets", () => {
    expect(DEFAULT_AUDIT_AUTO_REFRESH_SEC).toBe(5);
    expect(normalizeAuditAutoRefreshSec(5)).toBe(5);
    expect(normalizeAuditAutoRefreshSec("10")).toBe(10);
    expect(normalizeAuditAutoRefreshSec("0")).toBe(0);
    expect(normalizeAuditAutoRefreshSec("999")).toBe(5);
    expect(normalizeAuditAutoRefreshSec(undefined)).toBe(5);
  });

  it("gates background polling strictly on open, active, audit tab, initialized, positive interval, and visible document", () => {
    const base = {
      open: true,
      active: true,
      activeTab: "audit",
      initialized: true,
      intervalSec: 5,
      documentHidden: false,
    };
    expect(shouldRunAuditAutoRefresh(base)).toBe(true);
    expect(shouldRunAuditAutoRefresh({ ...base, active: undefined })).toBe(true);
    expect(shouldRunAuditAutoRefresh({ ...base, open: false })).toBe(false);
    expect(shouldRunAuditAutoRefresh({ ...base, active: false })).toBe(false);
    expect(shouldRunAuditAutoRefresh({ ...base, activeTab: "users" })).toBe(false);
    expect(shouldRunAuditAutoRefresh({ ...base, initialized: false })).toBe(false);
    expect(shouldRunAuditAutoRefresh({ ...base, intervalSec: 0 })).toBe(false);
    expect(shouldRunAuditAutoRefresh({ ...base, documentHidden: true })).toBe(false);
  });

  it("preserves exact selected AuditEvent identity and retains off-page selection during silent auto-refresh", () => {
    const ev1 = makeAuditEvent(1);
    const ev2 = makeAuditEvent(2);
    const ev3 = makeAuditEvent(3);

    expect(reconcileSelectedAuditEvent(null, [ev2, ev1])).toBe(ev2);
    expect(reconcileSelectedAuditEvent(null, [])).toBeNull();

    const clonedEv1 = { ...ev1 };
    expect(reconcileSelectedAuditEvent(ev1, [ev3, ev2, clonedEv1], { preserveOffPageSelection: true })).toBe(ev1);

    // Off-page during silent background poll keeps the inspected event open
    expect(reconcileSelectedAuditEvent(ev1, [ev3, ev2], { preserveOffPageSelection: true })).toBe(ev1);
    // Off-page during manual filter/page change selects top item of new page
    expect(reconcileSelectedAuditEvent(ev1, [ev3, ev2], { preserveOffPageSelection: false })).toBe(ev3);
  });

  it("expands audit detail pane when clicking a log statement and toggles collapsed when clicking the active row again", () => {
    const ev1 = makeAuditEvent(1);
    const ev2 = makeAuditEvent(2);

    // Clicking a row from collapsed state expands and selects it
    expect(resolveAuditRowClick(null, false, ev1)).toEqual({ selected: ev1, expanded: true });

    // Clicking another row while expanded switches selection and stays expanded
    expect(resolveAuditRowClick(ev1, true, ev2)).toEqual({ selected: ev2, expanded: true });

    // Clicking the currently expanded row collapses the detail pane
    expect(resolveAuditRowClick(ev2, true, ev2)).toEqual({ selected: ev2, expanded: false });

    // Clicking it again re-expands
    expect(resolveAuditRowClick(ev2, false, ev2)).toEqual({ selected: ev2, expanded: true });
  });

  it("keeps collapsed state closed across initial loads and silent polls while pinning expanded state", () => {
    const ev1 = makeAuditEvent(1);
    const ev2 = makeAuditEvent(2);

    // Initial load stays collapsed
    expect(reconcileAuditDetailState(null, false, [ev2, ev1], { silent: false })).toEqual({
      selected: null,
      expanded: false,
    });

    // Silent poll while collapsed stays collapsed
    expect(reconcileAuditDetailState(ev1, false, [ev2, { ...ev1 }], { silent: true })).toEqual({
      selected: ev1,
      expanded: false,
    });

    // Silent poll while expanded preserves exact selected event and stays expanded
    const expandedPoll = reconcileAuditDetailState(ev1, true, [ev2, { ...ev1 }], { silent: true });
    expect(expandedPoll.expanded).toBe(true);
    expect(expandedPoll.selected).toBe(ev1);

    // Manual filter returning empty rows auto-collapses detail pane
    expect(reconcileAuditDetailState(ev1, true, [], { silent: false })).toEqual({
      selected: null,
      expanded: false,
    });
  });

  it("clamps resizable detail pane width within safe bounds", () => {
    expect(clampAuditDetailPaneWidth(1200, null)).toBe(504);
    expect(clampAuditDetailPaneWidth(1200, 180)).toBe(320);
    expect(clampAuditDetailPaneWidth(1200, 1000)).toBe(816);
    expect(clampAuditDetailPaneWidth(760, 600)).toBe(380);
  });

  it("detects unseen dbTypes or connectionIds for lazy facet refresh", () => {
    const knownTypes = new Set(["postgres"]);
    const knownConns = new Set(["conn-pg"]);

    expect(hasUnseenAuditFacetInEvents([makeAuditEvent(1)], knownTypes, knownConns)).toBe(false);
    expect(hasUnseenAuditFacetInEvents([makeAuditEvent(2, { dbType: "unknown", connectionId: "" })], knownTypes, knownConns)).toBe(false);
    expect(hasUnseenAuditFacetInEvents([makeAuditEvent(3, { dbType: "StarRocks" })], knownTypes, knownConns)).toBe(true);
    expect(hasUnseenAuditFacetInEvents([makeAuditEvent(4, { connectionId: "conn-new" })], knownTypes, knownConns)).toBe(true);
  });

  it("formats local refresh clock timestamps as HH:mm:ss", () => {
    expect(formatAuditRefreshClock(0)).toBe("");
    const sample = new Date(2026, 11, 25, 9, 5, 7).getTime();
    expect(formatAuditRefreshClock(sample)).toBe("09:05:07");
  });

  it("polls every 5 seconds, pauses when inactive/hidden, refreshes on resume, and skips overlapping or busy ticks", async () => {
    vi.useFakeTimers();
    try {
      let eligible = true;
      const intervalSec = 5;
      let busy = false;
      let refreshCount = 0;
      const pendingResolvers: Array<() => void> = [];

      const controller = createAuditAutoRefreshController({
        canRefresh: () => eligible && intervalSec > 0,
        getIntervalMs: () => intervalSec * 1000,
        isBusy: () => busy,
        onRefresh: () => {
          refreshCount += 1;
          return new Promise<void>((resolve) => {
            pendingResolvers.push(resolve);
          });
        },
      });

      controller.resetTimer();
      expect(controller.isActive()).toBe(true);
      expect(refreshCount).toBe(0);

      // Advance 5s -> triggers first poll
      vi.advanceTimersByTime(5000);
      expect(refreshCount).toBe(1);

      // Another 5s while first poll is still in flight -> skipped (overlap protection)
      vi.advanceTimersByTime(5000);
      expect(refreshCount).toBe(1);
      pendingResolvers.shift()?.();
      await Promise.resolve();

      // Next 5s -> triggers second poll
      vi.advanceTimersByTime(5000);
      expect(refreshCount).toBe(2);
      pendingResolvers.shift()?.();
      await Promise.resolve();

      // Busy manual query -> skipped
      busy = true;
      vi.advanceTimersByTime(5000);
      expect(refreshCount).toBe(2);
      busy = false;

      // Leaving audit tab -> stops timer
      eligible = false;
      controller.sync({ refreshOnResume: true });
      expect(controller.isActive()).toBe(false);
      vi.advanceTimersByTime(15000);
      expect(refreshCount).toBe(2);

      // Returning to audit tab -> immediately refreshes once and re-arms 5s interval
      eligible = true;
      controller.sync({ refreshOnResume: true });
      expect(controller.isActive()).toBe(true);
      expect(refreshCount).toBe(3);
      pendingResolvers.shift()?.();
      await Promise.resolve();

      vi.advanceTimersByTime(5000);
      expect(refreshCount).toBe(4);
      pendingResolvers.shift()?.();
      await Promise.resolve();

      controller.stop();
      expect(controller.isActive()).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });
});
