// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import type { AuditEvent } from "./teamApi";

export const DEFAULT_AUDIT_AUTO_REFRESH_SEC = 5;
export const AUDIT_AUTO_REFRESH_INTERVALS = [0, 3, 5, 10, 30] as const;
export type AuditAutoRefreshIntervalSec = (typeof AUDIT_AUTO_REFRESH_INTERVALS)[number];

export const MIN_AUDIT_DETAIL_PANE_WIDTH_PX = 320;
export const MIN_AUDIT_TABLE_PANE_WIDTH_PX = 380;
export const DEFAULT_AUDIT_DETAIL_PANE_RATIO = 0.42;
export const WIDE_AUDIT_DETAIL_PANE_RATIO = 0.6;
export const MAX_AUDIT_DETAIL_PANE_RATIO = 0.68;

export interface AuditAutoRefreshGateState {
  open: boolean;
  active?: boolean;
  activeTab: string;
  initialized: boolean;
  intervalSec: number;
  documentHidden?: boolean;
}

export interface AuditDetailViewState {
  selected: AuditEvent | null;
  expanded: boolean;
}

export interface AuditAutoRefreshControllerOptions {
  canRefresh: () => boolean;
  getIntervalMs: () => number;
  isBusy?: () => boolean;
  onRefresh: () => Promise<void>;
  setIntervalFn?: (handler: () => void, timeoutMs: number) => ReturnType<typeof setInterval>;
  clearIntervalFn?: (handle: ReturnType<typeof setInterval>) => void;
}

export interface AuditAutoRefreshController {
  sync: (options?: { refreshOnResume?: boolean }) => void;
  resetTimer: () => void;
  triggerNow: () => Promise<void>;
  stop: () => void;
  isActive: () => boolean;
}

/**
 * Validates and normalizes an auto-refresh interval (in seconds) against supported presets,
 * defaulting to 5 seconds when visiting the Audit Log view.
 */
export function normalizeAuditAutoRefreshSec(value: unknown, fallback: AuditAutoRefreshIntervalSec = DEFAULT_AUDIT_AUTO_REFRESH_SEC): AuditAutoRefreshIntervalSec {
  const numeric = typeof value === "number" ? value : Number(value);
  if (Number.isInteger(numeric) && (AUDIT_AUTO_REFRESH_INTERVALS as readonly number[]).includes(numeric)) {
    return numeric as AuditAutoRefreshIntervalSec;
  }
  return fallback;
}

/**
 * Determines whether background audit log polling should run right now.
 * Auto-refresh only runs while the Team & Audit workspace is open and active,
 * the Audit tab is visible, initial data load has completed, interval > 0, and the browser tab is visible.
 */
export function shouldRunAuditAutoRefresh(state: AuditAutoRefreshGateState): boolean {
  return Boolean(state.open && (state.active ?? true) && state.activeTab === "audit" && state.initialized && state.intervalSec > 0 && !state.documentHidden);
}

/**
 * Reconciles the currently inspected `selectedAuditEvent` when a refreshed page of audit events arrives.
 *
 * - Keeps the exact object reference when the selected event's `eventId` and `eventHash` are unchanged,
 *   avoiding detail-pane DOM re-renders and preserving user text selection inside the SQL `<pre>` block.
 * - During silent background polling (`preserveOffPageSelection: true`), retains a previously selected event
 *   even if burst traffic pushed it past the current page window.
 */
export function reconcileSelectedAuditEvent(current: AuditEvent | null, nextItems: readonly AuditEvent[], options?: { preserveOffPageSelection?: boolean }): AuditEvent | null {
  if (!current) {
    return nextItems[0] ?? null;
  }
  const matched = nextItems.find((item) => item.eventId === current.eventId);
  if (matched) {
    return matched.eventHash === current.eventHash ? current : matched;
  }
  if (options?.preserveOffPageSelection) {
    return current;
  }
  return nextItems[0] ?? null;
}

/**
 * Handles clicking an audit log row/statement:
 * - Clicking any row while collapsed (or clicking a different row while expanded) selects that event and expands the detail pane.
 * - Clicking the currently active row while already expanded collapses the detail pane.
 */
export function resolveAuditRowClick(currentSelected: AuditEvent | null, currentExpanded: boolean, clickedEvent: AuditEvent): AuditDetailViewState {
  if (currentExpanded && currentSelected?.eventId === clickedEvent.eventId) {
    return { selected: clickedEvent, expanded: false };
  }
  return { selected: clickedEvent, expanded: true };
}

/**
 * Reconciles both `selectedAuditEvent` and collapsible `expanded` state across manual queries and silent 5s polls.
 * - When collapsed (`!currentExpanded`), never auto-expands on background polls or filter reloads.
 * - When expanded (`currentExpanded`), keeps the detail pane pinned during silent polls, or collapses cleanly if a manual search yields 0 rows.
 */
export function reconcileAuditDetailState(currentSelected: AuditEvent | null, currentExpanded: boolean, nextItems: readonly AuditEvent[], options?: { silent?: boolean }): AuditDetailViewState {
  const silent = Boolean(options?.silent);
  if (!currentExpanded) {
    if (!currentSelected) {
      return { selected: null, expanded: false };
    }
    const matched = nextItems.find((item) => item.eventId === currentSelected.eventId);
    if (matched) {
      return {
        selected: matched.eventHash === currentSelected.eventHash ? currentSelected : matched,
        expanded: false,
      };
    }
    return {
      selected: silent ? currentSelected : null,
      expanded: false,
    };
  }

  if (nextItems.length === 0) {
    if (silent && currentSelected) {
      return { selected: currentSelected, expanded: true };
    }
    return { selected: null, expanded: false };
  }

  const nextSelected = reconcileSelectedAuditEvent(currentSelected, nextItems, { preserveOffPageSelection: silent });
  return {
    selected: nextSelected,
    expanded: nextSelected !== null,
  };
}

/**
 * Clamps the resizable Audit Detail pane width (in px) so neither the left audit table nor the right detail drawer can be crushed.
 */
export function clampAuditDetailPaneWidth(containerWidth: number, desiredWidth?: number | null, ratio = DEFAULT_AUDIT_DETAIL_PANE_RATIO): number {
  if (!Number.isFinite(containerWidth) || containerWidth <= 0) {
    return 440;
  }
  const maxByRatio = Math.floor(containerWidth * MAX_AUDIT_DETAIL_PANE_RATIO);
  const maxByTableMin = Math.max(MIN_AUDIT_DETAIL_PANE_WIDTH_PX, Math.floor(containerWidth - MIN_AUDIT_TABLE_PANE_WIDTH_PX));
  const maxWidth = Math.max(MIN_AUDIT_DETAIL_PANE_WIDTH_PX, Math.min(maxByRatio, maxByTableMin));
  const raw = desiredWidth != null && Number.isFinite(desiredWidth) ? desiredWidth : Math.round(containerWidth * ratio);
  return Math.min(maxWidth, Math.max(MIN_AUDIT_DETAIL_PANE_WIDTH_PX, Math.round(raw)));
}

/**
 * Checks whether any newly fetched audit events reference an engine (`dbType`) or `connectionId`
 * not yet present in the filter dropdown maps, allowing facet metadata to refresh lazily only when needed.
 */
export function hasUnseenAuditFacetInEvents(items: readonly AuditEvent[], knownDbTypes: ReadonlySet<string>, knownConnectionIds: ReadonlySet<string>): boolean {
  for (const item of items) {
    const dbType = (item.dbType ?? "").trim().toLowerCase();
    if (dbType && dbType !== "unknown" && !knownDbTypes.has(dbType)) {
      return true;
    }
    const connectionId = (item.connectionId ?? "").trim();
    if (connectionId && !knownConnectionIds.has(connectionId)) {
      return true;
    }
  }
  return false;
}

/** Formats a Unix millisecond timestamp as local `HH:mm:ss` for the live refresh status indicator. */
export function formatAuditRefreshClock(unixMs: number): string {
  if (!Number.isFinite(unixMs) || unixMs <= 0) return "";
  const d = new Date(unixMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/**
 * Creates a lifecycle-safe periodic refresh controller with overlap protection,
 * pause/resume awareness, and timer reset after manual searches.
 */
export function createAuditAutoRefreshController(options: AuditAutoRefreshControllerOptions): AuditAutoRefreshController {
  const setIntervalImpl = options.setIntervalFn ?? ((handler, timeoutMs) => globalThis.setInterval(handler, timeoutMs));
  const clearIntervalImpl = options.clearIntervalFn ?? ((handle) => globalThis.clearInterval(handle));

  let timer: ReturnType<typeof setInterval> | undefined;
  let activeIntervalMs = 0;
  let wasEligible = false;
  let inFlight = false;

  function clearTimer() {
    if (timer !== undefined) {
      clearIntervalImpl(timer);
      timer = undefined;
    }
    activeIntervalMs = 0;
  }

  async function runTick(): Promise<void> {
    if (!options.canRefresh() || inFlight || options.isBusy?.()) {
      return;
    }
    inFlight = true;
    try {
      await options.onRefresh();
    } finally {
      inFlight = false;
    }
  }

  function armTimer(intervalMs: number) {
    clearTimer();
    if (intervalMs <= 0) return;
    activeIntervalMs = intervalMs;
    timer = setIntervalImpl(() => {
      void runTick();
    }, intervalMs);
  }

  function stop() {
    clearTimer();
    wasEligible = false;
  }

  function resetTimer() {
    const eligible = options.canRefresh();
    const intervalMs = options.getIntervalMs();
    if (!eligible || intervalMs <= 0) {
      stop();
      return;
    }
    wasEligible = true;
    armTimer(intervalMs);
  }

  function sync(syncOptions?: { refreshOnResume?: boolean }) {
    const eligible = options.canRefresh();
    const intervalMs = options.getIntervalMs();
    if (!eligible || intervalMs <= 0) {
      stop();
      return;
    }
    const resumed = !wasEligible;
    wasEligible = true;
    if (timer === undefined || activeIntervalMs !== intervalMs) {
      armTimer(intervalMs);
    }
    if (resumed && syncOptions?.refreshOnResume) {
      void runTick();
    }
  }

  return {
    sync,
    resetTimer,
    triggerNow: runTick,
    stop,
    isActive: () => timer !== undefined,
  };
}
