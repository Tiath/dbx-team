<script setup lang="ts">
// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { computed, onBeforeUnmount, onMounted, ref, watch, type CSSProperties } from "vue";
import type { AuthenticatedTeamUser, TeamWatermarkSettings } from "@/lib/startup/startupAuthentication";

const props = defineProps<{
  user?: AuthenticatedTeamUser;
  clientIp?: string;
  settings: TeamWatermarkSettings;
  previewOnly?: boolean;
}>();

const WATERMARK_ELEMENT_ID = "__dbx_team_wm__";

const nowMinuteText = ref(formatDateTime(new Date()));
const isDarkTheme = ref(false);
const viewportMobile = ref(false);
const deviceDpr = ref(1);

let cachedKey = "";
let cachedResult: { dataUrl: string; cellW: number; cellH: number } | null = null;

let clockTimer: ReturnType<typeof setInterval> | undefined;
let resizeTimer: ReturnType<typeof setTimeout> | undefined;
let themeObserver: MutationObserver | undefined;
let tamperObserver: MutationObserver | undefined;
let observingTamper = false;

function formatDateTime(now = new Date()): string {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  const hh = String(now.getHours()).padStart(2, "0");
  const mm = String(now.getMinutes()).padStart(2, "0");
  return `${y}-${m}-${d} ${hh}:${mm}`;
}

function syncEnvironmentState() {
  if (typeof window === "undefined" || typeof document === "undefined") return;
  isDarkTheme.value = document.documentElement.classList.contains("dark");
  viewportMobile.value = window.innerWidth < 768;
  deviceDpr.value = window.devicePixelRatio || 1;
}

const watermarkLines = computed<string[]>(() => {
  const display = props.user?.displayName?.trim() || "";
  const username = props.user?.username?.trim() || "";
  const baseIdentity = display && username && display !== username ? `${display} ${username}` : display || username || "DBX Team";
  const line1 = props.settings.showIp && props.clientIp?.trim() ? `${baseIdentity} · ${props.clientIp.trim()}` : baseIdentity;

  const lines = [line1];
  if (props.settings.showTime) {
    lines.push(nowMinuteText.value);
  }
  const custom = props.settings.customText?.trim();
  if (custom) {
    lines.push(custom);
  }
  return lines;
});

function resolveFillStyle(dark: boolean, density: TeamWatermarkSettings["density"]): string {
  // Default "subtle" matches lsym-bd-crm's signature `rgba(0, 0, 0, 0.05)` brick-wall watermark
  if (density === "strong") {
    return dark ? "rgba(255, 255, 255, 0.135)" : "rgba(0, 0, 0, 0.12)";
  }
  if (density === "medium") {
    return dark ? "rgba(255, 255, 255, 0.09)" : "rgba(0, 0, 0, 0.08)";
  }
  return dark ? "rgba(255, 255, 255, 0.055)" : "rgba(0, 0, 0, 0.05)";
}

function buildBrickWatermarkTile(lines: string[], dark: boolean, density: TeamWatermarkSettings["density"], isMobile: boolean, dpr: number): { dataUrl: string; cellW: number; cellH: number } {
  const baseCellW = isMobile ? 120 : 262;
  const baseCellH = isMobile ? 84 : 175;
  if (typeof document === "undefined") {
    return { dataUrl: "", cellW: baseCellW, cellH: baseCellH };
  }

  const key = `${lines.join("\n")}|${dark ? 1 : 0}|${density}|${isMobile ? 1 : 0}|${dpr}`;
  if (key === cachedKey && cachedResult) {
    return cachedResult;
  }

  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    return { dataUrl: "", cellW: baseCellW, cellH: baseCellH };
  }

  const fontSize = isMobile ? 12 : 18;
  const fontSpec = `${fontSize}px -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif`;
  ctx.font = fontSpec;

  let maxLineWidth = 0;
  for (const line of lines) {
    const measured = ctx.measureText(line).width;
    if (measured > maxLineWidth) maxLineWidth = measured;
  }

  // Keep lsym-bd-crm's exact 262x175 (desktop) / 120x84 (mobile) brick tile for normal lines,
  // and expand horizontally only if IP + custom text exceed the base tile width.
  const rad = (25 * Math.PI) / 180;
  const projectedW = Math.ceil(maxLineWidth * Math.cos(rad) + (isMobile ? 28 : 54));
  const extraLineH = lines.length > 2 ? Math.round(fontSize * 1.35) : 0;
  const cellW = Math.max(baseCellW, projectedW);
  const cellH = baseCellH + extraLineH;

  // Two-row brick-wall canvas: row 2 shifts horizontally by half a tile (`cellW / 2`)
  const width = cellW;
  const height = cellH * 2;

  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, width, height);

  ctx.fillStyle = resolveFillStyle(dark, density);
  ctx.font = fontSpec;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";

  const lineStep = fontSize * 1.6;
  const totalSpan = (lines.length - 1) * lineStep;

  const drawMark = (cx: number, cy: number) => {
    ctx.save();
    ctx.translate(cx, cy);
    ctx.rotate(-rad);
    for (let i = 0; i < lines.length; i++) {
      const yOffset = -totalSpan / 2 + i * lineStep;
      ctx.fillText(lines[i]!, 0, yOffset);
    }
    ctx.restore();
  };

  // Row 1: centered
  drawMark(cellW / 2, cellH / 2);
  // Row 2: shifted right by half a tile + left wraparound for seamless horizontal repeat
  drawMark(cellW, cellH + cellH / 2);
  drawMark(0, cellH + cellH / 2);

  const built = { dataUrl: canvas.toDataURL(), cellW, cellH };
  cachedKey = key;
  cachedResult = built;
  return built;
}

const currentTile = computed(() => buildBrickWatermarkTile(watermarkLines.value, isDarkTheme.value, props.settings.density, viewportMobile.value, deviceDpr.value));

const previewInlineStyle = computed<CSSProperties>(() => {
  const { dataUrl, cellW, cellH } = currentTile.value;
  if (!dataUrl) return {};
  return {
    backgroundRepeat: "repeat",
    backgroundImage: `url(${dataUrl})`,
    backgroundSize: `${cellW}px ${cellH * 2}px`,
    backgroundPosition: `${-Math.round(cellW / 2)}px ${-Math.round(cellH / 2)}px`,
  };
});

function buildEnforcedCssText(dataUrl: string, cellW: number, cellH: number): string {
  const offsetX = -Math.round(cellW / 2);
  const offsetY = -Math.round(cellH / 2);
  return [
    "position:fixed !important",
    "inset:0 !important",
    "width:100vw !important",
    "height:100vh !important",
    "pointer-events:none !important",
    "user-select:none !important",
    "z-index:2147483640 !important",
    "display:block !important",
    "visibility:visible !important",
    "opacity:1 !important",
    "transform:none !important",
    "clip-path:none !important",
    "filter:none !important",
    "-webkit-print-color-adjust:exact !important",
    "print-color-adjust:exact !important",
    "background-repeat:repeat !important",
    `background-image:url(${dataUrl}) !important`,
    `background-size:${cellW}px ${cellH * 2}px !important`,
    `background-position:${offsetX}px ${offsetY}px !important`,
  ].join(";");
}

function stopTamperObserve() {
  tamperObserver?.disconnect();
  observingTamper = false;
}

function startTamperObserve() {
  if (observingTamper || !tamperObserver || typeof document === "undefined") return;
  observingTamper = true;
  tamperObserver.observe(document.body, { childList: true });
  const wmEl = document.getElementById(WATERMARK_ELEMENT_ID);
  if (wmEl) {
    tamperObserver.observe(wmEl, { attributes: true, attributeFilter: ["style", "class", "id", "hidden"] });
  }
}

function removeGlobalWatermarkEl() {
  stopTamperObserve();
  if (typeof document === "undefined") return;
  const existing = document.getElementById(WATERMARK_ELEMENT_ID);
  if (existing) existing.remove();
}

function ensureGlobalWatermark() {
  if (props.previewOnly || typeof document === "undefined") return;
  if (!props.settings.enabled || !props.user) {
    removeGlobalWatermarkEl();
    return;
  }
  const { dataUrl, cellW, cellH } = currentTile.value;
  if (!dataUrl) return;

  stopTamperObserve();
  let el = document.getElementById(WATERMARK_ELEMENT_ID) as HTMLDivElement | null;
  if (!el || !document.body.contains(el) || el.hasAttribute("hidden") || el.style.display === "none" || el.style.visibility === "hidden" || el.style.opacity === "0") {
    if (el) el.remove();
    el = document.createElement("div");
    document.body.appendChild(el);
  }
  el.id = WATERMARK_ELEMENT_ID;
  el.setAttribute("aria-hidden", "true");
  el.setAttribute("data-dbx-team-watermark", "active");
  el.removeAttribute("hidden");
  el.className = "pointer-events-none fixed inset-0";
  el.style.cssText = buildEnforcedCssText(dataUrl, cellW, cellH);
  startTamperObserve();
}

function handleWindowResize() {
  if (resizeTimer) clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    syncEnvironmentState();
    ensureGlobalWatermark();
  }, 200);
}

watch(
  [() => props.settings.enabled, () => props.user?.id, currentTile, () => props.previewOnly],
  () => {
    ensureGlobalWatermark();
  },
  { deep: false },
);

onMounted(() => {
  syncEnvironmentState();
  if (typeof document !== "undefined" && !props.previewOnly) {
    tamperObserver = new MutationObserver(() => {
      ensureGlobalWatermark();
    });
  }
  if (typeof document !== "undefined") {
    themeObserver = new MutationObserver(() => {
      syncEnvironmentState();
      ensureGlobalWatermark();
    });
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
  }
  if (typeof window !== "undefined") {
    window.addEventListener("resize", handleWindowResize);
  }
  clockTimer = setInterval(() => {
    nowMinuteText.value = formatDateTime(new Date());
    ensureGlobalWatermark();
  }, 60_000);
  ensureGlobalWatermark();
});

onBeforeUnmount(() => {
  if (clockTimer) clearInterval(clockTimer);
  if (resizeTimer) clearTimeout(resizeTimer);
  if (typeof window !== "undefined") {
    window.removeEventListener("resize", handleWindowResize);
  }
  themeObserver?.disconnect();
  removeGlobalWatermarkEl();
});
</script>

<template>
  <div v-if="previewOnly && settings.enabled" aria-hidden="true" class="pointer-events-none absolute inset-0 select-none" :style="previewInlineStyle" />
</template>
