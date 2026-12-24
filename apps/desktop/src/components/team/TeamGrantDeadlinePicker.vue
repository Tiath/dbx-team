<script setup lang="ts">
// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
import { computed, nextTick, reactive, ref, shallowRef, watch } from "vue";
import type { CalendarDateTime } from "@internationalized/date";
import { endOfMonth, startOfMonth, startOfWeek } from "@internationalized/date";
import { CalendarClock, ChevronDown, ChevronLeft, ChevronRight, Clock } from "@lucide/vue";
import { Button } from "@/components/ui/button";
import { calendarDateTimeFromFields, calendarDateTimeToUnixSeconds, isValidLocalDateTime, parseLocalDateTime, unixSecondsToCalendarDateTime, type CalendarDateTimeLike } from "@/components/ui/date-time-picker";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { buildGrantDeadlineQuickChips, defaultCustomGrantExpirySec, formatCalendarDateTimeMinute, formatGrantDeadlineMinute } from "@/lib/team/grantValidity";

type QuickPresetId = "permanent" | "1h" | "4h" | "24h" | "7d";

const props = withDefaults(
  defineProps<{
    modelValue?: number | null;
    open?: boolean;
    nowUnixSec: number;
    isZh?: boolean;
    locale?: string;
    disabled?: boolean;
    align?: "start" | "center" | "end";
    showPresetBar?: boolean;
    activePreset?: QuickPresetId | "custom" | "timestamp";
    currentExpiresAt?: number | null;
    triggerText?: string;
    triggerClass?: string;
  }>(),
  {
    modelValue: null,
    open: undefined,
    isZh: true,
    locale: "zh-CN",
    disabled: false,
    align: "start",
    showPresetBar: false,
    activePreset: undefined,
    currentExpiresAt: null,
    triggerText: "",
    triggerClass: "",
  },
);

const emit = defineEmits<{
  "update:modelValue": [unixSec: number];
  "update:open": [open: boolean];
  apply: [unixSec: number];
  "select-preset": [preset: QuickPresetId];
  extend: [addSeconds: number];
}>();

const localOpen = ref(false);
const draft = shallowRef<CalendarDateTime>(unixSecondsToCalendarDateTime(defaultCustomGrantExpirySec(props.nowUnixSec)));
const visibleMonth = shallowRef<CalendarDateTime>(startOfMonth(draft.value));
const textInput = ref("");
const textInvalid = ref(false);
const timeInputs = reactive({ hour: "18", minute: "00" });
const timeInvalid = reactive({ hour: false, minute: false });

const isOpen = computed(() => props.open ?? localOpen.value);
const resolvedLocale = computed(() => props.locale || (props.isZh ? "zh-CN" : "en-US"));
const todayLocal = computed(() => unixSecondsToCalendarDateTime(props.nowUnixSec));
const quickChips = computed(() => buildGrantDeadlineQuickChips(props.nowUnixSec, props.isZh));

const presetButtons = computed<Array<{ id: QuickPresetId; label: string }>>(() => [
  { id: "permanent", label: props.isZh ? "长期有效" : "Permanent" },
  { id: "1h", label: props.isZh ? "1 小时" : "1h" },
  { id: "4h", label: props.isZh ? "4 小时" : "4h" },
  { id: "24h", label: props.isZh ? "24 小时" : "24h" },
  { id: "7d", label: props.isZh ? "7 天" : "7d" },
]);

const commonTimeSlots = [
  { label: "09:00", hour: 9, minute: 0, second: 0 },
  { label: "12:00", hour: 12, minute: 0, second: 0 },
  { label: "18:00", hour: 18, minute: 0, second: 0 },
  { label: "23:59", hour: 23, minute: 59, second: 59 },
] as const;

const draftUnixSec = computed<number | null>(() => {
  if (textInvalid.value || timeInvalid.hour || timeInvalid.minute) return null;
  if (!isValidLocalDateTime(draft.value)) return null;
  try {
    return calendarDateTimeToUnixSeconds(draft.value);
  } catch {
    return null;
  }
});

const canApply = computed<boolean>(() => !props.disabled && draftUnixSec.value !== null && draftUnixSec.value > props.nowUnixSec);

const displayTriggerLabel = computed<string>(() => {
  if (props.triggerText) return props.triggerText;
  if (props.modelValue && props.modelValue > 0) {
    return formatGrantDeadlineMinute(props.modelValue);
  }
  return props.isZh ? "选择截止时间" : "Select deadline";
});

const monthHeading = computed<string>(() => {
  const d = visibleMonth.value.toDate("UTC");
  return new Intl.DateTimeFormat(resolvedLocale.value, { calendar: "gregory", year: "numeric", month: "long", timeZone: "UTC" }).format(d);
});

const canGoPrevMonth = computed<boolean>(() => {
  const prevEnd = endOfMonth(visibleMonth.value.subtract({ months: 1 })).set({ hour: 23, minute: 59, second: 59, millisecond: 0 });
  return prevEnd.compare(todayLocal.value) >= 0;
});

const isViewingCurrentMonth = computed<boolean>(() => visibleMonth.value.year === todayLocal.value.year && visibleMonth.value.month === todayLocal.value.month);

const weekDays = computed<string[]>(() => {
  const sunday = parseLocalDateTime("2023-01-01 00:00:00")!;
  const firstDay = startOfWeek(sunday, resolvedLocale.value);
  const formatter = new Intl.DateTimeFormat(resolvedLocale.value, { calendar: "gregory", weekday: "narrow", timeZone: "UTC" });
  return Array.from({ length: 7 }, (_, idx) => formatter.format(firstDay.add({ days: idx }).toDate("UTC")));
});

const calendarWeeks = computed<CalendarDateTime[][]>(() => {
  const firstDay = startOfWeek(startOfMonth(visibleMonth.value), resolvedLocale.value);
  const lastDay = endOfMonth(visibleMonth.value);
  const diffDays = Math.round((lastDay.toDate("UTC").getTime() - firstDay.toDate("UTC").getTime()) / 86_400_000);
  const weeks = Math.max(4, Math.min(6, Math.ceil((diffDays + 1) / 7)));
  return Array.from({ length: weeks }, (_, w) => Array.from({ length: 7 }, (_, d) => firstDay.add({ days: w * 7 + d })));
});

const remainingPreviewText = computed<string>(() => {
  const target = draftUnixSec.value;
  if (target === null) {
    return props.isZh ? "时间格式无效" : "Invalid date/time";
  }
  const diff = target - props.nowUnixSec;
  if (diff <= 0) {
    return props.isZh ? "需晚于当前时间" : "Must be in the future";
  }
  if (diff < 3600) {
    const mins = Math.max(1, Math.ceil(diff / 60));
    return props.isZh ? `有效时长：约 ${mins} 分钟` : `Valid for ~${mins}m`;
  }
  if (diff < 86400) {
    const hours = Math.floor(diff / 3600);
    const mins = Math.floor((diff % 3600) / 60);
    if (props.isZh) return mins > 0 ? `有效时长：约 ${hours} 小时 ${mins} 分` : `有效时长：约 ${hours} 小时`;
    return mins > 0 ? `Valid for ~${hours}h ${mins}m` : `Valid for ~${hours}h`;
  }
  const days = Math.floor(diff / 86400);
  const hours = Math.floor((diff % 86400) / 3600);
  if (props.isZh) return hours > 0 ? `有效时长：约 ${days} 天 ${hours} 小时` : `有效时长：约 ${days} 天`;
  return hours > 0 ? `Valid for ~${days}d ${hours}h` : `Valid for ~${days}d`;
});

watch(
  () => props.open,
  (nextOpen, prevOpen) => {
    if (nextOpen && !prevOpen) {
      beginDraft();
    }
  },
);

function pad2(val: number): string {
  return String(val).padStart(2, "0");
}

function resolveInitialUnixSec(): number {
  if (props.currentExpiresAt && props.currentExpiresAt > props.nowUnixSec) {
    return props.currentExpiresAt;
  }
  if (props.modelValue && props.modelValue > props.nowUnixSec) {
    return props.modelValue;
  }
  return defaultCustomGrantExpirySec(props.nowUnixSec);
}

function syncFromCalendarDateTime(next: CalendarDateTime) {
  draft.value = next;
  visibleMonth.value = startOfMonth(next);
  textInput.value = formatCalendarDateTimeMinute(next);
  textInvalid.value = false;
  timeInputs.hour = pad2(next.hour);
  timeInputs.minute = pad2(next.minute);
  timeInvalid.hour = false;
  timeInvalid.minute = false;
}

function beginDraft() {
  const baseSec = resolveInitialUnixSec();
  syncFromCalendarDateTime(unixSecondsToCalendarDateTime(baseSec));
}

function setOpen(next: boolean) {
  if (next && props.disabled) return;
  if (next && !isOpen.value) {
    beginDraft();
  }
  if (props.open === undefined) {
    localOpen.value = next;
  }
  emit("update:open", next);
}

function isSameDay(a: CalendarDateTimeLike, b: CalendarDateTimeLike): boolean {
  return a.year === b.year && a.month === b.month && a.day === b.day;
}

function isOutsideVisibleMonth(day: CalendarDateTime): boolean {
  return day.year !== visibleMonth.value.year || day.month !== visibleMonth.value.month;
}

function isDaySelectable(day: CalendarDateTime): boolean {
  const dayLastSec = day.set({ hour: 23, minute: 59, second: 59, millisecond: 0 });
  return dayLastSec.compare(todayLocal.value) >= 0;
}

function showPreviousMonth() {
  if (!canGoPrevMonth.value) return;
  visibleMonth.value = startOfMonth(visibleMonth.value.subtract({ months: 1 }));
}

function showNextMonth() {
  visibleMonth.value = startOfMonth(visibleMonth.value.add({ months: 1 }));
}

function jumpToToday() {
  const nowCal = todayLocal.value;
  let next = draft.value.set({ year: nowCal.year, month: nowCal.month, day: nowCal.day });
  if (next.compare(nowCal) <= 0) {
    next = unixSecondsToCalendarDateTime(defaultCustomGrantExpirySec(props.nowUnixSec));
  }
  syncFromCalendarDateTime(next);
}

function selectCalendarDay(day: CalendarDateTime) {
  if (props.disabled || !isDaySelectable(day)) return;
  let next = draft.value.set({ year: day.year, month: day.month, day: day.day });
  if (isSameDay(day, todayLocal.value) && next.compare(todayLocal.value) <= 0) {
    const fallback = unixSecondsToCalendarDateTime(Math.ceil((props.nowUnixSec + 3600) / 900) * 900);
    if (isSameDay(fallback, day)) {
      next = fallback;
    } else {
      next = day.set({ hour: 23, minute: 59, second: 59, millisecond: 0 });
    }
  }
  syncFromCalendarDateTime(next);
}

function selectQuickChip(expiresAt: number) {
  syncFromCalendarDateTime(unixSecondsToCalendarDateTime(expiresAt));
}

function isChipMatched(expiresAt: number): boolean {
  return draftUnixSec.value !== null && Math.abs(draftUnixSec.value - expiresAt) < 60;
}

function selectTimeSlot(slot: { hour: number; minute: number; second: number }) {
  const next = calendarDateTimeFromFields(draft.value).set({
    hour: slot.hour,
    minute: slot.minute,
    second: slot.second,
    millisecond: 0,
  });
  syncFromCalendarDateTime(next);
}

function isTimeSlotMatched(slot: { hour: number; minute: number }): boolean {
  return !timeInvalid.hour && !timeInvalid.minute && draft.value.hour === slot.hour && draft.value.minute === slot.minute;
}

function onTimePartInput(part: "hour" | "minute", event: Event) {
  const max = part === "hour" ? 23 : 59;
  const raw = (event.target as HTMLInputElement).value.replace(/\D/g, "").slice(0, 2);
  timeInputs[part] = raw;
  const num = Number(raw);
  const invalid = raw.length === 0 || !Number.isInteger(num) || num < 0 || num > max;
  timeInvalid[part] = invalid;
  if (invalid) return;

  const second = part === "minute" && num === 59 && draft.value.hour === 23 ? 59 : 0;
  const next = calendarDateTimeFromFields(draft.value).set({ [part]: num, second, millisecond: 0 });
  draft.value = next;
  textInput.value = formatCalendarDateTimeMinute(next);
  textInvalid.value = false;
}

function normalizeTimePart(part: "hour" | "minute") {
  timeInputs[part] = pad2(draft.value[part]);
  timeInvalid[part] = false;
}

function stepTimePart(part: "hour" | "minute", delta: number) {
  const mod = part === "hour" ? 24 : 60;
  const nextVal = (draft.value[part] + delta + mod) % mod;
  const second = part === "minute" && nextVal === 59 && draft.value.hour === 23 ? 59 : 0;
  const next = calendarDateTimeFromFields(draft.value).set({ [part]: nextVal, second, millisecond: 0 });
  syncFromCalendarDateTime(next);
}

function onTimePartKeydown(part: "hour" | "minute", event: KeyboardEvent) {
  if (event.key === "ArrowUp") {
    event.preventDefault();
    stepTimePart(part, 1);
  } else if (event.key === "ArrowDown") {
    event.preventDefault();
    stepTimePart(part, -1);
  } else if (event.key === "Enter") {
    event.preventDefault();
    normalizeTimePart(part);
    handleApply();
  }
}

function onTextInput(event: Event) {
  const raw = (event.target as HTMLInputElement).value;
  textInput.value = raw;
  const parsed = parseLocalDateTime(raw);
  if (!parsed || !isValidLocalDateTime(parsed)) {
    textInvalid.value = raw.trim().length > 0;
    return;
  }
  textInvalid.value = false;
  draft.value = parsed;
  visibleMonth.value = startOfMonth(parsed);
  timeInputs.hour = pad2(parsed.hour);
  timeInputs.minute = pad2(parsed.minute);
  timeInvalid.hour = false;
  timeInvalid.minute = false;
}

function onTextBlur() {
  if (!textInvalid.value) {
    textInput.value = formatCalendarDateTimeMinute(draft.value);
  }
}

function handleSelectPreset(preset: QuickPresetId) {
  emit("select-preset", preset);
  void nextTick(() => setOpen(false));
}

function handleQuickExtend(addSeconds: number) {
  emit("extend", addSeconds);
  void nextTick(() => setOpen(false));
}

function handleApply() {
  if (!canApply.value || draftUnixSec.value === null) return;
  const value = draftUnixSec.value;
  emit("update:modelValue", value);
  emit("apply", value);
  setOpen(false);
}
</script>

<template>
  <Popover :open="isOpen" :modal="false" @update:open="setOpen">
    <PopoverTrigger as-child>
      <slot name="trigger" :open="isOpen" :display-text="displayTriggerLabel">
        <button
          type="button"
          :disabled="disabled"
          class="inline-flex h-6 items-center gap-1.5 rounded-md border border-primary/35 bg-background px-2 text-[11px] font-medium text-foreground tabular-nums shadow-2xs transition-colors hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50 cursor-pointer"
          :class="triggerClass"
        >
          <CalendarClock class="h-3.5 w-3.5 shrink-0 text-primary" />
          <span class="truncate font-mono">{{ displayTriggerLabel }}</span>
          <ChevronDown class="h-3 w-3 shrink-0 text-muted-foreground transition-transform duration-150" :class="{ 'rotate-180': isOpen }" />
        </button>
      </slot>
    </PopoverTrigger>

    <PopoverContent :align="align" side="bottom" :collision-padding="10" class="w-[20rem] max-h-[var(--reka-popover-content-available-height)] max-w-[calc(100vw-1rem)] gap-2.5 overflow-y-auto rounded-lg p-3">
      <!-- Optional Row Quick Presets -->
      <div v-if="showPresetBar" class="space-y-2 border-b pb-2.5">
        <div class="flex items-center justify-between text-[11px]">
          <span class="font-semibold text-foreground">{{ isZh ? "一键设定授权时效" : "Quick Grant Validity" }}</span>
          <span v-if="currentExpiresAt && currentExpiresAt > nowUnixSec" class="inline-flex items-center gap-1">
            <button type="button" class="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20 cursor-pointer" @click="handleQuickExtend(7200)">{{ isZh ? "顺延 +2h" : "+2h" }}</button>
            <button type="button" class="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20 cursor-pointer" @click="handleQuickExtend(86400)">{{ isZh ? "顺延 +24h" : "+24h" }}</button>
          </span>
        </div>
        <div class="grid grid-cols-5 gap-1">
          <button
            v-for="preset in presetButtons"
            :key="preset.id"
            type="button"
            class="h-6 rounded border px-1 text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap"
            :class="activePreset === preset.id ? 'border-primary bg-primary text-primary-foreground shadow-2xs' : 'bg-muted/30 text-foreground hover:bg-muted'"
            @click="handleSelectPreset(preset.id)"
          >
            {{ preset.label }}
          </button>
        </div>
      </div>

      <!-- Custom Deadline Header & Smart Chips -->
      <div class="space-y-1.5">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-semibold text-foreground">{{ showPresetBar ? (isZh ? "自定义截止日期与时刻" : "Custom Expiration Deadline") : isZh ? "选择授权截止时间" : "Select Expiration Time" }}</span>
          <button v-if="!isViewingCurrentMonth" type="button" class="text-[11px] font-medium text-primary hover:underline cursor-pointer" @click="jumpToToday">{{ isZh ? "回到今天" : "Today" }}</button>
        </div>

        <div class="flex flex-wrap gap-1">
          <button
            v-for="chip in quickChips"
            :key="chip.id"
            type="button"
            class="h-6 rounded-md border px-2 text-[11px] transition-colors cursor-pointer"
            :class="isChipMatched(chip.expiresAt) ? 'border-primary/50 bg-primary/15 text-primary font-medium' : 'bg-muted/25 text-muted-foreground hover:bg-muted hover:text-foreground'"
            @click="selectQuickChip(chip.expiresAt)"
          >
            {{ chip.label }}
          </button>
        </div>
      </div>

      <!-- Visual Month Calendar -->
      <div class="rounded-md border bg-muted/15 p-2 space-y-1.5">
        <div class="flex items-center justify-between gap-1">
          <Button type="button" variant="ghost" size="icon-xs" class="h-6 w-6" :disabled="disabled || !canGoPrevMonth" :aria-label="isZh ? '上个月' : 'Previous month'" @click="showPreviousMonth">
            <ChevronLeft class="h-3.5 w-3.5" />
          </Button>
          <span class="text-xs font-semibold tabular-nums">{{ monthHeading }}</span>
          <Button type="button" variant="ghost" size="icon-xs" class="h-6 w-6" :disabled="disabled" :aria-label="isZh ? '下个月' : 'Next month'" @click="showNextMonth">
            <ChevronRight class="h-3.5 w-3.5" />
          </Button>
        </div>

        <div class="space-y-0.5 text-center text-[11px]">
          <div class="grid grid-cols-7 gap-0.5">
            <div v-for="(wd, idx) in weekDays" :key="`${wd}-${idx}`" class="py-0.5 font-medium text-muted-foreground">{{ wd }}</div>
          </div>
          <div v-for="(week, wIdx) in calendarWeeks" :key="wIdx" class="grid grid-cols-7 gap-0.5">
            <button
              v-for="day in week"
              :key="day.toString()"
              type="button"
              :disabled="disabled || !isDaySelectable(day)"
              class="flex h-7 w-full items-center justify-center rounded text-xs tabular-nums transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/60 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-30 cursor-pointer"
              :class="[
                isOutsideVisibleMonth(day) ? 'text-muted-foreground/70' : 'text-foreground',
                isSameDay(day, draft) ? 'bg-primary text-primary-foreground font-semibold shadow-2xs hover:bg-primary/90' : 'hover:bg-muted',
                isSameDay(day, todayLocal) && !isSameDay(day, draft) ? 'ring-1 ring-primary/50 font-medium' : '',
              ]"
              @click="selectCalendarDay(day)"
            >
              {{ day.day }}
            </button>
          </div>
        </div>
      </div>

      <!-- Time Bar & Direct Input -->
      <div class="space-y-2">
        <div class="flex items-center justify-between gap-2">
          <div class="inline-flex items-center gap-1">
            <span class="text-[11px] font-medium text-muted-foreground mr-0.5">{{ isZh ? "时刻" : "Time" }}</span>
            <input
              :value="timeInputs.hour"
              type="text"
              inputmode="numeric"
              maxlength="2"
              :disabled="disabled"
              :aria-label="isZh ? '小时' : 'Hour'"
              :aria-invalid="timeInvalid.hour"
              class="h-7 w-9 rounded border bg-background px-1 text-center font-mono text-xs tabular-nums outline-none focus:border-ring focus:ring-2 focus:ring-ring/40 aria-invalid:border-destructive"
              @input="onTimePartInput('hour', $event)"
              @blur="normalizeTimePart('hour')"
              @keydown="onTimePartKeydown('hour', $event)"
            />
            <span class="font-mono text-xs text-muted-foreground">:</span>
            <input
              :value="timeInputs.minute"
              type="text"
              inputmode="numeric"
              maxlength="2"
              :disabled="disabled"
              :aria-label="isZh ? '分钟' : 'Minute'"
              :aria-invalid="timeInvalid.minute"
              class="h-7 w-9 rounded border bg-background px-1 text-center font-mono text-xs tabular-nums outline-none focus:border-ring focus:ring-2 focus:ring-ring/40 aria-invalid:border-destructive"
              @input="onTimePartInput('minute', $event)"
              @blur="normalizeTimePart('minute')"
              @keydown="onTimePartKeydown('minute', $event)"
            />
          </div>

          <div class="flex items-center gap-1">
            <button
              v-for="slot in commonTimeSlots"
              :key="slot.label"
              type="button"
              class="h-6 rounded border px-1.5 font-mono text-[10px] tabular-nums transition-colors cursor-pointer"
              :class="isTimeSlotMatched(slot) ? 'border-primary/50 bg-primary/15 text-primary font-semibold' : 'bg-background text-muted-foreground hover:bg-muted hover:text-foreground'"
              @click="selectTimeSlot(slot)"
            >
              {{ slot.label }}
            </button>
          </div>
        </div>

        <input
          :value="textInput"
          type="text"
          autocomplete="off"
          spellcheck="false"
          :disabled="disabled"
          :aria-invalid="textInvalid"
          :placeholder="isZh ? 'YYYY-MM-DD HH:mm（可直接粘贴或编辑）' : 'YYYY-MM-DD HH:mm'"
          class="h-7 w-full rounded border bg-muted/20 px-2.5 font-mono text-xs tabular-nums outline-none transition-colors focus:bg-background focus:border-ring focus:ring-2 focus:ring-ring/40 aria-invalid:border-destructive"
          @input="onTextInput"
          @blur="onTextBlur"
          @keydown.enter.prevent="handleApply"
        />
      </div>

      <!-- Live Countdown Summary & Actions -->
      <div class="flex items-center justify-between gap-2 border-t pt-2">
        <span class="inline-flex items-center gap-1 text-[11px] truncate" :class="canApply ? 'text-sky-600 dark:text-sky-400 font-medium' : 'text-destructive'">
          <Clock v-if="canApply" class="h-3 w-3 shrink-0" />
          <span class="truncate">{{ remainingPreviewText }}</span>
        </span>
        <div class="flex items-center gap-1.5 shrink-0">
          <Button type="button" variant="outline" size="sm" class="h-7 px-2.5 text-xs" @click="setOpen(false)">{{ isZh ? "取消" : "Cancel" }}</Button>
          <Button type="button" size="sm" class="h-7 px-3 text-xs" :disabled="!canApply" @click="handleApply">{{ isZh ? "确定" : "Apply" }}</Button>
        </div>
      </div>
    </PopoverContent>
  </Popover>
</template>
