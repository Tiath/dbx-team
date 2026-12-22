<script setup lang="ts">
// Modified by Tiath for DBX Team Edition
import { computed } from "vue";
import { useSettingsStore } from "@/stores/settingsStore";

withDefaults(
  defineProps<{
    variant?: "tile" | "mark" | "micro";
  }>(),
  { variant: "mark" },
);

const settingsStore = useSettingsStore();
const isBlackLogo = computed(() => settingsStore.desktopSettings.icon_theme === "black");

const markPrimaryPath =
  "M 60.00 140.00 A 56.00 56.00 0 0 1 116.00 84.00 L 162.09 84.00 A 36.00 36.00 0 0 1 193.23 101.94 L 291.88 272.02 A 12.00 12.00 0 0 0 302.26 278.00 L 427.00 278.00 A 25.00 25.00 0 0 1 452.00 303.00 L 452.00 372.00 A 56.00 56.00 0 0 1 396.00 428.00 L 349.91 428.00 A 36.00 36.00 0 0 1 318.77 410.06 L 220.12 239.98 A 12.00 12.00 0 0 0 209.74 234.00 L 85.00 234.00 A 25.00 25.00 0 0 1 60.00 209.00 Z M 106.00 140.00 A 10.00 10.00 0 0 1 116.00 130.00 L 148.27 130.00 A 14.00 14.00 0 0 1 160.38 136.98 L 183.00 175.99 A 8.00 8.00 0 0 1 176.08 188.00 L 113.00 188.00 A 7.00 7.00 0 0 1 106.00 181.00 Z M 406.00 372.00 A 10.00 10.00 0 0 1 396.00 382.00 L 363.73 382.00 A 14.00 14.00 0 0 1 351.62 375.02 L 329.00 336.01 A 8.00 8.00 0 0 1 335.92 324.00 L 399.00 324.00 A 7.00 7.00 0 0 1 406.00 331.00 Z";
const markLowerLoopPath =
  "M 60.00 303.00 A 25.00 25.00 0 0 1 85.00 278.00 L 213.28 278.00 A 6.00 6.00 0 0 1 218.47 280.99 L 241.54 320.76 A 6.00 6.00 0 0 1 241.54 326.78 L 193.23 410.06 A 36.00 36.00 0 0 1 162.09 428.00 L 116.00 428.00 A 56.00 56.00 0 0 1 60.00 372.00 Z M 106.00 331.00 A 7.00 7.00 0 0 1 113.00 324.00 L 176.08 324.00 A 8.00 8.00 0 0 1 183.00 336.01 L 160.38 375.02 A 14.00 14.00 0 0 1 148.27 382.00 L 116.00 382.00 A 10.00 10.00 0 0 1 106.00 372.00 Z";
const markUpperLoopPath =
  "M 452.00 209.00 A 25.00 25.00 0 0 1 427.00 234.00 L 298.72 234.00 A 6.00 6.00 0 0 1 293.53 231.01 L 270.46 191.24 A 6.00 6.00 0 0 1 270.46 185.22 L 318.77 101.94 A 36.00 36.00 0 0 1 349.91 84.00 L 396.00 84.00 A 56.00 56.00 0 0 1 452.00 140.00 Z M 406.00 181.00 A 7.00 7.00 0 0 1 399.00 188.00 L 335.92 188.00 A 8.00 8.00 0 0 1 329.00 175.99 L 351.62 136.98 A 14.00 14.00 0 0 1 363.73 130.00 L 396.00 130.00 A 10.00 10.00 0 0 1 406.00 140.00 Z";

const microPrimaryPath =
  "M 36.00 120.00 A 58.00 58.00 0 0 1 94.00 62.00 L 149.33 62.00 A 36.00 36.00 0 0 1 180.47 79.94 L 294.20 276.02 A 12.00 12.00 0 0 0 304.58 282.00 L 451.00 282.00 A 25.00 25.00 0 0 1 476.00 307.00 L 476.00 392.00 A 58.00 58.00 0 0 1 418.00 450.00 L 362.67 450.00 A 36.00 36.00 0 0 1 331.53 432.06 L 217.80 235.98 A 12.00 12.00 0 0 0 207.42 230.00 L 61.00 230.00 A 25.00 25.00 0 0 1 36.00 205.00 Z M 82.00 120.00 A 12.00 12.00 0 0 1 94.00 108.00 L 135.51 108.00 A 14.00 14.00 0 0 1 147.62 114.98 L 180.68 171.99 A 8.00 8.00 0 0 1 173.76 184.00 L 89.00 184.00 A 7.00 7.00 0 0 1 82.00 177.00 Z M 430.00 392.00 A 12.00 12.00 0 0 1 418.00 404.00 L 376.49 404.00 A 14.00 14.00 0 0 1 364.38 397.02 L 331.32 340.01 A 8.00 8.00 0 0 1 338.24 328.00 L 423.00 328.00 A 7.00 7.00 0 0 1 430.00 335.00 Z";
const microLowerLoopPath =
  "M 36.00 307.00 A 25.00 25.00 0 0 1 61.00 282.00 L 210.98 282.00 A 6.00 6.00 0 0 1 216.17 284.99 L 239.23 324.74 A 6.00 6.00 0 0 1 239.23 330.76 L 180.47 432.06 A 36.00 36.00 0 0 1 149.33 450.00 L 94.00 450.00 A 58.00 58.00 0 0 1 36.00 392.00 Z M 82.00 335.00 A 7.00 7.00 0 0 1 89.00 328.00 L 173.76 328.00 A 8.00 8.00 0 0 1 180.68 340.01 L 147.62 397.02 A 14.00 14.00 0 0 1 135.51 404.00 L 94.00 404.00 A 12.00 12.00 0 0 1 82.00 392.00 Z";
const microUpperLoopPath =
  "M 476.00 205.00 A 25.00 25.00 0 0 1 451.00 230.00 L 301.02 230.00 A 6.00 6.00 0 0 1 295.83 227.01 L 272.77 187.26 A 6.00 6.00 0 0 1 272.77 181.24 L 331.53 79.94 A 36.00 36.00 0 0 1 362.67 62.00 L 418.00 62.00 A 58.00 58.00 0 0 1 476.00 120.00 Z M 430.00 177.00 A 7.00 7.00 0 0 1 423.00 184.00 L 338.24 184.00 A 8.00 8.00 0 0 1 331.32 171.99 L 364.38 114.98 A 14.00 14.00 0 0 1 376.49 108.00 L 418.00 108.00 A 12.00 12.00 0 0 1 430.00 120.00 Z";
</script>

<template>
  <svg v-if="variant === 'tile'" viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="DBX Team">
    <rect x="0" y="0" width="512" height="512" rx="110" fill="#080C14" />
    <rect x="5" y="5" width="502" height="502" rx="105" stroke="#1E293B" stroke-width="3.5" />
    <g transform="translate(38, 38) scale(0.8515625)">
      <path fill-rule="evenodd" clip-rule="evenodd" :d="markPrimaryPath" fill="#F8FAFC" />
      <path fill-rule="evenodd" clip-rule="evenodd" :d="markLowerLoopPath" :fill="isBlackLogo ? '#F8FAFC' : '#22D3EE'" />
      <path fill-rule="evenodd" clip-rule="evenodd" :d="markUpperLoopPath" :fill="isBlackLogo ? '#F8FAFC' : '#22D3EE'" />
    </g>
  </svg>
  <svg v-else viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="DBX Team">
    <path fill-rule="evenodd" clip-rule="evenodd" :d="variant === 'micro' ? microPrimaryPath : markPrimaryPath" class="fill-[#0B1120] dark:fill-[#F8FAFC]" />
    <path fill-rule="evenodd" clip-rule="evenodd" :d="variant === 'micro' ? microLowerLoopPath : markLowerLoopPath" :class="isBlackLogo ? 'fill-[#0B1120] dark:fill-[#F8FAFC]' : 'fill-[#2B4ACB] dark:fill-[#22D3EE]'" />
    <path fill-rule="evenodd" clip-rule="evenodd" :d="variant === 'micro' ? microUpperLoopPath : markUpperLoopPath" :class="isBlackLogo ? 'fill-[#0B1120] dark:fill-[#F8FAFC]' : 'fill-[#2B4ACB] dark:fill-[#22D3EE]'" />
  </svg>
</template>
