<script setup lang="ts">
// Modified by Tiath for DBX Team Edition
import { computed, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { Button } from "@/components/ui/button";
import ErrorBanner from "@/components/ui/ErrorBanner.vue";
import { Input } from "@/components/ui/input";
import LightTooltip from "@/components/ui/LightTooltip.vue";
import PasswordInput from "@/components/ui/PasswordInput.vue";
import { Lock, Loader2, ShieldCheck, ShieldQuestion, User } from "@lucide/vue";
import AppLogo from "@/components/icons/AppLogo.vue";
import { apiUrl, webPath } from "@/lib/common/webPath";
import type { LoginBranding } from "@/lib/startup/startupAuthentication";
import { translateBackendError } from "@/i18n/backend-errors";

const props = withDefaults(
  defineProps<{
    setupMode?: boolean;
    teamMode?: boolean;
    branding?: LoginBranding;
  }>(),
  { setupMode: false, teamMode: false },
);

const emit = defineEmits<{ authenticated: [] }>();
const { t, locale } = useI18n();
const isZh = computed(() => String(locale.value).toLowerCase().startsWith("zh"));

const logoFailed = ref(false);
const username = ref(props.setupMode && props.teamMode ? "admin" : "");
watch(
  () => [props.setupMode, props.teamMode] as const,
  ([setup, team]) => {
    if (setup && team && !username.value.trim()) {
      username.value = "admin";
    }
  },
);
const password = ref("");
const confirmPassword = ref("");
const captchaCode = ref("");
const captchaRequired = ref(false);
const captchaId = ref("");
const captchaImage = ref("");
const captchaLoading = ref(false);
const error = ref("");
const loading = ref(false);

// The auth routes report failures as `{"error": "..."}`, so unwrap that before
// translating; anything else is treated as a plain-text message.
async function readAuthError(res: Response): Promise<string> {
  const text = (await res.text()).trim();
  if (!text) return t("auth.loginFailed");
  let message = text;
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed.error === "string") message = parsed.error;
  } catch {
    // not JSON — fall through with the raw body
  }
  return translateBackendError(t, message) || t("auth.loginFailed");
}

/**
 * Fetch a fresh image challenge. Called once on mount and after every failed
 * attempt: the server consumes a challenge on use, so a rejected login leaves
 * the image stale.
 *
 * A 204 means the server does not want a challenge right now (`DBX_WEB_CAPTCHA`
 * is `off`, or `auto` before any failed attempt), so the field is hidden.
 */
async function refreshCaptcha() {
  if (props.setupMode) return;
  captchaLoading.value = true;
  try {
    const res = await fetch(apiUrl("/api/auth/captcha"), { headers: { Accept: "application/json" } });
    if (res.status === 204) {
      captchaRequired.value = false;
      captchaId.value = "";
      captchaImage.value = "";
      captchaCode.value = "";
      return;
    }
    if (!res.ok) throw new Error(String(res.status));
    const body = (await res.json()) as { id?: string; image?: string };
    if (body.id && body.image) {
      captchaRequired.value = true;
      captchaId.value = body.id;
      captchaImage.value = body.image;
      captchaCode.value = "";
    }
  } catch (e: any) {
    captchaRequired.value = false;
    captchaId.value = "";
    captchaImage.value = "";
    error.value = e?.message || t("auth.captchaFailed");
  } finally {
    captchaLoading.value = false;
  }
}

async function submit() {
  if (props.teamMode && !username.value.trim()) {
    error.value = isZh.value ? "请输入账号用户名" : "Please enter your username";
    return;
  }
  if (props.setupMode && password.value !== confirmPassword.value) {
    error.value = t("auth.passwordMismatch");
    return;
  }
  if (!props.setupMode && captchaRequired.value && !captchaId.value) {
    error.value = t("auth.captchaFailed");
    await refreshCaptcha();
    return;
  }

  loading.value = true;
  error.value = "";
  try {
    const url = apiUrl(props.setupMode ? "/api/auth/setup" : "/api/auth/login");
    const trimmedUser = props.teamMode ? username.value.trim() : undefined;
    const payload = props.setupMode
      ? { ...(trimmedUser ? { username: trimmedUser } : {}), password: password.value }
      : captchaRequired.value
        ? { ...(trimmedUser ? { username: trimmedUser } : {}), password: password.value, captcha_id: captchaId.value, captcha_code: captchaCode.value }
        : { ...(trimmedUser ? { username: trimmedUser } : {}), password: password.value };
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      emit("authenticated");
    } else {
      error.value = await readAuthError(res);
      if (!props.setupMode) await refreshCaptcha();
    }
  } catch (e: any) {
    error.value = e?.message || t("auth.connectFailed");
    if (!props.setupMode) await refreshCaptcha();
  } finally {
    loading.value = false;
  }
}

onMounted(() => {
  void refreshCaptcha();
});
</script>

<template>
  <div class="flex items-center justify-center h-screen bg-gradient-to-br from-background via-background to-blue-950/20">
    <div class="w-[360px] space-y-8">
      <div class="flex flex-col items-center gap-4">
        <img v-if="branding?.logo && !logoFailed" :src="webPath('/' + encodeURIComponent(branding.logo))" alt="" class="size-20 object-contain" @error="logoFailed = true" />
        <AppLogo v-else variant="tile" class="w-20 h-20 rounded-2xl shadow-lg shadow-cyan-500/15" />
        <div class="max-w-full text-center">
          <h1 v-if="branding?.name" class="line-clamp-2 break-words text-2xl font-bold tracking-tight">{{ branding.name }}</h1>
          <h1 v-else class="inline-flex items-center justify-center gap-2 text-2xl font-bold tracking-tight">
            <span>DBX</span>
            <span class="h-5 w-px bg-border" aria-hidden="true" />
            <span class="text-lg font-bold tracking-[0.18em] text-[#2B4ACB] dark:text-[#22D3EE]">TEAM</span>
          </h1>
          <p class="text-sm text-muted-foreground mt-1">
            {{ teamMode ? (setupMode ? (isZh ? "初始化团队管理员账号" : "Initialize Team Administrator") : isZh ? "使用团队内置账号登录" : "Sign in with your team account") : setupMode ? t("auth.setupDescription") : t("auth.loginDescription") }}
          </p>
        </div>
      </div>

      <form class="space-y-4" @submit.prevent="submit" autocomplete="off">
        <div v-if="setupMode" class="flex items-center justify-center gap-2 text-sm text-muted-foreground">
          <ShieldCheck class="w-4 h-4" />
          <span>{{ teamMode ? (isZh ? "创建初始管理员" : "Create Initial Admin") : t("auth.setupTitle") }}</span>
        </div>
        <div v-if="teamMode" class="relative">
          <User class="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <Input v-model="username" :placeholder="setupMode ? (isZh ? '管理员用户名 (如 admin)' : 'Admin username (e.g. admin)') : isZh ? '请输入用户名' : 'Enter username'" class="pl-10 h-11" autocomplete="username" data-testid="username-input" autofocus />
        </div>
        <div class="relative">
          <Lock class="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <PasswordInput v-model="password" :placeholder="setupMode ? t('auth.newPassword') : t('auth.enterPassword')" inputClass="pl-10 h-11" autocomplete="off" :autofocus="!teamMode" />
        </div>
        <div v-if="setupMode" class="relative">
          <Lock class="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <PasswordInput v-model="confirmPassword" :placeholder="t('auth.confirmPassword')" inputClass="pl-10 h-11" autocomplete="off" />
        </div>
        <div v-if="!setupMode && captchaRequired" class="flex items-start gap-2">
          <div class="relative flex-1">
            <ShieldQuestion class="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
            <Input v-model="captchaCode" :placeholder="t('auth.captchaPlaceholder')" class="pl-10 h-11 uppercase tracking-[0.35em]" maxlength="5" autocomplete="off" data-testid="captcha-input" />
          </div>
          <LightTooltip :text="t('auth.captchaRefresh')">
            <button type="button" class="relative h-11 w-[112px] shrink-0 overflow-hidden rounded-md border bg-muted/40 transition-opacity hover:opacity-80 disabled:opacity-60" :aria-label="t('auth.captchaRefresh')" data-testid="captcha-refresh" :disabled="captchaLoading" @click="refreshCaptcha">
              <img v-if="captchaImage" :src="captchaImage" :alt="t('auth.captchaPlaceholder')" class="h-full w-full object-cover" data-testid="captcha-image" />
              <Loader2 v-else class="absolute left-1/2 top-1/2 w-4 h-4 -translate-x-1/2 -translate-y-1/2 animate-spin text-muted-foreground" />
            </button>
          </LightTooltip>
        </div>
        <ErrorBanner v-if="error" variant="card" :title="t('auth.loginFailed')" :message="error" dismissible class="rounded-md border border-destructive/30" @dismiss="error = ''" />
        <Button type="submit" class="w-full h-11 text-sm font-medium" :disabled="loading || (teamMode && !username.trim()) || !password || (setupMode && !confirmPassword) || (!setupMode && captchaRequired && !captchaCode)">
          <Loader2 v-if="loading" class="w-4 h-4 animate-spin mr-2" />
          {{ loading ? t("auth.processing") : setupMode ? t("auth.setPassword") : t("auth.login") }}
        </Button>
      </form>

      <div class="space-y-1 text-center text-[11px] leading-relaxed text-muted-foreground/55">
        <div class="flex flex-wrap items-center justify-center gap-1">
          <span>{{ isZh ? "DBX Team 社区多租户版 · 基于开源项目" : "DBX Team Community Edition · Built on open-source" }}</span>
          <a href="https://github.com/t8y2/dbx" target="_blank" rel="noopener noreferrer" class="underline decoration-muted-foreground/30 underline-offset-2 hover:text-foreground">t8y2/dbx</a>
          <span>(Apache-2.0)</span>
        </div>
        <div class="flex flex-wrap items-center justify-center gap-1 text-[10px] text-muted-foreground/45">
          <span>{{ isZh ? "由社区独立维护 ·" : "Independently maintained ·" }}</span>
          <a href="https://github.com/Tiath/dbx-team" target="_blank" rel="noopener noreferrer" class="hover:text-foreground">Tiath/dbx-team</a>
          <span>{{ isZh ? "· 非上游官方出品" : "· Unaffiliated with upstream" }}</span>
        </div>
      </div>
    </div>
  </div>
</template>
