// Modified by Tiath for DBX Team Edition
import { apiUrl } from "@/lib/common/webPath";

export type TeamRole = "admin" | "auditor" | "member";

export interface AuthenticatedTeamUser {
  id: string;
  username: string;
  displayName: string;
  role: TeamRole;
  mustChangePassword: boolean;
}

export type WatermarkDensity = "subtle" | "medium" | "strong";

export interface TeamWatermarkSettings {
  enabled: boolean;
  showIp: boolean;
  showTime: boolean;
  customText: string;
  density: WatermarkDensity;
}

export interface LoginBranding {
  name?: string;
  logo?: string;
}

export interface StartupAuthentication {
  required: boolean;
  authenticated: boolean;
  setup_required: boolean;
  team_mode?: boolean;
  user?: AuthenticatedTeamUser;
  client_ip?: string;
  team_watermark?: TeamWatermarkSettings;
  login_branding?: LoginBranding;
}

export function defaultTeamWatermarkSettings(): TeamWatermarkSettings {
  return {
    enabled: true,
    showIp: true,
    showTime: true,
    customText: "",
    density: "subtle",
  };
}

function parseTeamWatermark(raw: unknown): TeamWatermarkSettings | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const candidate = raw as Record<string, unknown>;
  const density: WatermarkDensity = candidate.density === "medium" || candidate.density === "strong" ? candidate.density : "subtle";
  return {
    enabled: candidate.enabled !== false,
    showIp: candidate.showIp !== false,
    showTime: candidate.showTime !== false,
    customText: typeof candidate.customText === "string" ? candidate.customText : "",
    density,
  };
}

function parseTeamUser(raw: unknown): AuthenticatedTeamUser | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const candidate = raw as Record<string, unknown>;
  if (typeof candidate.id !== "string" || typeof candidate.username !== "string" || typeof candidate.displayName !== "string") return undefined;
  const role = candidate.role === "admin" || candidate.role === "auditor" || candidate.role === "member" ? candidate.role : "member";
  return {
    id: candidate.id,
    username: candidate.username,
    displayName: candidate.displayName,
    role,
    mustChangePassword: candidate.mustChangePassword === true,
  };
}

export async function checkStartupAuthentication(signal?: AbortSignal): Promise<StartupAuthentication> {
  const response = await fetch(apiUrl("/api/auth/check"), { credentials: "same-origin", signal });
  if (!response.ok) throw new Error("AUTH_CHECK_FAILED");
  const result: unknown = await response.json();
  if (!result || typeof result !== "object" || !("required" in result) || !("authenticated" in result) || typeof result.required !== "boolean" || typeof result.authenticated !== "boolean") {
    throw new Error("AUTH_CHECK_FAILED");
  }
  const teamMode = "team_mode" in result && result.team_mode === true;
  const user = "user" in result ? parseTeamUser(result.user) : undefined;
  const clientIp = "client_ip" in result && typeof result.client_ip === "string" && result.client_ip.trim() ? result.client_ip.trim() : undefined;
  const teamWatermark = "team_watermark" in result ? parseTeamWatermark(result.team_watermark) : undefined;
  const branding = "login_branding" in result ? result.login_branding : null;
  const state: StartupAuthentication = {
    required: result.required,
    authenticated: result.authenticated,
    setup_required: "setup_required" in result && result.setup_required === true,
    team_mode: teamMode,
    user,
    client_ip: clientIp,
    team_watermark: teamWatermark,
  };
  if (branding && typeof branding === "object") {
    state.login_branding = {
      name: "name" in branding && typeof branding.name === "string" ? branding.name : undefined,
      logo: "logo" in branding && typeof branding.logo === "string" ? branding.logo : undefined,
    };
  }
  return state;
}

export async function logoutWeb(): Promise<void> {
  const response = await fetch(apiUrl("/api/auth/logout"), {
    method: "POST",
    credentials: "same-origin",
  });
  if (!response.ok) {
    throw new Error("AUTH_LOGOUT_FAILED");
  }
}
