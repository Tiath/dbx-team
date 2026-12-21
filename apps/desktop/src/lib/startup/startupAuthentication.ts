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

export interface StartupAuthentication {
  required: boolean;
  authenticated: boolean;
  setup_required: boolean;
  team_mode?: boolean;
  user?: AuthenticatedTeamUser;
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
  return {
    required: result.required,
    authenticated: result.authenticated,
    setup_required: "setup_required" in result && result.setup_required === true,
    team_mode: teamMode,
    user,
  };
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
