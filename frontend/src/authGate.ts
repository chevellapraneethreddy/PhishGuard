import type { HealthResponse } from "./types";

export interface AuthGateInput {
  health: HealthResponse | null;
  authRequired: boolean;
  authVerified: boolean;
}

/**
 * Skip protected stats/model preflight calls when /health reports auth_enabled=true
 * and no admin API key is currently stored in sessionStorage.
 */
export function shouldPromptForAdminKeyBeforeFetch(
  health: HealthResponse,
  storedAdminKey: string
): boolean {
  return Boolean(health.auth_enabled) && storedAdminKey.trim().length === 0;
}

/**
 * Allow child dashboard views (Scan History, Top Domains, Lists, Reports) to mount
 * and fetch protected admin endpoints only after auth verification succeeds.
 */
export function canFetchProtectedSections(input: AuthGateInput): boolean {
  return input.health !== null && !input.authRequired && input.authVerified;
}
