import type {
  FalsePositiveReport,
  FalsePositiveReportsResponse,
  HealthResponse,
  ListEntriesResponse,
  ListEntry,
  ModelInfoResponse,
  OverviewStatsResponse,
  ReportStatus,
  ScanHistoryResponse,
  TopFlaggedDomainsResponse,
  URLCheckResponse,
  Verdict,
} from "./types.ts";

export const DASHBOARD_API_STORAGE_KEY = "phishguard_dashboard_api";

export const DEFAULT_API_BASE: string = (() => {
  const raw =
    typeof import.meta !== "undefined" &&
    import.meta.env &&
    import.meta.env.VITE_API_BASE_URL !== undefined
      ? import.meta.env.VITE_API_BASE_URL
      : typeof import.meta !== "undefined" && import.meta.env && import.meta.env.DEV
        ? "http://127.0.0.1:8000"
        : "";
  const trimmed = String(raw).trim();
  if (!trimmed || trimmed === "/") {
    return "";
  }
  return trimmed;
})();

const SESSION_API_KEY_STORAGE = "phishguard_admin_api_key";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export function getStoredAdminApiKey(): string {
  return sessionStorage.getItem(SESSION_API_KEY_STORAGE) || "";
}

export function setStoredAdminApiKey(key: string): void {
  const trimmed = key.trim();
  if (trimmed) {
    sessionStorage.setItem(SESSION_API_KEY_STORAGE, trimmed);
  } else {
    sessionStorage.removeItem(SESSION_API_KEY_STORAGE);
  }
}

export function validateApiBaseUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string") {
    throw new Error("Invalid API URL format.");
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed === "/") {
    return "";
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(
      "Invalid API URL format. Use https://..., http://localhost:..., or leave blank for same-origin proxy."
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error("API URL must not contain embedded credentials.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("API URL must start with http:// or https://.");
  }
  if (parsed.protocol === "http:" && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error("Remote API destinations must use https:// (http:// is restricted to localhost).");
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

export function resolveInitialApiBaseUrl(
  storedValue: string | null | undefined,
  fallbackBase: string = DEFAULT_API_BASE
): { apiBaseUrl: string; recoveredFromInvalid: boolean } {
  let safeFallback = "";
  try {
    safeFallback = validateApiBaseUrl(fallbackBase);
  } catch {
    safeFallback = "";
  }

  if (storedValue == null) {
    return { apiBaseUrl: safeFallback, recoveredFromInvalid: false };
  }

  try {
    return {
      apiBaseUrl: validateApiBaseUrl(storedValue),
      recoveredFromInvalid: false,
    };
  } catch {
    return {
      apiBaseUrl: safeFallback,
      recoveredFromInvalid: true,
    };
  }
}

export function buildRequestUrl(baseUrl: string, path: string): string {
  const cleanBase = validateApiBaseUrl(baseUrl);
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return cleanBase ? `${cleanBase}${normalizedPath}` : normalizedPath;
}

async function requestJson<T>(baseUrl: string, path: string, init?: RequestInit): Promise<T> {
  const targetUrl = buildRequestUrl(baseUrl, path);
  const apiKey = getStoredAdminApiKey();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (apiKey) {
    headers["X-API-Key"] = apiKey;
  }

  const resp = await fetch(targetUrl, {
    ...init,
    headers,
  });

  const data = await resp.json().catch(() => null);
  if (!resp.ok) {
    const detail =
      data && typeof data.detail === "string" ? data.detail : `Request failed (${resp.status})`;
    throw new ApiError(detail, resp.status);
  }
  if (data === null || typeof data !== "object") {
    throw new Error("Server returned an invalid non-JSON response.");
  }
  return data as T;
}

export function fetchHealth(baseUrl: string): Promise<HealthResponse> {
  return requestJson(baseUrl, "/health");
}

export function checkUrl(baseUrl: string, url: string): Promise<URLCheckResponse> {
  return requestJson(baseUrl, "/api/v1/check", {
    method: "POST",
    body: JSON.stringify({ url }),
  });
}

export function fetchOverviewStats(baseUrl: string): Promise<OverviewStatsResponse> {
  return requestJson(baseUrl, "/api/v1/stats/overview");
}

export function fetchScanHistory(
  baseUrl: string,
  params: { page?: number; pageSize?: number; verdict?: Verdict | ""; search?: string }
): Promise<ScanHistoryResponse> {
  const qs = new URLSearchParams();
  if (params.page) qs.set("page", String(params.page));
  if (params.pageSize) qs.set("page_size", String(params.pageSize));
  if (params.verdict) qs.set("verdict", params.verdict);
  if (params.search && params.search.trim()) qs.set("search", params.search.trim());
  return requestJson(baseUrl, `/api/v1/scans?${qs.toString()}`);
}

export function fetchTopFlaggedDomains(
  baseUrl: string,
  limit = 10
): Promise<TopFlaggedDomainsResponse> {
  return requestJson(baseUrl, `/api/v1/stats/top-flagged-domains?limit=${limit}`);
}

export function fetchListEntries(
  baseUrl: string,
  listType?: "allow" | "block" | ""
): Promise<ListEntriesResponse> {
  const qs = new URLSearchParams();
  if (listType) qs.set("list_type", listType);
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return requestJson(baseUrl, `/api/v1/lists${suffix}`);
}

export function createListEntry(
  baseUrl: string,
  payload: {
    list_type: "allow" | "block";
    entry_type: "url" | "domain";
    value: string;
    reason?: string;
  }
): Promise<ListEntry> {
  return requestJson(baseUrl, "/api/v1/lists", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function deleteListEntry(baseUrl: string, id: number): Promise<{ deleted: boolean }> {
  return requestJson(baseUrl, `/api/v1/lists/${id}`, { method: "DELETE" });
}

export function fetchReports(
  baseUrl: string,
  params: { status?: ReportStatus | ""; page?: number; pageSize?: number }
): Promise<FalsePositiveReportsResponse> {
  const qs = new URLSearchParams();
  if (params.status) qs.set("status", params.status);
  if (params.page) qs.set("page", String(params.page));
  if (params.pageSize) qs.set("page_size", String(params.pageSize));
  return requestJson(baseUrl, `/api/v1/reports?${qs.toString()}`);
}

export function submitReport(
  baseUrl: string,
  payload: { url: string; reason: string; reported_verdict?: string; scan_id?: number | null }
): Promise<FalsePositiveReport> {
  return requestJson(baseUrl, "/api/v1/reports", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function updateReport(
  baseUrl: string,
  reportId: number,
  payload: { status: ReportStatus; admin_notes?: string; add_to_allow_list?: boolean }
): Promise<FalsePositiveReport> {
  return requestJson(baseUrl, `/api/v1/reports/${reportId}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export function fetchModelInfo(baseUrl: string): Promise<ModelInfoResponse> {
  return requestJson(baseUrl, "/api/v1/model/info");
}
