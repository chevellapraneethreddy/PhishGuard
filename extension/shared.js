/**
 * Shared pure utilities for PhishGuard Chromium MV3 extension.
 * Used by background.js, popup.js, warning.js, and unit tests.
 */

export const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
export const REQUEST_TIMEOUT_MS = 5000;

export const STORAGE_KEYS = Object.freeze({
  apiBaseUrl: "phishguard_api_base_url",
  apiKey: "phishguard_api_key",
  linkProtectionEnabled: "phishguard_link_protection_enabled",
});

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const VALID_VERDICTS = new Set(["legitimate", "suspicious", "phishing"]);

/**
 * Validate and normalize a user-configured backend API URL.
 * Rejects embedded credentials, non-HTTP(S) schemes, and unencrypted HTTP
 * for non-loopback hosts so clicked URLs are not leaked over plaintext.
 */
export function normalizeApiBaseUrl(rawUrl) {
  if (typeof rawUrl !== "string") {
    throw new Error("API URL must be a string.");
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("API URL cannot be empty.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid API URL format.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("API URL must not contain embedded credentials.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("API URL must start with http:// or https://.");
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === "http:" && !LOOPBACK_HOSTS.has(host)) {
    throw new Error("Remote API URLs must use https:// (http:// is only allowed for localhost).");
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

/**
 * Build authentication headers for PhishGuard API requests when an API key is configured.
 */
export function buildAuthHeaders(apiKey) {
  const trimmed = typeof apiKey === "string" ? apiKey.trim() : "";
  return trimmed ? { "X-API-Key": trimmed } : {};
}

/**
 * Return a Chrome optional host-permission pattern (scheme://host/* without port)
 * when extra host permission is needed beyond manifest.json host_permissions.
 * Loopback HTTP origins (e.g. http://127.0.0.1:8001 or http://localhost:8001) are
 * already covered across all ports by manifest host_permissions.
 */
export function getOptionalHostPermissionPattern(normalizedApiUrl) {
  const parsed = new URL(normalizedApiUrl);
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(host)) {
    return null;
  }
  return `${parsed.protocol}//${host}/*`;
}

/**
 * Return true only for HTTP/HTTPS URLs that should be checked by PhishGuard.
 */
export function isInspectableHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * Validate that a /api/v1/check response contains expected verdict and score fields.
 */
export function validateCheckResponse(payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error("Invalid response payload from PhishGuard server.");
  }
  if (!VALID_VERDICTS.has(payload.verdict) || typeof payload.risk_score !== "number") {
    throw new Error("PhishGuard server returned an incomplete verdict payload.");
  }
  return payload;
}

/**
 * Fetch JSON with an AbortController timeout so navigation never hangs indefinitely.
 */
export async function fetchJsonWithTimeout(
  url,
  options = {},
  timeoutMs = REQUEST_TIMEOUT_MS,
  fetchImpl = globalThis.fetch
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const extraHeaders =
      options.headers instanceof Headers
        ? Object.fromEntries(options.headers.entries())
        : { ...(options.headers || {}) };
    const response = await fetchImpl(url, {
      ...options,
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...extraHeaders,
      },
    });

    let body = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }

    if (!response.ok) {
      const detail =
        (body && typeof body.detail === "string" && body.detail) ||
        `HTTP ${response.status}`;
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }

    if (body === null || typeof body !== "object") {
      throw new Error("Invalid non-JSON response from PhishGuard server.");
    }
    return body;
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error(`Request timed out after ${timeoutMs}ms.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Build extension warning interstitial URL with serialized scan details.
 */
export function buildWarningPageUrl(extensionBaseUrl, scanResult) {
  const params = new URLSearchParams({
    url: scanResult.url || "",
    normalized_url: scanResult.normalized_url || "",
    verdict: scanResult.verdict || "phishing",
    risk_score: String(scanResult.risk_score ?? 1.0),
    model_version: scanResult.model_version || "unknown",
    decision_source: scanResult.decision_source || "ml_model",
    scan_id: scanResult.scan_id != null ? String(scanResult.scan_id) : "",
    reasons: JSON.stringify(Array.isArray(scanResult.reasons) ? scanResult.reasons : []),
  });
  return `${extensionBaseUrl}?${params.toString()}`;
}
