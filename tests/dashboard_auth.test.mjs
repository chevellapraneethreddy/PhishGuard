import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

import {
  canFetchProtectedSections,
  shouldPromptForAdminKeyBeforeFetch,
} from "../frontend/src/authGate.ts";
import {
  buildRequestUrl,
  fetchHealth,
  fetchOverviewStats,
  resolveInitialApiBaseUrl,
  setStoredAdminApiKey,
  validateApiBaseUrl,
} from "../frontend/src/api.ts";
import {
  formatDecisionSource,
  formatDisplayUrl,
  formatRiskScore,
  formatTimestamp,
  getVerdictPillClass,
  normalizeVerdict,
} from "../frontend/src/scanFormat.ts";

test("dashboard authGate blocks protected fetches when auth is enabled without an admin key", () => {
  const healthAuthed = {
    status: "ok",
    model_loaded: true,
    model_version: "gb-day2-v2.0.0",
    database_ok: true,
    auth_enabled: true,
  };

  // No key stored -> skip protected stats/model preflight calls (prevents 401 burst)
  assert.equal(shouldPromptForAdminKeyBeforeFetch(healthAuthed, ""), true);
  assert.equal(shouldPromptForAdminKeyBeforeFetch(healthAuthed, "   "), true);

  // Key provided -> proceed to verify against backend
  assert.equal(shouldPromptForAdminKeyBeforeFetch(healthAuthed, "admin-key-123"), false);

  // Auth disabled -> proceed without requiring admin key
  assert.equal(
    shouldPromptForAdminKeyBeforeFetch({ ...healthAuthed, auth_enabled: false }, ""),
    false
  );
});

test("dashboard authGate gates child protected sections until auth verification completes", () => {
  const health = {
    status: "ok",
    model_loaded: true,
    model_version: "gb-day2-v2.0.0",
    database_ok: true,
    auth_enabled: true,
  };

  // 1. Offline / initial load before health resolves
  assert.equal(
    canFetchProtectedSections({ health: null, authRequired: false, authVerified: false }),
    false
  );

  // 2. Auth missing or invalid (401/403)
  assert.equal(
    canFetchProtectedSections({ health, authRequired: true, authVerified: false }),
    false
  );

  // 3. Re-verifying after refresh before overview/model check finishes
  assert.equal(
    canFetchProtectedSections({ health, authRequired: false, authVerified: false }),
    false
  );

  // 4. Verified successfully -> allow child sections to fetch
  assert.equal(
    canFetchProtectedSections({ health, authRequired: false, authVerified: true }),
    true
  );
});

test("App.tsx wires authGate around all protected child tabs", () => {
  const appSource = fs.readFileSync(path.resolve("frontend/src/App.tsx"), "utf8");
  assert.match(appSource, /shouldPromptForAdminKeyBeforeFetch/);
  assert.match(appSource, /canFetchProtectedSections/);
  assert.match(appSource, /protectedSectionsReady\s*\?\s*\(/);
  assert.match(appSource, /resolveInitialApiBaseUrl/);
});

test("api.ts supports Docker same-origin relative paths and rejects malformed URLs", async () => {
  assert.equal(validateApiBaseUrl(""), "");
  assert.equal(validateApiBaseUrl("   "), "");
  assert.equal(validateApiBaseUrl("/"), "");
  assert.equal(validateApiBaseUrl("http://127.0.0.1:8001/"), "http://127.0.0.1:8001");
  assert.equal(validateApiBaseUrl("https://api.example.com/pg///"), "https://api.example.com/pg");

  assert.equal(buildRequestUrl("", "/health"), "/health");
  assert.equal(buildRequestUrl("/", "api/v1/stats/overview"), "/api/v1/stats/overview");
  assert.equal(buildRequestUrl("http://127.0.0.1:8001/", "/api/v1/check"), "http://127.0.0.1:8001/api/v1/check");

  assert.throws(() => validateApiBaseUrl("replace-with-strong-scan-api-key"), /Invalid API URL format/);
  assert.throws(() => validateApiBaseUrl("localhost:8001"), /must start with http/);
  assert.throws(() => validateApiBaseUrl("undefined"), /Invalid API URL format/);
  assert.throws(() => validateApiBaseUrl("http://remote.example.com:8001"), /must use https/);
  assert.throws(() => validateApiBaseUrl("https://user:pass@api.example.com"), /embedded credentials/);

  // Malformed browser storage recovers cleanly back to Docker same-origin ("")
  assert.deepEqual(resolveInitialApiBaseUrl(null, ""), {
    apiBaseUrl: "",
    recoveredFromInvalid: false,
  });
  assert.deepEqual(resolveInitialApiBaseUrl("replace-with-scan-key", ""), {
    apiBaseUrl: "",
    recoveredFromInvalid: true,
  });
  assert.deepEqual(resolveInitialApiBaseUrl("localhost:8001", ""), {
    apiBaseUrl: "",
    recoveredFromInvalid: true,
  });
  assert.deepEqual(resolveInitialApiBaseUrl("http://127.0.0.1:8001/", ""), {
    apiBaseUrl: "http://127.0.0.1:8001",
    recoveredFromInvalid: false,
  });

  // Verify fetchHealth and fetchOverviewStats hit relative Nginx paths with X-API-Key
  const store = new Map();
  globalThis.sessionStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };

  const calls = [];
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, headers: opts.headers || {} });
    return {
      ok: true,
      status: 200,
      json: async () => ({ status: "ok", model_loaded: true, database_ok: true }),
    };
  };

  setStoredAdminApiKey("admin-secret-999");
  await fetchHealth("");
  await fetchOverviewStats("/");

  assert.equal(calls[0].url, "/health");
  assert.equal(calls[1].url, "/api/v1/stats/overview");
  assert.equal(calls[1].headers["X-API-Key"], "admin-secret-999");
});

test("scanFormat.ts formats valid scan rows and handles missing/malformed API fields safely", () => {
  assert.equal(normalizeVerdict("PHISHING"), "phishing");
  assert.equal(normalizeVerdict("legitimate"), "legitimate");
  assert.equal(normalizeVerdict(undefined), "unknown");
  assert.equal(normalizeVerdict("unexpected"), "unknown");

  assert.equal(getVerdictPillClass("suspicious"), "pill pill-suspicious");
  assert.equal(getVerdictPillClass("bad-value"), "pill pill-neutral");

  assert.equal(formatRiskScore(0.9898), "99.0%");
  assert.equal(formatRiskScore(0.0858), "8.6%");
  assert.equal(formatRiskScore(1.4), "100.0%");
  assert.equal(formatRiskScore(-0.2), "0.0%");
  assert.equal(formatRiskScore(undefined), "N/A");
  assert.equal(formatRiskScore(Number.NaN), "N/A");
  assert.equal(formatRiskScore("not-a-number"), "N/A");

  assert.equal(formatDecisionSource("ml_model", false), "ML Model");
  assert.equal(formatDecisionSource("ml_model", true), "ML Model (cached)");
  assert.equal(formatDecisionSource("ml_model+weak_signal_guard", false), "ML + Weak-Signal Guard");
  assert.equal(formatDecisionSource("allow_list", false), "Allow List");
  assert.equal(formatDecisionSource(null, false), "Unknown");

  assert.equal(formatDisplayUrl("", "https://www.wikipedia.org/"), "https://www.wikipedia.org/");
  assert.equal(formatDisplayUrl(null, null), "Unknown URL");

  assert.equal(formatTimestamp(null), "Unknown");
  assert.equal(formatTimestamp("invalid-date"), "Unknown");
  assert.notEqual(formatTimestamp("2027-01-01T09:00:00Z"), "Unknown");
});
