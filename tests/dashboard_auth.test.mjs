import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

import {
  canFetchProtectedSections,
  shouldPromptForAdminKeyBeforeFetch,
} from "../frontend/src/authGate.ts";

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
});
