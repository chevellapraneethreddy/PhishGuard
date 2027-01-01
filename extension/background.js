import {
  DEFAULT_API_BASE_URL,
  REQUEST_TIMEOUT_MS,
  STORAGE_KEYS,
  buildAuthHeaders,
  buildWarningPageUrl,
  fetchJsonWithTimeout,
  isInspectableHttpUrl,
  normalizeApiBaseUrl,
  validateCheckResponse,
} from "./shared.js";

async function getSettings() {
  const stored = await chrome.storage.local.get([
    STORAGE_KEYS.apiBaseUrl,
    STORAGE_KEYS.apiKey,
    STORAGE_KEYS.linkProtectionEnabled,
  ]);
  let apiBaseUrl = DEFAULT_API_BASE_URL;
  if (stored[STORAGE_KEYS.apiBaseUrl]) {
    try {
      apiBaseUrl = normalizeApiBaseUrl(stored[STORAGE_KEYS.apiBaseUrl]);
    } catch {
      apiBaseUrl = DEFAULT_API_BASE_URL;
    }
  }
  const apiKey =
    typeof stored[STORAGE_KEYS.apiKey] === "string"
      ? stored[STORAGE_KEYS.apiKey].trim()
      : "";
  const linkProtectionEnabled =
    stored[STORAGE_KEYS.linkProtectionEnabled] !== undefined
      ? Boolean(stored[STORAGE_KEYS.linkProtectionEnabled])
      : true;
  return { apiBaseUrl, apiKey, linkProtectionEnabled };
}

async function checkUrlWithBackend(url, timeoutMs = REQUEST_TIMEOUT_MS) {
  if (!isInspectableHttpUrl(url)) {
    throw new Error("Only http:// and https:// URLs can be checked.");
  }
  const { apiBaseUrl, apiKey } = await getSettings();
  const headers = buildAuthHeaders(apiKey);
  const payload = await fetchJsonWithTimeout(
    `${apiBaseUrl}/api/v1/check`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({ url }),
    },
    timeoutMs
  );
  return validateCheckResponse(payload);
}

async function checkBackendHealth() {
  const { apiBaseUrl } = await getSettings();
  return fetchJsonWithTimeout(`${apiBaseUrl}/health`, { method: "GET" }, 6000);
}

async function submitFalsePositiveReport(payload) {
  const { apiBaseUrl, apiKey } = await getSettings();
  const headers = buildAuthHeaders(apiKey);
  return fetchJsonWithTimeout(
    `${apiBaseUrl}/api/v1/reports`,
    {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    },
    REQUEST_TIMEOUT_MS
  );
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  if (message.type === "PHISHGUARD_CHECK_LINK") {
    (async () => {
      const settings = await getSettings();
      if (!settings.linkProtectionEnabled) {
        if (message.openInNewTab && isInspectableHttpUrl(message.url)) {
          await chrome.tabs.create({ url: message.url });
        }
        sendResponse({ ok: true, bypassed: true, verdict: "legitimate" });
        return;
      }

      try {
        const result = await checkUrlWithBackend(message.url);
        if (result.verdict === "phishing") {
          const warningUrl = buildWarningPageUrl(
            chrome.runtime.getURL("warning.html"),
            result
          );
          if (message.openInNewTab) {
            await chrome.tabs.create({ url: warningUrl });
          } else if (sender.tab && sender.tab.id != null) {
            await chrome.tabs.update(sender.tab.id, { url: warningUrl });
          }
          sendResponse({ ok: true, blocked: true, result, warningUrl });
          return;
        }

        if (result.verdict === "legitimate" && message.openInNewTab) {
          await chrome.tabs.create({ url: message.url });
        }

        sendResponse({ ok: true, blocked: false, result });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Backend request failed.",
          apiBaseUrl: settings.apiBaseUrl,
        });
      }
    })();
    return true;
  }

  if (message.type === "PHISHGUARD_OPEN_TAB") {
    if (isInspectableHttpUrl(message.url)) {
      chrome.tabs.create({ url: message.url }).then(() => sendResponse({ ok: true }));
      return true;
    }
    sendResponse({ ok: false, error: "Invalid URL." });
    return false;
  }

  if (message.type === "PHISHGUARD_MANUAL_CHECK") {
    checkUrlWithBackend(message.url, 8000)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Backend request failed.",
        })
      );
    return true;
  }

  if (message.type === "PHISHGUARD_HEALTH") {
    checkBackendHealth()
      .then((health) => sendResponse({ ok: true, health }))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Backend unavailable.",
        })
      );
    return true;
  }

  if (message.type === "PHISHGUARD_REPORT_FP") {
    submitFalsePositiveReport(message.payload)
      .then((report) => sendResponse({ ok: true, report }))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to submit report.",
        })
      );
    return true;
  }

  return false;
});
