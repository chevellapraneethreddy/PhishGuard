import {
  DEFAULT_API_BASE_URL,
  STORAGE_KEYS,
  getOptionalHostPermissionPattern,
  isInspectableHttpUrl,
  normalizeApiBaseUrl,
} from "./shared.js";

const urlInput = document.getElementById("url-input");
const checkBtn = document.getElementById("check-btn");
const scanTabBtn = document.getElementById("scan-tab-btn");
const healthPill = document.getElementById("health-pill");
const protectionBadge = document.getElementById("protection-badge");
const loadingBox = document.getElementById("loading-box");
const errorBox = document.getElementById("error-box");
const resultCard = document.getElementById("result-card");
const verdictBadge = document.getElementById("verdict-badge");
const scoreText = document.getElementById("score-text");
const scoreBarFill = document.getElementById("score-bar-fill");
const resultUrl = document.getElementById("result-url");
const metaModel = document.getElementById("meta-model");
const metaSource = document.getElementById("meta-source");
const reasonsList = document.getElementById("reasons-list");
const fpSection = document.getElementById("fp-section");
const toggleFpBtn = document.getElementById("toggle-fp-btn");
const fpForm = document.getElementById("fp-form");
const fpReason = document.getElementById("fp-reason");
const fpStatus = document.getElementById("fp-status");
const apiUrlInput = document.getElementById("api-url-input");
const apiKeyInput = document.getElementById("api-key-input");
const saveSettingsBtn = document.getElementById("save-settings-btn");
const linkGuardToggle = document.getElementById("link-guard-toggle");
const settingsMsg = document.getElementById("settings-msg");

let lastResult = null;

function setError(message) {
  errorBox.textContent = message;
  errorBox.classList.remove("hidden");
}

function clearMessages() {
  errorBox.classList.add("hidden");
  errorBox.textContent = "";
}

function renderResult(result) {
  lastResult = result;
  resultCard.classList.remove("hidden");

  const verdict = String(result.verdict || "legitimate").toLowerCase();
  verdictBadge.className = `verdict-badge verdict-${verdict}`;
  verdictBadge.textContent = verdict.toUpperCase();

  const score = Number(result.risk_score || 0);
  const pct = Math.round(score * 100);
  scoreText.textContent = `${pct}% Risk (${score.toFixed(4)})`;
  scoreBarFill.style.width = `${Math.max(4, pct)}%`;
  scoreBarFill.style.background =
    verdict === "phishing"
      ? "#ef4444"
      : verdict === "suspicious"
        ? "#f59e0b"
        : "#10b981";

  resultUrl.textContent = result.normalized_url || result.url;
  metaModel.textContent = `Model: ${result.model_version}`;
  metaSource.textContent = `Source: ${result.decision_source}${result.cached ? " (cached)" : ""}`;

  reasonsList.innerHTML = "";
  for (const reason of result.reasons || []) {
    const li = document.createElement("li");
    li.textContent = reason;
    reasonsList.appendChild(li);
  }

  fpForm.classList.add("hidden");
  fpStatus.classList.add("hidden");
  fpReason.value = "";
  if (verdict === "phishing" || verdict === "suspicious") {
    fpSection.classList.remove("hidden");
  } else {
    fpSection.classList.add("hidden");
  }
}

async function runCheck(targetUrl) {
  clearMessages();
  const trimmed = targetUrl.trim();
  if (!isInspectableHttpUrl(trimmed)) {
    setError("Please enter a valid http:// or https:// URL.");
    return;
  }

  loadingBox.classList.remove("hidden");
  checkBtn.disabled = true;
  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHGUARD_MANUAL_CHECK",
      url: trimmed,
    });
    if (!response || !response.ok) {
      setError((response && response.error) || "PhishGuard API is unavailable.");
      return;
    }
    renderResult(response.result);
  } catch (err) {
    setError(err instanceof Error ? err.message : "Failed to contact PhishGuard.");
  } finally {
    loadingBox.classList.add("hidden");
    checkBtn.disabled = false;
  }
}

async function refreshHealth() {
  healthPill.className = "health-pill status-checking";
  healthPill.textContent = "Checking...";
  try {
    const resp = await chrome.runtime.sendMessage({ type: "PHISHGUARD_HEALTH" });
    if (resp && resp.ok && resp.health && resp.health.status === "ok") {
      healthPill.className = "health-pill status-online";
      healthPill.textContent = `Online · ${resp.health.model_version}`;
    } else {
      healthPill.className = "health-pill status-offline";
      healthPill.textContent = "API Offline";
    }
  } catch {
    healthPill.className = "health-pill status-offline";
    healthPill.textContent = "API Offline";
  }
}

async function loadCurrentTabUrl() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.url && isInspectableHttpUrl(tab.url)) {
      urlInput.value = tab.url;
      return tab.url;
    }
  } catch {
    // Ignore tabs without inspectable HTTP/HTTPS URLs.
  }
  return "";
}

async function loadSettings() {
  const stored = await chrome.storage.local.get([
    STORAGE_KEYS.apiBaseUrl,
    STORAGE_KEYS.apiKey,
    STORAGE_KEYS.linkProtectionEnabled,
  ]);
  apiUrlInput.value = stored[STORAGE_KEYS.apiBaseUrl] || DEFAULT_API_BASE_URL;
  apiKeyInput.value = stored[STORAGE_KEYS.apiKey] || "";
  const enabled =
    stored[STORAGE_KEYS.linkProtectionEnabled] !== undefined
      ? Boolean(stored[STORAGE_KEYS.linkProtectionEnabled])
      : true;
  linkGuardToggle.checked = enabled;
  protectionBadge.textContent = enabled ? "Click guard active" : "Click guard paused";
}

checkBtn.addEventListener("click", () => runCheck(urlInput.value));
urlInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    runCheck(urlInput.value);
  }
});

scanTabBtn.addEventListener("click", async () => {
  const tabUrl = await loadCurrentTabUrl();
  if (tabUrl) {
    runCheck(tabUrl);
  } else {
    setError("Current tab does not have an inspectable http:// or https:// URL.");
  }
});

toggleFpBtn.addEventListener("click", () => {
  fpForm.classList.toggle("hidden");
});

fpForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!lastResult) return;
  const reason = fpReason.value.trim();
  if (reason.length < 3) {
    setError("Please enter at least 3 characters explaining the false positive.");
    return;
  }
  const resp = await chrome.runtime.sendMessage({
    type: "PHISHGUARD_REPORT_FP",
    payload: {
      url: lastResult.normalized_url || lastResult.url,
      reason,
      reported_verdict: lastResult.verdict,
      scan_id: lastResult.scan_id || null,
    },
  });
  if (resp && resp.ok) {
    fpForm.classList.add("hidden");
    fpStatus.textContent = `Report #${resp.report.id} submitted for admin review.`;
    fpStatus.classList.remove("hidden");
  } else {
    setError((resp && resp.error) || "Could not submit false-positive report.");
  }
});

async function saveSettings() {
  settingsMsg.textContent = "";
  settingsMsg.style.color = "";
  try {
    const normalized = normalizeApiBaseUrl(apiUrlInput.value);
    const originPattern = getOptionalHostPermissionPattern(normalized);
    if (originPattern && chrome.permissions) {
      const alreadyGranted = chrome.permissions.contains
        ? await chrome.permissions.contains({ origins: [originPattern] })
        : false;
      if (!alreadyGranted && chrome.permissions.request) {
        const granted = await chrome.permissions.request({ origins: [originPattern] });
        if (!granted) {
          throw new Error("Host permission was not granted for that API origin.");
        }
      }
    }
    const trimmedApiKey = apiKeyInput.value.trim();
    await chrome.storage.local.set({
      [STORAGE_KEYS.apiBaseUrl]: normalized,
      [STORAGE_KEYS.apiKey]: trimmedApiKey,
    });
    apiUrlInput.value = normalized;
    apiKeyInput.value = trimmedApiKey;
    settingsMsg.textContent = trimmedApiKey
      ? "Saved API settings and key."
      : "Saved API settings (no API key set).";
    await refreshHealth();
  } catch (err) {
    settingsMsg.style.color = "#f87171";
    settingsMsg.textContent = err instanceof Error ? err.message : "Invalid API URL.";
  }
}

saveSettingsBtn.addEventListener("click", saveSettings);
apiUrlInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    saveSettings();
  }
});
apiKeyInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    saveSettings();
  }
});

linkGuardToggle.addEventListener("change", async () => {
  const enabled = linkGuardToggle.checked;
  await chrome.storage.local.set({ [STORAGE_KEYS.linkProtectionEnabled]: enabled });
  protectionBadge.textContent = enabled ? "Click guard active" : "Click guard paused";
});

(async () => {
  await loadSettings();
  await refreshHealth();
  await loadCurrentTabUrl();
})();
