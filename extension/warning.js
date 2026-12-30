const params = new URLSearchParams(window.location.search);

const originalUrl = params.get("url") || params.get("normalized_url") || "Unknown URL";
const verdict = params.get("verdict") || "phishing";
const riskScore = Number(params.get("risk_score") || "1.0");
const modelVersion = params.get("model_version") || "unknown";
const decisionSource = params.get("decision_source") || "ml_model";
const scanIdRaw = params.get("scan_id");
const scanId = scanIdRaw ? Number(scanIdRaw) : null;

let reasons = [];
try {
  const parsed = JSON.parse(params.get("reasons") || "[]");
  if (Array.isArray(parsed)) reasons = parsed;
} catch {
  reasons = [];
}

document.getElementById("verdict-pill").textContent = `${verdict.toUpperCase()} BLOCKED`;
document.getElementById("risk-score").textContent = `${Math.round(riskScore * 100)}% (${riskScore.toFixed(4)})`;
document.getElementById("model-version").textContent = modelVersion;
document.getElementById("decision-source").textContent = decisionSource;
document.getElementById("blocked-url").textContent = originalUrl;

const reasonsList = document.getElementById("reasons-list");
if (reasons.length === 0) {
  const li = document.createElement("li");
  li.textContent = "Flagged as high-risk phishing by PhishGuard.";
  reasonsList.appendChild(li);
} else {
  for (const reason of reasons) {
    const li = document.createElement("li");
    li.textContent = String(reason);
    reasonsList.appendChild(li);
  }
}

document.getElementById("back-btn").addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
});

const fpForm = document.getElementById("fp-form");
const fpFeedback = document.getElementById("fp-feedback");
const reportToggleBtn = document.getElementById("report-toggle-btn");

if (!/^https?:\/\//i.test(originalUrl)) {
  reportToggleBtn.disabled = true;
}

reportToggleBtn.addEventListener("click", () => {
  fpForm.classList.toggle("hidden");
});

fpForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const reason = document.getElementById("fp-reason").value.trim();
  if (reason.length < 3) return;

  try {
    const resp = await chrome.runtime.sendMessage({
      type: "PHISHGUARD_REPORT_FP",
      payload: {
        url: originalUrl,
        reason,
        reported_verdict: verdict,
        scan_id: Number.isFinite(scanId) ? scanId : null,
      },
    });
    if (resp && resp.ok) {
      fpForm.classList.add("hidden");
      fpFeedback.textContent = `False-positive report #${resp.report.id} recorded for administrator review.`;
      fpFeedback.classList.remove("hidden");
    } else {
      fpFeedback.textContent = (resp && resp.error) || "Failed to submit report.";
      fpFeedback.style.color = "#f87171";
      fpFeedback.classList.remove("hidden");
    }
  } catch (err) {
    fpFeedback.textContent = err instanceof Error ? err.message : "Failed to submit report.";
    fpFeedback.style.color = "#f87171";
    fpFeedback.classList.remove("hidden");
  }
});
