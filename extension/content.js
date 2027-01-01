/**
 * PhishGuard click-interception content script.
 * Holds <a> link navigation until the PhishGuard backend classifies the target URL.
 * Only inspects clicked links; never reads or transmits browsing history.
 */

(() => {
  if (window.__phishguardClickGuardInstalled) {
    return;
  }
  window.__phishguardClickGuardInstalled = true;

  let activeChecks = 0;
  let latestSameTabCheckId = 0;
  const inFlightKeys = new Set();
  let toastEl = null;

  function ensureToast() {
    if (toastEl && toastEl.isConnected) {
      return toastEl;
    }
    toastEl = document.createElement("div");
    toastEl.id = "phishguard-link-toast";
    Object.assign(toastEl.style, {
      position: "fixed",
      bottom: "16px",
      right: "16px",
      zIndex: "2147483647",
      background: "#0f172a",
      color: "#e2e8f0",
      border: "1px solid #38bdf8",
      borderRadius: "10px",
      padding: "10px 14px",
      fontFamily: "system-ui, -apple-system, Segoe UI, sans-serif",
      fontSize: "13px",
      fontWeight: "600",
      boxShadow: "0 10px 25px rgba(2, 6, 23, 0.45)",
      display: "none",
      alignItems: "center",
      gap: "8px",
    });
    (document.body || document.documentElement).appendChild(toastEl);
    return toastEl;
  }

  function showToast(text) {
    const el = ensureToast();
    el.textContent = text;
    el.style.display = "flex";
  }

  function hideToast() {
    if (toastEl) {
      toastEl.style.display = "none";
    }
  }

  function shouldIgnoreAnchor(anchor, event) {
    if (!anchor) return true;
    if (anchor.hasAttribute("download")) return true;
    const rawHref = anchor.getAttribute("href");
    if (!rawHref || rawHref.startsWith("#")) return true;

    let resolved;
    try {
      resolved = new URL(anchor.href, window.location.href);
    } catch {
      return true;
    }

    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
      return true;
    }

    // Same-page hash navigation does not leave the current document.
    if (
      resolved.origin === window.location.origin &&
      resolved.pathname === window.location.pathname &&
      resolved.search === window.location.search &&
      resolved.hash
    ) {
      return true;
    }

    if (event.defaultPrevented) return true;
    return false;
  }

  function showDecisionModal({ title, badgeText, badgeColor, message, url, reasons, onProceed }) {
    const existing = document.getElementById("phishguard-modal-host");
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = "phishguard-modal-host";
    const shadow = host.attachShadow({ mode: "closed" });

    const wrapper = document.createElement("div");
    wrapper.innerHTML = `
      <style>
        .pg-backdrop {
          position: fixed; inset: 0; z-index: 2147483647;
          background: rgba(2, 6, 23, 0.72);
          display: flex; align-items: center; justify-content: center;
          font-family: system-ui, -apple-system, Segoe UI, sans-serif;
          padding: 16px;
        }
        .pg-card {
          max-width: 480px; width: 100%; background: #0f172a; color: #f8fafc;
          border: 1px solid #334155; border-radius: 14px; padding: 20px;
          box-shadow: 0 24px 48px rgba(0, 0, 0, 0.55);
        }
        .pg-badge {
          display: inline-block; padding: 4px 10px; border-radius: 999px;
          font-size: 11px; font-weight: 700; letter-spacing: 0.05em;
          text-transform: uppercase; margin-bottom: 10px;
        }
        h2 { margin: 0 0 8px 0; font-size: 18px; color: #f8fafc; }
        p { margin: 0 0 12px 0; font-size: 13px; color: #cbd5e1; line-height: 1.45; }
        .pg-url {
          background: #020617; border: 1px solid #1e293b; border-radius: 8px;
          padding: 8px 10px; font-family: ui-monospace, monospace; font-size: 12px;
          color: #e2e8f0; word-break: break-all; margin-bottom: 12px;
        }
        ul { margin: 0 0 16px 0; padding-left: 18px; font-size: 12px; color: #cbd5e1; }
        li { margin-bottom: 4px; }
        .pg-actions { display: flex; gap: 10px; justify-content: flex-end; }
        button {
          border: none; border-radius: 8px; padding: 9px 14px;
          font-size: 13px; font-weight: 600; cursor: pointer;
        }
        .pg-btn-safe { background: #0284c7; color: #ffffff; }
        .pg-btn-safe:hover { background: #0369a1; }
        .pg-btn-proceed { background: #1e293b; color: #e2e8f0; border: 1px solid #475569; }
        .pg-btn-proceed:hover { background: #334155; }
      </style>
      <div class="pg-backdrop" role="dialog" aria-modal="true">
        <div class="pg-card">
          <div class="pg-badge"></div>
          <h2></h2>
          <p></p>
          <div class="pg-url"></div>
          <ul></ul>
          <div class="pg-actions">
            <button type="button" class="pg-btn-safe">Stay on Safe Page</button>
            <button type="button" class="pg-btn-proceed">Open Anyway</button>
          </div>
        </div>
      </div>
    `;

    const badge = wrapper.querySelector(".pg-badge");
    badge.textContent = badgeText;
    badge.style.background = badgeColor;
    badge.style.color = "#0f172a";

    wrapper.querySelector("h2").textContent = title;
    wrapper.querySelector("p").textContent = message;
    wrapper.querySelector(".pg-url").textContent = url;

    const list = wrapper.querySelector("ul");
    if (Array.isArray(reasons) && reasons.length > 0) {
      for (const reason of reasons.slice(0, 4)) {
        const li = document.createElement("li");
        li.textContent = String(reason);
        list.appendChild(li);
      }
    } else {
      list.style.display = "none";
    }

    wrapper.querySelector(".pg-btn-safe").addEventListener("click", () => host.remove());
    wrapper.querySelector(".pg-btn-proceed").addEventListener("click", () => {
      host.remove();
      onProceed();
    });

    shadow.appendChild(wrapper);
    (document.body || document.documentElement).appendChild(host);
  }

  function proceedNavigation(targetUrl, openInNewTab) {
    if (openInNewTab) {
      chrome.runtime.sendMessage({ type: "PHISHGUARD_OPEN_TAB", url: targetUrl });
    } else {
      window.location.assign(targetUrl);
    }
  }

  function handleLinkActivation(event) {
    const rawTarget = event.target;
    const target =
      rawTarget instanceof Element
        ? rawTarget
        : rawTarget && rawTarget.parentElement instanceof Element
          ? rawTarget.parentElement
          : null;
    if (!target) return;
    const anchor = target.closest("a[href]");
    if (shouldIgnoreAnchor(anchor, event)) return;

    // Hold navigation immediately before the browser navigates away.
    event.preventDefault();
    event.stopPropagation();
    event.stopImmediatePropagation();

    const targetUrl = anchor.href;
    const openInNewTab =
      event.button === 1 ||
      event.ctrlKey ||
      event.metaKey ||
      event.shiftKey ||
      (anchor.target && anchor.target.toLowerCase() === "_blank");
    const requestKey = `${openInNewTab ? "tab" : "self"}:${targetUrl}`;

    if (inFlightKeys.has(requestKey)) {
      showToast("PhishGuard: Verification already in progress for this link...");
      return;
    }

    const hadPriorCheck = activeChecks > 0;
    inFlightKeys.add(requestKey);
    activeChecks += 1;
    const sameTabCheckId = openInNewTab ? 0 : ++latestSameTabCheckId;

    showToast(
      hadPriorCheck
        ? "PhishGuard: Previous URL check still running — checking this link..."
        : "PhishGuard: Checking link safety..."
    );

    const finalizeCheck = () => {
      inFlightKeys.delete(requestKey);
      activeChecks = Math.max(0, activeChecks - 1);
      if (activeChecks === 0) {
        hideToast();
      }
    };

    try {
      chrome.runtime.sendMessage(
        {
          type: "PHISHGUARD_CHECK_LINK",
          url: targetUrl,
          openInNewTab,
        },
        (response) => {
          finalizeCheck();

          if (chrome.runtime.lastError || !response) {
            showDecisionModal({
              title: "PhishGuard Verification Unavailable",
              badgeText: "Service Offline",
              badgeColor: "#94a3b8",
              message:
                "Could not communicate with the PhishGuard extension background service. Link safety has not been verified.",
              url: targetUrl,
              reasons: [],
              onProceed: () => proceedNavigation(targetUrl, openInNewTab),
            });
            return;
          }

          if (!response.ok) {
            showDecisionModal({
              title: "PhishGuard Server Unreachable",
              badgeText: "API Unavailable",
              badgeColor: "#f59e0b",
              message: `Could not verify this link against ${response.apiBaseUrl || "the PhishGuard server"} (${response.error || "connection failed"}).`,
              url: targetUrl,
              reasons: [],
              onProceed: () => proceedNavigation(targetUrl, openInNewTab),
            });
            return;
          }

          if (response.bypassed || (response.result && response.result.verdict === "legitimate")) {
            if (!openInNewTab && sameTabCheckId === latestSameTabCheckId) {
              window.location.assign(targetUrl);
            }
            return;
          }

          if (response.blocked) {
            // background.js handles redirecting to warning.html
            return;
          }

          if (response.result && response.result.verdict === "suspicious") {
            if (!openInNewTab && sameTabCheckId !== latestSameTabCheckId) {
              return;
            }
            const pct = Math.round(Number(response.result.risk_score || 0) * 100);
            showDecisionModal({
              title: "Suspicious Link Detected",
              badgeText: `Suspicious · ${pct}% Risk`,
              badgeColor: "#fbbf24",
              message:
                "PhishGuard detected suspicious patterns on this link. Review the indicators below before deciding whether to continue.",
              url: targetUrl,
              reasons: response.result.reasons || [],
              onProceed: () => proceedNavigation(targetUrl, openInNewTab),
            });
            return;
          }

          showDecisionModal({
            title: "PhishGuard Verification Unavailable",
            badgeText: "Invalid Response",
            badgeColor: "#94a3b8",
            message: "Received an unexpected response from the PhishGuard service.",
            url: targetUrl,
            reasons: [],
            onProceed: () => proceedNavigation(targetUrl, openInNewTab),
          });
        }
      );
    } catch {
      finalizeCheck();
      showDecisionModal({
        title: "PhishGuard Verification Unavailable",
        badgeText: "Extension Reloaded",
        badgeColor: "#94a3b8",
        message: "Extension background service was unavailable. Link safety has not been verified.",
        url: targetUrl,
        reasons: [],
        onProceed: () => proceedNavigation(targetUrl, openInNewTab),
      });
    }
  }

  document.addEventListener("click", handleLinkActivation, true);
  document.addEventListener(
    "auxclick",
    (event) => {
      if (event.button === 1) {
        handleLinkActivation(event);
      }
    },
    true
  );
})();
