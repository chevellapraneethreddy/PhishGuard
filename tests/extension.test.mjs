import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

import {
  DEFAULT_API_BASE_URL,
  buildWarningPageUrl,
  fetchJsonWithTimeout,
  isInspectableHttpUrl,
  normalizeApiBaseUrl,
  validateCheckResponse,
} from "../extension/shared.js";

test("shared.js validates and normalizes API URLs and inspectable HTTP(S) links", () => {
  assert.equal(DEFAULT_API_BASE_URL, "http://127.0.0.1:8000");
  assert.equal(normalizeApiBaseUrl("http://127.0.0.1:8000/"), "http://127.0.0.1:8000");
  assert.equal(normalizeApiBaseUrl("http://localhost:8000/"), "http://localhost:8000");
  assert.equal(normalizeApiBaseUrl("https://api.example.com/pg///"), "https://api.example.com/pg");
  assert.throws(() => normalizeApiBaseUrl("http://remote-server.example.com:8000"));
  assert.throws(() => normalizeApiBaseUrl("https://user:pass@api.example.com"));
  assert.throws(() => normalizeApiBaseUrl("ftp://example.com"));
  assert.throws(() => normalizeApiBaseUrl(""));

  assert.equal(isInspectableHttpUrl("https://docs.python.org/3/"), true);
  assert.equal(isInspectableHttpUrl("http://example.com/login"), true);
  assert.equal(isInspectableHttpUrl("javascript:alert(1)"), false);
  assert.equal(isInspectableHttpUrl("mailto:user@example.com"), false);

  assert.throws(() => validateCheckResponse({}));
  assert.throws(() => validateCheckResponse({ verdict: "unknown", risk_score: 0.5 }));
  assert.equal(
    validateCheckResponse({ verdict: "legitimate", risk_score: 0.1 }).verdict,
    "legitimate"
  );
});

test("shared.js handles API timeouts and server errors gracefully", async () => {
  await assert.rejects(
    () =>
      fetchJsonWithTimeout(
        "http://127.0.0.1:8000/api/v1/check",
        { method: "POST", body: "{}" },
        25,
        (_url, opts) =>
          new Promise((_resolve, reject) => {
            opts.signal.addEventListener("abort", () => {
              const err = new Error("Aborted");
              err.name = "AbortError";
              reject(err);
            });
          })
      ),
    /timed out/i
  );

  await assert.rejects(
    () =>
      fetchJsonWithTimeout(
        "http://127.0.0.1:8000/api/v1/check",
        { method: "POST", body: "{}" },
        1000,
        async () => ({
          ok: true,
          status: 200,
          json: async () => {
            throw new SyntaxError("Unexpected token <");
          },
        })
      ),
    /Invalid non-JSON response/i
  );

  await assert.rejects(
    () =>
      fetchJsonWithTimeout(
        "http://127.0.0.1:8000/api/v1/check",
        { method: "POST", body: "{}" },
        1000,
        async () => ({
          ok: false,
          status: 422,
          json: async () => ({ detail: "Unsupported URL scheme" }),
        })
      ),
    /Unsupported URL scheme/
  );
});

test("buildWarningPageUrl serializes verdict, risk score, reasons, and original URL", () => {
  const url = buildWarningPageUrl("chrome-extension://test-id/warning.html", {
    url: "http://paypa1-secure.example.com/login",
    normalized_url: "http://paypa1-secure.example.com/login",
    verdict: "phishing",
    risk_score: 0.9898,
    model_version: "gb-day2-v2.0.0",
    decision_source: "ml_model",
    scan_id: 42,
    reasons: ["[Heuristic] Mimics paypal"],
  });

  const parsed = new URL(url);
  assert.equal(parsed.searchParams.get("verdict"), "phishing");
  assert.equal(parsed.searchParams.get("risk_score"), "0.9898");
  assert.equal(parsed.searchParams.get("url"), "http://paypa1-secure.example.com/login");
  assert.deepEqual(JSON.parse(parsed.searchParams.get("reasons")), [
    "[Heuristic] Mimics paypal",
  ]);
});

test("background.js message handler blocks phishing clicks, allows legitimate clicks, and handles offline errors", async () => {
  let messageListener = null;
  const tabUpdates = [];
  const tabCreates = [];

  globalThis.chrome = {
    storage: {
      local: {
        get: async () => ({}),
      },
    },
    runtime: {
      getURL: (p) => `chrome-extension://test-id/${p}`,
      onMessage: {
        addListener: (fn) => {
          messageListener = fn;
        },
      },
    },
    tabs: {
      update: async (tabId, info) => tabUpdates.push({ tabId, info }),
      create: async (info) => tabCreates.push(info),
    },
  };

  let nextFetchImpl = null;
  globalThis.fetch = (...args) => nextFetchImpl(...args);

  await import(`../extension/background.js?t=${Date.now()}`);
  assert.equal(typeof messageListener, "function");

  const dispatch = (msg, sender = { tab: { id: 7 } }) =>
    new Promise((resolve) => {
      messageListener(msg, sender, resolve);
    });

  // 1. Phishing URL click -> blocked and redirected to warning.html
  nextFetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      scan_id: 1,
      url: "http://paypa1-secure.example.com/login",
      normalized_url: "http://paypa1-secure.example.com/login",
      verdict: "phishing",
      risk_score: 0.99,
      model_version: "gb-day2-v2.0.0",
      decision_source: "ml_model",
      reasons: ["[Heuristic] Mimics paypal"],
    }),
  });
  const phishResp = await dispatch({
    type: "PHISHGUARD_CHECK_LINK",
    url: "http://paypa1-secure.example.com/login",
    openInNewTab: false,
  });
  assert.equal(phishResp.ok, true);
  assert.equal(phishResp.blocked, true);
  assert.equal(tabUpdates.length, 1);
  assert.ok(tabUpdates[0].info.url.startsWith("chrome-extension://test-id/warning.html?"));

  // 2. Legitimate URL click (new tab) -> allowed
  nextFetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      scan_id: 2,
      url: "https://github.com/",
      normalized_url: "https://github.com/",
      verdict: "legitimate",
      risk_score: 0.03,
      model_version: "gb-day2-v2.0.0",
      decision_source: "ml_model",
      reasons: [],
    }),
  });
  const legitResp = await dispatch({
    type: "PHISHGUARD_CHECK_LINK",
    url: "https://github.com/",
    openInNewTab: true,
  });
  assert.equal(legitResp.ok, true);
  assert.equal(legitResp.blocked, false);
  assert.equal(tabCreates.length, 1);
  assert.equal(tabCreates[0].url, "https://github.com/");

  // 3. Backend unreachable -> graceful { ok: false, error }
  nextFetchImpl = async () => {
    throw new Error("ECONNREFUSED");
  };
  const errResp = await dispatch({
    type: "PHISHGUARD_CHECK_LINK",
    url: "https://example.com/",
  });
  assert.equal(errResp.ok, false);
  assert.match(errResp.error, /ECONNREFUSED/);

  // 4. Incomplete 200 JSON payload -> graceful error instead of silent swallow
  nextFetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => ({}),
  });
  const badPayloadResp = await dispatch({
    type: "PHISHGUARD_CHECK_LINK",
    url: "https://example.com/",
  });
  assert.equal(badPayloadResp.ok, false);
  assert.match(badPayloadResp.error, /incomplete verdict payload/i);
});

test("background.js opens new tab when protection is paused on Ctrl+click/middle-click", async () => {
  let messageListener = null;
  const tabCreates = [];

  globalThis.chrome = {
    storage: {
      local: {
        get: async () => ({ phishguard_link_protection_enabled: false }),
      },
    },
    runtime: {
      getURL: (p) => `chrome-extension://test-id/${p}`,
      onMessage: {
        addListener: (fn) => {
          messageListener = fn;
        },
      },
    },
    tabs: {
      update: async () => {},
      create: async (info) => tabCreates.push(info),
    },
  };

  await import(`../extension/background.js?t=${Date.now() + 1}`);
  const resp = await new Promise((resolve) => {
    messageListener(
      { type: "PHISHGUARD_CHECK_LINK", url: "https://github.com/", openInNewTab: true },
      { tab: { id: 9 } },
      resolve
    );
  });

  assert.equal(resp.ok, true);
  assert.equal(resp.bypassed, true);
  assert.equal(tabCreates.length, 1);
  assert.equal(tabCreates[0].url, "https://github.com/");
});

test("content.js intercepts Ctrl+click, middle-click auxclick, and suspicious verdicts without auto-navigating", () => {
  const code = fs.readFileSync(path.resolve("extension/content.js"), "utf8");
  const listeners = {};
  const sentMessages = [];
  const navigatedTo = [];
  let modalShown = 0;

  class FakeElement {
    constructor(tag = "DIV") {
      this.tagName = tag;
      this.style = {};
      this.attrs = {};
      this.children = [];
      this.isConnected = true;
    }
    setAttribute(k, v) {
      this.attrs[k] = v;
    }
    getAttribute(k) {
      return this.attrs[k] ?? null;
    }
    hasAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this.attrs, k);
    }
    appendChild(child) {
      this.children.push(child);
      if (this.tagName === "BODY" && child.id === "phishguard-modal-host") {
        modalShown += 1;
      }
      return child;
    }
    attachShadow() {
      return new FakeElement("SHADOW");
    }
    querySelector() {
      return new FakeElement("BUTTON");
    }
    addEventListener() {}
    remove() {}
  }

  class FakeAnchor extends FakeElement {
    constructor(href) {
      super("A");
      this.href = href;
      this.attrs.href = href;
    }
    closest(sel) {
      return sel === "a[href]" ? this : null;
    }
  }

  const body = new FakeElement("BODY");
  const context = {
    Element: FakeElement,
    URL,
    window: {
      location: {
        href: "https://news.example.com/",
        origin: "https://news.example.com",
        pathname: "/",
        search: "",
        assign: (u) => navigatedTo.push(u),
      },
    },
    document: {
      body,
      documentElement: body,
      createElement: (tag) => new FakeElement(tag),
      getElementById: () => null,
      addEventListener: (name, fn) => {
        listeners[name] = fn;
      },
    },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          cb({
            ok: true,
            blocked: false,
            result: { verdict: "suspicious", risk_score: 0.52, reasons: ["[Model] Flag"] },
          });
        },
      },
    },
  };

  vm.runInNewContext(code, context);
  assert.equal(typeof listeners.click, "function");
  assert.equal(typeof listeners.auxclick, "function");

  const anchor = new FakeAnchor("https://www.python.org/");
  listeners.click({
    target: anchor,
    button: 0,
    ctrlKey: true,
    defaultPrevented: false,
    preventDefault: () => {},
    stopPropagation: () => {},
    stopImmediatePropagation: () => {},
  });
  listeners.auxclick({
    target: anchor,
    button: 1,
    defaultPrevented: false,
    preventDefault: () => {},
    stopPropagation: () => {},
    stopImmediatePropagation: () => {},
  });

  assert.equal(sentMessages.length, 2);
  assert.equal(sentMessages[0].openInNewTab, true);
  assert.equal(sentMessages[1].openInNewTab, true);
  assert.equal(modalShown, 2);
  assert.equal(navigatedTo.length, 0);
});

test("content.js holds link navigation via preventDefault until background responds", () => {
  const code = fs.readFileSync(
    path.resolve("extension/content.js"),
    "utf8"
  );
  const listeners = {};
  const sentMessages = [];
  const navigatedTo = [];

  class FakeElement {
    constructor(tag = "DIV") {
      this.tagName = tag;
      this.style = {};
      this.attrs = {};
      this.children = [];
      this.isConnected = true;
    }
    setAttribute(k, v) {
      this.attrs[k] = v;
    }
    getAttribute(k) {
      return this.attrs[k] ?? null;
    }
    hasAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this.attrs, k);
    }
    appendChild(child) {
      this.children.push(child);
      return child;
    }
    attachShadow() {
      return new FakeElement("SHADOW");
    }
    querySelector() {
      return new FakeElement("BUTTON");
    }
    addEventListener() {}
    remove() {}
  }

  class FakeAnchor extends FakeElement {
    constructor(href) {
      super("A");
      this.href = href;
      this.attrs.href = href;
    }
    closest(sel) {
      return sel === "a[href]" ? this : null;
    }
  }

  const body = new FakeElement("BODY");
  const context = {
    Element: FakeElement,
    URL,
    window: {
      location: {
        href: "https://news.example.com/",
        origin: "https://news.example.com",
        pathname: "/",
        search: "",
        assign: (u) => navigatedTo.push(u),
      },
    },
    document: {
      body,
      documentElement: body,
      createElement: (tag) => new FakeElement(tag),
      getElementById: () => null,
      addEventListener: (name, fn) => {
        listeners[name] = fn;
      },
    },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          cb({ ok: true, blocked: true });
        },
      },
    },
  };

  vm.runInNewContext(code, context);
  assert.equal(typeof listeners.click, "function");

  let prevented = false;
  let stopped = false;
  const anchor = new FakeAnchor("http://paypa1-secure.example.com/login");
  listeners.click({
    target: anchor,
    button: 0,
    defaultPrevented: false,
    preventDefault: () => {
      prevented = true;
    },
    stopPropagation: () => {
      stopped = true;
    },
    stopImmediatePropagation: () => {},
  });

  assert.equal(prevented, true);
  assert.equal(stopped, true);
  assert.equal(sentMessages.length, 1);
  assert.equal(sentMessages[0].type, "PHISHGUARD_CHECK_LINK");
  assert.equal(sentMessages[0].url, "http://paypa1-secure.example.com/login");
  assert.equal(navigatedTo.length, 0);
});
