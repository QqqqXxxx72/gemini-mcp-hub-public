// In-Process Playwright Browser Engine (replaces @playwright/mcp child stdio subprocess):
// - Zero idle footprint: lazy imports playwright-core on first tool call; auto-closes after idle TTL.
// - Instant <0.1ms hot domain policy reload via compiled trie + CDP Fetch interception (guards 302 redirects).
// - Compact ARIA snapshot pruning (interactive / delta / full / none), JPEG screenshot default, and browser_batch.

import { isUnsafeBrowserCode, validBrowserCode } from "../shared/operation-policy.mjs";
import dns from "node:dns/promises";
import fs from "node:fs/promises";
import path from "node:path";
import {
  compileDomainPolicy,
  evaluateDomainPolicy,
  DEFAULT_BLOCKED_DOMAINS,
  isIpAddress,
  isPrivateOrSpecialIp,
  isUrlExplicitlyAllowed,
  normalizeUrlForPolicy,
} from "../shared/domain-policy.mjs";
import { hasWindowsAdsColon, isSensitivePathSegments } from "../shared/sensitive.mjs";
import { buildAbortError } from "./mcp-util.mjs";
import { isRealPathInsideRoots, isSensitivePath, resolveRealCanonical } from "./sandbox.mjs";
import {
  BROWSER_TOOL_SCHEMAS,
  computeSnapshotDelta,
  isPlaywrightServerConfig,
  parsePlaywrightArgs,
  pruneAriaSnapshot,
} from "./browser-snapshot.mjs";

export {
  BROWSER_TOOL_SCHEMAS,
  computeSnapshotDelta,
  isPlaywrightServerConfig,
  parsePlaywrightArgs,
  pruneAriaSnapshot,
};

const IDLE_CLOSE_MS = 10 * 60 * 1000;
const DEFAULT_ACTION_TIMEOUT_MS = 15000;
const DEFAULT_NAV_TIMEOUT_MS = 30000;
const DNS_CACHE_TTL_MS = 15000;
const DNS_CACHE_MAX_ENTRIES = 128;
const REF_ONLY_RE = /^e\d+$/;
const BATCH_ALLOWED_FIELDS = Object.freeze({
  navigate: ["url"],
  navigate_back: [],
  click: ["target", "doubleClick", "button"],
  type: ["target", "text", "submit", "slowly"],
  fill_form: ["fields"],
  select_option: ["target", "values"],
  press_key: ["key"],
  hover: ["target"],
  wait_for: ["time", "text", "textGone"],
  snapshot: ["target", "mode"],
  screenshot: ["target", "type"],
  tabs: ["tabAction", "index", "url"],
});
const BATCH_FILL_FIELD_KEYS = ["element", "target", "name", "type", "value"];

function throwIfAborted(signal, fallback = "Cancelled") {
  if (signal?.aborted) {
    throw buildAbortError(signal, fallback);
  }
}

function createTimeoutError(msg = "Browser tool timed out") {
  const err = new Error(msg);
  err.isTimeout = true;
  return err;
}

function computeRemainingTimeout(deadlineAt, defaultMs) {
  if (!deadlineAt || !Number.isFinite(deadlineAt)) return defaultMs;
  const remain = deadlineAt - Date.now();
  if (remain <= 0) {
    throw createTimeoutError();
  }
  return Math.max(1, Math.min(defaultMs, remain));
}

function abortableSleep(ms, signal) {
  if (signal?.aborted) return Promise.reject(buildAbortError(signal));
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    let timer = null;
    const onAbort = () => {
      if (timer) clearTimeout(timer);
      reject(buildAbortError(signal));
    };
    timer = setTimeout(() => {
      if (signal) signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

function raceWithAbort(promise, signal) {
  const p = Promise.resolve(promise);
  if (!signal) return p;
  if (signal.aborted) {
    // Prevent late Playwright timeout/errors from turning into unhandledRejection.
    p.catch(() => {});
    return Promise.reject(buildAbortError(signal));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      p.catch(() => {});
      reject(buildAbortError(signal));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(
      (val) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        resolve(val);
      },
      (err) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        reject(err);
      }
    );
  });
}

export class InProcessBrowserServer {
  constructor(id, cfg, opts = {}) {
    this.id = id;
    this.cfg = cfg || {};
    this.vars = opts.vars || {};
    this.projectRoot = opts.projectRoot || process.cwd();
    this.parsed = parsePlaywrightArgs(Array.isArray(cfg?.args) ? cfg.args : [], this.vars);
    this.stopped = false;
    this.tools = BROWSER_TOOL_SCHEMAS.filter(t => !isUnsafeBrowserCode(t.name) || cfg?.allowUnsafeBrowserCode === true);

    const initialBlocked = Array.isArray(cfg?.blockedDomains) ? cfg.blockedDomains : DEFAULT_BLOCKED_DOMAINS;
    const initialAllowed = Array.isArray(cfg?.allowedDomains) ? cfg.allowedDomains : [];
    const initialStrict = typeof cfg?.strictAllowlist === "boolean" ? cfg.strictAllowlist : initialAllowed.length > 0;
    this._policySource = {
      blockedDomains: [...initialBlocked],
      allowedDomains: [...initialAllowed],
      strictAllowlist: initialStrict,
    };
    this._compiledPolicy = compileDomainPolicy(this._policySource);

    this.browser = null;
    this.context = null;
    this.isPersistent = false;
    this.isCdp = false;
    this.isolatedContexts = new Map();
    this.activePage = null;
    this.pendingDialog = null;
    this._launchPromise = null;
    this._idleTimer = null;
    this._lastSnapshots = new WeakMap();
    this._pageHooksAttached = new WeakSet();
    this._contextHooksAttached = new WeakSet();
    this._dnsCache = new Map();
    this._dnsLookup = typeof opts.dnsLookup === "function" ? opts.dnsLookup : (host, options) => dns.lookup(host, options);
  }

  ensureStarted() {
    if (this.stopped) return Promise.reject(new Error(`Browser engine '${this.id}' is stopped`));
    // Zero idle footprint: do NOT launch Chromium during discovery! Return schemas immediately.
    return Promise.resolve(this.tools);
  }

  applyDomainPolicy(policy) {
    this._policySource = {
      blockedDomains: Array.isArray(policy?.blockedDomains) ? [...policy.blockedDomains] : [],
      allowedDomains: Array.isArray(policy?.allowedDomains) ? [...policy.allowedDomains] : [],
      strictAllowlist: Boolean(policy?.strictAllowlist),
    };
    this._compiledPolicy = compileDomainPolicy(this._policySource);
  }

  _checkPolicyUrl(rawUrl, { isSubresource = false } = {}) {
    const s = String(rawUrl || "").trim();
    if (!s) return { allowed: false, reason: "Empty URL is not allowed." };
    if (s === "about:blank") {
      return isSubresource ? { allowed: true } : { allowed: false, reason: "Direct navigation to about:blank is blocked; use https/http URL." };
    }
    if (isSubresource && (s.startsWith("data:") || s.startsWith("blob:"))) {
      return { allowed: true };
    }
    const normalized = normalizeUrlForPolicy(s);
    return evaluateDomainPolicy(normalized, this._compiledPolicy);
  }

  async _checkNavigationDns(rawUrl, signal = null) {
    const normalized = normalizeUrlForPolicy(rawUrl);
    if (isUrlExplicitlyAllowed(normalized, this._compiledPolicy)) {
      return { allowed: true };
    }
    let parsed;
    try {
      parsed = new URL(normalized);
    } catch {
      return { allowed: true };
    }
    const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
    if (!host || isIpAddress(host)) return { allowed: true };

    const now = Date.now();
    const cached = this._dnsCache.get(host);
    if (cached && cached.expiresAt > now) {
      this._dnsCache.delete(host);
      this._dnsCache.set(host, cached);
      return cached.blocked
        ? { allowed: false, reason: `Error: URL '${rawUrl}' resolves to blocked IP '${cached.address}'.` }
        : { allowed: true };
    }

    let records;
    try {
      records = await raceWithAbort(this._dnsLookup(host, { all: true, verbatim: true }), signal);
    } catch (err) {
      if (signal?.aborted) throw err;
      return { allowed: true };
    }
    if (!Array.isArray(records) || records.length === 0) return { allowed: true };
    const blockedRec = records.find((r) => r && typeof r.address === "string" && isPrivateOrSpecialIp(r.address, { includeLoopback: true }));
    if (this._dnsCache.size >= DNS_CACHE_MAX_ENTRIES) {
      const oldestKey = this._dnsCache.keys().next().value;
      if (oldestKey !== undefined) this._dnsCache.delete(oldestKey);
    }
    if (blockedRec) {
      this._dnsCache.set(host, { blocked: true, address: blockedRec.address, expiresAt: now + DNS_CACHE_TTL_MS });
      return {
        allowed: false,
        reason: `Error: URL '${rawUrl}' resolves to blocked IP '${blockedRec.address}'.`,
      };
    }
    this._dnsCache.set(host, { blocked: false, address: "", expiresAt: now + DNS_CACHE_TTL_MS });
    return { allowed: true };
  }

  _bumpIdleTimer() {
    if (this._idleTimer) clearTimeout(this._idleTimer);
    const idleMs = Math.max(30000, Number(this.cfg.idleTimeoutSec || 600) * 1000);
    this._idleTimer = setTimeout(() => {
      this._idleTimer = null;
      this.closeBrowserOnly().catch(() => {});
    }, idleMs);
    this._idleTimer.unref?.();
  }

  async _attachContextHooks(ctx) {
    if (!ctx || this._contextHooksAttached.has(ctx)) return;
    this._contextHooksAttached.add(ctx);

    await ctx.route("**/*", async (route, request) => {
      try {
        const url = request.url();
        const isNav = request.isNavigationRequest();
        if (url === "about:blank" && isNav) {
          return await route.continue();
        }
        const verdict = this._checkPolicyUrl(url, { isSubresource: !isNav });
        if (!verdict.allowed) {
          return await route.abort("blockedbyclient");
        }
        return await route.continue();
      } catch {
        return await route.abort("blockedbyclient").catch(() => {});
      }
    });

    ctx.on("page", (page) => {
      this.activePage = page;
      this._attachPageHooks(page).catch(() => {});
    });

    for (const p of ctx.pages()) {
      await this._attachPageHooks(p).catch(() => {});
    }
  }

  async _attachPageHooks(page) {
    if (!page || this._pageHooksAttached.has(page)) return;
    this._pageHooksAttached.add(page);

    page.on("dialog", (dialog) => {
      if (this.pendingDialog && this.pendingDialog !== dialog) {
        this.pendingDialog.dismiss().catch(() => {});
      }
      this.pendingDialog = dialog;
    });

    page.on("close", () => {
      if (this.activePage === page) {
        const all = this._getAllPages();
        this.activePage = all.find((p) => p !== page && !p.isClosed()) || null;
      }
    });

    // Attach CDP Fetch interception so HTTP 301/302/307/308 redirects CANNOT bypass domain policy!
    try {
      const cdp = await page.context().newCDPSession(page);
      await cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
      cdp.on("Fetch.requestPaused", async (ev) => {
        try {
          const url = ev?.request?.url || "";
          const isDoc = ev?.resourceType === "Document";
          if (url === "about:blank" && isDoc) {
            await cdp.send("Fetch.continueRequest", { requestId: ev.requestId });
            return;
          }
          const verdict = this._checkPolicyUrl(url, { isSubresource: !isDoc });
          if (!verdict.allowed) {
            await cdp.send("Fetch.failRequest", {
              requestId: ev.requestId,
              errorReason: "BlockedByClient",
            });
            return;
          }
          await cdp.send("Fetch.continueRequest", { requestId: ev.requestId });
        } catch {
          await cdp.send("Fetch.failRequest", {
            requestId: ev.requestId,
            errorReason: "BlockedByClient",
          }).catch(() => {});
        }
      });
    } catch {
      // Non-Chromium or closed page fallback: context.route remains active.
    }
  }

  _getAllPages() {
    const pages = [];
    if (this.context) {
      for (const p of this.context.pages()) {
        if (!p.isClosed()) pages.push(p);
      }
    }
    for (const ctx of this.isolatedContexts.values()) {
      for (const p of ctx.pages()) {
        if (!p.isClosed()) pages.push(p);
      }
    }
    return pages;
  }

  async _ensureBrowserAndPage() {
    if (this.stopped) throw new Error(`Browser engine '${this.id}' is stopped`);
    this._bumpIdleTimer();

    if (this.context && (!this.browser || this.browser.isConnected())) {
      if (!this.activePage || this.activePage.isClosed()) {
        const pages = this._getAllPages();
        this.activePage = pages[0] || (await this.context.newPage());
        await this._attachPageHooks(this.activePage);
      }
      return this.activePage;
    }

    if (!this._launchPromise) {
      this._launchPromise = this._launchInternal().finally(() => {
        this._launchPromise = null;
      });
    }
    await this._launchPromise;
    return this.activePage;
  }

  async _launchInternal() {
    const { chromium, firefox, webkit } = await import("playwright-core");
    const { browser: browserName, userDataDir, cdpEndpoint, isolated, headless, executablePath } = this.parsed;

    if (cdpEndpoint) {
      this.isCdp = true;
      this.isPersistent = false;
      this.browser = await chromium.connectOverCDP(cdpEndpoint);
      const contexts = this.browser.contexts();
      this.context = contexts[0] || (await this.browser.newContext({ viewport: { width: 1280, height: 800 } }));
      await this._attachContextHooks(this.context);
      const pages = this.context.pages();
      this.activePage = pages[0] || (await this.context.newPage());
      await this._attachPageHooks(this.activePage);
      return;
    }

    let engine = chromium;
    let channel = undefined;
    if (browserName === "firefox") engine = firefox;
    else if (browserName === "webkit") engine = webkit;
    else if (browserName === "chrome" || browserName === "msedge") channel = browserName;

    const launchOpts = {
      headless,
      args: ["--disable-background-timer-throttling", "--disable-renderer-backgrounding"],
    };
    if (channel && !executablePath) launchOpts.channel = channel;
    if (executablePath) launchOpts.executablePath = executablePath;

    if (userDataDir && !isolated && engine === chromium) {
      await fs.mkdir(userDataDir, { recursive: true });
      this.isPersistent = true;
      this.context = await this._launchWithFallback(
        (opts) => engine.launchPersistentContext(userDataDir, { ...opts, viewport: { width: 1280, height: 800 } }),
        launchOpts,
        engine
      );
      this.browser = this.context.browser();
      await this._attachContextHooks(this.context);
      const pages = this.context.pages();
      this.activePage = pages[0] || (await this.context.newPage());
      await this._attachPageHooks(this.activePage);
      return;
    }

    this.isPersistent = false;
    this.browser = await this._launchWithFallback((opts) => engine.launch(opts), launchOpts, engine);
    this.context = await this.browser.newContext({ viewport: { width: 1280, height: 800 } });
    await this._attachContextHooks(this.context);
    this.activePage = await this.context.newPage();
    await this._attachPageHooks(this.activePage);
  }

  async _launchWithFallback(launcher, launchOpts, engine) {
    try {
      return await launcher(launchOpts);
    } catch (err) {
      if (launchOpts.channel && !launchOpts.executablePath) {
        const fallbackPath = engine.executablePath?.();
        if (fallbackPath) {
          const { channel: _omit, ...rest } = launchOpts;
          try {
            return await launcher({ ...rest, executablePath: fallbackPath });
          } catch {}
        }
      }
      throw err;
    }
  }

  _resolveTargetLocator(page, target) {
    const t = String(target || "").trim();
    if (!t) throw new Error("target must not be empty");
    if (REF_ONLY_RE.test(t)) {
      return page.locator(`aria-ref=${t}`);
    }
    return page.locator(t).first();
  }

  async _resolveOutputFile(filename) {
    const raw = String(filename || "").trim();
    if (!raw) throw new Error("filename must not be empty");
    if (/\0/.test(raw)) {
      throw new Error("Refused browser output filename containing null byte");
    }
    if (hasWindowsAdsColon(raw)) {
      throw new Error(`Refused browser output filename with ADS colon: ${raw}`);
    }
    if (path.isAbsolute(raw) || /^[a-zA-Z]:/.test(raw) || /^[\\/]/.test(raw)) {
      throw new Error(`Refused absolute browser output filename: ${raw}`);
    }
    const parts = raw.split(/[\\/]+/).filter(Boolean);
    if (parts.length === 0 || parts.some((p) => p === "..")) {
      throw new Error(`Refused browser output filename traversal: ${raw}`);
    }
    if (isSensitivePathSegments(raw)) {
      throw new Error(`Refused sensitive browser output filename: ${raw}`);
    }

    const outputDir = path.resolve(this.parsed.outputDir || path.join(this.projectRoot, ".pw-output"));
    const candidate = path.resolve(outputDir, raw);
    const rel = path.relative(outputDir, candidate);
    if (!rel || rel === ".." || rel.startsWith(`..${path.sep}`) || rel.startsWith("../") || path.isAbsolute(rel)) {
      throw new Error(`Refused saving browser artifact outside outputDir: ${raw}`);
    }

    const realOutputDir = await resolveRealCanonical(outputDir);
    const realParent = await resolveRealCanonical(path.dirname(candidate));
    if (!isRealPathInsideRoots(realParent, [realOutputDir], true)) {
      throw new Error(`Refused saving browser artifact outside outputDir: ${raw}`);
    }
    const finalPath = path.join(realParent, path.basename(candidate));
    if (!isRealPathInsideRoots(finalPath, [realOutputDir], false)) {
      throw new Error(`Refused saving browser artifact outside outputDir: ${raw}`);
    }
    if (hasWindowsAdsColon(finalPath) || isSensitivePath(finalPath) || isSensitivePathSegments(finalPath)) {
      throw new Error(`Refused sensitive browser output filename: ${raw}`);
    }
    try {
      const st = await fs.lstat(finalPath);
      if (st.isSymbolicLink() || st.isDirectory()) {
        throw new Error(`Refused saving browser artifact to symlink or directory: ${raw}`);
      }
    } catch (err) {
      if (!err || err.code !== "ENOENT") throw err;
    }
    return finalPath;
  }

  async _captureSnapshotText(page, opts = {}) {
    const mode = opts.mode || "interactive";
    if (mode === "none") return "";
    const scopeLocator = opts.target ? this._resolveTargetLocator(page, opts.target) : page.locator(":root");
    const raw = await scopeLocator.ariaSnapshot({ mode: "ai", timeout: DEFAULT_ACTION_TIMEOUT_MS }).catch(async () => {
      return await scopeLocator.ariaSnapshot({ timeout: DEFAULT_ACTION_TIMEOUT_MS });
    });
    if (mode === "full") {
      return pruneAriaSnapshot(raw, { mode: "full", depth: opts.depth });
    }
    const interactive = pruneAriaSnapshot(raw, { mode: "interactive", depth: opts.depth });
    const prev = this._lastSnapshots.get(page) || "";
    this._lastSnapshots.set(page, interactive);
    if (mode === "delta") {
      return computeSnapshotDelta(prev, interactive).text;
    }
    return interactive;
  }

  async _formatPageResult(page, actionSummary, snapshotOpts = { mode: "interactive" }) {
    let title = "";
    let url = "";
    try {
      url = page.url();
      title = await page.title();
    } catch {}
    const parts = [];
    if (actionSummary) parts.push(actionSummary);
    parts.push(`Page URL: ${url}`);
    if (title) parts.push(`Page Title: ${title}`);
    if (snapshotOpts && snapshotOpts.mode !== "none") {
      const snap = await this._captureSnapshotText(page, snapshotOpts);
      if (snap) parts.push(`Page Snapshot:\n\`\`\`yaml\n${snap}\n\`\`\``);
    }
    return { content: [{ type: "text", text: parts.join("\n") }], isError: false };
  }

  async _execSingleTool(origName, args = {}, signal = null, deadlineAt = 0, checkBrowserCode = null) {
    throwIfAborted(signal);

    if (isUnsafeBrowserCode(origName)) {
      if (this.cfg.allowUnsafeBrowserCode !== true || !validBrowserCode(args) || typeof checkBrowserCode !== "function") {
        throw new Error("Inline browser code requires an approved local route.");
      }
      checkBrowserCode();
    }
    if (origName === "browser_close") {
      await this.closeBrowserOnly();
      return { content: [{ type: "text", text: "Browser closed and memory released." }], isError: false };
    }

    if (origName === "browser_batch") {
      return await this._execBatch(args, signal, deadlineAt);
    }

    if (origName === "browser_navigate") {
      const verdict = this._checkPolicyUrl(args.url, { isSubresource: false });
      if (!verdict.allowed) {
        return { content: [{ type: "text", text: verdict.reason }], isError: true };
      }
      const dnsVerdict = await this._checkNavigationDns(args.url, signal);
      if (!dnsVerdict.allowed) {
        return { content: [{ type: "text", text: dnsVerdict.reason }], isError: true };
      }
      const page = await raceWithAbort(this._ensureBrowserAndPage(), signal);
      throwIfAborted(signal);
      const targetUrl = String(args.url);
      try {
        await raceWithAbort(
          page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: computeRemainingTimeout(deadlineAt, DEFAULT_NAV_TIMEOUT_MS) }),
          signal
        );
      } catch (err) {
        throwIfAborted(signal);
        const msg = String(err?.message || "");
        if (msg.includes("is interrupted by another navigation")) {
          await raceWithAbort(
            page.waitForLoadState("load", { timeout: computeRemainingTimeout(deadlineAt, 1000) }),
            signal
          ).catch(() => {});
          throwIfAborted(signal);
          await raceWithAbort(
            page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: computeRemainingTimeout(deadlineAt, DEFAULT_NAV_TIMEOUT_MS) }),
            signal
          );
        } else {
          if (msg.includes("ERR_BLOCKED_BY_CLIENT")) {
            await raceWithAbort(
              page.waitForLoadState("load", { timeout: computeRemainingTimeout(deadlineAt, 500) }),
              signal
            ).catch(() => {});
            await abortableSleep(40, signal).catch(() => {});
          }
          throw err;
        }
      }
      throwIfAborted(signal);
      return await raceWithAbort(
        this._formatPageResult(page, `Navigated to ${page.url()}`, { mode: args.snapshotMode || "interactive" }),
        signal
      );
    }

    const page = await raceWithAbort(this._ensureBrowserAndPage(), signal);
    throwIfAborted(signal);

    if (origName === "browser_navigate_back") {
      await raceWithAbort(
        page.goBack({ waitUntil: "domcontentloaded", timeout: computeRemainingTimeout(deadlineAt, DEFAULT_NAV_TIMEOUT_MS) }),
        signal
      );
      throwIfAborted(signal);
      return await raceWithAbort(this._formatPageResult(page, "Navigated back", { mode: "interactive" }), signal);
    }

    if (origName === "browser_snapshot") {
      const mode = args.mode || "interactive";
      const snap = await raceWithAbort(
        this._captureSnapshotText(page, {
          mode,
          target: args.target,
          depth: args.depth,
        }),
        signal
      );
      throwIfAborted(signal);
      if (args.filename) {
        const dest = await this._resolveOutputFile(args.filename);
        await fs.mkdir(path.dirname(dest), { recursive: true });
        await fs.writeFile(dest, snap, "utf-8");
        return { content: [{ type: "text", text: `Saved snapshot to ${dest} (${snap.length} chars)` }], isError: false };
      }
      const title = await page.title().catch(() => "");
      return {
        content: [
          {
            type: "text",
            text: `Page URL: ${page.url()}\nPage Title: ${title}\n\`\`\`yaml\n${snap}\n\`\`\``,
          },
        ],
        isError: false,
      };
    }

    if (origName === "browser_click") {
      const loc = this._resolveTargetLocator(page, args.target);
      const clickOpts = {
        button: args.button || "left",
        modifiers: Array.isArray(args.modifiers) ? args.modifiers : undefined,
        timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS),
      };
      if (args.doubleClick) await raceWithAbort(loc.dblclick(clickOpts), signal);
      else await raceWithAbort(loc.click(clickOpts), signal);
      throwIfAborted(signal);
      return await raceWithAbort(
        this._formatPageResult(page, `Clicked ${args.element || args.target}`, { mode: args.snapshotMode || "delta" }),
        signal
      );
    }

    if (origName === "browser_type") {
      const loc = this._resolveTargetLocator(page, args.target);
      const txt = String(args.text ?? "");
      if (args.slowly) {
        await raceWithAbort(loc.click({ timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }), signal);
        throwIfAborted(signal);
        await raceWithAbort(
          loc.pressSequentially(txt, { delay: 30, timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }),
          signal
        );
      } else {
        await raceWithAbort(loc.fill(txt, { timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }), signal);
      }
      throwIfAborted(signal);
      if (args.submit) {
        await raceWithAbort(loc.press("Enter", { timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }), signal);
      }
      throwIfAborted(signal);
      return await raceWithAbort(
        this._formatPageResult(page, `Typed into ${args.element || args.target}`, { mode: args.snapshotMode || "delta" }),
        signal
      );
    }

    if (origName === "browser_fill_form") {
      const fields = Array.isArray(args.fields) ? args.fields : [];
      if (fields.length === 0) throw new Error("fields must be a non-empty array");
      for (const f of fields) {
        throwIfAborted(signal);
        const loc = this._resolveTargetLocator(page, f.target);
        const tmo = computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS);
        if (f.type === "checkbox") {
          const checked = String(f.value).toLowerCase() === "true";
          await raceWithAbort(loc.setChecked(checked, { timeout: tmo }), signal);
        } else if (f.type === "radio") {
          await raceWithAbort(loc.check({ timeout: tmo }), signal);
        } else if (f.type === "combobox") {
          await raceWithAbort(loc.selectOption(String(f.value), { timeout: tmo }), signal).catch(async (err) => {
            throwIfAborted(signal);
            await raceWithAbort(loc.selectOption({ label: String(f.value) }, { timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }), signal);
            void err;
          });
        } else {
          await raceWithAbort(loc.fill(String(f.value ?? ""), { timeout: tmo }), signal);
        }
      }
      throwIfAborted(signal);
      return await raceWithAbort(this._formatPageResult(page, `Filled ${fields.length} form field(s)`, { mode: "delta" }), signal);
    }

    if (origName === "browser_select_option") {
      const loc = this._resolveTargetLocator(page, args.target);
      const values = Array.isArray(args.values) ? args.values.map(String) : [];
      await raceWithAbort(
        loc.selectOption(values, { timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }),
        signal
      ).catch(async (err) => {
        throwIfAborted(signal);
        await raceWithAbort(
          loc.selectOption(
            values.map((label) => ({ label })),
            { timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }
          ),
          signal
        );
        void err;
      });
      throwIfAborted(signal);
      return await raceWithAbort(
        this._formatPageResult(page, `Selected ${values.join(", ")} on ${args.element || args.target}`, { mode: "delta" }),
        signal
      );
    }

    if (origName === "browser_press_key") {
      await raceWithAbort(page.keyboard.press(String(args.key || "")), signal);
      throwIfAborted(signal);
      return await raceWithAbort(this._formatPageResult(page, `Pressed key ${args.key}`, { mode: "delta" }), signal);
    }

    if (origName === "browser_hover") {
      const loc = this._resolveTargetLocator(page, args.target);
      await raceWithAbort(loc.hover({ timeout: computeRemainingTimeout(deadlineAt, DEFAULT_ACTION_TIMEOUT_MS) }), signal);
      throwIfAborted(signal);
      return await raceWithAbort(this._formatPageResult(page, `Hovered ${args.element || args.target}`, { mode: "delta" }), signal);
    }

    if (origName === "browser_wait_for") {
      const waitTimeoutMs = computeRemainingTimeout(
        deadlineAt,
        Math.max(500, Math.min(30, Number(args.time || 15)) * 1000)
      );
      if (args.text) {
        await raceWithAbort(page.getByText(String(args.text)).first().waitFor({ state: "visible", timeout: waitTimeoutMs }), signal);
        return { content: [{ type: "text", text: `Text appeared: ${args.text}` }], isError: false };
      }
      if (args.textGone) {
        await raceWithAbort(page.getByText(String(args.textGone)).first().waitFor({ state: "hidden", timeout: waitTimeoutMs }), signal);
        return { content: [{ type: "text", text: `Text disappeared: ${args.textGone}` }], isError: false };
      }
      const rawSleepMs = Math.max(0, Math.min(30, Number(args.time || 1)) * 1000);
      const boundedSleepMs = deadlineAt ? Math.min(rawSleepMs, Math.max(0, deadlineAt - Date.now())) : rawSleepMs;
      await abortableSleep(boundedSleepMs, signal);
      if (deadlineAt && rawSleepMs > boundedSleepMs) {
        throw createTimeoutError();
      }
      return { content: [{ type: "text", text: `Waited ${Math.round(rawSleepMs / 100) / 10}s` }], isError: false };
    }

    if (origName === "browser_tabs") {
      const action = String(args.action || "list");
      const pages = this._getAllPages();
      if (action === "list") {
        const lines = await Promise.all(
          pages.map(async (p, idx) => {
            const mark = p === this.activePage ? "* " : "  ";
            const t = await p.title().catch(() => "");
            return `${mark}[${idx}] ${t} (${p.url()})`;
          })
        );
        return { content: [{ type: "text", text: lines.join("\n") || "(no tabs)" }], isError: false };
      }
      if (action === "new") {
        let targetUrl = args.url ? String(args.url).trim() : "";
        if (targetUrl) {
          const verdict = this._checkPolicyUrl(targetUrl, { isSubresource: false });
          if (!verdict.allowed) return { content: [{ type: "text", text: verdict.reason }], isError: true };
          const dnsVerdict = await this._checkNavigationDns(targetUrl, signal);
          if (!dnsVerdict.allowed) return { content: [{ type: "text", text: dnsVerdict.reason }], isError: true };
        }
        let targetCtx = this.context;
        if (args.isolatedContext && args.isolatedContext !== "default" && this.browser) {
          const key = String(args.isolatedContext);
          if (!this.isolatedContexts.has(key)) {
            const iso = await this.browser.newContext({ viewport: { width: 1280, height: 800 } });
            await this._attachContextHooks(iso);
            this.isolatedContexts.set(key, iso);
          }
          targetCtx = this.isolatedContexts.get(key);
        }
        const np = await targetCtx.newPage();
        await this._attachPageHooks(np);
        this.activePage = np;
        if (targetUrl) {
          await np.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: DEFAULT_NAV_TIMEOUT_MS });
        }
        return await this._formatPageResult(np, "Opened new tab", { mode: "interactive" });
      }
      if (action === "select") {
        const idx = Number(args.index);
        if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
          throw new Error(`Invalid tab index: ${args.index}`);
        }
        this.activePage = pages[idx];
        await this.activePage.bringToFront().catch(() => {});
        return await this._formatPageResult(this.activePage, `Selected tab ${idx}`, { mode: "interactive" });
      }
      if (action === "close") {
        const idx = Number.isInteger(Number(args.index)) ? Number(args.index) : pages.indexOf(this.activePage);
        if (idx < 0 || idx >= pages.length) throw new Error(`Invalid tab index: ${args.index}`);
        const victim = pages[idx];
        await victim.close().catch(() => {});
        const remain = this._getAllPages();
        this.activePage = remain[Math.min(idx, remain.length - 1)] || null;
        return { content: [{ type: "text", text: `Closed tab ${idx}. Remaining tabs: ${remain.length}` }], isError: false };
      }
      throw new Error(`Unsupported browser_tabs action: ${action}`);
    }

    if (origName === "browser_take_screenshot") {
      const extFromName = args.filename ? path.extname(String(args.filename)).toLowerCase().slice(1) : "";
      let imgType = args.type || (extFromName === "png" || extFromName === "jpeg" || extFromName === "webp" ? extFromName : "jpeg");
      const quality = Math.max(10, Math.min(100, Number(args.quality || 65)));
      const shotOpts = {
        type: imgType === "webp" ? "png" : imgType, // playwright screenshot supports png/jpeg reliably
        scale: args.scale === "device" ? "device" : "css",
        fullPage: Boolean(args.fullPage) && !args.target,
      };
      if (shotOpts.type === "jpeg") shotOpts.quality = quality;

      const buf = args.target
        ? await this._resolveTargetLocator(page, args.target).screenshot(shotOpts)
        : await page.screenshot(shotOpts);

      const content = [];
      if (args.filename) {
        const dest = await this._resolveOutputFile(args.filename);
        await fs.mkdir(path.dirname(dest), { recursive: true });
        await fs.writeFile(dest, buf);
        content.push({ type: "text", text: `Saved screenshot (${Math.round(buf.length / 1024)}KB ${shotOpts.type}) to ${dest}` });
      } else {
        content.push({ type: "text", text: `Captured ${shotOpts.type} screenshot (${Math.round(buf.length / 1024)}KB)` });
      }
      content.push({
        type: "image",
        data: buf.toString("base64"),
        mimeType: `image/${shotOpts.type}`,
      });
      return { content, isError: false };
    }

    if (origName === "browser_handle_dialog") {
      if (!this.pendingDialog) {
        return { content: [{ type: "text", text: "No active dialog to handle." }], isError: true };
      }
      const d = this.pendingDialog;
      this.pendingDialog = null;
      if (args.accept) await d.accept(args.promptText !== undefined ? String(args.promptText) : undefined);
      else await d.dismiss();
      return { content: [{ type: "text", text: `Dialog ${args.accept ? "accepted" : "dismissed"} (${d.type()}).` }], isError: false };
    }

    if (origName === "browser_evaluate") {
      const expr = String(args.function || "() => null");
      let evalRes;
      if (args.target) {
        const loc = this._resolveTargetLocator(page, args.target);
        evalRes = await loc.evaluate((el, code) => {
          const fn = (0, eval)(`(\n${code}\n)`);
          return typeof fn === "function" ? fn(el) : fn;
        }, expr);
      } else {
        evalRes = await page.evaluate((code) => {
          const fn = (0, eval)(`(\n${code}\n)`);
          return typeof fn === "function" ? fn() : fn;
        }, expr);
      }
      const formatted = typeof evalRes === "string" ? evalRes : JSON.stringify(evalRes, null, 2) ?? String(evalRes);
      if (args.filename) {
        const dest = await this._resolveOutputFile(args.filename);
        await fs.mkdir(path.dirname(dest), { recursive: true });
        await fs.writeFile(dest, formatted, "utf-8");
        return { content: [{ type: "text", text: `Saved evaluation output (${formatted.length} chars) to ${dest}` }], isError: false };
      }
      return { content: [{ type: "text", text: formatted }], isError: false };
    }

    if (isUnsafeBrowserCode(origName)) {
      checkBrowserCode(); // Browser startup can outlive the policy or connection.
      // The factory must return the function itself, not an AsyncFunction promise.
      const fn = new Function(`"use strict"; return (${args.code});`)();
      if (typeof fn !== "function") throw new Error("code must evaluate to a function (page) => ...");
      const out = await fn(page);
      const formatted = out === undefined ? "Done." : typeof out === "string" ? out : JSON.stringify(out, null, 2);
      return { content: [{ type: "text", text: formatted }], isError: false };
    }

    throw new Error(`Unknown browser tool: ${origName}`);
  }

  async _execBatch(args = {}, signal = null, deadlineAt = 0) {
    const steps = Array.isArray(args.steps) ? args.steps : [];
    if (steps.length === 0 || steps.length > 12) {
      return { content: [{ type: "text", text: "steps must contain 1-12 items." }], isError: true };
    }
    const stopOnError = args.stop_on_error !== false;
    const logs = [];
    const extraImages = [];
    let aborted = false;

    for (let i = 0; i < steps.length; i++) {
      throwIfAborted(signal);
      if (deadlineAt && Date.now() >= deadlineAt) {
        throw createTimeoutError();
      }
      const st = steps[i] || {};
      const act = String(st.action || "").trim();
      if (act === "evaluate" || act === "run_code_unsafe" || act === "batch") {
        const msg = `Step ${i + 1}: action '${act}' is forbidden inside browser_batch (requires explicit gated tool call).`;
        logs.push(`[ERROR] ${msg}`);
        aborted = true;
        if (stopOnError) break;
        continue;
      }

      const mapName = {
        navigate: "browser_navigate",
        navigate_back: "browser_navigate_back",
        click: "browser_click",
        type: "browser_type",
        fill_form: "browser_fill_form",
        select_option: "browser_select_option",
        press_key: "browser_press_key",
        hover: "browser_hover",
        wait_for: "browser_wait_for",
        snapshot: "browser_snapshot",
        screenshot: "browser_take_screenshot",
        tabs: "browser_tabs",
      }[act];

      if (!mapName) {
        logs.push(`[ERROR] Step ${i + 1}: unsupported batch action '${act}'.`);
        aborted = true;
        if (stopOnError) break;
        continue;
      }

      const allowedFields = BATCH_ALLOWED_FIELDS[act] || [];
      const allowedSet = new Set(allowedFields);
      const badField = Object.keys(st).find((k) => k !== "action" && !allowedSet.has(k));
      if (badField) {
        logs.push(`[ERROR] Step ${i + 1}: disallowed field '${badField}' for batch action '${act}'.`);
        aborted = true;
        if (stopOnError) break;
        continue;
      }

      const stepArgs = {};
      for (const k of allowedFields) {
        if (!Object.prototype.hasOwnProperty.call(st, k) || st[k] === undefined) continue;
        if (act === "fill_form" && k === "fields" && Array.isArray(st.fields)) {
          stepArgs.fields = st.fields.map((item) => {
            if (!item || typeof item !== "object" || Array.isArray(item)) return {};
            const cleanField = {};
            for (const fk of BATCH_FILL_FIELD_KEYS) {
              if (Object.prototype.hasOwnProperty.call(item, fk) && item[fk] !== undefined) {
                cleanField[fk] = item[fk];
              }
            }
            return cleanField;
          });
        } else if (act === "tabs" && k === "tabAction") {
          stepArgs.action = st.tabAction;
        } else {
          stepArgs[k] = st[k];
        }
      }
      // Suppress noisy intermediate snapshots unless user explicitly asked for a snapshot step
      if (act !== "snapshot") stepArgs.snapshotMode = "none";

      try {
        const res = await this._execSingleTool(mapName, stepArgs, signal, deadlineAt);
        throwIfAborted(signal);
        const firstText = res.content?.find((c) => c.type === "text")?.text || "";
        const firstLine = firstText.split(/\r?\n/)[0] || "ok";
        if (res.isError) {
          logs.push(`[FAIL ${i + 1}/${steps.length}] ${act}: ${firstText}`);
          aborted = true;
          if (stopOnError) break;
        } else {
          logs.push(`[OK ${i + 1}/${steps.length}] ${act}: ${firstLine}`);
          if (act === "snapshot" && firstText) {
            logs.push(firstText);
          }
          if (act === "screenshot") {
            const img = res.content?.find((c) => c.type === "image");
            if (img) extraImages.push(img);
          }
        }
      } catch (err) {
        if (signal?.aborted || err?.isTimeout || (deadlineAt && Date.now() >= deadlineAt)) throw err;
        logs.push(`[FAIL ${i + 1}/${steps.length}] ${act}: ${err.message}`);
        aborted = true;
        if (stopOnError) break;
      }
    }

    throwIfAborted(signal);
    const finalMode = args.final_snapshot || "interactive";
    if (!aborted && finalMode !== "none" && this.activePage && !this.activePage.isClosed()) {
      const snap = await raceWithAbort(this._captureSnapshotText(this.activePage, { mode: finalMode }), signal).catch(() => "");
      throwIfAborted(signal);
      const title = await this.activePage.title().catch(() => "");
      logs.push(`Page URL: ${this.activePage.url()}`);
      if (title) logs.push(`Page Title: ${title}`);
      if (snap) logs.push(`Final Snapshot:\n\`\`\`yaml\n${snap}\n\`\`\``);
    }

    const content = [{ type: "text", text: logs.join("\n") }, ...extraImages];
    return { content, isError: aborted };
  }

  async request(method, params = {}, timeoutMs = 90000, signal = null, checkBrowserCode = null) {
    if (method === "tools/list") {
      return { tools: this.tools };
    }
    if (method !== "tools/call") {
      throw new Error(`Unsupported in-process browser method: ${method}`);
    }
    const name = String(params?.name || "");
    const args = params?.arguments || {};

    const taskAc = new AbortController();
    const effectiveTimeoutMs = Math.max(1, Number(timeoutMs || 90000));
    const deadlineAt = Date.now() + effectiveTimeoutMs;

    if (signal?.aborted) {
      throw new Error(`Browser tool '${name}' cancelled`);
    }

    const onExtAbort = () => {
      if (!taskAc.signal.aborted) {
        taskAc.abort(new Error(`Browser tool '${name}' cancelled`));
      }
    };
    if (signal) {
      signal.addEventListener("abort", onExtAbort, { once: true });
    }

    let timer = null;
    const taskAbortPromise = new Promise((_, reject) => {
      const triggerReject = () => reject(buildAbortError(taskAc.signal, `Browser tool '${name}' cancelled`));
      if (taskAc.signal.aborted) {
        triggerReject();
        return;
      }
      taskAc.signal.addEventListener("abort", triggerReject, { once: true });
      timer = setTimeout(() => {
        if (!taskAc.signal.aborted) {
          taskAc.abort(new Error(`Browser tool '${name}' timed out after ${Math.round(effectiveTimeoutMs / 1000)}s`));
        }
      }, effectiveTimeoutMs);
      timer.unref?.();
    });

    const work = Promise.resolve().then(() => this._execSingleTool(name, args, taskAc.signal, deadlineAt, checkBrowserCode));
    // Isolate any late rejection after race settlement so Node never hits unhandledRejection.
    work.catch(() => {});

    try {
      return await Promise.race([work, taskAbortPromise]);
    } finally {
      clearTimeout(timer);
      if (signal) {
        signal.removeEventListener("abort", onExtAbort);
      }
    }
  }

  async closeBrowserOnly() {
    if (this._idleTimer) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
    const isoList = [...this.isolatedContexts.values()];
    this.isolatedContexts.clear();
    const ctx = this.context;
    const browser = this.browser;
    this.context = null;
    this.browser = null;
    this.activePage = null;
    this.pendingDialog = null;

    for (const ic of isoList) {
      await ic.close().catch(() => {});
    }
    if (ctx && this.isPersistent) {
      await ctx.close().catch(() => {});
    } else if (ctx && !this.isCdp) {
      await ctx.close().catch(() => {});
    }
    if (browser) {
      await browser.close().catch(() => {});
    }
  }

  async stop() {
    this.stopped = true;
    await this.closeBrowserOnly();
  }

  async stopForRestart() {
    await this.closeBrowserOnly();
    this.stopped = false;
  }
}
