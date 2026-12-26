// Fixed, trusted in-runtime worker executed inside `ego-browser nodejs`.
// Strictly separates code from data: receives only structured JSON action envelopes
// over an authenticated 127.0.0.1 loopback IPC channel (StringDecoder UTF-8 safe),
// enforces dual (local AND device) domain policies continuously via CDP Fetch.enable
// + revocable popup guard, requires explicit profile authorization, and never evaluates
// model-supplied code, arbitrary CDP commands, or file paths.

import net from "node:net";
import { StringDecoder } from "node:string_decoder";
import { compileDomainPolicy, evaluateDomainPolicy, normalizeUrlForPolicy } from "../shared/domain-policy.mjs";
import { redactSensitiveText, stripUrlQueryForDisplay } from "../shared/sensitive.mjs";

export { stripUrlQueryForDisplay as sanitizeUrlForDisplay };
const sanitizeUrlForDisplay = stripUrlQueryForDisplay;

const ALLOWED_OPS = new Set([
  "ping",
  "update_policy",
  "task_create",
  "navigate",
  "snapshot",
  "click",
  "fill",
  "handoff",
  "resume",
  "task_finish",
  "shutdown",
]);

const MAX_IPC_LINE_BYTES = 512 * 1024;
const MAX_BLOCKED_LOG = 64;
const PUMP_INTERVAL_MS = 20;

// Configurable & fully revocable popup guard so handing control back to the user
// restores original window.open and removes all event listeners cleanly.
const POPUP_GUARD_SCRIPT = `(() => {
  if (globalThis.__gmhEgoPopupGuardActive) return;
  globalThis.__gmhEgoPopupGuardActive = true;
  const origOpen = window.open;
  const routeSameTab = (rawUrl) => {
    if (!rawUrl || typeof rawUrl !== "string") return;
    try {
      const abs = new URL(rawUrl, location.href).href;
      if (abs.startsWith("http://") || abs.startsWith("https://")) {
        window.location.assign(abs);
      }
    } catch {}
  };
  const guardedOpen = function(url) {
    routeSameTab(url);
    return null;
  };
  const onClick = (ev) => {
    const el = ev.target && ev.target.closest ? ev.target.closest("a[target], area[target]") : null;
    if (!el) return;
    const tgt = String(el.getAttribute("target") || "").trim().toLowerCase();
    if (tgt && tgt !== "_self") {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      const href = el.href || el.getAttribute("href") || "";
      routeSameTab(href);
    }
  };
  const onSubmit = (ev) => {
    const form = ev.target;
    if (!form || !form.getAttribute) return;
    const tgt = String(form.getAttribute("target") || "").trim().toLowerCase();
    if (tgt && tgt !== "_self") {
      form.setAttribute("target", "_self");
    }
  };
  window.open = guardedOpen;
  document.addEventListener("click", onClick, true);
  document.addEventListener("submit", onSubmit, true);
  globalThis.__gmhEgoPopupGuardUninstall = () => {
    try {
      if (window.open === guardedOpen) {
        window.open = origOpen;
      }
    } catch {}
    try { document.removeEventListener("click", onClick, true); } catch {}
    try { document.removeEventListener("submit", onSubmit, true); } catch {}
    globalThis.__gmhEgoPopupGuardActive = false;
    delete globalThis.__gmhEgoPopupGuardUninstall;
  };
})();`;

const POPUP_GUARD_UNINSTALL_EXPR = `(() => {
  if (typeof globalThis.__gmhEgoPopupGuardUninstall === "function") {
    globalThis.__gmhEgoPopupGuardUninstall();
    return true;
  }
  return false;
})()`;

export function evaluateDualDomainPolicy(rawUrl, localCompiled, deviceCompiled, { isSubresource = false } = {}) {
  const s = String(rawUrl || "").trim();
  if (!s) {
    return { allowed: false, reason: "Error: Empty URL is not allowed by ego domain policy." };
  }
  if (s === "about:blank") {
    return isSubresource
      ? { allowed: true }
      : { allowed: false, reason: "Error: Direct navigation to about:blank is blocked." };
  }
  if (isSubresource && (s.startsWith("data:") || s.startsWith("blob:"))) {
    return { allowed: true };
  }
  const normalized = normalizeUrlForPolicy(s);
  const localVerdict = evaluateDomainPolicy(normalized, localCompiled);
  if (!localVerdict.allowed) {
    return {
      allowed: false,
      reason: `Error: Blocked by local ego domain policy (${localVerdict.reason || "denied"}).`,
    };
  }
  if (deviceCompiled) {
    const deviceVerdict = evaluateDomainPolicy(normalized, deviceCompiled);
    if (!deviceVerdict.allowed) {
      return {
        allowed: false,
        reason: `Error: Blocked by device domain policy (${deviceVerdict.reason || "denied"}).`,
      };
    }
  }
  return { allowed: true };
}

function getDefaultRuntimeApi() {
  return {
    createTaskSpace: globalThis.createTaskSpace,
    useTaskSpace: globalThis.useTaskSpace,
    listTaskSpaces: globalThis.listTaskSpaces,
    profiles: globalThis.profiles,
  };
}

function compileEgoLocalPolicy(policy) {
  const blockedDomains = Array.isArray(policy?.blockedDomains) ? policy.blockedDomains : [];
  const allowedDomains = Array.isArray(policy?.allowedDomains) ? policy.allowedDomains : [];
  // Ego local policy defaults to strictAllowlist=true whenever omitted.
  const strictAllowlist = typeof policy?.strictAllowlist === "boolean" ? policy.strictAllowlist : true;
  return compileDomainPolicy({ blockedDomains, allowedDomains, strictAllowlist });
}

function compileOptionalDevicePolicy(policy) {
  if (!policy || typeof policy !== "object") return null;
  return compileDomainPolicy({
    blockedDomains: Array.isArray(policy.blockedDomains) ? policy.blockedDomains : [],
    allowedDomains: Array.isArray(policy.allowedDomains) ? policy.allowedDomains : [],
    strictAllowlist: Boolean(policy.strictAllowlist),
  });
}

export function createEgoWorkerSession({ runtimeApi = null, initialPolicy = null } = {}) {
  const api = runtimeApi || getDefaultRuntimeApi();
  let localCompiled = compileEgoLocalPolicy(initialPolicy?.localPolicy || {});
  let deviceCompiled = compileOptionalDevicePolicy(initialPolicy?.devicePolicy || null);
  let policyEpoch = 0;

  let state = {
    status: "idle", // idle | active | handed_off | finished | broken
    spaceId: null,
    spaceName: "",
    task: null,
    page: null,
    managedLabel: "p1",
    newDocScriptId: null,
    guardActive: false,
    pumping: false,
    pumpTimer: null,
    blockedUrls: [],
    frameStoppedSeq: 0,
    loadingFailedSeq: 0,
  };

  function updatePolicyImmediate(payload = {}) {
    if (payload.localPolicy) localCompiled = compileEgoLocalPolicy(payload.localPolicy);
    if (Object.prototype.hasOwnProperty.call(payload, "devicePolicy")) {
      deviceCompiled = compileOptionalDevicePolicy(payload.devicePolicy);
    }
    policyEpoch++;
    return { ok: true, policyEpoch };
  }

  function recordBlocked(rawUrl) {
    const safeUrl = sanitizeUrlForDisplay(rawUrl);
    if (!safeUrl) return;
    state.blockedUrls.push(safeUrl);
    if (state.blockedUrls.length > MAX_BLOCKED_LOG) {
      state.blockedUrls.splice(0, state.blockedUrls.length - MAX_BLOCKED_LOG);
    }
  }

  function stopPump() {
    state.guardActive = false;
    if (state.pumpTimer) {
      clearInterval(state.pumpTimer);
      state.pumpTimer = null;
    }
  }

  async function pumpOnce() {
    if (!state.page || state.pumping || !state.guardActive) {
      return { eventCount: 0, blockedCount: 0, stopped: false };
    }
    state.pumping = true;
    let eventCount = 0;
    let blockedCount = 0;
    let stopped = false;
    try {
      const evs = await state.page.events();
      if (Array.isArray(evs)) {
        eventCount = evs.length;
        for (const ev of evs) {
          if (!ev || typeof ev !== "object") continue;
          if (ev.method === "Fetch.requestPaused" && ev.params?.requestId) {
            const reqUrl = String(ev.params?.request?.url || "");
            const isDoc = ev.params?.resourceType === "Document";
            const verdict = evaluateDualDomainPolicy(reqUrl, localCompiled, deviceCompiled, {
              isSubresource: !isDoc,
            });
            if (verdict.allowed) {
              await state.page.cdp("Fetch.continueRequest", { requestId: ev.params.requestId }).catch(() => {});
            } else {
              blockedCount++;
              recordBlocked(reqUrl);
              await state.page
                .cdp("Fetch.failRequest", { requestId: ev.params.requestId, errorReason: "BlockedByClient" })
                .catch(() => {});
            }
          } else if (ev.method === "Page.frameStoppedLoading") {
            state.frameStoppedSeq++;
            stopped = true;
          } else if (ev.method === "Network.loadingFailed") {
            state.loadingFailedSeq++;
            stopped = true;
          }
        }
      }
    } catch {
      // Transient CDP/page errors are checked by ownership verification on next command.
    } finally {
      state.pumping = false;
    }
    return { eventCount, blockedCount, stopped };
  }

  function startPump() {
    stopPump();
    state.guardActive = true;
    state.pumpTimer = setInterval(() => {
      if (state.guardActive && !state.pumping) {
        void pumpOnce();
      }
    }, PUMP_INTERVAL_MS);
    state.pumpTimer.unref?.();
  }

  async function installGuardsOnPage(page) {
    await page.cdp("Page.enable");
    if (state.newDocScriptId) {
      await page.cdp("Page.removeScriptToEvaluateOnNewDocument", { identifier: state.newDocScriptId }).catch(() => {});
      state.newDocScriptId = null;
    }
    const added = await page.cdp("Page.addScriptToEvaluateOnNewDocument", { source: POPUP_GUARD_SCRIPT });
    state.newDocScriptId = added && typeof added.identifier === "string" ? added.identifier : null;
    // Also inject immediately on current document if it is already an http/https or about:blank page.
    await page.evaluate(POPUP_GUARD_SCRIPT).catch(() => {});
    await page.cdp("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
    startPump();
  }

  async function disableGuardsOnPage(page) {
    stopPump();
    if (!page) return;
    if (state.newDocScriptId) {
      await page.cdp("Page.removeScriptToEvaluateOnNewDocument", { identifier: state.newDocScriptId }).catch(() => {});
      state.newDocScriptId = null;
    }
    // Restore original window.open and remove document listeners on current page before user takes over.
    await page.evaluate(POPUP_GUARD_UNINSTALL_EXPR).catch(() => {});
    await page.cdp("Fetch.disable").catch(() => {});
  }

  async function findExactSpace() {
    if (typeof api.listTaskSpaces !== "function") {
      throw new Error("ego runtime missing listTaskSpaces()");
    }
    const list = await api.listTaskSpaces();
    if (!Array.isArray(list)) return null;
    return list.find((s) => s && s.id === state.spaceId && s.name === state.spaceName) || null;
  }

  async function inspectAndCloseUnexpectedAgentPopups() {
    const tabs = await state.task.tabs();
    const tabList = Array.isArray(tabs) ? tabs : [];
    const managedTab = tabList.find((t) => t && t.label === state.managedLabel) || null;
    const unexpectedPopups = [];
    for (const t of tabList) {
      if (!t || !t.label || t.label === state.managedLabel) continue;
      if (t.openedBy === "agent") {
        unexpectedPopups.push({
          label: t.label,
          url: sanitizeUrlForDisplay(t.url || ""),
        });
        await state.task.page(t.label).close().catch(() => {});
      }
    }
    return { managedTab, unexpectedPopups };
  }

  async function abortOnUncontrolledPopup(unexpectedPopups, contextLabel) {
    await disableGuardsOnPage(state.page);
    state.status = "compromised_popup";
    const labels = unexpectedPopups.map((p) => p.label).join(", ");
    throw new Error(
      `UNCONTROLLED_POPUP_DETECTED during ${contextLabel} (closed tab(s): ${labels}). Task halted; further reads/actions are refused. Call ego__task_finish to clean up.`
    );
  }

  async function verifyManagedPageAndOwnership({ requirePolicyAllowed = false } = {}) {
    if (state.status === "handed_off") {
      throw new Error("Task is currently handed off to the human user. Call ego__resume only after user hands control back.");
    }
    if (state.status === "compromised_popup") {
      throw new Error("Task was halted after an uncontrolled popup was detected; further reads/actions are refused.");
    }
    if (state.status !== "active" || !state.task || !state.page) {
      throw new Error(`Task is not active (status=${state.status}).`);
    }

    const entry = await findExactSpace();
    if (!entry) {
      stopPump();
      state.status = "broken";
      throw new Error("Managed ego task space no longer exists.");
    }
    if (entry.ownership !== "agent") {
      // User took over externally in ego-browser: revoke guards, stop immediately, and never steal control back.
      await disableGuardsOnPage(state.page);
      state.status = "handed_off";
      throw new Error(
        `User control detected (ownership=${entry.ownership}). Automation stopped; explicit handback and ego__resume required.`
      );
    }

    const { managedTab, unexpectedPopups } = await inspectAndCloseUnexpectedAgentPopups();
    if (unexpectedPopups.length > 0) {
      await abortOnUncontrolledPopup(unexpectedPopups, "ownership verification");
    }
    if (!managedTab) {
      throw new Error(`Managed page '${state.managedLabel}' is missing from task space.`);
    }
    // Strictly require explicit agent ownership — reject unknown, undefined, or user-opened pages.
    if (managedTab.openedBy !== "agent") {
      throw new Error(`Refusing to operate on page with non-agent attribution (openedBy='${String(managedTab.openedBy ?? "")}').`);
    }

    const currentUrl = String(await state.page.url().catch(() => managedTab.url || ""));
    if (requirePolicyAllowed) {
      const verdict = evaluateDualDomainPolicy(currentUrl, localCompiled, deviceCompiled, { isSubresource: false });
      if (!verdict.allowed) {
        throw new Error(`Current page is outside allowed domain policy: ${sanitizeUrlForDisplay(currentUrl)}`);
      }
    }

    return { currentUrl, unexpectedPopups };
  }

  async function postInteractionVerify(actionName, prevBlockedLen) {
    for (let i = 0; i < 8; i++) {
      await new Promise((r) => setTimeout(r, 25));
      await pumpOnce();
    }
    const { managedTab, unexpectedPopups } = await inspectAndCloseUnexpectedAgentPopups();
    if (unexpectedPopups.length > 0) {
      await abortOnUncontrolledPopup(unexpectedPopups, actionName);
    }
    if (!managedTab || managedTab.openedBy !== "agent") {
      throw new Error(`${actionName} lost managed agent page attribution.`);
    }
    const finalUrl = String(await state.page.url().catch(() => ""));
    const newlyBlocked = state.blockedUrls
      .slice(prevBlockedLen)
      .filter((u) => !u.startsWith("chrome-extension:"));

    if (finalUrl.startsWith("chrome-error://")) {
      throw new Error(
        `${actionName} navigation blocked by domain policy (${newlyBlocked.join(", ") || "denied"}).`
      );
    }
    const verdict = evaluateDualDomainPolicy(finalUrl, localCompiled, deviceCompiled, { isSubresource: false });
    if (!verdict.allowed) {
      await state.page.cdp("Page.navigate", { url: "about:blank" }).catch(() => {});
      throw new Error(
        `${actionName} landed on disallowed URL (${sanitizeUrlForDisplay(finalUrl)}): ${verdict.reason}`
      );
    }
    return {
      finalUrl,
      newlyBlocked: newlyBlocked.slice(0, 10),
      unexpectedPopups,
    };
  }

  async function resolveAuthorizedProfileOptions(payload) {
    const profileMode = String(payload.profileMode || "").trim();
    const requestedProfileId = typeof payload.profileId === "string" ? payload.profileId.trim() : "";

    if (profileMode === "isolated") {
      if (!requestedProfileId) {
        throw new Error(
          "Local ego config profileMode='isolated' requires an explicit non-default profileId in servers.json."
        );
      }
      // Strictly require runtime profiles() API so default-profile isolation can be verified positively.
      if (typeof api.profiles !== "function") {
        throw new Error(
          "Cannot verify isolated profileId: ego-browser runtime does not expose profiles() API; refusing to start."
        );
      }
      const list = await api.profiles();
      if (!Array.isArray(list) || list.length === 0) {
        throw new Error("Cannot verify isolated profileId: ego-browser returned no profiles.");
      }
      const match = list.find((p) => p && (p.id === requestedProfileId || p.name === requestedProfileId));
      if (!match) {
        throw new Error(`Configured isolated profileId '${requestedProfileId}' was not found in ego-browser profiles().`);
      }
      // Reject both isDefault===true AND unknown/missing isDefault flag (must explicitly be false!).
      if (match.isDefault !== false) {
        throw new Error(
          `Refusing profile '${match.id}' under profileMode='isolated' because isDefault is '${String(match.isDefault)}' (must be explicitly false).`
        );
      }
      return { profileId: match.id };
    }

    if (profileMode === "personal_authorized") {
      if (payload.allowPersonalProfile !== true) {
        throw new Error("profileMode='personal_authorized' requires allowPersonalProfile=true in local servers.json.");
      }
      if (!localCompiled.strictAllowlist || !Array.isArray(localCompiled.allowedDomains) || localCompiled.allowedDomains.length === 0) {
        throw new Error(
          "profileMode='personal_authorized' requires strictAllowlist=true and a non-empty local allowedDomains list in servers.json."
        );
      }
      if (requestedProfileId) {
        if (typeof api.profiles !== "function") {
          throw new Error("Cannot verify configured profileId: ego-browser runtime does not expose profiles() API.");
        }
        const list = await api.profiles();
        const match = Array.isArray(list)
          ? list.find((p) => p && (p.id === requestedProfileId || p.name === requestedProfileId))
          : null;
        if (!match) {
          throw new Error(`Configured profileId '${requestedProfileId}' was not found in ego-browser profiles().`);
        }
        return { profileId: match.id };
      }
      return {};
    }

    throw new Error(
      "Refusing to create ego task space without explicit local profile authorization (set profileMode='isolated' + profileId, or explicit local personal_authorized)."
    );
  }

  async function safeNavigate(url, timeoutMs = 15000) {
    const startEpoch = policyEpoch;
    const preCheck = evaluateDualDomainPolicy(url, localCompiled, deviceCompiled, { isSubresource: false });
    if (!preCheck.allowed) {
      throw new Error(preCheck.reason);
    }

    await verifyManagedPageAndOwnership({ requirePolicyAllowed: false });
    if (!state.guardActive) {
      await installGuardsOnPage(state.page);
    }

    // Drain stale buffered events before triggering navigation.
    await pumpOnce();
    const prevBlockedLen = state.blockedUrls.length;
    const prevStoppedSeq = state.frameStoppedSeq;
    const prevFailedSeq = state.loadingFailedSeq;

    // Trigger navigation asynchronously so page lock is never held while Fetch.requestPaused is pumped.
    try {
      await state.page.evaluate((targetUrl) => {
        setTimeout(() => {
          window.location.assign(targetUrl);
        }, 0);
      }, url);
    } catch {
      await state.page.cdp("Page.navigate", { url: "about:blank" }).catch(() => {});
      await state.page.evaluate((targetUrl) => {
        setTimeout(() => {
          window.location.assign(targetUrl);
        }, 0);
      }, url);
    }

    const boundedTimeout = Math.max(1000, Math.min(Number(timeoutMs || 15000), 30000));
    const deadline = Date.now() + boundedTimeout;
    let sawStopped = false;
    while (Date.now() < deadline) {
      await pumpOnce();
      if (policyEpoch !== startEpoch) {
        // Policy changed mid-navigation: re-evaluate target immediately and fail closed if tightened.
        const midCheck = evaluateDualDomainPolicy(url, localCompiled, deviceCompiled, { isSubresource: false });
        if (!midCheck.allowed) {
          await state.page.cdp("Page.stopLoading").catch(() => {});
          await state.page.cdp("Page.navigate", { url: "about:blank" }).catch(() => {});
          throw new Error(`Navigation aborted due to live domain policy tightening: ${midCheck.reason}`);
        }
      }
      if (state.frameStoppedSeq > prevStoppedSeq || state.loadingFailedSeq > prevFailedSeq) {
        sawStopped = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 20));
    }

    for (let i = 0; i < 6; i++) {
      await new Promise((r) => setTimeout(r, 25));
      await pumpOnce();
    }

    const newlyBlocked = state.blockedUrls
      .slice(prevBlockedLen)
      .filter((u) => !u.startsWith("chrome-extension:"));
    const finalUrl = String(await state.page.url().catch(() => ""));

    if (finalUrl.startsWith("chrome-error://")) {
      throw new Error(
        `Navigation blocked by domain policy (blocked targets: ${newlyBlocked.join(", ") || "denied"}).`
      );
    }

    if (!sawStopped) {
      await state.page.cdp("Page.stopLoading").catch(() => {});
      throw new Error(
        `Navigation timed out after ${boundedTimeout}ms before load completed (current URL: ${sanitizeUrlForDisplay(finalUrl) || "unknown"}).`
      );
    }

    const finalVerdict = evaluateDualDomainPolicy(finalUrl, localCompiled, deviceCompiled, { isSubresource: false });
    if (!finalVerdict.allowed) {
      await state.page.cdp("Page.navigate", { url: "about:blank" }).catch(() => {});
      throw new Error(
        `Navigation landed on disallowed URL (${sanitizeUrlForDisplay(finalUrl)}): ${finalVerdict.reason}`
      );
    }

    const title = redactSensitiveText(String(await state.page.title().catch(() => ""))).slice(0, 200);
    return {
      url: sanitizeUrlForDisplay(finalUrl),
      title,
      blockedSubresources: newlyBlocked.slice(0, 10),
    };
  }

  async function handleAction(op, payload = {}) {
    if (!ALLOWED_OPS.has(op)) {
      throw new Error(`Unsupported ego worker operation '${String(op)}'`);
    }

    if (op === "ping") {
      return { ok: true, status: state.status, policyEpoch };
    }

    if (op === "update_policy") {
      return updatePolicyImmediate(payload);
    }

    if (op === "task_create") {
      if (state.status === "active" || state.status === "handed_off") {
        throw new Error("A managed ego task is already active in this worker.");
      }
      const spaceName = String(payload.spaceName || "").trim();
      if (!spaceName || spaceName.length > 80) {
        throw new Error("Invalid spaceName");
      }
      const createOpts = await resolveAuthorizedProfileOptions(payload);
      const task = Object.keys(createOpts).length
        ? await api.createTaskSpace(spaceName, createOpts)
        : await api.createTaskSpace(spaceName);
      const page = task.page("p1");
      state = {
        status: "active",
        spaceId: task.spaceId,
        spaceName: task.name || spaceName,
        task,
        page,
        managedLabel: "p1",
        newDocScriptId: null,
        guardActive: false,
        pumping: false,
        pumpTimer: null,
        blockedUrls: [],
        frameStoppedSeq: 0,
        loadingFailedSeq: 0,
      };
      await installGuardsOnPage(page);
      return {
        spaceId: state.spaceId,
        spaceName: state.spaceName,
        pageLabel: state.managedLabel,
        profileId: createOpts.profileId || "(authorized-default)",
        status: "active",
      };
    }

    if (op === "navigate") {
      return await safeNavigate(String(payload.url || ""), payload.timeout_ms);
    }

    if (op === "snapshot") {
      await verifyManagedPageAndOwnership({ requirePolicyAllowed: true });
      await pumpOnce();
      const scope = payload.scope === "full_page" ? "full_page" : "only_within_viewport";
      const maxChars = Math.max(500, Math.min(Number(payload.max_chars || 4000) || 4000, 8000));
      const rawSnap = await state.page.snapshot({ scope });
      // Post-capture ownership & domain re-verification: if ownership/attribution/domain changed during snapshot, discard content!
      const { currentUrl } = await verifyManagedPageAndOwnership({ requirePolicyAllowed: true });
      const title = redactSensitiveText(String(await state.page.title().catch(() => ""))).slice(0, 200);
      const textSnap = typeof rawSnap === "string" ? rawSnap : JSON.stringify(rawSnap ?? "");
      const sanitized = redactSensitiveText(textSnap);
      const truncated = sanitized.length > maxChars;
      return {
        url: sanitizeUrlForDisplay(currentUrl),
        title,
        scope,
        truncated,
        snapshot: truncated ? `${sanitized.slice(0, maxChars)}\n... [truncated]` : sanitized,
      };
    }

    if (op === "click") {
      await verifyManagedPageAndOwnership({ requirePolicyAllowed: true });
      await pumpOnce();
      const prevBlockedLen = state.blockedUrls.length;
      const target = String(payload.target || "");
      const timeout = Math.max(500, Math.min(Number(payload.timeout_ms || 5000) || 5000, 15000));
      const receipt = await state.page.click(target, { timeout, label: "agent click" });
      const verified = await postInteractionVerify("Click", prevBlockedLen);
      return {
        url: sanitizeUrlForDisplay(verified.finalUrl),
        title: redactSensitiveText(String(await state.page.title().catch(() => ""))).slice(0, 200),
        hadDialog: Boolean(receipt && receipt.dialog),
        uncontrolledPopupDetected: verified.unexpectedPopups.length > 0,
        closedUnexpectedPopups: verified.unexpectedPopups.map((p) => p.label),
        blockedRequests: verified.newlyBlocked,
      };
    }

    if (op === "fill") {
      await verifyManagedPageAndOwnership({ requirePolicyAllowed: true });
      await pumpOnce();
      const prevBlockedLen = state.blockedUrls.length;
      const target = String(payload.target || "");
      const value = String(payload.value ?? "");
      const clearFirst = payload.clear_first !== false;
      const timeout = Math.max(500, Math.min(Number(payload.timeout_ms || 5000) || 5000, 15000));
      await state.page.fill(target, value, { clearFirst, timeout });
      const verified = await postInteractionVerify("Fill", prevBlockedLen);
      return {
        filled: true,
        target,
        valueLength: value.length,
        url: sanitizeUrlForDisplay(verified.finalUrl),
        uncontrolledPopupDetected: verified.unexpectedPopups.length > 0,
        closedUnexpectedPopups: verified.unexpectedPopups.map((p) => p.label),
        blockedRequests: verified.newlyBlocked,
      };
    }

    if (op === "handoff") {
      if (state.status === "handed_off") {
        return { status: "handed_off", alreadyHandedOff: true };
      }
      if (state.status !== "active" || !state.task || !state.page) {
        throw new Error(`Cannot hand off task in status '${state.status}'.`);
      }
      await disableGuardsOnPage(state.page);
      try {
        await state.task.handOff();
      } catch (err) {
        // Fail closed: NEVER stay in an unguarded 'active' state if handOff() throws!
        state.status = "broken";
        try {
          await installGuardsOnPage(state.page);
        } catch {}
        throw new Error(`task.handOff() failed; task marked broken (fail-closed): ${redactSensitiveText(err?.message || String(err))}`);
      }
      state.status = "handed_off";
      return { status: "handed_off", alreadyHandedOff: false };
    }

    if (op === "resume") {
      if (state.status !== "handed_off") {
        throw new Error(`Cannot resume task in status '${state.status}'; task must be handed off first.`);
      }
      const entry = await findExactSpace();
      if (!entry) {
        state.status = "broken";
        throw new Error("Task space no longer exists; cannot resume.");
      }
      // Critical safety gate: NEVER call takeOverTaskSpace() while user still owns/controls the space.
      if (entry.ownership !== "agent") {
        throw new Error(
          `User has not handed control back in ego-browser yet (ownership='${entry.ownership}'). Resume refused.`
        );
      }
      const resumedTask = await api.useTaskSpace(state.spaceName);
      const resumedPage = resumedTask.page(state.managedLabel);
      const tabs = await resumedTask.tabs();
      const tabList = Array.isArray(tabs) ? tabs : [];
      const managedTab = tabList.find((t) => t && t.label === state.managedLabel);
      if (!managedTab || managedTab.openedBy !== "agent") {
        throw new Error(
          `Managed agent page is unavailable or has non-agent attribution (openedBy='${String(managedTab?.openedBy ?? "")}'); resume refused.`
        );
      }
      state.task = resumedTask;
      state.page = resumedPage;
      await installGuardsOnPage(resumedPage);
      const currentUrl = String(await resumedPage.url().catch(() => ""));
      const verdict = evaluateDualDomainPolicy(currentUrl, localCompiled, deviceCompiled, { isSubresource: false });
      state.status = "active";
      return {
        status: "active",
        url: sanitizeUrlForDisplay(currentUrl),
        urlAllowedByPolicy: Boolean(verdict.allowed),
        policyWarning: verdict.allowed
          ? ""
          : "Current page is outside allowedDomains; navigate to an allowed URL before reading or interacting.",
      };
    }

    if (op === "task_finish") {
      if (state.status === "finished" || state.status === "idle") {
        return { status: "finished", cleaned: false };
      }
      if (state.status === "handed_off") {
        throw new Error("Task is under user control; refusing to finish or close pages. Preserve user state.");
      }
      if ((state.status !== "active" && state.status !== "compromised_popup") || !state.task || state.spaceId === null || !state.spaceName) {
        throw new Error(`Task state is '${state.status}'; refusing to finish or close pages.`);
      }
      const entry = await findExactSpace();
      if (!entry) {
        stopPump();
        state.status = "finished";
        return { status: "finished", cleaned: false, note: "Space already closed." };
      }
      if (entry.ownership !== "agent") {
        await disableGuardsOnPage(state.page);
        state.status = "handed_off";
        throw new Error(
          `Space ownership is '${entry.ownership}' (not agent); refusing to finish or close pages.`
        );
      }
      await disableGuardsOnPage(state.page);
      // Official ego-browser cleanup: finish({ keep: [] }) closes ONLY agent-created pages and preserves user pages.
      await state.task.finish({ keep: [] });
      state.status = "finished";
      state.task = null;
      state.page = null;
      return { status: "finished", cleaned: true };
    }

    if (op === "shutdown") {
      // Only clean up exact space created by this worker if still strictly agent-owned and active.
      let cleaned = false;
      if (state.status === "active" && state.task && state.spaceId !== null && state.spaceName) {
        try {
          const entry = await findExactSpace();
          if (entry && entry.ownership === "agent") {
            await disableGuardsOnPage(state.page);
            await state.task.finish({ keep: [] });
            cleaned = true;
          }
        } catch {}
      } else {
        stopPump();
      }
      state.status = "finished";
      return { ok: true, cleaned };
    }

    throw new Error(`Unhandled op '${op}'`);
  }

  return {
    handleAction,
    updatePolicyImmediate,
    stopPump,
    getState: () => ({
      status: state.status,
      spaceId: state.spaceId,
      spaceName: state.spaceName,
      managedLabel: state.managedLabel,
      newDocScriptId: state.newDocScriptId,
      guardActive: state.guardActive,
      policyEpoch,
      blockedCount: state.blockedUrls.length,
    }),
  };
}

export async function startEgoWorker({ port, token, runtimeApi = null, initialPolicy = null }) {
  const numericPort = Number(port);
  if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
    throw new Error("Invalid IPC port");
  }
  const cleanToken = String(token || "").trim();
  if (!/^[a-f0-9]{32,128}$/i.test(cleanToken)) {
    throw new Error("Invalid IPC token");
  }

  const session = createEgoWorkerSession({ runtimeApi, initialPolicy });

  await new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port: numericPort });
    const decoder = new StringDecoder("utf8");
    let buf = "";
    let authenticated = false;
    let queue = Promise.resolve();

    const sendJson = (obj) => {
      if (socket.destroyed || !socket.writable) return;
      try {
        socket.write(`${JSON.stringify(obj)}\n`, "utf-8");
      } catch {}
    };

    socket.on("connect", () => {
      sendJson({ type: "auth", token: cleanToken });
    });

    socket.on("data", (chunk) => {
      buf += decoder.write(chunk);
      if (Buffer.byteLength(buf, "utf-8") > MAX_IPC_LINE_BYTES) {
        session.stopPump();
        socket.destroy(new Error("IPC buffer limit exceeded"));
        return;
      }
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (!authenticated) {
          if (msg && msg.type === "auth_ok") {
            authenticated = true;
          } else {
            session.stopPump();
            socket.destroy(new Error("IPC auth failed"));
            return;
          }
          continue;
        }
        if (msg && msg.type === "req" && msg.id) {
          const reqId = String(msg.id);
          const op = String(msg.op || "");
          const payload = msg.payload && typeof msg.payload === "object" ? msg.payload : {};

          // Control-plane hot policy updates bypass the long-running action queue so tightening takes effect immediately.
          if (op === "update_policy") {
            try {
              const data = session.updatePolicyImmediate(payload);
              sendJson({ type: "res", id: reqId, ok: true, data });
            } catch (err) {
              sendJson({
                type: "res",
                id: reqId,
                ok: false,
                error: redactSensitiveText(err?.message || String(err)).slice(0, 600),
              });
            }
            continue;
          }

          queue = queue
            .then(async () => {
              try {
                const data = await session.handleAction(op, payload);
                sendJson({ type: "res", id: reqId, ok: true, data });
                if (op === "shutdown") {
                  socket.end();
                }
              } catch (err) {
                sendJson({
                  type: "res",
                  id: reqId,
                  ok: false,
                  error: redactSensitiveText(err?.message || String(err)).slice(0, 600),
                });
              }
            })
            .catch(() => {});
        }
      }
    });

    socket.on("error", (err) => {
      session.stopPump();
      reject(err);
    });

    socket.on("close", () => {
      decoder.end();
      session.stopPump();
      resolve();
    });
  });
}
