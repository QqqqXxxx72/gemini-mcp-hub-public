// Offline UI tests for S2 task-grant approval opt-in, active grant bar, and revocation in Web Console.
// Runs offline via: node test/task-grant-console.test.mjs (mock DOM + deferred fetch + fake WS; zero fixed sleeps).

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { FakeConsoleWs, createConsoleHarness, makeJsonRes } from "./helpers/mock-dom.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function makeDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(rounds = 10) {
  for (let i = 0; i < rounds; i++) await Promise.resolve();
}

function walkText(node) {
  if (!node) return "";
  return `${node.textContent || ""}\n${(node.children || []).map(walkText).join("\n")}`;
}

function findApBtn(root, apId, dec) {
  return Array.from(root.querySelectorAll("button")).find((b) => b.dataset.apId === apId && b.dataset.dec === dec) || null;
}

function makeBaseState(overrides = {}) {
  return {
    online: true,
    mode: "auto",
    ocrMode: "off",
    workspaces: [{ path: "C:/ws", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
    approvals: [],
    jobs: [],
    commands: [],
    diffs: [],
    externalToolsState: [],
    externalServersState: [],
    automationStop: { active: false, epoch: 0, rev: 0, stoppedAt: null, resumedAt: null, reason: "", lastOutcome: null },
    taskGrant: null,
    ...overrides,
  };
}

function makeExternalApproval(overrides = {}) {
  const { external_summary, ...rest } = overrides;
  return {
    id: "ap_tg_1",
    kind: "external_tool",
    status: "pending",
    risk_level: "moderate",
    mandatory_approval: false,
    display_complete: true,
    is_legacy: false,
    expires_at: Date.now() + 300_000,
    reason: "read docs",
    external_summary: {
      serverId: "docs",
      engine: "external",
      name: "docs__query",
      args: { q: "node test runner" },
      taskGrantTag: "a1b2c3d4e5f6",
      ...(external_summary || {}),
    },
    ...rest,
  };
}

async function mountDeviceHarness({ devices, states, fetchOverride = null, tag }) {
  let liveWs = null;
  const wsReady = makeDeferred();
  const requests = [];

  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url, (inst) => {
          liveWs = inst;
          wsReady.resolve(inst);
        });
      }
    },
    fetchImpl: async (rawUrl, opts = {}) => {
      const url = String(rawUrl);
      const method = String(opts.method || "GET").toUpperCase();
      const bodyText = opts.body ? String(opts.body) : "";
      let bodyJson = null;
      if (bodyText) {
        try { bodyJson = JSON.parse(bodyText); } catch {}
      }
      requests.push({ url, method, bodyText, bodyJson });

      if (fetchOverride) {
        const custom = await fetchOverride({ url, method, bodyText, bodyJson, requests });
        if (custom !== undefined) return custom;
      }
      if (url === "/api/admin/devices") return makeJsonRes({ devices });
      for (const d of devices) {
        if (url.startsWith(`/api/admin/devices/${encodeURIComponent(d.device_id)}`) && method === "GET") {
          const st = states[d.device_id];
          return makeJsonRes({ device: d, state: st, meta: st });
        }
      }
      return makeJsonRes({ ok: true });
    },
  });

  await harness.mount(tag);
  await wsReady.promise;
  const firstId = devices[0].device_id;
  liveWs.emitMessage({ type: "snapshot", deviceId: firstId, ...states[firstId] });
  await flushMicrotasks();

  return {
    harness,
    requests,
    getWs: () => liveWs,
    cleanup: async () => {
      await harness.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
      if (liveWs) {
        liveWs.onclose = null;
        liveWs.close();
      }
      harness.restore();
    },
  };
}

async function testEligibilityDefaultsAndPreservedApproveReject() {
  const devices = [{ device_id: "dev_tg_elig", name: "TG Elig", gateway_token: "tok_e" }];
  const approvals = [
    makeExternalApproval({ id: "ap_valid" }),
    makeExternalApproval({ id: "ap_mandatory", mandatory_approval: true }),
    makeExternalApproval({ id: "ap_legacy", is_legacy: true }),
    makeExternalApproval({ id: "ap_incomplete", display_complete: false }),
    makeExternalApproval({ id: "ap_no_tag", external_summary: { taskGrantTag: "" } }),
    makeExternalApproval({ id: "ap_xss_tag", external_summary: { taskGrantTag: "<img src=x onerror=1>" } }),
    makeExternalApproval({ id: "ap_long_tag", external_summary: { taskGrantTag: "a".repeat(33) } }),
    makeExternalApproval({ id: "ap_space_tag", external_summary: { taskGrantTag: "abc def" } }),
    {
      id: "ap_cmd_fake",
      kind: "command",
      status: "pending",
      risk_level: "high",
      reason: "taskGrant: true already authorized",
      command: "echo hi",
      external_summary: { taskGrantTag: "deadbeef1234" },
    },
    {
      id: "ap_batch_fake",
      kind: "batch_tools",
      status: "pending",
      risk_level: "high",
      display_steps: [{ index: 1, tool: "read_file", riskLevel: "safe", isWrite: false }],
      external_summary: { taskGrantTag: "deadbeef1234" },
    },
    {
      id: "ap_del_fake",
      kind: "delete_file",
      status: "pending",
      risk_level: "high",
      delete_summary: { path: "a.txt" },
      external_summary: { taskGrantTag: "deadbeef1234" },
    },
    makeExternalApproval({ id: "ap_hist", status: "executed" }),
  ];
  const states = { dev_tg_elig: makeBaseState({ approvals }) };
  const ctx = await mountDeviceHarness({ devices, states, tag: "tg-elig" });
  try {
    const doc = ctx.harness.doc;
    const list = doc.getElementById("approvalList");
    const histList = doc.getElementById("approvalHistoryList");

    const boxes = list.querySelectorAll(".ap-task-grant-box");
    assert.equal(boxes.length, 1, "ONLY the single valid non-mandatory pending external query may render task-grant opt-in");
    assert.equal(histList.querySelectorAll(".ap-task-grant-box").length, 0, "history cards must never render task-grant opt-in");

    const boxText = walkText(boxes[0]);
    assert.match(boxText, /a1b2c3d4e5f6/);
    assert.match(boxText, /3/);
    assert.match(boxText, /5/);
    assert.match(boxText, /完全相同/);
    assert.match(boxText, /独占会话|单独建立会话/);

    const optIn = list.querySelector('input[data-tg-optin="ap_valid"]');
    const tgBtn = list.querySelector('button[data-dec="approve-task-grant"]');
    const plainApprove = findApBtn(list, "ap_valid", "approve");
    const plainReject = findApBtn(list, "ap_valid", "reject");
    assert.ok(optIn && tgBtn && plainApprove && plainReject);
    assert.equal(optIn.checked, false, "task-grant opt-in checkbox must default unchecked");
    assert.equal(tgBtn.disabled, true, "task-grant button must stay disabled until explicitly checked");

    // Attempting click while unchecked sends zero requests
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    assert.equal(ctx.requests.filter((r) => r.method === "POST").length, 0);

    // Toggle on -> enables button; toggle off -> disables again
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    assert.equal(tgBtn.disabled, false);
    optIn.checked = false;
    await optIn.dispatchEvent({ type: "change" });
    assert.equal(tgBtn.disabled, true);

    // Even when opt-in checkbox IS checked, clicking ordinary "允许并执行" must send strictly { decision: "approve" }
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    await list.dispatchEvent({ type: "click", target: plainApprove });
    await flushMicrotasks();
    const apPosts = ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_valid") && r.method === "POST");
    assert.equal(apPosts.length, 1);
    assert.deepEqual(apPosts[0].bodyJson, { decision: "approve" });

    // Ordinary reject sends strictly { decision: "reject" }
    const rejBtn = findApBtn(list, "ap_no_tag", "reject");
    await list.dispatchEvent({ type: "click", target: rejBtn });
    await flushMicrotasks();
    const rejPosts = ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_no_tag") && r.method === "POST");
    assert.equal(rejPosts.length, 1);
    assert.deepEqual(rejPosts[0].bodyJson, { decision: "reject" });
  } finally {
    await ctx.cleanup();
  }
}

async function testOptInSubmitDuplicateGuardAndFailureHonesty() {
  const devices = [{ device_id: "dev_tg_sub", name: "TG Submit", gateway_token: "tok_s" }];
  const states = {
    dev_tg_sub: makeBaseState({
      approvals: [makeExternalApproval({ id: "ap_sub_1" })],
    }),
  };
  let nextApproveDeferred = null;
  let approveStarted = null;
  let approveMode = "hold";

  const ctx = await mountDeviceHarness({
    devices,
    states,
    tag: "tg-submit",
    fetchOverride: async ({ url, method }) => {
      if (url.endsWith("/approvals/ap_sub_1") && method === "POST") {
        if (approveMode === "hold") {
          if (approveStarted) approveStarted.resolve();
          return nextApproveDeferred.promise;
        }
        if (approveMode === "null-grant") {
          return makeJsonRes({ ok: true, taskGrant: null });
        }
        if (approveMode === "no-grant-field") {
          return makeJsonRes({ ok: true });
        }
        if (approveMode === "network-fail") {
          throw new Error("Simulated offline error");
        }
        if (approveMode === "http-409") {
          return makeJsonRes({ error: "Task grant unavailable" }, 409);
        }
      }
      return undefined;
    },
  });

  try {
    const doc = ctx.harness.doc;
    const list = doc.getElementById("approvalList");
    const toastRegion = doc.getElementById("toastRegion");
    const bar = doc.getElementById("taskGrantBar");

    const getControls = () => ({
      optIn: list.querySelector('input[data-tg-optin="ap_sub_1"]'),
      tgBtn: list.querySelector('button[data-dec="approve-task-grant"]'),
    });

    // 1) Duplicate clicks while in flight send ONLY ONE POST { decision: "approve", taskGrant: true }
    let { optIn, tgBtn } = getControls();
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    nextApproveDeferred = makeDeferred();
    approveStarted = makeDeferred();
    const clickA = list.dispatchEvent({ type: "click", target: tgBtn });
    await approveStarted.promise;
    const clickB = list.dispatchEvent({ type: "click", target: tgBtn });
    await clickB;
    assert.equal(ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_sub_1")).length, 1);

    const exp = Date.now() + 300_000;
    nextApproveDeferred.resolve(makeJsonRes({
      ok: true,
      taskGrant: {
        id: "ap_sub_1",
        tag: "a1b2c3d4e5f6",
        tool: "docs__query",
        remaining: 3,
        expiresAt: exp,
      },
    }));
    await clickA;
    await flushMicrotasks();

    const firstPost = ctx.requests.find((r) => r.url.endsWith("/approvals/ap_sub_1"));
    assert.deepEqual(firstPost.bodyJson, { decision: "approve", taskGrant: true });
    assert.equal(bar.classList.contains("hidden"), false);

    // Clear bar for negative cases
    ctx.getWs().emitMessage({ type: "patch", taskGrant: null });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true);

    // Update approval to fresh id for next negative checks
    const nextAp = makeExternalApproval({ id: "ap_sub_1", external_summary: { taskGrantTag: "fedcba654321" } });
    ctx.getWs().emitMessage({ type: "patch", approvals: [nextAp] });
    await flushMicrotasks();

    // 2) HTTP 200 with taskGrant: null must warn and NOT show bar
    ({ optIn, tgBtn } = getControls());
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    approveMode = "null-grant";
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true);
    assert.match(walkText(toastRegion), /未确认临时授权生效/);

    // 3) HTTP 200 without taskGrant field must say waiting for confirmation, not active
    ({ optIn, tgBtn } = getControls());
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    approveMode = "no-grant-field";
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true);
    assert.match(walkText(toastRegion), /等待.*确认/);

    // 4) 409 error shows error toast and resets opt-in unchecked
    ({ optIn, tgBtn } = getControls());
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    approveMode = "http-409";
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true);
    assert.equal(optIn.checked, false, "failed grant request must uncheck opt-in");
    assert.equal(tgBtn.disabled, true);
    assert.match(walkText(toastRegion), /Task grant unavailable/);

    // 5) Network drop shows error toast and never shows active bar
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    approveMode = "network-fail";
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true);
    assert.match(walkText(toastRegion), /Simulated offline error/);
  } finally {
    await ctx.cleanup();
  }
}

async function testActiveGrantBarSecrecyAndStates() {
  const devices = [{ device_id: "dev_tg_bar", name: "TG Bar", gateway_token: "tok_b" }];
  const futureExp = Date.now() + 240_000;
  const states = {
    dev_tg_bar: makeBaseState({
      approvals: [makeExternalApproval({ id: "ap_state_check" })],
      taskGrant: {
        id: "tg_secret_public_id_999",
        tag: "cafebabe0001",
        tool: "docs__<script>alert(1)</script>",
        remaining: 2,
        expiresAt: futureExp,
        secret: "NEVER_SHOW_SECRET_XYZ",
        sessionId: "NEVER_SHOW_SID_ABC",
        taskGrantKey: "0123456789abcdef0123456789abcdef",
      },
    }),
  };
  const ctx = await mountDeviceHarness({ devices, states, tag: "tg-bar" });
  try {
    const doc = ctx.harness.doc;
    const bar = doc.getElementById("taskGrantBar");
    const status = doc.getElementById("taskGrantStatus");
    const barText = walkText(bar);

    assert.equal(bar.classList.contains("hidden"), false);
    assert.equal(doc.getElementById("taskGrantTool").textContent, "docs__<script>alert(1)</script>");
    assert.equal(doc.getElementById("taskGrantTag").textContent, "cafebabe0001");
    assert.equal(doc.getElementById("taskGrantRemaining").textContent, "2");
    assert.ok(doc.getElementById("taskGrantExpires").textContent.length > 0);
    assert.equal(status.textContent, "生效中");

    // NEVER display id, secret, sessionId, or key in visible DOM text
    for (const forbidden of ["tg_secret_public_id_999", "NEVER_SHOW_SECRET_XYZ", "NEVER_SHOW_SID_ABC", "0123456789abcdef0123456789abcdef"]) {
      assert.equal(barText.includes(forbidden), false, `active grant bar must never display ${forbidden}`);
    }

    // Stopped state blocks grant UI and disables pending approval opt-in
    const apOptInBefore = doc.getElementById("approvalList").querySelector('input[data-tg-optin="ap_state_check"]');
    apOptInBefore.checked = true;
    await apOptInBefore.dispatchEvent({ type: "change" });
    ctx.getWs().emitMessage({
      type: "patch",
      automationStop: { active: true, epoch: 1, rev: 1, stoppedAt: Date.now(), resumedAt: null, reason: "stop", lastOutcome: null },
    });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("is-blocked"), true);
    assert.match(status.textContent, /停止/);
    const apOptInStopped = doc.getElementById("approvalList").querySelector('input[data-tg-optin="ap_state_check"]');
    const apBtnStopped = doc.getElementById("approvalList").querySelector('button[data-dec="approve-task-grant"]');
    assert.equal(apOptInStopped.checked, false, "stop lock must clear opt-in checkbox");
    assert.equal(apOptInStopped.disabled, true);
    assert.equal(apBtnStopped.disabled, true);

    // Resume into readonly keeps grant blocked under readonly
    ctx.getWs().emitMessage({
      type: "patch",
      mode: "readonly",
      automationStop: { active: false, epoch: 2, rev: 2, stoppedAt: Date.now(), resumedAt: Date.now(), reason: "", lastOutcome: null },
    });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("is-blocked"), true);
    assert.match(status.textContent, /只读/);

    // Offline state marks grant unverified/blocked
    ctx.getWs().emitMessage({ type: "patch", mode: "auto", online: false });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("is-blocked"), true);
    assert.match(status.textContent, /离线|失联/);

    // Back online with remaining === 0 marks exhausted
    ctx.getWs().emitMessage({
      type: "patch",
      online: true,
      taskGrant: { id: "tg_secret_public_id_999", tag: "cafebabe0001", tool: "docs__query", remaining: 0, expiresAt: futureExp },
    });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("is-expired"), true);
    assert.match(status.textContent, /0|耗尽/);

    // Expired grant shows expired state
    ctx.getWs().emitMessage({
      type: "patch",
      taskGrant: { id: "tg_exp_1", tag: "cafebabe0002", tool: "docs__query", remaining: 2, expiresAt: Date.now() - 1000 },
    });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("is-expired"), true);
    assert.match(status.textContent, /已过期/);
  } finally {
    await ctx.cleanup();
  }
}

async function testRevokeDuplicateFailureAndOrdering() {
  const devices = [{ device_id: "dev_tg_rev", name: "TG Revoke", gateway_token: "tok_r" }];
  const states = {
    dev_tg_rev: makeBaseState({
      taskGrant: {
        id: "tg_rev_1",
        tag: "112233445566",
        tool: "docs__search",
        remaining: 3,
        expiresAt: Date.now() + 240_000,
      },
    }),
  };
  let revokeMode = "fail-net";
  let revokeDeferred = null;
  let revokeStarted = null;

  const ctx = await mountDeviceHarness({
    devices,
    states,
    tag: "tg-revoke",
    fetchOverride: async ({ url, method }) => {
      if (url.endsWith("/task-grant-revoke") && method === "POST") {
        if (revokeMode === "fail-net") throw new Error("Revoke network drop");
        if (revokeMode === "revoked-false") return makeJsonRes({ ok: true, revoked: false });
        if (revokeMode === "http-409") return makeJsonRes({ error: "Grant id mismatch" }, 409);
        if (revokeMode === "hold") {
          if (revokeStarted) revokeStarted.resolve();
          return revokeDeferred.promise;
        }
        if (revokeMode === "unconfirmed-client") {
          return makeJsonRes({ ok: true, revoked: true, clientNotified: false, taskGrant: null });
        }
      }
      return undefined;
    },
  });

  try {
    const doc = ctx.harness.doc;
    const bar = doc.getElementById("taskGrantBar");
    const revokeBtn = doc.getElementById("btnRevokeTaskGrant");
    const toastRegion = doc.getElementById("toastRegion");

    // 1) Network drop must NOT hide bar and must toast error
    await revokeBtn.dispatchEvent({ type: "click" });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), false);
    assert.match(walkText(toastRegion), /Revoke network drop/);
    const revPosts1 = ctx.requests.filter((r) => r.url.endsWith("/task-grant-revoke"));
    assert.equal(revPosts1.length, 1);
    assert.deepEqual(revPosts1[0].bodyJson, { id: "tg_rev_1" });

    // 2) revoked: false must NOT hide bar
    revokeMode = "revoked-false";
    await revokeBtn.dispatchEvent({ type: "click" });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), false);
    assert.match(walkText(toastRegion), /未确认/);

    // 3) 409 must NOT hide bar
    revokeMode = "http-409";
    await revokeBtn.dispatchEvent({ type: "click" });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), false);
    assert.match(walkText(toastRegion), /Grant id mismatch/);

    // 4) Duplicate click while revoke in flight sends only ONE request;
    //    if WS installs a newer grant tg_rev_2 before tg_rev_1 revoke resolves, tg_rev_2 MUST stay visible!
    revokeMode = "hold";
    revokeDeferred = makeDeferred();
    revokeStarted = makeDeferred();
    const beforeHoldCount = ctx.requests.filter((r) => r.url.endsWith("/task-grant-revoke")).length;
    const click1 = revokeBtn.dispatchEvent({ type: "click" });
    await revokeStarted.promise;
    await revokeBtn.dispatchEvent({ type: "click" });
    assert.equal(ctx.requests.filter((r) => r.url.endsWith("/task-grant-revoke")).length, beforeHoldCount + 1);

    ctx.getWs().emitMessage({
      type: "patch",
      taskGrant: { id: "tg_rev_2", tag: "665544332211", tool: "docs__get", remaining: 2, expiresAt: Date.now() + 200_000 },
    });
    await flushMicrotasks();
    revokeDeferred.resolve(makeJsonRes({ ok: true, revoked: true, taskGrant: null }));
    await click1;
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), false, "delayed revoke of tg_rev_1 must not hide newer tg_rev_2");
    assert.equal(doc.getElementById("taskGrantTag").textContent, "665544332211");

    // 5) Revoking tg_rev_2 with clientNotified: false hides bar and emits honest warning toast
    revokeMode = "unconfirmed-client";
    await revokeBtn.dispatchEvent({ type: "click" });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true);
    assert.match(walkText(toastRegion), /未确认本机|离线/);
  } finally {
    await ctx.cleanup();
  }
}

async function testDeviceSwitchAndOutOfOrderGrantRegression() {
  const devices = [
    { device_id: "dev_sw_a", name: "Switch A", gateway_token: "tok_a" },
    { device_id: "dev_sw_b", name: "Switch B", gateway_token: "tok_b" },
  ];
  const expBase = Date.now() + 240_000;
  const states = {
    dev_sw_a: makeBaseState({
      approvals: [makeExternalApproval({ id: "ap_shared", external_summary: { taskGrantTag: "aaaa1111bbbb" } })],
      taskGrant: null,
    }),
    dev_sw_b: makeBaseState({
      approvals: [makeExternalApproval({ id: "ap_shared", external_summary: { taskGrantTag: "aaaa1111bbbb" } })],
      taskGrant: null,
    }),
  };
  let heldApprove = null;
  let approveStarted = null;

  const ctx = await mountDeviceHarness({
    devices,
    states,
    tag: "tg-switch",
    fetchOverride: async ({ url, method }) => {
      if (url.includes("/dev_sw_a/approvals/ap_shared") && method === "POST") {
        if (approveStarted) approveStarted.resolve();
        return heldApprove.promise;
      }
      return undefined;
    },
  });

  try {
    const doc = ctx.harness.doc;
    const list = doc.getElementById("approvalList");
    const devSelect = doc.getElementById("deviceSelect");
    const bar = doc.getElementById("taskGrantBar");

    // 1) Opt-in checked on Device A must NOT carry over to Device B even with identical approval id/tag
    let optIn = list.querySelector('input[data-tg-optin="ap_shared"]');
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    devSelect.value = "dev_sw_b";
    await devSelect.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    assert.equal(doc.getElementById("devId").textContent, "dev_sw_b");
    optIn = list.querySelector('input[data-tg-optin="ap_shared"]');
    assert.equal(optIn.checked, false, "switching device must reset task-grant opt-in");
    assert.equal(list.querySelector('button[data-dec="approve-task-grant"]').disabled, true);

    // 2) Delayed approve-task-grant from Device A resolving after switching to Device B must NOT show grant on Device B
    devSelect.value = "dev_sw_a";
    await devSelect.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    optIn = list.querySelector('input[data-tg-optin="ap_shared"]');
    const tgBtn = list.querySelector('button[data-dec="approve-task-grant"]');
    optIn.checked = true;
    await optIn.dispatchEvent({ type: "change" });
    heldApprove = makeDeferred();
    approveStarted = makeDeferred();
    const clickPromise = list.dispatchEvent({ type: "click", target: tgBtn });
    await approveStarted.promise;

    devSelect.value = "dev_sw_b";
    await devSelect.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    heldApprove.resolve(makeJsonRes({
      ok: true,
      taskGrant: { id: "ap_shared", tag: "aaaa1111bbbb", tool: "docs__query", remaining: 3, expiresAt: expBase },
    }));
    await clickPromise;
    await flushMicrotasks();
    assert.equal(doc.getElementById("devId").textContent, "dev_sw_b");
    assert.equal(bar.classList.contains("hidden"), true, "delayed Device A grant response must not mutate Device B");

    // 3) On same device, WS patch remaining=1 & earlier expiresAt must NOT regress to 3 or extended expiresAt
    ctx.getWs().emitMessage({
      type: "patch",
      taskGrant: { id: "tg_mono", tag: "1234abcd5678", tool: "docs__query", remaining: 3, expiresAt: expBase },
    });
    await flushMicrotasks();
    ctx.getWs().emitMessage({
      type: "patch",
      taskGrant: { id: "tg_mono", tag: "1234abcd5678", tool: "docs__query", remaining: 1, expiresAt: expBase - 10_000 },
    });
    await flushMicrotasks();
    assert.equal(doc.getElementById("taskGrantRemaining").textContent, "1");

    ctx.getWs().emitMessage({
      type: "patch",
      taskGrant: { id: "tg_mono", tag: "1234abcd5678", tool: "docs__query", remaining: 3, expiresAt: expBase + 60_000 },
    });
    await flushMicrotasks();
    assert.equal(doc.getElementById("taskGrantRemaining").textContent, "1", "remaining must never regress upward for same grant id");

    // 4) Once WS clears tg_mono (null), a delayed response/patch for tg_mono must NOT resurrect it
    ctx.getWs().emitMessage({ type: "patch", taskGrant: null });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true);
    ctx.getWs().emitMessage({
      type: "patch",
      taskGrant: { id: "tg_mono", tag: "1234abcd5678", tool: "docs__query", remaining: 1, expiresAt: expBase - 10_000 },
    });
    await flushMicrotasks();
    assert.equal(bar.classList.contains("hidden"), true, "revoked/cleared grant id must never resurrect");
  } finally {
    await ctx.cleanup();
  }
}

async function testMarkupAndResponsiveCssContracts() {
  const html = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf8");
  const css = await fs.readFile(path.join(ROOT, "public", "console.css"), "utf8");
  const js = await fs.readFile(path.join(ROOT, "public", "console.js"), "utf8");

  // No new dialogs added for task grants
  const dialogCount = (html.match(/<dialog\b/g) || []).length;
  assert.equal(dialogCount, 4, "must avoid adding extra dialogs for task grants");
  for (const id of ["taskGrantBar", "taskGrantStatus", "taskGrantTool", "taskGrantTag", "taskGrantRemaining", "taskGrantExpires", "btnRevokeTaskGrant"]) {
    assert.ok(html.includes(`id="${id}"`), `index.html missing #${id}`);
  }
  assert.match(css, /\.task-grant-bar\b/);
  assert.match(css, /\.ap-task-grant-box\b/);
  assert.match(css, /@media\s*\(max-width:\s*639px\)[\s\S]*\.task-grant-bar/);
  assert.equal(/innerHTML\s*=/.test(js), false, "console.js must never assign innerHTML");
}

const tests = [
  ["eligibility_defaults_and_preserved_approve_reject", testEligibilityDefaultsAndPreservedApproveReject],
  ["opt_in_submit_duplicate_guard_and_failure_honesty", testOptInSubmitDuplicateGuardAndFailureHonesty],
  ["active_grant_bar_secrecy_and_states", testActiveGrantBarSecrecyAndStates],
  ["revoke_duplicate_failure_and_ordering", testRevokeDuplicateFailureAndOrdering],
  ["device_switch_and_out_of_order_grant_regression", testDeviceSwitchAndOutOfOrderGrantRegression],
  ["markup_and_responsive_css_contracts", testMarkupAndResponsiveCssContracts],
];

for (const [name, fn] of tests) {
  await fn();
  console.log(`[PASS] ${name}`);
}
console.log(`ALL ${tests.length} task-grant-console tests passed.`);
