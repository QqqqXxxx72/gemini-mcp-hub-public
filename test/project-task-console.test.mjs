// Offline DOM tests for S11 restricted project_test task_<24hex> patch review, consent gating,
// task grant reuse boundaries, device switch reset, and S7 run_ regression preservation.

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { FakeConsoleWs, createConsoleHarness, makeJsonRes } from "./helpers/mock-dom.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const TASK_NAME = "task_0123456789abcdef01234567";
const RUN_NAME = "run_0123456789abcdef01234567";
const SCOPE = "test/app.test.mjs\nsrc/app.mjs\nsrc/helper.mjs";
const SHA16 = "abcdef0123456789";
const SHA64 = "0123456789abcdef".repeat(4);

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

function makeProjectTaskApproval(overrides = {}) {
  const { external_summary, ...rest } = overrides;
  const baseExt = {
    serverId: "pt",
    engine: "project_test",
    name: `pt__${TASK_NAME}`,
    originalName: TASK_NAME,
    projectScope: SCOPE,
    taskGrantTag: "pttag1234567",
    projectTaskPlan: {
      files: [
        {
          path: "src/app.mjs",
          expected_sha256: SHA16,
          target: "export const val = 1;\n",
          replacement: "export const val = 2;\n",
        },
      ],
    },
  };
  return {
    id: "ap_pt_1",
    kind: "external_tool",
    status: "pending",
    risk_level: "high",
    mandatory_approval: true,
    display_complete: true,
    is_legacy: false,
    expires_at: Date.now() + 300_000,
    reason: "apply restricted patch",
    external_summary: { ...baseExt, ...(external_summary || {}) },
    ...rest,
  };
}

function makeS7RunApproval(overrides = {}) {
  const { external_summary, ...rest } = overrides;
  return {
    id: "ap_s7_1",
    kind: "external_tool",
    status: "pending",
    risk_level: "high",
    mandatory_approval: true,
    display_complete: true,
    is_legacy: false,
    expires_at: Date.now() + 300_000,
    reason: "run restricted tests",
    external_summary: {
      serverId: "pt",
      engine: "project_test",
      name: `pt__${RUN_NAME}`,
      originalName: RUN_NAME,
      projectScope: SCOPE,
      taskGrantTag: "s7tag1234567",
      args: {},
      ...(external_summary || {}),
    },
    ...rest,
  };
}

async function mountHarness({ devices, states, fetchOverride = null, tag }) {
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

async function testFullPatchRenderingXssScopeAndHistory() {
  const longTarget = "const line = '<script>alert(1)</script><img src=x onerror=1>';\n".repeat(70);
  const longReplacement = "const line = 'safe_replacement_value_ok';\n".repeat(70);
  const devices = [{ device_id: "dev_pt_render", name: "PT Render", gateway_token: "tok_r" }];
  const approvals = [
    makeProjectTaskApproval({
      id: "ap_pt_long",
      external_summary: {
        projectTaskPlan: {
          files: [
            { path: "src/app.mjs", expected_sha256: SHA64, target: longTarget, replacement: longReplacement },
          ],
        },
      },
    }),
    makeProjectTaskApproval({
      id: "ap_pt_hist",
      status: "executed",
      external_summary: { projectTaskPlan: undefined },
    }),
  ];
  const ctx = await mountHarness({ devices, states: { dev_pt_render: makeBaseState({ approvals }) }, tag: "pt-render" });
  try {
    const doc = ctx.harness.doc;
    const list = doc.getElementById("approvalList");
    const histList = doc.getElementById("approvalHistoryList");

    const text = walkText(list);
    assert.match(text, /固定入口（禁改）/);
    assert.match(text, /test\/app\.test\.mjs/);
    assert.match(text, /全部可编辑文件 \(2\)/);
    assert.match(text, /src\/app\.mjs/);
    assert.match(text, /src\/helper\.mjs/, "untouched editable file from scope must still be listed");
    assert.match(text, /5 分钟/);
    assert.match(text, /3 次/);
    assert.match(text, /1\+3/);
    assert.match(text, /变更.*补丁.*基准哈希/);
    assert.equal(text.includes("{} (固定空参数)"), false, "task_ card must not show S7 empty-args placeholder");
    assert.ok(text.includes(SHA64));

    // Exact verbatim full patch text via textContent, never truncated
    const tgtEl = list.querySelector(".ap-pt-target");
    const repEl = list.querySelector(".ap-pt-replacement");
    assert.equal(tgtEl.textContent, longTarget);
    assert.equal(repEl.textContent, longReplacement);

    // History card never shows patch, consent checkbox, or approve button
    assert.equal(histList.querySelectorAll(".ap-pt-plan-list").length, 0);
    assert.equal(histList.querySelectorAll(".ap-pt-consent").length, 0);
    assert.equal(findApBtn(histList, "ap_pt_hist", "approve"), null);
    assert.match(walkText(histList), /不保存补丁原文/);
  } finally {
    await ctx.cleanup();
  }
}

async function testConsentGatingSingleGrantAndReject() {
  const devices = [{ device_id: "dev_pt_gate", name: "PT Gate", gateway_token: "tok_g" }];
  const states = {
    dev_pt_gate: makeBaseState({
      approvals: [
        makeProjectTaskApproval({ id: "ap_pt_both" }),
        makeProjectTaskApproval({ id: "ap_pt_single_only", external_summary: { taskGrantTag: "" } }),
      ],
    }),
  };
  const ctx = await mountHarness({
    devices,
    states,
    tag: "pt-gate",
    fetchOverride: async ({ url, method }) => {
      if (url.endsWith("/approvals/ap_pt_both") && method === "POST") {
        return makeJsonRes({
          ok: true,
          taskGrant: {
            id: "ap_pt_both",
            tag: "pttag1234567",
            tool: `pt__${TASK_NAME}`,
            kind: "project_test",
            projectScope: SCOPE,
            projectTaskEdits: true,
            remaining: 3,
            expiresAt: Date.now() + 300_000,
          },
        });
      }
      return undefined;
    },
  });
  try {
    const doc = ctx.harness.doc;
    const list = doc.getElementById("approvalList");

    const consentChk = list.querySelector('input[data-pt-consent="ap_pt_both"]');
    const tgOptChk = list.querySelector('input[data-tg-optin="ap_pt_both"]');
    const approveBtn = findApBtn(list, "ap_pt_both", "approve");
    const tgBtn = findApBtn(list, "ap_pt_both", "approve-task-grant");
    const rejectBtn = findApBtn(list, "ap_pt_both", "reject");

    // 1) Default unchecked: both approve buttons disabled; forced clicks send ZERO requests
    assert.equal(consentChk.checked, false);
    assert.equal(tgOptChk.checked, false);
    assert.equal(approveBtn.disabled, true);
    assert.equal(tgBtn.disabled, true);
    assert.equal(rejectBtn.disabled, false);

    await list.dispatchEvent({ type: "click", target: approveBtn });
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    assert.equal(ctx.requests.filter((r) => r.method === "POST").length, 0);

    // 2) Checking ONLY taskGrant opt-in (without projectTaskConsent): grant approve stays disabled & sends ZERO POSTs
    tgOptChk.checked = true;
    await tgOptChk.dispatchEvent({ type: "change" });
    assert.equal(tgBtn.disabled, true);
    assert.equal(approveBtn.disabled, true);
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    assert.equal(ctx.requests.filter((r) => r.method === "POST").length, 0);

    // 3) Checking projectTaskConsent enables BOTH (since tgOptChk is checked); unchecking consent disables BOTH
    consentChk.checked = true;
    await consentChk.dispatchEvent({ type: "change" });
    assert.equal(approveBtn.disabled, false);
    assert.equal(tgBtn.disabled, false);

    consentChk.checked = false;
    await consentChk.dispatchEvent({ type: "change" });
    assert.equal(approveBtn.disabled, true);
    assert.equal(tgBtn.disabled, true);

    // 4) Ordinary single approve sends strictly { decision: "approve", projectTaskConsent: true } (NO taskGrant!)
    const sConsent = list.querySelector('input[data-pt-consent="ap_pt_single_only"]');
    const sApprove = findApBtn(list, "ap_pt_single_only", "approve");
    assert.equal(list.querySelector('input[data-tg-optin="ap_pt_single_only"]'), null);
    sConsent.checked = true;
    await sConsent.dispatchEvent({ type: "change" });
    await list.dispatchEvent({ type: "click", target: sApprove });
    await flushMicrotasks();
    const singlePosts = ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_pt_single_only"));
    assert.equal(singlePosts.length, 1);
    assert.deepEqual(singlePosts[0].bodyJson, { decision: "approve", projectTaskConsent: true });

    // 5) Grant approve sends strictly { decision: "approve", taskGrant: true, projectTaskConsent: true }
    //    and active task grant bar distinguishes projectTaskEdits: true
    consentChk.checked = true;
    await consentChk.dispatchEvent({ type: "change" });
    await list.dispatchEvent({ type: "click", target: tgBtn });
    await flushMicrotasks();
    const grantPosts = ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_pt_both"));
    assert.equal(grantPosts.length, 1);
    assert.deepEqual(grantPosts[0].bodyJson, { decision: "approve", taskGrant: true, projectTaskConsent: true });
    assert.match(doc.getElementById("taskGrantTitle").textContent, /允许编辑/);
    assert.match(doc.getElementById("taskGrantNote").textContent, /entry 禁改/);

    // 6) Reject needs NO consent and sends { decision: "reject" }
    await list.dispatchEvent({ type: "click", target: rejectBtn });
    await flushMicrotasks();
    assert.deepEqual(grantPosts[0].bodyJson, { decision: "approve", taskGrant: true, projectTaskConsent: true });
    const allBothPosts = ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_pt_both"));
    assert.equal(allBothPosts.length, 2);
    assert.deepEqual(allBothPosts[1].bodyJson, { decision: "reject" });
  } finally {
    await ctx.cleanup();
  }
}

async function testMissingOrInvalidPlanBlocksApproveAllowsReject() {
  const validFile = { path: "src/app.mjs", expected_sha256: SHA16, target: "a=1", replacement: "a=2" };
  const badCases = [
    ["missing_plan", makeProjectTaskApproval({ id: "ap_b1", external_summary: { projectTaskPlan: undefined } })],
    ["empty_files", makeProjectTaskApproval({ id: "ap_b2", external_summary: { projectTaskPlan: { files: [] } } })],
    ["five_files", makeProjectTaskApproval({
      id: "ap_b3",
      external_summary: { projectTaskPlan: { files: [validFile, validFile, validFile, validFile, validFile] } },
    })],
    ["entry_forbidden", makeProjectTaskApproval({
      id: "ap_b4",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, path: "test/app.test.mjs" }] } },
    })],
    ["outside_scope", makeProjectTaskApproval({
      id: "ap_b5",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, path: "src/evil.mjs" }] } },
    })],
    ["duplicate_path", makeProjectTaskApproval({
      id: "ap_b6",
      external_summary: { projectTaskPlan: { files: [validFile, validFile] } },
    })],
    ["bad_sha", makeProjectTaskApproval({
      id: "ap_b7",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, expected_sha256: "ABCDEF0123456789" }] } },
    })],
    ["empty_target", makeProjectTaskApproval({
      id: "ap_b8",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, target: "" }] } },
    })],
    ["unchanged_patch", makeProjectTaskApproval({
      id: "ap_b9",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, replacement: "a=1" }] } },
    })],
    ["extra_reason_key", makeProjectTaskApproval({
      id: "ap_b10",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, reason: "nope" }] } },
    })],
    ["oversized_16kib", makeProjectTaskApproval({
      id: "ap_b11",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, replacement: "x".repeat(17 * 1024) }] } },
    })],
    ["nul_char", makeProjectTaskApproval({
      id: "ap_b12",
      external_summary: { projectTaskPlan: { files: [{ ...validFile, replacement: "ok\u0000bad" }] } },
    })],
    ["legacy_flag", makeProjectTaskApproval({ id: "ap_b13", is_legacy: true })],
    ["incomplete_flag", makeProjectTaskApproval({ id: "ap_b14", display_complete: false })],
  ];

  const devices = [{ device_id: "dev_pt_bad", name: "PT Bad", gateway_token: "tok_b" }];
  const approvals = badCases.map(([, ap]) => ap);
  const ctx = await mountHarness({ devices, states: { dev_pt_bad: makeBaseState({ approvals }) }, tag: "pt-bad" });
  try {
    const list = ctx.harness.doc.getElementById("approvalList");
    for (const [label, ap] of badCases) {
      const approveBtn = findApBtn(list, ap.id, "approve");
      const rejectBtn = findApBtn(list, ap.id, "reject");
      assert.ok(approveBtn && rejectBtn, `missing buttons for ${label}`);
      assert.equal(approveBtn.disabled, true, `${label}: approve must be disabled`);
      assert.equal(rejectBtn.disabled, false, `${label}: reject must remain enabled`);
      assert.equal(list.querySelector(`input[data-pt-consent="${ap.id}"]`), null, `${label}: must not show consent checkbox`);
      assert.equal(findApBtn(list, ap.id, "approve-task-grant"), null, `${label}: must not offer grant button`);

      await list.dispatchEvent({ type: "click", target: approveBtn });
    }
    await flushMicrotasks();
    assert.equal(ctx.requests.filter((r) => r.method === "POST").length, 0, "forced clicks on invalid plans must send zero POSTs");

    // Verify reject works without consent on missing plan
    const rejBtn = findApBtn(list, "ap_b1", "reject");
    await list.dispatchEvent({ type: "click", target: rejBtn });
    await flushMicrotasks();
    const rejPosts = ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_b1"));
    assert.equal(rejPosts.length, 1);
    assert.deepEqual(rejPosts[0].bodyJson, { decision: "reject" });
  } finally {
    await ctx.cleanup();
  }
}

async function testPlanMutationDeviceSwitchResetAndS7Preserved() {
  const devices = [
    { device_id: "dev_pt_a", name: "PT A", gateway_token: "tok_a" },
    { device_id: "dev_pt_b", name: "PT B", gateway_token: "tok_b" },
  ];
  const sharedTask = makeProjectTaskApproval({ id: "ap_pt_same" });
  const states = {
    dev_pt_a: makeBaseState({ approvals: [sharedTask, makeS7RunApproval({ id: "ap_s7_keep" })] }),
    dev_pt_b: makeBaseState({ approvals: [sharedTask] }),
  };
  const ctx = await mountHarness({ devices, states, tag: "pt-switch" });
  try {
    const doc = ctx.harness.doc;
    const list = doc.getElementById("approvalList");
    const devSelect = doc.getElementById("deviceSelect");

    // 1) Check consent on Device A, mutate patch on same apId -> consent resets unchecked
    let ptChk = list.querySelector('input[data-pt-consent="ap_pt_same"]');
    ptChk.checked = true;
    await ptChk.dispatchEvent({ type: "change" });
    assert.equal(findApBtn(list, "ap_pt_same", "approve").disabled, false);

    const mutated = makeProjectTaskApproval({
      id: "ap_pt_same",
      external_summary: {
        projectTaskPlan: {
          files: [{ path: "src/app.mjs", expected_sha256: SHA16, target: "export const val = 1;\n", replacement: "export const val = 999;\n" }],
        },
      },
    });
    ctx.getWs().emitMessage({ type: "patch", approvals: [mutated, makeS7RunApproval({ id: "ap_s7_keep" })] });
    await flushMicrotasks();
    ptChk = list.querySelector('input[data-pt-consent="ap_pt_same"]');
    assert.equal(ptChk.checked, false, "mutated patch plan must reset consent unchecked");
    assert.equal(findApBtn(list, "ap_pt_same", "approve").disabled, true);

    // 2) Verify S7 run_ card is preserved unchanged (no consent checkbox, {} placeholder, plain body)
    assert.equal(list.querySelector('input[data-pt-consent="ap_s7_keep"]'), null);
    assert.match(walkText(list), /\{\} \(固定空参数\)/);
    const s7Approve = findApBtn(list, "ap_s7_keep", "approve");
    assert.equal(s7Approve.disabled, false);
    await list.dispatchEvent({ type: "click", target: s7Approve });
    await flushMicrotasks();
    const s7Posts = ctx.requests.filter((r) => r.url.endsWith("/approvals/ap_s7_keep"));
    assert.equal(s7Posts.length, 1);
    assert.deepEqual(s7Posts[0].bodyJson, { decision: "approve" });

    // 3) Re-check consent on Device A, switch to Device B with identical apId/plan -> consent resets unchecked
    ptChk.checked = true;
    await ptChk.dispatchEvent({ type: "change" });
    devSelect.value = "dev_pt_b";
    await devSelect.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    assert.equal(doc.getElementById("devId").textContent, "dev_pt_b");
    const ptChkB = list.querySelector('input[data-pt-consent="ap_pt_same"]');
    assert.equal(ptChkB.checked, false, "switching devices must reset projectTaskConsent");
    assert.equal(findApBtn(list, "ap_pt_same", "approve").disabled, true);
  } finally {
    await ctx.cleanup();
  }
}

async function testMarkupAndCssContracts() {
  const css = await fs.readFile(path.join(ROOT, "public", "console.css"), "utf8");
  const js = await fs.readFile(path.join(ROOT, "public", "console.js"), "utf8");

  assert.equal(/innerHTML\s*=/.test(js), false, "console.js must never assign innerHTML");
  assert.match(css, /\.ap-pt-patch-code\s*\{[\s\S]*overflow:\s*auto/);
  assert.doesNotMatch(
    css.match(/\.ap-pt-patch-code\s*\{[^}]*\}/)?.[0] || "",
    /text-overflow:\s*ellipsis|overflow:\s*hidden/
  );
}

const tests = [
  ["full_patch_rendering_xss_scope_and_history", testFullPatchRenderingXssScopeAndHistory],
  ["consent_gating_single_grant_and_reject", testConsentGatingSingleGrantAndReject],
  ["missing_or_invalid_plan_blocks_approve_allows_reject", testMissingOrInvalidPlanBlocksApproveAllowsReject],
  ["plan_mutation_device_switch_reset_and_s7_preserved", testPlanMutationDeviceSwitchResetAndS7Preserved],
  ["markup_and_css_contracts", testMarkupAndCssContracts],
];

for (const [name, fn] of tests) {
  await fn();
  console.log(`[PASS] ${name}`);
}
console.log(`ALL ${tests.length} project-task-console tests passed.`);
