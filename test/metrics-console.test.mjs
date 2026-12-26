// Offline DOM tests for S9 automationMetrics console panel (zero network, zero real config).
// Verifies numerator/denominator/rate, human approvals, window/limits, empty & legacy states,
// forged metric rejection, device switch clearing, and disconnect/reconnect staleness guards.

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

function readMetricsText(doc) {
  return [
    "automationMetricsSection",
    "metricsStatusBadge",
    "metricsWindow",
    "metricsLowRiskRate",
    "metricsLowRiskFraction",
    "metricsHumanApproved",
    "metricsHumanDecisionsNote",
    "metricsLowRiskExcluded",
    "metricsRequestsNote",
    "metricsMetaNote",
    "metricsLimitsNote",
  ]
    .map((id) => walkText(doc.getElementById(id)))
    .join("\n");
}

function walkText(node) {
  if (!node) return "";
  return `${node.textContent || ""}\n${(node.children || []).map(walkText).join("\n")}`;
}

function makeMetrics(overrides = {}) {
  const base = {
    version: 1,
    windowScope: "do_sqlite_bounded",
    windowStartedAt: 1760000000000,
    persisted: true,
    batchUnit: "top_level_mcp_call",
    exclusions: ["polling", "discovery", "approval_fetch", "grant_reuse"],
    requests: {
      total: 15,
      initial: 6,
      approvalFetch: 2,
      grantReuse: 1,
      polling: 4,
      discovery: 2,
    },
    initial: {
      total: 6,
      pending: 0,
      executedOk: 3,
      executedError: 1,
      escalatedReceipt: 0,
      rejected: 0,
      error: 0,
      byMode: { auto: 6, bypass: 0, readonly: 0, other: 0 },
    },
    batch: { initial: 0, pending: 0, executedOk: 0, executedError: 0, escalatedReceipt: 0, rejected: 0, error: 0 },
    approvalDecisions: {
      total: 9,
      approved: 5,
      approvedWithTaskGrant: 2,
      rejected: 1,
      systemRejected: 1,
      withdrawn: 1,
      expired: 1,
    },
    approvalFetch: { total: 2, stillPending: 0, inProgress: 0, completedOk: 2, completedError: 0, rejected: 0, expired: 0, invalid: 0, blocked: 0 },
    grantReuse: { total: 1, executedOk: 1, executedError: 0, rejected: 0 },
    polling: { total: 4, ok: 4, error: 0 },
    discovery: { total: 2, ok: 2, error: 0 },
    autoLowRisk: {
      denominator: 4,
      succeeded: 3,
      failed: 1,
      escalatedReceipt: 0,
      pending: 0,
      rejected: 0,
      error: 0,
      excludedUnknownRisk: 2,
      excludedElevatedRisk: 1,
      excludedBatch: 3,
      rate: 0.75,
    },
    taskLevelMetrics: { available: false, reason: "no_reliable_task_id" },
  };
  return { ...base, ...overrides };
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

async function mountHarness({ devices, states, tag, onWs = null }) {
  const sockets = [];
  const wsReady = makeDeferred();

  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url, (inst) => {
          sockets.push(inst);
          if (onWs) onWs(inst, sockets.length);
          if (sockets.length === 1) wsReady.resolve(inst);
        });
      }
    },
    fetchImpl: async (rawUrl) => {
      const url = String(rawUrl);
      if (url === "/api/admin/devices") return makeJsonRes({ devices });
      for (const d of devices) {
        if (url.startsWith(`/api/admin/devices/${encodeURIComponent(d.device_id)}`)) {
          const st = states[d.device_id];
          return makeJsonRes({ device: d, state: st, meta: st });
        }
      }
      return makeJsonRes({ ok: true });
    },
  });

  await harness.mount(tag);
  await wsReady.promise;
  return {
    harness,
    sockets,
    getLatestWs: () => sockets.at(-1),
    cleanup: async () => {
      await harness.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
      for (const ws of sockets) {
        ws.onclose = null;
        ws.close();
      }
      harness.restore();
    },
  };
}

async function testValidMetricsEmptyAndLegacyStates() {
  const devices = [{ device_id: "dev_m_1", name: "Metrics Dev", gateway_token: "tok_m" }];
  const states = { dev_m_1: makeBaseState() };
  const ctx = await mountHarness({ devices, states, tag: "m-valid" });
  try {
    const doc = ctx.harness.doc;
    const ws = ctx.getLatestWs();

    // Valid snapshot with data
    ws.emitMessage({
      type: "snapshot",
      deviceId: "dev_m_1",
      ...makeBaseState({ automationMetrics: makeMetrics() }),
    });
    await flushMicrotasks();

    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "已同步");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "75.0%");
    assert.match(doc.getElementById("metricsLowRiskFraction").textContent, /3\s*\/\s*4/);
    assert.equal(doc.getElementById("metricsHumanApproved").textContent, "5");
    assert.match(doc.getElementById("metricsHumanDecisionsNote").textContent, /临时授权:\s*2/);
    assert.match(doc.getElementById("metricsHumanDecisionsNote").textContent, /拒绝:\s*1/);
    assert.match(doc.getElementById("metricsLowRiskExcluded").textContent, /未知风险:\s*2/);
    assert.match(doc.getElementById("metricsLowRiskExcluded").textContent, /高风险:\s*1/);
    assert.match(doc.getElementById("metricsLowRiskExcluded").textContent, /批量:\s*3/);
    assert.match(doc.getElementById("metricsWindow").textContent, /DO 持久统计/);
    assert.match(doc.getElementById("metricsLimitsNote").textContent, /DO SQLite/);
    assert.match(doc.getElementById("metricsLimitsNote").textContent, /无可靠任务 ID/);

    // Legacy RAM-only snapshot remains accepted with honest RAM copy
    ws.emitMessage({
      type: "snapshot",
      deviceId: "dev_m_1",
      ...makeBaseState({ automationMetrics: makeMetrics({ windowScope: "do_instance_ram", persisted: false }) }),
    });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "已同步");
    assert.match(doc.getElementById("metricsWindow").textContent, /DO 实例内存/);
    assert.match(doc.getElementById("metricsLimitsNote").textContent, /不持久化/);

    // Empty sample (denominator = 0, rate = null)
    const emptyMetrics = makeMetrics({
      autoLowRisk: {
        denominator: 0,
        succeeded: 0,
        failed: 0,
        escalatedReceipt: 0,
        pending: 0,
        rejected: 0,
        error: 0,
        excludedUnknownRisk: 0,
        excludedElevatedRisk: 0,
        excludedBatch: 0,
        rate: null,
      },
      approvalDecisions: {
        total: 1,
        approved: 1,
        approvedWithTaskGrant: 0,
        rejected: 0,
        systemRejected: 0,
        withdrawn: 0,
        expired: 0,
      },
    });
    ws.emitMessage({
      type: "snapshot",
      deviceId: "dev_m_1",
      ...makeBaseState({ automationMetrics: emptyMetrics }),
    });
    await flushMicrotasks();

    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "空样本");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");
    assert.match(doc.getElementById("metricsLowRiskFraction").textContent, /0\s*\/\s*0（空样本）/);
    assert.equal(doc.getElementById("metricsHumanApproved").textContent, "1");
    assert.equal(doc.getElementById("metricsMetaNote").classList.contains("hidden"), true);

    // Legacy server (snapshot omitting automationMetrics) clears prior numbers immediately
    ws.emitMessage({ type: "snapshot", deviceId: "dev_m_1", ...makeBaseState() });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "未上报");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");
    assert.equal(doc.getElementById("metricsHumanApproved").textContent, "—");
    assert.match(doc.getElementById("metricsWindow").textContent, /老版本/);

    // Null metrics patch also clears
    ws.emitMessage({ type: "patch", deviceId: "dev_m_1", automationMetrics: makeMetrics() });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "75.0%");
    ws.emitMessage({ type: "patch", deviceId: "dev_m_1", automationMetrics: null });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "未上报");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");
  } finally {
    await ctx.cleanup();
  }
}

async function testForgedMetricsRejectionAndAntiSpoof() {
  const devices = [{ device_id: "dev_m_fake", name: "Fake Test", gateway_token: "tok_f" }];
  const states = { dev_m_fake: makeBaseState() };
  const ctx = await mountHarness({ devices, states, tag: "m-forged" });
  try {
    const doc = ctx.harness.doc;
    const ws = ctx.getLatestWs();

    const forgedCases = [
      makeMetrics({ version: 2 }),
      makeMetrics({ persisted: false }),
      makeMetrics({ windowScope: "do_instance_ram", persisted: true }),
      makeMetrics({ windowScope: "global_db" }),
      makeMetrics({ windowStartedAt: "FAKE_TS_TEXT" }),
      makeMetrics({ autoLowRisk: { ...makeMetrics().autoLowRisk, rate: "100% FAKE" } }),
      makeMetrics({ autoLowRisk: { ...makeMetrics().autoLowRisk, rate: 0.99 } }),
      makeMetrics({ autoLowRisk: { ...makeMetrics().autoLowRisk, denominator: 99 } }),
      makeMetrics({ autoLowRisk: { ...makeMetrics().autoLowRisk, succeeded: "3" } }),
      makeMetrics({
        approvalDecisions: {
          ...makeMetrics().approvalDecisions,
          approved: 1,
          approvedWithTaskGrant: 2,
          total: 5,
        },
      }),
      makeMetrics({
        approvalDecisions: {
          ...makeMetrics().approvalDecisions,
          total: 999,
        },
      }),
      makeMetrics({
        requests: {
          ...makeMetrics().requests,
          total: 999,
        },
      }),
    ];

    for (const bad of forgedCases) {
      // Prime with valid snapshot first so we also prove invalid snapshot overwrites stale valid values
      ws.emitMessage({ type: "snapshot", deviceId: "dev_m_fake", ...makeBaseState({ automationMetrics: makeMetrics() }) });
      await flushMicrotasks();
      assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "75.0%");

      ws.emitMessage({ type: "snapshot", deviceId: "dev_m_fake", ...makeBaseState({ automationMetrics: bad }) });
      await flushMicrotasks();
      assert.equal(doc.getElementById("metricsStatusBadge").textContent, "校验失败");
      assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");
      assert.equal(doc.getElementById("metricsHumanApproved").textContent, "—");
      const text = readMetricsText(doc);
      assert.equal(text.includes("FAKE"), false, "must never echo forged metric strings");
    }

    // Valid numeric metrics carrying forged strings in exclusions / taskLevelMetrics must NEVER render those strings
    const spoofTextMetrics = makeMetrics({
      exclusions: ["<script>alert(1)</script>", "SPOOFED_EXCLUSION_TEXT"],
      taskLevelMetrics: { available: true, reason: "SPOOFED_TASK_TEXT" },
    });
    ws.emitMessage({ type: "snapshot", deviceId: "dev_m_fake", ...makeBaseState({ automationMetrics: spoofTextMetrics }) });
    await flushMicrotasks();
    const domText = readMetricsText(doc);
    assert.equal(domText.includes("SPOOFED_EXCLUSION_TEXT"), false);
    assert.equal(domText.includes("SPOOFED_TASK_TEXT"), false);
    assert.equal(domText.includes("<script>"), false);
    assert.match(domText, /无可靠任务 ID/);
  } finally {
    await ctx.cleanup();
  }
}

async function testDeviceSwitchDisconnectAndReconnect() {
  const devices = [
    { device_id: "dev_ma", name: "Metrics A", gateway_token: "tok_a" },
    { device_id: "dev_mb", name: "Metrics B", gateway_token: "tok_b" },
  ];
  const states = {
    dev_ma: makeBaseState({ automationMetrics: makeMetrics() }),
    dev_mb: makeBaseState(), // old server without automationMetrics
  };
  const ctx = await mountHarness({ devices, states, tag: "m-switch" });
  try {
    const doc = ctx.harness.doc;
    const devSelect = doc.getElementById("deviceSelect");
    const wsA = ctx.getLatestWs();

    wsA.emitMessage({ type: "snapshot", deviceId: "dev_ma", ...states.dev_ma });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "75.0%");

    // Normal patch without automationMetrics keeps connected live metrics
    wsA.emitMessage({ type: "patch", mode: "auto" });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "75.0%");

    // Disconnect clears metrics immediately (never displays stale numbers)
    wsA.close();
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "已断开");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");
    assert.equal(doc.getElementById("metricsHumanApproved").textContent, "—");
    assert.match(doc.getElementById("metricsWindow").textContent, /断开/);

    // Switch to Device B (no metrics yet from meta): must clear immediately and never leak Device A's 75.0%
    devSelect.value = "dev_mb";
    await devSelect.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    assert.equal(doc.getElementById("devId").textContent, "dev_mb");
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "等待快照");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");

    // Delayed Device A message must be ignored
    wsA.emitMessage({ type: "snapshot", deviceId: "dev_ma", ...states.dev_ma });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");

    // WS B legacy snapshot (without automationMetrics) switches status to 未上报, still no stale numbers
    const wsB = ctx.getLatestWs();
    wsB.emitMessage({ type: "snapshot", deviceId: "dev_mb", ...states.dev_mb });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "未上报");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");

    // Emit valid metrics on B, disconnect, verify onopen waits for snapshot
    const bMetrics = makeMetrics({
      autoLowRisk: {
        denominator: 2,
        succeeded: 1,
        failed: 1,
        escalatedReceipt: 0,
        pending: 0,
        rejected: 0,
        error: 0,
        excludedUnknownRisk: 0,
        excludedElevatedRisk: 0,
        excludedBatch: 0,
        rate: 0.5,
      },
    });
    wsB.emitMessage({ type: "snapshot", deviceId: "dev_mb", ...makeBaseState({ automationMetrics: bMetrics }) });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "50.0%");

    wsB.close();
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "已断开");
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");
    // Simulate socket open callback before snapshot arrives -> still waiting, no stale 50.0%
    wsB.readyState = 1;
    wsB.onopen?.();
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "—");
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "等待快照");
  } finally {
    await ctx.cleanup();
  }
}

async function testMarkupAndCssContracts() {
  const html = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf8");
  const css = await fs.readFile(path.join(ROOT, "public", "console.css"), "utf8");
  const js = await fs.readFile(path.join(ROOT, "public", "console.js"), "utf8");

  assert.equal((html.match(/<dialog\b/g) || []).length, 4, "must not add extra dialogs");
  for (const id of [
    "automationMetricsSection",
    "metricsStatusBadge",
    "metricsWindow",
    "metricsLowRiskRate",
    "metricsLowRiskFraction",
    "metricsHumanApproved",
    "metricsHumanDecisionsNote",
    "metricsLowRiskExcluded",
    "metricsRequestsNote",
    "metricsLimitsNote",
    "btnStdSessionProbe",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `index.html missing #${id}`);
  }
  assert.match(css, /\.metrics-grid\b/);
  assert.match(css, /\.metrics-head-right\b/);
  assert.match(css, /@media\s*\(max-width:\s*639px\)[\s\S]*\.metrics-grid/);
  assert.equal(/innerHTML\s*=/.test(js), false, "console.js must never assign innerHTML");
}

async function testSessionDiscoverySummaryValidationAndSwitchClear() {
  const devices = [
    { device_id: "dev_sd_a", name: "SD A", gateway_token: "tok_sa" },
    { device_id: "dev_sd_b", name: "SD B", gateway_token: "tok_sb" },
  ];
  const validSd = { issued: 2, header: 2, validated: 2, firstUse: 2 };
  const states = {
    dev_sd_a: makeBaseState({ automationMetrics: makeMetrics({ sessionDiscovery: validSd }) }),
    dev_sd_b: makeBaseState({ automationMetrics: makeMetrics() }), // legacy B without sessionDiscovery
  };
  const ctx = await mountHarness({ devices, states, tag: "m-sd" });
  try {
    const doc = ctx.harness.doc;
    const devSelect = doc.getElementById("deviceSelect");
    const metaNote = doc.getElementById("metricsMetaNote");
    const wsA = ctx.getLatestWs();

    // 1) Valid sessionDiscovery renders compact summary + isolation/auth caveat
    wsA.emitMessage({ type: "snapshot", deviceId: "dev_sd_a", ...states.dev_sd_a });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "已同步");
    assert.equal(metaNote.classList.contains("hidden"), false);
    assert.match(metaNote.textContent, /检索会话汇总/);
    assert.match(metaNote.textContent, /签发\s*2/);
    assert.match(metaNote.textContent, /携带会话头\s*2/);
    assert.match(metaNote.textContent, /确认有效\s*2/);
    assert.match(metaNote.textContent, /首次检索\s*2/);
    assert.match(metaNote.textContent, /仅汇总/);
    assert.match(metaNote.textContent, /对话隔离/);
    assert.match(metaNote.textContent, /授权/);

    // 2) Empty autoLowRisk sample with sessionDiscovery still unhides and shows summary
    const emptyWithSd = makeMetrics({
      autoLowRisk: {
        denominator: 0,
        succeeded: 0,
        failed: 0,
        escalatedReceipt: 0,
        pending: 0,
        rejected: 0,
        error: 0,
        excludedUnknownRisk: 0,
        excludedElevatedRisk: 0,
        excludedBatch: 0,
        rate: null,
      },
      requests: { total: 3, initial: 0, approvalFetch: 0, grantReuse: 0, polling: 0, discovery: 3 },
      sessionDiscovery: { issued: 2, header: 3, validated: 3, firstUse: 2 },
    });
    wsA.emitMessage({ type: "snapshot", deviceId: "dev_sd_a", ...makeBaseState({ automationMetrics: emptyWithSd }) });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "空样本");
    assert.equal(metaNote.classList.contains("hidden"), false);
    assert.match(metaNote.textContent, /携带会话头\s*3/);
    assert.match(metaNote.textContent, /首次检索\s*2/);

    // 3) Invalid / inconsistent / spoofed sessionDiscovery rejected without echoing raw values
    const badSdCases = [
      null,
      "SPOOFED_SD_STR",
      [],
      { issued: 2, header: 2, validated: 2 },
      { issued: 2, header: 2, validated: 2, firstUse: 2, extra: "SPOOFED_SD_EXTRA" },
      { issued: "2", header: 2, validated: 2, firstUse: 2 },
      { issued: 2, header: 1.5, validated: 1, firstUse: 1 },
      { issued: -1, header: 0, validated: 0, firstUse: 0 },
      { issued: 1, header: 2, validated: 2, firstUse: 2 }, // firstUse > issued
      { issued: 2, header: 2, validated: 1, firstUse: 2 }, // firstUse > validated
      { issued: 2, header: 1, validated: 2, firstUse: 1 }, // validated > header
      { issued: 3, header: 3, validated: 2, firstUse: 2 }, // header > requests.discovery (2)
    ];
    for (const badSd of badSdCases) {
      wsA.emitMessage({ type: "snapshot", deviceId: "dev_sd_a", ...states.dev_sd_a });
      await flushMicrotasks();
      assert.equal(metaNote.classList.contains("hidden"), false);

      wsA.emitMessage({
        type: "snapshot",
        deviceId: "dev_sd_a",
        ...makeBaseState({ automationMetrics: makeMetrics({ sessionDiscovery: badSd }) }),
      });
      await flushMicrotasks();
      assert.equal(doc.getElementById("metricsStatusBadge").textContent, "校验失败", `expected reject for ${JSON.stringify(badSd)}`);
      assert.equal(metaNote.classList.contains("hidden"), true);
      assert.equal(metaNote.textContent, "");
      assert.equal(readMetricsText(doc).includes("SPOOFED_SD"), false);
    }

    // 4) Switch from A (valid sessionDiscovery) to B (legacy without sessionDiscovery) clears A's summary
    wsA.emitMessage({ type: "snapshot", deviceId: "dev_sd_a", ...states.dev_sd_a });
    await flushMicrotasks();
    assert.match(metaNote.textContent, /检索会话汇总/);

    devSelect.value = "dev_sd_b";
    await devSelect.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    assert.equal(doc.getElementById("devId").textContent, "dev_sd_b");
    assert.equal(metaNote.textContent.includes("检索会话汇总"), false);

    const wsB = ctx.getLatestWs();
    wsB.emitMessage({ type: "snapshot", deviceId: "dev_sd_b", ...states.dev_sd_b });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsStatusBadge").textContent, "已同步");
    assert.equal(metaNote.textContent.includes("检索会话汇总"), false);
    assert.match(metaNote.textContent, /低风险分项/);

    // Disconnecting clears sessionDiscovery/metaNote cleanly
    wsB.close();
    await flushMicrotasks();
    assert.equal(metaNote.classList.contains("hidden"), true);
    assert.equal(metaNote.textContent, "");
  } finally {
    await ctx.cleanup();
  }
}

async function testStdSessionProbeToggleAndGuards() {
  const devices = [
    { device_id: "dev_sp_a", name: "SP A", gateway_token: "tok_pa" },
    { device_id: "dev_sp_b", name: "SP B", gateway_token: "tok_pb" },
  ];
  const states = {
    dev_sp_a: makeBaseState({ stdSessionProbe: false }),
    dev_sp_b: makeBaseState({ stdSessionProbe: false }),
  };
  const posts = [];
  const sockets = [];
  const wsReady = makeDeferred();

  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url, (inst) => {
          sockets.push(inst);
          if (sockets.length === 1) wsReady.resolve(inst);
        });
      }
    },
    fetchImpl: async (rawUrl, init = {}) => {
      const url = String(rawUrl);
      if (url === "/api/admin/devices") return makeJsonRes({ devices });
      if (url.endsWith("/std-session-probe") && init.method === "POST") {
        const body = JSON.parse(String(init.body || "{}"));
        posts.push({ url, body });
        return makeJsonRes({ ok: true, stdSessionProbe: body.enabled === true });
      }
      for (const d of devices) {
        if (url.startsWith(`/api/admin/devices/${encodeURIComponent(d.device_id)}`)) {
          const st = states[d.device_id];
          return makeJsonRes({ device: d, state: st, meta: st });
        }
      }
      return makeJsonRes({ ok: true });
    },
  });

  await harness.mount("m-std-probe");
  await wsReady.promise;
  try {
    const doc = harness.doc;
    const btn = doc.getElementById("btnStdSessionProbe");
    const devSelect = doc.getElementById("deviceSelect");
    const wsA = sockets.at(-1);

    // 1) Initial closed state
    wsA.emitMessage({ type: "snapshot", deviceId: "dev_sp_a", ...states.dev_sp_a });
    await flushMicrotasks();
    assert.equal(btn.textContent, "标准会话探测: 关闭");
    assert.equal(btn.getAttribute("aria-pressed"), "false");
    assert.equal(btn.disabled, false);

    // 2) Click enables probe via POST { enabled: true }
    await btn.dispatchEvent({ type: "click" });
    await flushMicrotasks();
    assert.deepEqual(posts[0], {
      url: "/api/admin/devices/dev_sp_a/std-session-probe",
      body: { enabled: true },
    });
    assert.equal(btn.textContent, "标准会话探测: 开启（仅观测）");
    assert.equal(btn.getAttribute("aria-pressed"), "true");

    // 3) Click disables probe via POST { enabled: false }
    await btn.dispatchEvent({ type: "click" });
    await flushMicrotasks();
    assert.deepEqual(posts[1], {
      url: "/api/admin/devices/dev_sp_a/std-session-probe",
      body: { enabled: false },
    });
    assert.equal(btn.textContent, "标准会话探测: 关闭");
    assert.equal(btn.getAttribute("aria-pressed"), "false");

    // 4) Patch turns it on; emergency stop disables turning on (when off)
    wsA.emitMessage({ type: "patch", deviceId: "dev_sp_a", stdSessionProbe: true });
    await flushMicrotasks();
    assert.equal(btn.textContent, "标准会话探测: 开启（仅观测）");

    wsA.emitMessage({
      type: "patch",
      deviceId: "dev_sp_a",
      stdSessionProbe: false,
      automationStop: { active: true, epoch: 1, rev: 1, stoppedAt: 1760000001000, resumedAt: null, reason: "stop", lastOutcome: null },
    });
    await flushMicrotasks();
    assert.equal(btn.textContent, "标准会话探测: 关闭");
    assert.equal(btn.disabled, true);

    // 5) Device switch resets cleanly to closed state
    wsA.emitMessage({
      type: "patch",
      deviceId: "dev_sp_a",
      stdSessionProbe: true,
      automationStop: { active: false, epoch: 2, rev: 2, stoppedAt: null, resumedAt: 1760000002000, reason: "", lastOutcome: null },
    });
    await flushMicrotasks();
    assert.equal(btn.textContent, "标准会话探测: 开启（仅观测）");

    devSelect.value = "dev_sp_b";
    await devSelect.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    assert.equal(btn.textContent, "标准会话探测: 关闭");
    assert.equal(btn.getAttribute("aria-pressed"), "false");
  } finally {
    await harness.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
    for (const ws of sockets) {
      try { ws.close(); } catch {}
    }
    harness.restore();
  }
}

const tests = [
  ["valid_metrics_empty_and_legacy_states", testValidMetricsEmptyAndLegacyStates],
  ["forged_metrics_rejection_and_anti_spoof", testForgedMetricsRejectionAndAntiSpoof],
  ["device_switch_disconnect_and_reconnect", testDeviceSwitchDisconnectAndReconnect],
  ["session_discovery_summary_validation_and_switch_clear", testSessionDiscoverySummaryValidationAndSwitchClear],
  ["std_session_probe_toggle_and_guards", testStdSessionProbeToggleAndGuards],
  ["markup_and_css_contracts", testMarkupAndCssContracts],
];

for (const [name, fn] of tests) {
  await fn();
  console.log(`[PASS] ${name}`);
}
console.log(`ALL ${tests.length} metrics-console tests passed.`);
