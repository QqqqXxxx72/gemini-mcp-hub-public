// S11 client integration unit tests for project_test task_<24hex> in
// client/task-grant.mjs, client/mcp-hub.mjs, and client/index.mjs.
// Uses strictly synthetic mock factories and temp dirs under project/_scratch/s11-client-test-*.

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { runClient } from "../client/index.mjs";
import { McpHub } from "../client/mcp-hub.mjs";
import {
  TaskGrantManager,
  generateTaskGrantKey,
  isEligibleForProjectTestTaskGrant,
  isEligibleForTaskGrant,
} from "../client/task-grant.mjs";
import { PROJECT_TASK_INPUT_SCHEMA } from "../shared/project-task.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch");
const HASH_SUFFIX = "0123456789abcdef01234567";
const RUN_ORIG = `run_${HASH_SUFFIX}`;
const TASK_ORIG = `task_${HASH_SUFFIX}`;
const RUN_TOOL = `verify__${RUN_ORIG}`;
const TASK_TOOL = `verify__${TASK_ORIG}`;
const SCOPE = "tests/unit.test.mjs\nsrc/math.mjs\nsrc/util.mjs";
const SHA16_A = "0123456789abcdef";
const SHA16_B = "fedcba9876543210";

function makeRawConfig(overrides = {}) {
  return {
    enabled: true,
    transport: "builtin_test",
    toolPrefix: "verify__",
    helperPath: "C:\\trusted\\GmhProjectTest.exe",
    sha256: "a".repeat(64),
    root: "D:\\ws\\repo",
    entry: "tests/unit.test.mjs",
    entrySha256: "b".repeat(64),
    files: ["src/math.mjs", "src/util.mjs"],
    allowTaskGrant: true,
    allowTaskEdits: true,
    ...overrides,
  };
}

function makeWinSyntaxCfg() {
  return {
    helperPath: "C:\\trusted\\GmhSyntaxCheck.exe",
    sha256: "c".repeat(64),
  };
}

function makeLiveState(overrides = {}) {
  return {
    workspaces: [{ path: "D:\\ws", enabled: true, readOnly: false }],
    localWorkspaces: [{ path: "D:\\ws", enabled: true, readOnly: false }],
    mode: "auto",
    disableHostCommands: false,
    policyInvalidated: false,
    automationStopped: false,
    preflightEdits: "json-js",
    windowsSyntaxCheck: makeWinSyntaxCfg(),
    ...overrides,
  };
}

function makeTaskArgs(patch = {}) {
  return {
    files: [
      {
        path: "src/math.mjs",
        expected_sha256: SHA16_A,
        target: "return a - b;",
        replacement: "return a + b;",
        ...patch,
      },
    ],
  };
}

function makeApproval(id, toolName, serverId, opts = {}) {
  const { engine = "project_test", ttlMs = 30_000 } = opts;
  const hasConsent = Object.prototype.hasOwnProperty.call(opts, "consent");
  const consent = hasConsent ? opts.consent : true;
  const now = Date.now();
  return {
    approvalId: id,
    toolName,
    serverId,
    engine,
    requestedAt: now - 100,
    approvedAt: now - 50,
    workerNow: now,
    expiresAt: now + ttlMs,
    issuedTtlMs: ttlMs,
    ...(consent !== undefined ? { projectTaskConsent: consent } : {}),
  };
}

async function makeTempDir() {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, "s11-client-test-"));
}

async function testEligibilityAndTaskGrantManager() {
  const extRoute = {
    inLocalTaskGrantTools: true,
    engine: "external",
    transport: "http",
    approvalPolicy: "auto",
    mandatoryApproval: false,
    noBatch: false,
    redactArgs: false,
    readOnlyHint: true,
    mountId: "m_ext",
    serverId: "docs",
    originalName: "search",
    taskGrantKey: generateTaskGrantKey(),
  };
  const runRoute = {
    allowTaskGrant: true,
    engine: "project_test",
    transport: "builtin_test",
    approvalPolicy: "always",
    mandatoryApproval: true,
    noBatch: true,
    redactArgs: false,
    readOnlyHint: false,
    originalName: RUN_ORIG,
    projectScope: SCOPE,
    mountId: "m_run",
    serverId: "unit",
    taskGrantKey: generateTaskGrantKey(),
  };
  const taskRoute = {
    ...runRoute,
    allowTaskEdits: true,
    originalName: TASK_ORIG,
    mountId: "m_task",
    taskGrantKey: generateTaskGrantKey(),
  };

  assert.equal(isEligibleForTaskGrant(taskRoute), false);
  assert.equal(isEligibleForProjectTestTaskGrant(taskRoute), true);
  assert.equal(isEligibleForProjectTestTaskGrant({ ...taskRoute, allowTaskEdits: false }), false);
  assert.equal(isEligibleForProjectTestTaskGrant({ ...taskRoute, allowTaskEdits: undefined }), false);
  assert.equal(isEligibleForProjectTestTaskGrant({ ...taskRoute, allowTaskGrant: false }), false);
  assert.equal(isEligibleForProjectTestTaskGrant({ ...taskRoute, projectScope: "tests/unit.test.mjs" }), false);
  assert.equal(isEligibleForProjectTestTaskGrant({ ...taskRoute, readOnlyHint: true }), false);
  assert.equal(isEligibleForProjectTestTaskGrant({ ...taskRoute, approvalPolicy: "auto" }), false);
  assert.equal(isEligibleForProjectTestTaskGrant({ ...taskRoute, noBatch: false }), false);
  assert.equal(isEligibleForProjectTestTaskGrant(runRoute), true);

  // task_ permits changing patch/hash within pinned scope on seq=1..3; external & run_ stay strictly verbatim.
  const tgm = new TaskGrantManager();
  const a0Json = JSON.stringify(makeTaskArgs());
  const a1Json = JSON.stringify({
    files: [
      { path: "src/util.mjs", expected_sha256: SHA16_B, target: "oldVal", replacement: "newVal" },
    ],
  });
  const initOk = tgm.authorize({
    ctx: { id: "apr_tg_task01", key: taskRoute.taskGrantKey, seq: 0, ttlMs: 30_000 },
    exposedName: TASK_TOOL,
    route: taskRoute,
    argsJson: a0Json,
    connSessionId: "c1",
    policyEpoch: 1,
  });
  assert.equal(initOk.ok, true);
  const h0 = tgm.beginInFlightCall("apr_tg_task01", 0, "unit");
  assert.equal(h0.markSucceeded(), true);
  h0.release();

  // Bad args on seq=1 rejected (out of scope / entry file)
  assert.equal(
    tgm.authorize({
      ctx: { id: "apr_tg_task01", key: taskRoute.taskGrantKey, seq: 1, ttlMs: 25_000 },
      exposedName: TASK_TOOL,
      route: taskRoute,
      argsJson: JSON.stringify(makeTaskArgs({ path: "tests/unit.test.mjs" })),
      connSessionId: "c1",
      policyEpoch: 1,
    }).ok,
    false
  );
  // Valid changed patch within scope succeeds on seq=1
  const r1 = tgm.authorize({
    ctx: { id: "apr_tg_task01", key: taskRoute.taskGrantKey, seq: 1, ttlMs: 25_000 },
    exposedName: TASK_TOOL,
    route: taskRoute,
    argsJson: a1Json,
    connSessionId: "c1",
    policyEpoch: 1,
  });
  assert.equal(r1.ok, true);
  tgm.beginInFlightCall("apr_tg_task01", 1, "unit").release();

  // Cannot cross task_ grant onto run_ route
  assert.equal(
    tgm.authorize({
      ctx: { id: "apr_tg_task01", key: runRoute.taskGrantKey, seq: 2, ttlMs: 20_000 },
      exposedName: RUN_TOOL,
      route: runRoute,
      argsJson: "{}",
      connSessionId: "c1",
      policyEpoch: 1,
    }).ok,
    false
  );

  // External HTTP/SSE MUST still require verbatim identical argsJson
  assert.equal(
    tgm.authorize({
      ctx: { id: "apr_tg_ext001", key: extRoute.taskGrantKey, seq: 0, ttlMs: 30_000 },
      exposedName: "docs__search",
      route: extRoute,
      argsJson: '{"q":"one"}',
      connSessionId: "c1",
      policyEpoch: 1,
    }).ok,
    true
  );
  const he = tgm.beginInFlightCall("apr_tg_ext001", 0, "docs");
  assert.equal(he.markSucceeded(), true);
  he.release();
  assert.equal(
    tgm.authorize({
      ctx: { id: "apr_tg_ext001", key: extRoute.taskGrantKey, seq: 1, ttlMs: 20_000 },
      exposedName: "docs__search",
      route: extRoute,
      argsJson: '{"q":"two"}',
      connSessionId: "c1",
      policyEpoch: 1,
    }).ok,
    false,
    "Variable args exception must never leak to external tools"
  );

  console.log("[PASS] 1. task-grant eligibility & scoped variable-args isolation verified");
}

async function testMountRulesAndRemoteProtection(tmpDir) {
  let runTaskCalls = 0;
  const mockFactory = () => ({
    originalName: RUN_ORIG,
    projectScope: SCOPE,
    run: async () => ({ status: "passed", passed: 1, failed: 0 }),
    runTask: async () => {
      runTaskCalls++;
      return { status: "passed", passed: 1, failed: 0 };
    },
    stop: async () => {},
  });

  // Omitted / false allowTaskEdits keeps ONLY run_<24hex>
  const s7Path = path.join(tmpDir, "s7-only.json");
  await fs.writeFile(
    s7Path,
    JSON.stringify({ servers: { unit: makeRawConfig({ allowTaskEdits: false }) } }),
    "utf8"
  );
  const s7Hub = new McpHub({ configPath: s7Path, stateDir: tmpDir, allowProjectTest: true, createProjectTestServer: mockFactory });
  await s7Hub.start();
  assert.deepEqual(s7Hub.getExposedSchemas().map((s) => s.name), [RUN_TOOL]);
  assert.equal(Object.hasOwn(s7Hub.getConfiguredServersSummary()[0], "allowTaskEdits"), false);
  await s7Hub.stop();

  // Empty files[] with allowTaskEdits:true must NOT mount task_
  const emptyFilesPath = path.join(tmpDir, "empty-files.json");
  await fs.writeFile(
    emptyFilesPath,
    JSON.stringify({ servers: { unit: makeRawConfig({ files: [], allowTaskEdits: true }) } }),
    "utf8"
  );
  const emptyHub = new McpHub({
    configPath: emptyFilesPath,
    stateDir: tmpDir,
    allowProjectTest: true,
    createProjectTestServer: () => ({
      originalName: RUN_ORIG,
      projectScope: "tests/unit.test.mjs",
      run: async () => ({ status: "passed", passed: 1, failed: 0 }),
      runTask: async () => ({ status: "passed", passed: 1, failed: 0 }),
      stop: async () => {},
    }),
  });
  await emptyHub.start();
  assert.deepEqual(emptyHub.getExposedSchemas().map((s) => s.name), [RUN_TOOL]);
  assert.match(emptyHub.getConfiguredServersSummary()[0].warning, /empty/i);
  assert.equal(Object.hasOwn(emptyHub.getConfiguredServersSummary()[0], "allowTaskEdits"), false);
  await emptyHub.stop();

  // Non-boolean allowTaskEdits fails mount
  const badBoolPath = path.join(tmpDir, "bad-bool.json");
  await fs.writeFile(
    badBoolPath,
    JSON.stringify({ servers: { unit: makeRawConfig({ allowTaskEdits: "true" }) } }),
    "utf8"
  );
  const badBoolHub = new McpHub({ configPath: badBoolPath, stateDir: tmpDir, allowProjectTest: true, createProjectTestServer: mockFactory });
  await badBoolHub.start();
  assert.equal(badBoolHub.getExposedSchemas().length, 0);
  assert.equal(badBoolHub.getConfiguredServersSummary()[0].status, "error");
  assert.equal(Object.hasOwn(badBoolHub.getConfiguredServersSummary()[0], "allowTaskEdits"), false);
  await badBoolHub.stop();

  // Missing inst.runTask with allowTaskEdits:true & non-empty files fails closed
  const s11Path = path.join(tmpDir, "s11-servers.json");
  await fs.writeFile(s11Path, JSON.stringify({ servers: { unit: makeRawConfig() } }), "utf8");
  const noRunTaskHub = new McpHub({
    configPath: s11Path,
    stateDir: tmpDir,
    allowProjectTest: true,
    createProjectTestServer: () => ({
      originalName: RUN_ORIG,
      projectScope: SCOPE,
      run: async () => ({ status: "passed", passed: 1, failed: 0 }),
      stop: async () => {},
    }),
  });
  await noRunTaskHub.start();
  assert.equal(noRunTaskHub.getExposedSchemas().length, 0);
  assert.equal(noRunTaskHub.getConfiguredServersSummary()[0].status, "error");
  assert.equal(Object.hasOwn(noRunTaskHub.getConfiguredServersSummary()[0], "allowTaskEdits"), false);
  await noRunTaskHub.stop();

  // allowTaskEdits:true + allowTaskGrant:false mounts BOTH run_ and task_ with NO taskGrantKey
  const ngPath = path.join(tmpDir, "s11-no-grant.json");
  await fs.writeFile(
    ngPath,
    JSON.stringify({ servers: { unit: makeRawConfig({ allowTaskGrant: false, allowTaskEdits: true }) } }),
    "utf8"
  );
  const ngHub = new McpHub({ configPath: ngPath, stateDir: tmpDir, allowProjectTest: true, createProjectTestServer: mockFactory });
  await ngHub.start();
  assert.deepEqual(ngHub.getExposedSchemas().map((s) => s.name), [RUN_TOOL, TASK_TOOL]);
  assert.equal(ngHub.getConfiguredServersSummary()[0].allowTaskEdits, true);
  assert.equal(ngHub.getToolPolicies()[RUN_TOOL].taskGrantKey, undefined);
  assert.equal(ngHub.getToolPolicies()[TASK_TOOL].taskGrantKey, undefined);
  await ngHub.stop();

  // Full mount exposes distinct taskGrantKeys, exact schema, and NO local preflight/windowsSyntax/path/hash leakage
  const hub = new McpHub({ configPath: s11Path, stateDir: tmpDir, allowProjectTest: true, createProjectTestServer: mockFactory });
  await hub.start();
  try {
    const schemas = hub.getExposedSchemas();
    assert.deepEqual(schemas.map((s) => s.name), [RUN_TOOL, TASK_TOOL]);
    assert.deepEqual(schemas[1].inputSchema, PROJECT_TASK_INPUT_SCHEMA);
    const policies = hub.getToolPolicies();
    assert.equal(policies[TASK_TOOL].engine, "project_test");
    assert.equal(policies[TASK_TOOL].originalName, TASK_ORIG);
    assert.equal(policies[TASK_TOOL].projectScope, SCOPE);
    assert.equal(policies[TASK_TOOL].mandatoryApproval, true);
    assert.equal(policies[TASK_TOOL].noBatch, true);
    assert.equal(policies[TASK_TOOL].approvalPolicy, "always");
    assert.notEqual(policies[RUN_TOOL].taskGrantKey, policies[TASK_TOOL].taskGrantKey);

    const configuredSummary = hub.getConfiguredServersSummary();
    assert.equal(configuredSummary[0].allowTaskEdits, true);
    for (const secretKey of [
      "taskGrantKey",
      "helperPath",
      "sha256",
      "root",
      "entrySha256",
      "files",
      "preflightEdits",
      "windowsSyntaxCheck",
    ]) {
      assert.equal(Object.hasOwn(configuredSummary[0], secretKey), false, `configuredServers leaked '${secretKey}'`);
    }
    const leakCheck = JSON.stringify([policies, configuredSummary, schemas]);
    for (const forbidden of ["preflightEdits", "windowsSyntaxCheck", "GmhProjectTest.exe", "GmhSyntaxCheck.exe", "D:\\ws", "a".repeat(64)]) {
      assert.ok(!leakCheck.includes(forbidden), `Worker-facing metadata leaked '${forbidden}'`);
    }
    const summarySchemaLeak = JSON.stringify([configuredSummary, schemas]);
    assert.ok(!summarySchemaLeak.includes("taskGrantKey"), "configuredServers/schemas must never expose taskGrantKey");
    assert.ok(
      !summarySchemaLeak.includes(policies[TASK_TOOL].taskGrantKey),
      "configuredServers/schemas must never expose taskGrantKey value"
    );

    assert.equal((await hub.upsertServer("unit", { allowTaskEdits: false }, { remote: true })).status, 403);
    assert.equal((await hub.upsertServer("newpt", makeRawConfig(), { remote: true })).status, 403);
    assert.equal((await hub.reloadServer("unit", { remote: true })).status, 403);
    assert.equal((await hub.deleteServer("unit", { remote: true })).status, 403);
    assert.equal(runTaskCalls, 0);
  } finally {
    await hub.stop();
  }

  console.log("[PASS] 2. mount rules, distinct keys/schemas, no local-field leak, and remote protection verified");
}

async function testDispatchConsentLifecycleAndGuards(tmpDir) {
  const srvPath = path.join(tmpDir, "dispatch.json");
  await fs.writeFile(srvPath, JSON.stringify({ servers: { unit: makeRawConfig() } }), "utf8");

  let liveState = makeLiveState();
  let seenTaskCalls = [];
  let nextTaskFn = async () => ({ status: "passed", passed: 2, failed: 0 });
  let nextRunFn = async () => ({ status: "passed", passed: 2, failed: 0 });

  const hub = new McpHub({
    configPath: srvPath,
    stateDir: tmpDir,
    allowProjectTest: true,
    requireMandatoryApprovalProof: false, // must STILL require approvalContext + projectTaskConsent
    requireEgoApprovalProof: false,
    getLiveState: () => liveState,
    createProjectTestServer: () => ({
      originalName: RUN_ORIG,
      projectScope: SCOPE,
      run: async (ctx) => await nextRunFn(ctx),
      runTask: async (ctx) => {
        const innerLive = ctx.getLiveState();
        seenTaskCalls.push({
          args: ctx.args,
          checkpointsDir: ctx.checkpointsDir,
          innerLive,
        });
        return await nextTaskFn(ctx);
      },
      stop: async () => {},
    }),
  });
  await hub.start();
  try {
    const taskKey = hub.getToolPolicies()[TASK_TOOL].taskGrantKey;
    const expectedCheckpointsDir = path.join(tmpDir, "checkpoints");

    // 1) Old Worker missing projectTaskConsent (or non-strict truthy value) rejected for single-run & seq=0
    for (const badConsent of [undefined, false, "true", 1, {}]) {
      const rSingle = await hub.callTool(
        TASK_TOOL,
        makeTaskArgs(),
        { approvalContext: makeApproval("apr_tc_bad01", TASK_TOOL, "unit", { consent: badConsent }) }
      );
      assert.equal(rSingle.ok, false);
      assert.equal(rSingle.meta.reason, "approval_verification_failed");

      const rSeq0 = await hub.callTool(
        TASK_TOOL,
        makeTaskArgs(),
        {
          approvalContext: makeApproval("apr_tc_bad02", TASK_TOOL, "unit", { consent: badConsent }),
          taskGrantContext: { id: "apr_tc_bad02", key: taskKey, seq: 0, ttlMs: 20_000 },
          connSessionId: "s1",
          policyEpoch: 1,
        }
      );
      assert.equal(rSeq0.ok, false);
      assert.equal(hub.isTaskGrantRevoked("apr_tc_bad02"), false);
    }
    assert.equal(seenTaskCalls.length, 0);

    // 2) task_ rejects bypass, readonly, disableHostCommands, automationStopped, and invalid args
    for (const badLive of [
      makeLiveState({ mode: "bypass" }),
      makeLiveState({ mode: "readonly" }),
      makeLiveState({ disableHostCommands: true }),
      makeLiveState({ automationStopped: true }),
      makeLiveState({ policyInvalidated: true }),
    ]) {
      liveState = badLive;
      const r = await hub.callTool(
        TASK_TOOL,
        makeTaskArgs(),
        { approvalContext: makeApproval("apr_tc_mode1", TASK_TOOL, "unit", { consent: true }) }
      );
      assert.equal(r.ok, false);
      assert.equal(r.meta.reason, "policy_not_ready");
    }
    liveState = makeLiveState();
    for (const badArgs of [
      {},
      { ...makeTaskArgs(), reason: "nope" },
      makeTaskArgs({ path: "tests/unit.test.mjs" }),
      makeTaskArgs({ target: "same", replacement: "same" }),
      makeTaskArgs({ expected_sha256: "INVALID" }),
    ]) {
      const r = await hub.callTool(
        TASK_TOOL,
        badArgs,
        { approvalContext: makeApproval("apr_tc_arg01", TASK_TOOL, "unit", { consent: true }) }
      );
      assert.equal(r.ok, false);
      assert.equal(r.meta.reason, "invalid_arguments");
    }
    assert.equal(seenTaskCalls.length, 0);

    // 3) Single-run valid task_ receives clean args, local checkpointsDir, and local preflightEdits/windowsSyntaxCheck
    const singleAp = makeApproval("apr_tc_sng01", TASK_TOOL, "unit", { consent: true });
    const singleRes = await hub.callTool(TASK_TOOL, makeTaskArgs(), { approvalContext: singleAp });
    assert.equal(singleRes.ok, true);
    assert.deepEqual(JSON.parse(singleRes.text), { status: "passed", passed: 2, failed: 0 });
    assert.equal(seenTaskCalls[0].checkpointsDir, expectedCheckpointsDir);
    assert.equal(seenTaskCalls[0].innerLive.preflightEdits, "json-js");
    assert.deepEqual(seenTaskCalls[0].innerLive.windowsSyntaxCheck, makeWinSyntaxCfg());
    assert.ok(!singleRes.text.includes("preflightEdits") && !singleRes.text.includes("GmhSyntaxCheck"));
    // Replay rejected
    assert.equal((await hub.callTool(TASK_TOOL, makeTaskArgs(), { approvalContext: singleAp })).ok, false);

    // 4) Ordinary S7 run_ still works WITHOUT projectTaskConsent (including bypass single-run)
    liveState = makeLiveState({ mode: "bypass" });
    const runOk = await hub.callTool(
      RUN_TOOL,
      {},
      { approvalContext: makeApproval("apr_tc_run01", RUN_TOOL, "unit", { consent: undefined }) }
    );
    assert.equal(runOk.ok, true);
    liveState = makeLiveState({ mode: "auto" });

    // 5) 1+3 grant: seq=0 failed keeps grant active; seq=1..3 allow different valid patches within scope
    const gId = "apr_tc_g0001";
    nextTaskFn = async () => ({ status: "failed", passed: 1, failed: 1 });
    const g0 = await hub.callTool(
      TASK_TOOL,
      makeTaskArgs(),
      {
        approvalContext: makeApproval(gId, TASK_TOOL, "unit", { consent: true }),
        taskGrantContext: { id: gId, key: taskKey, seq: 0, ttlMs: 60_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(g0.ok, true);
    assert.deepEqual(JSON.parse(g0.text), { status: "failed", passed: 1, failed: 1 });
    assert.equal(g0.meta.testOutcome, "failed");

    nextTaskFn = async () => ({ status: "passed", passed: 2, failed: 0 });
    for (const [seq, targetFile, sha] of [
      [1, "src/util.mjs", SHA16_B],
      [2, "src/math.mjs", SHA16_A],
      [3, "src/util.mjs", SHA16_B],
    ]) {
      const r = await hub.callTool(
        TASK_TOOL,
        {
          files: [{ path: targetFile, expected_sha256: sha, target: `old_${seq}`, replacement: `new_${seq}` }],
        },
        {
          taskGrantContext: { id: gId, key: taskKey, seq, ttlMs: 20_000 },
          connSessionId: "s1",
          policyEpoch: 1,
        }
      );
      assert.equal(r.ok, true, `seq=${seq} failed: ${r.text}`);
    }

    // 6) Uncertain write error revokes grant immediately & prompts checkpoint inspection without leaking path/source
    const gUncId = "apr_tc_unc01";
    nextTaskFn = async () => {
      const err = new Error("SECRET_PRIVATE_SOURCE_D:\\secret\\a.mjs");
      err.code = "EUNCERTAIN";
      throw err;
    };
    const uncRes = await hub.callTool(
      TASK_TOOL,
      makeTaskArgs(),
      {
        approvalContext: makeApproval(gUncId, TASK_TOOL, "unit", { consent: true }),
        taskGrantContext: { id: gUncId, key: taskKey, seq: 0, ttlMs: 20_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(uncRes.ok, false);
    assert.match(uncRes.text, /checkpoints/i);
    assert.ok(!uncRes.text.includes("SECRET_PRIVATE_SOURCE"));
    assert.equal(uncRes.meta.checkCheckpoints, true);
    assert.equal(uncRes.meta.testOutcome, "infra_error");
    assert.equal(hub.isTaskGrantRevoked(gUncId), true);

    // 7) In-flight revoke & TTL expiry abort inst.runTask signal and revoke grant
    const gRevId = "apr_tc_rev01";
    let sawAbort = false;
    nextTaskFn = async ({ signal }) =>
      await new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => {
          sawAbort = true;
          reject(new Error("aborted"));
        }, { once: true });
      });
    const revPromise = hub.callTool(
      TASK_TOOL,
      makeTaskArgs(),
      {
        approvalContext: makeApproval(gRevId, TASK_TOOL, "unit", { consent: true }),
        taskGrantContext: { id: gRevId, key: taskKey, seq: 0, ttlMs: 20_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    await new Promise((r) => setTimeout(r, 20));
    hub.revokeTaskGrant(gRevId, "manual_revoke");
    const revRes = await revPromise;
    assert.equal(revRes.ok, false);
    assert.equal(sawAbort, true);
    assert.equal(revRes.meta.cancelled, true);

    // Short remaining TTL aborts in-flight task_ promptly and hints checkpoint check
    const gTtlId = "apr_tc_ttl01";
    let sawTtlAbort = false;
    nextTaskFn = async ({ signal }) =>
      await new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => {
          sawTtlAbort = true;
          reject(new Error("timeout"));
        }, { once: true });
      });
    const ttlRes = await hub.callTool(
      TASK_TOOL,
      makeTaskArgs(),
      {
        approvalContext: makeApproval(gTtlId, TASK_TOOL, "unit", { consent: true, ttlMs: 100 }),
        taskGrantContext: { id: gTtlId, key: taskKey, seq: 0, ttlMs: 100 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(ttlRes.ok, false);
    assert.equal(sawTtlAbort, true);
    assert.equal(ttlRes.meta.checkCheckpoints, true);
    assert.equal(hub.isTaskGrantRevoked(gTtlId), true);
  } finally {
    await hub.stop();
  }

  console.log("[PASS] 3. consent flag, live policy, 1+3 variable patches, uncertain-write hint, revoke & TTL abort verified");
}

async function testIndexCapability(tmpDir) {
  const indexSrc = await fs.readFile(path.join(ROOT, "client", "index.mjs"), "utf8");
  assert.match(indexSrc, /"project-task-v1"/, "client/index.mjs hello.caps must advertise project-task-v1");
  assert.match(indexSrc, /"project-test-v1"/, "client/index.mjs hello.caps must preserve project-test-v1");

  // Confirm allowTaskGrant:false on runClient config never leaks into hub defaults
  const wsDir = path.join(tmpDir, "ws-idx");
  const cfgDir = path.join(tmpDir, "cfg-idx");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(cfgDir, { recursive: true });
  const srvPath = path.join(cfgDir, "servers.json");
  await fs.writeFile(srvPath, JSON.stringify({ servers: {} }), "utf8");
  const cfgPath = path.join(cfgDir, "config.json");
  await fs.writeFile(cfgPath, JSON.stringify({ defaultWorkspace: wsDir, workspaces: [{ path: wsDir, enabled: true }] }), "utf8");

  const regSrv = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          deviceId: "dev_s11_idx",
          deviceSecret: "sec_s11_idx",
          name: "s11-idx",
          mcpUrl: "http://127.0.0.1:9/mcp",
          wsUrl: "ws://127.0.0.1:9/ws",
          gatewayToken: "gw_s11_idx",
        })
      );
    });
  });
  await new Promise((r) => regSrv.listen(0, "127.0.0.1", r));
  const port = regSrv.address().port;
  let handle = null;
  try {
    handle = await runClient({
      url: `http://127.0.0.1:${port}`,
      token: "tok",
      config: cfgPath,
      servers: srvPath,
      maxStartupRetries: 1,
      enableControlPipe: false,
    });
    const fallbackLive = handle.hub.getLiveState();
    assert.equal(fallbackLive.policyInvalidated, true);
    assert.equal(fallbackLive.preflightEdits, "off");
    assert.equal(fallbackLive.windowsSyntaxCheck, null);
  } finally {
    if (handle) await handle.stop().catch(() => {});
    await new Promise((r) => regSrv.close(() => r()));
  }
  console.log("[PASS] 4. client/index.mjs project-task-v1 capability & fail-closed live defaults verified");
}

async function main() {
  const tmpDir = await makeTempDir();
  try {
    await testEligibilityAndTaskGrantManager();
    await testMountRulesAndRemoteProtection(tmpDir);
    await testDispatchConsentLifecycleAndGuards(tmpDir);
    await testIndexCapability(tmpDir);
    console.log("ALL S11 PROJECT-TASK CLIENT TESTS PASSED!");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
