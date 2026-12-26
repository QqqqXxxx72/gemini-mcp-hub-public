// S7 client integration unit tests for builtin_test (project_test) in
// client/task-grant.mjs, client/mcp-hub.mjs, and client/index.mjs.
// Uses strictly synthetic mock factories and temp dirs under project/_scratch/.

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { runClient } from "../client/index.mjs";
import { McpHub, isProjectTestServerConfig } from "../client/mcp-hub.mjs";
import {
  isEligibleForProjectTestTaskGrant,
  isEligibleForTaskGrant,
} from "../client/task-grant.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch");
const VALID_ORIG_NAME = "run_0123456789abcdef01234567";
const VALID_SCOPE = "tests/unit.test.mjs\nsrc/math.mjs";

function makeValidRawConfig(overrides = {}) {
  return {
    enabled: true,
    transport: "builtin_test",
    toolPrefix: "verify__",
    helperPath: "C:\\trusted\\GmhProjectTest.exe",
    sha256: "a".repeat(64),
    root: "D:\\ws\\repo",
    entry: "tests/unit.test.mjs",
    entrySha256: "b".repeat(64),
    files: ["src/math.mjs"],
    allowTaskGrant: true,
    ...overrides,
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
    ...overrides,
  };
}

function makeApproval(id, toolName, serverId, { engine = "project_test", ttlMs = 30_000 } = {}) {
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
  };
}

async function makeTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, prefix));
}

async function testEligibilityIsolation() {
  const baseExternal = {
    inLocalTaskGrantTools: true,
    engine: "external",
    transport: "http",
    approvalPolicy: "auto",
    mandatoryApproval: false,
    noBatch: false,
    redactArgs: false,
    readOnlyHint: true,
  };
  assert.equal(isEligibleForTaskGrant(baseExternal), true);
  assert.equal(isEligibleForProjectTestTaskGrant(baseExternal), false);

  const validProjectTest = {
    allowTaskGrant: true,
    engine: "project_test",
    transport: "builtin_test",
    approvalPolicy: "always",
    mandatoryApproval: true,
    noBatch: true,
    redactArgs: false,
    readOnlyHint: false,
    originalName: VALID_ORIG_NAME,
    projectScope: VALID_SCOPE,
  };
  assert.equal(isEligibleForTaskGrant(validProjectTest), false);
  assert.equal(isEligibleForProjectTestTaskGrant(validProjectTest), true);

  // Other mandatoryApproval tools must NEVER qualify for either predicate
  for (const forbidden of [
    { ...baseExternal, engine: "ego", mandatoryApproval: true, noBatch: true, approvalPolicy: "always" },
    { ...baseExternal, approvalPolicy: "always", mandatoryApproval: true, noBatch: true },
    { ...baseExternal, mandatoryApproval: true, noBatch: true },
    { ...baseExternal, originalName: "browser_evaluate", mandatoryApproval: true, noBatch: true },
    { ...baseExternal, originalName: "browser_run_code_unsafe", mandatoryApproval: true, noBatch: true },
    { ...validProjectTest, allowTaskGrant: false },
    { ...validProjectTest, readOnlyHint: true },
    { ...validProjectTest, approvalPolicy: "auto" },
    { ...validProjectTest, noBatch: false },
    { ...validProjectTest, originalName: "run_bad" },
    { ...validProjectTest, projectScope: "tests/unit.test.mjs\r\nsrc/a.mjs" },
    { ...validProjectTest, projectScope: Array.from({ length: 18 }, (_, i) => `f${i}.mjs`).join("\n") },
  ]) {
    assert.equal(isEligibleForTaskGrant(forbidden), false, `generic grant leaked for ${JSON.stringify(forbidden)}`);
    assert.equal(
      isEligibleForProjectTestTaskGrant(forbidden),
      false,
      `project_test grant leaked for ${JSON.stringify(forbidden)}`
    );
  }
  assert.equal(isProjectTestServerConfig(makeValidRawConfig()), true);
  assert.equal(isProjectTestServerConfig({ engine: "project_test" }), true);
  assert.equal(isProjectTestServerConfig({ transport: "stdio", command: "node" }), false);
  console.log("[PASS] 1. task-grant eligibility isolation (no other mandatory tool gets grant)");
}

async function testMountGuardsAndRemoteReadOnly(tmpDir) {
  const srvPath = path.join(tmpDir, "servers.json");
  await fs.writeFile(srvPath, JSON.stringify({ servers: { unit: makeValidRawConfig() } }), "utf-8");

  let stopped = 0;
  const mockFactory = () => ({
    originalName: VALID_ORIG_NAME,
    projectScope: VALID_SCOPE,
    run: async () => ({ status: "passed", passed: 1, failed: 0 }),
    stop: async () => {
      stopped++;
    },
  });

  // Auto-discovery mode (allowProjectTest:false) must refuse mounting
  const autoHub = new McpHub({
    configPath: srvPath,
    stateDir: tmpDir,
    allowProjectTest: false,
    createProjectTestServer: mockFactory,
  });
  await autoHub.start();
  assert.equal(autoHub.getExposedSchemas().length, 0);
  assert.equal(autoHub.getConfiguredServersSummary()[0].status, "error");
  await autoHub.stop();

  // disableHostCommands:true must refuse mounting
  const disabledHostHub = new McpHub({
    configPath: srvPath,
    stateDir: tmpDir,
    allowProjectTest: true,
    disableHostCommands: true,
    createProjectTestServer: mockFactory,
  });
  await disabledHostHub.start();
  assert.equal(disabledHostHub.getExposedSchemas().length, 0);
  assert.equal(disabledHostHub.getConfiguredServersSummary()[0].status, "error");
  await disabledHostHub.stop();

  // Extra or missing config keys must fail mount cleanly
  const badSrvPath = path.join(tmpDir, "bad-servers.json");
  await fs.writeFile(
    badSrvPath,
    JSON.stringify({ servers: { unit: makeValidRawConfig({ extraField: 1 }) } }),
    "utf-8"
  );
  const badHub = new McpHub({
    configPath: badSrvPath,
    stateDir: tmpDir,
    allowProjectTest: true,
    createProjectTestServer: mockFactory,
  });
  await badHub.start();
  assert.equal(badHub.getExposedSchemas().length, 0);
  assert.equal(badHub.getConfiguredServersSummary()[0].status, "error");
  await badHub.stop();

  // Valid mount with allowTaskGrant:false omits taskGrantKey
  const noGrantSrvPath = path.join(tmpDir, "no-grant-servers.json");
  await fs.writeFile(
    noGrantSrvPath,
    JSON.stringify({ servers: { unit: makeValidRawConfig({ allowTaskGrant: false }) } }),
    "utf-8"
  );
  const noGrantHub = new McpHub({
    configPath: noGrantSrvPath,
    stateDir: tmpDir,
    allowProjectTest: true,
    createProjectTestServer: mockFactory,
  });
  await noGrantHub.start();
  const ngToolName = `verify__${VALID_ORIG_NAME}`;
  const ngPol = noGrantHub.getToolPolicies()[ngToolName];
  assert.equal(ngPol.engine, "project_test");
  assert.equal(ngPol.mandatoryApproval, true);
  assert.equal(ngPol.noBatch, true);
  assert.equal(ngPol.approvalPolicy, "always");
  assert.equal(ngPol.projectScope, VALID_SCOPE);
  assert.equal(ngPol.taskGrantKey, undefined);
  await noGrantHub.stop();

  // Valid mount with allowTaskGrant:true exposes safe summary only, blocks all remote mutations
  const hub = new McpHub({
    configPath: srvPath,
    stateDir: tmpDir,
    allowProjectTest: true,
    requireMandatoryApprovalProof: false, // must STILL enforce proof for project_test!
    requireEgoApprovalProof: false,
    createProjectTestServer: mockFactory,
  });
  await hub.start();
  try {
    const exposed = hub.getExposedSchemas();
    assert.equal(exposed.length, 1);
    const toolName = `verify__${VALID_ORIG_NAME}`;
    assert.equal(exposed[0].name, toolName);
    assert.deepEqual(exposed[0].inputSchema, {
      type: "object",
      properties: {},
      additionalProperties: false,
    });
    assert.equal(exposed[0].annotations.readOnlyHint, false);

    const pol = hub.getToolPolicies()[toolName];
    assert.equal(pol.engine, "project_test");
    assert.equal(pol.projectScope, VALID_SCOPE);
    assert.match(pol.taskGrantKey, /^[0-9a-f]{32}$/);
    const polStr = JSON.stringify(pol);
    assert.ok(!polStr.includes("GmhProjectTest.exe") && !polStr.includes("a".repeat(64)) && !polStr.includes("D:\\ws"));

    const summary = hub.getConfiguredServersSummary()[0];
    assert.equal(summary.transport, "builtin_test");
    assert.equal(summary.builtinEngine, "project_test");
    assert.equal(summary.readOnlyConfig, true);
    assert.equal(summary.approvalPolicy, "always");
    assert.equal(summary.command, "");
    assert.equal(summary.url, "");
    const sumStr = JSON.stringify(summary);
    assert.ok(!sumStr.includes("GmhProjectTest.exe") && !sumStr.includes("a".repeat(64)) && !sumStr.includes("D:\\ws"));

    // All remote mutations, create, delete, and single-server reload must return 403
    assert.equal((await hub.upsertServer("sneaky", makeValidRawConfig(), { remote: true })).status, 403);
    assert.equal((await hub.upsertServer("sneaky2", { engine: "project_test", url: "https://x.invalid" }, { remote: true })).status, 403);
    assert.equal((await hub.upsertServer("unit", { enabled: false }, { remote: true })).status, 403);
    assert.equal((await hub.upsertServer("unit", { toolPrefix: "x__" }, { remote: true })).status, 403);
    assert.equal((await hub.upsertServer("unit", { approvalPolicy: "auto" }, { remote: true })).status, 403);
    assert.equal((await hub.deleteServer("unit", { remote: true })).status, 403);
    assert.equal((await hub.reloadServer("unit", { remote: true })).status, 403);
  } finally {
    await hub.stop();
  }
  assert.ok(stopped >= 2, "stop() must clean up project_test instance");
  console.log("[PASS] 2. mount guards, safe summary/policy, and remote read-only protection verified");
}

async function testApprovalDualProofAndLifecycle(tmpDir) {
  const srvPath = path.join(tmpDir, "run-servers.json");
  await fs.writeFile(srvPath, JSON.stringify({ servers: { unit: makeValidRawConfig() } }), "utf-8");

  let nextRun = async () => ({ status: "passed", passed: 2, failed: 0 });
  let runCalls = 0;
  let liveState = makeLiveState();
  const toolName = `verify__${VALID_ORIG_NAME}`;

  const hub = new McpHub({
    configPath: srvPath,
    stateDir: tmpDir,
    allowProjectTest: true,
    requireMandatoryApprovalProof: false, // non-production flag must NOT bypass project_test!
    requireEgoApprovalProof: false,
    getLiveState: () => liveState,
    createProjectTestServer: () => ({
      originalName: VALID_ORIG_NAME,
      projectScope: VALID_SCOPE,
      run: async (ctx) => {
        runCalls++;
        return await nextRun(ctx);
      },
      stop: async () => {},
    }),
  });
  await hub.start();
  try {
    const grantKey = hub.getToolPolicies()[toolName].taskGrantKey;

    // Non-production options must still reject missing approvalContext in both auto & bypass
    assert.equal((await hub.callTool(toolName, {}, {})).ok, false);
    liveState = makeLiveState({ mode: "bypass" });
    assert.equal((await hub.callTool(toolName, {}, {})).ok, false);
    assert.equal(runCalls, 0);

    // Extra arguments including reason must be rejected
    liveState = makeLiveState({ mode: "auto" });
    assert.equal(
      (await hub.callTool(toolName, { reason: "nope" }, { approvalContext: makeApproval("apr_pt_0001", toolName, "unit") })).ok,
      false
    );
    assert.equal(runCalls, 0);

    // Valid single approval in bypass works once and blocks replay
    liveState = makeLiveState({ mode: "bypass" });
    const singleAp = makeApproval("apr_pt_single1", toolName, "unit");
    const singleOk = await hub.callTool(toolName, {}, { approvalContext: singleAp });
    assert.equal(singleOk.ok, true);
    assert.deepEqual(JSON.parse(singleOk.text), { status: "passed", passed: 2, failed: 0 });
    assert.equal(singleOk.meta.executedInSandbox, true);
    assert.equal(singleOk.meta.testOutcome, "passed");
    assert.equal((await hub.callTool(toolName, {}, { approvalContext: singleAp })).ok, false);
    assert.equal(runCalls, 1);

    // Establish active 1+3 grant where seq=0 test result is FAILED (must stay active for re-run!)
    liveState = makeLiveState({ mode: "auto" });
    nextRun = async () => ({ status: "failed", passed: 1, failed: 1 });
    const g1Id = "apr_pt_grant1";
    const g1Init = await hub.callTool(
      toolName,
      {},
      {
        approvalContext: makeApproval(g1Id, toolName, "unit"),
        taskGrantContext: { id: g1Id, key: grantKey, seq: 0, ttlMs: 60_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(g1Init.ok, true);
    assert.deepEqual(JSON.parse(g1Init.text), { status: "failed", passed: 1, failed: 1 });
    assert.equal(g1Init.meta.executedInSandbox, true);
    assert.equal(g1Init.meta.testOutcome, "failed");

    // Failed seq=0 for a NEW grant (bad approvalContext or mismatched id) MUST NOT clobber active g1Id!
    const badG2Id = "apr_pt_badg2x";
    const badNoProof = await hub.callTool(
      toolName,
      {},
      {
        taskGrantContext: { id: badG2Id, key: grantKey, seq: 0, ttlMs: 60_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(badNoProof.ok, false);
    assert.equal(hub.isTaskGrantRevoked(badG2Id), false, "bad approval envelope must not tombstone grant id");

    const mismatchId = await hub.callTool(
      toolName,
      {},
      {
        approvalContext: makeApproval("apr_pt_other1", toolName, "unit"),
        taskGrantContext: { id: badG2Id, key: grantKey, seq: 0, ttlMs: 60_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(mismatchId.ok, false);
    assert.equal(hub.isTaskGrantRevoked(g1Id), false, "mismatched new seq=0 must not clobber existing active grant");

    // Repeat seq=1..3 succeed without approvalContext (and seq=1 rejects stray approvalContext)
    const strayProof = await hub.callTool(
      toolName,
      {},
      {
        approvalContext: makeApproval("apr_pt_stray1", toolName, "unit"),
        taskGrantContext: { id: g1Id, key: grantKey, seq: 1, ttlMs: 60_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(strayProof.ok, false);

    // Repeat in bypass mode fails
    liveState = makeLiveState({ mode: "bypass" });
    assert.equal(
      (
        await hub.callTool(
          toolName,
          {},
          {
            taskGrantContext: { id: g1Id, key: grantKey, seq: 1, ttlMs: 60_000 },
            connSessionId: "s1",
            policyEpoch: 1,
          }
        )
      ).ok,
      false
    );

    liveState = makeLiveState({ mode: "auto" });
    // seq=0 clamped initialTtlMs to approvalContext remaining TTL (~30s), so ttlMs=60s must be rejected!
    assert.equal(
      (
        await hub.callTool(
          toolName,
          {},
          {
            taskGrantContext: { id: g1Id, key: grantKey, seq: 1, ttlMs: 60_000 },
            connSessionId: "s1",
            policyEpoch: 1,
          }
        )
      ).ok,
      false,
      "seq=1 must not extend TTL beyond clamped seq=0 approval TTL"
    );
    nextRun = async () => ({ status: "passed", passed: 2, failed: 0 });
    for (const seq of [1, 2, 3]) {
      const r = await hub.callTool(
        toolName,
        {},
        {
          taskGrantContext: { id: g1Id, key: grantKey, seq, ttlMs: 20_000 },
          connSessionId: "s1",
          policyEpoch: 1,
        }
      );
      assert.equal(r.ok, true, `seq=${seq} failed: ${r.text}`);
    }
    // seq=4 rejected
    assert.equal(
      (
        await hub.callTool(
          toolName,
          {},
          {
            taskGrantContext: { id: g1Id, key: grantKey, seq: 4, ttlMs: 20_000 },
            connSessionId: "s1",
            policyEpoch: 1,
          }
        )
      ).ok,
      false
    );

    // Infrastructure error on seq=0 revokes immediately and never leaks raw path/message
    const gInfId = "apr_pt_infra1";
    nextRun = async () => {
      throw new Error("SECRET_HOST_PATH_D:\\private\\leak.js");
    };
    const infRes = await hub.callTool(
      toolName,
      {},
      {
        approvalContext: makeApproval(gInfId, toolName, "unit"),
        taskGrantContext: { id: gInfId, key: grantKey, seq: 0, ttlMs: 60_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(infRes.ok, false);
    assert.ok(!infRes.text.includes("SECRET_HOST_PATH"), infRes.text);
    assert.equal(infRes.meta.executedInSandbox, false);
    assert.equal(infRes.meta.testOutcome, "infra_error");
    assert.equal(hub.isTaskGrantRevoked(gInfId), true);

    // Malformed result payload on seq=1 revokes active grant
    const gMalId = "apr_pt_mal001";
    nextRun = async () => ({ status: "passed", passed: 1, failed: 0 });
    assert.equal(
      (
        await hub.callTool(
          toolName,
          {},
          {
            approvalContext: makeApproval(gMalId, toolName, "unit"),
            taskGrantContext: { id: gMalId, key: grantKey, seq: 0, ttlMs: 60_000 },
            connSessionId: "s1",
            policyEpoch: 1,
          }
        )
      ).ok,
      true
    );
    nextRun = async () => ({ status: "passed", passed: 0, failed: 0 });
    const malRes = await hub.callTool(
      toolName,
      {},
      {
        taskGrantContext: { id: gMalId, key: grantKey, seq: 1, ttlMs: 20_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(malRes.ok, false);
    assert.equal(hub.isTaskGrantRevoked(gMalId), true);

    // readonly / disableHostCommands / automationStopped / mid-run policy flip block and revoke
    const gPolId = "apr_pt_pol001";
    nextRun = async () => ({ status: "passed", passed: 1, failed: 0 });
    assert.equal(
      (
        await hub.callTool(
          toolName,
          {},
          {
            approvalContext: makeApproval(gPolId, toolName, "unit"),
            taskGrantContext: { id: gPolId, key: grantKey, seq: 0, ttlMs: 60_000 },
            connSessionId: "s1",
            policyEpoch: 1,
          }
        )
      ).ok,
      true
    );
    liveState = makeLiveState({ mode: "readonly" });
    assert.equal((await hub.callTool(toolName, {}, { approvalContext: makeApproval("apr_pt_ro1", toolName, "unit") })).ok, false);
    liveState = makeLiveState({ disableHostCommands: true });
    assert.equal((await hub.callTool(toolName, {}, { approvalContext: makeApproval("apr_pt_dh1", toolName, "unit") })).ok, false);
    liveState = makeLiveState({ automationStopped: true });
    assert.equal((await hub.callTool(toolName, {}, { approvalContext: makeApproval("apr_pt_st1", toolName, "unit") })).ok, false);
    liveState = makeLiveState({ mode: "auto" });
    nextRun = async () => {
      liveState = makeLiveState({ mode: "readonly" });
      return { status: "passed", passed: 1, failed: 0 };
    };
    const flipRes = await hub.callTool(
      toolName,
      {},
      {
        taskGrantContext: { id: gPolId, key: grantKey, seq: 1, ttlMs: 20_000 },
        connSessionId: "s1",
        policyEpoch: 1,
      }
    );
    assert.equal(flipRes.ok, false);
    assert.equal(hub.isTaskGrantRevoked(gPolId), true);
  } finally {
    await hub.stop();
  }
  console.log("[PASS] 3. dual proof ordering, test_failed vs infra_error, non-prod enforcement, and live-state checks verified");
}

async function testRunClientTrustBoundaries(tmpDir) {
  const wsEnabled = path.join(tmpDir, "ws-enabled");
  const wsDisabled = path.join(tmpDir, "ws-disabled");
  const trustedDir = path.join(tmpDir, "trusted");
  await fs.mkdir(wsEnabled, { recursive: true });
  await fs.mkdir(wsDisabled, { recursive: true });
  await fs.mkdir(trustedDir, { recursive: true });

  const srvJson = JSON.stringify({ servers: { unit: makeValidRawConfig({ root: wsEnabled }) } });
  const workspaces = [
    { path: wsEnabled, enabled: true, readOnly: false },
    { path: wsDisabled, enabled: false, readOnly: true },
  ];

  // 1) Auto-discovered servers.json in stateDir containing builtin_test must be rejected
  const autoStateCfg = path.join(trustedDir, "auto-cfg.json");
  await fs.writeFile(autoStateCfg, JSON.stringify({ defaultWorkspace: wsEnabled, workspaces }), "utf-8");
  await fs.writeFile(path.join(trustedDir, "servers.json"), srvJson, "utf-8");
  await assert.rejects(
    () =>
      runClient({
        subcommand: "init",
        url: "http://127.0.0.1:9",
        token: "tok",
        config: autoStateCfg,
        maxStartupRetries: 1,
        enableControlPipe: false,
      }),
    /--servers|自动发现/
  );

  // 2) Explicit --servers inside enabled workspace must be rejected
  const srvInEnabled = path.join(wsEnabled, "servers.json");
  await fs.writeFile(srvInEnabled, srvJson, "utf-8");
  const trustedCfg = path.join(trustedDir, "ok-cfg.json");
  await fs.writeFile(trustedCfg, JSON.stringify({ defaultWorkspace: wsEnabled, workspaces }), "utf-8");
  await assert.rejects(
    () =>
      runClient({
        subcommand: "init",
        url: "http://127.0.0.1:9",
        token: "tok",
        config: trustedCfg,
        servers: srvInEnabled,
        maxStartupRetries: 1,
        enableControlPipe: false,
      }),
    /工作区/
  );

  // 3) Explicit --servers inside disabled workspace must be rejected
  const srvInDisabled = path.join(wsDisabled, "servers.json");
  await fs.writeFile(srvInDisabled, srvJson, "utf-8");
  await assert.rejects(
    () =>
      runClient({
        subcommand: "init",
        url: "http://127.0.0.1:9",
        token: "tok",
        config: trustedCfg,
        servers: srvInDisabled,
        maxStartupRetries: 1,
        enableControlPipe: false,
      }),
    /工作区/
  );

  // 4) config.json inside enabled or disabled workspace when explicit --servers has builtin_test must be rejected
  const trustedSrv = path.join(trustedDir, "explicit-servers.json");
  await fs.writeFile(trustedSrv, srvJson, "utf-8");
  const cfgInEnabled = path.join(wsEnabled, "cfg.json");
  await fs.writeFile(cfgInEnabled, JSON.stringify({ defaultWorkspace: wsEnabled, workspaces }), "utf-8");
  await assert.rejects(
    () =>
      runClient({
        subcommand: "init",
        url: "http://127.0.0.1:9",
        token: "tok",
        config: cfgInEnabled,
        servers: trustedSrv,
        maxStartupRetries: 1,
        enableControlPipe: false,
      }),
    /工作区/
  );
  const cfgInDisabled = path.join(wsDisabled, "cfg.json");
  await fs.writeFile(cfgInDisabled, JSON.stringify({ defaultWorkspace: wsEnabled, workspaces }), "utf-8");
  await assert.rejects(
    () =>
      runClient({
        subcommand: "init",
        url: "http://127.0.0.1:9",
        token: "tok",
        config: cfgInDisabled,
        servers: trustedSrv,
        maxStartupRetries: 1,
        enableControlPipe: false,
      }),
    /工作区/
  );

  // 5) Initial file WITHOUT project_test must NOT authorize later project_test via global remote reload
  const noTestSrv = path.join(trustedDir, "initially-empty-servers.json");
  await fs.writeFile(noTestSrv, JSON.stringify({ servers: {} }), "utf-8");
  const http = await import("node:http");
  const mockReg = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          deviceId: "dev_pt_re",
          deviceSecret: "sec_pt_re",
          name: "pt-re",
          mcpUrl: "http://127.0.0.1:9/mcp",
          wsUrl: "ws://127.0.0.1:9/ws",
          gatewayToken: "gw_pt_re",
        })
      );
    });
  });
  await new Promise((r) => mockReg.listen(0, "127.0.0.1", r));
  const regPort = mockReg.address().port;
  let clientHandle = null;
  try {
    clientHandle = await runClient({
      url: `http://127.0.0.1:${regPort}`,
      token: "tok",
      config: cfgInEnabled, // inside workspace — allowed ONLY because initial servers.json has NO builtin_test!
      servers: noTestSrv,
      maxStartupRetries: 1,
      enableControlPipe: false,
    });
    assert.equal(clientHandle.hub.allowProjectTest, false, "allowProjectTest must stay false when initial config had no project_test");
    await fs.writeFile(noTestSrv, srvJson, "utf-8");
    const reloadAdded = await clientHandle.hub.reloadServer("", { remote: true });
    assert.equal(reloadAdded.ok, true);
    assert.equal(clientHandle.hub.getExposedSchemas().length, 0, "global remote reload must not mount newly added project_test");
    assert.equal(clientHandle.hub.getConfiguredServersSummary()[0].status, "error");
  } finally {
    if (clientHandle) await clientHandle.stop().catch(() => {});
    await new Promise((r) => mockReg.close(() => r()));
  }

  // 6) Initially authorized project_test hub still refuses a newly added second builtin_test server on global remote reload
  const authReloadSrv = path.join(trustedDir, "auth-reload-servers.json");
  await fs.writeFile(authReloadSrv, srvJson, "utf-8");
  let verifiedCalls = 0;
  let failVerify = false;
  const authHub = new McpHub({
    configPath: authReloadSrv,
    stateDir: trustedDir,
    allowProjectTest: true,
    verifyProjectTestPaths: async () => {
      verifiedCalls++;
      if (failVerify) throw new Error("config moved into workspace");
    },
    createProjectTestServer: (id) => ({
      originalName: id === "unit" ? VALID_ORIG_NAME : "run_fedcba9876543210fedcba98",
      projectScope: VALID_SCOPE,
      run: async () => ({ status: "passed", passed: 1, failed: 0 }),
      stop: async () => {},
    }),
  });
  await authHub.start();
  try {
    assert.equal(authHub.getExposedSchemas().length, 1);
    assert.ok(verifiedCalls >= 1);
    // Remote global reload introducing a brand-new server id 'unit2' must refuse 'unit2'
    await fs.writeFile(
      authReloadSrv,
      JSON.stringify({
        servers: {
          unit: makeValidRawConfig({ root: wsEnabled }),
          unit2: makeValidRawConfig({ root: wsEnabled, toolPrefix: "verify2__" }),
        },
      }),
      "utf-8"
    );
    await authHub.reloadServer("", { remote: true });
    const summaryMap = Object.fromEntries(authHub.getConfiguredServersSummary().map((s) => [s.serverId, s]));
    assert.equal(summaryMap.unit.status, "running");
    assert.equal(summaryMap.unit2.status, "error");
    assert.equal(authHub.getExposedSchemas().length, 1);

    // If re-verification of config paths fails during reload, existing unit must also refuse to mount
    failVerify = true;
    await authHub.reloadServer("", { remote: true });
    const summaryFail = Object.fromEntries(authHub.getConfiguredServersSummary().map((s) => [s.serverId, s]));
    assert.equal(summaryFail.unit.status, "error");
    assert.equal(authHub.getExposedSchemas().length, 0);
  } finally {
    await authHub.stop();
  }

  // 7) Auto-discovery default path with initially empty servers.json refuses later project_test on global remote reload
  const autoEmptyDir = path.join(tmpDir, "auto-empty");
  await fs.mkdir(autoEmptyDir, { recursive: true });
  const autoEmptySrv = path.join(autoEmptyDir, "servers.json");
  await fs.writeFile(autoEmptySrv, JSON.stringify({ servers: {} }), "utf-8");
  const autoEmptyHub = new McpHub({
    configPath: autoEmptySrv,
    stateDir: autoEmptyDir,
    allowProjectTest: false,
    createProjectTestServer: () => ({
      originalName: VALID_ORIG_NAME,
      projectScope: VALID_SCOPE,
      run: async () => ({ status: "passed", passed: 1, failed: 0 }),
      stop: async () => {},
    }),
  });
  await autoEmptyHub.start();
  try {
    await fs.writeFile(autoEmptySrv, srvJson, "utf-8");
    await autoEmptyHub.reloadServer("", { remote: true });
    assert.equal(autoEmptyHub.getExposedSchemas().length, 0);
    assert.equal(autoEmptyHub.getConfiguredServersSummary()[0].status, "error");
  } finally {
    await autoEmptyHub.stop();
  }

  console.log("[PASS] 4. runClient trust boundaries, no post-startup escalation via reload, and auto-discovery blocks verified");
}

async function main() {
  const tmpDir = await makeTempDir("s7-client-test-");
  try {
    await testEligibilityIsolation();
    await testMountGuardsAndRemoteReadOnly(tmpDir);
    await testApprovalDualProofAndLifecycle(tmpDir);
    await testRunClientTrustBoundaries(tmpDir);
    console.log("ALL S7 PROJECT-TEST CLIENT TESTS PASSED!");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
