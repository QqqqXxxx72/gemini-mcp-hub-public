// S7 Worker & Console tests for builtin project_test engine and restricted 1+3 task grant.
// Runs directly via: node test/project-test-worker.test.mjs (offline mock DO SQLite + mock WS + VM DOM).

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import vm from "node:vm";
import { createSessionCookie, randomToken, sha256Base64Url } from "../worker/crypto.mjs";
import { verifyApprovalContextEnvelope } from "../client/local-authority.mjs";
import { TaskGrantManager } from "../client/task-grant.mjs";
import { requiresMandatoryApproval } from "../shared/operation-policy.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const KEY_PT = "11223344556677889900aabbccddeeff";
const KEY_EXT = "fedcba9876543210fedcba9876543210";
const ORIG_PT = "run_0123456789abcdef01234567";
const TOOL_PT = `verify__${ORIG_PT}`;
const VALID_SCOPE = "tests/unit.test.mjs\nsrc/math.mjs\nsrc/helper.mjs";
const VALID_SCOPE_UPDATED = "tests/unit.test.mjs\nsrc/math.mjs\nsrc/other.mjs";
const PASSED_JSON = JSON.stringify({ status: "passed", passed: 2, failed: 0 });
const FAILED_JSON = JSON.stringify({ status: "failed", passed: 1, failed: 1 });

function makeProjectTestFixtures({
  allowTaskGrant = true,
  projectScope = VALID_SCOPE,
  originalName = ORIG_PT,
  toolName = TOOL_PT,
  readOnlyHint = false,
  approvalPolicy = "always",
  mandatoryApproval = true,
  noBatch = true,
  transport = "builtin_test",
  builtinEngine = "project_test",
  readOnlyConfig = true,
  extraTools = [],
  extraPolicies = {},
  extraServers = [],
} = {}) {
  const tools = [
    {
      name: toolName,
      description: "Fixed sandbox unit tests",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      annotations: { readOnlyHint },
    },
    {
      name: "docs__search",
      description: "Read-only docs search",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: true },
    },
    {
      name: "ego__snapshot",
      description: "Mandatory ego",
      inputSchema: { type: "object", properties: {} },
      annotations: { readOnlyHint: true },
    },
    {
      name: "pw__browser_evaluate",
      description: "Mandatory playwright eval",
      inputSchema: { type: "object", properties: {} },
      annotations: { readOnlyHint: true },
    },
    {
      name: "ext__always_tool",
      description: "Always approval external tool",
      inputSchema: { type: "object", properties: {} },
      annotations: { readOnlyHint: true },
    },
    ...extraTools,
  ];
  const policies = {
    [toolName]: {
      requireApproval: true,
      mandatoryApproval,
      approvalPolicy,
      engine: "project_test",
      originalName,
      redactArgs: false,
      noBatch,
      timeoutSec: 30,
      serverId: "unit",
      projectScope,
      ...(allowTaskGrant ? { taskGrantKey: KEY_PT } : {}),
    },
    docs__search: {
      requireApproval: true,
      mandatoryApproval: false,
      approvalPolicy: "auto",
      engine: "external",
      originalName: "search",
      redactArgs: false,
      noBatch: false,
      timeoutSec: 60,
      serverId: "docs",
      taskGrantKey: KEY_EXT,
    },
    ego__snapshot: {
      requireApproval: true,
      mandatoryApproval: true,
      approvalPolicy: "always",
      engine: "ego",
      originalName: "snapshot",
      redactArgs: true,
      noBatch: true,
      timeoutSec: 60,
      serverId: "ego",
      taskGrantKey: KEY_EXT,
    },
    pw__browser_evaluate: {
      requireApproval: true,
      mandatoryApproval: true,
      approvalPolicy: "auto",
      engine: "playwright",
      originalName: "browser_evaluate",
      redactArgs: false,
      noBatch: true,
      timeoutSec: 60,
      serverId: "pw",
      taskGrantKey: KEY_EXT,
    },
    ext__always_tool: {
      requireApproval: true,
      mandatoryApproval: false,
      approvalPolicy: "always",
      engine: "external",
      originalName: "always_tool",
      redactArgs: false,
      noBatch: false,
      timeoutSec: 60,
      serverId: "docs",
      taskGrantKey: KEY_EXT,
    },
    ...extraPolicies,
  };
  const servers = [
    {
      serverId: "unit",
      enabled: true,
      transport,
      builtinEngine,
      readOnlyConfig,
      command: "should-be-stripped.exe",
      args: ["--secret-arg"],
      cwd: "D:\\secret\\root",
      url: "https://should-be-stripped.example",
      toolPrefix: "verify__",
      timeoutSec: 30,
      approvalPolicy: "always",
      envKeys: ["SECRET_ENV"],
      headerKeys: ["X-Secret"],
      status: "running",
      toolCount: 1,
    },
    {
      serverId: "docs",
      enabled: true,
      transport: "http",
      url: "https://docs.example.test/mcp",
      toolPrefix: "docs__",
      timeoutSec: 60,
      approvalPolicy: "auto",
      status: "running",
      toolCount: 2,
    },
    {
      serverId: "pw",
      enabled: true,
      transport: "stdio",
      builtinEngine: "playwright",
      toolPrefix: "pw__",
      timeoutSec: 60,
      approvalPolicy: "auto",
      status: "running",
      toolCount: 1,
    },
    {
      serverId: "ego",
      enabled: true,
      transport: "stdio",
      builtinEngine: "ego",
      readOnlyConfig: true,
      toolPrefix: "ego__",
      timeoutSec: 60,
      approvalPolicy: "always",
      status: "running",
      toolCount: 1,
    },
    ...extraServers,
  ];
  return { tools, policies, servers };
}

async function setupHub({ fixtureOpts = {}, rpcHandler = null, mode = "auto" } = {}) {
  const host = await createTestRelayHub({ mode });
  const fx = makeProjectTestFixtures(fixtureOpts);
  const gwToken = `gw_${randomToken(12)}`;
  const tokHash = await sha256Base64Url(gwToken);
  await host.hub.syncAuthMeta({ deviceId: "dev_s7", tokenEpoch: 1000, gatewayTokenHash: tokHash, deleted: false });
  host.hub._applyHelloSchemas({
    externalTools: fx.tools,
    externalPolicies: fx.policies,
    configuredServers: fx.servers,
    toolsHash: "th_s7_1",
    policiesHash: "ph_s7_1",
  });
  await host.hub.setWorkspaces([{ path: "D:\\ws\\repo", enabled: true, readOnly: false }]);
  const authFp = (await host.hub.verifyMcpRequest("dev_s7", { type: "gateway_token_or_legacy", token: gwToken }, "127.0.0.1")).authFp;
  const rpcCalls = [];
  const revokes = [];
  const clientMessages = [];
  const ws = host.attachClient({
    caps: ["delta-hello", "cancel", "automation-stop"],
    onSend(msg, _raw, sock) {
      if (!msg) return;
      clientMessages.push(msg);
      if (msg.type === "task_grant_revoke") {
        revokes.push(msg);
        return;
      }
      if (msg.type !== "tool_call") return;
      rpcCalls.push(msg);
      if (rpcHandler) {
        Promise.resolve(rpcHandler(msg, sock, host)).then(
          (res) => {
            if (!res) return;
            void host.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ...res }));
          },
          (err) => {
            void host.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: false, text: `Error: ${err.message}` }));
          }
        );
        return;
      }
      queueMicrotask(() => {
        void host.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: PASSED_JSON, meta: {} }));
      });
    },
  });
  return {
    host,
    hub: host.hub,
    fx,
    ws,
    gwToken,
    authFp,
    rpcCalls,
    revokes,
    clientMessages,
    sqlAll: (q, ...p) => host.db.prepare(q).all(...p),
  };
}

async function callMcpTool(hub, name, args = {}, { taskSessionId = "", authFp = "" } = {}) {
  const result = await hub.mcpCall(name, args, taskSessionId ? { taskSessionId, authFp } : {});
  const text = result?.content?.[0]?.text || "";
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {}
  return { result, text, parsed };
}

async function initTaskSession(hub, authFp) {
  const sid = await hub.issueTaskSession("dev_s7", authFp);
  assert.ok(sid && sid.startsWith("ts_"), "Expected task session id");
  return sid;
}

async function assertNoSecretsInHub(ctx, secrets) {
  const parts = [];
  for (const tbl of ["approvals", "commands", "jobs", "kv"]) {
    parts.push(JSON.stringify(ctx.host.db.prepare(`SELECT * FROM ${tbl}`).all()));
  }
  parts.push(JSON.stringify(await ctx.hub.getStateSnapshot()));
  const combined = parts.join("\n");
  for (const s of secrets) {
    if (!s) continue;
    assert.ok(!combined.includes(s), `Secret leaked in DO storage/snapshot/audit: ${s.slice(0, 8)}...`);
  }
}

async function runTests() {
  // 1. Policy sanitization, shared mandatory check, readOnly override, batch ban & remote mutation 403
  {
    assert.equal(requiresMandatoryApproval({ engine: "project_test", approvalPolicy: "auto", mandatoryApproval: false }), true);
    const ctx = await setupHub({
      fixtureOpts: {
        approvalPolicy: "auto",
        mandatoryApproval: false,
        noBatch: false,
        readOnlyHint: true,
        extraServers: [
          { serverId: "spoof", enabled: true, transport: "builtin_test", builtinEngine: "", toolPrefix: "sp__" },
        ],
      },
    });
    const storedPol = ctx.hub._getKv("externalPolicies")[TOOL_PT];
    assert.equal(storedPol.engine, "project_test");
    assert.equal(storedPol.approvalPolicy, "always");
    assert.equal(storedPol.mandatoryApproval, true);
    assert.equal(storedPol.noBatch, true);
    assert.equal(storedPol.redactArgs, false);
    assert.equal(storedPol.projectScope, VALID_SCOPE);
    assert.equal(Object.hasOwn(storedPol, "taskGrantKey"), false, "taskGrantKey must stay out of SQLite kv");
    assert.equal(ctx.hub._isReadOnlyTool(TOOL_PT), false, "project_test must never be treated as readOnly even with readOnlyHint:true");

    const storedExtPol = ctx.hub._getKv("externalPolicies").docs__search;
    assert.equal(Object.hasOwn(storedExtPol, "projectScope"), false);

    const servers = ctx.hub._getKv("configuredServers");
    const unitSrv = servers.find((s) => s.serverId === "unit");
    assert.equal(unitSrv.transport, "builtin_test");
    assert.equal(unitSrv.builtinEngine, "project_test");
    assert.equal(unitSrv.readOnlyConfig, true);
    assert.equal(unitSrv.approvalPolicy, "always");
    assert.equal(unitSrv.command, "");
    assert.deepEqual(unitSrv.args, []);
    assert.equal(unitSrv.cwd, "");
    assert.equal(unitSrv.url, "");
    assert.deepEqual(unitSrv.envKeys, []);
    assert.deepEqual(unitSrv.headerKeys, []);

    const spoofSrv = servers.find((s) => s.serverId === "spoof");
    assert.equal(spoofSrv.transport, "stdio", "builtin_test without builtinEngine=project_test must be clamped");

    // Cannot downgrade project_test to 'allow'
    const allowRes = await ctx.hub.setExternalToolMode(TOOL_PT, "allow");
    assert.equal(allowRes.ok, false);
    assert.equal(allowRes.status, 403);

    // Remote management blocked (upsert/delete/reload)
    assert.equal((await ctx.hub.upsertExternalServer("unit", { transport: "http", url: "https://evil.test" })).status, 403);
    assert.equal((await ctx.hub.upsertExternalServer("new_pt", { transport: "builtin_test" })).status, 403);
    assert.equal((await ctx.hub.upsertExternalServer("new_pt2", { builtinEngine: "project_test" })).status, 403);
    assert.equal((await ctx.hub.deleteExternalServer("unit")).status, 403);
    assert.equal((await ctx.hub.reloadExternalServer("unit")).status, 403);

    // Batch blocked (direct and hub_call)
    const b1 = await callMcpTool(ctx.hub, "batch_tools", { steps: [{ tool: TOOL_PT, arguments: {} }] }, { gwToken: ctx.gwToken });
    assert.equal(b1.result.isError, true);
    const b2 = await callMcpTool(ctx.hub, "batch_tools", { steps: [{ tool: "hub_call", arguments: { tool: TOOL_PT, arguments: {} } }] }, { gwToken: ctx.gwToken });
    assert.equal(b2.result.isError, true);

    // Readonly blocks project_test even when schema claims readOnlyHint:true
    await ctx.hub.setPolicy("readonly");
    const roCall = await callMcpTool(ctx.hub, TOOL_PT, {}, { gwToken: ctx.gwToken });
    assert.equal(roCall.result.isError, true);
    assert.match(roCall.text, /READ-ONLY LOCKED/);
    assert.equal(ctx.rpcCalls.length, 0);

    // Invalid projectScope values are stripped/rejected
    for (const badScope of [
      "../escape.mjs",
      "/abs/file.mjs",
      "tests/unit.test.mjs\r\nsrc/a.mjs",
      "tests/unit.test.mjs\n",
      "tests/unit.test.mjs\n\nsrc/a.mjs",
      "tests\\unit.test.mjs",
      "C:/ws/file.mjs",
      "tests/a b.mjs",
      "src/" + "a".repeat(120) + ".mjs",
      Array.from({ length: 18 }, (_, i) => `src/f${i}.mjs`).join("\n"),
    ]) {
      const sanitized = ctx.hub._sanitizeExternalPolicies({
        [TOOL_PT]: { ...ctx.fx.policies[TOOL_PT], projectScope: badScope },
      });
      assert.equal(sanitized[TOOL_PT].projectScope, "", `Expected bad scope rejected: ${JSON.stringify(badScope.slice(0, 40))}`);
    }
    console.log("[PASS] 1. policy clamping, scope validation, readonly lock, batch ban & remote 403");
  }

  // 2. Strict empty args & invalid originalName / scope fail closed
  {
    const ctx = await setupHub();
    const sid = await initTaskSession(ctx.hub, ctx.authFp);
    for (const badArgs of [
      { reason: "run unit tests" },
      { cmd: "whoami" },
      { source: "process.exit(0)" },
      { taskGrantContext: { id: "apr_fake01", key: KEY_PT, seq: 1, ttlMs: 1000 } },
    ]) {
      const r = await callMcpTool(ctx.hub, TOOL_PT, badArgs, { authFp: ctx.authFp, taskSessionId: sid });
      assert.equal(r.result.isError, true, `Expected reject for args=${JSON.stringify(badArgs)}`);
    }
    const viaHubWithReason = await callMcpTool(
      ctx.hub,
      "hub_call",
      { tool: TOOL_PT, arguments: {}, reason: "sneak" },
      { authFp: ctx.authFp, taskSessionId: sid }
    );
    assert.equal(viaHubWithReason.result.isError, true);
    assert.equal(ctx.rpcCalls.length, 0);

    const badOrigCtx = await setupHub({ fixtureOpts: { originalName: "run_nothex", toolName: "verify__run_nothex" } });
    const badOrigRes = await callMcpTool(badOrigCtx.hub, "verify__run_nothex", {}, { gwToken: badOrigCtx.gwToken });
    assert.equal(badOrigRes.result.isError, true);
    console.log("[PASS] 2. strict empty args & invalid originalName rejected fail-closed");
  }

  // 3. Grant eligibility isolation: other mandatory tools, bypass, allowTaskGrant:false, no session
  {
    const ctx = await setupHub();
    const sid = await initTaskSession(ctx.hub, ctx.authFp);

    for (const blockedTool of ["ego__snapshot", "pw__browser_evaluate", "ext__always_tool"]) {
      const blockedArgs = blockedTool === "ego__snapshot" ? { task_id: "ego_0123456789abcdef01234567" } : {};
      const r = await callMcpTool(ctx.hub, blockedTool, blockedArgs, { authFp: ctx.authFp, taskSessionId: sid });
      assert.equal(r.parsed?.status, "APPROVAL_REQUIRED");
      assert.equal(r.parsed?.external_summary?.taskGrantTag, undefined, `${blockedTool} must never receive taskGrantTag`);
      const dec = await ctx.hub.decideApproval(r.parsed.approval_id, "approve", { taskGrant: true });
      assert.equal(dec.ok, false);
      assert.equal(dec.status, 409);
    }

    // No session -> no grant tag
    const noSess = await callMcpTool(ctx.hub, TOOL_PT, {});
    assert.equal(noSess.parsed?.status, "APPROVAL_REQUIRED");
    assert.equal(noSess.parsed?.external_summary?.projectScope, VALID_SCOPE);
    assert.equal(noSess.parsed?.external_summary?.taskGrantTag, undefined);
    const noSessDec = await ctx.hub.decideApproval(noSess.parsed.approval_id, "approve", { taskGrant: true });
    assert.equal(noSessDec.status, 409);

    // Bypass mode -> still requires mandatory approval, never eligible for task grant
    await ctx.hub.setPolicy("bypass");
    const byp = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(byp.parsed?.status, "APPROVAL_REQUIRED");
    assert.equal(byp.parsed?.external_summary?.taskGrantTag, undefined);
    assert.equal((await ctx.hub.decideApproval(byp.parsed.approval_id, "approve", { taskGrant: true })).status, 409);

    // allowTaskGrant:false (no taskGrantKey) -> never eligible
    const noKeyCtx = await setupHub({ fixtureOpts: { allowTaskGrant: false } });
    const sid2 = await initTaskSession(noKeyCtx.hub, noKeyCtx.authFp);
    const noKeyRes = await callMcpTool(noKeyCtx.hub, TOOL_PT, {}, { authFp: noKeyCtx.authFp, taskSessionId: sid2 });
    assert.equal(noKeyRes.parsed?.status, "APPROVAL_REQUIRED");
    assert.equal(noKeyRes.parsed?.external_summary?.taskGrantTag, undefined);
    console.log("[PASS] 3. grant eligibility strictly isolated to auto + new session + allowTaskGrant project_test");
  }

  // 4. Full 1+3 lifecycle: dual proof on seq=0, failed test reusable, no approvalContext on seq=1..3, approval_id polling, no secrets
  {
    const seen = [];
    const outcomes = [FAILED_JSON, PASSED_JSON, FAILED_JSON, PASSED_JSON];
    const ctx = await setupHub({
      rpcHandler: async (payload) => {
        seen.push({ method: payload.type, payload: structuredClone(payload) });
        const text = outcomes[seen.length - 1] || PASSED_JSON;
        return { ok: true, text };
      },
    });
    const sid = await initTaskSession(ctx.hub, ctx.authFp);
    const first = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(first.parsed?.status, "APPROVAL_REQUIRED");
    const apId = first.parsed.approval_id;
    assert.equal(first.parsed.mandatory_approval, true);
    assert.equal(first.parsed.external_summary.projectScope, VALID_SCOPE);
    assert.match(first.parsed.external_summary.taskGrantTag, /^[A-Za-z0-9_-]{12}$/);

    // Approve with taskGrant:true -> seq=0 returns FAILED_JSON yet grant activates!
    const dec = await ctx.hub.decideApproval(apId, "approve", { taskGrant: true });
    assert.equal(dec.ok, true);
    assert.equal(seen.length, 1);
    assert.ok(seen[0].payload.approvalContext, "seq=0 must carry approvalContext");
    assert.equal(seen[0].payload.approvalContext.engine, "project_test");
    assert.equal(seen[0].payload.approvalContext.toolName, TOOL_PT);
    assert.equal(seen[0].payload.approvalContext.serverId, "unit");
    assert.deepEqual(seen[0].payload.args, {});
    assert.deepEqual(seen[0].payload.taskGrantContext, {
      id: apId,
      key: KEY_PT,
      seq: 0,
      ttlMs: seen[0].payload.taskGrantContext.ttlMs,
    });
    assert.ok(seen[0].payload.taskGrantContext.ttlMs > 0 && seen[0].payload.taskGrantContext.ttlMs <= 300_000);
    assert.equal(seen[0].payload.approvalContext.issuedTtlMs, seen[0].payload.taskGrantContext.ttlMs, "seq=0 grant approvalContext.issuedTtlMs must match grant TTL (not 10s rpc timeout)");

    // Cross-side check: feed Worker's exact seq=0..3 envelopes into client/task-grant.mjs TaskGrantManager
    const clientMgr = new TaskGrantManager();
    const clientRoute = {
      serverId: "unit",
      originalName: ORIG_PT,
      mountId: "mount_pt_1",
      engine: "project_test",
      transport: "builtin_test",
      allowTaskGrant: true,
      readOnlyHint: false,
      approvalPolicy: "always",
      mandatoryApproval: true,
      noBatch: true,
      redactArgs: false,
      projectScope: VALID_SCOPE,
      taskGrantKey: KEY_PT,
    };
    const envCheck = verifyApprovalContextEnvelope({
      approvalCtx: seen[0].payload.approvalContext,
      expectedToolName: TOOL_PT,
      expectedServerId: "unit",
      expectedEngine: "project_test",
      receivedAtMonoMs: 1000,
      nowMonoMs: 1000,
    });
    assert.equal(envCheck.ok, true, envCheck.error);
    const c0 = clientMgr.authorize({
      ctx: seen[0].payload.taskGrantContext,
      exposedName: TOOL_PT,
      route: clientRoute,
      argsJson: "{}",
      connSessionId: "conn_1",
      policyEpoch: 1,
      receivedAtMonoMs: 1000,
      nowMonoMs: 1000,
    });
    assert.equal(c0.ok, true, c0.error);
    const call0 = clientMgr.beginInFlightCall(c0.grantId, 0, "unit");
    assert.equal(call0.markSucceeded(1050), true);
    call0.release();

    const tgPub0 = (await ctx.hub.getStateSnapshot()).taskGrant;
    assert.equal(tgPub0.id, apId);
    assert.equal(tgPub0.remaining, 3);
    assert.equal(tgPub0.kind, "project_test");
    assert.equal(tgPub0.projectScope, VALID_SCOPE);

    // approval_id poll returns cached result without re-executing
    const poll = await callMcpTool(ctx.hub, TOOL_PT, { approval_id: apId }, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(poll.text, FAILED_JSON);
    assert.equal(seen.length, 1);

    // Repeats seq=1 (passed), seq=2 (failed), seq=3 (passed) via direct & hub_call, ZERO approvalContext!
    const r1 = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(r1.text, PASSED_JSON);
    assert.equal((await ctx.hub.getStateSnapshot()).taskGrant.remaining, 2);
    const r2 = await callMcpTool(ctx.hub, "hub_call", { tool: TOOL_PT, arguments: {} }, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(r2.text, FAILED_JSON);
    assert.equal((await ctx.hub.getStateSnapshot()).taskGrant.remaining, 1);
    const r3 = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(r3.text, PASSED_JSON);
    assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null);

    for (let i = 1; i <= 3; i++) {
      assert.equal(seen[i].payload.approvalContext, undefined, `seq=${i} must NOT carry approvalContext`);
      assert.equal(seen[i].payload.taskGrantContext.seq, i);
      assert.equal(seen[i].payload.taskGrantContext.id, apId);
      assert.equal(seen[i].payload.taskGrantContext.key, KEY_PT);
      assert.deepEqual(seen[i].payload.args, {});
      const ci = clientMgr.authorize({
        ctx: seen[i].payload.taskGrantContext,
        exposedName: TOOL_PT,
        route: clientRoute,
        argsJson: "{}",
        connSessionId: "conn_1",
        policyEpoch: 1,
        receivedAtMonoMs: 1000 + i * 100,
        nowMonoMs: 1000 + i * 100,
      });
      assert.equal(ci.ok, true, `client TaskGrantManager rejected seq=${i}: ${ci.error}`);
      const callI = clientMgr.beginInFlightCall(ci.grantId, i, "unit");
      assert.equal(callI.markSucceeded(1050 + i * 100), true);
      callI.release();
    }

    // 5th call goes back to approval
    const r4 = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(r4.parsed?.status, "APPROVAL_REQUIRED");
    assert.equal(seen.length, 4);

    // Audit records status & seq, zero secret leaks
    const audits = ctx.sqlAll("SELECT command FROM commands ORDER BY rowid ASC").map((r) => r.command).join("\n");
    assert.match(audits, /seq=0\/3.*status=failed|status=failed.*seq=0\/3/);
    assert.match(audits, /seq=1\/3.*status=passed|status=passed.*seq=1\/3/);
    await assertNoSecretsInHub(ctx, [sid, KEY_PT]);
    console.log("[PASS] 4. 1+3 lifecycle, dual proof seq=0, failed test reusable, zero approvalContext on repeats & no secret leaks");
  }

  // 5. Infra errors / malformed JSON / RPC throws NEVER activate or keep a grant (zero retries)
  {
    const badResults = [
      { ok: false, text: "Error: helper hash mismatch" },
      { ok: true, text: "not-json" },
      { ok: true, text: JSON.stringify({ status: "failed", passed: 1, failed: 0 }) },
      { ok: true, text: JSON.stringify({ status: "passed", passed: 0, failed: 0 }) },
      { ok: true, text: JSON.stringify({ status: "passed", passed: 10001, failed: 0 }) },
      { ok: true, text: JSON.stringify({ status: "passed", passed: 1, failed: 0, extra: true }) },
    ];
    for (const bad of badResults) {
      let calls = 0;
      const ctx = await setupHub({
        rpcHandler: async () => {
          calls++;
          return bad;
        },
      });
      const sid = await initTaskSession(ctx.hub, ctx.authFp);
      const ap = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
      await ctx.hub.decideApproval(ap.parsed.approval_id, "approve", { taskGrant: true });
      assert.equal(calls, 1, "Must not auto-retry");
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null, `Grant must not activate for ${JSON.stringify(bad)}`);
    }

    // Infra error on seq=1 revokes grant immediately
    let step = 0;
    const ctx = await setupHub({
      rpcHandler: async () => {
        step++;
        if (step === 1) return { ok: true, text: PASSED_JSON };
        return { ok: false, text: "Error: [PROJECT_TEST] AppContainer failed" };
      },
    });
    const sid = await initTaskSession(ctx.hub, ctx.authFp);
    const ap = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    await ctx.hub.decideApproval(ap.parsed.approval_id, "approve", { taskGrant: true });
    assert.equal((await ctx.hub.getStateSnapshot()).taskGrant.remaining, 3);
    const r1 = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(r1.result.isError, true);
    assert.equal(step, 2);
    assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null, "Grant must be revoked after infra error on seq=1");
    const next = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(next.parsed?.status, "APPROVAL_REQUIRED");
    assert.equal(step, 2);
    console.log("[PASS] 5. infra errors and malformed payloads immediately revoke without retry");
  }

  // 6. Session remaining TTL clamps BOTH taskGrantContext.ttlMs AND approvalContext.issuedTtlMs on seq=0
  {
    const origNow = Date.now;
    let fakeNow = 1_700_000_000_000;
    Date.now = () => fakeNow;
    try {
      const seen = [];
      const ctx = await setupHub({
        rpcHandler: async (payload) => {
          seen.push(structuredClone(payload));
          return { ok: true, text: PASSED_JSON };
        },
      });
      const sid = await initTaskSession(ctx.hub, ctx.authFp);
      // Advance 29m59s (1000ms left in 30m session) before creating the approval
      fakeNow += 30 * 60 * 1000 - 1000;
      const ap = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
      const dec = await ctx.hub.decideApproval(ap.parsed.approval_id, "approve", { taskGrant: true });
      assert.equal(dec.ok, true);
      assert.equal(seen[0].taskGrantContext.ttlMs, 1000);
      assert.equal(seen[0].approvalContext.issuedTtlMs, 1000);
      assert.equal(seen[0].approvalContext.expiresAt - seen[0].approvalContext.workerNow, 1000);
      // Verify per-RPC timeout on project_test is capped at 10s (and ordinary single-shot stays 10s)
      const singleSeen = [];
      const singleCtx = await setupHub({
        rpcHandler: async (payload) => {
          singleSeen.push(structuredClone(payload));
          return { ok: true, text: PASSED_JSON };
        },
      });
      const singleAp = await callMcpTool(singleCtx.hub, TOOL_PT, {});
      assert.equal((await singleCtx.hub.decideApproval(singleAp.parsed.approval_id, "approve")).ok, true);
      assert.equal(singleSeen[0].taskGrantContext, undefined);
      assert.equal(singleSeen[0].approvalContext.issuedTtlMs, 10_000);
      assert.equal(singleSeen[0].approvalContext.expiresAt - singleSeen[0].approvalContext.workerNow, 10_000);

      // Cross-side check for 1000ms remaining session: seq=0 accepted, inflated seq=1 rejected by client!
      const tightMgr = new TaskGrantManager();
      const tightRoute = {
        serverId: "unit",
        originalName: ORIG_PT,
        mountId: "mount_pt_tight",
        engine: "project_test",
        transport: "builtin_test",
        allowTaskGrant: true,
        readOnlyHint: false,
        approvalPolicy: "always",
        mandatoryApproval: true,
        noBatch: true,
        redactArgs: false,
        projectScope: VALID_SCOPE,
        taskGrantKey: KEY_PT,
      };
      const tc0 = tightMgr.authorize({
        ctx: seen[0].taskGrantContext,
        exposedName: TOOL_PT,
        route: tightRoute,
        argsJson: "{}",
        connSessionId: "conn_tight",
        policyEpoch: 1,
        receivedAtMonoMs: 2000,
        nowMonoMs: 2000,
      });
      assert.equal(tc0.ok, true, tc0.error);
      const tCall0 = tightMgr.beginInFlightCall(tc0.grantId, 0, "unit");
      assert.equal(tCall0.markSucceeded(2050), true);
      tCall0.release();
      const badExtend = tightMgr.authorize({
        ctx: { ...seen[0].taskGrantContext, seq: 1, ttlMs: 1001 },
        exposedName: TOOL_PT,
        route: tightRoute,
        argsJson: "{}",
        connSessionId: "conn_tight",
        policyEpoch: 1,
        receivedAtMonoMs: 2100,
        nowMonoMs: 2100,
      });
      assert.equal(badExtend.ok, false);
      assert.match(badExtend.error, /cannot be extended/i);
    } finally {
      Date.now = origNow;
    }
    console.log("[PASS] 6. remaining session TTL clamps both taskGrantContext and approvalContext on seq=0");
  }

  // 7. Concurrency guard during seq=0 initializing, ordinary approve conflict & scope/policy revocation + delta-hello recovery
  {
    let releaseFirst;
    let callCount = 0;
    const ctx = await setupHub({
      rpcHandler: async () => {
        callCount++;
        if (callCount === 1) {
          await new Promise((r) => { releaseFirst = r; });
        }
        return { ok: true, text: PASSED_JSON };
      },
    });
    const sid = await initTaskSession(ctx.hub, ctx.authFp);
    const ap = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    const apId = ap.parsed.approval_id;

    const pApprove = ctx.hub.decideApproval(apId, "approve", { taskGrant: true });
    await new Promise((r) => setTimeout(r, 15));
    // Concurrent call while seq=0 is initializing must be rejected (no second approval card!)
    const midCall = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.equal(midCall.result.isError, true);
    assert.equal(ctx.sqlAll("SELECT id FROM approvals WHERE status = 'pending'").length, 0);
    assert.equal(callCount, 1);
    releaseFirst();
    const d1 = await pApprove;
    assert.equal(d1.ok, true);

    // Double approve on same id rejected
    assert.equal((await ctx.hub.decideApproval(apId, "approve", { taskGrant: true })).status, 409);

    // Ordinary approve without taskGrant does not create a grant and consumes pending grant
    await ctx.hub.revokeTaskGrant(apId);
    const apOrd = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    assert.ok(apOrd.parsed.external_summary.taskGrantTag);
    const ordDec = await ctx.hub.decideApproval(apOrd.parsed.approval_id, "approve");
    assert.equal(ordDec.ok, true);
    assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null);

    // Scope change while pending invalidates approval on decideApproval
    const apScope = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
    const fxUpdated = makeProjectTestFixtures({ projectScope: VALID_SCOPE_UPDATED });
    await ctx.hub._applyHelloSchemas({
      externalTools: fxUpdated.tools,
      externalPolicies: fxUpdated.policies,
      configuredServers: fxUpdated.servers,
      toolsHash: "th_s7_2",
      policiesHash: "ph_s7_2",
    });
    const staleDec = await ctx.hub.decideApproval(apScope.parsed.approval_id, "approve", { taskGrant: true });
    assert.equal(staleDec.ok, false);
    assert.equal(staleDec.status, 409);

    // Simulate cold restart with delta hello: liveKeys cleared -> need_schemas requested -> no old grant revived
    const freshHub = ctx.host.reload();
    assert.equal(freshHub._getKv("hasTaskGrantTools"), true);
    assert.equal((await freshHub.getStateSnapshot()).taskGrant, null);
    const coldWs = ctx.host.attachClient({
      ready: false,
      caps: ["delta-hello", "cancel", "automation-stop"],
      onSend(msg) {
        if (msg) ctx.clientMessages.push(msg);
      },
    });
    await freshHub.webSocketMessage(
      coldWs,
      JSON.stringify({
        type: "hello",
        v: 2,
        caps: ["delta-hello", "cancel", "automation-stop"],
        toolsHash: "th_s7_2",
        policiesHash: "ph_s7_2",
      })
    );
    const sentNeedSchemas = ctx.clientMessages.some((m) => m.type === "need_schemas");
    assert.equal(sentNeedSchemas, true, "Cold DO must request schemas on delta hello when hasTaskGrantTools is true");
    await assertNoSecretsInHub(ctx, [sid, KEY_PT]);
    console.log("[PASS] 7. seq=0 concurrency guard, ordinary approve, scope revocation & delta-hello recovery");
  }

  // 8. Console UI checks (direct ESM imports of extracted console modules)
  {
    const {
      buildApprovalNode: rawBuildApprovalNode,
      createApprovalsController,
      getEligibleTaskGrantTag,
    } = await import("../public/console-approvals.js");
    const { buildExtServerRow } = await import("../public/console-external.js");
    const { normalizeTaskGrant } = await import("../public/console-state.js");
    const makeEl = (tag) => {
      const el = {
        tagName: String(tag || "div").toUpperCase(),
        className: "",
        textContent: "",
        title: "",
        type: "",
        checked: false,
        disabled: false,
        dataset: {},
        attrs: {},
        children: [],
        classList: {
          _s: new Set(),
          add(...xs) { xs.forEach((x) => this._s.add(x)); },
          remove(...xs) { xs.forEach((x) => this._s.delete(x)); },
          toggle(x, f) { if (f === undefined ? !this._s.has(x) : f) this._s.add(x); else this._s.delete(x); },
          contains(x) { return this._s.has(x); },
        },
        setAttribute(k, v) { this.attrs[k] = String(v); },
        appendChild(c) { this.children.push(c); return c; },
        addEventListener() {},
        querySelector() { return null; },
      };
      return el;
    };
    const elementsById = new Map();
    for (const id of [
      "taskGrantBar", "taskGrantStatus", "taskGrantTool", "taskGrantTag",
      "taskGrantRemaining", "taskGrantExpires", "taskGrantNote", "btnRevokeTaskGrant",
    ]) {
      elementsById.set(id, makeEl("div"));
    }
    const stubDoc = {
      getElementById: (id) => {
        if (!elementsById.has(id)) elementsById.set(id, makeEl("div"));
        return elementsById.get(id);
      },
      createElement: (tag) => makeEl(tag),
      querySelectorAll: () => [],
      addEventListener() {},
    };
    const prevDocDesc = Object.getOwnPropertyDescriptor(globalThis, "document");
    const prevSetInterval = globalThis.setInterval;
    const prevClearInterval = globalThis.clearInterval;
    Object.defineProperty(globalThis, "document", { configurable: true, writable: true, enumerable: true, value: stubDoc });
    globalThis.setInterval = () => 1;
    globalThis.clearInterval = () => {};
    try {
      let uiState = { online: true, mode: "auto", automationStop: { active: false }, externalToolsState: [] };
      const approvalsCtrl = createApprovalsController({
        api: async () => ({}),
        getCurrentDeviceId: () => "dev_1",
        getDeviceLoadSeq: () => 1,
        isDeviceReady: () => true,
        getCurrentState: () => uiState,
        captureActionContext: () => ({ deviceId: "dev_1", seq: 1, state: uiState }),
        isSameActionContext: () => true,
        renderState: (s) => { uiState = s; },
        showToast: () => {},
        revokedTaskGrantIds: new Set(),
        getSectionSigs: () => ({ apPending: "", apHistory: "" }),
        setSectionSig: () => {},
      });
      const ui = {
        getEligibleTaskGrantTag,
        normalizeTaskGrant,
        buildApprovalNode: (a) => rawBuildApprovalNode(a, {
          getCurrentState: () => uiState,
          getCurrentDeviceId: () => "dev_1",
          getDeviceLoadSeq: () => 1,
        }),
        buildExtServerRow,
        renderTaskGrantBar: approvalsCtrl.renderTaskGrantBar,
      };

    const collectText = (node) => [node.textContent || "", ...(node.children || []).map(collectText)].join("\n");

    // Eligibility isolation in UI
    assert.equal(ui.getEligibleTaskGrantTag({
      status: "pending", kind: "external_tool", mandatory_approval: true, display_complete: true,
      external_summary: { engine: "project_test", projectScope: VALID_SCOPE, taskGrantTag: "abc123def456" },
    }), "abc123def456");
    assert.equal(ui.getEligibleTaskGrantTag({
      status: "pending", kind: "external_tool", mandatory_approval: true, display_complete: true,
      external_summary: { engine: "ego", taskGrantTag: "abc123def456" },
    }), "");
    assert.equal(ui.getEligibleTaskGrantTag({
      status: "pending", kind: "external_tool", mandatory_approval: true, display_complete: true,
      external_summary: { engine: "project_test", projectScope: "../bad.mjs", taskGrantTag: "abc123def456" },
    }), "");

    // Single mandatory card still lists fixed entry, mutable files, and non-readonly warning
    const singleCard = ui.buildApprovalNode({
      id: "apr_pt1", kind: "external_tool", status: "pending", risk_level: "high",
      mandatory_approval: true, display_complete: true,
      external_summary: {
        name: TOOL_PT, originalName: ORIG_PT, serverId: "unit", engine: "project_test",
        mandatoryApproval: true, redactArgs: false, projectScope: VALID_SCOPE, args: {},
      },
    });
    const singleText = collectText(singleCard);
    assert.match(singleText, /tests\/unit\.test\.mjs/);
    assert.match(singleText, /src\/math\.mjs/);
    assert.match(singleText, /src\/helper\.mjs/);
    assert.match(singleText, /非只读/);
    assert.ok(!singleText.includes("完全相同查询"));

    // Grant card shows opt-in wording mentioning mutable files & rerun
    const grantCard = ui.buildApprovalNode({
      id: "apr_pt2", kind: "external_tool", status: "pending", risk_level: "high",
      mandatory_approval: true, display_complete: true,
      external_summary: {
        name: TOOL_PT, originalName: ORIG_PT, serverId: "unit", engine: "project_test",
        mandatoryApproval: true, redactArgs: false, projectScope: VALID_SCOPE,
        taskGrantTag: "abc123def456", args: {},
      },
    });
    const grantText = collectText(grantCard);
    assert.match(grantText, /修改上述已列出实现文件/);
    assert.match(grantText, /abc123def456/);
    assert.ok(!grantText.includes("完全相同查询"));

    // Server row locks edit/reload/toggle/delete and shows builtin test badge
    const srvCard = ui.buildExtServerRow({
      serverId: "unit", enabled: true, transport: "builtin_test", builtinEngine: "project_test",
      readOnlyConfig: true, approvalPolicy: "always", status: "running", activeTools: 1, totalTools: 1,
    }, { online: true, isReadonly: false });
    const srvText = collectText(srvCard);
    assert.match(srvText, /内置受限测试/);
    assert.ok(!srvText.includes("STDIO"));
    const findButtons = (n) => [
      ...(n.tagName === "BUTTON" ? [n] : []),
      ...(n.children || []).flatMap(findButtons),
    ];
    for (const action of ["reload", "toggle-enabled", "edit", "delete"]) {
      const btn = findButtons(srvCard).find((b) => b.dataset.srvAction === action);
      assert.ok(btn && btn.disabled === true, `Expected ${action} button disabled for project_test`);
    }

    // Active task grant bar distinguishes project_test from readonly external query
    ui.renderTaskGrantBar({
      online: true, mode: "auto", automationStop: { active: false },
      taskGrant: { id: "apr_pt2", tag: "abc123def456", tool: TOOL_PT, remaining: 2, expiresAt: Date.now() + 60_000, kind: "project_test", projectScope: VALID_SCOPE },
    });
    const noteText = elementsById.get("taskGrantNote").textContent;
    assert.match(noteText, /受限测试|非只读/);
    assert.ok(!noteText.includes("低风险只读外部查询"));
    console.log("[PASS] 8. console UI scope display, mandatory isolation, locked controls & grant bar");
    } finally {
      if (!prevDocDesc) delete globalThis.document;
      else Object.defineProperty(globalThis, "document", prevDocDesc);
      globalThis.setInterval = prevSetInterval;
      globalThis.clearInterval = prevClearInterval;
    }
  }

  // 9. Active-grant expiry timer lifecycle & on-demand need_schemas recovery in issueTaskSession
  {
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const timers = [];
    const cleared = new Set();
    let timerSeq = 1;
    globalThis.setTimeout = (fn, ms, ...args) => {
      const rec = {
        id: timerSeq++,
        fn,
        ms,
        args,
        unreffed: false,
        unref() { this.unreffed = true; },
      };
      timers.push(rec);
      return rec;
    };
    globalThis.clearTimeout = (handle) => {
      if (handle && typeof handle === "object" && "id" in handle) cleared.add(handle.id);
      else origClearTimeout(handle);
    };
    try {
      const ctx = await setupHub();
      const beforeSessTimers = timers.length;
      const sid = await initTaskSession(ctx.hub, ctx.authFp);
      assert.equal(timers.length, beforeSessTimers, "Unapproved session must not schedule grant expiry timer");
      assert.equal(ctx.clientMessages.filter((m) => m.type === "need_schemas").length, 0, "Warm liveKeys must send 0 need_schemas");

      const ap = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
      assert.equal(ap.parsed?.status, "APPROVAL_REQUIRED");
      assert.equal(ctx.hub._tg.expiryTimer, null, "Pending approval must not schedule grant expiry timer");
      const pendingTimer = ctx.hub._ephemeralApprovals._expiryTimer;
      assert.ok(pendingTimer && !cleared.has(pendingTimer.id), "Pending approval must arm an independent EphemeralApprovalStore timer");
      assert.equal(pendingTimer.unreffed, true, "Pending approval timer must call unref?.() in Node");
      assert.notEqual(pendingTimer, ctx.hub._tg.expiryTimer);

      const dec = await ctx.hub.decideApproval(ap.parsed.approval_id, "approve", { taskGrant: true });
      assert.equal(dec.ok, true);
      assert.equal(cleared.has(pendingTimer.id), true, "Pending approval timer must be cleared after consumption");
      assert.equal(ctx.hub._ephemeralApprovals._expiryTimer, null, "EphemeralApprovalStore timer must be empty after consumption");
      const grantTimer = ctx.hub._tg.expiryTimer;
      assert.ok(grantTimer && !cleared.has(grantTimer.id), "Active grant expiry timer must be armed after seq=0 succeeds");
      assert.notEqual(grantTimer, pendingTimer, "Grant expiry timer must be distinct from pending approval timer");
      assert.ok(grantTimer.ms >= 290_000 && grantTimer.ms <= 300_000, `Unexpected grant timer delay: ${grantTimer.ms}`);
      assert.equal(grantTimer.unreffed, true, "Expiry timer must call unref?.() in Node");
      const pubGrant = (await ctx.hub.getStateSnapshot()).taskGrant;
      assert.equal(Object.hasOwn(pubGrant, "expiryTimer"), false);
      assert.doesNotThrow(() => structuredClone(pubGrant));

      // seq=1 must NOT renew or replace the single expiry timer
      await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
      assert.equal(ctx.hub._tg.expiryTimer, grantTimer, "seq=1 must keep the exact same grant timer handle");
      assert.equal(cleared.has(grantTimer.id), false);

      // Revoking an unrelated ID must NOT clear active timer
      await ctx.hub.revokeTaskGrant("apr_unrelated");
      assert.equal(ctx.hub._tg.expiryTimer, grantTimer);
      assert.equal(cleared.has(grantTimer.id), false);
      assert.ok((await ctx.hub.getStateSnapshot()).taskGrant);

      // Exhaustion (seq=2, seq=3) must clear expiry timer
      await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
      await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null);
      assert.equal(ctx.hub._tg.expiryTimer, null, "Exhaustion must release _tg.expiryTimer");
      assert.equal(cleared.has(grantTimer.id), true, "Exhaustion must clear expiry timer");

      // Active timer firing revokes only matching grantId + grantEpoch
      const ap2 = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp: ctx.authFp, taskSessionId: sid });
      assert.equal(ctx.hub._tg.expiryTimer, null);
      const pendingTimer2 = ctx.hub._ephemeralApprovals._expiryTimer;
      assert.ok(pendingTimer2 && !cleared.has(pendingTimer2.id), "Second pending approval must arm independent pending timer");
      await ctx.hub.decideApproval(ap2.parsed.approval_id, "approve", { taskGrant: true });
      assert.equal(cleared.has(pendingTimer2.id), true, "Second pending timer must be cleared after consumption");
      assert.equal(ctx.hub._ephemeralApprovals._expiryTimer, null);
      const activeTimer2 = ctx.hub._tg.expiryTimer;
      assert.ok(activeTimer2 && !cleared.has(activeTimer2.id) && activeTimer2 !== pendingTimer2);
      activeTimer2.fn();
      assert.equal(ctx.hub._tg.expiryTimer, null);
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null, "Expiry timer must revoke matching active grant");

      // Cold DO wake with ready client: concurrent issueTaskSession sends exactly ONE need_schemas & recovers liveKeys
      const freshHub = ctx.host.reload();
      const sentReqs = [];
      let coldWs = null;
      coldWs = ctx.host.attachClient({
        ready: true,
        caps: ["delta-hello", "cancel", "automation-stop"],
        onSend(msg) {
          if (msg?.type === "need_schemas") sentReqs.push(msg);
        },
      });
      const p1 = freshHub.issueTaskSession("dev_s7", ctx.authFp);
      const p2 = freshHub.issueTaskSession("dev_s7", ctx.authFp);
      for (let i = 0; i < 10 && sentReqs.length === 0; i++) await Promise.resolve();
      assert.equal(sentReqs.length, 1, "Concurrent issueTaskSession must dedup need_schemas to 1 send");
      const fx = makeProjectTestFixtures();
      await freshHub.webSocketMessage(
        coldWs,
        JSON.stringify({
          type: "schemas_sync",
          externalTools: fx.tools,
          externalPolicies: fx.policies,
          configuredServers: fx.servers,
          toolsHash: "th_s7_rec",
          policiesHash: "ph_s7_rec",
        })
      );
      const [recSid1, recSid2] = await Promise.all([p1, p2]);
      assert.ok(recSid1.startsWith("ts_") && recSid2.startsWith("ts_"));
      assert.ok(freshHub._tg.liveKeys.size > 0, "schemas_sync must restore liveKeys");
      assert.equal((await freshHub.getStateSnapshot()).taskGrant, null, "Old grant must never resurrect");

      // Timeout & cooldown debounce: silent client falls back cleanly and does not spam need_schemas
      const freshHub2 = ctx.host.reload();
      const sentSilent = [];
      ctx.host.attachClient({
        ready: true,
        caps: ["delta-hello", "cancel", "automation-stop"],
        onSend(msg) {
          if (msg?.type === "need_schemas") sentSilent.push(msg);
        },
      });
      const pSilent = freshHub2.issueTaskSession("dev_s7", ctx.authFp);
      for (let i = 0; i < 10 && sentSilent.length === 0; i++) await Promise.resolve();
      assert.equal(sentSilent.length, 1);
      const waitTimer = timers.filter((t) => t.ms === 1_500).at(-1);
      assert.ok(waitTimer, "Recovery timeout timer must be scheduled");
      waitTimer.fn();
      const silentSid = await pSilent;
      assert.ok(silentSid.startsWith("ts_"), "Timeout must degrade safely without failing session creation");
      // Debounced repeat inside cooldown sends 0 extra need_schemas
      const debouncedSid = await freshHub2.issueTaskSession("dev_s7", ctx.authFp);
      assert.ok(debouncedSid.startsWith("ts_"));
      assert.equal(sentSilent.length, 1, "Cooldown must debounce repeated need_schemas");
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
    console.log("[PASS] 9. expiry timer lifecycle (no renewal, cleared on revoke/exhaust) & debounced need_schemas recovery");
  }

  // 10. kickUi (admin password change) closes UI first, clears grant/sessions/pending approvals, preserves liveKeys, and spares independent in-flight single-shot approval
  {
    const order = [];
    let releaseSingleShot = null;
    let rpcSeq = 0;
    const ctx = await createTestRelayHub({ mode: "auto" });
    const fx = makeProjectTestFixtures();
    const gwToken = `gw_${randomToken(12)}`;
    const tokHash = await sha256Base64Url(gwToken);
    await ctx.hub.syncAuthMeta({ deviceId: "dev_s7", tokenEpoch: 1000, gatewayTokenHash: tokHash, deleted: false });
    ctx.hub._applyHelloSchemas({
      externalTools: fx.tools,
      externalPolicies: fx.policies,
      configuredServers: fx.servers,
      toolsHash: "th_s7_kick",
      policiesHash: "ph_s7_kick",
    });
    await ctx.hub.setWorkspaces([{ path: "D:\\ws\\repo", enabled: true, readOnly: false }]);
    const authFp = (await ctx.hub.verifyMcpRequest("dev_s7", { type: "gateway_token_or_legacy", token: gwToken }, "127.0.0.1")).authFp;
    const revokes = [];
    ctx.attachClient({
      caps: ["delta-hello", "cancel", "automation-stop"],
      onSend(msg, _raw, sock) {
        if (!msg) return;
        if (msg.type === "task_grant_revoke") {
          order.push(`revoke:${msg.id}`);
          revokes.push(msg);
          return;
        }
        if (msg.type !== "tool_call") return;
        rpcSeq++;
        if (msg.name === "delete_file") {
          releaseSingleShot = () => {
            void ctx.hub.webSocketMessage(
              sock,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "deleted", meta: {} })
            );
          };
          return;
        }
        queueMicrotask(() => {
          void ctx.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: PASSED_JSON, meta: {} }));
        });
      },
    });
    const uiWs = ctx.attachUi({ onSend() {} });
    const origUiClose = uiWs.close.bind(uiWs);
    const uiCloseEvents = [];
    uiWs.close = (code, reason) => {
      order.push(`ui_close:${code}`);
      uiCloseEvents.push({ code, reason });
      origUiClose(code, reason);
    };

    try {
      const sid = await initTaskSession(ctx.hub, authFp);
      // Activate a task grant (seq=0)
      const ptAp = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp, taskSessionId: sid });
      assert.equal((await ctx.hub.decideApproval(ptAp.parsed.approval_id, "approve", { taskGrant: true })).ok, true);
      const activeGrantId = ptAp.parsed.approval_id;
      assert.ok(ctx.hub._tg.active && ctx.hub._tg.expiryTimer);

      // Start an independent in-flight single-shot approval (status='executing')
      const singleAp = await callMcpTool(ctx.hub, "delete_file", { path: "inflight.txt" });
      assert.equal(singleAp.parsed?.status, "APPROVAL_REQUIRED");
      const singleExecPromise = ctx.hub.decideApproval(singleAp.parsed.approval_id, "approve");
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(releaseSingleShot, "Independent single-shot RPC must be in flight");

      // Enqueue pending ordinary approval + pending project_test approval
      const pendingDel = await callMcpTool(ctx.hub, "delete_file", { path: "pending.txt" });
      assert.equal(pendingDel.parsed?.status, "APPROVAL_REQUIRED");
      const liveKeysBefore = new Map(ctx.hub._tg.liveKeys);
      assert.ok(liveKeysBefore.size > 0);
      assert.ok(ctx.hub._ephemeralApprovals.getStats().count > 0);
      assert.ok(ctx.hub._ephemeralApprovals._expiryTimer);

      // Also enqueue a pending task grant in a second session to verify pending grants + sessions clear
      const sid2 = await initTaskSession(ctx.hub, authFp);
      const pendingGrantAp = await callMcpTool(ctx.hub, "docs__search", { q: "kick" }, { authFp, taskSessionId: sid2 });
      assert.ok(pendingGrantAp.parsed?.external_summary?.taskGrantTag);
      assert.ok(ctx.hub._tg.pending.size > 0);
      assert.ok(ctx.hub._tg.sessions.size >= 2);

      // Call kickUi()
      const kickRes = await ctx.hub.kickUi();
      assert.equal(kickRes.ok, true);

      assert.deepEqual(uiCloseEvents, [{ code: 4003, reason: "Session invalidated" }]);
      assert.equal(order[0], "ui_close:4003", "kickUi must close old UI sockets before revocation/withdrawal");
      assert.equal(ctx.hub._tg.active, null);
      assert.equal(ctx.hub._tg.expiryTimer, null);
      assert.equal(ctx.hub._tg.pending.size, 0);
      assert.equal(ctx.hub._tg.sessions.size, 0);
      assert.deepEqual([...ctx.hub._tg.liveKeys.entries()], [...liveKeysBefore.entries()], "kickUi must preserve liveKeys");
      assert.ok(revokes.some((m) => m.id === activeGrantId), "Client must be notified to revoke active grant");
      assert.equal(ctx.hub._ephemeralApprovals.getStats().count, 0);
      assert.equal(ctx.hub._ephemeralApprovals._expiryTimer, null);

      const pendingDelRow = ctx.db.prepare("SELECT status, result_json FROM approvals WHERE id = ?").get(pendingDel.parsed.approval_id);
      assert.equal(pendingDelRow.status, "rejected");
      assert.match(pendingDelRow.result_json || "", /password changed/i);
      const pendingGrantRow = ctx.db.prepare("SELECT status, result_json FROM approvals WHERE id = ?").get(pendingGrantAp.parsed.approval_id);
      assert.equal(pendingGrantRow.status, "rejected");

      // Approving a withdrawn pending approval fails cleanly with 409
      assert.equal((await ctx.hub.decideApproval(pendingDel.parsed.approval_id, "approve")).status, 409);

      // Independent in-flight single-shot approval completes normally!
      releaseSingleShot();
      const singleRes = await singleExecPromise;
      assert.equal(singleRes.ok, true);
      const singleRow = ctx.db.prepare("SELECT status FROM approvals WHERE id = ?").get(singleAp.parsed.approval_id);
      assert.equal(singleRow.status, "executed");

      // New session after kickUi can still obtain taskGrantTag because liveKeys were preserved
      const sidAfter = await initTaskSession(ctx.hub, authFp);
      const freshAp = await callMcpTool(ctx.hub, TOOL_PT, {}, { authFp, taskSessionId: sidAfter });
      assert.ok(freshAp.parsed?.external_summary?.taskGrantTag);
      await ctx.hub.decideApproval(freshAp.parsed.approval_id, "reject");
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 10. kickUi closes UI first, clears grant/sessions/pending, preserves liveKeys & spares in-flight single-shot");
  }

  console.log("ALL S7 PROJECT_TEST WORKER TESTS PASSED!");
}

await runTests();
