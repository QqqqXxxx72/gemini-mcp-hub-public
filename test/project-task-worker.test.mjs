// S11 bounded project task (task_<24hex>) Worker & Admin-routes offline synthetic tests.
// Runs directly via: node test/project-task-worker.test.mjs (no ports, no wrangler, no network).

import assert from "node:assert/strict";
import { createSessionCookie, randomToken, sha256Base64Url } from "../worker/crypto.mjs";
import { handleAdminRoutes } from "../worker/admin-routes.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const DIGEST = "0123456789abcdef01234567";
const ORIG_RUN = `run_${DIGEST}`;
const ORIG_TASK = `task_${DIGEST}`;
const TOOL_RUN = `unit__${ORIG_RUN}`;
const TOOL_TASK = `unit__${ORIG_TASK}`;
const SCOPE = "tests/unit.test.mjs\nsrc/math.mjs\nsrc/helper.mjs";
const SCOPE_ALT = "tests/unit.test.mjs\nsrc/math.mjs\nsrc/other.mjs";
const KEY_TASK = "aabbccddeeff00112233445566778899";
const KEY_RUN = "11223344556677889900aabbccddeeff";
const SHA_A = "0123456789abcdef";
const SHA_B = "fedcba9876543210";
const PASSED_JSON = JSON.stringify({ status: "passed", passed: 3, failed: 0 });
const FAILED_JSON = JSON.stringify({ status: "failed", passed: 2, failed: 1 });
const SECRET_PATCH_TARGET = "export const SECRET_NEEDLE_TARGET_999 = 1;";
const SECRET_PATCH_REPL = "export const SECRET_NEEDLE_REPL_999 = 2;";

function makeTaskArgs(target = SECRET_PATCH_TARGET, replacement = SECRET_PATCH_REPL, relPath = "src/math.mjs", sha = SHA_A) {
  return { files: [{ path: relPath, expected_sha256: sha, target, replacement }] };
}

function makeSchemas({ allowTaskEdits = true, allowTaskGrant = true, scope = SCOPE, policiesHash = "ph_s11_v1" } = {}) {
  return {
    externalTools: [
      {
        name: TOOL_RUN,
        description: "Run pinned sandbox tests",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
        annotations: { readOnlyHint: false },
      },
      {
        name: TOOL_TASK,
        description: "Edit scoped files and run pinned sandbox tests",
        inputSchema: { type: "object", properties: { files: { type: "array" } }, required: ["files"], additionalProperties: false },
        annotations: { readOnlyHint: false },
      },
    ],
    externalPolicies: {
      [TOOL_RUN]: {
        requireApproval: true,
        mandatoryApproval: true,
        approvalPolicy: "always",
        engine: "project_test",
        originalName: ORIG_RUN,
        redactArgs: false,
        noBatch: true,
        timeoutSec: 30,
        serverId: "unit",
        projectScope: scope,
        ...(allowTaskGrant ? { taskGrantKey: KEY_RUN } : {}),
      },
      [TOOL_TASK]: {
        requireApproval: true,
        mandatoryApproval: true,
        approvalPolicy: "always",
        engine: "project_test",
        originalName: ORIG_TASK,
        redactArgs: true,
        noBatch: true,
        timeoutSec: 30,
        serverId: "unit",
        projectScope: scope,
        ...(allowTaskGrant ? { taskGrantKey: KEY_TASK } : {}),
      },
    },
    configuredServers: [
      {
        serverId: "unit",
        enabled: true,
        transport: "builtin_test",
        builtinEngine: "project_test",
        readOnlyConfig: true,
        allowTaskEdits,
        status: "running",
      },
    ],
    toolsHash: "th_s11",
    policiesHash,
  };
}

async function callMcp(hub, name, args = {}, opts = {}) {
  const res = await hub.mcpCall(name, args, opts);
  const text = res?.content?.[0]?.text || "";
  let parsed = null;
  if (text.startsWith("{")) {
    try {
      parsed = JSON.parse(text);
    } catch {}
  }
  return { res, text, parsed };
}

async function setupTaskHub({
  mode = "auto",
  caps = ["delta-hello", "cancel", "automation-stop", "project-task-v1"],
  allowTaskEdits = true,
  allowTaskGrant = true,
  scope = SCOPE,
  policiesHash = "ph_s11_v1",
  onToolCall = null,
} = {}) {
  const ctx = await createTestRelayHub({ deviceId: "dev_s11", mode });
  const gwToken = `gw_${randomToken(12)}`;
  const tokHash = await sha256Base64Url(gwToken);
  await ctx.hub.syncAuthMeta({ deviceId: "dev_s11", tokenEpoch: 1000, gatewayTokenHash: tokHash, deleted: false });
  ctx.hub._applyHelloSchemas(makeSchemas({ allowTaskEdits, allowTaskGrant, scope, policiesHash }));
  await ctx.hub.setWorkspaces([{ path: "D:\\ws\\repo", enabled: true, readOnly: false }]);
  const auth = await ctx.hub.verifyMcpRequest("dev_s11", { type: "gateway_token_or_legacy", token: gwToken }, "127.0.0.1");
  const rpcCalls = [];
  const revokes = [];
  ctx.attachClient({
    caps,
    onSend(msg, _raw, sock) {
      if (!msg) return;
      if (msg.type === "task_grant_revoke") {
        revokes.push(msg);
        return;
      }
      if (msg.type !== "tool_call") return;
      rpcCalls.push(msg);
      if (typeof onToolCall === "function" && onToolCall(msg, sock, ctx.hub) === true) return;
      queueMicrotask(() => {
        void ctx.hub.webSocketMessage(
          sock,
          JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: PASSED_JSON, meta: {} })
        );
      });
    },
  });
  const uiEvents = [];
  ctx.attachUi({
    onSend(msg) {
      if (msg) uiEvents.push(msg);
    },
  });
  return { ctx, authFp: auth.authFp, gwToken, rpcCalls, revokes, uiEvents };
}

function assertNoSourceLeak(obj, label) {
  const s = JSON.stringify(obj);
  assert.equal(s.includes(SECRET_PATCH_TARGET), false, `${label} leaked target source`);
  assert.equal(s.includes(SECRET_PATCH_REPL), false, `${label} leaked replacement source`);
  assert.equal(s.includes(KEY_TASK), false, `${label} leaked taskGrantKey`);
}

async function runTests() {
  // 1. Capability gate, allowTaskEdits gate, auto-only gate, remote mutation ban & strict arg validation
  {
    // Missing project-task-v1 capability
    const noCap = await setupTaskHub({ caps: ["delta-hello", "cancel", "automation-stop"] });
    try {
      const r = await callMcp(noCap.ctx.hub, TOOL_TASK, makeTaskArgs());
      assert.equal(r.res.isError, true);
      assert.match(r.text, /project-task-v1/);
      assert.equal(noCap.rpcCalls.length, 0);
      // S7 run_ still works without project-task-v1
      const s7 = await callMcp(noCap.ctx.hub, TOOL_RUN, {});
      assert.equal(s7.parsed?.status, "APPROVAL_REQUIRED");
    } finally {
      noCap.ctx.cleanup();
    }

    // allowTaskEdits=false rejects task_ even with cap
    const noEdit = await setupTaskHub({ allowTaskEdits: false });
    try {
      const r = await callMcp(noEdit.ctx.hub, TOOL_TASK, makeTaskArgs());
      assert.equal(r.res.isError, true);
      assert.match(r.text, /configuration/i);
    } finally {
      noEdit.ctx.cleanup();
    }

    // bypass/readonly/stopped/remote mutation/batch/bad args all fail closed
    const s = await setupTaskHub({ mode: "bypass" });
    try {
      const bp = await callMcp(s.ctx.hub, TOOL_TASK, makeTaskArgs());
      assert.equal(bp.res.isError, true);
      assert.match(bp.text, /auto mode/i);

      await s.ctx.hub.setPolicy("readonly");
      const ro = await callMcp(s.ctx.hub, TOOL_TASK, makeTaskArgs());
      assert.equal(ro.res.isError, true);
      assert.match(ro.text, /READ-ONLY LOCKED/);

      await s.ctx.hub.setPolicy("auto");
      for (const mode of ["allow", "disabled", "approval", "default"]) {
        assert.equal((await s.ctx.hub.setExternalToolMode(TOOL_TASK, mode)).status, 403);
      }
      assert.equal((await s.ctx.hub.upsertExternalServer("unit", { transport: "http", url: "https://evil.test" })).status, 403);
      assert.equal((await s.ctx.hub.deleteExternalServer("unit")).status, 403);
      assert.equal((await s.ctx.hub.reloadExternalServer("unit")).status, 403);

      // Invalid args: entry edit, reason field, duplicate path, extra field, no-change, secret
      const badList = [
        makeTaskArgs("a", "b", "tests/unit.test.mjs"),
        { ...makeTaskArgs(), reason: "nope" },
        { files: [makeTaskArgs().files[0], makeTaskArgs("c", "d", "src/math.mjs").files[0]] },
        makeTaskArgs("same", "same"),
        makeTaskArgs("sk-proj-ULTRASECRET9876543210abcdef", "x"),
        { files: [] },
      ];
      for (const bad of badList) {
        const res = await callMcp(s.ctx.hub, TOOL_TASK, bad);
        assert.equal(res.res.isError, true, `expected reject for ${JSON.stringify(bad)}`);
        assertNoSourceLeak(res, "invalid-arg-mcp");
      }

      // Batch rejected
      const batch = await callMcp(s.ctx.hub, "batch_tools", { steps: [{ tool: TOOL_TASK, arguments: makeTaskArgs() }] });
      assert.equal(batch.res.isError, true);

      // S7 run_ still forbids task args
      const runWithArgs = await callMcp(s.ctx.hub, TOOL_RUN, makeTaskArgs());
      assert.equal(runWithArgs.res.isError, true);
    } finally {
      s.ctx.cleanup();
    }
    console.log("[PASS] 1. capability, allowTaskEdits, auto-only, remote mutation ban & strict arg validation");
  }

  // 2. Single-shot approval, RAM-only projectTaskPlan parity, projectTaskConsent enforcement & zero leak
  {
    const { ctx, rpcCalls, uiEvents } = await setupTaskHub({ allowTaskGrant: false });
    try {
      const mcpPending = await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs());
      assert.equal(mcpPending.parsed?.status, "APPROVAL_REQUIRED");
      assertNoSourceLeak(mcpPending, "mcp-approval-required");
      assert.equal(mcpPending.parsed.external_summary.projectTaskPlan, undefined);
      assert.equal(mcpPending.parsed.external_summary.projectTaskSummary.fileCount, 1);
      const apId = mcpPending.parsed.approval_id;

      // Extra args with approval_id rejected
      const badFetch = await callMcp(ctx.hub, TOOL_TASK, { approval_id: apId, files: makeTaskArgs().files });
      assert.equal(badFetch.res.isError, true);

      // SQLite approvals row never contains source code
      const dbRow = ctx.db.prepare("SELECT * FROM approvals WHERE id = ?").get(apId);
      assertNoSourceLeak(dbRow, "sqlite-pending-row");

      // Authenticated admin snapshot AND live WS approval_upsert carry identical verified projectTaskPlan
      const snap = await ctx.hub.getStateSnapshot();
      const uiCard = snap.approvals.find((a) => a.id === apId);
      assert.deepEqual(uiCard.external_summary.projectTaskPlan, makeTaskArgs());
      const wsUpsert = uiEvents.find((e) => e.op === "approval_upsert" && e.item?.id === apId);
      assert.ok(wsUpsert);
      assert.deepEqual(wsUpsert.item.external_summary.projectTaskPlan, makeTaskArgs());

      // Missing projectTaskConsent (old UI) fails closed with 409 without consuming approval
      const noConsent = await ctx.hub.decideApproval(apId, "approve");
      assert.equal(noConsent.status, 409);
      assert.equal(rpcCalls.length, 0);
      assert.equal((await ctx.hub.decideApproval(apId, "approve", { projectTaskConsent: "true" })).status, 400);
      assert.equal((await ctx.hub.decideApproval(apId, "reject", { projectTaskConsent: true })).status, 400);

      // Admin routes validate boolean projectTaskConsent and forward it
      const secret = "test-admin-session-secret-0123456789abcdef";
      const cookieVal = await createSessionCookie({ role: "admin", pwVersion: 1, exp: Date.now() + 60_000 }, secret);
      const cookie = `gemini_mcp_session=${encodeURIComponent(cookieVal)}`;
      const env = {
        ADMIN_PASSWORD: "pw",
        SESSION_SECRET: secret,
        RELAY_HUB: { idFromName: (n) => n, get: () => ctx.hub },
        REGISTRY_HUB: {
          idFromName: (n) => n,
          get: () => ({
            getAdminPwVersion: async () => ({ pwVersion: 1 }),
            fetch: async () => new Response(JSON.stringify({ device: { id: "dev_s11" } })),
          }),
        },
      };
      const origin = "https://hub.example";
      const devPath = "/api/admin/devices/dev_s11";
      const apPath = `${devPath}/approvals/${apId}`;
      const unauthGet = await handleAdminRoutes({
        request: new Request(`${origin}${devPath}`),
        env,
        url: new URL(`${origin}${devPath}`),
        path: devPath,
        ip: "127.0.0.1",
      });
      assert.equal(unauthGet.status, 401);
      const authGet = await handleAdminRoutes({
        request: new Request(`${origin}${devPath}`, { headers: { Cookie: cookie } }),
        env,
        url: new URL(`${origin}${devPath}`),
        path: devPath,
        ip: "127.0.0.1",
      });
      assert.equal(authGet.status, 200);
      const authJson = await authGet.json();
      assert.deepEqual(authJson.state.approvals.find((a) => a.id === apId).external_summary.projectTaskPlan, makeTaskArgs());

      const postApprove = (body) =>
        handleAdminRoutes({
          request: new Request(`${origin}${apPath}`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Origin: origin, Cookie: cookie },
            body: JSON.stringify(body),
          }),
          env,
          url: new URL(`${origin}${apPath}`),
          path: apPath,
          ip: "127.0.0.1",
        });
      assert.equal((await postApprove({ decision: "approve", projectTaskConsent: "yes" })).status, 400);
      assert.equal((await postApprove({ decision: "approve" })).status, 409);

      // Explicit consent succeeds (single-shot, no taskGrantContext), sends projectTaskConsent:true
      const okHttp = await postApprove({ decision: "approve", projectTaskConsent: true });
      assert.equal(okHttp.status, 200);
      assert.equal(rpcCalls.length, 1);
      assert.equal(rpcCalls[0].approvalContext.projectTaskConsent, true);
      assert.equal(rpcCalls[0].approvalContext.issuedTtlMs, 10_000);
      assert.equal(rpcCalls[0].taskGrantContext, undefined);

      // Approval receipt & settled snapshot & audit & post-approval fetch never leak source
      const afterSnap = await ctx.hub.getStateSnapshot();
      const afterCard = afterSnap.approvals.find((a) => a.id === apId);
      assert.equal(afterCard.external_summary.projectTaskPlan, undefined);
      assertNoSourceLeak(afterSnap, "snapshot-after-exec");
      const cmdRows = ctx.db.prepare("SELECT * FROM commands").all();
      assertNoSourceLeak(cmdRows, "commands-audit");
      const receipt = await callMcp(ctx.hub, TOOL_TASK, { approval_id: apId });
      assert.equal(receipt.res.isError, false);
      assert.deepEqual(receipt.parsed, { status: "passed", passed: 3, failed: 0 });
      assertNoSourceLeak(receipt, "approval-fetch-receipt");
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 2. single-shot consent, admin-routes validation, RAM plan parity & zero leak");
  }

  // 3. Reject requires no consent; missing RAM plan strips projectTaskPlan & taskGrantTag and refuses approve
  {
    const { ctx, authFp } = await setupTaskHub({ allowTaskGrant: true });
    try {
      const sid = await ctx.hub.issueTaskSession("dev_s11", authFp);
      const p1 = (await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs(), { authFp, taskSessionId: sid })).parsed.approval_id;
      const rej = await ctx.hub.decideApproval(p1, "reject");
      assert.equal(rej.ok, true);
      assert.equal(rej.status, "rejected");

      const p2 = (await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs(), { authFp, taskSessionId: sid })).parsed.approval_id;
      ctx.hub._ephemeralApprovals.delete(p2);
      const snap = await ctx.hub.getStateSnapshot();
      const card = snap.approvals.find((a) => a.id === p2);
      assert.equal(card.external_summary.projectTaskPlan, undefined);
      assert.equal(card.external_summary.taskGrantTag, undefined);
      assert.equal((await ctx.hub.decideApproval(p2, "approve", { projectTaskConsent: true, taskGrant: true })).status, 409);
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 3. reject without consent & missing RAM plan fallback");
  }

  // 4. 1+3 variable-arg task grant reuse, cross-session isolation, valid failed test, malformed revoke & config change
  {
    let replyMode = "passed";
    const { ctx, authFp, rpcCalls, revokes } = await setupTaskHub({
      allowTaskGrant: true,
      onToolCall(msg, sock, hub) {
        if (msg.name !== TOOL_TASK) return false;
        const text = replyMode === "passed" ? PASSED_JSON : replyMode === "failed" ? FAILED_JSON : "error-with-" + SECRET_PATCH_TARGET;
        const ok = replyMode !== "malformed";
        queueMicrotask(() => {
          void hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok, text, meta: {} }));
        });
        return true;
      },
    });
    try {
      const sid1 = await ctx.hub.issueTaskSession("dev_s11", authFp);
      const sid2 = await ctx.hub.issueTaskSession("dev_s11", authFp);
      const initArgs = makeTaskArgs("const a = 1;", "const a = 2;", "src/math.mjs", SHA_A);
      const initCall = await callMcp(ctx.hub, TOOL_TASK, initArgs, { authFp, taskSessionId: sid1 });
      assert.ok(initCall.parsed?.external_summary?.taskGrantTag);
      const apId = initCall.parsed.approval_id;

      // Without explicit projectTaskConsent even with taskGrant:true -> 409
      assert.equal((await ctx.hub.decideApproval(apId, "approve", { taskGrant: true })).status, 409);

      // Approve 1+3 with explicit consent
      const approved = await ctx.hub.decideApproval(apId, "approve", { taskGrant: true, projectTaskConsent: true });
      assert.equal(approved.ok, true);
      assert.equal(rpcCalls[0].approvalContext.projectTaskConsent, true);
      assert.equal(rpcCalls[0].taskGrantContext.seq, 0);

      const pubGrant = (await ctx.hub.getStateSnapshot()).taskGrant;
      assert.equal(pubGrant.kind, "project_test");
      assert.equal(pubGrant.projectTaskEdits, true);
      assert.equal(pubGrant.remaining, 3);

      // Cross-session call does NOT reuse sid1's grant (queues a new pending approval)
      const cross = await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs("const c = 1;", "const c = 2;", "src/helper.mjs", SHA_B), {
        authFp,
        taskSessionId: sid2,
      });
      assert.equal(cross.parsed?.status, "APPROVAL_REQUIRED");
      assert.equal(rpcCalls.length, 1);

      // seq=1 changed file & sha inside authorized scope reuses active grant (no approvalContext)
      replyMode = "failed";
      const r1 = await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs("const b = 1;", "const b = 2;", "src/helper.mjs", SHA_B), {
        authFp,
        taskSessionId: sid1,
      });
      assert.equal(r1.res.isError, false);
      assert.deepEqual(r1.parsed, { status: "failed", passed: 2, failed: 1 });
      assert.equal(rpcCalls[1].approvalContext, undefined);
      assert.equal(rpcCalls[1].taskGrantContext.seq, 1);

      // Out-of-scope edit is strictly rejected without invoking RPC
      const badScope = await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs("const z = 1;", "const z = 2;", "tests/unit.test.mjs", SHA_A), {
        authFp,
        taskSessionId: sid1,
      });
      assert.equal(badScope.res.isError, true);
      assert.equal(rpcCalls.length, 2);

      // seq=2 error/infra result immediately revokes grant and omits source from audit
      replyMode = "malformed";
      const r2 = await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs("const d = 1;", "const d = 2;", "src/math.mjs", SHA_B), {
        authFp,
        taskSessionId: sid1,
      });
      assert.equal(r2.res.isError, true);
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null);
      assert.ok(revokes.some((m) => m.id === apId));

      // Verify S9 structured grantReuse metrics updated accurately without Proxy!
      const metrics = (await ctx.hub.getStateSnapshot()).automationMetrics;
      assert.equal(metrics.grantReuse.total, 2);
      assert.equal(metrics.grantReuse.executedOk, 1);
      assert.equal(metrics.grantReuse.executedError, 1);
      assert.equal(metrics.approvalDecisions.approvedWithTaskGrant, 1);
      assertNoSourceLeak(ctx.db.prepare("SELECT * FROM commands").all(), "grant-commands-audit");
      assertNoSourceLeak(metrics, "grant-metrics");

      // Scope / policiesHash change invalidates pending task approval
      const pendingBeforeCfg = (await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs(), { authFp, taskSessionId: sid1 })).parsed.approval_id;
      ctx.hub._applyHelloSchemas(makeSchemas({ allowTaskEdits: true, allowTaskGrant: true, scope: SCOPE_ALT, policiesHash: "ph_s11_v2" }));
      assert.equal((await ctx.hub.decideApproval(pendingBeforeCfg, "approve", { projectTaskConsent: true })).status, 409);

      // Revoking active grant explicitly clears it and notifies client
      const pActive = (await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs(), { authFp, taskSessionId: sid1 })).parsed.approval_id;
      replyMode = "passed";
      assert.equal((await ctx.hub.decideApproval(pActive, "approve", { taskGrant: true, projectTaskConsent: true })).ok, true);
      assert.equal((await ctx.hub.revokeTaskGrant(pActive)).ok, true);
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null);
      assert.ok(revokes.some((m) => m.id === pActive));
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 4. 1+3 variable-arg reuse, cross-session block, S9 metrics, revoke & config change");
  }

  // 5. Same-mount & expiry revocation (policiesHash change with identical scope invalidates pending)
  {
    const { ctx, authFp } = await setupTaskHub({ allowTaskGrant: true, policiesHash: "ph_mount_1" });
    try {
      const sid = await ctx.hub.issueTaskSession("dev_s11", authFp);
      const apId = (await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs(), { authFp, taskSessionId: sid })).parsed.approval_id;
      ctx.hub._applyHelloSchemas(makeSchemas({ allowTaskEdits: true, allowTaskGrant: true, scope: SCOPE, policiesHash: "ph_mount_2" }));
      assert.equal((await ctx.hub.decideApproval(apId, "approve", { projectTaskConsent: true })).status, 409);

      const apExp = (await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs(), { authFp, taskSessionId: sid })).parsed.approval_id;
      ctx.db.prepare("UPDATE approvals SET deadline_at = ? WHERE id = ?").run(Date.now() - 1000, apExp);
      ctx.hub._reconcileStaleApprovals(true);
      assert.equal((await ctx.hub.decideApproval(apExp, "approve", { projectTaskConsent: true })).status, 409);
      assert.equal(ctx.hub._ephemeralApprovals.peek(apExp), null);
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 5. policiesHash mount binding & expiry cleanup");
  }

  // 6. Hibernation survival for pending projectTaskPlan, active 1+3 grant, zero SQLite plaintext & alarm() expiry
  {
    const { ctx, authFp, rpcCalls, revokes } = await setupTaskHub({ allowTaskGrant: true });
    const origNow = Date.now;
    let fakeNow = origNow();
    try {
      Date.now = () => fakeNow;
      const sid = await ctx.hub.issueTaskSession("dev_s11", authFp);
      const pendingArgs = makeTaskArgs(SECRET_PATCH_TARGET, SECRET_PATCH_REPL, "src/math.mjs", SHA_A);
      const pCall = await callMcp(ctx.hub, TOOL_TASK, pendingArgs, { authFp, taskSessionId: sid });
      assert.equal(pCall.parsed?.status, "APPROVAL_REQUIRED");
      assert.ok(pCall.parsed?.external_summary?.taskGrantTag);
      const apId = pCall.parsed.approval_id;
      await ctx.hub._flushTgPersist();

      const assertSqlClean = (label) => {
        for (const tbl of ["kv", "approvals", "ephemeral_approvals", "commands"]) {
          const dump = JSON.stringify(ctx.db.prepare(`SELECT * FROM ${tbl}`).all());
          assert.equal(dump.includes(SECRET_PATCH_TARGET), false, `${label}: ${tbl} leaked target source`);
          assert.equal(dump.includes(SECRET_PATCH_REPL), false, `${label}: ${tbl} leaked replacement source`);
          assert.equal(dump.includes(KEY_TASK), false, `${label}: ${tbl} leaked KEY_TASK`);
          assert.equal(dump.includes(KEY_RUN), false, `${label}: ${tbl} leaked KEY_RUN`);
          assert.equal(dump.includes(sid), false, `${label}: ${tbl} leaked sessionId`);
        }
      };
      assertSqlClean("pending");

      // Hibernation reload #1 (same live WS connId): projectTaskPlan & taskGrantTag both survive
      ctx.reload();
      const snap1 = await ctx.hub.getStateSnapshot();
      const card1 = snap1.approvals.find((a) => a.id === apId);
      assert.deepEqual(card1?.external_summary?.projectTaskPlan, pendingArgs);
      assert.equal(typeof card1?.external_summary?.taskGrantTag, "string");

      const ok = await ctx.hub.decideApproval(apId, "approve", { taskGrant: true, projectTaskConsent: true });
      assert.equal(ok.ok, true);
      assert.equal(rpcCalls.length, 1);
      assert.equal(rpcCalls[0].approvalContext?.projectTaskConsent, true);
      assert.equal(rpcCalls[0].taskGrantContext?.seq, 0);
      await ctx.hub._flushTgPersist();
      assertSqlClean("active");

      // Hibernation reload #2 (same live WS connId): active 1+3 grant survives and seq=1 executes
      ctx.reload();
      const snap2 = await ctx.hub.getStateSnapshot();
      assert.equal(snap2.taskGrant?.id, apId);
      assert.equal(snap2.taskGrant?.projectTaskEdits, true);
      assert.equal(snap2.taskGrant?.remaining, 3);

      const r1 = await callMcp(ctx.hub, TOOL_TASK, makeTaskArgs("const x = 1;", "const x = 2;", "src/helper.mjs", SHA_B), {
        authFp,
        taskSessionId: sid,
      });
      assert.equal(r1.res.isError, false);
      assert.deepEqual(r1.parsed, { status: "passed", passed: 3, failed: 0 });
      assert.equal(rpcCalls.length, 2);
      assert.equal(rpcCalls[1].taskGrantContext?.seq, 1);
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant?.remaining, 2);
      assertSqlClean("after-seq1");

      // Advance clock past grant expiry -> reload() -> alarm() revokes active grant (no resurrection on next reload)
      fakeNow += 300_001;
      ctx.reload();
      await ctx.hub.alarm();
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null);
      assert.ok(revokes.some((m) => m.id === apId), "alarm expiry must emit task_grant_revoke");
      assertSqlClean("after-alarm");
      ctx.reload();
      assert.equal((await ctx.hub.getStateSnapshot()).taskGrant, null, "expired grant must not resurrect on reload");

      // Detaching live client clears connSealed and connId completely
      for (const ws of [...ctx.socketsByTag.get("client")]) await ctx.detachClient(ws);
      const tgKv = ctx.db.prepare("SELECT value FROM kv WHERE key = 'tg_state_v1'").get();
      const parsedTg = tgKv ? JSON.parse(tgKv.value) : null;
      assert.equal(parsedTg?.connSealed ?? null, null, "disconnect must clear connSealed");
      assert.equal(parsedTg?.connId ?? "", "", "disconnect must clear connId");
      assert.equal(parsedTg?.active ?? null, null, "expired alarm must clear active grant");
    } finally {
      Date.now = origNow;
      ctx.cleanup();
    }
    console.log("[PASS] 6. hibernation survival (projectTaskPlan, active 1+3, zero SQLite plaintext & alarm expiry)");
  }

  console.log("ALL S11 PROJECT_TASK WORKER TESTS PASSED!");
}

await runTests();
