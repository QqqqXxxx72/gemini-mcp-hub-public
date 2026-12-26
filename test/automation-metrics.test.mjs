// S9 automation metrics offline synthetic tests against real RelayHub DO + SQLite + mock WS.
// Runs directly via: node test/automation-metrics.test.mjs (no ports, no wrangler, no network).

import assert from "node:assert/strict";
import { randomToken, sha256Base64Url } from "../worker/crypto.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const KEY_PT = "11223344556677889900aabbccddeeff";
const KEY_EXT = "fedcba9876543210fedcba9876543210";
const ORIG_PT = "run_0123456789abcdef01234567";
const TOOL_PT = `verify__${ORIG_PT}`;
const VALID_SCOPE = "tests/unit.test.mjs\nsrc/math.mjs";
const PASSED_JSON = JSON.stringify({ status: "passed", passed: 2, failed: 0 });
const FAILED_JSON = JSON.stringify({ status: "failed", passed: 1, failed: 1 });
const SECRET_MARKER = "sk-proj-ULTRASECRET9876543210abcdef";

function assertInvariants(m, label = "") {
  const p = label ? `[${label}] ` : "";
  assert.equal(m.version, 1, `${p}version`);
  assert.equal(m.windowScope, "do_sqlite_bounded", `${p}windowScope`);
  assert.equal(m.persisted, true, `${p}persisted`);
  assert.equal(m.batchUnit, "top_level_mcp_call", `${p}batchUnit`);
  assert.ok(Number.isSafeInteger(m.windowStartedAt) && m.windowStartedAt > 0, `${p}windowStartedAt`);
  assert.deepEqual(m.taskLevelMetrics, { available: false, reason: "no_reliable_task_id" }, `${p}taskLevelMetrics`);
  assert.ok(Array.isArray(m.exclusions) && m.exclusions.includes("batch_tools") && m.exclusions.includes("polling"));

  assert.equal(
    m.requests.total,
    m.requests.initial + m.requests.approvalFetch + m.requests.grantReuse + m.requests.polling + m.requests.discovery,
    `${p}requests.total`
  );
  assert.equal(m.requests.initial, m.initial.total, `${p}requests.initial == initial.total`);
  assert.equal(
    m.initial.total,
    m.initial.pending +
      m.initial.executedOk +
      m.initial.executedError +
      m.initial.escalatedReceipt +
      m.initial.rejected +
      m.initial.error,
    `${p}initial.total outcomes`
  );
  assert.equal(
    m.initial.total,
    m.initial.byMode.auto + m.initial.byMode.bypass + m.initial.byMode.readonly + m.initial.byMode.other,
    `${p}initial.byMode`
  );
  assert.equal(
    m.batch.initial,
    m.batch.pending +
      m.batch.executedOk +
      m.batch.executedError +
      m.batch.escalatedReceipt +
      m.batch.rejected +
      m.batch.error,
    `${p}batch.initial`
  );
  assert.equal(m.requests.approvalFetch, m.approvalFetch.total, `${p}approvalFetch.total`);
  assert.equal(
    m.approvalFetch.total,
    m.approvalFetch.stillPending +
      m.approvalFetch.inProgress +
      m.approvalFetch.completedOk +
      m.approvalFetch.completedError +
      m.approvalFetch.rejected +
      m.approvalFetch.expired +
      m.approvalFetch.invalid +
      m.approvalFetch.blocked,
    `${p}approvalFetch breakdown`
  );
  assert.equal(
    m.approvalDecisions.total,
    m.approvalDecisions.approved +
      m.approvalDecisions.rejected +
      m.approvalDecisions.systemRejected +
      m.approvalDecisions.withdrawn +
      m.approvalDecisions.expired,
    `${p}approvalDecisions.total`
  );
  assert.ok(m.approvalDecisions.approvedWithTaskGrant <= m.approvalDecisions.approved, `${p}grant<=approved`);
  assert.equal(m.requests.grantReuse, m.grantReuse.total, `${p}grantReuse.total`);
  assert.equal(
    m.grantReuse.total,
    m.grantReuse.executedOk + m.grantReuse.executedError + m.grantReuse.rejected,
    `${p}grantReuse breakdown`
  );
  assert.equal(m.requests.polling, m.polling.total, `${p}polling.total`);
  assert.equal(m.polling.total, m.polling.ok + m.polling.error, `${p}polling breakdown`);
  assert.equal(m.requests.discovery, m.discovery.total, `${p}discovery.total`);
  assert.equal(m.discovery.total, m.discovery.ok + m.discovery.error, `${p}discovery breakdown`);
  assert.ok(m.sessionDiscovery && typeof m.sessionDiscovery === "object", `${p}sessionDiscovery present`);
  for (const k of ["issued", "header", "validated", "firstUse"]) {
    assert.ok(Number.isSafeInteger(m.sessionDiscovery[k]) && m.sessionDiscovery[k] >= 0, `${p}sessionDiscovery.${k}`);
  }
  assert.ok(m.sessionDiscovery.firstUse <= m.sessionDiscovery.issued, `${p}firstUse<=issued`);
  assert.ok(m.sessionDiscovery.firstUse <= m.sessionDiscovery.validated, `${p}firstUse<=validated`);
  assert.ok(m.sessionDiscovery.validated <= m.sessionDiscovery.header, `${p}validated<=header`);
  assert.ok(m.sessionDiscovery.header <= m.requests.discovery, `${p}header<=requests.discovery`);
  assert.equal(
    m.autoLowRisk.denominator,
    m.autoLowRisk.succeeded +
      m.autoLowRisk.failed +
      m.autoLowRisk.escalatedReceipt +
      m.autoLowRisk.pending +
      m.autoLowRisk.rejected +
      m.autoLowRisk.error,
    `${p}autoLowRisk.denominator`
  );
  if (m.autoLowRisk.denominator === 0) {
    assert.equal(m.autoLowRisk.rate, null, `${p}autoLowRisk.rate null`);
  } else {
    assert.equal(
      m.autoLowRisk.rate,
      Number((m.autoLowRisk.succeeded / m.autoLowRisk.denominator).toFixed(4)),
      `${p}autoLowRisk.rate formula`
    );
  }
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

function makeSchemas() {
  return {
    externalTools: [
      {
        name: "ro_ext__ping",
        description: "Read-only external ping",
        inputSchema: { type: "object", properties: { msg: { type: "string" } } },
        annotations: { readOnlyHint: true },
      },
      {
        name: "opaque_ext__act",
        description: "Unannotated external action",
        inputSchema: { type: "object", properties: { msg: { type: "string" } } },
      },
      {
        name: "docs__search",
        description: "Auto-approval external search",
        inputSchema: { type: "object", properties: { q: { type: "string" } } },
        annotations: { readOnlyHint: true },
      },
      {
        name: "ext__disabled",
        description: "Disabled external tool",
        inputSchema: { type: "object", properties: {} },
        annotations: { readOnlyHint: true },
      },
      {
        name: TOOL_PT,
        description: "Fixed sandbox project tests",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
        annotations: { readOnlyHint: false },
      },
    ],
    externalPolicies: {
      ro_ext__ping: {
        requireApproval: false,
        mandatoryApproval: false,
        approvalPolicy: "bypass",
        engine: "external",
        originalName: "ping",
        redactArgs: false,
        noBatch: false,
        timeoutSec: 30,
        serverId: "ro_ext",
      },
      opaque_ext__act: {
        requireApproval: false,
        mandatoryApproval: false,
        approvalPolicy: "bypass",
        engine: "external",
        originalName: "act",
        redactArgs: false,
        noBatch: false,
        timeoutSec: 30,
        serverId: "opaque_ext",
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
      ext__disabled: {
        requireApproval: false,
        mandatoryApproval: false,
        approvalPolicy: "bypass",
        engine: "external",
        originalName: "disabled",
        redactArgs: false,
        noBatch: false,
        timeoutSec: 30,
        serverId: "ext",
      },
      [TOOL_PT]: {
        requireApproval: true,
        mandatoryApproval: true,
        approvalPolicy: "always",
        engine: "project_test",
        originalName: ORIG_PT,
        redactArgs: false,
        noBatch: true,
        timeoutSec: 30,
        serverId: "unit",
        projectScope: VALID_SCOPE,
        taskGrantKey: KEY_PT,
      },
    },
    configuredServers: [
      { serverId: "ro_ext", transport: "http", url: "http://127.0.0.1:9/ro", enabled: true, status: "running" },
      { serverId: "opaque_ext", transport: "http", url: "http://127.0.0.1:9/op", enabled: true, status: "running" },
      { serverId: "docs", transport: "http", url: "http://127.0.0.1:9/docs", enabled: true, status: "running" },
      { serverId: "ext", transport: "http", url: "http://127.0.0.1:9/ext", enabled: true, status: "running" },
      { serverId: "unit", transport: "builtin_test", builtinEngine: "project_test", readOnlyConfig: true, enabled: true, status: "running" },
    ],
    toolsHash: "th_metrics",
    policiesHash: "ph_metrics",
  };
}

async function setupHub({ mode = "auto", caps = ["delta-hello", "cancel", "automation-stop", "diag-static-only"], onToolCall = null } = {}) {
  const ctx = await createTestRelayHub({ mode });
  const gwToken = `gw_${randomToken(12)}`;
  const tokHash = await sha256Base64Url(gwToken);
  await ctx.hub.syncAuthMeta({ deviceId: "dev_s9_metrics", tokenEpoch: 1000, gatewayTokenHash: tokHash, deleted: false });
  ctx.hub._applyHelloSchemas(makeSchemas());
  await ctx.hub.setExternalToolMode("ext__disabled", "disabled");
  await ctx.hub.setWorkspaces([{ path: "D:\\ws\\repo", enabled: true, readOnly: false }]);
  const auth = await ctx.hub.verifyMcpRequest("dev_s9_metrics", { type: "gateway_token_or_legacy", token: gwToken }, "127.0.0.1");
  ctx.attachClient({
    caps,
    onSend(msg, _raw, sock) {
      if (!msg || msg.type !== "tool_call") return;
      if (typeof onToolCall === "function") {
        const handled = onToolCall(msg, sock, ctx.hub);
        if (handled === true) return;
      }
      queueMicrotask(() => {
        void ctx.hub.webSocketMessage(
          sock,
          JSON.stringify({
            type: "tool_result",
            id: msg.id,
            ok: true,
            text: `APPROVAL_REQUIRED JOB_RUNNING taskGrant REJECTED ERROR ${SECRET_MARKER}`,
            meta: {},
          })
        );
      });
    },
  });
  return { ctx, authFp: auth.authFp };
}

async function runTests() {
  // 1. Exposure boundary, snapshot contract, initial window, reset on purgeAll & zero leak
  {
    const { ctx, authFp } = await setupHub({ mode: "auto" });
    try {
      const snap0 = await ctx.hub.getStateSnapshot();
      assert.ok(snap0.automationMetrics && typeof snap0.automationMetrics === "object", "snapshot must expose automationMetrics");
      assertInvariants(snap0.automationMetrics, "empty");
      assert.equal(snap0.automationMetrics.requests.total, 0);
      assert.equal(snap0.automationMetrics.autoLowRisk.rate, null);

      const meta = await ctx.hub.getStateMeta();
      assert.equal("automationMetrics" in meta, false, "getStateMeta must omit automationMetrics");

      const tools = await ctx.hub.mcpTools();
      assert.equal(JSON.stringify(tools).includes("automationMetrics"), false, "MCP tools must not expose automationMetrics");

      await callMcp(ctx.hub, "read_file", { path: "src/secret.txt" });
      const snap1 = await ctx.hub.getStateSnapshot();
      assert.equal(snap1.automationMetrics.requests.total, 1);
      const serialized = JSON.stringify(snap1.automationMetrics);
      for (const forbidden of [
        SECRET_MARKER,
        "dev_s9_metrics",
        "src/secret.txt",
        "read_file",
        "APPROVAL_REQUIRED",
        "JOB_RUNNING",
        "taskGrant",
      ]) {
        assert.equal(serialized.includes(forbidden), false, `automationMetrics leaked '${forbidden}'`);
      }

      // Fixed-size bounded kv entry persisted (no separate metrics table, zero leaked secrets/paths)
      const tables = ctx.db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
      assert.equal(tables.some((t) => /metric/i.test(t)), false);
      const metricKvRow = ctx.db.prepare("SELECT value FROM kv WHERE key = 'automation_metrics_v1'").get();
      assert.ok(metricKvRow, "automation_metrics_v1 must be persisted in kv");
      for (const forbidden of [SECRET_MARKER, "dev_s9_metrics", "src/secret.txt", "read_file"]) {
        assert.equal(metricKvRow.value.includes(forbidden), false, `persisted metrics leaked '${forbidden}'`);
      }

      // DO hibernation reload PRESERVES counters & windowStartedAt
      const winBefore = snap1.automationMetrics.windowStartedAt;
      const reloaded = ctx.reload();
      const snapReloaded = await reloaded.getStateSnapshot();
      assert.equal(snapReloaded.automationMetrics.requests.total, 1);
      assert.equal(snapReloaded.automationMetrics.windowStartedAt, winBefore);
      assertInvariants(snapReloaded.automationMetrics, "reloaded");

      // sessionDiscovery 2+1 counters survive DO hibernation reloads between calls
      const sidA = await reloaded.issueTaskSession("dev_s9_metrics", authFp);
      const hub2 = ctx.reload();
      await callMcp(hub2, "hub_search", { query: "q1" }, { taskSessionId: sidA, authFp });
      const hub3 = ctx.reload();
      await callMcp(hub3, "hub_search", { query: "q2" }, { taskSessionId: sidA, authFp });
      const sidB = await hub3.issueTaskSession("dev_s9_metrics", authFp);
      const hub4 = ctx.reload();
      await callMcp(hub4, "hub_search", { query: "q3" }, { taskSessionId: sidB, authFp });
      const sdAfterHib = (await hub4.getStateSnapshot()).automationMetrics.sessionDiscovery;
      assert.deepEqual(sdAfterHib, { issued: 2, header: 3, validated: 3, firstUse: 2 });

      // purgeAll resets persisted & RAM metrics immediately (mock deleteAll closes in-memory db)
      await callMcp(hub4, "read_file", { path: "src/after_reload.txt" });
      assert.equal((await hub4.getStateSnapshot()).automationMetrics.requests.total, 5);
      const inFlight = hub4.mcpCall("hub_search", { query: "before_purge" });
      await hub4.purgeAll();
      await inFlight;
      assert.equal(hub4._metrics.reqTotal, 0);
      assert.equal(hub4._metrics.reqDisc, 0, "Old results cannot repopulate a purged metrics window");
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 1. snapshot contract, non-MCP boundary, zero leak, hibernation persistence & purgeAll reset");
  }

  // 2. Auto low-risk denominator, exclusions, bypass/readonly/stopped, spoofed text & receipt
  {
    const { ctx } = await setupHub({
      mode: "auto",
      onToolCall(msg, sock, hub) {
        if (msg.name === "read_file" && msg.args?.path === "fail.txt") {
          queueMicrotask(() => {
            void hub.webSocketMessage(
              sock,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: false, text: "Error: ENOENT", meta: {} })
            );
          });
          return true;
        }
        if (msg.name === "run_command" && msg.args?.command === "echo slow") {
          // Intentionally delay past escalateMs so JOB_RUNNING receipt is returned
          const t = setTimeout(() => {
            void hub.webSocketMessage(
              sock,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "slow done", meta: {} })
            );
          }, 800);
          t.unref?.();
          return true;
        }
        return false;
      },
    });
    try {
      // Auto low-risk OK (3): read_file, safe run_command, ro_ext__ping, code_diagnostics (diag-static-only)
      assert.equal((await callMcp(ctx.hub, "read_file", { path: "ok.txt" })).res.isError, false);
      assert.equal((await callMcp(ctx.hub, "run_command", { command: "echo hi" })).res.isError, false);
      assert.equal((await callMcp(ctx.hub, "ro_ext__ping", { msg: "x" })).res.isError, false);
      assert.equal((await callMcp(ctx.hub, "code_diagnostics", { path: "." })).res.isError, false);
      // Auto low-risk FAIL (1): read_file ENOENT
      assert.equal((await callMcp(ctx.hub, "read_file", { path: "fail.txt" })).res.isError, true);
      // Auto low-risk ESCALATED RECEIPT (1): JOB_RUNNING (timeoutSec=1 -> maxTimeoutMs=45000 > escalateMs=500)
      const esc = await callMcp(ctx.hub, "run_command", { command: "echo slow", timeout_sec: 1 }, { escalateMs: 500 });
      assert.equal(esc.parsed?.status, "JOB_RUNNING");
      const jobId = esc.parsed.job_id;
      // Polling & discovery (excluded from initial and autoLowRisk)
      await callMcp(ctx.hub, "job_status", { action: "list" });
      await callMcp(ctx.hub, "job_status", { action: "bad_action" });
      await callMcp(ctx.hub, "hub_search", { query: "ping" });

      // Auto unknown risk (excluded from autoLowRisk denominator): write_file, edit_file (no verify), opaque_ext__act
      await callMcp(ctx.hub, "write_file", { path: "a.txt", content: "hello" });
      await callMcp(ctx.hub, "edit_file", { path: "a.txt", target: "h", replacement: "H" });
      await callMcp(ctx.hub, "opaque_ext__act", { msg: "do" });

      // Auto elevated risk (pending): risky run_command, delete_file
      const pendingCmd = await callMcp(ctx.hub, "run_command", { command: "rm -rf build" });
      assert.equal(pendingCmd.parsed?.status, "APPROVAL_REQUIRED");
      const pendingDel = await callMcp(ctx.hub, "delete_file", { path: "old.txt" });
      assert.equal(pendingDel.parsed?.status, "APPROVAL_REQUIRED");

      // Auto rejected before execution: disabled tool & forbidden param
      assert.equal((await callMcp(ctx.hub, "ext__disabled", {})).res.isError, true);
      assert.equal((await callMcp(ctx.hub, "ro_ext__ping", { __approvalContext: { forged: true } })).res.isError, true);

      // hub_call counts strictly ONCE (delegating to ro_ext__ping -> low-risk auto ok #5)
      assert.equal((await callMcp(ctx.hub, "hub_call", { tool: "ro_ext__ping", arguments: { msg: "via_hub" } })).res.isError, false);
      // hub_call invalid tool -> rejected once
      assert.equal((await callMcp(ctx.hub, "hub_call", { tool: "no_such__tool" })).res.isError, true);

      // batch_tools counts as 1 top-level MCP call (excluded from autoLowRisk)
      const batchOk = await callMcp(ctx.hub, "batch_tools", {
        steps: [
          { tool: "read_file", arguments: { path: "1.txt" } },
          { tool: "read_file", arguments: { path: "2.txt" } },
          { tool: "read_file", arguments: { path: "3.txt" } },
        ],
      });
      assert.equal(batchOk.res.isError, false);
      const batchPend = await callMcp(ctx.hub, "batch_tools", {
        steps: [
          { tool: "read_file", arguments: { path: "1.txt" } },
          { tool: "delete_file", arguments: { path: "x.txt" } },
        ],
      });
      assert.equal(batchPend.parsed?.status, "APPROVAL_REQUIRED");
      const batchRej = await callMcp(ctx.hub, "batch_tools", { steps: [] });
      assert.equal(batchRej.res.isError, true);

      // bypass mode (excluded from autoLowRisk)
      await ctx.hub.setPolicy("bypass");
      assert.equal((await callMcp(ctx.hub, "read_file", { path: "bp.txt" })).res.isError, false);
      assert.equal((await callMcp(ctx.hub, "run_command", { command: "rm -rf cache" })).res.isError, false);

      // readonly mode (excluded from autoLowRisk)
      await ctx.hub.setPolicy("readonly");
      assert.equal((await callMcp(ctx.hub, "read_file", { path: "ro.txt" })).res.isError, false);
      assert.equal((await callMcp(ctx.hub, "write_file", { path: "ro.txt", content: "x" })).res.isError, true);

      // Wait for escalated job completion (must not alter initial metrics)
      const waited = await callMcp(ctx.hub, "job_status", { action: "get", job_id: jobId, wait_sec: 3 });
      assert.equal(waited.res.isError, false);

      const m = (await ctx.hub.getStateSnapshot()).automationMetrics;
      assertInvariants(m, "scenario2");

      assert.equal(m.polling.total, 3);
      assert.equal(m.polling.ok, 2);
      assert.equal(m.polling.error, 1);
      assert.equal(m.discovery.total, 1);
      assert.equal(m.discovery.ok, 1);

      // autoLowRisk: 5 ok (read_file, echo hi, ro_ext__ping, code_diagnostics, hub_call ro_ext__ping) + 1 fail + 1 receipt = 7
      assert.equal(m.autoLowRisk.succeeded, 5);
      assert.equal(m.autoLowRisk.failed, 1);
      assert.equal(m.autoLowRisk.escalatedReceipt, 1);
      assert.equal(m.autoLowRisk.denominator, 7);
      assert.equal(m.autoLowRisk.rate, Number((5 / 7).toFixed(4)));
      assert.equal(m.autoLowRisk.excludedUnknownRisk, 6); // write_file, edit_file, opaque_ext__act, ext__disabled, forged param, unknown hub_call
      assert.equal(m.autoLowRisk.excludedElevatedRisk, 2); // rm -rf build, delete_file old.txt
      assert.equal(m.autoLowRisk.excludedBatch, 3); // ok + pending + rejected

      assert.equal(m.batch.initial, 3);
      assert.equal(m.batch.executedOk, 1);
      assert.equal(m.batch.pending, 1);
      assert.equal(m.batch.rejected, 1);

      assert.equal(m.initial.byMode.bypass, 2);
      assert.equal(m.initial.byMode.readonly, 2);
      assert.equal(m.initial.byMode.auto, 18); // 7 low + 6 unknown + 2 elevated + 3 batch
      assert.equal(m.initial.escalatedReceipt, 1);

      // Fixed size check after adding many more requests
      const keysBefore = Object.keys(m).sort();
      const sizeBefore = JSON.stringify(m).length;
      for (let i = 0; i < 30; i++) {
        await callMcp(ctx.hub, "read_file", { path: `many_${i}.txt` });
      }
      const mAfter = (await ctx.hub.getStateSnapshot()).automationMetrics;
      assertInvariants(mAfter, "after30");
      assert.deepEqual(Object.keys(mAfter).sort(), keysBefore);
      assert.ok(Math.abs(JSON.stringify(mAfter).length - sizeBefore) <= 10, "metrics snapshot size must stay bounded");
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 2. auto low-risk rate, exclusions, bypass/readonly, hub_call, batch_tools, spoofed text & JOB_RUNNING receipt");
  }

  // 3. code_diagnostics without diag-static-only is excluded as unknown risk
  {
    const { ctx } = await setupHub({ mode: "auto", caps: ["delta-hello", "cancel", "automation-stop"] });
    try {
      await callMcp(ctx.hub, "code_diagnostics", { path: "." });
      const m = (await ctx.hub.getStateSnapshot()).automationMetrics;
      assertInvariants(m, "diag-no-cap");
      assert.equal(m.autoLowRisk.denominator, 0);
      assert.equal(m.autoLowRisk.excludedUnknownRisk, 1);
      assert.equal(m.initial.executedOk, 1);
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 3. legacy code_diagnostics excluded as unknown risk");
  }

  // 4. Approval decisions (once per approval), approvalFetch states, stop/kickUi withdrawal & expiry
  {
    let releaseHoldDel = null;
    const { ctx } = await setupHub({
      mode: "auto",
      onToolCall(msg, sock, hub) {
        if (msg.name === "delete_file" && msg.args?.path === "fail_del.txt") {
          queueMicrotask(() => {
            void hub.webSocketMessage(
              sock,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: false, text: "Error: locked", meta: {} })
            );
          });
          return true;
        }
        if (msg.name === "delete_file" && msg.args?.path === "hold_del.txt") {
          releaseHoldDel = () => {
            void hub.webSocketMessage(
              sock,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "deleted", meta: {} })
            );
          };
          return true;
        }
        return false;
      },
    });
    try {
      const a1 = (await callMcp(ctx.hub, "delete_file", { path: "ok_del.txt" })).parsed.approval_id;
      const a2 = (await callMcp(ctx.hub, "delete_file", { path: "fail_del.txt" })).parsed.approval_id;
      const a3 = (await callMcp(ctx.hub, "delete_file", { path: "rej_del.txt" })).parsed.approval_id;
      const a4 = (await callMcp(ctx.hub, "delete_file", { path: "sysrej_del.txt" })).parsed.approval_id;
      const a5 = (await callMcp(ctx.hub, "delete_file", { path: "exp_del.txt" })).parsed.approval_id;
      const a6 = (await callMcp(ctx.hub, "delete_file", { path: "wd_del.txt" })).parsed.approval_id;
      const a7 = (await callMcp(ctx.hub, "delete_file", { path: "hold_del.txt" })).parsed.approval_id;

      // Still pending fetch
      await callMcp(ctx.hub, "delete_file", { approval_id: a1 });
      // Approve a1 + duplicate approve (409)
      assert.equal((await ctx.hub.decideApproval(a1, "approve")).ok, true);
      assert.equal((await ctx.hub.decideApproval(a1, "approve")).status, 409);
      await callMcp(ctx.hub, "delete_file", { approval_id: a1 }); // completedOk

      // In-progress fetch while a7 is executing
      const holdPromise = ctx.hub.decideApproval(a7, "approve");
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(releaseHoldDel);
      const inProg = await callMcp(ctx.hub, "delete_file", { approval_id: a7 });
      assert.equal(inProg.parsed?.status, "APPROVAL_IN_PROGRESS");
      releaseHoldDel();
      assert.equal((await holdPromise).ok, true);

      // Approve a2 (client returns ok:false) -> completedError on fetch
      assert.equal((await ctx.hub.decideApproval(a2, "approve")).ok, true);
      await callMcp(ctx.hub, "delete_file", { approval_id: a2 }); // completedError

      // Human reject a3 + duplicate reject (409)
      assert.equal((await ctx.hub.decideApproval(a3, "reject")).ok, true);
      assert.equal((await ctx.hub.decideApproval(a3, "reject")).status, 409);
      await callMcp(ctx.hub, "delete_file", { approval_id: a3 }); // rejected

      // System reject a4 (tampered display row triggers integrity failure)
      ctx.db.prepare("UPDATE approvals SET reason = 'tampered' WHERE id = ?").run(a4);
      assert.equal((await ctx.hub.decideApproval(a4, "approve")).status, 409);
      assert.equal((await ctx.hub.decideApproval(a4, "approve")).status, 409);

      // Expire a5 via deadline_at in the past
      ctx.db.prepare("UPDATE approvals SET deadline_at = ? WHERE id = ?").run(Date.now() - 1000, a5);
      ctx.hub._reconcileStaleApprovals(true);
      await callMcp(ctx.hub, "delete_file", { approval_id: a5 }); // expired

      // Unknown approval_id & hub_call approval_id mismatch
      await callMcp(ctx.hub, "delete_file", { approval_id: "apr_missing" });
      await callMcp(ctx.hub, "hub_call", { tool: "docs__search", arguments: { approval_id: a1 } }); // kind mismatch -> invalid

      // Withdraw a6 via kickUi
      await ctx.hub.kickUi();
      assert.equal((await ctx.hub.decideApproval(a6, "approve")).status, 409);

      // Stop automation: approving a newly-invalidated/stopped row stays 409 without counting as a decision
      const a8 = (await callMcp(ctx.hub, "delete_file", { path: "stop_del.txt" })).parsed.approval_id;
      await ctx.hub.stopAllAutomation("test stop");
      assert.equal((await ctx.hub.decideApproval(a8, "approve")).status, 409);
      // Stopped MCP call (initial.byMode.other + rejected) & approval fetch blocked while stopped
      await callMcp(ctx.hub, "read_file", { path: "blocked.txt" });
      await callMcp(ctx.hub, "delete_file", { approval_id: a1 });

      const m = (await ctx.hub.getStateSnapshot()).automationMetrics;
      assertInvariants(m, "approvals");
      assert.equal(m.initial.pending, 8);
      assert.equal(m.initial.byMode.other, 1);
      assert.equal(m.initial.rejected, 1);
      assert.equal(m.autoLowRisk.denominator, 0);

      assert.equal(m.approvalDecisions.approved, 3);
      assert.equal(m.approvalDecisions.approvedWithTaskGrant, 0);
      assert.equal(m.approvalDecisions.rejected, 1);
      assert.equal(m.approvalDecisions.systemRejected, 1);
      assert.equal(m.approvalDecisions.expired, 1);
      assert.equal(m.approvalDecisions.withdrawn, 2);
      assert.equal(m.approvalDecisions.total, 8);

      assert.equal(m.approvalFetch.stillPending, 1);
      assert.equal(m.approvalFetch.inProgress, 1);
      assert.equal(m.approvalFetch.completedOk, 1);
      assert.equal(m.approvalFetch.completedError, 1);
      assert.equal(m.approvalFetch.rejected, 1);
      assert.equal(m.approvalFetch.expired, 1);
      assert.equal(m.approvalFetch.invalid, 2);
      assert.equal(m.approvalFetch.blocked, 1);
      assert.equal(m.approvalFetch.total, 9);
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 4. once-per-approval decisions, approvalFetch states, expiry, withdrawal & stopped calls");
  }

  // 5. Task grant reuse: ok, concurrent rejection, project_test valid failure vs malformed error
  {
    let ptMode = "passed";
    let releaseRepeat = null;
    const { ctx, authFp } = await setupHub({
      mode: "auto",
      onToolCall(msg, sock, hub) {
        if (msg.name !== TOOL_PT) return false;
        if (ptMode === "hold") {
          releaseRepeat = () => {
            void hub.webSocketMessage(
              sock,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: PASSED_JSON, meta: {} })
            );
          };
          return true;
        }
        const text = ptMode === "passed" ? PASSED_JSON : ptMode === "failed" ? FAILED_JSON : "not-json";
        queueMicrotask(() => {
          void hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text, meta: {} }));
        });
        return true;
      },
    });
    try {
      const sid = await ctx.hub.issueTaskSession("dev_s9_metrics", authFp);
      const ptAp = await callMcp(ctx.hub, TOOL_PT, {}, { authFp, taskSessionId: sid });
      assert.equal(ptAp.parsed?.status, "APPROVAL_REQUIRED");
      // Extra args rejected on project_test approval_id fetch -> approvalFetch.blocked
      assert.equal((await callMcp(ctx.hub, TOOL_PT, { approval_id: ptAp.parsed.approval_id, extra: 1 })).res.isError, true);

      assert.equal((await ctx.hub.decideApproval(ptAp.parsed.approval_id, "approve", { taskGrant: true })).ok, true);

      // Repeat seq=1 held to trigger concurrent reuse rejection
      ptMode = "hold";
      const p1 = callMcp(ctx.hub, TOOL_PT, {}, { authFp, taskSessionId: sid });
      await new Promise((r) => setTimeout(r, 15));
      const concurrent = await callMcp(ctx.hub, TOOL_PT, {}, { authFp, taskSessionId: sid });
      assert.equal(concurrent.res.isError, true);
      releaseRepeat();
      assert.equal((await p1).res.isError, false);

      // Repeat seq=2 valid test failure (RPC ok=true, structured failed) -> grantReuse.executedOk
      ptMode = "failed";
      assert.equal((await callMcp(ctx.hub, TOOL_PT, {}, { authFp, taskSessionId: sid })).res.isError, false);

      // Repeat seq=3 malformed payload -> grantReuse.executedError & revoked
      ptMode = "malformed";
      await callMcp(ctx.hub, TOOL_PT, {}, { authFp, taskSessionId: sid });

      const m = (await ctx.hub.getStateSnapshot()).automationMetrics;
      assertInvariants(m, "taskGrant");
      assert.equal(m.initial.pending, 1);
      assert.equal(m.approvalDecisions.approved, 1);
      assert.equal(m.approvalDecisions.approvedWithTaskGrant, 1);
      assert.equal(m.approvalFetch.blocked, 1);
      assert.equal(m.grantReuse.total, 4);
      assert.equal(m.grantReuse.executedOk, 2);
      assert.equal(m.grantReuse.executedError, 1);
      assert.equal(m.grantReuse.rejected, 1);
      assert.equal(m.autoLowRisk.denominator, 0);
      assert.equal(m.autoLowRisk.excludedElevatedRisk, 1);
    } finally {
      ctx.cleanup();
    }
    console.log("[PASS] 5. task grant reuse ok, concurrent rejection, valid test failure & malformed error");
  }

  // 6. sessionDiscovery: old host, concurrent same session, independent session, expired/ended, zero side effects & zero extra hashing
  {
    const { ctx, authFp } = await setupHub({ mode: "auto" });
    const origDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
    let digestCalls = 0;
    globalThis.crypto.subtle.digest = (...a) => {
      digestCalls++;
      return origDigest(...a);
    };
    try {
      // Old host: no session header and whitespace header -> unchanged response, 0 hashes, 0 header counts
      const baseline = await callMcp(ctx.hub, "hub_search", { query: "ping" });
      const wsRes = await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: "   ", authFp });
      assert.deepEqual(wsRes.res, baseline.res);
      assert.equal(digestCalls, 0, "headerless/empty hub_search must not hash");

      // Invalid/foreign/oversized headers -> header+3, validated+0, firstUse+0
      const fakeSid = "ts_nonexistent_secret_marker_xyz";
      const rFake = await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: fakeSid, authFp });
      const rWrongCred = await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: fakeSid, authFp: "" });
      const rLong = await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: `ts_${"a".repeat(140)}`, authFp });
      assert.deepEqual(rFake.res, baseline.res);
      assert.deepEqual(rWrongCred.res, baseline.res);
      assert.deepEqual(rLong.res, baseline.res);

      // Two independent sessions plus a separate expiry fixture.
      const sessA = await ctx.hub.issueTaskSession("dev_s9_metrics", authFp);
      const sessB = await ctx.hub.issueTaskSession("dev_s9_metrics", authFp);
      const sessExp = await ctx.hub.issueTaskSession("dev_s9_metrics", authFp);
      assert.ok(sessA && sessB && sessExp && sessA !== sessB && sessA !== sessExp);

      // Observation must never turn successful read-only discovery into an error.
      const countingDigest = globalThis.crypto.subtle.digest;
      try {
        globalThis.crypto.subtle.digest = async () => { throw new Error("synthetic observation failure"); };
        const probe = await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessA, authFp });
        assert.deepEqual(probe.res, baseline.res);
      } finally {
        globalThis.crypto.subtle.digest = countingDigest;
      }

      // Non-discovery built-in with taskSessionId must NOT perform extra hashing
      digestCalls = 0;
      assert.equal((await callMcp(ctx.hub, "read_file", { path: "a.txt" }, { taskSessionId: sessA, authFp })).res.isError, false);
      assert.equal(digestCalls, 0, "non-discovery tool must not hash session for discovery metrics");

      // Concurrent same-session hub_search calls -> header+2, validated+2, firstUse+1
      const [c1, c2] = await Promise.all([
        callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessA, authFp }),
        callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessA, authFp }),
      ]);
      assert.deepEqual(c1.res, baseline.res);
      assert.deepEqual(c2.res, baseline.res);

      // Independent session B (twice) -> header+2, validated+2, firstUse+1
      await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessB, authFp });
      await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessB, authFp });

      // Ended session A -> header+1, validated+0, firstUse+0
      assert.equal((await ctx.hub.endTaskSession(sessA, authFp)).ok, true);
      await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessA, authFp });

      // Expired session with dummy active grant reference -> header+1, validated+0, firstUse+0 AND zero mutation/revocation
      const expHash = await sha256Base64Url(sessExp);
      const expEntry = ctx.hub._tg.sessions.get(expHash);
      assert.ok(expEntry);
      expEntry.expiresAt = Date.now() - 1000;
      const sentinelGrant = { id: "apr_sentinel", sessionHash: expHash, expiresAt: Date.now() + 60_000, status: "active" };
      ctx.hub._tg.active = sentinelGrant;
      await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessExp, authFp });
      assert.equal(ctx.hub._tg.sessions.has(expHash), true, "observeSessionDiscovery must not delete expired session");
      assert.equal(ctx.hub._tg.active, sentinelGrant, "observeSessionDiscovery must not revoke active grant");
      ctx.hub._tg.active = null;

      // Wrong authFp on valid live session B -> header+1, validated+0, firstUse+0
      await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessB, authFp: "wrong-fp" });

      // Blocked hub_search while automation stopped -> discovery.error+1, sessionDiscovery unchanged
      await ctx.hub.stopAllAutomation("metrics test");
      const stoppedSearch = await callMcp(ctx.hub, "hub_search", { query: "ping" }, { taskSessionId: sessB, authFp });
      assert.equal(stoppedSearch.res.isError, true);

      const m = (await ctx.hub.getStateSnapshot()).automationMetrics;
      assertInvariants(m, "sessionDiscovery");
      assert.equal(m.requests.discovery, 14);
      assert.equal(m.discovery.ok, 13);
      assert.equal(m.discovery.error, 1);
      assert.deepEqual(m.sessionDiscovery, {
        issued: 3,
        header: 11,
        validated: 4,
        firstUse: 2,
      });

      const serialized = JSON.stringify(m);
      for (const secret of [sessA, sessB, sessExp, fakeSid, authFp]) {
        assert.equal(serialized.includes(secret), false, `sessionDiscovery leaked '${secret}'`);
      }
      assert.equal("seenDiscovery" in m.sessionDiscovery, false);
    } finally {
      globalThis.crypto.subtle.digest = origDigest;
      ctx.cleanup();
    }
    console.log("[PASS] 6. sessionDiscovery counts, concurrency, expiry/end zero side effects, zero hashing & zero leak");
  }

  console.log("ALL S9 AUTOMATION METRICS TESTS PASSED!");
}

await runTests();
