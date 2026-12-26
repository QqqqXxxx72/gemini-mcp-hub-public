// S2 Batch 1: Per-device persistent emergency automation stop latch tests.
// Runs offline via: node test/automation-stop.test.mjs (in-memory DO SQLite + loopback mock WS + mock DOM).

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { handleAdminRoutes } from "../worker/admin-routes.mjs";
import { createSessionCookie } from "../worker/crypto.mjs";
import { runClient } from "../client/index.mjs";
import { FakeConsoleWs, createConsoleHarness, makeJsonRes } from "./helpers/mock-dom.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const SYNTH_SESSION_SECRET = "synth_s2_stop_session_secret_at_least_32_chars";

function parseMcpJson(mcpRes) {
  return JSON.parse(mcpRes.content[0].text);
}

function attachResponder(doHost, counter, { caps = ["cancel", "automation-stop", "diag-static-only"], handler = null } = {}) {
  return doHost.attachClient({
    caps,
    onSend(msg, _raw, ws) {
      if (!msg) return;
      if (msg.type === "tool_cancel") {
        counter.cancels.push(msg);
        return;
      }
      if (msg.type === "automation_stop") {
        counter.stops.push(msg);
        return;
      }
      if (msg.type === "tool_call") {
        counter.calls.push(msg);
        if (handler) {
          handler(msg, ws, doHost);
          return;
        }
        queueMicrotask(() => {
          void doHost.hub.webSocketMessage(
            ws,
            JSON.stringify({
              type: "tool_result",
              id: msg.id,
              ok: true,
              text: `ok:${msg.name}`,
              meta: { exitCode: 0, stdout: "ok", stderr: "" },
            })
          );
        });
      }
    },
  });
}

function makeCounter() {
  return { calls: [], cancels: [], stops: [] };
}

function seedExternalTool(doHost, { name = "ext__ping", serverId = "ext", engine = "external", requireApproval = false, mandatoryApproval = false } = {}) {
  doHost.hub._setKv("externalTools", [
    {
      name,
      description: "synthetic external tool",
      inputSchema: { type: "object", properties: { reason: { type: "string" } } },
    },
  ]);
  doHost.hub._setKv("externalPolicies", {
    [name]: {
      serverId,
      engine,
      originalName: name.includes("__") ? name.slice(name.indexOf("__") + 2) : name,
      requireApproval,
      mandatoryApproval,
      approvalPolicy: mandatoryApproval ? "always" : (requireApproval ? "auto" : "bypass"),
      timeoutSec: 30,
      redactArgs: engine === "ego",
      noBatch: mandatoryApproval,
    },
  });
}

async function testTwoDevicesIsolationAndAllBlockedPaths() {
  const devA = await createTestRelayHub({ deviceId: "dev_stop_a", mode: "auto" });
  const devB = await createTestRelayHub({ deviceId: "dev_stop_b", mode: "auto" });
  const cntA = makeCounter();
  const cntB = makeCounter();
  try {
    devA.hub._setKv("workspaces", [{ path: "C:/ws-a", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }]);
    devB.hub._setKv("workspaces", [{ path: "C:/ws-b", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }]);
    seedExternalTool(devA);
    seedExternalTool(devB);
    attachResponder(devA, cntA);
    attachResponder(devB, cntB);

    // Pre-stop baseline call succeeds on A
    const preA = await devA.hub.mcpCall("read_file", { path: "a.txt" });
    assert.equal(preA.isError, false);
    assert.equal(cntA.calls.length, 1);

    // Stop device A
    const stopRes = await devA.hub.stopAllAutomation("synthetic drill");
    assert.equal(stopRes.ok, true);
    assert.equal(stopRes.alreadyStopped, false);
    assert.equal(stopRes.automationStop.active, true);
    assert.equal(stopRes.automationStop.epoch, 1);
    assert.equal(devA.hub._getKv("mode"), "auto", "stop lock must remain independent of readonly/auto/bypass mode");

    const callsBeforeBlocked = cntA.calls.length;

    // Direct read, write, command, diagnostics, hub_call, external, batch, job_status, rollback, hub mutations all blocked
    for (const [tool, args] of [
      ["read_file", { path: "a.txt" }],
      ["edit_file", { path: "a.txt", target: "x", replacement: "y" }],
      ["run_command", { command: "pwd", reason: "check" }],
      ["code_diagnostics", { path: "." }],
      ["hub_call", { tool: "ext__ping", arguments: {} }],
      ["ext__ping", {}],
      ["batch_tools", { steps: [{ tool: "read_file", arguments: { path: "a.txt" } }] }],
      ["job_status", { action: "list" }],
    ]) {
      const r = await devA.hub.mcpCall(tool, args);
      assert.equal(r.isError, true, `${tool} must be blocked while stopped`);
      assert.match(r.content[0].text, /AUTOMATION STOPPED/i, `${tool} error must mention AUTOMATION STOPPED`);
    }

    const rbRes = await devA.hub.rollbackCheckpoint("chk_abcdef");
    assert.equal(rbRes.ok, false);
    assert.equal(rbRes.status, 409);
    assert.match(rbRes.error, /AUTOMATION STOPPED/i);

    const upRes = await devA.hub.upsertExternalServer("srv1", { transport: "stdio", command: "node" });
    assert.equal(upRes.ok, false);
    assert.equal(upRes.status, 409);

    const delRes = await devA.hub.deleteExternalServer("srv1");
    assert.equal(delRes.ok, false);
    assert.equal(delRes.status, 409);

    const relRes = await devA.hub.reloadExternalServer("srv1");
    assert.equal(relRes.ok, false);
    assert.equal(relRes.status, 409);

    assert.equal(cntA.calls.length, callsBeforeBlocked, "stopped device business tool calls must NOT increase");

    // Device B remains completely unaffected
    const resB = await devB.hub.mcpCall("read_file", { path: "b.txt" });
    assert.equal(resB.isError, false);
    const resBExt = await devB.hub.mcpCall("hub_call", { tool: "ext__ping", arguments: {} });
    assert.equal(resBExt.isError, false);
    assert.equal(cntB.calls.length, 2);
    assert.equal((await devB.hub.getStateMeta()).automationStop.active, false);

    // Repeat stop is safe & idempotent
    const stop2 = await devA.hub.stopAllAutomation("second press");
    assert.equal(stop2.ok, true);
    assert.equal(stop2.alreadyStopped, true);
    assert.equal(stop2.automationStop.stoppedAt, stopRes.automationStop.stoppedAt);
    assert.equal(stop2.automationStop.epoch, stopRes.automationStop.epoch);
  } finally {
    devA.cleanup();
    devB.cleanup();
  }
}

async function testPersistenceDisconnectReconnectAndStaleAck() {
  const host = await createTestRelayHub({ deviceId: "dev_persist", mode: "bypass" });
  const cnt1 = makeCounter();
  const cnt2 = makeCounter();
  try {
    const ws1 = attachResponder(host, cnt1);
    const stopRes = await host.hub.stopAllAutomation("persist test");
    assert.equal(stopRes.automationStop.active, true);
    assert.equal(cnt1.stops.length, 1);

    // Stale ack with wrong epoch must NOT confirm stop
    await host.hub.webSocketMessage(ws1, JSON.stringify({
      type: "automation_stop_ack",
      connId: ws1.deserializeAttachment().connId,
      epoch: 99,
      abortedCount: 0,
    }));
    assert.equal(host.hub._getKv("automationStop").lastOutcome.clientConfirmedAt, null);

    // Valid ack confirms stop
    await host.hub.webSocketMessage(ws1, JSON.stringify({
      type: "automation_stop_ack",
      connId: ws1.deserializeAttachment().connId,
      epoch: stopRes.automationStop.epoch,
      abortedCount: 2,
    }));
    assert.ok(Number.isFinite(host.hub._getKv("automationStop").lastOutcome.clientConfirmedAt));

    // Disconnect + DO reload + reconnect must NOT auto-resume
    await host.detachClient(ws1);
    host.reload();
    const metaAfterReload = await host.hub.getStateMeta();
    assert.equal(metaAfterReload.automationStop.active, true);

    const ws2 = attachResponder(host, cnt2);
    await host.hub.webSocketMessage(ws2, JSON.stringify({
      type: "hello",
      v: 2,
      caps: ["cancel", "automation-stop"],
      defaultWorkspace: "C:/ws",
    }));
    const syncMsg = ws2.sent.map((s) => JSON.parse(s)).find((m) => m.type === "sync_config");
    assert.ok(syncMsg, "hello must send sync_config");
    assert.equal(syncMsg.automationStop?.active, true, "sync_config must carry persisted automationStop.active=true");
    assert.equal(syncMsg.automationStop?.epoch, stopRes.automationStop.epoch);

    const blockedAfterReconn = await host.hub.mcpCall("read_file", { path: "x.txt" });
    assert.equal(blockedAfterReconn.isError, true);
    assert.equal(cnt2.calls.length, 0);

    // Stale ack from old connId must be ignored
    await host.hub.webSocketMessage(ws2, JSON.stringify({
      type: "automation_stop_ack",
      connId: ws1.deserializeAttachment().connId,
      epoch: stopRes.automationStop.epoch,
      abortedCount: 5,
    }));
    assert.equal(host.hub._getKv("automationStop").lastOutcome.clientAbortedCount, 2);

    // Repeating stop after disconnecting confirmed client A and connecting weak client B must NOT keep A's confirmation
    await host.detachClient(ws2);
    const wsWeak = attachResponder(host, makeCounter(), { caps: [] });
    const stopWeak = await host.hub.stopAllAutomation("repeat with weak client");
    assert.equal(stopWeak.alreadyStopped, true);
    assert.equal(stopWeak.summary.clientSupportsStop, false);
    assert.equal(stopWeak.summary.clientConfirmedAt, null);
    await host.detachClient(wsWeak);
  } finally {
    host.cleanup();
  }
}

async function testAdminAndMcpSecurityBoundaries() {
  const host = await createTestRelayHub({ deviceId: "dev_auth", mode: "auto" });
  const env = {
    SESSION_SECRET: SYNTH_SESSION_SECRET,
    REGISTRY_HUB: {
      idFromName: () => "global",
      get: () => ({
        getAdminPwVersion: async () => ({ pwVersion: 1 }),
      }),
    },
    RELAY_HUB: {
      idFromName: () => "dev_auth",
      get: () => host.hub,
    },
  };
  const cookie = await createSessionCookie({ role: "admin", pwVersion: 1, exp: Date.now() + 60_000 }, SYNTH_SESSION_SECRET);
  const makeReq = (p, { method = "POST", headers = {}, body = undefined } = {}) =>
    new Request(`https://example.test${p}`, { method, headers, body });

  try {
    // Unauthenticated rejected (401)
    const rUnauthStop = await handleAdminRoutes({
      request: makeReq("/api/admin/devices/dev_auth/automation-stop"),
      env,
      url: new URL("https://example.test/api/admin/devices/dev_auth/automation-stop"),
      path: "/api/admin/devices/dev_auth/automation-stop",
      ip: "127.0.0.1",
    });
    assert.equal(rUnauthStop.status, 401);

    // Cross-origin rejected (403)
    const rCrossOrigin = await handleAdminRoutes({
      request: makeReq("/api/admin/devices/dev_auth/automation-stop", {
        headers: { Origin: "https://evil.example", Cookie: `gemini_mcp_session=${encodeURIComponent(cookie)}` },
      }),
      env,
      url: new URL("https://example.test/api/admin/devices/dev_auth/automation-stop"),
      path: "/api/admin/devices/dev_auth/automation-stop",
      ip: "127.0.0.1",
    });
    assert.equal(rCrossOrigin.status, 403);

    // Authenticated same-origin stop with empty body succeeds
    const rStop = await handleAdminRoutes({
      request: makeReq("/api/admin/devices/dev_auth/automation-stop", {
        headers: { Origin: "https://example.test", Cookie: `gemini_mcp_session=${encodeURIComponent(cookie)}` },
      }),
      env,
      url: new URL("https://example.test/api/admin/devices/dev_auth/automation-stop"),
      path: "/api/admin/devices/dev_auth/automation-stop",
      ip: "127.0.0.1",
    });
    assert.equal(rStop.status, 200);
    const stopBody = await rStop.json();
    assert.equal(stopBody.ok, true);
    assert.equal(stopBody.automationStop.active, true);

    // setPolicy cannot unlock stopped device
    const spAuto = await host.hub.setPolicy("auto");
    assert.equal(spAuto.ok, false);
    assert.equal(spAuto.status, 409);
    const spBypass = await host.hub.setPolicy("bypass");
    assert.equal(spBypass.ok, false);
    assert.equal(spBypass.status, 409);
    assert.equal(host.hub._getKv("automationStop").active, true);

    // setPolicy("readonly") allowed while stopped, still stays stopped
    const spRo = await host.hub.setPolicy("readonly");
    assert.equal(spRo.ok, true);
    assert.equal(host.hub._getKv("automationStop").active, true);

    // MCP cannot unlock via fake tools or forged args
    for (const [tool, args] of [
      ["automation_resume", { confirm: true }],
      ["automation_stop", { active: false }],
      ["read_file", { path: "a.txt", __automationStop: false, automation_resume: true, confirm: true }],
    ]) {
      const mr = await host.hub.mcpCall(tool, args);
      assert.equal(mr.isError, true);
      assert.equal(host.hub._getKv("automationStop").active, true);
    }

    // Resume without confirm:true returns 400 and stays stopped
    const rResumeNoConfirm = await handleAdminRoutes({
      request: makeReq("/api/admin/devices/dev_auth/automation-resume", {
        headers: {
          Origin: "https://example.test",
          "Content-Type": "application/json",
          Cookie: `gemini_mcp_session=${encodeURIComponent(cookie)}`,
        },
        body: JSON.stringify({}),
      }),
      env,
      url: new URL("https://example.test/api/admin/devices/dev_auth/automation-resume"),
      path: "/api/admin/devices/dev_auth/automation-resume",
      ip: "127.0.0.1",
    });
    assert.equal(rResumeNoConfirm.status, 400);
    assert.equal(host.hub._getKv("automationStop").active, true);

    // Resume with confirm:true and missing expectedEpoch returns 400 and stays stopped
    const rResumeNoEpoch = await handleAdminRoutes({
      request: makeReq("/api/admin/devices/dev_auth/automation-resume", {
        headers: {
          Origin: "https://example.test",
          "Content-Type": "application/json",
          Cookie: `gemini_mcp_session=${encodeURIComponent(cookie)}`,
        },
        body: JSON.stringify({ confirm: true }),
      }),
      env,
      url: new URL("https://example.test/api/admin/devices/dev_auth/automation-resume"),
      path: "/api/admin/devices/dev_auth/automation-resume",
      ip: "127.0.0.1",
    });
    assert.equal(rResumeNoEpoch.status, 400);
    assert.equal(host.hub._getKv("automationStop").active, true);

    // Resume with confirm:true and captured active expectedEpoch succeeds and restores readonly mode
    const rResumeOk = await handleAdminRoutes({
      request: makeReq("/api/admin/devices/dev_auth/automation-resume", {
        headers: {
          Origin: "https://example.test",
          "Content-Type": "application/json",
          Cookie: `gemini_mcp_session=${encodeURIComponent(cookie)}`,
        },
        body: JSON.stringify({ confirm: true, expectedEpoch: stopBody.automationStop.epoch }),
      }),
      env,
      url: new URL("https://example.test/api/admin/devices/dev_auth/automation-resume"),
      path: "/api/admin/devices/dev_auth/automation-resume",
      ip: "127.0.0.1",
    });
    assert.equal(rResumeOk.status, 200);
    const resumeBody = await rResumeOk.json();
    assert.equal(resumeBody.ok, true);
    assert.equal(resumeBody.automationStop.active, false);
    assert.equal(resumeBody.mode, "readonly");

    // Repeated/stale resume when device is no longer stopped must be rejected (409) without altering mode
    const rResumeAgain = await host.hub.resumeAutomation({ confirm: true, expectedEpoch: stopBody.automationStop.epoch });
    assert.equal(rResumeAgain.ok, false);
    assert.equal(rResumeAgain.status, 409);
    assert.equal(host.hub._getKv("mode"), "readonly");
  } finally {
    host.cleanup();
  }
}

async function testApprovalsJobsBatchesLateRpcAndLegacyClient() {
  // Part A: capable client with pending approval + executing approval + running batch job
  const host = await createTestRelayHub({ deviceId: "dev_inflight", mode: "auto" });
  const cnt = makeCounter();
  try {
    host.hub._setKv("workspaces", [{ path: "C:/ws", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }]);
    seedExternalTool(host, { name: "ego__click", serverId: "ego", engine: "ego", requireApproval: true, mandatoryApproval: true });
    let heldMsg = null;
    const ws = attachResponder(host, cnt, {
      caps: ["cancel", "automation-stop"],
      handler: (msg) => {
        // Hold all tool_calls in flight
        heldMsg = msg;
      },
    });

    // 1) Queue pending approval (never dispatched)
    const pendingRes = await host.hub.mcpCall("run_command", { command: "echo build && whoami", reason: "pending" });
    const pendingId = parseMcpJson(pendingRes).approval_id;
    assert.ok(pendingId);

    // 2) Queue & start executing external ego approval (already dispatched!)
    const execReq = await host.hub.mcpCall("ego__click", { task_id: "ego_0123456789abcdef01234567", target: "@1", reason: "click" });
    const execId = parseMcpJson(execReq).approval_id;
    assert.ok(execId);
    const approvePromise = host.hub.decideApproval(execId, "approve");
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(heldMsg, "executing approval should be dispatched before stop");
    const execRpcId = heldMsg.id;

    // 3) Start escalated batch_tools job (step 1 held, step 2 must NEVER run)
    const batchPromise = host.hub.mcpCall(
      "batch_tools",
      {
        mode: "sequential",
        steps: [
          { tool: "read_file", arguments: { path: "s1.txt" } },
          { tool: "read_file", arguments: { path: "s2.txt" } },
        ],
      },
      { escalateMs: 500 }
    );
    await new Promise((r) => setTimeout(r, 20));
    const callsBeforeStop = cnt.calls.length;

    // Fire stop!
    const stopRes = await host.hub.stopAllAutomation("panic");
    assert.equal(stopRes.ok, true);
    assert.equal(stopRes.summary.pendingApprovalsCancelled, 1);
    assert.equal(stopRes.summary.executingApprovalsUncertain, 1);
    assert.ok(stopRes.summary.inFlightRpcsCancelRequested >= 1);
    assert.equal(stopRes.summary.clientConfirmedAt, null, "never claim client confirmed before ack");
    assert.ok(cnt.cancels.length >= 1, "cancel signal must be sent to client supporting cancel cap");

    const approveOut = await approvePromise;
    assert.equal(approveOut.ok, false);
    const batchOut = await batchPromise;
    assert.equal(batchOut.isError, true);

    // Late RPC result arrives for executing ego approval -> MUST NOT resurrect to executed or touch egoTaskLedger!
    await host.hub.webSocketMessage(ws, JSON.stringify({
      type: "tool_result",
      id: execRpcId,
      ok: true,
      text: "late ok",
      meta: { egoTaskState: { taskId: "ego_0123456789abcdef01234567", epoch: 9, status: "active", handoffSeq: 1 } },
    }));

    const pendingRow = host.db.prepare("SELECT status, result_json FROM approvals WHERE id = ?").get(pendingId);
    assert.equal(pendingRow.status, "rejected");
    const execRow = host.db.prepare("SELECT status, result_json FROM approvals WHERE id = ?").get(execId);
    assert.equal(execRow.status, "error", "executing approval interrupted by stop must stay error (uncertain), never executed");
    assert.match(execRow.result_json, /待核实|AUTOMATION STOPPED/i);
    assert.equal(host.hub._getKv("egoTaskLedger", null), null, "late result must NOT update egoTaskLedger");

    // Step 2 must NEVER have been dispatched
    assert.equal(cnt.calls.length, callsBeforeStop, "batch step 2 must never dispatch after stop");

    // Resume (readonly), then switch to auto -> old approval IDs must NOT re-execute!
    const rResume = await host.hub.resumeAutomation({ confirm: true, expectedEpoch: stopRes.automationStop.epoch });
    assert.equal(rResume.mode, "readonly");
    const roWrite = await host.hub.mcpCall("edit_file", { path: "a.txt", target: "x", replacement: "y" });
    assert.equal(roWrite.isError, true);
    assert.match(roWrite.content[0].text, /READ-ONLY LOCKED/i);

    await host.hub.setPolicy("auto");
    const replayAp = await host.hub.mcpCall("run_command", { command: "echo build && whoami", approval_id: pendingId, reason: "replay" });
    assert.equal(replayAp.isError, true);
    assert.equal(cnt.calls.length, callsBeforeStop);
  } finally {
    host.cleanup();
  }

  // Part B: Legacy client WITHOUT cancel or automation-stop caps + running job
  const legacyHost = await createTestRelayHub({ deviceId: "dev_legacy", mode: "auto" });
  const legacyCnt = makeCounter();
  try {
    legacyHost.hub._setKv("workspaces", [{ path: "C:/ws", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }]);
    const legacyWs = attachResponder(legacyHost, legacyCnt, {
      caps: [],
      handler: () => {},
    });
    const escalated = await legacyHost.hub.mcpCall("run_command", { command: "pwd", timeout_sec: 120, reason: "slow" }, { escalateMs: 500 });
    const escInfo = parseMcpJson(escalated);
    assert.equal(escInfo.status, "JOB_RUNNING");
    const jobRowBefore = legacyHost.db.prepare("SELECT rpc_id FROM jobs WHERE id = ?").get(escInfo.job_id);
    assert.ok(jobRowBefore?.rpc_id);

    const stopLegacy = await legacyHost.hub.stopAllAutomation("legacy stop");
    assert.equal(stopLegacy.summary.runningJobsUncertain, 1);
    assert.equal(stopLegacy.summary.inFlightRpcsCancelRequested, 0);
    assert.equal(stopLegacy.summary.inFlightRpcsWithoutCancelCap, 1);
    assert.equal(stopLegacy.summary.clientSupportsStop, false);
    assert.equal(stopLegacy.summary.clientConfirmedAt, null);
    assert.equal(legacyCnt.cancels.length, 0);

    const jobAfter = legacyHost.db.prepare("SELECT status, result_json FROM jobs WHERE id = ?").get(escInfo.job_id);
    assert.equal(jobAfter.status, "error", "legacy running job must NOT be falsely marked cleanly cancelled");
    assert.match(jobAfter.result_json, /无法确认取消|AUTOMATION STOPPED/i);

    // Late result from legacy client must NOT revive job to completed
    await legacyHost.hub.webSocketMessage(legacyWs, JSON.stringify({
      type: "tool_result",
      id: jobRowBefore.rpc_id,
      ok: true,
      text: "late legacy result",
    }));
    const jobAfterLate = legacyHost.db.prepare("SELECT status FROM jobs WHERE id = ?").get(escInfo.job_id);
    assert.equal(jobAfterLate.status, "error");
  } finally {
    legacyHost.cleanup();
  }

  // Part C: Pre-stop dispatchGuard blocked even across stop + resume
  const guardHost = await createTestRelayHub({ deviceId: "dev_guard", mode: "auto" });
  const guardCnt = makeCounter();
  try {
    attachResponder(guardHost, guardCnt);
    const staleEpoch = guardHost.hub._getAutomationStop().epoch;
    const stopGap = await guardHost.hub.stopAllAutomation("gap");
    await guardHost.hub.resumeAutomation({ confirm: true, expectedEpoch: stopGap.automationStop.epoch });
    await assert.rejects(
      () => guardHost.hub._callClient("tool_call", { name: "read_file", args: { path: "a.txt" } }, 2000, "", { expectedStopEpoch: staleEpoch }),
      /AUTOMATION STOPPED|stop epoch/i
    );
    assert.equal(guardCnt.calls.length, 0);
  } finally {
    guardHost.cleanup();
  }
}

async function testNormalResumeRestoresUsability() {
  const host = await createTestRelayHub({ deviceId: "dev_recover", mode: "auto" });
  const cnt = makeCounter();
  try {
    host.hub._setKv("workspaces", [{ path: "C:/ws", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }]);
    attachResponder(host, cnt);
    const stopRec = await host.hub.stopAllAutomation("drill");
    await host.hub.resumeAutomation({ confirm: true, expectedEpoch: stopRec.automationStop.epoch });
    assert.equal(host.hub._getKv("mode"), "readonly");

    const roRead = await host.hub.mcpCall("read_file", { path: "ok.txt" });
    assert.equal(roRead.isError, false);
    const roWrite = await host.hub.mcpCall("edit_file", { path: "ok.txt", target: "a", replacement: "b" });
    assert.equal(roWrite.isError, true);

    await host.hub.setPolicy("auto");
    const autoWrite = await host.hub.mcpCall("edit_file", { path: "ok.txt", target: "a", replacement: "b" });
    assert.equal(autoWrite.isError, false);
    assert.equal(cnt.calls.length, 2);
  } finally {
    host.cleanup();
  }
}

async function testConsoleUiStopResumeAndNetworkFailure() {
  const devices = [
    { device_id: "dev_ui_a", name: "UI Dev A", gateway_token: "tok_a" },
    { device_id: "dev_ui_b", name: "UI Dev B", gateway_token: "tok_b" },
  ];
  let devAState = {
    online: true,
    mode: "auto",
    ocrMode: "off",
    workspaces: [{ path: "C:/ws-a", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
    approvals: [],
    jobs: [],
    commands: [],
    diffs: [],
    externalToolsState: [],
    externalServersState: [],
    automationStop: { active: false, epoch: 0, stoppedAt: null, resumedAt: null, reason: "", lastOutcome: null },
  };
  let devBState = {
    ...devAState,
    automationStop: { active: false, epoch: 0, stoppedAt: null, resumedAt: null, reason: "", lastOutcome: null },
  };
  let failNextStop = false;
  let liveWs = null;
  const apiCalls = [];
  const confirms = [];
  const walkText = (n) => `${n?.textContent || ""}\n${(n?.children || []).map(walkText).join("\n")}`;

  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url, (inst) => { liveWs = inst; });
      }
    },
    fetchImpl: async (rawUrl, opts = {}) => {
      const u = String(rawUrl);
      const method = String(opts.method || "GET").toUpperCase();
      apiCalls.push({ u, method, body: opts.body });
      if (u === "/api/admin/devices") return makeJsonRes({ devices });
      if (u.startsWith("/api/admin/devices/dev_ui_a") && method === "GET") return makeJsonRes({ device: devices[0], state: devAState, meta: devAState });
      if (u.startsWith("/api/admin/devices/dev_ui_b") && method === "GET") return makeJsonRes({ device: devices[1], state: devBState, meta: devBState });
      if (u === "/api/admin/devices/dev_ui_a/automation-stop" && method === "POST") {
        if (failNextStop) {
          throw new Error("Simulated network drop");
        }
        devAState = {
          ...devAState,
          automationStop: {
            active: true,
            epoch: 1,
            stoppedAt: Date.now(),
            resumedAt: null,
            reason: "",
            lastOutcome: {
              pendingApprovalsCancelled: 1,
              executingApprovalsUncertain: 0,
              runningJobsUncertain: 0,
              inFlightRpcsCancelRequested: 0,
              inFlightRpcsWithoutCancelCap: 1,
              clientConnectedAtStop: false,
              clientSupportsStop: false,
              clientConfirmedAt: null,
              scopeNote: "仅停止 Hub 管理的自动化",
            },
          },
        };
        return makeJsonRes({
          ok: true,
          alreadyStopped: false,
          automationStop: devAState.automationStop,
          summary: devAState.automationStop.lastOutcome,
        });
      }
      if (u === "/api/admin/devices/dev_ui_a/automation-resume" && method === "POST") {
        const parsed = JSON.parse(String(opts.body || "{}"));
        if (parsed.confirm !== true) return makeJsonRes({ error: "confirm required" }, 400);
        if (typeof parsed.expectedEpoch !== "number" || !Number.isSafeInteger(parsed.expectedEpoch) || parsed.expectedEpoch <= 0) {
          return makeJsonRes({ error: "expectedEpoch invalid" }, 400);
        }
        if (!devAState.automationStop.active || parsed.expectedEpoch !== devAState.automationStop.epoch) {
          return makeJsonRes({ error: "stale epoch" }, 409);
        }
        devAState = {
          ...devAState,
          mode: "readonly",
          automationStop: {
            ...devAState.automationStop,
            active: false,
            epoch: devAState.automationStop.epoch + 1,
            resumedAt: Date.now(),
          },
        };
        return makeJsonRes({ ok: true, mode: "readonly", automationStop: devAState.automationStop });
      }
      if (u === "/api/admin/devices/dev_ui_a/policy" && method === "POST") {
        const parsed = JSON.parse(String(opts.body || "{}"));
        devAState = { ...devAState, mode: parsed.mode };
        return makeJsonRes({ ok: true, mode: parsed.mode });
      }
      return makeJsonRes({ ok: true });
    },
  });
  harness.win.confirm = (msg) => {
    confirms.push(msg);
    return true;
  };
  const waitTick = () => new Promise((r) => setTimeout(r, 20));

  try {
    await harness.mount("s2-stop-ui");
    if (liveWs) liveWs.emitMessage({ type: "snapshot", deviceId: "dev_ui_a", ...devAState });
    await waitTick();
    assert.equal(harness.doc.getElementById("devId").textContent, "dev_ui_a");

    const stopBtn = harness.doc.getElementById("btnStopAllAutomation");
    const resumeBtn = harness.doc.getElementById("btnResumeAutomation");
    const resumeDialog = harness.doc.getElementById("resumeAutomationDialog");
    const confirmResumeBtn = harness.doc.getElementById("btnConfirmResumeAutomation");
    const cancelResumeBtn = harness.doc.getElementById("btnCancelResumeAutomation");
    const emergencyRoBtn = harness.doc.getElementById("btnEmergencyReadonly");
    assert.ok(stopBtn && resumeBtn && resumeDialog && confirmResumeBtn && cancelResumeBtn && emergencyRoBtn);

    // 1) Network failure must NOT falsely mark device stopped
    failNextStop = true;
    await stopBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(harness.doc.getElementById("automationStopBar").classList.contains("is-stopped"), false);
    assert.match(walkText(harness.doc.getElementById("toastRegion")), /失败|未能确认/);

    // 2) Single click stop succeeds without any confirm dialog, honestly reports unconfirmed client
    failNextStop = false;
    await stopBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(confirms.length, 0, "emergency stop must NOT prompt confirm dialog");
    assert.equal(Boolean(resumeDialog.open), false);
    assert.equal(harness.doc.getElementById("automationStopBar").classList.contains("is-stopped"), true);
    assert.match(harness.doc.getElementById("automationStopNote").textContent, /未收到本机客户端确认|待核实/);
    assert.equal(resumeBtn.classList.contains("hidden"), false);
    assert.equal(harness.doc.getElementById("modeAuto").disabled, true);
    assert.equal(harness.doc.getElementById("modeBypass").disabled, true);

    // 3) Clicking emergency readonly while stopped must NOT unlock or call /policy
    const policyCallsBefore = apiCalls.filter((c) => c.u.endsWith("/policy")).length;
    await emergencyRoBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(apiCalls.filter((c) => c.u.endsWith("/policy")).length, policyCallsBefore);

    // 4) Clicking resume opens confirmation dialog; cancel does NOT unlock
    await resumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(Boolean(resumeDialog.open), true);
    assert.equal(apiCalls.filter((c) => c.u.endsWith("/automation-resume")).length, 0);
    await cancelResumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(Boolean(resumeDialog.open), false);
    assert.equal(harness.doc.getElementById("automationStopBar").classList.contains("is-stopped"), true);

    // 5) Confirming resume calls API with confirm:true and captured expectedEpoch:1 and enters readonly mode
    await resumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    await confirmResumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    const resumeCalls = apiCalls.filter((c) => c.u.endsWith("/automation-resume"));
    assert.equal(resumeCalls.length, 1);
    assert.deepEqual(JSON.parse(resumeCalls[0].body), { confirm: true, expectedEpoch: 1 });
    assert.equal(harness.doc.getElementById("automationStopBar").classList.contains("is-stopped"), false);
    assert.equal(harness.doc.getElementById("modePill").textContent, "readonly");
    assert.equal(harness.doc.getElementById("modeReadonly").checked, true);

    // 6) Original emergency readonly button still works when not stopped
    await emergencyRoBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(harness.doc.getElementById("modePill").textContent, "auto");
  } finally {
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" }).catch(() => {});
    if (liveWs) {
      liveWs.onclose = null;
      liveWs.close();
    }
    harness.restore();
  }
}

// Loopback RFC6455 mock gateway for testing real client/index.mjs stop + ack + control pipe rejection
async function startLoopbackGateway() {
  let socket = null;
  let helloMsg = null;
  const received = [];

  function sendText(str) {
    const payload = Buffer.from(str, "utf-8");
    let hdr;
    if (payload.length < 126) {
      hdr = Buffer.from([0x81, payload.length]);
    } else if (payload.length < 65536) {
      hdr = Buffer.allocUnsafe(4);
      hdr[0] = 0x81;
      hdr[1] = 126;
      hdr.writeUInt16BE(payload.length, 2);
    } else {
      hdr = Buffer.allocUnsafe(10);
      hdr[0] = 0x81;
      hdr[1] = 127;
      hdr.writeBigUInt64BE(BigInt(payload.length), 2);
    }
    socket?.write(Buffer.concat([hdr, payload]));
  }

  function decodeFrames(buf, onText) {
    let off = 0;
    while (off + 2 <= buf.length) {
      const b0 = buf[off];
      const b1 = buf[off + 1];
      const op = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let hdr = 2;
      if (len === 126) {
        if (off + 4 > buf.length) break;
        len = buf.readUInt16BE(off + 2);
        hdr = 4;
      } else if (len === 127) {
        if (off + 10 > buf.length) break;
        len = Number(buf.readBigUInt64BE(off + 2));
        hdr = 10;
      }
      const total = hdr + (masked ? 4 : 0) + len;
      if (off + total > buf.length) break;
      let data = buf.subarray(off + hdr + (masked ? 4 : 0), off + total);
      if (masked) {
        const mask = buf.subarray(off + hdr, off + hdr + 4);
        data = Buffer.from(data);
        for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
      }
      off += total;
      if (op === 1) onText(data.toString("utf8"));
    }
    return buf.subarray(off);
  }

  const crypto = await import("node:crypto");
  const server = http.createServer((req, res) => {
    if (req.url === "/api/client/register" && req.method === "POST") {
      const port = server.address().port;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        deviceId: "dev_real_cli",
        name: "RealCli",
        gatewayToken: "gw_synth",
        deviceSecret: "sec_synth",
        mcpUrl: `http://127.0.0.1:${port}/mcp/dev_real_cli`,
        wsUrl: `ws://127.0.0.1:${port}/ws/client`,
      }));
      return;
    }
    res.writeHead(404).end();
  });
  let resolveHello;
  const helloReady = new Promise((r) => { resolveHello = r; });

  server.on("upgrade", (req, sock) => {
    const accept = crypto.createHash("sha1")
      .update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    sock.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    socket = sock;
    sock.on("error", () => {});
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk) => {
      buf = decodeFrames(Buffer.concat([buf, chunk]), (text) => {
        if (text === "ping") {
          sendText("pong");
          return;
        }
        try {
          const msg = JSON.parse(text);
          received.push(msg);
          if (msg.type === "hello" && !helloMsg) {
            helloMsg = msg;
            resolveHello(msg);
          }
        } catch {}
      });
    });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    helloReady,
    received,
    send: (obj) => sendText(JSON.stringify(obj)),
    waitMsg: async (pred, timeoutMs = 4000) => {
      const dl = Date.now() + timeoutMs;
      while (Date.now() < dl) {
        const hit = received.find(pred);
        if (hit) return hit;
        await new Promise((r) => setTimeout(r, 20));
      }
      throw new Error(`waitMsg timeout; received types=${received.map((m) => m.type).join(",")}`);
    },
    close: async () => {
      try { socket?.destroy(); } catch {}
      await new Promise((r) => server.close(() => r()));
    },
  };
}

function sendPipeCmd(pipePath, obj) {
  return new Promise((resolve, reject) => {
    const s = net.connect(pipePath, () => {
      s.write(JSON.stringify(obj) + "\n");
    });
    let out = "";
    s.on("data", (c) => { out += c.toString("utf8"); });
    s.on("end", () => {
      try { resolve(JSON.parse(out.trim())); } catch (e) { reject(e); }
    });
    s.on("error", reject);
  });
}

async function testRealClientStopAckControlPipeAndStaleSync() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-s2-stop-cli-"));
  const wsDir = path.join(tmpDir, "ws");
  const stateDir = path.join(tmpDir, "state");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(stateDir, { recursive: true });
  await fs.writeFile(path.join(wsDir, "hello.txt"), "hello world\n", "utf8");

  const gw = await startLoopbackGateway();
  let handle = null;
  try {
    handle = await runClient({
      url: gw.baseUrl,
      token: "synth_client_tok",
      name: "RealCli",
      config: path.join(stateDir, "config.json"),
      workspace: wsDir,
      servers: "none",
      maxStartupRetries: 1,
      enableControlPipe: true,
    });
    const hello = await gw.helloReady;
    assert.ok(hello.caps.includes("automation-stop"), "client hello must advertise automation-stop cap");

    // Sync initial normal config
    gw.send({
      type: "sync_config",
      connId: "conn_cli_1",
      workspacesVersion: 1,
      mode: "auto",
      ocrMode: "off",
      workspaces: [{ path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
      automationStop: { active: false, epoch: 0 },
    });
    await new Promise((r) => setTimeout(r, 80));

    // Confirm normal read works before stop
    gw.send({ type: "tool_call", id: "rpc_pre", name: "read_file", args: { path: "hello.txt" } });
    const preRes = await gw.waitMsg((m) => m.type === "tool_result" && m.id === "rpc_pre");
    assert.equal(preRes.ok, true);

    // Start a slow command, then send emergency stop -> must abort it and report abortedCount >= 1
    gw.send({
      type: "tool_call",
      id: "rpc_inflight_cmd",
      name: "run_command",
      args: { command: `${process.execPath} -e "setTimeout(() => console.log('done'), 5000)"`, timeout_sec: 15, reason: "slow test" },
    });
    await new Promise((r) => setTimeout(r, 80));

    // Send emergency stop
    gw.send({ type: "automation_stop", connId: "conn_cli_1", epoch: 1, active: true, reason: "test_stop" });
    const ack = await gw.waitMsg((m) => m.type === "automation_stop_ack" && m.epoch === 1);
    assert.equal(ack.connId, "conn_cli_1");
    assert.ok(ack.abortedCount >= 1, `expected abortedCount >= 1 for in-flight command, got ${ack.abortedCount}`);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(
      gw.received.some((m) => m.type === "tool_result" && m.id === "rpc_inflight_cmd"),
      false,
      "aborted in-flight command must not emit a success tool_result after stop"
    );

    // Control pipe reports stopped and rejects unauthorized unlock attempts
    const pipeStatus = await sendPipeCmd(handle.pipePath, { cmd: "status" });
    assert.equal(pipeStatus.ok, true);
    assert.equal(pipeStatus.automationStopped, true);
    const pipeUnlock = await sendPipeCmd(handle.pipePath, { cmd: "automation-resume" });
    assert.equal(pipeUnlock.ok, false);
    const pipeUnlock2 = await sendPipeCmd(handle.pipePath, { cmd: "unlock" });
    assert.equal(pipeUnlock2.ok, false);

    // Stale sync_config with lower epoch cannot unlock client
    gw.send({
      type: "sync_config",
      connId: "conn_cli_1",
      workspacesVersion: 2,
      mode: "auto",
      automationStop: { active: false, epoch: 0 },
    });
    await new Promise((r) => setTimeout(r, 50));

    // Even if a buggy/old Worker sends tool_call or hub mutation while stopped, client refuses locally
    gw.send({ type: "tool_call", id: "rpc_blocked", name: "read_file", args: { path: "hello.txt" } });
    const blockedRes = await gw.waitMsg((m) => m.type === "tool_result" && m.id === "rpc_blocked");
    assert.equal(blockedRes.ok, false);
    assert.match(blockedRes.text, /AUTOMATION STOPPED/i);

    gw.send({ type: "hub_upsert_server", id: "rpc_hub_blocked", serverId: "srv", config: { transport: "stdio", command: "node" } });
    const blockedHub = await gw.waitMsg((m) => m.type === "tool_result" && m.id === "rpc_hub_blocked");
    assert.equal(blockedHub.ok, false);
    assert.match(blockedHub.text, /AUTOMATION STOPPED/i);

    // Valid resume sync_config (epoch 2, active false) transitions client to readonly
    gw.send({
      type: "sync_config",
      connId: "conn_cli_1",
      workspacesVersion: 2,
      mode: "readonly",
      automationStop: { active: false, epoch: 2 },
    });
    await new Promise((r) => setTimeout(r, 80));

    gw.send({ type: "tool_call", id: "rpc_after_ro_read", name: "read_file", args: { path: "hello.txt" } });
    const afterRead = await gw.waitMsg((m) => m.type === "tool_result" && m.id === "rpc_after_ro_read");
    assert.equal(afterRead.ok, true);

    gw.send({ type: "tool_call", id: "rpc_after_ro_write", name: "write_file", args: { path: "nope.txt", content: "x" } });
    const afterWrite = await gw.waitMsg((m) => m.type === "tool_result" && m.id === "rpc_after_ro_write");
    assert.equal(afterWrite.ok, false);
    assert.match(afterWrite.text, /READ-ONLY LOCKED/i);
  } finally {
    await handle?.stop().catch(() => {});
    await gw.close();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

async function testResumeExpectedEpochValidationAndDualWindowStaleConfirm() {
  const host = await createTestRelayHub({ deviceId: "dev_epoch", mode: "auto" });
  const cnt = makeCounter();
  const env = {
    SESSION_SECRET: SYNTH_SESSION_SECRET,
    REGISTRY_HUB: {
      idFromName: () => "global",
      get: () => ({
        getAdminPwVersion: async () => ({ pwVersion: 1 }),
      }),
    },
    RELAY_HUB: {
      idFromName: () => "dev_epoch",
      get: () => host.hub,
    },
  };
  const cookie = await createSessionCookie({ role: "admin", pwVersion: 1, exp: Date.now() + 60_000 }, SYNTH_SESSION_SECRET);
  const adminResumeHttp = (rawBody) =>
    handleAdminRoutes({
      request: new Request("https://example.test/api/admin/devices/dev_epoch/automation-resume", {
        method: "POST",
        headers: {
          Origin: "https://example.test",
          "Content-Type": "application/json",
          Cookie: `gemini_mcp_session=${encodeURIComponent(cookie)}`,
        },
        body: rawBody,
      }),
      env,
      url: new URL("https://example.test/api/admin/devices/dev_epoch/automation-resume"),
      path: "/api/admin/devices/dev_epoch/automation-resume",
      ip: "127.0.0.1",
    });

  try {
    const ws = attachResponder(host, cnt);
    const stop1 = await host.hub.stopAllAutomation("window-b-stop-1");
    assert.equal(stop1.automationStop.epoch, 1);
    assert.equal(stop1.automationStop.active, true);
    const sentBeforeBad = ws.sent.length;

    // Invalid / missing expectedEpoch and non-boolean confirm matrix via HTTP admin route
    for (const rawBody of [
      JSON.stringify({ confirm: true }),
      JSON.stringify({ confirm: true, expectedEpoch: null }),
      JSON.stringify({ confirm: true, expectedEpoch: 0 }),
      JSON.stringify({ confirm: true, expectedEpoch: -1 }),
      JSON.stringify({ confirm: true, expectedEpoch: 1.5 }),
      JSON.stringify({ confirm: true, expectedEpoch: "1" }),
      JSON.stringify({ confirm: true, expectedEpoch: true }),
      JSON.stringify({ confirm: true, expectedEpoch: {} }),
      JSON.stringify({ confirm: true, expectedEpoch: [] }),
      '{"confirm":true,"expectedEpoch":9007199254740992}',
      JSON.stringify({ confirm: "true", expectedEpoch: 1 }),
      JSON.stringify({ confirm: false, expectedEpoch: 1 }),
    ]) {
      const r = await adminResumeHttp(rawBody);
      assert.equal(r.status, 400, `expected HTTP 400 for body=${rawBody}, got ${r.status}`);
      assert.equal(host.hub._getKv("automationStop").active, true);
      assert.equal(host.hub._getKv("automationStop").epoch, 1);
      assert.equal(host.hub._getKv("mode"), "auto");
    }

    // Direct DO rejection for non-JSON values (undefined, NaN, Infinity, -Infinity, -0, MAX_SAFE_INTEGER + 1)
    for (const badVal of [undefined, NaN, Infinity, -Infinity, -0, Number.MAX_SAFE_INTEGER + 1, 1n]) {
      const r = await host.hub.resumeAutomation({ confirm: true, expectedEpoch: badVal });
      assert.equal(r.ok, false, `expected reject for expectedEpoch=${String(badVal)}`);
      assert.equal(r.status, 400);
      assert.equal(host.hub._getKv("automationStop").active, true);
      assert.equal(host.hub._getKv("automationStop").epoch, 1);
      assert.equal(host.hub._getKv("mode"), "auto");
    }
    assert.equal(ws.sent.length, sentBeforeBad, "invalid resume calls must not send sync_config");

    // Repeated stop remains idempotent (keeps epoch=1 and stoppedAt)
    const stop1Repeat = await host.hub.stopAllAutomation("window-b-stop-1-repeat");
    assert.equal(stop1Repeat.alreadyStopped, true);
    assert.equal(stop1Repeat.automationStop.epoch, 1);
    assert.equal(stop1Repeat.automationStop.stoppedAt, stop1.automationStop.stoppedAt);

    // Dual-window race: Window A captured epoch 1. Window B resumes (1->2), switches to auto, stops again (2->3).
    const capturedByWindowA = stop1.automationStop.epoch;
    const winBResume = await adminResumeHttp(JSON.stringify({ confirm: true, expectedEpoch: 1 }));
    assert.equal(winBResume.status, 200);
    const winBResumeBody = await winBResume.json();
    assert.equal(winBResumeBody.mode, "readonly");
    assert.equal(winBResumeBody.automationStop.active, false);
    assert.equal(winBResumeBody.automationStop.epoch, 2);

    const spAuto = await host.hub.setPolicy("auto");
    assert.equal(spAuto.ok, true);
    const stop3 = await host.hub.stopAllAutomation("window-b-stop-2");
    assert.equal(stop3.automationStop.active, true);
    assert.equal(stop3.automationStop.epoch, 3);
    const sentBeforeStale = ws.sent.length;

    // Stale confirm from Window A (epoch 1) MUST be rejected with 409 and leave epoch 3 locked
    const staleRes = await adminResumeHttp(JSON.stringify({ confirm: true, expectedEpoch: capturedByWindowA }));
    assert.equal(staleRes.status, 409);
    assert.equal(host.hub._getKv("automationStop").active, true);
    assert.equal(host.hub._getKv("automationStop").epoch, 3);
    assert.equal(host.hub._getKv("mode"), "auto");
    assert.equal(ws.sent.length, sentBeforeStale, "stale resume must not emit sync_config");

    // Future epoch (4) must also be rejected with 409 without mutating state
    const futureRes = await adminResumeHttp(JSON.stringify({ confirm: true, expectedEpoch: 4 }));
    assert.equal(futureRes.status, 409);
    assert.equal(host.hub._getKv("automationStop").active, true);
    assert.equal(host.hub._getKv("automationStop").epoch, 3);
    assert.equal(ws.sent.length, sentBeforeStale);

    // Valid resume for epoch 3 enters readonly (epoch 4)
    const winBResume2 = await adminResumeHttp(JSON.stringify({ confirm: true, expectedEpoch: 3 }));
    assert.equal(winBResume2.status, 200);
    const winBResume2Body = await winBResume2.json();
    assert.equal(winBResume2Body.mode, "readonly");
    assert.equal(winBResume2Body.automationStop.epoch, 4);

    // After switching back to auto while NOT stopped, stale confirm (epoch 1 or 3 or 4) returns 409 and does NOT change mode
    await host.hub.setPolicy("auto");
    const sentBeforeNotStopped = ws.sent.length;
    for (const staleEp of [1, 3, 4]) {
      const rNotStopped = await adminResumeHttp(JSON.stringify({ confirm: true, expectedEpoch: staleEp }));
      assert.equal(rNotStopped.status, 409);
      assert.equal(host.hub._getKv("automationStop").active, false);
      assert.equal(host.hub._getKv("automationStop").epoch, 4);
      assert.equal(host.hub._getKv("mode"), "auto");
    }
    assert.equal(ws.sent.length, sentBeforeNotStopped);
    assert.equal(cnt.calls.length, 0);
  } finally {
    host.cleanup();
  }
}

async function testConsoleUiStaleDialogDeviceSwitchAndDelayedResponse() {
  const devices = [
    { device_id: "dev_ui_a", name: "UI Dev A", gateway_token: "tok_a" },
    { device_id: "dev_ui_b", name: "UI Dev B", gateway_token: "tok_b" },
  ];
  let devAState = {
    online: true,
    mode: "auto",
    ocrMode: "off",
    workspaces: [{ path: "C:/ws-a", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
    approvals: [],
    jobs: [],
    commands: [],
    diffs: [],
    externalToolsState: [],
    externalServersState: [],
    automationStop: { active: true, epoch: 1, stoppedAt: 1000, resumedAt: null, reason: "stop1", lastOutcome: null },
  };
  let devBState = {
    ...devAState,
    workspaces: [{ path: "C:/ws-b", enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
    automationStop: { active: true, epoch: 1, stoppedAt: 1000, resumedAt: null, reason: "stopB", lastOutcome: null },
  };
  let liveWs = null;
  let resumeBehavior = "normal";
  let heldResumeResolve = null;
  let heldStopResolve = null;
  const resumeRequests = [];

  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url, (inst) => { liveWs = inst; });
      }
    },
    fetchImpl: async (rawUrl, opts = {}) => {
      const u = String(rawUrl);
      const method = String(opts.method || "GET").toUpperCase();
      if (u === "/api/admin/devices") return makeJsonRes({ devices });
      if (u.startsWith("/api/admin/devices/dev_ui_a") && method === "GET") return makeJsonRes({ device: devices[0], state: devAState, meta: devAState });
      if (u.startsWith("/api/admin/devices/dev_ui_b") && method === "GET") return makeJsonRes({ device: devices[1], state: devBState, meta: devBState });
      if (u === "/api/admin/devices/dev_ui_a/automation-resume" && method === "POST") {
        const parsed = JSON.parse(String(opts.body || "{}"));
        resumeRequests.push({ dev: "dev_ui_a", body: parsed });
        if (resumeBehavior === "hold") {
          return new Promise((resolve) => {
            heldResumeResolve = resolve;
          });
        }
        if (
          typeof parsed.expectedEpoch !== "number" ||
          !Number.isSafeInteger(parsed.expectedEpoch) ||
          parsed.expectedEpoch <= 0
        ) {
          return makeJsonRes({ error: "expectedEpoch invalid" }, 400);
        }
        if (!devAState.automationStop.active || parsed.expectedEpoch !== devAState.automationStop.epoch) {
          return makeJsonRes({ error: "Stale automation stop epoch" }, 409);
        }
        devAState = {
          ...devAState,
          mode: "readonly",
          automationStop: { ...devAState.automationStop, active: false, epoch: devAState.automationStop.epoch + 1, resumedAt: Date.now() },
        };
        return makeJsonRes({ ok: true, mode: "readonly", automationStop: devAState.automationStop });
      }
      if (u === "/api/admin/devices/dev_ui_a/automation-stop" && method === "POST") {
        if (resumeBehavior === "hold-stop") {
          return new Promise((resolve) => {
            heldStopResolve = resolve;
          });
        }
        return makeJsonRes({ ok: true, automationStop: devAState.automationStop });
      }
      if (u === "/api/admin/devices/dev_ui_b/automation-resume" && method === "POST") {
        const parsed = JSON.parse(String(opts.body || "{}"));
        resumeRequests.push({ dev: "dev_ui_b", body: parsed });
        return makeJsonRes({ error: "unexpected B resume" }, 409);
      }
      return makeJsonRes({ ok: true });
    },
  });
  const waitTick = () => new Promise((r) => setTimeout(r, 25));

  try {
    await harness.mount("s2-stop-ui-r2");
    if (liveWs) liveWs.emitMessage({ type: "snapshot", deviceId: "dev_ui_a", ...devAState });
    await waitTick();

    const resumeBtn = harness.doc.getElementById("btnResumeAutomation");
    const stopBtn = harness.doc.getElementById("btnStopAllAutomation");
    const resumeDialog = harness.doc.getElementById("resumeAutomationDialog");
    const confirmResumeBtn = harness.doc.getElementById("btnConfirmResumeAutomation");
    const stopBar = harness.doc.getElementById("automationStopBar");
    const devSelect = harness.doc.getElementById("deviceSelect");

    // 1) Dialog captures epoch=1; server silently moves to epoch=3 (no WS patch yet). Confirm MUST send 1 and fail 409.
    await resumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(Boolean(resumeDialog.open), true);
    devAState = {
      ...devAState,
      automationStop: { active: true, epoch: 3, stoppedAt: 2000, resumedAt: 1500, reason: "stop2", lastOutcome: null },
    };
    await confirmResumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(resumeRequests.length, 1);
    assert.deepEqual(resumeRequests[0], { dev: "dev_ui_a", body: { confirm: true, expectedEpoch: 1 } });
    assert.equal(Boolean(resumeDialog.open), false, "stale 409 must close resume dialog");
    assert.equal(stopBar.classList.contains("is-stopped"), true, "rejected stale confirm must keep device stopped");

    // 2) Sync epoch=3, open dialog, then WS patch updates epoch 3 -> 5: dialog must auto-close & ignore stale confirm
    liveWs.emitMessage({ type: "patch", automationStop: { active: true, epoch: 3, stoppedAt: 2000, resumedAt: 1500, reason: "stop2", lastOutcome: null } });
    await waitTick();
    await resumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(Boolean(resumeDialog.open), true);
    devAState = {
      ...devAState,
      automationStop: { active: true, epoch: 5, stoppedAt: 3000, resumedAt: 2500, reason: "stop3", lastOutcome: null },
    };
    liveWs.emitMessage({ type: "patch", automationStop: devAState.automationStop });
    await waitTick();
    assert.equal(Boolean(resumeDialog.open), false, "WS epoch change must invalidate and close open resume dialog");
    await confirmResumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(resumeRequests.length, 1, "confirming an invalidated dialog must not send a request");

    // 3) Device switch while dialog is open closes dialog and clears pending resume context
    await resumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(Boolean(resumeDialog.open), true);
    devSelect.value = "dev_ui_b";
    await devSelect.dispatchEvent({ type: "change" });
    await waitTick();
    assert.equal(harness.doc.getElementById("devId").textContent, "dev_ui_b");
    assert.equal(Boolean(resumeDialog.open), false, "device switch must close resume dialog");
    await confirmResumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.equal(resumeRequests.length, 1, "post-switch click must not fire stale resume");

    // 4) Delayed response from device A after switching to device B must NOT mutate device B UI
    devSelect.value = "dev_ui_a";
    await devSelect.dispatchEvent({ type: "change" });
    await waitTick();
    if (liveWs) liveWs.emitMessage({ type: "snapshot", deviceId: "dev_ui_a", ...devAState });
    await waitTick();
    resumeBehavior = "hold";
    await resumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    const clickPromiseA = confirmResumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.ok(heldResumeResolve, "resume request for dev_ui_a should be in flight");
    devSelect.value = "dev_ui_b";
    await devSelect.dispatchEvent({ type: "change" });
    await waitTick();
    assert.equal(harness.doc.getElementById("devId").textContent, "dev_ui_b");
    assert.equal(stopBar.classList.contains("is-stopped"), true);
    heldResumeResolve(makeJsonRes({ ok: true, mode: "readonly", automationStop: { active: false, epoch: 6, resumedAt: Date.now() } }));
    await clickPromiseA;
    await waitTick();
    assert.equal(harness.doc.getElementById("devId").textContent, "dev_ui_b");
    assert.equal(stopBar.classList.contains("is-stopped"), true, "delayed dev_ui_a response must not unlock dev_ui_b UI");

    // 5) Delayed resume response on same device must NOT overwrite newer epoch received via WS patch
    devSelect.value = "dev_ui_a";
    await devSelect.dispatchEvent({ type: "change" });
    await waitTick();
    if (liveWs) liveWs.emitMessage({ type: "snapshot", deviceId: "dev_ui_a", ...devAState });
    await waitTick();
    heldResumeResolve = null;
    await resumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    const clickPromiseSame = confirmResumeBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.ok(heldResumeResolve);
    liveWs.emitMessage({
      type: "patch",
      mode: "auto",
      automationStop: { active: true, epoch: 7, stoppedAt: 4000, resumedAt: 3500, reason: "re-stopped", lastOutcome: null },
    });
    await waitTick();
    heldResumeResolve(makeJsonRes({ ok: true, mode: "readonly", automationStop: { active: false, epoch: 6, resumedAt: 3600 } }));
    await clickPromiseSame;
    await waitTick();
    assert.equal(stopBar.classList.contains("is-stopped"), true, "delayed resume epoch=6 must not overwrite newer stopped epoch=7");
    assert.equal(harness.doc.getElementById("modePill").textContent, "auto");

    // 6) Delayed stop response with older epoch must NOT regress newer WS state
    resumeBehavior = "hold-stop";
    const stopClickPromise = stopBtn.dispatchEvent({ type: "click" });
    await waitTick();
    assert.ok(heldStopResolve);
    liveWs.emitMessage({
      type: "patch",
      mode: "readonly",
      automationStop: { active: false, epoch: 10, stoppedAt: 4000, resumedAt: 5000, reason: "", lastOutcome: null },
    });
    await waitTick();
    assert.equal(stopBar.classList.contains("is-stopped"), false);
    heldStopResolve(makeJsonRes({ ok: true, automationStop: { active: true, epoch: 9, stoppedAt: 4500, resumedAt: 4000, reason: "", lastOutcome: null } }));
    await stopClickPromise;
    await waitTick();
    assert.equal(stopBar.classList.contains("is-stopped"), false, "delayed stop epoch=9 must not regress newer epoch=10");
  } finally {
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" }).catch(() => {});
    if (liveWs) {
      liveWs.onclose = null;
      liveWs.close();
    }
    harness.restore();
  }
}

async function testStopAckOrderingAndConnectionIsolation() {
  // Part A: Real RelayHub DO monotonic rev + targetConnId across stop -> ack -> reconnect -> repeat stop
  const host = await createTestRelayHub({ deviceId: "dev_stop_rev", mode: "auto" });
  try {
    const ws1 = attachResponder(host, makeCounter(), { caps: ["cancel", "automation-stop"] });
    const conn1 = ws1.deserializeAttachment().connId;

    const stop1 = await host.hub.stopAllAutomation("initial-conn1");
    assert.equal(stop1.automationStop.epoch, 1);
    assert.equal(stop1.automationStop.rev, 1);
    assert.equal(stop1.automationStop.lastOutcome.targetConnId, conn1);
    assert.equal(stop1.automationStop.lastOutcome.clientConfirmedAt, null);

    // Client conn1 acks stop -> rev bumps to 2 and records conn1 confirmation
    await host.hub.webSocketMessage(
      ws1,
      JSON.stringify({ type: "automation_stop_ack", connId: conn1, epoch: 1, abortedCount: 1 })
    );
    const afterAck1 = host.hub._getAutomationStop();
    assert.equal(afterAck1.epoch, 1);
    assert.equal(afterAck1.rev, 2);
    assert.equal(afterAck1.lastOutcome.targetConnId, conn1);
    assert.equal(afterAck1.lastOutcome.clientConfirmedConnId, conn1);
    assert.ok(Number.isFinite(afterAck1.lastOutcome.clientConfirmedAt));

    // Repeat stop on same still-connected conn1 preserves conn1 confirmation and bumps rev to 3
    const stop1Repeat = await host.hub.stopAllAutomation("repeat-conn1");
    assert.equal(stop1Repeat.alreadyStopped, true);
    assert.equal(stop1Repeat.automationStop.epoch, 1);
    assert.equal(stop1Repeat.automationStop.rev, 3);
    assert.equal(stop1Repeat.automationStop.lastOutcome.targetConnId, conn1);
    assert.equal(stop1Repeat.automationStop.lastOutcome.clientConfirmedConnId, conn1);
    assert.ok(Number.isFinite(stop1Repeat.automationStop.lastOutcome.clientConfirmedAt));

    // Disconnect conn1, connect fresh conn2 (capable but NOT yet confirmed), repeat stop -> MUST NOT carry conn1 confirmation
    await host.detachClient(ws1);
    const ws2 = attachResponder(host, makeCounter(), { caps: ["cancel", "automation-stop"] });
    const conn2 = ws2.deserializeAttachment().connId;
    assert.notEqual(conn2, conn1);

    const stop2 = await host.hub.stopAllAutomation("repeat-conn2");
    assert.equal(stop2.alreadyStopped, true);
    assert.equal(stop2.automationStop.epoch, 1);
    assert.equal(stop2.automationStop.rev, 4);
    assert.equal(stop2.automationStop.lastOutcome.targetConnId, conn2);
    assert.equal(stop2.automationStop.lastOutcome.clientConfirmedAt, null);
    assert.equal(stop2.automationStop.lastOutcome.clientConfirmedConnId, "");

    // Stale ack claiming conn1 on ws2 must be ignored
    await host.hub.webSocketMessage(
      ws2,
      JSON.stringify({ type: "automation_stop_ack", connId: conn1, epoch: 1, abortedCount: 9 })
    );
    assert.equal(host.hub._getAutomationStop().lastOutcome.clientConfirmedAt, null);
    assert.equal(host.hub._getAutomationStop().rev, 4);

    // Valid ack from conn2 updates rev to 5 and confirms conn2
    await host.hub.webSocketMessage(
      ws2,
      JSON.stringify({ type: "automation_stop_ack", connId: conn2, epoch: 1, abortedCount: 0 })
    );
    const afterAck2 = host.hub._getAutomationStop();
    assert.equal(afterAck2.rev, 5);
    assert.equal(afterAck2.lastOutcome.targetConnId, conn2);
    assert.equal(afterAck2.lastOutcome.clientConfirmedConnId, conn2);
    assert.ok(Number.isFinite(afterAck2.lastOutcome.clientConfirmedAt));

    // Disconnect conn2 and repeat stop while offline -> rev bumps to 6, targetConnId="", clears confirmation
    await host.detachClient(ws2);
    const stopOffline = await host.hub.stopAllAutomation("repeat-offline");
    assert.equal(stopOffline.automationStop.epoch, 1);
    assert.equal(stopOffline.automationStop.rev, 6);
    assert.equal(stopOffline.automationStop.lastOutcome.targetConnId, "");
    assert.equal(stopOffline.automationStop.lastOutcome.clientConfirmedAt, null);
  } finally {
    host.cleanup();
  }

  // Part B: Deterministic UI ordering (deferred promises, zero setTimeout sleeps)
  const makeDeferred = () => {
    let resolve;
    const promise = new Promise((r) => { resolve = r; });
    return { promise, resolve };
  };
  const flushMicrotasks = async () => {
    for (let i = 0; i < 8; i++) await Promise.resolve();
  };

  const devices = [{ device_id: "dev_ord", name: "Order Dev", gateway_token: "tok_ord" }];
  const initialState = {
    online: true,
    mode: "auto",
    ocrMode: "off",
    workspaces: [],
    approvals: [],
    jobs: [],
    commands: [],
    diffs: [],
    externalToolsState: [],
    externalServersState: [],
    automationStop: { active: false, epoch: 0, rev: 0, stoppedAt: null, resumedAt: null, reason: "", lastOutcome: null },
  };
  let liveWs = null;
  let wsConstructed = makeDeferred();
  let stopDeferred = null;
  let stopReqStarted = null;
  const walkText = (n) => `${n?.textContent || ""}\n${(n?.children || []).map(walkText).join("\n")}`;

  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url, (inst) => {
          liveWs = inst;
          wsConstructed.resolve(inst);
        });
      }
    },
    fetchImpl: async (rawUrl, opts = {}) => {
      const u = String(rawUrl);
      const method = String(opts.method || "GET").toUpperCase();
      if (u === "/api/admin/devices") return makeJsonRes({ devices });
      if (u.startsWith("/api/admin/devices/dev_ord") && method === "GET") {
        return makeJsonRes({ device: devices[0], state: initialState, meta: initialState });
      }
      if (u === "/api/admin/devices/dev_ord/automation-stop" && method === "POST") {
        const d = stopDeferred;
        if (stopReqStarted) stopReqStarted.resolve();
        return d.promise;
      }
      return makeJsonRes({ ok: true });
    },
  });

  try {
    await harness.mount("s2-stop-order");
    await wsConstructed.promise;
    liveWs.emitMessage({ type: "snapshot", deviceId: "dev_ord", ...initialState });
    await flushMicrotasks();

    const stopBtn = harness.doc.getElementById("btnStopAllAutomation");
    const stopBar = harness.doc.getElementById("automationStopBar");
    const stopNote = harness.doc.getElementById("automationStopNote");
    const toastRegion = harness.doc.getElementById("toastRegion");

    // 1) HTTP stop1 (epoch=1, rev=1, conn_1, unconfirmed) resolves AFTER WS ack patch (epoch=1, rev=2, conn_1, confirmed).
    //    UI and toast MUST stay confirmed and never downgrade.
    stopDeferred = makeDeferred();
    stopReqStarted = makeDeferred();
    const click1 = stopBtn.dispatchEvent({ type: "click" });
    await stopReqStarted.promise;

    const confirmedConn1 = {
      active: true,
      epoch: 1,
      rev: 2,
      stoppedAt: 1000,
      resumedAt: null,
      reason: "",
      lastOutcome: {
        targetConnId: "conn_1",
        clientConnectedAtStop: true,
        clientSupportsStop: true,
        clientConfirmedAt: 1050,
        clientConfirmedConnId: "conn_1",
        clientAbortedCount: 1,
      },
    };
    liveWs.emitMessage({ type: "patch", automationStop: confirmedConn1 });
    assert.equal(stopBar.classList.contains("is-stopped"), true);
    assert.match(stopNote.textContent, /客户端已确认停止/);

    stopDeferred.resolve(makeJsonRes({
      ok: true,
      alreadyStopped: false,
      automationStop: {
        active: true,
        epoch: 1,
        rev: 1,
        stoppedAt: 1000,
        resumedAt: null,
        reason: "",
        lastOutcome: {
          targetConnId: "conn_1",
          clientConnectedAtStop: true,
          clientSupportsStop: true,
          clientConfirmedAt: null,
          clientConfirmedConnId: "",
          clientAbortedCount: 0,
        },
      },
    }));
    await click1;
    await flushMicrotasks();

    assert.match(stopNote.textContent, /客户端已确认停止/, "late HTTP stop response must NOT downgrade same-epoch same-conn ack");
    assert.doesNotMatch(stopNote.textContent, /未收到本机客户端确认/);
    assert.match(walkText(toastRegion), /本机客户端已确认/);
    assert.doesNotMatch(walkText(toastRegion), /未收到本机客户端确认/);

    // 2) Out-of-order WS patch (epoch=1, rev=1, conn_1, unconfirmed) must NOT downgrade confirmed rev=2
    liveWs.emitMessage({
      type: "patch",
      automationStop: {
        active: true,
        epoch: 1,
        rev: 1,
        stoppedAt: 1000,
        resumedAt: null,
        reason: "",
        lastOutcome: {
          targetConnId: "conn_1",
          clientConnectedAtStop: true,
          clientSupportsStop: true,
          clientConfirmedAt: null,
          clientConfirmedConnId: "",
        },
      },
    });
    assert.match(stopNote.textContent, /客户端已确认停止/, "out-of-order WS patch must NOT downgrade confirmed rev=2");

    // 3) Repeat stop on NEW connection conn_2 (epoch=1, rev=3, targetConnId=conn_2, unconfirmed)
    //    MUST clear conn_1's confirmation and show unconfirmed!
    stopDeferred = makeDeferred();
    stopReqStarted = makeDeferred();
    const click2 = stopBtn.dispatchEvent({ type: "click" });
    await stopReqStarted.promise;
    stopDeferred.resolve(makeJsonRes({
      ok: true,
      alreadyStopped: true,
      automationStop: {
        active: true,
        epoch: 1,
        rev: 3,
        stoppedAt: 1000,
        resumedAt: null,
        reason: "",
        lastOutcome: {
          targetConnId: "conn_2",
          clientConnectedAtStop: true,
          clientSupportsStop: false,
          clientConfirmedAt: null,
          clientConfirmedConnId: "",
          clientAbortedCount: 0,
        },
      },
    }));
    await click2;
    await flushMicrotasks();

    assert.match(stopNote.textContent, /未收到本机客户端确认/, "new connection conn_2 must NOT inherit conn_1 confirmation");

    // 4) Pre-rev compatibility fallback: without rev, same-conn unconfirmed must NOT downgrade, different-conn unconfirmed MUST clear
    liveWs.emitMessage({
      type: "patch",
      automationStop: {
        active: true,
        epoch: 2,
        stoppedAt: 2000,
        resumedAt: null,
        reason: "",
        lastOutcome: {
          targetConnId: "conn_a",
          clientConnectedAtStop: true,
          clientSupportsStop: true,
          clientConfirmedAt: 2050,
          clientConfirmedConnId: "conn_a",
        },
      },
    });
    assert.match(stopNote.textContent, /客户端已确认停止/);

    stopDeferred = makeDeferred();
    stopReqStarted = makeDeferred();
    const clickLegacySame = stopBtn.dispatchEvent({ type: "click" });
    await stopReqStarted.promise;
    stopDeferred.resolve(makeJsonRes({
      ok: true,
      alreadyStopped: true,
      automationStop: {
        active: true,
        epoch: 2,
        stoppedAt: 2000,
        resumedAt: null,
        reason: "",
        lastOutcome: {
          targetConnId: "conn_a",
          clientConnectedAtStop: true,
          clientSupportsStop: true,
          clientConfirmedAt: null,
          clientConfirmedConnId: "",
        },
      },
    }));
    await clickLegacySame;
    await flushMicrotasks();
    assert.match(stopNote.textContent, /客户端已确认停止/, "pre-rev same-conn unconfirmed must NOT downgrade");

    stopDeferred = makeDeferred();
    stopReqStarted = makeDeferred();
    const clickLegacyDiff = stopBtn.dispatchEvent({ type: "click" });
    await stopReqStarted.promise;
    stopDeferred.resolve(makeJsonRes({
      ok: true,
      alreadyStopped: true,
      automationStop: {
        active: true,
        epoch: 2,
        stoppedAt: 2000,
        resumedAt: null,
        reason: "",
        lastOutcome: {
          targetConnId: "conn_b",
          clientConnectedAtStop: true,
          clientSupportsStop: false,
          clientConfirmedAt: null,
          clientConfirmedConnId: "",
        },
      },
    }));
    await clickLegacyDiff;
    await flushMicrotasks();
    assert.match(stopNote.textContent, /未收到本机客户端确认/, "pre-rev diff-conn unconfirmed must clear old confirmation");
  } finally {
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" }).catch(() => {});
    if (liveWs) {
      liveWs.onclose = null;
      liveWs.close();
    }
    harness.restore();
  }
}

const tests = [
  ["two_devices_isolation_and_blocked_paths", testTwoDevicesIsolationAndAllBlockedPaths],
  ["persistence_disconnect_reconnect_and_stale_ack", testPersistenceDisconnectReconnectAndStaleAck],
  ["admin_and_mcp_security_boundaries", testAdminAndMcpSecurityBoundaries],
  ["approvals_jobs_batches_late_rpc_and_legacy_client", testApprovalsJobsBatchesLateRpcAndLegacyClient],
  ["normal_resume_restores_usability", testNormalResumeRestoresUsability],
  ["console_ui_stop_resume_and_network_failure", testConsoleUiStopResumeAndNetworkFailure],
  ["resume_expected_epoch_validation_and_dual_window_stale_confirm", testResumeExpectedEpochValidationAndDualWindowStaleConfirm],
  ["console_ui_stale_dialog_device_switch_and_delayed_response", testConsoleUiStaleDialogDeviceSwitchAndDelayedResponse],
  ["stop_ack_ordering_and_connection_isolation", testStopAckOrderingAndConnectionIsolation],
  ["real_client_stop_ack_control_pipe_and_stale_sync", testRealClientStopAckControlPipeAndStaleSync],
];

for (const [name, fn] of tests) {
  await fn();
  console.log(`[PASS] ${name}`);
}
console.log(`ALL ${tests.length} automation-stop tests passed.`);
