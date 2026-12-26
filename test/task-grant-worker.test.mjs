// Worker-side tests for Task-Scoped Temporary Grant (project/_scratch/task-grant-contract-v1.md).
// Runs directly via: node test/task-grant-worker.test.mjs (offline mock DO SQLite + mock WS + Worker fetch stub).

import assert from "node:assert/strict";
import { createSessionCookie, randomToken, sha256Base64Url } from "../worker/crypto.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const KEY_A = "0123456789abcdef0123456789abcdef";
const KEY_B = "fedcba9876543210fedcba9876543210";

function makeExtFixtures(extraTools = [], extraPolicies = {}, extraServers = []) {
  const baseTools = [
    {
      name: "docs__search",
      description: "Read-only docs search",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: true },
    },
    {
      name: "docs__write",
      description: "Non-readonly docs write",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: false },
    },
    {
      name: "docs__no_ro",
      description: "Missing readOnlyHint",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
    },
    {
      name: "pw__browser_evaluate",
      description: "Mandatory eval",
      inputSchema: { type: "object", properties: {} },
      annotations: { readOnlyHint: true },
    },
    {
      name: "ego__snapshot",
      description: "Mandatory ego",
      inputSchema: { type: "object", properties: {} },
      annotations: { readOnlyHint: true },
    },
    {
      name: "stdio__read",
      description: "Stdio transport read",
      inputSchema: { type: "object", properties: {} },
      annotations: { readOnlyHint: true },
    },
  ];
  const basePolicies = {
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
      taskGrantKey: KEY_A,
    },
    docs__write: {
      requireApproval: true,
      mandatoryApproval: false,
      approvalPolicy: "auto",
      engine: "external",
      originalName: "write",
      redactArgs: false,
      noBatch: false,
      timeoutSec: 60,
      serverId: "docs",
      taskGrantKey: KEY_A,
    },
    docs__no_ro: {
      requireApproval: true,
      mandatoryApproval: false,
      approvalPolicy: "auto",
      engine: "external",
      originalName: "no_ro",
      redactArgs: false,
      noBatch: false,
      timeoutSec: 60,
      serverId: "docs",
      taskGrantKey: KEY_A,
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
      taskGrantKey: KEY_B,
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
      taskGrantKey: KEY_B,
    },
    stdio__read: {
      requireApproval: true,
      mandatoryApproval: false,
      approvalPolicy: "auto",
      engine: "external",
      originalName: "read",
      redactArgs: false,
      noBatch: false,
      timeoutSec: 60,
      serverId: "stdioSrv",
      taskGrantKey: KEY_B,
    },
  };
  const baseServers = [
    { serverId: "docs", enabled: true, transport: "http", status: "running" },
    { serverId: "pw", enabled: true, transport: "stdio", status: "running" },
    { serverId: "ego", enabled: true, transport: "stdio", status: "running", builtinEngine: "ego" },
    { serverId: "stdioSrv", enabled: true, transport: "stdio", status: "running" },
  ];
  return {
    externalTools: [...baseTools, ...extraTools],
    externalPolicies: { ...basePolicies, ...extraPolicies },
    configuredServers: [...baseServers, ...extraServers],
  };
}

async function setupHubWithFixtures(fixtures = makeExtFixtures(), mode = "auto") {
  const host = await createTestRelayHub({ mode });
  const tok = `gw_${randomToken(12)}`;
  const tokHash = await sha256Base64Url(tok);
  await host.hub.syncAuthMeta({ deviceId: "dev_tg1", tokenEpoch: 1000, gatewayTokenHash: tokHash, deleted: false });
  host.hub._applyHelloSchemas(fixtures);
  return { host, tok, authFp: (await host.hub.verifyMcpRequest("dev_tg1", { type: "gateway_token_or_legacy", token: tok }, "127.0.0.1")).authFp };
}

function attachClient(host, callsOut, revokesOut, handler = null) {
  return host.attachClient({
    caps: ["cancel", "automation-stop"],
    onSend(msg, _raw, ws) {
      if (!msg) return;
      if (msg.type === "task_grant_revoke") {
        revokesOut.push(msg);
        return;
      }
      if (msg.type !== "tool_call") return;
      callsOut.push(msg);
      if (handler) {
        handler(msg, ws, host);
        return;
      }
      queueMicrotask(() => {
        void host.hub.webSocketMessage(
          ws,
          JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: `res:${msg.name}`, meta: {} })
        );
      });
    },
  });
}

function parseJson(mcpRes) {
  return JSON.parse(mcpRes.content[0].text);
}

function assertNoSecretsInStore(host, uiEvents, secrets) {
  for (const tbl of ["approvals", "commands", "jobs", "kv"]) {
    const rows = host.db.prepare(`SELECT * FROM ${tbl}`).all();
    for (const row of rows) {
      const blob = JSON.stringify(row);
      for (const s of secrets) {
        assert.ok(!blob.includes(s), `DB ${tbl} (row ${row.key || row.id}) leaked secret fragment: ${s}`);
      }
    }
  }
  const uiBlob = JSON.stringify(uiEvents);
  for (const s of secrets) {
    assert.ok(!uiBlob.includes(s), `UI broadcast leaked secret fragment: ${s}`);
  }
}

async function testNormal1Plus3AndNoSecretLeak() {
  const { host, tok, authFp } = await setupHubWithFixtures();
  const calls = [];
  const revokes = [];
  const uiEvents = [];
  try {
    attachClient(host, calls, revokes);
    host.attachUi({ onSend: (m) => uiEvents.push(m) });

    assert.ok(typeof authFp === "string" && authFp.length >= 20, "verifyMcpRequest must return authFp");
    const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
    assert.ok(sid && sid.startsWith("ts_"), "issueTaskSession must return opaque session id");

    // taskGrantKey must NOT appear in mcpTools, hub_search, or UI snapshot/toolsState
    const toolsJson = JSON.stringify(await host.hub.mcpTools());
    const searchJson = JSON.stringify(await host.hub.mcpCall("hub_search", { query: "docs" }));
    const snap = await host.hub.getStateSnapshot();
    assert.ok(!toolsJson.includes(KEY_A) && !toolsJson.includes("taskGrantKey"));
    assert.ok(!searchJson.includes(KEY_A) && !searchJson.includes("taskGrantKey"));
    assert.ok(!JSON.stringify(snap).includes(KEY_A) && !JSON.stringify(snap).includes("taskGrantKey"));
    assert.equal(snap.taskGrant, null);

    // 1) Initial call (via direct) -> APPROVAL_REQUIRED with external_summary.taskGrantTag (12 chars, non-reversible)
    const req1 = await host.hub.mcpCall("docs__search", { q: "alpha" }, { taskSessionId: sid, authFp });
    assert.equal(req1.isError, false);
    const ap1 = parseJson(req1);
    assert.equal(ap1.status, "APPROVAL_REQUIRED");
    assert.equal(typeof ap1.external_summary.taskGrantTag, "string");
    assert.equal(ap1.external_summary.taskGrantTag.length, 12);
    assert.ok(!JSON.stringify(ap1).includes(sid) && !JSON.stringify(ap1).includes(KEY_A));

    // Verify UI projection carries taskGrantTag only on pending eligible row
    const uiAp = (await host.hub.getStateSnapshot()).approvals.find((a) => a.id === ap1.approval_id);
    assert.equal(uiAp.external_summary.taskGrantTag, ap1.external_summary.taskGrantTag);

    // Ordinary approve (no taskGrant: true) MUST NOT create grant; test on hub_call path next
    const ordDec = await host.hub.decideApproval(ap1.approval_id, "approve");
    assert.equal(ordDec.ok, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].taskGrantContext, undefined, "ordinary approve must not send taskGrantContext");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

    // 2) Second call via hub_call -> approve WITH taskGrant: true -> seq=0..3!
    calls.length = 0;
    const req2 = await host.hub.mcpCall("hub_call", { tool: "docs__search", arguments: { q: "alpha" } }, { taskSessionId: sid, authFp });
    const ap2 = parseJson(req2);
    assert.equal(ap2.status, "APPROVAL_REQUIRED");
    assert.equal(ap2.external_summary.taskGrantTag, ap1.external_summary.taskGrantTag);

    const grantDec = await host.hub.decideApproval(ap2.approval_id, "approve", { taskGrant: true });
    assert.equal(grantDec.ok, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].taskGrantContext.id, ap2.approval_id);
    assert.equal(calls[0].taskGrantContext.key, KEY_A);
    assert.equal(calls[0].taskGrantContext.seq, 0);
    assert.ok(Number.isInteger(calls[0].taskGrantContext.ttlMs) && calls[0].taskGrantContext.ttlMs > 0 && calls[0].taskGrantContext.ttlMs <= 300_000);

    const snapAfter0 = await host.hub.getStateSnapshot();
    assert.equal(snapAfter0.taskGrant.id, ap2.approval_id);
    assert.equal(snapAfter0.taskGrant.tag, ap1.external_summary.taskGrantTag);
    assert.equal(snapAfter0.taskGrant.tool, "docs__search");
    assert.equal(snapAfter0.taskGrant.remaining, 3);
    assert.ok(snapAfter0.taskGrant.expiresAt > Date.now());

    // Repeats 1 (direct), 2 (hub_call), 3 (direct)
    let prevTtl = calls[0].taskGrantContext.ttlMs;
    for (let seq = 1; seq <= 3; seq++) {
      const r =
        seq === 2
          ? await host.hub.mcpCall("hub_call", { tool: "docs__search", arguments: { q: "alpha" } }, { taskSessionId: sid, authFp })
          : await host.hub.mcpCall("docs__search", { q: "alpha" }, { taskSessionId: sid, authFp });
      assert.equal(r.isError, false);
      assert.ok(!JSON.stringify(r).includes(sid) && !JSON.stringify(r).includes(KEY_A));
      const c = calls[calls.length - 1];
      assert.equal(c.taskGrantContext.id, ap2.approval_id);
      assert.equal(c.taskGrantContext.key, KEY_A);
      assert.equal(c.taskGrantContext.seq, seq);
      assert.ok(c.taskGrantContext.ttlMs > 0 && c.taskGrantContext.ttlMs <= prevTtl, "ttlMs must never extend");
      prevTtl = c.taskGrantContext.ttlMs;
    }

    // Grant exhausted -> snapshot null; 4th repeat falls back to APPROVAL_REQUIRED
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    const req4 = await host.hub.mcpCall("docs__search", { q: "alpha" }, { taskSessionId: sid, authFp });
    assert.equal(parseJson(req4).status, "APPROVAL_REQUIRED");
    assert.equal(calls.length, 4, "4th repeat must not auto-execute");

    // Audit records grant basis without leaking sid or key
    const cmds = await host.hub.getStateSnapshot().then((s) => s.commands);
    const grantAudits = cmds.filter((c) => String(c.command).includes(`taskGrant id=${ap2.approval_id}`));
    assert.ok(grantAudits.length >= 3, `expected >= 3 grant repeat audits, got ${grantAudits.length}`);
    assert.ok(grantAudits.some((c) => c.command.includes("seq=1/3")));
    assert.ok(grantAudits.some((c) => c.command.includes("seq=3/3")));

    assertNoSecretsInStore(host, uiEvents, [sid, tok, authFp, KEY_A, KEY_B]);
    console.log("[PASS] 1. Normal 1+3 flow (direct + hub_call), ordinary approve unchanged, audit basis & zero secret leaks");
  } finally {
    host.cleanup();
  }
}

async function testConcurrencyExpiryMismatchAndOtherSessions() {
  const { host, authFp } = await setupHubWithFixtures();
  const calls = [];
  const revokes = [];
  try {
    let holdFirst = false;
    let releaseFirst = null;
    attachClient(host, calls, revokes, (msg, ws) => {
      if (holdFirst && calls.length === 2) {
        releaseFirst = () =>
          host.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "held-ok", meta: {} }));
        return;
      }
      queueMicrotask(() => {
        void host.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok", meta: {} }));
      });
    });

    const sidA = await host.hub.issueTaskSession("dev_tg1", authFp);
    const sidB = await host.hub.issueTaskSession("dev_tg1", authFp);
    const otherAuthFp = await sha256Base64Url("other_credential_synth_999");

    const ap = parseJson(await host.hub.mcpCall("docs__search", { q: "conc" }, { taskSessionId: sidA, authFp }));
    assert.equal((await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true })).ok, true);

    // Concurrent duplicate repeat on session A -> only 1 RPC dispatched, 2nd fails closed without consuming seq!
    holdFirst = true;
    const p1 = host.hub.mcpCall("docs__search", { q: "conc" }, { taskSessionId: sidA, authFp });
    await new Promise((r) => setTimeout(r, 10));
    const p2 = await host.hub.mcpCall("docs__search", { q: "conc" }, { taskSessionId: sidA, authFp });
    assert.equal(p2.isError, true, "concurrent duplicate grant call must be rejected");
    assert.equal(calls.length, 2, "must not dispatch concurrent grant RPC");
    releaseFirst();
    const r1 = await p1;
    assert.equal(r1.isError, false);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant.remaining, 2, "rejected concurrent call must not burn remaining");

    // Different session on same device -> does NOT inherit AND does NOT revoke session A's grant
    const otherSessRes = parseJson(await host.hub.mcpCall("docs__search", { q: "conc" }, { taskSessionId: sidB, authFp }));
    assert.equal(otherSessRes.status, "APPROVAL_REQUIRED");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant.remaining, 2);

    // Same session id with different credential -> ignored & cannot DELETE session A
    const wrongCredEnd = await host.hub.endTaskSession(sidA, otherAuthFp);
    assert.equal(wrongCredEnd.ok, false);
    const wrongCredCall = parseJson(await host.hub.mcpCall("docs__search", { q: "conc" }, { taskSessionId: sidA, authFp: otherAuthFp }));
    assert.equal(wrongCredCall.status, "APPROVAL_REQUIRED");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant.remaining, 2);

    // Argument mismatch (value change, extra key, different reason) -> normal approval
    assert.equal(parseJson(await host.hub.mcpCall("docs__search", { q: "diff" }, { taskSessionId: sidA, authFp })).status, "APPROVAL_REQUIRED");
    assert.equal(parseJson(await host.hub.mcpCall("docs__search", { q: "conc", extra: 1 }, { taskSessionId: sidA, authFp })).status, "APPROVAL_REQUIRED");
    assert.equal(parseJson(await host.hub.mcpCall("docs__search", { q: "conc", reason: "different" }, { taskSessionId: sidA, authFp })).status, "APPROVAL_REQUIRED");

    // Forged model parameters rejected explicitly
    assert.equal((await host.hub.mcpCall("docs__search", { q: "conc", __taskGrantContext: { id: ap.approval_id } }, { taskSessionId: sidA, authFp })).isError, true);
    assert.equal((await host.hub.mcpCall("docs__search", { q: "conc", taskGrantContext: { id: ap.approval_id } }, { taskSessionId: sidA, authFp })).isError, true);
    assert.equal((await host.hub.mcpCall("hub_call", { tool: "docs__search", arguments: { q: "conc", taskGrantContext: {} } }, { taskSessionId: sidA, authFp })).isError, true);

    // Expiry -> revokes & falls back to normal approval
    const origNow = Date.now;
    let fakeNow = origNow();
    Date.now = () => fakeNow;
    try {
      fakeNow += 300_001;
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
      const afterExp = parseJson(await host.hub.mcpCall("docs__search", { q: "conc" }, { taskSessionId: sidA, authFp }));
      assert.equal(afterExp.status, "APPROVAL_REQUIRED");
      assert.ok(revokes.some((m) => m.id === ap.approval_id));
    } finally {
      Date.now = origNow;
    }

    console.log("[PASS] 2. Concurrency block, session/cred isolation, arg mismatch, forged fields & expiry");
  } finally {
    host.cleanup();
  }
}

async function testEligibilityAndAdminStrictness() {
  const { host, authFp } = await setupHubWithFixtures();
  const calls = [];
  const revokes = [];
  try {
    attachClient(host, calls, revokes);
    const sid = await host.hub.issueTaskSession("dev_tg1", authFp);

    // Mandatory, ego, non-readonly, missing readOnlyHint, stdio, bypass, noBatch, redactArgs -> NO taskGrantTag & taskGrant:true rejected 409!
    for (const tool of ["pw__browser_evaluate", "ego__snapshot", "docs__write", "docs__no_ro", "stdio__read"]) {
      const callArgs = tool === "ego__snapshot" ? { task_id: "ego_0123456789abcdef01234567" } : { q: "x" };
      const ap = parseJson(await host.hub.mcpCall(tool, callArgs, { taskSessionId: sid, authFp }));
      assert.equal(ap.status, "APPROVAL_REQUIRED", `${tool} must require approval`);
      assert.equal(ap.external_summary.taskGrantTag, undefined, `${tool} must NOT expose taskGrantTag`);
      const rej = await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true });
      assert.equal(rej.ok, false, `${tool} must reject taskGrant: true`);
      assert.equal(rej.status, 409);
      assert.equal(calls.length, 0, `${tool} must execute 0 RPCs when taskGrant rejected`);
    }

    // Non-boolean taskGrant -> 400
    const eligibleAp = parseJson(await host.hub.mcpCall("docs__search", { q: "ok" }, { taskSessionId: sid, authFp }));
    assert.equal((await host.hub.decideApproval(eligibleAp.approval_id, "approve", { taskGrant: "true" })).status, 400);
    assert.equal((await host.hub.decideApproval(eligibleAp.approval_id, "reject", { taskGrant: true })).status, 400);
    assert.equal(calls.length, 0);

    // Legacy client (no taskGrantKey) -> no taskGrantTag & ordinary call works
    host.hub._applyHelloSchemas({
      externalPolicies: {
        docs__legacy: { requireApproval: true, approvalPolicy: "auto", engine: "external", originalName: "legacy", serverId: "docs" },
      },
      externalTools: [
        { name: "docs__legacy", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } },
      ],
    });
    const legAp = parseJson(await host.hub.mcpCall("docs__legacy", {}, { taskSessionId: sid, authFp }));
    assert.equal(legAp.external_summary.taskGrantTag, undefined);
    assert.equal((await host.hub.decideApproval(legAp.approval_id, "approve", { taskGrant: true })).status, 409);

    // Non-task call without session header -> no taskGrantTag
    host.hub._applyHelloSchemas(makeExtFixtures());
    const noSessAp = parseJson(await host.hub.mcpCall("docs__search", { q: "plain" }));
    assert.equal(noSessAp.external_summary.taskGrantTag, undefined);
    assert.equal((await host.hub.decideApproval(noSessAp.approval_id, "approve", { taskGrant: true })).status, 409);

    // batch_tools never gets taskGrantTag
    const batchAp = parseJson(await host.hub.mcpCall("batch_tools", { steps: [{ tool: "docs__search", arguments: { q: "b" } }] }, { taskSessionId: sid, authFp }));
    assert.equal(batchAp.status, "APPROVAL_REQUIRED");
    assert.equal((await host.hub.decideApproval(batchAp.approval_id, "approve", { taskGrant: true })).status, 409);

    // _sanitizeExternalPolicies NEVER retains taskGrantKey; liveKeys rejects invalid / mandatory / ego / bypass / redactArgs / noBatch
    const badRaw = {
      bad_key: { engine: "external", approvalPolicy: "auto", taskGrantKey: "NOT_HEX" },
      bad_mand: { engine: "external", approvalPolicy: "always", mandatoryApproval: true, taskGrantKey: KEY_A },
      bad_bypass: { engine: "external", approvalPolicy: "bypass", taskGrantKey: KEY_A },
      bad_nobatch: { engine: "external", approvalPolicy: "auto", noBatch: true, taskGrantKey: KEY_A },
      bad_redact: { engine: "external", approvalPolicy: "auto", redactArgs: true, taskGrantKey: KEY_A },
      bad_ego: { engine: "ego", approvalPolicy: "auto", taskGrantKey: KEY_A },
    };
    host.hub._applyHelloSchemas({ externalPolicies: badRaw });
    const san = host.hub._getKv("externalPolicies", {});
    for (const k of Object.keys(san)) {
      assert.equal(san[k].taskGrantKey, undefined, `${k} must not persist taskGrantKey`);
      assert.equal(host.hub._tg.liveKeys.has(k), false, `${k} must not enter liveKeys`);
    }

    console.log("[PASS] 3. Eligibility rules, mandatory rejection, legacy client & non-boolean/no-downgrade guards");
  } finally {
    host.cleanup();
  }
}

async function testLifecycleInvalidationRevokeAndDelayedFirstReceipt() {
  // 4a) Explicit revoke with strict id check cancels ONLY grant RPC, never unrelated read_file!
  {
    const { host, authFp } = await setupHubWithFixtures();
    const calls = [];
    const revokes = [];
    const pendingRes = new Map();
    try {
      attachClient(host, calls, revokes, (msg, ws) => {
        if (msg.name === "read_file" || msg.taskGrantContext?.seq === 1) {
          pendingRes.set(msg.id, { msg, ws });
          return;
        }
        queueMicrotask(() => {
          void host.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok", meta: {} }));
        });
      });
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const ap = parseJson(await host.hub.mcpCall("docs__search", { q: "rev" }, { taskSessionId: sid, authFp }));
      assert.equal((await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true })).ok, true);

      // Start unrelated read_file AND seq=1 repeat concurrently
      const readP = host.hub.mcpCall("read_file", { path: "a.txt" });
      const grantP = host.hub.mcpCall("docs__search", { q: "rev" }, { taskSessionId: sid, authFp });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(pendingRes.size, 2);

      // Stale/wrong revoke id -> 409, does NOT revoke
      assert.equal((await host.hub.revokeTaskGrant("apr_wrong_id")).status, 409);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant.id, ap.approval_id);

      // Exact id revoke -> cancels seq=1 ONLY, read_file completes normally!
      const revRes = await host.hub.revokeTaskGrant(ap.approval_id);
      assert.equal(revRes.ok, true);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
      assert.ok(revokes.some((m) => m.id === ap.approval_id));

      const grantRes = await grantP;
      assert.equal(grantRes.isError, true);

      const rfEntry = [...pendingRes.values()].find((e) => e.msg.name === "read_file");
      await host.hub.webSocketMessage(rfEntry.ws, JSON.stringify({ type: "tool_result", id: rfEntry.msg.id, ok: true, text: "file-ok", meta: {} }));
      const readRes = await readP;
      assert.equal(readRes.isError, false);
      assert.equal(readRes.content[0].text, "file-ok");
    } finally {
      host.cleanup();
    }
  }

  // 4b) Delayed seq=0 receipt after stopAllAutomation / revoke / seq=0 failure must NEVER activate grant!
  for (const mode of ["stop", "revoke", "fail"]) {
    const { host, authFp } = await setupHubWithFixtures();
    const calls = [];
    const revokes = [];
    let releaseSeq0 = null;
    try {
      attachClient(host, calls, revokes, (msg, ws) => {
        releaseSeq0 = (ok = true) =>
          host.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok, text: ok ? "late-ok" : "err", meta: {} }));
      });
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const pendingQueued = parseJson(await host.hub.mcpCall("docs__search", { q: "queued" }, { taskSessionId: sid, authFp }));
      const ap = parseJson(await host.hub.mcpCall("docs__search", { q: "init" }, { taskSessionId: sid, authFp }));
      const decP = host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true });
      await new Promise((r) => setTimeout(r, 10));
      assert.ok(releaseSeq0, "seq=0 must be in flight");
      // Before seq=0 settles, public taskGrant MUST stay null!
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

      if (mode === "stop") {
        await host.hub.stopAllAutomation("emergency");
        await host.hub.resumeAutomation({ confirm: true, expectedEpoch: host.hub._getAutomationStop().epoch });
        await host.hub.setPolicy("auto");
      } else if (mode === "revoke") {
        assert.equal((await host.hub.revokeTaskGrant(ap.approval_id)).ok, true);
      }
      releaseSeq0(mode !== "fail");
      await decP;
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, `${mode}: grant must never activate`);
      assert.ok(revokes.some((m) => m.id === ap.approval_id), `${mode}: must notify client revoke`);
      if (mode === "stop") {
        // Pending approval queued before stop must also not keep taskGrant eligibility!
        assert.equal((await host.hub.decideApproval(pendingQueued.approval_id, "approve", { taskGrant: true })).status, 409);
        assert.equal(host.hub._tg.pending.has(pendingQueued.approval_id), false);
      }
    } finally {
      host.cleanup();
    }
  }

  // 4c) DELETE, mode change, tool disabled, schemas_sync, ws disconnect, auth rotate, DO restart, markDeleted
  const { host, authFp } = await setupHubWithFixtures();
  const calls = [];
  const revokes = [];
  let ws = null;
  try {
    ws = attachClient(host, calls, revokes);
    const issueAndActivate = async (q) => {
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const ap = parseJson(await host.hub.mcpCall("docs__search", { q }, { taskSessionId: sid, authFp }));
      assert.equal((await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true })).ok, true);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant.id, ap.approval_id);
      return { sid, ap };
    };

    // DELETE session
    const d1 = await issueAndActivate("del");
    await host.hub.endTaskSession(d1.sid, authFp);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

    // setPolicy readonly -> back to auto does NOT resurrect
    await issueAndActivate("pol");
    await host.hub.setPolicy("readonly");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    await host.hub.setPolicy("auto");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

    // setExternalToolMode disabled -> back to default does NOT resurrect
    await issueAndActivate("dis");
    await host.hub.setExternalToolMode("docs__search", "disabled");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    await host.hub.setExternalToolMode("docs__search", "default");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

    // schemas_sync (policy/tool reload)
    await issueAndActivate("sch");
    const fx = makeExtFixtures();
    host.hub._applyHelloSchemas({ externalTools: fx.externalTools, externalPolicies: fx.externalPolicies });
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

    // Client disconnect / reconnect
    await issueAndActivate("dc");
    await host.detachClient(ws);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    ws = attachClient(host, calls, revokes);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    host.hub._applyHelloSchemas(makeExtFixtures());

    // Token rotation (syncAuthMeta tokenEpoch bump)
    const rotGrant = await issueAndActivate("rot");
    await host.hub.syncAuthMeta({ deviceId: "dev_tg1", tokenEpoch: 1001, gatewayTokenHash: await sha256Base64Url("new_tok"), deleted: false });
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    assert.equal((await host.hub.verifyMcpRequest("dev_tg1", { type: "gateway_token_or_legacy", token: "new_tok" }, "127.0.0.1")).valid, true);

    // Refresh authFp after rotation, re-sync live keys (rotation clears liveKeys), test DO restart
    host.hub._applyHelloSchemas(makeExtFixtures());
    const newFp = (await host.hub.verifyMcpRequest("dev_tg1", { type: "gateway_token_or_legacy", token: "new_tok" }, "127.0.0.1")).authFp;
    const sidR = await host.hub.issueTaskSession("dev_tg1", newFp);
    const apR = parseJson(await host.hub.mcpCall("docs__search", { q: "rst" }, { taskSessionId: sidR, authFp: newFp }));
    assert.equal((await host.hub.decideApproval(apR.approval_id, "approve", { taskGrant: true })).ok, true);
    host.reload();
    ws = attachClient(host, calls, revokes);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    assert.equal(parseJson(await host.hub.mcpCall("docs__search", { q: "rst" }, { taskSessionId: sidR, authFp: newFp })).status, "APPROVAL_REQUIRED");
    assert.ok(rotGrant.sid);

    // Re-sync live keys after reload before testing delete/purge path
    host.hub._applyHelloSchemas(makeExtFixtures());
    const sidDel = await host.hub.issueTaskSession("dev_tg1", newFp);
    const apDel = parseJson(await host.hub.mcpCall("docs__search", { q: "purge" }, { taskSessionId: sidDel, authFp: newFp }));
    assert.equal((await host.hub.decideApproval(apDel.approval_id, "approve", { taskGrant: true })).ok, true);
    await host.hub.markDeletedAndKick();
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

    console.log("[PASS] 4. Lifecycle invalidation (revoke, delayed seq=0 stop/revoke/fail, DELETE, policy, schema, disconnect, rotation, restart, purge)");
  } finally {
    host.cleanup();
  }
}

async function testWorkerHttpAndAdminRoutes() {
  const { default: workerDefault } = await import("../worker/index.mjs");
  const secret = "S".repeat(40);
  const rpcCalls = [];
  const sessionCookie = await createSessionCookie({ role: "admin", pwVersion: 1, exp: Date.now() + 60_000 }, secret);
  let verifyProbe = false;
  const relayStub = {
    async verifyMcpRequest() {
      rpcCalls.push("verifyMcpRequest");
      return { valid: true, via: "gateway_token", authFp: "fp_synth_123", ...(verifyProbe ? { stdSessionProbe: true } : {}) };
    },
    async mcpInstructions() {
      rpcCalls.push("mcpInstructions");
      return "";
    },
    async issueTaskSession(devId, fp, opts) {
      rpcCalls.push(opts ? `issueTaskSession:${devId}:${Boolean(fp)}:${JSON.stringify(opts)}` : `issueTaskSession:${devId}:${Boolean(fp)}`);
      return "ts_http_synth_abc";
    },
    async setStdSessionProbe(enabled) {
      rpcCalls.push({ op: "setStdSessionProbe", enabled });
      return { ok: true, stdSessionProbe: enabled };
    },
    async endTaskSession(sid, fp) {
      rpcCalls.push(`endTaskSession:${Boolean(sid)}:${Boolean(fp)}`);
      return { ok: true };
    },
    async mcpCall(name, args, opts) {
      rpcCalls.push({ op: "mcpCall", name, opts });
      return { content: [{ type: "text", text: "ok" }], isError: false };
    },
    async decideApproval(apId, decision, opts) {
      rpcCalls.push({ op: "decideApproval", apId, decision, opts });
      return { ok: true, httpStatus: 200, status: "executed" };
    },
    async revokeTaskGrant(id) {
      rpcCalls.push({ op: "revokeTaskGrant", id });
      return { ok: true, status: 200, taskGrant: null };
    },
  };
  const regStub = {
    getAdminPwVersion: async () => ({ pwVersion: 1 }),
    fetch: async () => new Response(JSON.stringify({ pwVersion: 1 }), { status: 200, headers: { "Content-Type": "application/json" } }),
  };
  const env = {
    SESSION_SECRET: secret,
    RELAY_HUB: { idFromName: () => "id1", get: () => relayStub },
    REGISTRY_HUB: { idFromName: () => "reg", get: () => regStub },
  };
  const mkReq = (path, init = {}) => new Request(`https://hub.example${path}`, init);

  // Ordinary initialize (NO X-MCP-Task: new) -> 0 extra RPCs, NO Mcp-Session-Id header
  rpcCalls.length = 0;
  const initNorm = await workerDefault.fetch(
    mkReq("/mcp/dev_tg1", {
      method: "POST",
      headers: { Authorization: "Bearer tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }),
    }),
    env
  );
  assert.equal(initNorm.status, 200);
  assert.equal(initNorm.headers.get("Mcp-Session-Id"), null);
  assert.ok(!rpcCalls.some((c) => String(c).startsWith("issueTaskSession")));

  // Task initialize (X-MCP-Task: new) -> Mcp-Session-Id header ONLY, never in JSON body
  rpcCalls.length = 0;
  const initTask = await workerDefault.fetch(
    mkReq("/mcp/dev_tg1", {
      method: "POST",
      headers: { Authorization: "Bearer tok", "Content-Type": "application/json", "X-MCP-Task": "new" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-03-26" } }),
    }),
    env
  );
  assert.equal(initTask.status, 200);
  assert.equal(initTask.headers.get("Mcp-Session-Id"), "ts_http_synth_abc");
  assert.ok(!(await initTask.text()).includes("ts_http_synth_abc"));
  assert.ok(rpcCalls.includes("issueTaskSession:dev_tg1:true"));

  // Ordinary tools/call (no Mcp-Session-Id) -> opts has no taskSessionId
  rpcCalls.length = 0;
  await workerDefault.fetch(
    mkReq("/mcp/dev_tg1", {
      method: "POST",
      headers: { Authorization: "Bearer tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "docs__search", arguments: {} } }),
    }),
    env
  );
  assert.deepEqual(rpcCalls.find((c) => c?.op === "mcpCall").opts, {});

  // Task tools/call (with Mcp-Session-Id) -> forwarded via opts (0 extra RPCs)
  rpcCalls.length = 0;
  await workerDefault.fetch(
    mkReq("/mcp/dev_tg1", {
      method: "POST",
      headers: { Authorization: "Bearer tok", "Content-Type": "application/json", "Mcp-Session-Id": "ts_http_synth_abc" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "docs__search", arguments: {} } }),
    }),
    env
  );
  assert.deepEqual(rpcCalls.find((c) => c?.op === "mcpCall").opts, { taskSessionId: "ts_http_synth_abc", authFp: "fp_synth_123" });

  // DELETE without session -> 0 endTaskSession RPC; DELETE with session -> calls endTaskSession
  rpcCalls.length = 0;
  await workerDefault.fetch(mkReq("/mcp/dev_tg1", { method: "DELETE", headers: { Authorization: "Bearer tok" } }), env);
  assert.ok(!rpcCalls.some((c) => String(c).startsWith("endTaskSession")));
  await workerDefault.fetch(
    mkReq("/mcp/dev_tg1", { method: "DELETE", headers: { Authorization: "Bearer tok", "Mcp-Session-Id": "ts_http_synth_abc" } }),
    env
  );
  assert.ok(rpcCalls.includes("endTaskSession:true:true"));

  // Admin approval & task-grant-revoke (same-origin + admin cookie + strict types)
  const adminHdr = {
    Cookie: `gemini_mcp_session=${encodeURIComponent(sessionCookie)}`,
    Origin: "https://hub.example",
    "Content-Type": "application/json",
  };
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/approvals/apr_1", {
          method: "POST",
          headers: adminHdr,
          body: JSON.stringify({ decision: "approve", taskGrant: "yes" }),
        }),
        env
      )
    ).status,
    400
  );
  rpcCalls.length = 0;
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/approvals/apr_1", {
          method: "POST",
          headers: adminHdr,
          body: JSON.stringify({ decision: "approve", taskGrant: true }),
        }),
        env
      )
    ).status,
    200
  );
  assert.deepEqual(rpcCalls[0], { op: "decideApproval", apId: "apr_1", decision: "approve", opts: { taskGrant: true } });

  // task-grant-revoke: cross-origin 403, missing id 400, valid 200
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/task-grant-revoke", {
          method: "POST",
          headers: { ...adminHdr, Origin: "https://evil.example" },
          body: JSON.stringify({ id: "apr_1" }),
        }),
        env
      )
    ).status,
    403
  );
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/task-grant-revoke", {
          method: "POST",
          headers: adminHdr,
          body: JSON.stringify({ id: "" }),
        }),
        env
      )
    ).status,
    400
  );
  rpcCalls.length = 0;
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/task-grant-revoke", {
          method: "POST",
          headers: adminHdr,
          body: JSON.stringify({ id: "apr_1" }),
        }),
        env
      )
    ).status,
    200
  );
  assert.deepEqual(rpcCalls[0], { op: "revokeTaskGrant", id: "apr_1" });

  // Standard MCP initialize WITHOUT X-MCP-Task when stdSessionProbe=true -> observe-only session header ONLY
  verifyProbe = true;
  rpcCalls.length = 0;
  const initProbe = await workerDefault.fetch(
    mkReq("/mcp/dev_tg1", {
      method: "POST",
      headers: { Authorization: "Bearer tok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 20, method: "initialize", params: { protocolVersion: "2025-03-26" } }),
    }),
    env
  );
  assert.equal(initProbe.status, 200);
  assert.equal(initProbe.headers.get("Mcp-Session-Id"), "ts_http_synth_abc");
  assert.ok(!(await initProbe.text()).includes("ts_http_synth_abc"));
  assert.ok(rpcCalls.includes('issueTaskSession:dev_tg1:true:{"grantEligible":false}'));
  verifyProbe = false;

  // std-session-probe admin route: cross-origin 403, non-boolean 400, valid true/false 200
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/std-session-probe", {
          method: "POST",
          headers: { ...adminHdr, Origin: "https://evil.example" },
          body: JSON.stringify({ enabled: true }),
        }),
        env
      )
    ).status,
    403
  );
  for (const badBody of [{}, { enabled: "true" }, { enabled: 1 }]) {
    assert.equal(
      (
        await workerDefault.fetch(
          mkReq("/api/admin/devices/dev_tg1/std-session-probe", {
            method: "POST",
            headers: adminHdr,
            body: JSON.stringify(badBody),
          }),
          env
        )
      ).status,
      400
    );
  }
  rpcCalls.length = 0;
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/std-session-probe", {
          method: "POST",
          headers: adminHdr,
          body: JSON.stringify({ enabled: true }),
        }),
        env
      )
    ).status,
    200
  );
  assert.deepEqual(rpcCalls[0], { op: "setStdSessionProbe", enabled: true });
  rpcCalls.length = 0;
  assert.equal(
    (
      await workerDefault.fetch(
        mkReq("/api/admin/devices/dev_tg1/std-session-probe", {
          method: "POST",
          headers: adminHdr,
          body: JSON.stringify({ enabled: false }),
        }),
        env
      )
    ).status,
    200
  );
  assert.deepEqual(rpcCalls[0], { op: "setStdSessionProbe", enabled: false });

  console.log("[PASS] 5. Worker HTTP MCP headers/0-extra-RPC & admin routes auth/same-origin/type strictness");
}

async function testReviewFixesMemoryKeysPolicyRevokeAndCapacity() {
  // 1) taskGrantKey must NEVER persist in SQLite kv; cold restart & client replace clear liveKeys until next sync
  {
    const { host, authFp } = await setupHubWithFixtures();
    const calls = [];
    const revokes = [];
    try {
      const ws1 = attachClient(host, calls, revokes);
      host.hub._applyHelloSchemas(makeExtFixtures());
      const polKv = host.db.prepare("SELECT value FROM kv WHERE key = 'externalPolicies'").get();
      assert.ok(polKv && !polKv.value.includes(KEY_A) && !polKv.value.includes(KEY_B), "kv.externalPolicies must NEVER persist taskGrantKey");
      assert.ok(!polKv.value.includes("taskGrantKey"), "kv.externalPolicies must not contain taskGrantKey property");

      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const apLive = parseJson(await host.hub.mcpCall("docs__search", { q: "live" }, { taskSessionId: sid, authFp }));
      assert.equal(typeof apLive.external_summary.taskGrantTag, "string", "synced live key must enable taskGrantTag");

      // Cold restart drops in-memory liveKeys -> grant denied, ordinary tool still works!
      host.reload();
      host.socketsByTag.get("client").length = 0;
      const ws2 = attachClient(host, calls, revokes);
      const sid2 = await host.hub.issueTaskSession("dev_tg1", authFp);
      const apCold = parseJson(await host.hub.mcpCall("docs__search", { q: "cold" }, { taskSessionId: sid2, authFp }));
      assert.equal(apCold.external_summary.taskGrantTag, undefined, "cold restart without live key must refuse taskGrantTag");
      assert.equal((await host.hub.decideApproval(apCold.approval_id, "approve", { taskGrant: true })).status, 409);
      assert.equal((await host.hub.decideApproval(apCold.approval_id, "approve")).ok, true, "ordinary approve must still work after restart");

      // Next valid schemas_sync restores liveKeys
      host.hub._applyHelloSchemas(makeExtFixtures());
      const apRestored = parseJson(await host.hub.mcpCall("docs__search", { q: "resync" }, { taskSessionId: sid2, authFp }));
      assert.equal(typeof apRestored.external_summary.taskGrantTag, "string", "resync must restore live taskGrant eligibility");

      // Client replacement on reloaded DO clears liveKeys until next sync
      const cliList = host.socketsByTag.get("client");
      cliList.splice(cliList.indexOf(ws2), 1);
      await host.hub.webSocketClose(ws2);
      attachClient(host, calls, revokes);
      const apAfterRepl = parseJson(await host.hub.mcpCall("docs__search", { q: "repl" }, { taskSessionId: sid2, authFp }));
      assert.equal(apAfterRepl.external_summary.taskGrantTag, undefined, "client replace without resync must not keep old live key");

      // Delta hello (v2, matching toolsHash & policiesHash): task-grant device requests need_schemas & restores new tasks without resurrecting old grant/pending
      const fxHash = makeExtFixtures();
      const th = "th_same_1";
      const ph = "ph_same_1";
      host.hub._applyHelloSchemas({ ...fxHash, toolsHash: th, policiesHash: ph });
      const oldSid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const oldAp = parseJson(await host.hub.mcpCall("docs__search", { q: "pre_delta" }, { taskSessionId: oldSid, authFp }));
      assert.ok((await host.hub.decideApproval(oldAp.approval_id, "approve", { taskGrant: true })).ok);
      host.reload();
      const ctrlMsgs = [];
      const wsDelta = host.attachClient({
        ready: false,
        onSend(msg) {
          ctrlMsgs.push(msg);
        },
      });
      await host.hub.webSocketMessage(wsDelta, JSON.stringify({ type: "hello", v: 2, toolsHash: th, policiesHash: ph }));
      assert.ok(ctrlMsgs.some((m) => m?.type === "need_schemas"), "delta hello on task-grant device after cold restart must request need_schemas");
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, "old grant must not resurrect");
      await host.hub.webSocketMessage(wsDelta, JSON.stringify({ type: "schemas_sync", ...fxHash, toolsHash: th, policiesHash: ph }));
      const newSid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const newAp = parseJson(await host.hub.mcpCall("docs__search", { q: "post_delta" }, { taskSessionId: newSid, authFp }));
      assert.equal(typeof newAp.external_summary.taskGrantTag, "string", "schemas_sync after delta hello must restore new task eligibility");

      // Ordinary device (no taskGrantTools) delta hello with matching hashes MUST NOT trigger need_schemas!
      const plainHost = await createTestRelayHub({ mode: "auto" });
      try {
        plainHost.hub._applyHelloSchemas({
          externalTools: [{ name: "docs__plain", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }],
          externalPolicies: { docs__plain: { engine: "external", approvalPolicy: "auto", serverId: "docs" } },
          configuredServers: [{ serverId: "docs", enabled: true, transport: "http", status: "running" }],
          toolsHash: "th_plain",
          policiesHash: "ph_plain",
        });
        plainHost.reload();
        const plainMsgs = [];
        const wsPlain = plainHost.attachClient({
          ready: false,
          onSend(msg) {
            plainMsgs.push(msg);
          },
        });
        await plainHost.hub.webSocketMessage(wsPlain, JSON.stringify({ type: "hello", v: 2, toolsHash: "th_plain", policiesHash: "ph_plain" }));
        assert.ok(!plainMsgs.some((m) => m?.type === "need_schemas"), "ordinary device delta hello must NOT send need_schemas");
      } finally {
        plainHost.cleanup();
      }
    } finally {
      host.cleanup();
    }
  }

  // 2) setOcrMode & setDomainPolicy: real change revokes active/pending/in-flight & audits truthfully; no-op keeps grant
  for (const kind of ["ocr", "domain"]) {
    const { host, authFp } = await setupHubWithFixtures();
    const calls = [];
    const revokes = [];
    try {
      let holdRepeat = false;
      let holdInit = false;
      let releaseHeld = null;
      attachClient(host, calls, revokes, (msg, ws) => {
        if ((holdRepeat && msg.taskGrantContext?.seq === 1) || (holdInit && msg.taskGrantContext?.seq === 0)) {
          releaseHeld = (ok = true) =>
            host.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok, text: ok ? "late-ok" : "err", meta: {} }));
          return;
        }
        queueMicrotask(() => {
          void host.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok", meta: {} }));
        });
      });
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const qCall = (q = "pol") => host.hub.mcpCall("docs__search", { q }, { taskSessionId: sid, authFp });
      const ap = parseJson(await qCall());
      assert.ok((await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true })).ok);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant?.remaining, 3);

      // Identical no-op config re-apply MUST NOT kill active grant
      if (kind === "ocr") {
        await host.hub.setOcrMode("off");
      } else {
        const curDom = (await host.hub.getStateSnapshot()).domainPolicy;
        await host.hub.setDomainPolicy({ allowedDomains: curDom.allowedDomains, strictAllowlist: curDom.strictAllowlist });
      }
      assert.equal((await host.hub.getStateSnapshot()).taskGrant?.id, ap.approval_id, `${kind} no-op must not revoke active grant`);
      assert.equal(revokes.length, 0);

      // Enqueue a second pending approval carrying taskGrant eligibility to verify clearPending on real change
      const pendBefore = parseJson(await qCall("pend_before"));
      assert.equal(typeof pendBefore.external_summary.taskGrantTag, "string");

      // Real change while seq=1 is in flight -> cancels repeat, revokes grant, clears pending, writes truthful error audit!
      holdRepeat = true;
      const repP = qCall();
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(calls.length, 2, "seq=1 repeat should be in flight");
      if (kind === "ocr") {
        await host.hub.setOcrMode("win_ocr");
      } else {
        await host.hub.setDomainPolicy({ strictAllowlist: true, allowedDomains: ["demo.invalid"] });
      }
      const repRes = await repP;
      assert.equal(repRes.isError, true, `${kind}: cancelled repeat must return error`);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, `${kind}: active grant must be null after policy change`);
      assert.ok(revokes.some((m) => m.id === ap.approval_id), `${kind}: client must receive task_grant_revoke`);
      assert.equal(host.hub._tg.pending.has(pendBefore.approval_id), false, `${kind}: pending task-grant meta must be cleared`);

      // Truthful audit recorded for cancelled repeat attempt
      const cmds = (await host.hub.getStateSnapshot()).commands;
      const cancelAudit = cmds.find((c) => String(c.command).includes(`taskGrant id=${ap.approval_id}`) && String(c.command).includes("seq=1/3"));
      assert.ok(cancelAudit && cancelAudit.status === "error", `${kind}: cancelled repeat must write truthful error audit`);

      // Restoring original policy MUST NOT resurrect old grant
      if (kind === "ocr") {
        await host.hub.setOcrMode("off");
      } else {
        await host.hub.setDomainPolicy({ reset: true });
      }
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, `${kind}: restoring policy must not resurrect grant`);
      assert.equal(parseJson(await qCall()).status, "APPROVAL_REQUIRED");
      assert.equal(calls.length, 2, `${kind}: no extra repeat RPC after revoke`);

      // Delayed seq=0 receipt across policy change must never activate grant
      holdRepeat = false;
      holdInit = true;
      releaseHeld = null;
      const revBeforeInit = revokes.length;
      const ap2 = parseJson(await qCall("init_pol"));
      const decP = host.hub.decideApproval(ap2.approval_id, "approve", { taskGrant: true });
      await new Promise((r) => setTimeout(r, 10));
      assert.ok(releaseHeld, `${kind}: seq=0 must be held`);
      if (kind === "ocr") {
        await host.hub.setOcrMode("win_ocr");
      } else {
        await host.hub.setDomainPolicy({ strictAllowlist: true, allowedDomains: ["other.invalid"] });
      }
      releaseHeld(true);
      await decP;
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, `${kind}: delayed seq=0 must not activate`);
      assert.ok(revokes.slice(revBeforeInit).some((m) => m.id === ap2.approval_id));
    } finally {
      host.cleanup();
    }
  }

  // 2b) Failed repeat RPC (dispatch error / client offline before send) revokes remaining repeats & records error audit
  {
    const { host, authFp } = await setupHubWithFixtures();
    const calls = [];
    const revokes = [];
    try {
      let failNext = false;
      attachClient(host, calls, revokes, (msg, ws) => {
        queueMicrotask(() => {
          void host.hub.webSocketMessage(
            ws,
            JSON.stringify({ type: "tool_result", id: msg.id, ok: !failNext, text: failNext ? "boom" : "ok", meta: {} })
          );
        });
      });
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const ap = parseJson(await host.hub.mcpCall("docs__search", { q: "failrep" }, { taskSessionId: sid, authFp }));
      assert.ok((await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true })).ok);
      failNext = true;
      const r1 = await host.hub.mcpCall("docs__search", { q: "failrep" }, { taskSessionId: sid, authFp });
      assert.equal(r1.isError, true);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, "failed repeat must not keep claiming remaining repeats");
      const cmds = (await host.hub.getStateSnapshot()).commands;
      const errAudit = cmds.find((c) => String(c.command).includes(`taskGrant id=${ap.approval_id}`) && String(c.command).includes("seq=1/3"));
      assert.ok(errAudit && errAudit.status === "error", "failed repeat must record error audit");
    } finally {
      host.cleanup();
    }
  }

  // 3) Concurrent session issuance strictly <= 64 + eviction revokes owned grant + stale issue after stop/rotation blocked
  {
    const { host, authFp } = await setupHubWithFixtures();
    const calls = [];
    const revokes = [];
    try {
      attachClient(host, calls, revokes);
      const sid0 = await host.hub.issueTaskSession("dev_tg1", authFp);
      const ap0 = parseJson(await host.hub.mcpCall("docs__search", { q: "evict" }, { taskSessionId: sid0, authFp }));
      assert.ok((await host.hub.decideApproval(ap0.approval_id, "approve", { taskGrant: true })).ok);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant?.id, ap0.approval_id);

      // 80 concurrent issues alongside 1 existing session -> STRICTLY <= 64!
      const issued = await Promise.all(Array.from({ length: 80 }, () => host.hub.issueTaskSession("dev_tg1", authFp)));
      assert.ok(issued.every((s) => s.startsWith("ts_")));
      assert.ok(host.hub._tg.sessions.size <= 64, `sessionCount must be <= 64, got ${host.hub._tg.sessions.size}`);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, "evicting session owning active grant must clear snapshot grant");
      assert.ok(revokes.some((m) => m.id === ap0.approval_id), "evicting session owning active grant must send revoke");
      assert.equal(parseJson(await host.hub.mcpCall("docs__search", { q: "evict" }, { taskSessionId: sid0, authFp })).status, "APPROVAL_REQUIRED");

      // Concurrent end + issue race: ending a session mid-flight never resurrects grant
      const sidC = await host.hub.issueTaskSession("dev_tg1", authFp);
      const apC = parseJson(await host.hub.mcpCall("docs__search", { q: "race" }, { taskSessionId: sidC, authFp }));
      assert.ok((await host.hub.decideApproval(apC.approval_id, "approve", { taskGrant: true })).ok);
      await Promise.all([
        host.hub.endTaskSession(sidC, authFp),
        host.hub.endTaskSession(sidC, authFp),
        host.hub.issueTaskSession("dev_tg1", authFp),
      ]);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

      // Stale issueTaskSession racing with stopAllAutomation MUST NOT leave a live session after stop
      const stopRace = Promise.all([
        host.hub.issueTaskSession("dev_tg1", authFp),
        host.hub.issueTaskSession("dev_tg1", authFp),
        host.hub.stopAllAutomation("race-stop"),
      ]);
      const [s1, s2] = await stopRace;
      if (s1 || s2) {
        // Any session returned before stop won the race must now be gone from the store
        await host.hub.resumeAutomation({ confirm: true, expectedEpoch: host.hub._getAutomationStop().epoch });
        await host.hub.setPolicy("auto");
        for (const sid of [s1, s2].filter(Boolean)) {
          const r = parseJson(await host.hub.mcpCall("docs__search", { q: "poststop" }, { taskSessionId: sid, authFp }));
          assert.equal(r.external_summary.taskGrantTag, undefined, "session from stop race must not remain valid");
        }
      }
      assert.equal(host.hub._tg.sessions.size, 0, "stopAllAutomation race must leave 0 sessions");
    } finally {
      host.cleanup();
    }
  }

  // 4) Recovery after stop->resume->auto & no stale taskGrantTag on pending rows after DELETE / OCR / domain change
  for (const action of ["resume", "delete", "ocr"]) {
    const { host, authFp } = await setupHubWithFixtures();
    const calls = [];
    const revokes = [];
    const uiPatches = [];
    try {
      attachClient(host, calls, revokes);
      host.attachUi({
        onSend(msg) {
          if (msg?.type === "patch" && Array.isArray(msg.approvals)) uiPatches.push(msg);
        },
      });
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const qCall = async (s) => parseJson(await host.hub.mcpCall("docs__search", { q: "rec" }, { taskSessionId: s, authFp }));
      const orig = await qCall(sid);
      assert.equal(typeof orig.external_summary.taskGrantTag, "string");

      if (action === "resume") {
        const stopped = await host.hub.stopAllAutomation("synthetic");
        assert.ok((await host.hub.resumeAutomation({ confirm: true, expectedEpoch: stopped.automationStop.epoch })).ok);
        assert.ok((await host.hub.setPolicy("auto")).ok);
      } else if (action === "delete") {
        await host.hub.endTaskSession(sid, authFp);
      } else {
        await host.hub.setOcrMode("win_ocr");
      }

      // Stale pending row must NOT expose taskGrantTag in snapshot (nor accept taskGrant:true)
      const row = (await host.hub.getStateSnapshot()).approvals.find((a) => a.id === orig.approval_id);
      assert.equal(row?.external_summary?.taskGrantTag, undefined, `${action}: stale pending row must strip taskGrantTag`);
      assert.equal((await host.hub.decideApproval(orig.approval_id, "approve", { taskGrant: true })).status, 409);
      assert.equal(calls.length, 0, `${action}: rejected stale taskGrant must dispatch 0 RPCs`);

      // UI received updated approvals patch without taskGrantTag on delete/ocr
      if (action === "delete" || action === "ocr") {
        const lastPatch = uiPatches[uiPatches.length - 1];
        const pRow = lastPatch?.approvals?.find((a) => a.id === orig.approval_id);
        assert.ok(pRow && !pRow.external_summary?.taskGrantTag, `${action}: UI must receive updated pending card without taskGrantTag`);
        // Ordinary approval on original pending row MUST still work!
        assert.equal((await host.hub.decideApproval(orig.approval_id, "approve")).ok, true, `${action}: ordinary approval must remain valid`);
      }

      // Brand-new session after stop->resume->auto (or delete/ocr) gets taskGrantTag again!
      const fresh = await qCall(await host.hub.issueTaskSession("dev_tg1", authFp));
      assert.equal(typeof fresh.external_summary?.taskGrantTag, "string", `${action}: fresh session must offer taskGrantTag`);
    } finally {
      host.cleanup();
    }
  }

  console.log("[PASS] 6. Review fixes: memory-only taskGrantKey, delta hello, setOcrMode/setDomainPolicy revoke+audit, atomic <=64 capacity, recovery & no stale card tag");
}

async function testEffectiveSessionDeadlineAndTtlCapping() {
  // 1) Exact grant-time-window.inc reproduction: 29m59s elapsed (1000ms left on 30m session)
  {
    const { host, authFp } = await setupHubWithFixtures();
    const originalNow = Date.now;
    let fakeNow = originalNow();
    try {
      Date.now = () => fakeNow;
      const calls = [];
      const revokes = [];
      attachClient(host, calls, revokes);
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      fakeNow += 1_799_000;
      const call = () => host.hub.mcpCall("docs__search", { q: "win" }, { taskSessionId: sid, authFp });
      const ap = parseJson(await call());
      assert.equal(host.hub._tg.pending.get(ap.approval_id)?.expiresAt, fakeNow + 1000, "pending grant must cap expiry to session deadline");
      const approved = await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true });
      assert.equal(approved.ok, true);
      const shownRemaining = (await host.hub.getStateSnapshot()).taskGrant.expiresAt - fakeNow;
      assert.equal(shownRemaining, 1000, "snapshot expiresAt must reflect remaining session window");

      // Advance 400ms before seq=1 repeat -> ttlMs shrinks to 600ms, never extends!
      fakeNow += 400;
      const rep = await call();
      assert.equal(rep.isError, false);
      assert.deepEqual(
        calls.map((c) => c.taskGrantContext?.ttlMs),
        [1000, 600],
        "seq=0 and seq=1 ttlMs must both stay strictly bounded by session deadline"
      );

      // Advance past expiry (total +1001ms from approval) -> null grant & fallback to approval
      fakeNow += 601;
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
      assert.equal(parseJson(await call()).status, "APPROVAL_REQUIRED");
      assert.equal(calls.length, 2);
      assert.ok(revokes.some((m) => m.id === ap.approval_id));
    } finally {
      Date.now = originalNow;
      host.cleanup();
    }
  }

  // 2) Boundary remaining=1ms succeeds with ttlMs=1; remaining=0ms fails 409 with no renewal/resurrection
  {
    const { host, authFp } = await setupHubWithFixtures();
    const originalNow = Date.now;
    let fakeNow = originalNow();
    try {
      Date.now = () => fakeNow;
      const calls = [];
      const revokes = [];
      attachClient(host, calls, revokes);
      const sid1 = await host.hub.issueTaskSession("dev_tg1", authFp);
      const sid0 = await host.hub.issueTaskSession("dev_tg1", authFp);
      fakeNow += 1_799_999; // 1ms left
      const ap1 = parseJson(await host.hub.mcpCall("docs__search", { q: "b1" }, { taskSessionId: sid1, authFp }));
      const dec1 = await host.hub.decideApproval(ap1.approval_id, "approve", { taskGrant: true });
      assert.equal(dec1.ok, true);
      assert.equal(calls[0].taskGrantContext.ttlMs, 1);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant.expiresAt - fakeNow, 1);

      // Queue at 1ms left, then cross exact expiry (0ms left) before approve -> 409, no execution!
      const ap0 = parseJson(await host.hub.mcpCall("docs__search", { q: "b0" }, { taskSessionId: sid0, authFp }));
      fakeNow += 1;
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
      const dec0 = await host.hub.decideApproval(ap0.approval_id, "approve", { taskGrant: true });
      assert.equal(dec0.ok, false);
      assert.equal(dec0.status, 409);
      assert.equal(calls.length, 1);
    } finally {
      Date.now = originalNow;
      host.cleanup();
    }
  }

  // 3) Delayed seq=0 crossing session deadline never activates grant and sends revoke
  {
    const { host, authFp } = await setupHubWithFixtures();
    const originalNow = Date.now;
    let fakeNow = originalNow();
    let releaseSeq0 = null;
    try {
      Date.now = () => fakeNow;
      const calls = [];
      const revokes = [];
      attachClient(host, calls, revokes, (msg, ws) => {
        releaseSeq0 = () =>
          host.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "late", meta: {} }));
      });
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      fakeNow += 1_799_000; // 1000ms left
      const ap = parseJson(await host.hub.mcpCall("docs__search", { q: "delay" }, { taskSessionId: sid, authFp }));
      const decP = host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(calls[0].taskGrantContext.ttlMs, 1000);
      fakeNow += 1500; // session expired while seq=0 was in flight
      releaseSeq0();
      await decP;
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, "delayed seq=0 crossing session deadline must not activate");
      assert.ok(revokes.some((m) => m.id === ap.approval_id), "delayed seq=0 must emit task_grant_revoke");
      assert.equal(parseJson(await host.hub.mcpCall("docs__search", { q: "delay" }, { taskSessionId: sid, authFp })).status, "APPROVAL_REQUIRED");
    } finally {
      Date.now = originalNow;
      host.cleanup();
    }
  }

  // 4) Real RPC timeout on seq=0 is capped by remaining session time (~80ms, not 60s!)
  {
    const { host, authFp } = await setupHubWithFixtures();
    const originalNow = Date.now;
    let fakeNow = originalNow();
    try {
      Date.now = () => fakeNow;
      const calls = [];
      const revokes = [];
      attachClient(host, calls, revokes, () => {
        // intentionally never reply
      });
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      fakeNow += 1_799_920; // 80ms left
      const ap = parseJson(await host.hub.mcpCall("docs__search", { q: "timeout" }, { taskSessionId: sid, authFp }));
      const t0 = originalNow();
      const dec = await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true });
      const elapsed = originalNow() - t0;
      assert.equal(dec.ok, false, "timed-out seq=0 must fail");
      assert.ok(elapsed < 2000, `seq=0 timeout must be capped to ~80ms session window, took ${elapsed}ms`);
      assert.equal(calls[0].taskGrantContext.ttlMs, 80);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
      assert.ok(revokes.some((m) => m.id === ap.approval_id));
    } finally {
      Date.now = originalNow;
      host.cleanup();
    }
  }

  // 5) Fresh session (> 5 min remaining) stays capped at 300000ms
  {
    const { host, authFp } = await setupHubWithFixtures();
    const originalNow = Date.now;
    let fakeNow = originalNow();
    try {
      Date.now = () => fakeNow;
      const calls = [];
      const revokes = [];
      attachClient(host, calls, revokes);
      const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
      const ap = parseJson(await host.hub.mcpCall("docs__search", { q: "cap5" }, { taskSessionId: sid, authFp }));
      assert.equal((await host.hub.decideApproval(ap.approval_id, "approve", { taskGrant: true })).ok, true);
      assert.equal((await host.hub.getStateSnapshot()).taskGrant.expiresAt - fakeNow, 300_000);
      assert.equal(calls[0].taskGrantContext.ttlMs, 300_000);
    } finally {
      Date.now = originalNow;
      host.cleanup();
    }
  }

  console.log("[PASS] 7. Effective session deadline caps snapshot, pending, seq=0/1..3 ttlMs, RPC timeout & delayed init");
}

async function testHibernationSurvivalAndAlarmExpiry() {
  const { host, authFp } = await setupHubWithFixtures();
  const originalNow = Date.now;
  let fakeNow = originalNow();
  const calls = [];
  const revokes = [];
  try {
    Date.now = () => fakeNow;
    attachClient(host, calls, revokes);
    const sid = await host.hub.issueTaskSession("dev_tg1", authFp);
    const pending = parseJson(await host.hub.mcpCall("docs__search", { q: "hib_q" }, { taskSessionId: sid, authFp }));
    assert.equal(pending.status, "APPROVAL_REQUIRED");
    assert.equal(typeof pending.external_summary?.taskGrantTag, "string");
    const apId = pending.approval_id;
    await host.hub._flushTgPersist();

    // Verify no plaintext taskGrantKey or sessionId anywhere in SQLite tables
    const assertSqlClean = (label) => {
      for (const tbl of ["kv", "approvals", "ephemeral_approvals", "commands"]) {
        const dump = JSON.stringify(host.db.prepare(`SELECT * FROM ${tbl}`).all());
        assert.equal(dump.includes(KEY_A), false, `${label}: ${tbl} leaked KEY_A`);
        assert.equal(dump.includes(KEY_B), false, `${label}: ${tbl} leaked KEY_B`);
        assert.equal(dump.includes(sid), false, `${label}: ${tbl} leaked sessionId`);
      }
    };
    assertSqlClean("pending");

    // Hibernation reload #1 (same live WS connId + same SESSION_SECRET): pending tag survives
    host.reload();
    const snap1 = await host.hub.getStateSnapshot();
    const card1 = snap1.approvals.find((a) => a.id === apId);
    assert.equal(typeof card1?.external_summary?.taskGrantTag, "string", "taskGrantTag must survive hibernation");
    const dec = await host.hub.decideApproval(apId, "approve", { taskGrant: true });
    assert.equal(dec.ok, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].taskGrantContext?.seq, 0);
    await host.hub._flushTgPersist();
    assertSqlClean("active");

    // Hibernation reload #2 (same live WS connId): active 1+3 grant survives and seq=1 executes
    host.reload();
    const snap2 = await host.hub.getStateSnapshot();
    assert.equal(snap2.taskGrant?.id, apId);
    assert.equal(snap2.taskGrant?.remaining, 3);
    const r1 = await host.hub.mcpCall("docs__search", { q: "hib_q" }, { taskSessionId: sid, authFp });
    assert.equal(r1.isError, false);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].taskGrantContext?.seq, 1);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant?.remaining, 2);
    assertSqlClean("after-seq1");

    // Advance clock past grant expiry -> reload() -> alarm() revokes active grant (no resurrection on next reload)
    fakeNow += 300_001;
    host.reload();
    await host.hub.alarm();
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);
    assert.ok(revokes.some((m) => m.id === apId), "alarm expiry must emit task_grant_revoke");
    assertSqlClean("after-alarm");
    host.reload();
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null, "expired grant must not resurrect on reload");

    // Detaching live client clears connSealed and connId completely
    for (const ws of [...host.socketsByTag.get("client")]) await host.detachClient(ws);
    const tgKv = host.db.prepare("SELECT value FROM kv WHERE key = 'tg_state_v1'").get();
    const parsedTg = tgKv ? JSON.parse(tgKv.value) : null;
    assert.equal(parsedTg?.connSealed ?? null, null, "disconnect must clear connSealed");
    assert.equal(parsedTg?.connId ?? "", "", "disconnect must clear connId");
    assert.equal(parsedTg?.active ?? null, null, "expired alarm must clear active grant");

    console.log("[PASS] 8. Hibernation survival (pending tag, active 1+3, zero SQLite plaintext & alarm expiry)");
  } finally {
    Date.now = originalNow;
    host.cleanup();
  }
}

async function testStandardSessionObserveOnlyProbe() {
  const { host, tok, authFp } = await setupHubWithFixtures();
  const calls = [];
  const revokes = [];
  try {
    attachClient(host, calls, revokes);

    // 1) Default off: verifyMcpRequest omits stdSessionProbe & observe-only issuance fails closed
    const authOff = await host.hub.verifyMcpRequest("dev_tg1", { type: "gateway_token_or_legacy", token: tok }, "127.0.0.1");
    assert.equal(authOff.valid, true);
    assert.equal("stdSessionProbe" in authOff, false);
    assert.equal((await host.hub.getStateSnapshot()).stdSessionProbe, false);
    assert.equal(await host.hub.issueTaskSession("dev_tg1", authFp, { grantEligible: false }), "");

    // 2) Enable probe -> verifyMcpRequest flags stdSessionProbe: true; observe-only session issued
    const onRes = await host.hub.setStdSessionProbe(true);
    assert.deepEqual(onRes, { ok: true, stdSessionProbe: true });
    const authOn = await host.hub.verifyMcpRequest("dev_tg1", { type: "gateway_token_or_legacy", token: tok }, "127.0.0.1");
    assert.equal(authOn.stdSessionProbe, true);
    assert.equal((await host.hub.getStateSnapshot()).stdSessionProbe, true);

    const obsA = await host.hub.issueTaskSession("dev_tg1", authFp, { grantEligible: false });
    assert.ok(obsA.startsWith("ts_"));

    // 3) 2+1 hub_search discovery across DO hibernation reloads
    host.reload();
    await host.hub.mcpCall("hub_search", { query: "docs" }, { taskSessionId: obsA, authFp });
    host.reload();
    await host.hub.mcpCall("hub_search", { query: "docs" }, { taskSessionId: obsA, authFp });
    const obsB = await host.hub.issueTaskSession("dev_tg1", authFp, { grantEligible: false });
    assert.ok(obsB.startsWith("ts_"));
    host.reload();
    await host.hub.mcpCall("hub_search", { query: "docs" }, { taskSessionId: obsB, authFp });
    const sdAfter = (await host.hub.getStateSnapshot()).automationMetrics.sessionDiscovery;
    assert.deepEqual(sdAfter, { issued: 2, header: 3, validated: 3, firstUse: 2 });

    // 4) Zero privilege escalation: observe-only session cannot offer, approve, or reuse task grants
    const obsCall = parseJson(await host.hub.mcpCall("docs__search", { q: "probe" }, { taskSessionId: obsA, authFp }));
    assert.equal(obsCall.status, "APPROVAL_REQUIRED");
    assert.equal(obsCall.external_summary?.taskGrantTag, undefined);
    const badDec = await host.hub.decideApproval(obsCall.approval_id, "approve", { taskGrant: true });
    assert.equal(badDec.ok, false);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant, null);

    // Real X-MCP-Task: new grant stays isolated from observe-only session
    const realSid = await host.hub.issueTaskSession("dev_tg1", authFp);
    const realPending = parseJson(await host.hub.mcpCall("docs__search", { q: "real" }, { taskSessionId: realSid, authFp }));
    assert.equal(typeof realPending.external_summary?.taskGrantTag, "string");
    const realDec = await host.hub.decideApproval(realPending.approval_id, "approve", { taskGrant: true });
    assert.equal(realDec.ok, true);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant?.remaining, 3);
    const callsBeforeObs = calls.length;
    const obsReuseAttempt = parseJson(await host.hub.mcpCall("docs__search", { q: "real" }, { taskSessionId: obsA, authFp }));
    assert.equal(obsReuseAttempt.status, "APPROVAL_REQUIRED");
    assert.equal(obsReuseAttempt.external_summary?.taskGrantTag, undefined);
    assert.equal(calls.length, callsBeforeObs);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant?.remaining, 3);

    // 5) Capacity isolation: flooding 40 observe-only sessions caps observe <= 32 and preserves real session/grant
    for (let i = 0; i < 40; i++) {
      const s = await host.hub.issueTaskSession("dev_tg1", authFp, { grantEligible: false });
      assert.ok(s.startsWith("ts_"));
    }
    let observeCount = 0;
    let realCount = 0;
    for (const entry of host.hub._tg.sessions.values()) {
      if (entry.grantEligible === true) realCount += 1;
      else observeCount += 1;
    }
    assert.ok(observeCount <= 32, `observe sessions must be capped <= 32, got ${observeCount}`);
    assert.equal(realCount, 1, "observe flood must not evict real task session");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant?.remaining, 3);

    // 6) DELETE cleans up observe-only session; disable clears remaining observe sessions while preserving real session
    const obsDel = await host.hub.issueTaskSession("dev_tg1", authFp, { grantEligible: false });
    assert.deepEqual(await host.hub.endTaskSession(obsDel, authFp), { ok: true });
    assert.deepEqual(await host.hub.endTaskSession(obsDel, authFp), { ok: false });

    const obsKeep = await host.hub.issueTaskSession("dev_tg1", authFp, { grantEligible: false });
    const offRes = await host.hub.setStdSessionProbe(false);
    assert.deepEqual(offRes, { ok: true, stdSessionProbe: false });
    const sdBeforeOld = (await host.hub.getStateSnapshot()).automationMetrics.sessionDiscovery;
    await host.hub.mcpCall("hub_search", { query: "docs" }, { taskSessionId: obsKeep, authFp });
    const sdAfterOld = (await host.hub.getStateSnapshot()).automationMetrics.sessionDiscovery;
    assert.equal(sdAfterOld.header, sdBeforeOld.header + 1);
    assert.equal(sdAfterOld.validated, sdBeforeOld.validated, "disabled probe session must no longer validate");
    assert.equal((await host.hub.getStateSnapshot()).taskGrant?.remaining, 3, "disabling probe must keep active real grant");

    // When 64 real sessions fill capacity, observe-only issuance returns "" without evicting real sessions
    await host.hub.setStdSessionProbe(true);
    for (let i = 0; i < 63; i++) {
      assert.ok((await host.hub.issueTaskSession("dev_tg1", authFp)).startsWith("ts_"));
    }
    assert.equal(host.hub._tg.sessions.size, 64);
    assert.equal(await host.hub.issueTaskSession("dev_tg1", authFp, { grantEligible: false }), "");
    assert.equal(host.hub._tg.sessions.size, 64);
    assert.equal((await host.hub.getStateSnapshot()).taskGrant?.remaining, 3);

    // 7) Emergency stop clears stdSessionProbe and refuses re-enabling (409)
    await host.hub.stopAllAutomation("test stop");
    assert.equal((await host.hub.getStateSnapshot()).stdSessionProbe, false);
    const blockedRes = await host.hub.setStdSessionProbe(true);
    assert.equal(blockedRes.ok, false);
    assert.equal(blockedRes.status, 409);

    // 8) Fail-closed hydration: legacy session entries missing grantEligible hydrate as false
    await host.hub.resumeAutomation({ confirm: true, expectedEpoch: (await host.hub.getStateSnapshot()).automationStop.epoch });
    await host.hub.setPolicy("auto");
    const rawKvRow = host.db.prepare("SELECT value FROM kv WHERE key = 'tg_state_v1'").get();
    const rawParsed = rawKvRow ? JSON.parse(rawKvRow.value) : { v: 1, grantEpoch: 0, sessionEpoch: 0, sessions: [] };
    const legHash = await sha256Base64Url("ts_legacy_missing_flag");
    const legCred = await sha256Base64Url(`dev_tg1:${authFp}`);
    rawParsed.sessions = [
      [legHash, { credHash: legCred, tokenEpoch: Number(host.hub._authMeta?.tokenEpoch || 0), tag: "legacytag001", expiresAt: Date.now() + 60_000, seenDiscovery: false }],
    ];
    host.db.prepare("INSERT OR REPLACE INTO kv (key, value) VALUES ('tg_state_v1', ?)").run(JSON.stringify(rawParsed));
    host.reload();
    await host.hub.getStateSnapshot();
    const hydratedEntry = host.hub._tg.sessions.get(legHash);
    assert.equal(hydratedEntry?.grantEligible, false);

    console.log("[PASS] 9. Standard session observe-only probe (fail-closed, 2+1, zero grant escalation, capacity/disable/stop/DELETE/hydration)");
  } finally {
    host.cleanup();
  }
}

async function main() {
  await testNormal1Plus3AndNoSecretLeak();
  await testConcurrencyExpiryMismatchAndOtherSessions();
  await testEligibilityAndAdminStrictness();
  await testLifecycleInvalidationRevokeAndDelayedFirstReceipt();
  await testWorkerHttpAndAdminRoutes();
  await testReviewFixesMemoryKeysPolicyRevokeAndCapacity();
  await testEffectiveSessionDeadlineAndTtlCapping();
  await testHibernationSurvivalAndAlarmExpiry();
  await testStandardSessionObserveOnlyProbe();
  console.log("=== ALL WORKER TASK-GRANT TESTS PASSED ===");
}

await main();
