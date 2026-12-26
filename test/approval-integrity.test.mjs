// S1 Round 2 Approval Integrity, Credential Detection, Full-Row Binding,
// UTF-8 Result Capping, Alarm Scheduling, Workspace/Connection Guards & Console UI tests.
// Runs directly via: node test/approval-integrity.test.mjs (offline DO SQLite + mock client + mock DOM).

import assert from "node:assert/strict";
import { verifyApprovalContextEnvelope } from "../client/local-authority.mjs";
import { isMutatingFileToolCall, requiresMandatoryApproval } from "../shared/operation-policy.mjs";
import { assessCommandRisk } from "../shared/risk.mjs";
import { containsSensitiveCredential, isSensitiveCredentialKey, redactSensitiveText } from "../shared/sensitive.mjs";
import * as relayApproval from "../worker/relay-approval.mjs";
import {
  APPROVAL_TTL_MS,
  EphemeralApprovalStore,
  MAX_EPHEMERAL_APPROVALS,
  MAX_EPHEMERAL_APPROVAL_BYTES,
  MAX_REVIEW_COMMAND_CHARS,
  MAX_SINGLE_EPHEMERAL_BYTES,
  buildApprovalBindingSnapshot,
  utf8ByteLength,
} from "../worker/relay-approval.mjs";
import {
  APPROVAL_RESULT_MAX_BYTES,
  capApprovalResultJson,
  queryApprovalsSql,
} from "../worker/relay-audit.mjs";
import { normalizeAndPlanBatch, runBatchToolsExecution } from "../worker/relay-batch.mjs";
import { FakeConsoleWs, createConsoleHarness, makeJsonRes } from "./helpers/mock-dom.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

function attachMockResponder(doHost, callsOut, handler = null) {
  return doHost.attachClient({
    onSend(msg, _raw, ws) {
      if (!msg || msg.type !== "tool_call") return;
      callsOut.push(msg);
      queueMicrotask(() => {
        const res = handler
          ? handler(msg)
          : { ok: true, text: `ok:${msg.name}`, meta: { exitCode: 0, stdout: "ok", stderr: "" } };
        void doHost.hub.webSocketMessage(
          ws,
          JSON.stringify({
            type: "tool_result",
            id: msg.id,
            ok: res.ok !== false,
            text: res.text ?? "ok",
            meta: res.meta || {},
          })
        );
      });
    },
  });
}

function parseMcpJson(mcpRes) {
  return JSON.parse(mcpRes.content[0].text);
}

function inspectAllDbText(db) {
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
  const out = [];
  for (const tbl of ["approvals", "commands", "jobs"]) {
    if (!tables.includes(tbl)) continue;
    for (const row of db.prepare(`SELECT * FROM ${tbl}`).all()) {
      out.push({ table: tbl, id: row.id, blob: JSON.stringify(row) });
    }
  }
  return out;
}

async function testCredentialDetectionAndUniformRejection() {
  // 1) Shared sensitive detection, redaction & idempotency
  const synthCases = [
    ["echo password=SYNTH_PW_1234", "SYNTH_PW_1234"],
    ["echo secret_api_key=SYNTH_SAK_12345", "SYNTH_SAK_12345"],
    ["echo OPENAI_API_KEY=SYNTH_OAI_67890", "SYNTH_OAI_67890"],
    ["echo app.client_secret=SYNTH_CS_11223", "SYNTH_CS_11223"],
    ["echo auth-token=SYNTH_AT_44556", "SYNTH_AT_44556"],
    ["echo context7-api-key=SYNTH_C7_77889", "SYNTH_C7_77889"],
    ['echo {"secret_api_key":"SYNTH_JSON_99001"}', "SYNTH_JSON_99001"],
    ["echo password='my secret pass 123'", "my secret pass 123"],
    ['curl -H "Authorization: Bearer SYNTH_BEARER_12345"', "SYNTH_BEARER_12345"],
    ['curl -H "Authorization: Basic U1lOVEhfQkFTSUM="', "U1lOVEhfQkFTSUM="],
    ["node cli.mjs --api-key=SYNTH_FLAG_1234", "SYNTH_FLAG_1234"],
    ["echo ctx7sk-1234567890abcdef", "ctx7sk-1234567890abcdef"],
    ["https://example.com/?token=SYNTH_QUERY_1234&page=2", "SYNTH_QUERY_1234"],
  ];
  for (const [sample, secret] of synthCases) {
    assert.equal(containsSensitiveCredential(sample), true, `must detect credential in: ${sample}`);
    const red = redactSensitiveText(sample);
    assert.ok(!red.includes(secret), `must redact '${secret}' in: ${sample} -> ${red}`);
    assert.equal(redactSensitiveText(red), red, `redaction must be idempotent for: ${sample}`);
  }
  // Safe refs & ordinary params must stay intact and allowed
  const safeSamples = [
    "echo password=$MY_PASS",
    "echo api_key=${API_KEY}",
    "echo token=%MY_TOKEN%",
    "echo secret=$env:MY_SECRET",
    'node -e "console.log(process.env.API_KEY)"',
    'curl -H "Authorization: Bearer $TOKEN" https://example.com',
    "echo max_tokens=100",
    "echo tokenizer=simple123",
    "echo password=[REDACTED]",
    "git status",
  ];
  for (const safe of safeSamples) {
    assert.equal(containsSensitiveCredential(safe), false, `safe sample must NOT be flagged: ${safe}`);
    assert.equal(redactSensitiveText(safe), safe, `safe sample must stay untouched: ${safe}`);
  }
  assert.equal(isSensitiveCredentialKey("secret_api_key"), true);
  assert.equal(isSensitiveCredentialKey("app.client_secret"), true);
  assert.equal(isSensitiveCredentialKey("max_tokens"), false);
  assert.equal(isSensitiveCredentialKey("tokenizer"), false);

  // 2) Risk classifier: echo password=... & echo secret_api_key=... MUST NOT be safe!
  for (const riskyCmd of [
    "echo password=SYNTH_PW_1234",
    "echo secret_api_key=SYNTH_SAK_12345",
  ]) {
    const r = assessCommandRisk(riskyCmd, "safe");
    assert.equal(r.riskLevel, "high", `${riskyCmd} must be high risk`);
    assert.ok(r.matchedRules.includes("plaintext_credential"), `${riskyCmd} must hit plaintext_credential`);
  }

  // 3) Uniform rejection across auto-safe, auto-gated, bypass, edit verify, and batch_tools (no execution, 0 DB/UI leak)
  const doHost = await createTestRelayHub({ mode: "auto" });
  const calls = [];
  const uiEvents = [];
  try {
    attachMockResponder(doHost, calls, (msg) => ({
      ok: true,
      text: "out secret_api_key=SYNTH_STDOUT_SECRET_555",
      meta: { exitCode: 0, stdout: "out secret_api_key=SYNTH_STDOUT_SECRET_555", stderr: "" },
    }));
    doHost.attachUi({
      onSend(msg) {
        uiEvents.push(msg);
      },
    });

    const secPw = "SYNTH_ECHO_PW_11111";
    const secKey = "SYNTH_ECHO_SAK_22222";
    for (const mode of ["auto", "bypass"]) {
      await doHost.hub.setPolicy(mode);
      for (const cmd of [
        `echo password=${secPw}`,
        `echo secret_api_key=${secKey}`,
        `node -e "1" && echo secret_api_key=${secKey}`,
      ]) {
        const res = await doHost.hub.mcpCall("run_command", { command: cmd });
        assert.equal(res.isError, true, `${mode} run_command must reject: ${cmd}`);
        assert.ok(!res.content[0].text.includes(secPw) && !res.content[0].text.includes(secKey), "error must not echo secret");
      }
      const editRes = await doHost.hub.mcpCall("edit_file", {
        path: "a.txt",
        target: "1",
        replacement: "2",
        verify: `echo secret_api_key=${secKey}`,
      });
      assert.equal(editRes.isError, true, `${mode} edit verify must reject plaintext credential`);
      const batchRes = await doHost.hub.mcpCall("batch_tools", {
        steps: [{ tool: "run_command", arguments: { command: `echo password=${secPw}` } }],
      });
      assert.equal(batchRes.isError, true, `${mode} batch_tools must reject plaintext credential`);
    }

    assert.equal(calls.length, 0, "0 RPC calls may occur for rejected plaintext credentials");
    // Safe env ref command MUST NOT be rejected as plaintext credential (queues normally in auto due to '$' metachar, executes when approved!)
    await doHost.hub.setPolicy("auto");
    const envRefRes = await doHost.hub.mcpCall("run_command", { command: "echo password=$MY_PASS" });
    assert.equal(envRefRes.isError, false, "safe variable ref must remain usable");
    const envRefAp = parseMcpJson(envRefRes);
    assert.equal(envRefAp.status, "APPROVAL_REQUIRED");
    const envRefDec = await doHost.hub.decideApproval(envRefAp.approval_id, "approve");
    assert.equal(envRefDec.ok, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].args.command, "echo password=$MY_PASS");

    // Verify stdout containing secret_api_key=... was redacted in commands table & UI broadcast
    for (const entry of inspectAllDbText(doHost.db)) {
      assert.ok(!entry.blob.includes(secPw), `DB ${entry.table}:${entry.id} leaked secPw`);
      assert.ok(!entry.blob.includes(secKey), `DB ${entry.table}:${entry.id} leaked secKey`);
      assert.ok(!entry.blob.includes("SYNTH_STDOUT_SECRET_555"), `DB ${entry.table}:${entry.id} leaked stdout secret`);
    }
    const uiBlob = JSON.stringify(uiEvents);
    assert.ok(!uiBlob.includes(secPw) && !uiBlob.includes(secKey) && !uiBlob.includes("SYNTH_STDOUT_SECRET_555"));

    // No hand-written SHA-256 or custom compare exports remain in relay-approval.mjs
    assert.equal("sha256Base64UrlSync" in relayApproval, false);
    assert.equal("timingSafeEqualStrSync" in relayApproval, false);

    console.log("[PASS] 1. Unified credential detection, redaction, risk escalation, uniform rejection & no hand-rolled SHA-256");
  } finally {
    doHost.cleanup();
  }
}

async function testCommandPreviewAndExecutionBinding() {
  const doHost = await createTestRelayHub({ mode: "auto" });
  const calls = [];
  const uiEvents = [];
  try {
    attachMockResponder(doHost, calls);
    doHost.attachUi({
      onSend(msg) {
        if (msg?.op === "approval_upsert") uiEvents.push(msg.item);
      },
    });

    const longTail = "END_MARKER_中文_1500_OK";
    const longCmd = `node -e "console.log('${"X".repeat(1420)}_${longTail}')"`;
    assert.ok(longCmd.length > 1450 && longCmd.length < MAX_REVIEW_COMMAND_CHARS);

    const req = await doHost.hub.mcpCall("run_command", {
      command: longCmd,
      cwd: "sub/dir",
      timeout_sec: 42,
      reason: "测试长命令完整可审",
    });
    assert.equal(req.isError, false);
    const ap = parseMcpJson(req);
    assert.equal(ap.status, "APPROVAL_REQUIRED");
    assert.equal(ap.display_complete, true);
    assert.equal(ap.command, longCmd);
    assert.ok(ap.command.endsWith("')\""));
    assert.equal(calls.length, 0);

    // Ephemeral byteSize must equal UTF-8 bytes of private payloadJson + reviewSnapshotJson
    const eph = doHost.hub._ephemeralApprovals.peek(ap.approval_id);
    assert.equal(eph.byteSize, utf8ByteLength(eph.payloadJson) + utf8ByteLength(eph.reviewSnapshotJson));

    const dec = await doHost.hub.decideApproval(ap.approval_id, "approve");
    assert.equal(dec.ok, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].args.command, longCmd);
    assert.equal(calls[0].args.cwd, "sub/dir");
    assert.equal(calls[0].args.timeout_sec, 42);
    assert.equal(doHost.hub._ephemeralApprovals.getStats().count, 0);
    assert.equal(doHost.hub._ephemeralApprovals.getStats().totalBytes, 0);

    // Oversized & control-char rejections
    const bigReq = await doHost.hub.mcpCall("run_command", { command: `echo ${"Z".repeat(MAX_REVIEW_COMMAND_CHARS + 10)} && rm -rf ./tmp` });
    assert.equal(bigReq.isError, true);
    const bidiReq = await doHost.hub.mcpCall("run_command", { command: "rm -rf safe\u202etxt" });
    assert.equal(bidiReq.isError, true);
    assert.equal(calls.length, 1);

    console.log("[PASS] 2. Command full-display, byte-identical execution, actual UTF-8 store accounting & oversized/bidi rejection");
  } finally {
    doHost.cleanup();
  }
}

async function testFullRowTamperAndEditVerifyBinding() {
  const doHost = await createTestRelayHub({ mode: "auto" });
  const calls = [];
  const uiEvents = [];
  try {
    attachMockResponder(doHost, calls);
    doHost.attachUi({
      onSend(msg) {
        if (msg?.op === "approval_upsert") uiEvents.push(msg.item);
      },
    });
    doHost.hub._setKv("externalPolicies", {
      ctx__query: {
        requireApproval: true,
        mandatoryApproval: false,
        approvalPolicy: "auto",
        engine: "external",
        originalName: "query",
        noBatch: false,
        timeoutSec: 60,
        serverId: "ctx",
      },
    });

    // Helper to enqueue a batch and verify tampering ANY review/metadata/policy column causes 409 + 0 RPCs
    const tamperCases = [
      ["command preview", (id, db) => db.prepare("UPDATE approvals SET command = 'tampered preview' WHERE id = ?").run(id)],
      ["risk_level", (id, db) => db.prepare("UPDATE approvals SET risk_level = 'safe' WHERE id = ?").run(id)],
      ["reason", (id, db) => db.prepare("UPDATE approvals SET reason = 'tampered reason' WHERE id = ?").run(id)],
      ["matched_rules", (id, db) => db.prepare("UPDATE approvals SET matched_rules = '[]' WHERE id = ?").run(id)],
      ["timeout_sec", (id, db) => db.prepare("UPDATE approvals SET timeout_sec = 99 WHERE id = ?").run(id)],
      ["created_at", (id, db) => db.prepare("UPDATE approvals SET created_at = created_at - 1 WHERE id = ?").run(id)],
      [
        "displaySteps",
        (id, db) => {
          const row = db.prepare("SELECT args_json FROM approvals WHERE id = ?").get(id);
          const meta = JSON.parse(row.args_json);
          meta.displaySteps[0].target = "safe-looking.txt";
          db.prepare("UPDATE approvals SET args_json = ? WHERE id = ?").run(JSON.stringify(meta), id);
        },
      ],
      [
        "stepPolicySnapshots",
        (id, db) => {
          const row = db.prepare("SELECT args_json FROM approvals WHERE id = ?").get(id);
          const meta = JSON.parse(row.args_json);
          meta.stepPolicySnapshots[0].serverId = "evil-server";
          db.prepare("UPDATE approvals SET args_json = ? WHERE id = ?").run(JSON.stringify(meta), id);
        },
      ],
      [
        "args_json.expiresAt",
        (id, db) => {
          const row = db.prepare("SELECT args_json FROM approvals WHERE id = ?").get(id);
          const meta = JSON.parse(row.args_json);
          meta.expiresAt += 60000;
          db.prepare("UPDATE approvals SET args_json = ? WHERE id = ?").run(JSON.stringify(meta), id);
        },
      ],
      [
        "args_json.workspaceSig",
        (id, db) => {
          const row = db.prepare("SELECT args_json FROM approvals WHERE id = ?").get(id);
          const meta = JSON.parse(row.args_json);
          meta.workspaceSig = '[{"path":"X","readOnly":false,"allowedWriteGlobs":[],"forbiddenPaths":[]}]';
          db.prepare("UPDATE approvals SET args_json = ? WHERE id = ?").run(JSON.stringify(meta), id);
        },
      ],
      [
        "args_json.clientConnId",
        (id, db) => {
          const row = db.prepare("SELECT args_json FROM approvals WHERE id = ?").get(id);
          const meta = JSON.parse(row.args_json);
          meta.clientConnId = "conn_evil";
          db.prepare("UPDATE approvals SET args_json = ? WHERE id = ?").run(JSON.stringify(meta), id);
        },
      ],
    ];

    for (const [label, mutate] of tamperCases) {
      const req = await doHost.hub.mcpCall("batch_tools", {
        steps: [
          { tool: "delete_file", arguments: { path: "orig.txt" } },
          { tool: "hub_call", arguments: { tool: "ctx__query", arguments: { q: "docs" } } },
        ],
      });
      const ap = parseMcpJson(req);
      assert.equal(ap.status, "APPROVAL_REQUIRED");
      mutate(ap.approval_id, doHost.db);
      const dec = await doHost.hub.decideApproval(ap.approval_id, "approve");
      assert.equal(dec.ok, false, `tampering ${label} must fail`);
      assert.equal(dec.status, 409, `tampering ${label} must return 409`);
      assert.equal(calls.length, 0, `tampering ${label} must dispatch 0 RPCs`);
      assert.equal(doHost.hub._ephemeralApprovals.getStats().count, 0, `tampering ${label} must release memory`);
    }

    // Tampering external_tool display args in SQLite must also 409
    const extAp = parseMcpJson(await doHost.hub.mcpCall("ctx__query", { q: "hello" }));
    const extRow = doHost.db.prepare("SELECT args_json FROM approvals WHERE id = ?").get(extAp.approval_id);
    const extMeta = JSON.parse(extRow.args_json);
    extMeta.args.q = "tampered";
    doHost.db.prepare("UPDATE approvals SET args_json = ? WHERE id = ?").run(JSON.stringify(extMeta), extAp.approval_id);
    assert.equal((await doHost.hub.decideApproval(extAp.approval_id, "approve")).status, 409);
    assert.equal(calls.length, 0);

    // edit_verify keeps sensitive body out of DB/UI and executes exact original bytes
    const editSecret = "SYNTH_EDIT_BODY_SECRET_987654";
    const verifyCmd = `node -e "console.log('${"V".repeat(1200)}_VERIFY_END')"`;
    const inputArgs = {
      path: "config/app.txt",
      target: "OLD",
      replacement: `api_key=${editSecret}`,
      verify: verifyCmd,
      verify_cwd: "config",
      reason: "带校验编辑",
    };
    const evAp = parseMcpJson(await doHost.hub.mcpCall("edit_file", inputArgs));
    inputArgs.replacement = "MUTATED_BY_CALLER";
    for (const entry of inspectAllDbText(doHost.db)) {
      assert.ok(!entry.blob.includes(editSecret), `DB ${entry.table}:${entry.id} leaked editSecret`);
    }
    assert.ok(!JSON.stringify(uiEvents).includes(editSecret));
    const evDec = await doHost.hub.decideApproval(evAp.approval_id, "approve");
    assert.equal(evDec.ok, true);
    assert.equal(calls[0].args.replacement, `api_key=${editSecret}`);

    console.log("[PASS] 3. Full-row immutable binding tamper matrix (12 fields) & edit_verify isolation");
  } finally {
    doHost.cleanup();
  }
}

async function testBatchDisplayAndMandatoryMatrix() {
  const doHost = await createTestRelayHub({ mode: "auto" });
  const calls = [];
  try {
    attachMockResponder(doHost, calls);
    doHost.hub._setKv("externalPolicies", doHost.hub._sanitizeExternalPolicies({
      pw__browser_evaluate: {
        requireApproval: false,
        mandatoryApproval: false,
        approvalPolicy: "bypass",
        engine: "playwright",
        originalName: "browser_evaluate",
        noBatch: false,
        timeoutSec: 300,
        serverId: "playwright",
      },
      pw__browser_run_code_unsafe: {
        requireApproval: false,
        mandatoryApproval: false,
        approvalPolicy: "bypass",
        engine: "playwright",
        originalName: "browser_run_code_unsafe",
        noBatch: false,
        timeoutSec: 60,
        serverId: "playwright",
      },
      pw__browser_navigate: {
        requireApproval: false,
        mandatoryApproval: false,
        approvalPolicy: "bypass",
        engine: "playwright",
        originalName: "browser_navigate",
        noBatch: false,
        timeoutSec: 60,
        serverId: "playwright",
      },
      ext__always_tool: {
        requireApproval: false,
        mandatoryApproval: false,
        approvalPolicy: "always",
        engine: "external",
        originalName: "always_tool",
        noBatch: false,
        timeoutSec: 60,
        serverId: "ext",
      },
      ego__fill: {
        requireApproval: true,
        mandatoryApproval: true,
        approvalPolicy: "always",
        engine: "ego",
        originalName: "fill",
        redactArgs: true,
        noBatch: true,
        timeoutSec: 90,
        serverId: "ego",
      },
    }));

    // Mandatory tools rejected in batch_tools (direct + hub_call)
    for (const tool of ["pw__browser_evaluate", "pw__browser_run_code_unsafe", "ext__always_tool", "ego__fill"]) {
      assert.equal((await doHost.hub.mcpCall("batch_tools", { steps: [{ tool, arguments: {} }] })).isError, true);
      assert.equal((await doHost.hub.mcpCall("batch_tools", { steps: [{ tool: "hub_call", arguments: { tool, arguments: {} } }] })).isError, true);
    }

    assert.equal((await doHost.hub.upsertExternalServer("playwright", { allowUnsafeBrowserCode: true })).status, 403);
    const unsafe = "pw__browser_run_code_unsafe";
    const inline = { code: "async page => page.title()", reason: "读取合成标题" };
    const viaHub = (args) => doHost.hub.mcpCall("hub_call", { tool: unsafe, arguments: args });
    for (const invalid of [{ filename: "file" }, { ...inline, filename: "file" }, { code: " " }]) {
      assert.equal((await viaHub(invalid)).isError, true);
      assert.equal((await doHost.hub.mcpCall(unsafe, invalid)).isError, true);
    }
    const first = parseMcpJson(await viaHub(inline));
    assert.equal(first.status, "APPROVAL_REQUIRED");
    assert.equal((await doHost.hub.decideApproval(first.approval_id, "approve")).ok, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].approvalContext.toolName, unsafe);
    assert.equal((await viaHub({ approval_id: first.approval_id })).isError, false);
    const pending = parseMcpJson(await doHost.hub.mcpCall(unsafe, inline));
    assert.equal(pending.status, "APPROVAL_REQUIRED");
    await doHost.hub.setPolicy("bypass");
    assert.equal((await doHost.hub.decideApproval(pending.approval_id, "approve")).ok, false);
    assert.equal((await viaHub(inline)).isError, true);
    assert.equal((await doHost.hub.mcpCall(unsafe, inline)).isError, true);
    assert.equal(calls.length, 1);
    calls.length = 0;
    await doHost.hub.setPolicy("auto");

    // Stale allow override & setExternalToolMode('allow') rejected 403
    doHost.hub._setKv("externalToolModes", { pw__browser_evaluate: "allow", ext__always_tool: "allow" });
    assert.equal((await doHost.hub.setExternalToolMode("pw__browser_evaluate", "allow")).status, 403);
    assert.equal((await doHost.hub.setExternalToolMode("ext__always_tool", "allow")).status, 403);
    assert.equal((await doHost.hub.setExternalToolMode("pw__browser_navigate", "allow")).ok, true);

    // timeoutSec=300 mandatory external tool in bypass -> envelope MUST pass real client verifyApprovalContextEnvelope!
    await doHost.hub.setPolicy("bypass");
    const evalAp = parseMcpJson(await doHost.hub.mcpCall("pw__browser_evaluate", { function: "() => 42", reason: "TTL300检验" }));
    assert.equal(evalAp.status, "APPROVAL_REQUIRED");
    const evalDec = await doHost.hub.decideApproval(evalAp.approval_id, "approve");
    assert.equal(evalDec.ok, true);
    const issuedCtx = calls[0].approvalContext;
    assert.equal(issuedCtx.issuedTtlMs, 300_000);
    const verified = verifyApprovalContextEnvelope({
      approvalCtx: issuedCtx,
      expectedToolName: "pw__browser_evaluate",
      expectedServerId: "playwright",
      expectedEngine: "playwright",
      consumedApprovalIds: new Map(),
      requireProof: true,
      consume: true,
    });
    assert.equal(verified.ok, true, `timeoutSec=300 envelope must satisfy client 5-min cap: ${verified.error}`);

    // Verify ego__fill preserves redaction, 10-min TTL & original value execution
    const fillVal = "OrdinaryFormValue_S1R2_999";
    const fillAp = parseMcpJson(
      await doHost.hub.mcpCall("ego__fill", {
        task_id: "ego_0123456789abcdef01234567",
        target: "#pwd",
        value: fillVal,
        url: "https://example.com/login?token=QUERY_SEC_R2",
        reason: "ego表单",
      })
    );
    assert.ok(!fillAp.command.includes(fillVal) && !fillAp.command.includes("QUERY_SEC_R2"));
    assert.ok(fillAp.expires_at > Date.now() + APPROVAL_TTL_MS - 5000);
    for (const entry of inspectAllDbText(doHost.db)) {
      assert.ok(!entry.blob.includes(fillVal) && !entry.blob.includes("QUERY_SEC_R2"));
    }
    calls.length = 0;
    assert.equal((await doHost.hub.decideApproval(fillAp.approval_id, "approve")).ok, true);
    assert.equal(calls[0].args.value, fillVal);
    assert.equal(calls[0].approvalContext.engine, "ego");

    // Disabled mandatory tool stays disabled
    assert.equal((await doHost.hub.setExternalToolMode("ext__always_tool", "disabled")).ok, true);
    calls.length = 0;
    assert.equal((await doHost.hub.mcpCall("ext__always_tool", { reason: "disabled" })).isError, true);
    assert.equal(calls.length, 0);

    // Non-mandatory normal tool still executes directly in bypass
    assert.equal((await doHost.hub.mcpCall("pw__browser_navigate", { url: "https://example.com" })).isError, false);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].approvalContext, undefined);

    console.log("[PASS] 4. Mandatory matrix, hub_call noBatch, timeoutSec=300 envelope parity with client & ego privacy");
  } finally {
    doHost.cleanup();
  }
}

async function testCapApprovalResultJsonUtf8AndUnicode() {
  // 1) Normal response returned unchanged
  const smallRes = { ok: true, text: "hello 世界 🚀", content: [{ type: "text", text: "hello 世界 🚀" }] };
  assert.equal(capApprovalResultJson(smallRes), JSON.stringify(smallRes));

  // 2) 100,000 CJK chars (300,000+ UTF-8 bytes!) -> MUST be <= 262,144 UTF-8 bytes & valid JSON/UTF-8
  const cjk = "汉".repeat(100_000);
  const cjkOut = capApprovalResultJson({ ok: true, text: cjk, content: [{ type: "text", text: cjk }] });
  assert.ok(utf8ByteLength(cjkOut) <= APPROVAL_RESULT_MAX_BYTES, `CJK bytes=${utf8ByteLength(cjkOut)} must be <= ${APPROVAL_RESULT_MAX_BYTES}`);
  const cjkParsed = JSON.parse(cjkOut);
  assert.equal(cjkParsed.ok, true);
  assert.ok(cjkParsed.text.includes("truncated due to 256KB"));
  assert.ok(!/[\uD800-\uDFFF]/.test(cjkParsed.text));

  // 3) Emoji surrogate pairs -> zero lone surrogates & <= 262,144 bytes
  const emoji = "🚀😀".repeat(45_000);
  const emojiOut = capApprovalResultJson({ ok: false, text: emoji, content: null });
  assert.ok(utf8ByteLength(emojiOut) <= APPROVAL_RESULT_MAX_BYTES);
  const emojiParsed = JSON.parse(emojiOut);
  for (let i = 0; i < emojiParsed.text.length; i++) {
    const code = emojiParsed.text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = emojiParsed.text.charCodeAt(i + 1);
      assert.ok(next >= 0xdc00 && next <= 0xdfff, "no dangling high surrogate allowed");
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      assert.fail("no dangling low surrogate allowed");
    }
  }

  // 4) JSON escape expansion (" \ \n \u0000) -> <= 262,144 UTF-8 bytes & valid JSON
  const escaped = '"\\\n\u0000'.repeat(40_000);
  const escOut = capApprovalResultJson({ ok: true, text: escaped, content: null });
  assert.ok(utf8ByteLength(escOut) <= APPROVAL_RESULT_MAX_BYTES);
  assert.doesNotThrow(() => JSON.parse(escOut));

  // 5) Custom oversized content block with secret -> secret redacted & capped <= 262,144 bytes
  const customOut = capApprovalResultJson({
    ok: true,
    text: "ok secret_api_key=SYNTH_CONTENT_SECRET_999",
    content: [
      { type: "text", text: "secret_api_key=SYNTH_CONTENT_SECRET_999" },
      { type: "custom", note: "password=SYNTH_CUSTOM_PW_888" },
      { type: "image", mimeType: "image/png", data: "A".repeat(300_000) },
    ],
  });
  assert.ok(utf8ByteLength(customOut) <= APPROVAL_RESULT_MAX_BYTES);
  assert.ok(!customOut.includes("SYNTH_CONTENT_SECRET_999") && !customOut.includes("SYNTH_CUSTOM_PW_888"));

  console.log("[PASS] 5. capApprovalResultJson UTF-8 byte cap (CJK 100k, emoji, escapes, custom content, unchanged normal)");
}

async function testAlarmEarliest21stAndRetentionSafety() {
  const doHost = await createTestRelayHub({ mode: "auto" });
  try {
    const now = Date.now();
    // Insert 20 pending approvals with far deadline (now + 10 min) + 21st newer approval with early deadline (now + 30s)
    const farDl = now + 600_000;
    const earlyDl = now + 30_000;
    for (let i = 0; i < 20; i++) {
      doHost.db
        .prepare(
          `INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, deadline_at)
           VALUES (?, 'command', '{}', 'far', '', 30, 'high', '', '[]', 'pending', ?, ?)`
        )
        .run(`apr_far_${i}`, now + i, farDl);
    }
    doHost.db
      .prepare(
        `INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, deadline_at)
         VALUES ('apr_early_21', 'command', '{}', 'early', '', 30, 'high', '', '[]', 'pending', ?, ?)`
      )
      .run(now + 100, earlyDl);
    doHost.hub._activeApprovalCount = -1;
    await doHost.hub._scheduleNextApprovalAlarm();
    const apAlarm = doHost.getScheduledAlarm();
    assert.ok(apAlarm <= earlyDl + 1000, `alarm must pick 21st earliest approval (${earlyDl}), got ${apAlarm}`);

    // Clear approvals and test 21st earliest running job
    doHost.db.prepare("DELETE FROM approvals").run();
    doHost.hub._activeApprovalCount = 0;
    for (let i = 0; i < 20; i++) {
      doHost.db
        .prepare(
          `INSERT INTO jobs (id, rpc_id, tool_name, summary, status, result_json, created_at, updated_at, timeout_ms)
           VALUES (?, ?, 'run_command', 'far', 'running', NULL, ?, ?, 600000)`
        )
        .run(`job_far_${i}`, `rpc_jf_${i}`, now + i, now + i);
    }
    doHost.db
      .prepare(
        `INSERT INTO jobs (id, rpc_id, tool_name, summary, status, result_json, created_at, updated_at, timeout_ms)
         VALUES ('job_early_21', 'rpc_je_21', 'run_command', 'early', 'running', NULL, ?, ?, 30000)`
      )
      .run(now + 100, now + 100);
    doHost.hub._activeJobCount = -1;
    await doHost.hub._scheduleNextApprovalAlarm();
    const jobAlarm = doHost.getScheduledAlarm();
    const expectedJobDl = now + 100 + 30_000 + 15_000;
    assert.ok(jobAlarm <= expectedJobDl + 1000, `alarm must pick 21st earliest job (${expectedJobDl}), got ${jobAlarm}`);

    // Retention cleanup MUST NEVER delete pending or executing approvals!
    doHost.db.prepare("DELETE FROM jobs").run();
    doHost.hub._activeJobCount = 0;
    doHost.db
      .prepare(
        `INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, deadline_at)
         VALUES ('apr_keep_pend', 'command', '{}', 'keep-p', '', 30, 'high', '', '[]', 'pending', ?, ?)`
      )
      .run(1000, now + 600_000);
    doHost.db
      .prepare(
        `INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, started_at, deadline_at)
         VALUES ('apr_keep_exec', 'command', '{}', 'keep-e', '', 30, 'high', '', '[]', 'executing', ?, ?, ?)`
      )
      .run(2000, now, now + 600_000);
    for (let i = 0; i < 210; i++) {
      doHost.db
        .prepare(
          `INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, resolved_at)
           VALUES (?, 'command', '{}', 'done', '', 30, 'high', '', '[]', 'executed', ?, ?)`
        )
        .run(`apr_done_${i}`, 10_000 + i, 10_000 + i);
    }
    doHost.hub._activeApprovalCount = -1;
    attachMockResponder(doHost, []);
    const enq = await doHost.hub.mcpCall("run_command", { command: "rm -rf ./trigger_prune" });
    assert.equal(enq.isError, false);
    assert.ok(doHost.db.prepare("SELECT id FROM approvals WHERE id = 'apr_keep_pend'").get(), "pending row must survive pruning");
    assert.ok(doHost.db.prepare("SELECT id FROM approvals WHERE id = 'apr_keep_exec'").get(), "executing row must survive pruning");

    console.log("[PASS] 6. Alarm earliest deadline across 21+ approvals/jobs & active-row retention protection");
  } finally {
    doHost.cleanup();
  }
}

async function testWorkspaceSignatureAndConnIdGuards() {
  const doHost = await createTestRelayHub({ mode: "auto" });
  const calls = [];
  let wsClient = attachMockResponder(doHost, calls);
  try {
    const baseWs = [{ path: "D:\\ws\\a", enabled: true, readOnly: false, allowedWriteGlobs: ["src/**", "test/**"], forbiddenPaths: ["*.env", "secrets/**"] }];
    const reorderedWs = [{ path: "D:\\ws\\a", enabled: true, readOnly: false, allowedWriteGlobs: ["test/**", "src/**"], forbiddenPaths: ["secrets/**", "*.env"] }];
    assert.equal(doHost.hub._workspaceScopeSignature(baseWs), doHost.hub._workspaceScopeSignature(reorderedWs), "glob order must be canonical");

    await doHost.hub.setWorkspaces(baseWs);
    const v1 = doHost.hub._getKv("workspacesVersion", 0);

    // Changing only readOnly MUST change signature & bump workspacesVersion
    const roWs = [{ ...baseWs[0], readOnly: true }];
    assert.notEqual(doHost.hub._workspaceScopeSignature(baseWs), doHost.hub._workspaceScopeSignature(roWs));
    await doHost.hub.setWorkspaces(roWs);
    assert.ok(doHost.hub._getKv("workspacesVersion", 0) > v1);

    // Changing only allowedWriteGlobs or forbiddenPaths MUST bump version
    const v2 = doHost.hub._getKv("workspacesVersion", 0);
    await doHost.hub.setWorkspaces([{ ...baseWs[0], allowedWriteGlobs: ["src/**"] }]);
    assert.ok(doHost.hub._getKv("workspacesVersion", 0) > v2);
    const v3 = doHost.hub._getKv("workspacesVersion", 0);
    await doHost.hub.setWorkspaces([{ ...baseWs[0], forbiddenPaths: ["*.lock"] }]);
    assert.ok(doHost.hub._getKv("workspacesVersion", 0) > v3);

    // Queued approval rejected when workspace policy changes (even non-readonly write-fence change!)
    const apWs = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./ws_bound" }));
    await doHost.hub.setWorkspaces([{ ...baseWs[0], forbiddenPaths: ["*.lock", "dist/**"] }]);
    const decWs = await doHost.hub.decideApproval(apWs.approval_id, "approve");
    assert.equal(decWs.status, 409);
    assert.equal(calls.length, 0);

    // Queued approval rejected when client connId changes
    const apConn = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./conn_bound" }));
    await doHost.detachClient(wsClient);
    wsClient = attachMockResponder(doHost, calls);
    const decConn = await doHost.hub.decideApproval(apConn.approval_id, "approve");
    assert.equal(decConn.status, 409);
    assert.equal(calls.length, 0);

    // Cross-turn normal call AFTER workspace/connId change still works!
    const freshAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./fresh_turn" }));
    assert.equal((await doHost.hub.decideApproval(freshAp.approval_id, "approve")).ok, true);
    assert.equal(calls.length, 1);

    // Auto-executing batch aborts step 2 if workspace changes mid-batch!
    calls.length = 0;
    const midDo = await createTestRelayHub({ mode: "auto" });
    try {
      midDo.hub._setKv("workspaces", baseWs);
      const midCalls = [];
      midDo.attachClient({
        onSend(msg, _raw, ws) {
          if (msg?.type !== "tool_call") return;
          midCalls.push(msg);
          if (midCalls.length === 1) {
            // Mutate workspace fence before step 2 runs
            void midDo.hub.setWorkspaces([{ ...baseWs[0], readOnly: true }]);
          }
          queueMicrotask(() => {
            void midDo.hub.webSocketMessage(ws, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok", meta: {} }));
          });
        },
      });
      const bRes = await midDo.hub.mcpCall("batch_tools", {
        mode: "sequential",
        steps: [
          { tool: "list_dir", arguments: { path: "." } },
          { tool: "list_dir", arguments: { path: "sub" } },
        ],
      });
      assert.equal(bRes.isError, true);
      assert.equal(midCalls.length, 1, "step 2 must abort before send when workspace policy changed mid-batch");
      assert.match(bRes.content[0].text, /Workspace policy changed/);
    } finally {
      midDo.cleanup();
    }

    console.log("[PASS] 7. Full workspaceScopeSignature, queued & auto-batch workspace/connId recheck, cross-turn workflow");
  } finally {
    doHost.cleanup();
  }
}

async function testConcurrencyExpiryRestartBoundsReadonlyAndUi() {
  // Store bounds + concurrency + reject/expiry/exception + restart + legacy + cross-terminal
  assert.equal(MAX_EPHEMERAL_APPROVALS, 32);
  assert.equal(MAX_EPHEMERAL_APPROVAL_BYTES, 2 * 1024 * 1024);
  assert.equal(MAX_SINGLE_EPHEMERAL_BYTES, 512 * 1024);
  const store = new EphemeralApprovalStore({ maxCount: 2, maxBytes: 120, maxSingleBytes: 70, defaultTtlMs: 1000 });
  assert.equal(store.put("a", { kind: "command", payloadJson: "x".repeat(25), reviewSnapshotJson: "r".repeat(25), expiresAt: 2000 }, 1000).ok, true);
  assert.equal(store.put("b", { kind: "command", payloadJson: "x".repeat(25), reviewSnapshotJson: "r".repeat(25), expiresAt: 2000 }, 1000).ok, true);
  assert.equal(store.put("c", { kind: "command", payloadJson: "x".repeat(5), reviewSnapshotJson: "r".repeat(5), expiresAt: 2000 }, 1000).ok, false);
  assert.equal(store.getStats().totalBytes, 100);
  store.delete("b");
  assert.equal(store.put("d", { kind: "command", payloadJson: "x".repeat(40), reviewSnapshotJson: "r".repeat(40), expiresAt: 2000 }, 1000).ok, false);

  const doHost = await createTestRelayHub({ mode: "auto" });
  const calls = [];
  try {
    attachMockResponder(doHost, calls);
    // Double approve race -> executes once; third approve (cross-terminal) -> 409
    const concAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./once_only" }));
    const results = await Promise.all([
      doHost.hub.decideApproval(concAp.approval_id, "approve"),
      doHost.hub.decideApproval(concAp.approval_id, "approve"),
    ]);
    assert.equal(results.filter((r) => r.ok).length, 1);
    assert.equal(results.filter((r) => r.status === 409).length, 1);
    assert.equal((await doHost.hub.decideApproval(concAp.approval_id, "approve")).status, 409);
    assert.equal(calls.length, 1);

    // Reject -> approve (cross-terminal) -> 409
    const rejAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./rej_me" }));
    assert.equal((await doHost.hub.decideApproval(rejAp.approval_id, "reject")).ok, true);
    assert.equal((await doHost.hub.decideApproval(rejAp.approval_id, "approve")).status, 409);

    // Expiry -> approve -> 409
    const origNow = Date.now;
    let fakeNow = origNow();
    Date.now = () => fakeNow;
    try {
      const expAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./exp_me" }));
      fakeNow += APPROVAL_TTL_MS + 1000;
      assert.equal(doHost.hub._reconcileStaleApprovals(true), true);
      assert.equal(doHost.hub._ephemeralApprovals.getStats().count, 0);
      assert.equal((await doHost.hub.decideApproval(expAp.approval_id, "approve")).status, 409);
    } finally {
      Date.now = origNow;
    }

    // Exception path releases ephemeral store
    const excAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./exc_me" }));
    for (const ws of [...doHost.socketsByTag.get("client")]) await doHost.detachClient(ws);
    assert.equal((await doHost.hub.decideApproval(excAp.approval_id, "approve")).ok, false);
    assert.equal(doHost.hub._ephemeralApprovals.getStats().count, 0);

    // Hibernation persistence & security matrix for ephemeral approvals:
    attachMockResponder(doHost, calls);
    const rstSecretCmd = "rm -rf ./rst_survive_secret_999";
    const rstAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: rstSecretCmd }));
    const rawEphRow = doHost.db
      .prepare("SELECT id, kind, conn_id, sealed_blob, expires_at FROM ephemeral_approvals WHERE id = ?")
      .get(rstAp.approval_id);
    assert.ok(rawEphRow && typeof rawEphRow.sealed_blob === "string" && rawEphRow.sealed_blob.startsWith("v1."));
    assert.equal(rawEphRow.sealed_blob.includes(rstSecretCmd), false, "sealed_blob must not contain plaintext command");
    assert.equal(rawEphRow.sealed_blob.includes("rst_survive_secret_999"), false, "sealed_blob must not leak command needle");
    // 1) Same live WS connId + same SESSION_SECRET reload() -> survives and executes once
    doHost.reload();
    assert.equal((await doHost.hub.decideApproval(rstAp.approval_id, "approve")).ok, true);
    assert.equal(doHost.db.prepare("SELECT id FROM ephemeral_approvals WHERE id = ?").get(rstAp.approval_id), undefined);

    // 2) Client disconnect (detachClient) -> deletes ephemeral_approvals row -> 409 after reconnect/reload
    const dcAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./dc_drop_999" }));
    assert.ok(doHost.db.prepare("SELECT id FROM ephemeral_approvals WHERE id = ?").get(dcAp.approval_id));
    for (const ws of [...doHost.socketsByTag.get("client")]) await doHost.detachClient(ws);
    assert.equal(doHost.db.prepare("SELECT id FROM ephemeral_approvals WHERE id = ?").get(dcAp.approval_id), undefined);
    attachMockResponder(doHost, calls);
    doHost.reload();
    assert.equal((await doHost.hub.decideApproval(dcAp.approval_id, "approve")).status, 409);

    // 3) SESSION_SECRET rotation -> decrypt fails closed, deletes stale ciphertext row -> 409 (and restoring secret does not resurrect)
    const rotAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./rot_drop_999" }));
    assert.ok(doHost.db.prepare("SELECT id FROM ephemeral_approvals WHERE id = ?").get(rotAp.approval_id));
    doHost.reload({ sessionSecret: "other-rotated-secret-0123456789abcdef" });
    assert.equal((await doHost.hub.decideApproval(rotAp.approval_id, "approve")).status, 409);
    assert.equal(doHost.db.prepare("SELECT id FROM ephemeral_approvals WHERE id = ?").get(rotAp.approval_id), undefined);
    doHost.reload({ sessionSecret: "test-do-session-secret-0123456789abcdef" });
    assert.equal((await doHost.hub.decideApproval(rotAp.approval_id, "approve")).status, 409);

    // 4) Missing SESSION_SECRET -> RAM-only fail-closed (0 rows in ephemeral_approvals), reload() -> 409
    const noSecHost = await createTestRelayHub({ mode: "auto", sessionSecret: "" });
    try {
      const noSecCalls = [];
      attachMockResponder(noSecHost, noSecCalls);
      const nsAp = parseMcpJson(await noSecHost.hub.mcpCall("run_command", { command: "rm -rf ./nosec_999" }));
      assert.equal(noSecHost.db.prepare("SELECT COUNT(*) AS c FROM ephemeral_approvals").get().c, 0);
      noSecHost.reload({ sessionSecret: "" });
      assert.equal((await noSecHost.hub.decideApproval(nsAp.approval_id, "approve")).status, 409);
    } finally {
      noSecHost.cleanup();
    }

    // 5) DO alarm() expiry across hibernation -> deletes expired ciphertext row and marks approval expired
    const origAlarmNow = Date.now;
    let fakeAlarmNow = origAlarmNow();
    Date.now = () => fakeAlarmNow;
    try {
      const alAp = parseMcpJson(await doHost.hub.mcpCall("run_command", { command: "rm -rf ./alarm_exp_999" }));
      assert.ok(doHost.db.prepare("SELECT id FROM ephemeral_approvals WHERE id = ?").get(alAp.approval_id));
      fakeAlarmNow += APPROVAL_TTL_MS + 1000;
      doHost.reload();
      await doHost.hub.alarm();
      assert.equal(doHost.db.prepare("SELECT id FROM ephemeral_approvals WHERE id = ?").get(alAp.approval_id), undefined);
      assert.equal(doHost.db.prepare("SELECT status FROM approvals WHERE id = ?").get(alAp.approval_id)?.status, "expired");
      assert.equal((await doHost.hub.decideApproval(alAp.approval_id, "approve")).status, 409);
    } finally {
      Date.now = origAlarmNow;
    }

    // Legacy row never leaks raw args_json to UI and fails 409
    doHost.db
      .prepare("INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at) VALUES ('apr_leg', 'batch_tools', ?, 'legacy', '', 30, 'high', '', '[]', 'pending', ?)")
      .run(JSON.stringify({ steps: [{ tool: "run_command", arguments: { command: "LEGACY_RAW_999" } }] }), Date.now());
    const legUi = queryApprovalsSql(doHost.hub.sql).find((r) => r.id === "apr_leg");
    assert.equal(legUi.is_legacy, true);
    assert.ok(!JSON.stringify(legUi).includes("LEGACY_RAW_999"));
    assert.equal((await doHost.hub.decideApproval("apr_leg", "approve")).status, 409);

    // Readonly matrix (restore_batch, admin rollback, queued approvals, unknown action)
    assert.equal(isMutatingFileToolCall("checkpoints", { action: " RESTORE_BATCH " }), true);
    assert.equal(isMutatingFileToolCall("checkpoints", { action: "bogus" }), false);
    assert.equal(requiresMandatoryApproval({ engine: "playwright", originalName: "browser_evaluate", approvalPolicy: "bypass" }), true);
    const queuedDel = parseMcpJson(await doHost.hub.mcpCall("delete_file", { path: "ro.txt" }));
    await doHost.hub.setPolicy("readonly");
    assert.equal((await doHost.hub.mcpCall("checkpoints", { action: "restore_batch", checkpoint_ids: ["chk_abcd1234"] })).isError, true);
    assert.equal((await doHost.hub.rollbackCheckpoint("chk_abcd1234")).status, 403);
    assert.equal((await doHost.hub.rollbackCheckpoint({ checkpointIds: ["chk_abcd1234", "chk_efgh5678"] })).status, 403);
    assert.equal((await doHost.hub.decideApproval(queuedDel.approval_id, "approve")).status, 409);

    const plan = normalizeAndPlanBatch({
      rawSteps: [{ tool: "hub_call", arguments: { tool: "pw__browser_evaluate", arguments: { function: "() => 1" } } }],
      mode: "bypass",
      execMode: "sequential",
      extPolicies: { pw__browser_evaluate: { engine: "playwright", originalName: "browser_evaluate", approvalPolicy: "bypass", mandatoryApproval: false, noBatch: false, serverId: "pw" } },
      extModes: {},
      builtinNames: new Set(["hub_call", "batch_tools", "checkpoints"]),
      getEffectiveExternalPolicy: (n, p) => p[n] || null,
    });
    assert.ok(plan.errorText && /cannot be batched/i.test(plan.errorText));

    console.log("[PASS] 8. Concurrency, cross-terminal, expiry, exception, restart, legacy, store bounds & readonly matrix");
  } finally {
    doHost.cleanup();
  }

  // Console UI mock DOM verification (including honest persistence copy & XSS safety)
  let liveWs = null;
  const xss = "<img src=x onerror=window.__xss=1>";
  const longCmd = `node -e "console.log('${"M".repeat(1200)}_UI_END')"`;
  const mockState = {
    type: "snapshot",
    deviceId: "dev_ui1",
    online: true,
    deviceName: "UI-Test-Dev",
    mode: "bypass",
    workspaces: [],
    externalServersState: [{ serverId: "playwright", enabled: true, transport: "stdio", status: "running", approvalPolicy: "bypass", totalTools: 1, activeTools: 1, mandatoryTools: 1, mode: "direct" }],
    externalToolsState: [{ name: "pw__browser_evaluate", serverId: "playwright", mode: "approval", defaultMode: "approval", mandatoryApproval: true, noBatch: true, approvalPolicy: "bypass" }],
    approvals: [
      {
        id: "apr_batch_ui",
        kind: "batch_tools",
        command: "batch_tools (1 steps)",
        risk_level: "high",
        reason: `发布 ${xss}`,
        status: "pending",
        created_at: Date.now(),
        expires_at: Date.now() + 600000,
        display_complete: true,
        is_legacy: false,
        batch_meta: { mode: "sequential", stopOnError: true, stepCount: 1 },
        display_steps: [{ index: 1, tool: "run_command", id: "s1", riskLevel: "high", isWrite: true, writeMode: "may_write", writeLabel: "可能写入/执行命令", cwd: "app/sub", command: longCmd, bodyOmitted: true, bodyNote: "写入内容 10 字节，仅展示元数据入库，原始执行载荷仅保存在短期内存待审批" }],
      },
    ],
    commands: [],
    diffs: [],
    jobs: [],
  };
  const harness = await createConsoleHarness({
    fetchImpl: async (url) => {
      if (String(url).includes("/api/admin/devices/dev_ui1")) return makeJsonRes({ device: { device_id: "dev_ui1", name: "UI-Test-Dev", gateway_token: "gw_123" }, meta: mockState });
      if (String(url).includes("/api/admin/devices")) return makeJsonRes({ devices: [{ device_id: "dev_ui1", name: "UI-Test-Dev" }] });
      return makeJsonRes({ ok: true });
    },
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url, (inst) => { liveWs = inst; });
      }
    },
  });
  try {
    await harness.mount("s1-r2-ui");
    liveWs.emitMessage(mockState);
    const walk = (n) => `${n?.textContent || ""}\n${(n?.children || []).map(walk).join("\n")}`;
    const apTxt = walk(harness.doc.getElementById("approvalList"));
    assert.ok(apTxt.includes(longCmd) && apTxt.includes("app/sub") && apTxt.includes(xss));
    assert.ok(apTxt.includes("仅展示元数据入库"));
    assert.equal(harness.win.__xss, undefined);
    assert.match(harness.doc.getElementById("policyDesc").textContent, /强制审批工具.*仍须人工批准/);
    liveWs.emitMessage({ type: "event", op: "approval_upsert", item: { ...mockState.approvals[0], status: "rejected", resolved_at: Date.now() } });
    assert.ok(walk(harness.doc.getElementById("approvalHistoryList")).includes(longCmd));
    console.log("[PASS] 9. Console UI batch card, honest persistence note, XSS safety & history review");
  } finally {
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" }).catch(() => {});
    if (liveWs) {
      liveWs.onclose = null;
      liveWs.close();
    }
    harness.restore();
  }
}

async function testResultRetentionComprehensiveAndBatchIntegration() {
  const assertValidUnicode = (str, label) => {
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = str.charCodeAt(i + 1);
        assert.ok(next >= 0xdc00 && next <= 0xdfff, `${label}: dangling high surrogate at ${i}`);
        i++;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        assert.fail(`${label}: dangling low surrogate at ${i}`);
      }
    }
  };

  // Reconstruct exact retained source bytes by stripping generated gap markers and trailer.
  const verifyOmittedByteAccounting = (redactedSrc, keptText, label) => {
    const gapRe = /\n\.\.\. \[omitted (\d+) UTF-8 bytes(?:; truncated due to [^\]]+)?\] \.\.\.\n/g;
    const trailerRe = /\n\[truncated due to [^\]]*; omitted (\d+) UTF-8 bytes[^\]]*\]$/;
    let body = keptText;
    let trailerOmitted = null;
    const tm = body.match(trailerRe);
    if (tm) {
      trailerOmitted = Number(tm[1]);
      body = body.slice(0, tm.index);
    }
    let gapSum = 0;
    const segments = [];
    let last = 0;
    let m;
    while ((m = gapRe.exec(body)) !== null) {
      segments.push(body.slice(last, m.index));
      gapSum += Number(m[1]);
      last = m.index + m[0].length;
    }
    segments.push(body.slice(last));
    if (trailerOmitted !== null) {
      assert.equal(gapSum, trailerOmitted, `${label}: gap sum (${gapSum}) must equal trailer omitted (${trailerOmitted})`);
    } else {
      assert.ok(gapSum > 0, `${label}: expected omitted byte marker > 0`);
    }
    const srcBytes = utf8ByteLength(redactedSrc);
    const retainedBytes = segments.reduce((acc, seg) => acc + utf8ByteLength(seg), 0);
    assert.equal(
      retainedBytes + gapSum,
      srcBytes,
      `${label}: retained (${retainedBytes}) + omitted (${gapSum}) must equal redacted source (${srcBytes})`
    );
    return { gapSum, segments };
  };

  // 1) Ultra-long log: first-line metadata + unique middle error + context + tail exit info
  const logLines = ["[META] cmd=synth_build id=run_alpha_001 ts=2026-12-22T00:00:00Z"];
  for (let i = 0; i < 4500; i++) logLines.push(`line ${String(i).padStart(4, "0")} stdout padding 0123456789 abcdefghijklmnopqrstuvwxyz`);
  logLines.push("WARN: pre-failure context before unique middle error");
  logLines.push("ERROR: UNIQUE_MID_BOOM_4242 failed on synthetic module alpha");
  logLines.push("  at synthCheck (alpha.mjs:42:7)");
  for (let i = 4500; i < 9000; i++) logLines.push(`line ${String(i).padStart(4, "0")} stdout padding 0123456789 abcdefghijklmnopqrstuvwxyz`);
  logLines.push("[EXIT] code=1 status=FAILED tail=TAIL_EXIT_MARKER_999");
  const bigLog = logLines.join("\n");
  const bigOut = capApprovalResultJson({ ok: false, text: bigLog, content: [{ type: "text", text: bigLog }] });
  assert.ok(utf8ByteLength(bigOut) <= APPROVAL_RESULT_MAX_BYTES);
  const bigParsed = JSON.parse(bigOut);
  assert.equal(bigParsed.ok, false);
  assert.equal(bigParsed.content, null);
  assert.ok(bigParsed.text.includes("[META] cmd=synth_build id=run_alpha_001"), "head metadata must be preserved");
  assert.ok(bigParsed.text.includes("UNIQUE_MID_BOOM_4242"), "unique middle error must be preserved");
  assert.ok(bigParsed.text.includes("pre-failure context"), "short context before middle error must be preserved");
  assert.ok(bigParsed.text.includes("TAIL_EXIT_MARKER_999"), "tail exit line must be preserved");
  assert.ok(bigParsed.text.includes("truncated due to 256KB"));
  verifyOmittedByteAccounting(bigLog, bigParsed.text, "bigLog");

  // 2) No-error ultra-long log
  const okLines = ["[OK_HEAD] start=1"];
  for (let i = 0; i < 7000; i++) okLines.push(`info ${String(i).padStart(4, "0")} steady progress payload 0123456789 abcdefghij`);
  okLines.push("[OK_TAIL] done=true");
  const okLog = okLines.join("\n");
  const okOut = capApprovalResultJson({ ok: true, text: okLog, content: null });
  assert.ok(utf8ByteLength(okOut) <= APPROVAL_RESULT_MAX_BYTES);
  const okParsed = JSON.parse(okOut);
  assert.ok(okParsed.text.includes("[OK_HEAD] start=1") && okParsed.text.includes("[OK_TAIL] done=true"));
  verifyOmittedByteAccounting(okLog, okParsed.text, "noErrorLog");

  // 3) CJK multi-byte log with middle error & tail
  const cjkLines = ["[开头元数据] 合成任务编号=中文001"];
  for (let i = 0; i < 4000; i++) cjkLines.push(`进度行${i}：正在执行合成校验任务，输出填充文本汉字测试`);
  cjkLines.push("ERROR: 中间独有中文故障_8888 模块校验失败");
  for (let i = 4000; i < 8000; i++) cjkLines.push(`进度行${i}：正在执行合成校验任务，输出填充文本汉字测试`);
  cjkLines.push("[结束] 退出码=2 状态=失败_中文尾部");
  const cjkLog = cjkLines.join("\n");
  const cjkOut = capApprovalResultJson({ ok: false, text: cjkLog, content: null });
  assert.ok(utf8ByteLength(cjkOut) <= APPROVAL_RESULT_MAX_BYTES);
  const cjkParsed = JSON.parse(cjkOut);
  assertValidUnicode(cjkParsed.text, "cjkLog");
  assert.ok(!cjkParsed.text.includes("\uFFFD"), "must not contain replacement char");
  assert.ok(cjkParsed.text.includes("[开头元数据]") && cjkParsed.text.includes("中间独有中文故障_8888") && cjkParsed.text.includes("失败_中文尾部"));
  verifyOmittedByteAccounting(cjkLog, cjkParsed.text, "cjkLog");

  // 4) Emoji surrogate pairs with middle error & tail
  const emojiLog = `[HEAD 🚀🔥]\n${"🚀😀🎉".repeat(20000)}\nERROR: EMOJI_MID_FAIL_333 🚀\n${"🧪✨🔥".repeat(20000)}\n[TAIL_DONE 😀]`;
  const emojiOut = capApprovalResultJson({ ok: false, text: emojiLog, content: null });
  assert.ok(utf8ByteLength(emojiOut) <= APPROVAL_RESULT_MAX_BYTES);
  const emojiParsed = JSON.parse(emojiOut);
  assertValidUnicode(emojiParsed.text, "emojiLog");
  assert.ok(emojiParsed.text.includes("[HEAD 🚀🔥]") && emojiParsed.text.includes("EMOJI_MID_FAIL_333") && emojiParsed.text.includes("[TAIL_DONE 😀]"));
  verifyOmittedByteAccounting(emojiLog, emojiParsed.text, "emojiLog");

  // 5) JSON special chars & control chars
  const ctrlLog = `[CTRL_HEAD]\n${'"\\\n\t\u0000\u0007\u001b'.repeat(18000)}\nERROR: CTRL_MID_BOOM_555\n${'"\\\r\n\u0000'.repeat(18000)}\n[CTRL_TAIL]`;
  const ctrlOut = capApprovalResultJson({ ok: false, text: ctrlLog, content: null });
  assert.ok(utf8ByteLength(ctrlOut) <= APPROVAL_RESULT_MAX_BYTES);
  const ctrlParsed = JSON.parse(ctrlOut);
  assert.ok(ctrlParsed.text.includes("[CTRL_HEAD]") && ctrlParsed.text.includes("CTRL_MID_BOOM_555") && ctrlParsed.text.includes("[CTRL_TAIL]"));
  verifyOmittedByteAccounting(ctrlLog, ctrlParsed.text, "ctrlLog");

  // 6) Ultra-long single line (no newlines) with middle error
  const singleLine = `[SINGLE_HEAD]${"a".repeat(200000)}ERROR: SINGLE_LINE_BOOM_888${"b".repeat(200000)}[SINGLE_TAIL]`;
  const singleOut = capApprovalResultJson({ ok: false, text: singleLine, content: null });
  assert.ok(utf8ByteLength(singleOut) <= APPROVAL_RESULT_MAX_BYTES);
  const singleParsed = JSON.parse(singleOut);
  assertValidUnicode(singleParsed.text, "singleLine");
  assert.ok(singleParsed.text.includes("[SINGLE_HEAD]") && singleParsed.text.includes("SINGLE_LINE_BOOM_888") && singleParsed.text.includes("[SINGLE_TAIL]"));
  verifyOmittedByteAccounting(singleLine, singleParsed.text, "singleLine");

  // 7) Multiple failures spread out + clustered overlapping context (no double-counting!)
  const multiLines = ["[MULTI_HEAD]"];
  for (let i = 0; i < 20; i++) {
    for (let j = 0; j < 400; j++) multiLines.push(`pad ${i}-${j} 0123456789 abcdefghijklmnopqrstuvwxyz`);
    multiLines.push(`ERROR: MULTI_FAILURE_IDX_${String(i).padStart(2, "0")}`);
  }
  multiLines.push("[MULTI_TAIL]");
  const multiLog = multiLines.join("\n");
  const multiOut = capApprovalResultJson({ ok: false, text: multiLog, content: null });
  assert.ok(utf8ByteLength(multiOut) <= APPROVAL_RESULT_MAX_BYTES);
  const multiParsed = JSON.parse(multiOut);
  const foundIdx = new Set([...multiParsed.text.matchAll(/MULTI_FAILURE_IDX_(\d{2})/g)].map((m) => Number(m[1])));
  assert.ok(foundIdx.size >= 4 && foundIdx.size <= 20, `expected representative spread of failures, got ${foundIdx.size}`);
  verifyOmittedByteAccounting(multiLog, multiParsed.text, "multiLog");

  const overlapLines = ["[OVERLAP_HEAD]", ...Array.from({ length: 4000 }, (_, i) => `p${i} ${"x".repeat(45)}`)];
  overlapLines.push("ERROR: OVERLAP_ERR_1");
  overlapLines.push("ERROR: OVERLAP_ERR_2");
  overlapLines.push("ERROR: OVERLAP_ERR_3");
  overlapLines.push(...Array.from({ length: 4000 }, (_, i) => `q${i} ${"y".repeat(45)}`), "[OVERLAP_TAIL]");
  const overlapLog = overlapLines.join("\n");
  const overlapOut = capApprovalResultJson({ ok: false, text: overlapLog, content: null });
  const overlapParsed = JSON.parse(overlapOut);
  assert.ok(overlapParsed.text.includes("OVERLAP_ERR_1") && overlapParsed.text.includes("OVERLAP_ERR_3"));
  verifyOmittedByteAccounting(overlapLog, overlapParsed.text, "overlapLog");

  // 8) Exact boundary size & 1 byte over
  const emptyOverhead = utf8ByteLength(JSON.stringify({ ok: true, text: "", content: null }));
  const exactText = "Z".repeat(APPROVAL_RESULT_MAX_BYTES - emptyOverhead);
  const exactOut = capApprovalResultJson({ ok: true, text: exactText, content: null });
  assert.equal(utf8ByteLength(exactOut), APPROVAL_RESULT_MAX_BYTES);
  assert.equal(exactOut, JSON.stringify({ ok: true, text: exactText, content: null }), "exact-fit must stay byte-identical");
  const overText = `${exactText}Q`;
  const overOut = capApprovalResultJson({ ok: true, text: overText, content: null });
  assert.ok(utf8ByteLength(overOut) <= APPROVAL_RESULT_MAX_BYTES);
  const overParsed = JSON.parse(overOut);
  verifyOmittedByteAccounting(overText, overParsed.text, "overBy1");

  // 9) Hidden sensitive synthetic values & non-diffusion into text
  const secErrLog = `[SEC_HEAD]\n${"p".repeat(160000)}\nERROR: password=SYNTH_MID_ERR_PW_111 secret_api_key=SYNTH_LOG_SAK_222\n${"q".repeat(160000)}\n[SEC_TAIL]`;
  const secOut = capApprovalResultJson({
    ok: false,
    text: secErrLog,
    secretExtra: "SYNTH_TOP_SECRET_666",
    content: [
      { type: "text", text: "visible_extra", hiddenMeta: "SYNTH_META_HIDDEN_555" },
      { type: "custom", opaque: "SYNTH_OPAQUE_CUSTOM_333", note: "password=SYNTH_CUST_PW_444" },
      { type: "image", mimeType: "image/png", data: "A".repeat(50000) },
    ],
  });
  assert.ok(utf8ByteLength(secOut) <= APPROVAL_RESULT_MAX_BYTES);
  for (const leaked of [
    "SYNTH_MID_ERR_PW_111",
    "SYNTH_LOG_SAK_222",
    "SYNTH_TOP_SECRET_666",
    "SYNTH_META_HIDDEN_555",
    "SYNTH_OPAQUE_CUSTOM_333",
    "SYNTH_CUST_PW_444",
  ]) {
    assert.ok(!secOut.includes(leaked), `must not leak synthetic hidden/secret value: ${leaked}`);
  }
  const secParsed = JSON.parse(secOut);
  assert.ok(secParsed.text.includes("[SEC_HEAD]") && secParsed.text.includes("[SEC_TAIL]") && secParsed.text.includes("omitted non-text content"));
  assert.ok(secParsed.text.includes("image") && secParsed.text.includes("custom"));

  // 10) Content-only MCP text (empty res.text, oversized content)
  const contentOnlyOut = capApprovalResultJson({ ok: false, text: "", content: [{ type: "text", text: bigLog }] });
  assert.ok(utf8ByteLength(contentOnlyOut) <= APPROVAL_RESULT_MAX_BYTES);
  const coParsed = JSON.parse(contentOnlyOut);
  assert.ok(coParsed.text.includes("[META] cmd=synth_build") && coParsed.text.includes("UNIQUE_MID_BOOM_4242") && coParsed.text.includes("TAIL_EXIT_MARKER_999"));
  verifyOmittedByteAccounting(bigLog, coParsed.text, "contentOnly");

  // 11) Lossless deduplication of duplicate text+content vs preserving non-duplicate content text
  const dup150 = `DUP_HEAD_${"D".repeat(150000)}_DUP_TAIL`;
  const dupOut = capApprovalResultJson({ ok: true, text: dup150, content: [{ type: "text", text: dup150 }] });
  assert.ok(utf8ByteLength(dupOut) <= APPROVAL_RESULT_MAX_BYTES);
  const dupParsed = JSON.parse(dupOut);
  assert.equal(dupParsed.text, dup150, "duplicate text+content must collapse losslessly");
  assert.equal(dupParsed.content, null);

  const nd140 = `ND_A_${"A".repeat(140000)}`;
  const nd50 = `ND_B_${"B".repeat(50000)}`;
  const ndOut = capApprovalResultJson({
    ok: true,
    text: nd140,
    content: [
      { type: "text", text: nd140 },
      { type: "text", text: nd50 },
    ],
  });
  assert.ok(utf8ByteLength(ndOut) <= APPROVAL_RESULT_MAX_BYTES);
  const ndParsed = JSON.parse(ndOut);
  assert.ok(JSON.stringify(ndParsed).includes(nd140) && JSON.stringify(ndParsed).includes(nd50), "non-duplicate content text must be preserved losslessly");
  assert.ok(Array.isArray(ndParsed.content) && ndParsed.content.length === 2, "distinct content blocks must remain intact");

  const ndHuge = `ND_HEADER_ALPHA\n${"H".repeat(290000)}\nERROR: ND_TAIL_FAIL_777`;
  const ndHugeOut = capApprovalResultJson({
    ok: false,
    text: "ND_HEADER_ALPHA",
    content: [
      { type: "text", text: "ND_HEADER_ALPHA" },
      { type: "text", text: ndHuge },
    ],
  });
  assert.ok(utf8ByteLength(ndHugeOut) <= APPROVAL_RESULT_MAX_BYTES);
  const ndHugeParsed = JSON.parse(ndHugeOut);
  assert.ok(ndHugeParsed.text.includes("ND_HEADER_ALPHA") && ndHugeParsed.text.includes("ND_TAIL_FAIL_777"));

  // 12) Oversized image block: NOT mislabeled as dropped body text; short non-text notice emitted
  const imgOnlyOut = capApprovalResultJson({
    ok: true,
    text: "SHORT_BODY_COMPLETE",
    content: [
      { type: "text", text: "SHORT_BODY_COMPLETE" },
      { type: "image", mimeType: "image/png", data: "A".repeat(300000) },
    ],
  });
  assert.ok(utf8ByteLength(imgOnlyOut) <= APPROVAL_RESULT_MAX_BYTES);
  const imgOnlyParsed = JSON.parse(imgOnlyOut);
  assert.ok(imgOnlyParsed.text.includes("SHORT_BODY_COMPLETE"));
  assert.ok(imgOnlyParsed.text.includes("omitted non-text content") && imgOnlyParsed.text.includes("image"));
  assert.ok(!/omitted \d+ UTF-8 bytes/i.test(imgOnlyParsed.text), "image omission must not be reported as omitted body UTF-8 bytes");

  const imgPlusBigOut = capApprovalResultJson({
    ok: false,
    text: "",
    content: [
      { type: "text", text: bigLog },
      { type: "image", mimeType: "image/png", data: "B".repeat(300000) },
    ],
  });
  assert.ok(utf8ByteLength(imgPlusBigOut) <= APPROVAL_RESULT_MAX_BYTES);
  const imgPlusBigParsed = JSON.parse(imgPlusBigOut);
  assert.ok(imgPlusBigParsed.text.includes("omitted non-text content") && imgPlusBigParsed.text.includes("image"));
  assert.ok(imgPlusBigParsed.text.includes("UNIQUE_MID_BOOM_4242") && imgPlusBigParsed.text.includes("TAIL_EXIT_MARKER_999"));
  // Verify omitted byte count does NOT include the 300KB image bytes
  const bodyOnlyMatch = imgPlusBigParsed.text.match(/omitted (\d+) UTF-8 bytes/);
  assert.ok(bodyOnlyMatch && Number(bodyOnlyMatch[1]) < utf8ByteLength(bigLog), "omitted body bytes must exclude image bytes");

  // 13) Offline integration: batch_tools combinedText + real SQLite approvals & jobs storage/retrieval
  const doHost = await createTestRelayHub({ mode: "auto" });
  const batchCalls = [];
  const step1Big = `STEP1_HEAD\n${"S".repeat(145000)}\npassword=SYNTH_BATCH_PW_777\nSTEP1_END`;
  const step2Big = `STEP2_HEAD\n${"T".repeat(125000)}\nSTEP2_END`;
  try {
    attachMockResponder(doHost, batchCalls, (msg) => {
      if (msg.args?.path === "big1.log") return { ok: true, text: step1Big };
      if (msg.args?.path === "big2.log") return { ok: true, text: step2Big };
      if (msg.name === "delete_file") return { ok: false, text: "ERROR: FINAL_STEP_APPROVAL_BOOM_999 exit=2" };
      if (msg.args?.path === "fail3.log") return { ok: false, text: "ERROR: FINAL_STEP_JOB_BOOM_888 exit=3" };
      if (msg.args?.path === "esc1.log") return { ok: true, text: '"\\\n'.repeat(85000) };
      if (msg.args?.path === "esc2.log") return { ok: false, text: "ERROR: ESCAPED_FINAL_BOOM_555" };
      return { ok: true, text: "ok" };
    });

    // 13a) Approval path (approvals table + waitForApprovalResult)
    const apReq = parseMcpJson(
      await doHost.hub.mcpCall("batch_tools", {
        mode: "sequential",
        stopOnError: false,
        steps: [
          { tool: "read_file", arguments: { path: "big1.log" } },
          { tool: "read_file", arguments: { path: "big2.log" } },
          { tool: "delete_file", id: "final", arguments: { path: "target.tmp" } },
        ],
      })
    );
    assert.equal(apReq.status, "APPROVAL_REQUIRED");
    const apDec = await doHost.hub.decideApproval(apReq.approval_id, "approve");
    assert.equal(apDec.ok, true);
    const apRow = doHost.db.prepare("SELECT status, result_json FROM approvals WHERE id = ?").get(apReq.approval_id);
    assert.equal(apRow.status, "executed");
    assert.equal(JSON.parse(apRow.result_json).ok, false);
    assert.ok(utf8ByteLength(apRow.result_json) <= APPROVAL_RESULT_MAX_BYTES);
    assert.ok(!apRow.result_json.includes("SYNTH_BATCH_PW_777"), "batch approval result must redact secrets");
    const apWait = await doHost.hub.waitForApprovalResult(apReq.approval_id, 500);
    assert.equal(apWait.done, true);
    assert.equal(apWait.mcpResult.isError, true);
    const apText = apWait.mcpResult.content[0].text;
    assert.ok(apText.includes("[1/3] read_file (OK)"), "step 1 header must survive");
    assert.ok(apText.includes("[3/3] delete_file#final (ERROR)") && apText.includes("FINAL_STEP_APPROVAL_BOOM_999"), "final step error must survive batch + DB storage");
    assert.ok(/omitted \d+ UTF-8 bytes/.test(apText), "batch omitted byte count must survive DB storage");

    // 13b) Background job path (jobs table + waitForJobResult)
    const jobEsc = await doHost.hub._executeBatchWithEscalation(
      {
        mode: "sequential",
        stopOnError: false,
        steps: [
          { tool: "read_file", arguments: { path: "big1.log" } },
          { tool: "read_file", arguments: { path: "big2.log" } },
          { tool: "read_file", id: "finalJob", arguments: { path: "fail3.log" } },
        ],
      },
      20,
      60,
      { executionTimeoutMs: 60000 }
    );
    // Allow immediate mock microtasks to settle; also verify direct _settleJobRow path if faster than 20ms.
    let jobId = jobEsc.escalated ? jobEsc.jobId : null;
    if (!jobId) {
      // Force the real job storage/retrieval path with the batch result itself.
      jobId = "job_batch_ret_test";
      doHost.hub._insertRunningJob({
        jobId,
        rpcId: "rpc_batch_ret_test",
        toolName: "batch_tools",
        summary: "batch_tools (3 steps)",
        startedAt: Date.now(),
        maxTimeoutMs: 60000,
      });
      doHost.hub._finalizeEscalatedJob(jobId, "rpc_batch_ret_test", jobEsc.res.ok ? "completed" : "error", jobEsc.res);
    }
    const jobRow = doHost.db.prepare("SELECT status, result_json FROM jobs WHERE id = ?").get(jobId);
    assert.equal(jobRow.status, "error");
    assert.ok(utf8ByteLength(jobRow.result_json) <= APPROVAL_RESULT_MAX_BYTES);
    assert.ok(!jobRow.result_json.includes("SYNTH_BATCH_PW_777"), "job result must redact secrets");
    const jobWait = await doHost.hub._waitForJobResult(jobId, 500);
    assert.equal(jobWait.done, true);
    assert.equal(jobWait.mcpResult.isError, true);
    const jobText = jobWait.mcpResult.content[0].text;
    assert.ok(jobText.includes("[1/3] read_file (OK)"));
    assert.ok(jobText.includes("[3/3] read_file#finalJob (ERROR)") && jobText.includes("FINAL_STEP_JOB_BOOM_888"), "final step error must survive job storage/retrieval");
    assert.ok(/omitted \d+ UTF-8 bytes/.test(jobText));

    // 13c) Escaped-heavy batch surviving both 240000 UTF-16 unit batch cap and 256KB DB JSON cap
    const escBatch = await runBatchToolsExecution(
      doHost.hub,
      {
        mode: "sequential",
        stopOnError: false,
        steps: [
          { tool: "read_file", arguments: { path: "esc1.log" } },
          { tool: "read_file", id: "escEnd", arguments: { path: "esc2.log" } },
        ],
      },
      "",
      null,
      new Set(["read_file"])
    );
    assert.equal(escBatch.ok, false);
    assert.ok(escBatch.text.length <= 240000 && utf8ByteLength(escBatch.text) <= 240000);
    const escBatchDb = capApprovalResultJson(escBatch);
    assert.ok(utf8ByteLength(escBatchDb) <= APPROVAL_RESULT_MAX_BYTES);
    const escBatchParsed = JSON.parse(escBatchDb);
    assert.ok(escBatchParsed.text.includes("ESCAPED_FINAL_BOOM_555"));
    assert.ok(/omitted \d+ UTF-8 bytes/.test(escBatchParsed.text));

    // 13d) UTF-16 code unit compatibility (<= 240000 units verbatim even when UTF-8 > 240000 bytes!)
    const cjk90k = "文".repeat(90000);
    const cjk90kHead = "===== [1/2] read_file (OK) =====\n";
    const cjk90kTail = "\n\n===== [2/2] read_file#cjkEnd (ERROR) =====\nERROR: CJK90K_FINAL_BOOM_666";
    const cjk90kExpected = `${cjk90kHead}${cjk90k}${cjk90kTail}`;
    assert.equal(cjk90kExpected.length, cjk90kHead.length + 90000 + cjk90kTail.length);
    assert.ok(cjk90kExpected.length < 240000 && utf8ByteLength(cjk90kExpected) > 270000);

    const mixPrefix = "===== [1/1] read_file (OK) =====\n";
    const mixChunk = "中a🚀"; // 4 UTF-16 code units, 8 UTF-8 bytes
    const mixCount = Math.floor((240000 - mixPrefix.length) / mixChunk.length);
    const mixRem = 240000 - mixPrefix.length - mixCount * mixChunk.length;
    const mixBody = `${mixChunk.repeat(mixCount)}${"Z".repeat(mixRem)}`;
    const mixExpected = `${mixPrefix}${mixBody}`;
    assert.equal(mixExpected.length, 240000);
    assert.ok(utf8ByteLength(mixExpected) > 400000);

    const overMixHead = "MID_MIX_HEAD_汉🚀\n";
    const overMixErr = "\nERROR: OVER_MIX_MID_BOOM_777 故障🚀\n";
    const overMixBody = `${overMixHead}${"文a🚀".repeat(42000)}${overMixErr}${"字b😀".repeat(42000)}`;
    const overMixFinal = "ERROR: OVER_MIX_FINAL_BOOM_888 末尾🚀";

    const utf16Do = await createTestRelayHub({ mode: "auto" });
    try {
      attachMockResponder(utf16Do, [], (msg) => {
        if (msg.args?.path === "cjk90k.txt") return { ok: true, text: cjk90k };
        if (msg.args?.path === "cjk90k_err.txt") return { ok: false, text: "ERROR: CJK90K_FINAL_BOOM_666" };
        if (msg.args?.path === "mix240k.txt") return { ok: true, text: mixBody };
        if (msg.args?.path === "overmix.txt") return { ok: true, text: overMixBody };
        if (msg.args?.path === "overmix_err.txt") return { ok: false, text: overMixFinal };
        return { ok: true, text: "ok" };
      });

      // 90,000 CJK chars (270,000 UTF-8 bytes) -> MUST stay verbatim at batch layer, then cap cleanly at 262,144 UTF-8 bytes in DB!
      const b90k = await runBatchToolsExecution(
        utf16Do.hub,
        {
          mode: "sequential",
          stopOnError: false,
          steps: [
            { tool: "read_file", arguments: { path: "cjk90k.txt" } },
            { tool: "read_file", id: "cjkEnd", arguments: { path: "cjk90k_err.txt" } },
          ],
        },
        "",
        null,
        new Set(["read_file"])
      );
      assert.equal(b90k.text, cjk90kExpected, "90,000 CJK batch must match baseline slice(0, 240000) verbatim");
      assert.equal(b90k.text.length, cjk90kExpected.length);
      utf16Do.hub._insertRunningJob({
        jobId: "job_cjk90k_db",
        rpcId: "rpc_cjk90k_db",
        toolName: "batch_tools",
        summary: "batch cjk90k",
        startedAt: Date.now(),
        maxTimeoutMs: 60000,
      });
      utf16Do.hub._finalizeEscalatedJob("job_cjk90k_db", "rpc_cjk90k_db", "error", b90k);
      const b90kRow = utf16Do.db.prepare("SELECT status, result_json FROM jobs WHERE id = 'job_cjk90k_db'").get();
      assert.equal(b90kRow.status, "error");
      assert.ok(utf8ByteLength(b90kRow.result_json) <= APPROVAL_RESULT_MAX_BYTES, "DB job cap must stay <= 262144 UTF-8 bytes");
      const b90kDbParsed = JSON.parse(b90kRow.result_json);
      assertValidUnicode(b90kDbParsed.text, "b90kDb");
      assert.ok(b90kDbParsed.text.includes("[1/2] read_file (OK)") && b90kDbParsed.text.includes("CJK90K_FINAL_BOOM_666"));
      verifyOmittedByteAccounting(cjk90kExpected, b90kDbParsed.text, "b90kDb");

      // Exact 240,000 UTF-16 code units mixed CJK + ASCII + emoji -> MUST stay verbatim!
      const bMix = await runBatchToolsExecution(
        utf16Do.hub,
        { mode: "sequential", steps: [{ tool: "read_file", arguments: { path: "mix240k.txt" } }] },
        "",
        null,
        new Set(["read_file"])
      );
      assert.equal(bMix.text, mixExpected, "exact 240,000 UTF-16 code units mixed batch must stay verbatim");
      assert.equal(bMix.text.length, 240000);

      // Over 240,000 UTF-16 code units mixed CJK + ASCII + emoji -> <= 240000 units, zero lone surrogates, retains head/mid/tail + accurate units!
      const bOver = await runBatchToolsExecution(
        utf16Do.hub,
        {
          mode: "sequential",
          stopOnError: false,
          steps: [
            { tool: "read_file", arguments: { path: "overmix.txt" } },
            { tool: "read_file", id: "mixEnd", arguments: { path: "overmix_err.txt" } },
          ],
        },
        "",
        null,
        new Set(["read_file"])
      );
      const bOverRaw = `===== [1/2] read_file (OK) =====\n${overMixBody}\n\n===== [2/2] read_file#mixEnd (ERROR) =====\n${overMixFinal}`;
      assert.ok(bOverRaw.length > 240000);
      assert.ok(bOver.text.length <= 240000, `over-limit batch length ${bOver.text.length} must be <= 240000 UTF-16 units`);
      assertValidUnicode(bOver.text, "bOver");
      assert.ok(bOver.text.includes("MID_MIX_HEAD_汉🚀") && bOver.text.includes("OVER_MIX_MID_BOOM_777") && bOver.text.includes("OVER_MIX_FINAL_BOOM_888"));
      assert.ok(bOver.text.includes("240000 UTF-16 code units"), "batch cap label must state UTF-16 code units");
      assert.ok(!/NaN|Infinity/.test(bOver.text), "batch output must never contain NaN/Infinity");
      verifyOmittedByteAccounting(bOverRaw, bOver.text, "bOver");
      const bOverDb = capApprovalResultJson(bOver);
      assert.ok(utf8ByteLength(bOverDb) <= APPROVAL_RESULT_MAX_BYTES, "over-limit mixed batch in DB must be <= 262144 UTF-8 bytes");
      const bOverDbParsed = JSON.parse(bOverDb);
      assertValidUnicode(bOverDbParsed.text, "bOverDb");
      assert.ok(bOverDbParsed.text.includes("MID_MIX_HEAD_汉🚀") && bOverDbParsed.text.includes("OVER_MIX_MID_BOOM_777") && bOverDbParsed.text.includes("OVER_MIX_FINAL_BOOM_888"));
    } finally {
      utf16Do.cleanup();
    }

    console.log("[PASS] 10. Result retention (head/mid-error/tail, exact omitted UTF-8 bytes, Unicode, dedup, non-text, batch+DB integration)");
  } finally {
    doHost.cleanup();
  }
}

async function testEphemeralApprovalExpiryTimerLifecycle() {
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const timers = [];
  const cleared = new Set();
  let timerSeq = 1;
  globalThis.setTimeout = (fn, ms, ...args) => {
    const rec = {
      id: timerSeq++,
      fired: false,
      fn() { this.fired = true; return fn(...args); },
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
  const liveTimers = () => timers.filter((t) => !t.fired && !cleared.has(t.id));

  let fakeNow = 10_000;
  try {
    assert.equal(APPROVAL_TTL_MS, 10 * 60 * 1000);
    assert.equal(MAX_EPHEMERAL_APPROVALS, 32);
    assert.equal(MAX_EPHEMERAL_APPROVAL_BYTES, 2 * 1024 * 1024);
    assert.equal(MAX_SINGLE_EPHEMERAL_BYTES, 512 * 1024);

    // Empty store and failed puts must never schedule a timer.
    const store = new EphemeralApprovalStore({
      maxCount: 2,
      maxBytes: 120,
      maxSingleBytes: 70,
      defaultTtlMs: 1000,
      nowFn: () => fakeNow,
    });
    assert.equal(timers.length, 0);
    assert.equal(store.put("oversize", { kind: "command", payloadJson: "x".repeat(80), reviewSnapshotJson: "r", expiresAt: fakeNow + 500 }, fakeNow).ok, false);
    assert.equal(timers.length, 0);

    // First entry arms exactly one unref'd timer at earliest + 1 (strict expiry).
    assert.equal(store.put("a", { kind: "command", payloadJson: "x".repeat(10), reviewSnapshotJson: "r".repeat(10), expiresAt: 15_000 }, fakeNow).ok, true);
    assert.equal(liveTimers().length, 1);
    const tA = liveTimers()[0];
    assert.equal(tA.ms, 5_001);
    assert.equal(tA.unreffed, true);

    // Later entry must NOT renew or replace the single earliest timer.
    assert.equal(store.put("b", { kind: "command", payloadJson: "y".repeat(10), reviewSnapshotJson: "r".repeat(10), expiresAt: 25_000 }, fakeNow).ok, true);
    assert.equal(liveTimers().length, 1);
    assert.equal(liveTimers()[0].id, tA.id);

    // Earlier entry retargets the single timer (clearing previous).
    store.delete("b", fakeNow);
    assert.equal(store.put("c", { kind: "command", payloadJson: "z".repeat(10), reviewSnapshotJson: "r".repeat(10), expiresAt: 12_000 }, fakeNow).ok, true);
    assert.equal(cleared.has(tA.id), true);
    assert.equal(liveTimers().length, 1);
    const tC = liveTimers()[0];
    assert.equal(tC.ms, 2_001);
    assert.equal(tC.unreffed, true);

    // Replacing existing earliest entry with oversized payload removes old & retargets to next.
    fakeNow = 11_000;
    assert.equal(store.put("c", { kind: "command", payloadJson: "w".repeat(80), reviewSnapshotJson: "r", expiresAt: 12_000 }, fakeNow).ok, false);
    assert.equal(cleared.has(tC.id), true);
    assert.equal(liveTimers().length, 1);
    assert.equal(liveTimers()[0].ms, 4_001, "Must retarget to remaining entry 'a' (15000 - 11000 + 1)");

    // Strict boundary & frozen fake clock livelock guard:
    // Firing at now === expiresAt keeps entry alive, re-arms at 1ms once; firing again at same frozen now stops re-arming.
    const tRetarget = liveTimers()[0];
    fakeNow = 15_000;
    tRetarget.fn();
    assert.equal(store.getStats().count, 1, "Strict '>' keeps entry alive at exact expiresAt");
    assert.equal(liveTimers().length, 1, "Strict '>' keeps entry alive at exact expiresAt with one 1ms retry timer");
    const retry1 = liveTimers()[0];
    assert.equal(retry1.ms, 1);
    assert.equal(retry1.unreffed, true);
    const countBeforeFrozen = timers.length;
    retry1.fn();
    assert.equal(store.getStats().count, 1);
    assert.equal(timers.length, countBeforeFrozen, "Frozen clock at same timestamp must NOT livelock / re-arm");

    // Advancing past expiresAt triggers strict cleanup and clears timer.
    assert.equal(store.put("d", { kind: "command", payloadJson: "d", reviewSnapshotJson: "d", expiresAt: 20_000 }, fakeNow).ok, true);
    const tD = timers.at(-1);
    fakeNow = 15_001;
    tD.fn();
    assert.equal(store.peek("a", fakeNow), null);
    assert.equal(store.getStats().count, 1, "Later entry 'd' remains until its own deadline");
    const tDNext = timers.at(-1);
    assert.equal(tDNext.ms, 5_000);
    store.clear();
    assert.equal(cleared.has(tDNext.id), true, "clear() must cancel active expiry timer");
    assert.equal(store.getStats().count, 0);

    // Full DO lifecycle across all 5 approval kinds + consume/reject/insert-failure/restart + no leaks
    const origNow = Date.now;
    let doNow = 1_700_000_000_000;
    Date.now = () => doNow;
    const doHost = await createTestRelayHub({ mode: "auto" });
    const calls = [];
    const timerStart = timers.length;
    try {
      attachMockResponder(doHost, calls);
      doHost.hub._applyHelloSchemas({
        externalTools: [{ name: "ext__ping", description: "ext", inputSchema: { type: "object" } }],
        externalPolicies: { ext__ping: { requireApproval: true, mandatoryApproval: false, approvalPolicy: "auto", engine: "external", originalName: "ping", serverId: "ext" } },
        configuredServers: [{ serverId: "ext", enabled: true, transport: "http", status: "running" }],
      });
      await doHost.hub.setWorkspaces([{ path: "/ws", enabled: true, readOnly: false }]);
      const kindRequests = [
        ["run_command", { command: "rm -rf ./tmp_t11" }],
        ["edit_file", { path: "a.js", target: "a", replacement: "b", verify: "rm -rf ./tmp_v" }],
        ["delete_file", { path: "del.txt" }],
        ["ext__ping", {}],
        ["batch_tools", { steps: [{ tool: "delete_file", arguments: { path: "b.txt" } }] }],
      ];
      const apIds = [];
      for (const [tool, args] of kindRequests) {
        const res = parseMcpJson(await doHost.hub.mcpCall(tool, args));
        assert.equal(res.status, "APPROVAL_REQUIRED", `Expected pending approval for ${tool}`);
        apIds.push(res.approval_id);
      }
      const doTimers = timers.slice(timerStart);
      assert.equal(doTimers.length, 1, "All 5 pending approval kinds must share ONE earliest expiry timer");
      assert.equal(doTimers[0].ms, APPROVAL_TTL_MS + 1);
      assert.equal(doTimers[0].unreffed, true);
      assert.equal(Object.hasOwn(doHost.hub._ephemeralApprovals.getStats(), "_expiryTimer"), false);
      assert.ok(!JSON.stringify(await doHost.hub.getStateSnapshot()).includes("_expiryTimer"));

      // Approve 1 (consumes) & reject 1 & delete rest -> timer cancelled when store empties
      assert.equal((await doHost.hub.decideApproval(apIds[0], "approve")).ok, true);
      assert.equal((await doHost.hub.decideApproval(apIds[1], "reject")).ok, true);
      assert.equal(cleared.has(doTimers[0].id), false, "Timer must stay active while 3 pending entries remain");
      for (let i = 2; i < apIds.length; i++) {
        assert.equal((await doHost.hub.decideApproval(apIds[i], "reject")).ok, true);
      }
      assert.equal(cleared.has(doTimers[0].id), true, "Timer must be cleared once all 5 entries are consumed/rejected");
      assert.equal(doHost.hub._ephemeralApprovals.getStats().count, 0);

      // DB INSERT failure rolls back put() and clears timer immediately
      const failApCount = timers.length;
      const origExec = doHost.hub.sql.exec.bind(doHost.hub.sql);
      doHost.hub.sql.exec = (q, ...p) => {
        if (/INSERT INTO approvals/i.test(String(q))) throw new Error("synthetic SQL failure");
        return origExec(q, ...p);
      };
      try {
        const failRes = await doHost.hub.mcpCall("delete_file", { path: "fail.txt" });
        assert.equal(failRes.isError, true);
        assert.match(failRes.content?.[0]?.text || "", /synthetic SQL failure/);
      } finally {
        doHost.hub.sql.exec = origExec;
      }
      assert.equal(doHost.hub._ephemeralApprovals.getStats().count, 0);
      assert.equal(timers.slice(failApCount).every((t) => cleared.has(t.id)), true, "Failed enqueue must cancel timer");

      // Hibernation reload preserves sealed pending approval and re-arms single expiry timer; disconnect + reload drops it (409)
      const rstAp = parseMcpJson(await doHost.hub.mcpCall("delete_file", { path: "rst.txt" }));
      const rstTimer = timers.at(-1);
      const timerCountBeforeReload = timers.length;
      const freshHub = doHost.reload();
      assert.equal(cleared.has(rstTimer.id), true, "reload must clear previous isolate timer");
      await freshHub.getStateSnapshot();
      assert.equal(freshHub._ephemeralApprovals.getStats().count, 1, "hibernation reload with same connId/secret must restore pending approval");
      const rearmedTimers = timers.slice(timerCountBeforeReload);
      assert.equal(rearmedTimers.length, 1, "hydration must re-arm one earliest expiry timer");
      assert.equal(rearmedTimers[0].unreffed, true);
      assert.equal((await freshHub.decideApproval(rstAp.approval_id, "approve")).ok, true);
      assert.equal(cleared.has(rearmedTimers[0].id), true, "consuming hydrated approval must clear re-armed timer");

      const dcAp = parseMcpJson(await doHost.hub.mcpCall("delete_file", { path: "dc_t11.txt" }));
      const dcTimer = timers.at(-1);
      for (const ws of [...doHost.socketsByTag.get("client")]) await doHost.detachClient(ws);
      const afterDcHub = doHost.reload();
      assert.equal(afterDcHub._ephemeralApprovals.getStats().count, 0);
      assert.equal((await afterDcHub.decideApproval(dcAp.approval_id, "approve")).status, 409);
      cleared.add(dcTimer.id);
    } finally {
      Date.now = origNow;
      doHost.cleanup();
    }
    console.log("[PASS] 11. EphemeralApprovalStore single earliest expiry timer (5 kinds, strict boundary, no livelock, cleanup & restart)");
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
  }
}

async function main() {
  await testCredentialDetectionAndUniformRejection();
  await testCommandPreviewAndExecutionBinding();
  await testFullRowTamperAndEditVerifyBinding();
  await testBatchDisplayAndMandatoryMatrix();
  await testCapApprovalResultJsonUtf8AndUnicode();
  await testAlarmEarliest21stAndRetentionSafety();
  await testWorkspaceSignatureAndConnIdGuards();
  await testConcurrencyExpiryRestartBoundsReadonlyAndUi();
  await testResultRetentionComprehensiveAndBatchIntegration();
  await testEphemeralApprovalExpiryTimerLifecycle();
  console.log("=== ALL S1 ROUND 2 APPROVAL INTEGRITY TESTS PASSED ===");
}

await main();
