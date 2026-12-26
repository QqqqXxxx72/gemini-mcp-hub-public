// Synthetic builtin_test (project_test) fixture builder and real-Chromium Check 8 helper.
// Reuses createTaskGrantHarness/waitUntil from task-grant-browser.mjs with zero fixed polling sleeps
// (idleBoundary is used solely to cross the Durable Object 10s hibernation boundary without polling).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { createTaskGrantHarness, waitUntil } from "./task-grant-browser.mjs";

const ROOT = path.resolve(import.meta.dirname, "../..");
const DEFAULT_TIMEOUT_MS = 10_000;
const DO_IDLE_BOUNDARY_MS = 11_500;

// Intentionally stay completely idle past the Durable Object 10s hibernation boundary
// (zero requests, zero polling). Never replaces explicit pre/post state assertions.
async function idleBoundary(ms = DO_IDLE_BOUNDARY_MS) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function sha256Hex(bufOrStr) {
  return createHash("sha256").update(bufOrStr).digest("hex");
}

export async function detectProjectTestSupport() {
  if (process.platform !== "win32") {
    return { supported: false, reason: `platform=${process.platform}` };
  }
  if (process.arch !== "x64") {
    return { supported: false, reason: `arch=${process.arch}` };
  }
  const verMatch = /^v?(\d+)\.(\d+)\.(\d+)/.exec(process.versions.node || "");
  if (!verMatch || Number(verMatch[1]) < 24 || (Number(verMatch[1]) === 24 && Number(verMatch[2]) < 14)) {
    return { supported: false, reason: `node=${process.version}` };
  }
  const winDir = process.env.WINDIR || process.env.SystemRoot || "C:\\Windows";
  const fwDir = path.join(winDir, "Microsoft.NET", "Framework64", "v4.0.30319");
  try {
    await fs.access(path.join(fwDir, "csc.exe"));
    await fs.access(path.join(fwDir, "System.dll"));
  } catch {
    return { supported: false, reason: "Framework64 csc.exe or System.dll missing" };
  }
  try {
    await fs.access(path.join(ROOT, "scripts", "build-windows-syntax.ps1"));
  } catch {
    return { supported: false, reason: "build-windows-syntax.ps1 missing" };
  }
  return { supported: true, reason: "" };
}

export async function configureSyntheticProjectTest(wsDir, stateDir, serversFile, { allowTaskEdits = false } = {}) {
  const root = path.join(wsDir, "units");
  const binDir = path.join(stateDir, "helper");
  const src = "src/sub.mjs";
  const entry = "tests/basic.test.mjs";
  const extra = "src/constant.mjs";
  const js =
    "import {test} from 'node:test';import assert from 'node:assert/strict';import {sub} from '../src/sub.mjs';test('sanity',()=>assert.equal(sub(3),2));test('negative',()=>assert.equal(sub(-1),-2));";

  await Promise.all(["src", "tests"].map((d) => fs.mkdir(path.join(root, d), { recursive: true })));
  await fs.writeFile(path.join(root, entry), js, "utf8");
  await fs.writeFile(
    path.join(root, src),
    "import {one} from './constant.mjs'; export function sub(v){return v+one;}",
    "utf8"
  );
  await fs.writeFile(path.join(root, extra), "export const one=1;", "utf8");

  execFileSync(
    "pwsh",
    ["-NoProfile", "-File", path.join("scripts", "build-windows-syntax.ps1"), "-OutputDirectory", binDir, "-ProjectTest"],
    { cwd: ROOT, windowsHide: true, timeout: 60_000 }
  );

  const helperPath = path.join(binDir, "GmhProjectTest.exe");
  const cfg = JSON.parse(await fs.readFile(serversFile, "utf8"));
  const sha256 = sha256Hex(await fs.readFile(helperPath));
  const entrySha256 = sha256Hex(Buffer.from(js, "utf8"));
  cfg.servers.unit = {
    enabled: true,
    transport: "builtin_test",
    toolPrefix: "verify__",
    helperPath,
    sha256,
    root,
    entry,
    entrySha256,
    files: [src, extra],
    allowTaskGrant: true,
    ...(allowTaskEdits ? { allowTaskEdits: true } : {}),
  };
  await fs.writeFile(serversFile, JSON.stringify(cfg, null, 2) + "\n", "utf8");
  return { root, js, entry, entrySha256, src, extra, sha256, helperPath, allowTaskEdits: Boolean(allowTaskEdits) };
}

export async function runProjectTestBrowserCheck({
  page,
  baseUrl,
  deviceId,
  gatewayToken,
  otherDeviceId = "",
  fixture,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  const { root, js, entry, entrySha256, src, extra, sha256, helperPath } = fixture;
  const {
    getState,
    mcpPost,
    initSession,
    waitForApprovalStatus,
    waitForGrantRemaining,
    waitForNoGrant,
    rejectPending,
  } = createTaskGrantHarness({ page, baseUrl, deviceId, gatewayToken, timeoutMs });

  const session = await initSession(true);
  const peer = await initSession(true);
  assert.ok(session && peer && session !== peer, "Independent task sessions must receive distinct IDs");

  const forbiddenSecrets = [
    session,
    peer,
    gatewayToken,
    sha256,
    entrySha256,
    helperPath,
    root,
    "sub(-1)",
    "v+one",
    "taskGrantKey",
    "taskGrantContext",
    "__taskGrantContext",
  ];
  const assertNoLeak = (val, label, extraExclude = []) => {
    const serialized = JSON.stringify(val);
    const skip = new Set(extraExclude);
    for (const s of forbiddenSecrets) {
      if (!s || skip.has(s)) continue;
      const escaped = JSON.stringify(s).slice(1, -1);
      assert.ok(!serialized.includes(escaped), `Sensitive data leaked in ${label}`);
    }
  };

  const call = async (name, args, id = session) =>
    (await mcpPost("tools/call", { name, arguments: args }, id ? { "Mcp-Session-Id": id } : {})).value;

  const parseOkJson = (out, label) => {
    assert.equal(out.isError, false, `${label} returned unexpected tool error`);
    const text = out.content?.[0]?.text || "";
    assertNoLeak(text, `${label} response`);
    return JSON.parse(text);
  };

  // Ensure device B is active and the local project_test tool is synced.
  await waitUntil(async () => {
    const devMatch = await page.evaluate((id) => document.getElementById("devId")?.textContent === id, deviceId);
    if (!devMatch) return { done: false, note: "device_mismatch" };
    const st = await getState();
    const ready = (st?.externalToolsState || []).some((t) => String(t.name || "").startsWith("verify__run_"));
    return { done: ready, note: ready ? "synced" : "waiting_project_test" };
  }, "device B verify__run_ tool sync", timeoutMs);

  const tools = parseOkJson(await call("hub_search", { query: "verify", server_id: "unit" }), "hub_search").tools;
  const runTools = tools.filter((t) => /^verify__run_[a-f0-9]{24}$/.test(String(t?.name || "")));
  assert.equal(runTools.length, 1, "Expected exactly one local project_test run_ tool");
  const tool = runTools[0].name;
  if (fixture.allowTaskEdits) {
    const expectedTaskTool = `verify__task_${tool.slice("verify__run_".length)}`;
    assert.equal(tools.length, 2, "Expected run_ and task_ tools when allowTaskEdits is enabled");
    assert.ok(
      tools.some((t) => t?.name === expectedTaskTool),
      "Expected sibling project_test task_ tool matching run_ hash suffix"
    );
  } else {
    assert.equal(tools.length, 1, "Expected exactly one local project_test tool");
  }

  const runUnit = (id = session, args = {}) => call("hub_call", { tool, arguments: args }, id);

  const openPending = async (id = session) => {
    const val = parseOkJson(await runUnit(id), "project_test pending");
    assertNoLeak(val, "approval payload");
    assert.equal(val.status, "APPROVAL_REQUIRED");
    assert.equal(val.mandatory_approval, true);
    assert.equal(val.risk_level, "high");
    const approvalId = val.approval_id;
    assert.ok(approvalId, "APPROVAL_REQUIRED must include approval_id");
    const card = page.locator("#approvalList .ap-card", { hasText: approvalId });
    await card.waitFor({ state: "visible", timeout: timeoutMs });
    const text = await card.innerText();
    assertNoLeak(text, "approval card");
    for (const relPath of [src, entry, extra]) {
      assert.ok(text.includes(relPath), `Missing scoped path '${relPath}' in approval card`);
    }
    assert.match(text, /非只读/);
    return { approvalId, card };
  };

  const approveWithGrant = async ({ waitIdleBeforeClick = false } = {}) => {
    const { approvalId, card } = await openPending(session);
    if (waitIdleBeforeClick) {
      const beforeApproval = (await getState()).approvals.find((a) => a.id === approvalId);
      assert.equal(beforeApproval?.status, "pending", "Approval must be pending before DO idle boundary");
      const beforeTag = beforeApproval?.external_summary?.taskGrantTag || "";
      const beforeScope = beforeApproval?.external_summary?.projectScope || "";
      assert.ok(beforeTag, "Pending project_test approval must carry taskGrantTag before DO idle boundary");

      await idleBoundary();

      const afterApproval = (await getState()).approvals.find((a) => a.id === approvalId);
      assert.equal(afterApproval?.status, "pending", "Approval status must stay pending after DO idle boundary");
      assert.equal(
        afterApproval?.external_summary?.taskGrantTag || "",
        beforeTag,
        "Pending taskGrantTag must stay unchanged after DO idle boundary"
      );
      assert.equal(
        afterApproval?.external_summary?.projectScope || "",
        beforeScope,
        "Pending projectScope must stay unchanged after DO idle boundary"
      );
      await card.waitFor({ state: "visible", timeout: timeoutMs });
      assertNoLeak(await card.innerText(), "approval card after DO idle boundary");
    }
    const checkbox = card.locator("input[data-tg-optin]");
    const submitBtn = card.locator('button[data-dec="approve-task-grant"]');
    assert.equal(await checkbox.isChecked(), false, "Task grant checkbox must default unchecked");
    assert.equal(await submitBtn.isDisabled(), true, "Task grant submit must stay disabled when unchecked");

    await checkbox.check();
    await page.waitForFunction(
      (apId) => {
        const btn = document
          .getElementById("approvalList")
          ?.querySelector(`button[data-ap-id="${apId}"][data-dec="approve-task-grant"]`);
        return Boolean(btn && !btn.disabled);
      },
      approvalId,
      { timeout: timeoutMs }
    );
    await submitBtn.click();
    await card.waitFor({ state: "detached", timeout: timeoutMs });
    await waitForApprovalStatus(approvalId, "executed");
    await waitForGrantRemaining(3, approvalId);

    let finalResult = null;
    await waitUntil(async () => {
      const r = parseOkJson(await runUnit(session, { approval_id: approvalId }), "project_test approval_id poll");
      if (r.status === "APPROVAL_IN_PROGRESS") {
        return { done: false, note: "in_progress" };
      }
      finalResult = r;
      return { done: true, note: String(r.status || "done") };
    }, "project_test final approval result", timeoutMs);
    return finalResult;
  };

  // 1) Ordinary host without exclusive session gets no grant opt-in; extra args are rejected.
  const once = await openPending(null);
  assert.equal(await once.card.locator("input[data-tg-optin]").count(), 0);
  assert.equal(await once.card.locator('button[data-dec="approve-task-grant"]').count(), 0);
  await rejectPending(once);

  const extraArgRes = await runUnit(session, { command: "echo should-not-run" });
  assert.equal(extraArgRes.isError, true, "Non-empty project_test arguments must be rejected");
  assertNoLeak(extraArgRes, "extra arg rejection");

  const expectedFail = { status: "failed", passed: 0, failed: 2 };
  const expectedPass = { status: "passed", passed: 2, failed: 0 };

  // 2) Wait past DO 10s idle boundary before clicking the first grant card; initial run reports 2 failures yet keeps grant alive.
  assert.deepEqual(await approveWithGrant({ waitIdleBeforeClick: true }), expectedFail);

  // 3) Cross-session isolation: peer session cannot consume session's grant.
  await rejectPending(await openPending(peer));
  assert.equal((await getState()).taskGrant?.remaining, 3, "Cross-session rejection must not consume repeat budget");

  // 4) Edit scoped implementation file, wait past DO 10s idle boundary, verify grant survived intact, then run 3 passing retests.
  const editOut = await call("edit_file", { path: `units/${src}`, target: "v+one", replacement: "v-one" });
  assert.equal(editOut.isError, false, "Scoped edit_file failed unexpectedly");
  assert.ok((await fs.readFile(path.join(root, src), "utf8")).includes("v-one"));
  const grantBeforeIdle = (await getState()).taskGrant;
  assert.ok(grantBeforeIdle?.id, "Active taskGrant must exist before post-edit DO idle boundary");
  assert.equal(grantBeforeIdle.remaining, 3, "Active taskGrant remaining must be 3 before post-edit DO idle boundary");

  await idleBoundary();

  const grantAfterIdle = (await getState()).taskGrant;
  assert.ok(grantAfterIdle, "Active taskGrant must survive post-edit DO idle boundary");
  assert.equal(grantAfterIdle.id, grantBeforeIdle.id, "Active taskGrant id must stay unchanged after DO idle boundary");
  assert.equal(grantAfterIdle.tag, grantBeforeIdle.tag, "Active taskGrant tag must stay unchanged after DO idle boundary");
  assert.equal(grantAfterIdle.tool, grantBeforeIdle.tool, "Active taskGrant tool must stay unchanged after DO idle boundary");
  assert.equal(grantAfterIdle.remaining, 3, "Active taskGrant remaining must stay 3 after DO idle boundary");
  assert.equal(grantAfterIdle.expiresAt, grantBeforeIdle.expiresAt, "Active taskGrant expiresAt must stay unchanged after DO idle boundary");

  for (const rem of [2, 1, 0]) {
    assert.deepEqual(parseOkJson(await runUnit(), `project_test retest rem=${rem}`), expectedPass);
    if (rem > 0) await waitForGrantRemaining(rem);
    else await waitForNoGrant();
  }
  await rejectPending(await openPending(session));

  // 5) Explicit revoke from Web Console stops further reuse immediately.
  assert.deepEqual(await approveWithGrant(), expectedPass);
  const revokeBtn = page.locator("#btnRevokeTaskGrant");
  await revokeBtn.waitFor({ state: "visible", timeout: timeoutMs });
  await revokeBtn.click();
  await waitForNoGrant();
  await rejectPending(await openPending(session));

  // 6) Modifying the pinned entry test file fails closed and revokes grant immediately.
  assert.deepEqual(await approveWithGrant(), expectedPass);
  await fs.appendFile(path.join(root, entry), "\n// altered\n", "utf8");
  const refused = await runUnit();
  assert.equal(refused.isError, true, "Modified pinned entry test must fail closed");
  assertNoLeak(refused, "entry mismatch rejection");
  await waitForNoGrant();

  await fs.writeFile(path.join(root, entry), js, "utf8");
  await rejectPending(await openPending(session));

  // 7) Final privacy and cross-device isolation assertions.
  const finalState = await getState();
  assert.equal(finalState.taskGrant ?? null, null);
  const finalBodyText = await page.locator("body").innerText();
  const expectedDiffPath = path.join(root, src);
  assertNoLeak([finalState.approvals, finalState.commands], "final state");
  assertNoLeak(finalBodyText, "final UI body", [root]);
  const rootLeafMatches = await page.evaluate((needle) => {
    const out = [];
    for (const el of document.querySelectorAll("body *")) {
      const own = el.innerText || "";
      if (!own.includes(needle)) continue;
      const childHas = Array.from(el.children).some((c) => (c.innerText || "").includes(needle));
      if (!childHas) {
        out.push({
          inDiffList: Boolean(el.closest("#diffList")),
          text: own.trim(),
        });
      }
    }
    return out;
  }, root);
  for (const m of rootLeafMatches) {
    assert.ok(
      m.inDiffList && m.text === expectedDiffPath,
      `Unexpected root path rendered outside allowed #diffList edit_file header (inDiffList=${m.inDiffList})`
    );
  }
  if (otherDeviceId) {
    const otherState = await getState(`${baseUrl}/api/admin/devices/${encodeURIComponent(otherDeviceId)}`);
    assert.equal(otherState.mode, "readonly", "Check 8 on device B must leave device A in readonly mode");
    assert.equal(otherState.taskGrant ?? null, null, "Device A must not gain any task grant");
  }
}
