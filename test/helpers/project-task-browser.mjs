// Real-Chromium Check 9 helper for bounded project task edits (task_<24hex>).
// Reuses Check 8's synthetic fixture (with allowTaskEdits: true) and createTaskGrantHarness/waitUntil
// from task-grant-browser.mjs with zero fixed polling sleeps and zero async waitForFunction callbacks.

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { createTaskGrantHarness, waitUntil } from "./task-grant-browser.mjs";

const DEFAULT_TIMEOUT_MS = 10_000;
const PATCH_MARKERS = [
  "PT_SINGLE_MARK",
  "PT_FAIL_MARK",
  "PT_CROSS_MARK",
  "PT_PASS_MARK",
  "PT_REVOKE_MARK",
  "PT_NARROW_MARK",
];

function extractSha16FromReadResult(out, label) {
  assert.equal(out?.isError, false, `${label} returned unexpected tool error`);
  const texts = (out.content || []).map((c) => String(c?.text || ""));
  const body = texts[0] || "";
  const meta = texts.slice(1).join("\n");
  const match = /\[file_meta\]\s+sha256:([0-9a-f]{16})\b/.exec(meta);
  assert.ok(match, `${label} missing 16-hex [file_meta] sha256`);
  return { body, sha16: match[1] };
}

export async function runProjectTaskBrowserCheck({
  page,
  baseUrl,
  deviceId,
  gatewayToken,
  otherDeviceId = "",
  fixture,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  assert.equal(fixture?.allowTaskEdits, true, "Check 9 requires fixture configured with allowTaskEdits: true");
  const { root, entry, entrySha256, src, extra, sha256, helperPath } = fixture;
  const srcDiskPath = path.join(root, src);
  const originalSrcDisk = await fs.readFile(srcDiskPath, "utf8");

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
    "taskGrantKey",
    "taskGrantContext",
    "__taskGrantContext",
    "preflightEdits",
    "windowsSyntaxCheck",
  ];
  const assertNoSecretLeak = (val, label, extraExclude = []) => {
    const serialized = JSON.stringify(val);
    const skip = new Set(extraExclude);
    for (const s of forbiddenSecrets) {
      if (!s || skip.has(s)) continue;
      const escaped = JSON.stringify(s).slice(1, -1);
      assert.ok(!serialized.includes(escaped), `Sensitive data leaked in ${label}`);
    }
  };
  const assertNoPatchLeak = (val, label, extraTokens = []) => {
    const serialized = JSON.stringify(val);
    for (const tok of [...PATCH_MARKERS, "v+one", ...extraTokens]) {
      if (!tok) continue;
      const escaped = JSON.stringify(tok).slice(1, -1);
      assert.ok(!serialized.includes(escaped), `Patch text leaked in ${label}`);
    }
  };

  const call = async (name, args, id = session) =>
    (await mcpPost("tools/call", { name, arguments: args }, id ? { "Mcp-Session-Id": id } : {})).value;

  const parseOkJson = (out, label, { checkPatch = false } = {}) => {
    assert.equal(out?.isError, false, `${label} returned unexpected tool error`);
    const text = out.content?.[0]?.text || "";
    assertNoSecretLeak(text, `${label} response`);
    if (checkPatch) assertNoPatchLeak(text, `${label} response`, ["v-one"]);
    return JSON.parse(text);
  };

  const listSubCheckpoints = async () => {
    const out = await call("checkpoints", { action: "list", path_filter: "sub.mjs", limit: 50 });
    assert.equal(out?.isError, false, "checkpoints list returned unexpected error");
    const text = String(out.content?.[0]?.text || "").trim();
    if (!text || text === "(no checkpoints)") return [];
    const parsed = JSON.parse(text);
    assert.ok(Array.isArray(parsed), "checkpoints list must return an array");
    return parsed;
  };

  const waitBtnDisabled = async (apId, dec, expectedDisabled) => {
    await page.waitForFunction(
      ({ id, d, dis }) => {
        const btn = document
          .getElementById("approvalList")
          ?.querySelector(`button[data-ap-id="${id}"][data-dec="${d}"]`);
        return Boolean(btn && btn.disabled === dis);
      },
      { id: apId, d: dec, dis: expectedDisabled },
      { timeout: timeoutMs }
    );
  };

  const prevViewport = page.viewportSize() || { width: 1280, height: 720 };
  const settledTaskApprovalIds = [];

  try {
    // Ensure device B is active and verify__task_<24hex> is synced.
    await waitUntil(async () => {
      const devMatch = await page.evaluate((id) => document.getElementById("devId")?.textContent === id, deviceId);
      if (!devMatch) return { done: false, note: "device_mismatch" };
      const st = await getState();
      const ready = (st?.externalToolsState || []).some((t) => String(t.name || "").startsWith("verify__task_"));
      return { done: ready, note: ready ? "synced" : "waiting_project_task" };
    }, "device B verify__task_ tool sync", timeoutMs);

    const stInitial = await getState();
    assertNoSecretLeak(stInitial.externalServersState, "externalServersState");

    const tools = parseOkJson(await call("hub_search", { query: "verify", server_id: "unit" }), "hub_search").tools;
    const runTools = tools.filter((t) => /^verify__run_[a-f0-9]{24}$/.test(String(t?.name || "")));
    const taskTools = tools.filter((t) => /^verify__task_[a-f0-9]{24}$/.test(String(t?.name || "")));
    assert.equal(runTools.length, 1, "Expected exactly one verify__run_ tool");
    assert.equal(taskTools.length, 1, "Expected exactly one verify__task_ tool");
    const taskTool = taskTools[0].name;
    assert.equal(
      taskTool,
      `verify__task_${runTools[0].name.slice("verify__run_".length)}`,
      "verify__task_ suffix must match verify__run_"
    );

    const readBase = extractSha16FromReadResult(await call("read_file", { path: `units/${src}` }), "read_file units/src/sub.mjs");
    assert.ok(readBase.body.includes("v-one"), "Expected Check 8 to leave src/sub.mjs containing v-one");
    const baseSha16 = readBase.sha16;

    const makePatchArgs = (sha16, target, replacement) => ({
      files: [{ path: src, expected_sha256: sha16, target, replacement }],
    });
    const runTask = (args, id = session) => call("hub_call", { tool: taskTool, arguments: args }, id);

    const openPending = async (args, id = session) => {
      const val = parseOkJson(await runTask(args, id), "project_task pending", { checkPatch: true });
      assert.equal(val.status, "APPROVAL_REQUIRED");
      assert.equal(val.mandatory_approval, true);
      assert.equal(val.risk_level, "high");
      const approvalId = val.approval_id;
      assert.ok(approvalId, "APPROVAL_REQUIRED must include approval_id");
      const card = page.locator("#approvalList .ap-card", { hasText: approvalId });
      await card.waitFor({ state: "visible", timeout: timeoutMs });

      const text = await card.innerText();
      assertNoSecretLeak(text, "project_task approval card");
      for (const relPath of [entry, src, extra]) {
        assert.ok(text.includes(relPath), `Missing scoped path '${relPath}' in project_task approval card`);
      }
      assert.match(text, /非只读/);

      const fileSpec = args.files[0];
      assert.equal(await card.locator(".ap-pt-target").textContent(), fileSpec.target, "Full target must be displayed");
      assert.equal(
        await card.locator(".ap-pt-replacement").textContent(),
        fileSpec.replacement,
        "Full replacement must be displayed"
      );
      assert.ok(
        String(await card.locator(".ap-pt-sha").textContent()).includes(fileSpec.expected_sha256),
        "expected_sha256 must be displayed"
      );
      return { approvalId, card };
    };

    const rejectCard = async (entryObj) => {
      settledTaskApprovalIds.push(entryObj.approvalId);
      await rejectPending(entryObj);
    };

    // 1) Ordinary host without exclusive session: single-approval only, consent unchecked disables approve.
    const once = await openPending(makePatchArgs(baseSha16, "v-one", "v-one /* PT_SINGLE_MARK */"), null);
    assert.equal(await once.card.locator("input[data-tg-optin]").count(), 0);
    assert.equal(await once.card.locator('button[data-dec="approve-task-grant"]').count(), 0);
    const onceConsent = once.card.locator(`input[data-pt-consent="${once.approvalId}"]`);
    const onceApprove = once.card.locator('button[data-dec="approve"]');
    assert.equal(await onceConsent.isChecked(), false, "projectTaskConsent must default unchecked");
    assert.equal(await onceApprove.isDisabled(), true, "Single approve must stay disabled when consent is unchecked");
    await onceConsent.check();
    await waitBtnDisabled(once.approvalId, "approve", false);
    await onceConsent.uncheck();
    await waitBtnDisabled(once.approvalId, "approve", true);
    await onceConsent.check();
    await onceApprove.click();
    settledTaskApprovalIds.push(once.approvalId);
    await waitForApprovalStatus(once.approvalId, "executed");
    await waitForNoGrant();
    const onceResult = parseOkJson(await runTask({ approval_id: once.approvalId }, null), "single receipt", { checkPatch: true });
    assert.deepEqual(onceResult, { status: "passed", passed: 2, failed: 0 });
    assert.equal(await fs.readFile(srcDiskPath, "utf8"), originalSrcDisk.replace("v-one", "v-one /* PT_SINGLE_MARK */"));
    // Subsequent trials start with the same fixture and file hash as Check 8.
    await fs.writeFile(srcDiskPath, originalSrcDisk, "utf8");
    await rejectCard(await openPending(makePatchArgs(baseSha16, "v-one", "v-one /* PT_SINGLE_MARK */"), null));

    // 2) Exclusive session: independent consent + grant opt-in guards; failing patch performs zero disk writes yet keeps 1+3 grant alive.
    const failArgs = makePatchArgs(baseSha16, "v-one", "v+one /* PT_FAIL_MARK */");
    const cpBeforeFail = new Set((await listSubCheckpoints()).map((c) => c.id));
    const failEntry = await openPending(failArgs, session);
    settledTaskApprovalIds.push(failEntry.approvalId);
    const consentChk = failEntry.card.locator(`input[data-pt-consent="${failEntry.approvalId}"]`);
    const grantChk = failEntry.card.locator(`input[data-tg-optin="${failEntry.approvalId}"]`);
    const singleBtn = failEntry.card.locator('button[data-dec="approve"]');
    const grantBtn = failEntry.card.locator('button[data-dec="approve-task-grant"]');

    assert.equal(await consentChk.isChecked(), false, "projectTaskConsent must default unchecked");
    assert.equal(await grantChk.isChecked(), false, "Task grant opt-in must default unchecked");
    assert.equal(await singleBtn.isDisabled(), true, "Single approve must be disabled initially");
    assert.equal(await grantBtn.isDisabled(), true, "Grant approve must be disabled initially");

    await grantChk.check();
    await waitBtnDisabled(failEntry.approvalId, "approve", true);
    await waitBtnDisabled(failEntry.approvalId, "approve-task-grant", true);

    await grantChk.uncheck();
    await consentChk.check();
    await waitBtnDisabled(failEntry.approvalId, "approve", false);
    await waitBtnDisabled(failEntry.approvalId, "approve-task-grant", true);

    await grantChk.check();
    await waitBtnDisabled(failEntry.approvalId, "approve-task-grant", false);
    await grantBtn.click();
    await failEntry.card.waitFor({ state: "detached", timeout: timeoutMs });
    await waitForApprovalStatus(failEntry.approvalId, "executed");
    await waitForGrantRemaining(3, failEntry.approvalId);

    const activeAfterFail = (await getState()).taskGrant;
    assert.equal(activeAfterFail?.kind, "project_test", "Active grant must have kind=project_test");
    assert.equal(activeAfterFail?.projectTaskEdits, true, "Active grant must advertise projectTaskEdits=true");
    const grantId = activeAfterFail.id;

    let failResult = null;
    await waitUntil(async () => {
      const r = parseOkJson(
        await runTask({ approval_id: failEntry.approvalId }, session),
        "project_task approval_id poll",
        { checkPatch: true }
      );
      if (r.status === "APPROVAL_IN_PROGRESS") return { done: false, note: "in_progress" };
      failResult = r;
      return { done: true, note: String(r.status || "done") };
    }, "project_task failing patch result", timeoutMs);
    assert.deepEqual(failResult, { status: "failed", passed: 0, failed: 2 });
    assert.equal(await fs.readFile(srcDiskPath, "utf8"), originalSrcDisk, "Failing patch must perform zero disk writes");
    const cpAfterFail = await listSubCheckpoints();
    assert.equal(
      cpAfterFail.filter((c) => !cpBeforeFail.has(c.id)).length,
      0,
      "Failing patch must not create a new checkpoint"
    );

    // 3) Cross-session block: peer session cannot reuse session's grant.
    const crossEntry = await openPending(makePatchArgs(baseSha16, "v-one", "v+one /* PT_CROSS_MARK */"), peer);
    await rejectCard(crossEntry);
    const grantAfterCross = (await getState()).taskGrant;
    assert.equal(grantAfterCross?.id, grantId, "Cross-session attempt must not replace active grant");
    assert.equal(grantAfterCross?.remaining, 3, "Cross-session attempt must not consume repeat budget");

    // 4) Modified-patch retest within pinned scope succeeds with real disk write & new checkpoint.
    const passArgs = makePatchArgs(baseSha16, "v-one", "v-one /* PT_PASS_MARK */");
    const passResult = parseOkJson(await runTask(passArgs, session), "project_task modified retest", { checkPatch: true });
    assert.deepEqual(passResult, { status: "passed", passed: 2, failed: 0 });
    await waitForGrantRemaining(2, grantId);

    const diskAfterPass = await fs.readFile(srcDiskPath, "utf8");
    assert.ok(diskAfterPass.includes("PT_PASS_MARK"), "Passing patch must update src/sub.mjs on disk");
    const cpAfterPass = await listSubCheckpoints();
    const newCheckpoints = cpAfterPass.filter((c) => !cpBeforeFail.has(c.id));
    assert.ok(newCheckpoints.length >= 1, "Passing patch must record a new checkpoint for src/sub.mjs");
    assert.ok(
      newCheckpoints.some((c) => String(c.filePath || "").toLowerCase().endsWith("sub.mjs")),
      "Recorded checkpoint must target sub.mjs"
    );

    // 5) Explicit revoke from Web Console stops further reuse immediately.
    const revokeBtn = page.locator("#btnRevokeTaskGrant");
    await revokeBtn.waitFor({ state: "visible", timeout: timeoutMs });
    await revokeBtn.click();
    await waitForNoGrant();

    const postPassRead = extractSha16FromReadResult(
      await call("read_file", { path: `units/${src}` }),
      "read_file post-pass"
    );
    const afterRevokeEntry = await openPending(
      makePatchArgs(postPassRead.sha16, "v-one /* PT_PASS_MARK */", "v-one /* PT_REVOKE_MARK */"),
      session
    );
    await rejectCard(afterRevokeEntry);

    // 6) Narrow-viewport check (390x844) with a pending project_task approval card + metrics strip visible.
    await page.setViewportSize({ width: 390, height: 844 });
    const narrowEntry = await openPending(
      makePatchArgs(postPassRead.sha16, "v-one /* PT_PASS_MARK */", "v-one /* PT_NARROW_MARK */"),
      session
    );
    const overflow = await page.evaluate(
      () =>
        new Promise((resolve) =>
          requestAnimationFrame(() =>
            resolve({
              scrollWidth: document.documentElement.scrollWidth,
              clientWidth: document.documentElement.clientWidth,
            })
          )
        )
    );
    assert.ok(
      overflow.scrollWidth <= overflow.clientWidth + 2,
      `Narrow viewport horizontal overflow: scrollWidth=${overflow.scrollWidth} > clientWidth=${overflow.clientWidth}`
    );
    await rejectCard(narrowEntry);
    await page.setViewportSize(prevViewport);

    // 7) S9 automation metrics refresh check (metrics are delivered in snapshots, so trigger #btnRefresh).
    await page.locator("#btnRefresh").click();
    await waitUntil(async () => {
      const devMatch = await page.evaluate((id) => document.getElementById("devId")?.textContent === id, deviceId);
      if (!devMatch) return { done: false, note: "device_mismatch" };
      const badgeText = String((await page.locator("#metricsStatusBadge").textContent()) || "").trim();
      const st = await getState();
      const dec = st?.automationMetrics?.approvalDecisions;
      const domApproved = String((await page.locator("#metricsHumanApproved").textContent()) || "").trim();
      const done = Boolean(
        (badgeText === "空样本" || badgeText === "已同步") &&
          dec &&
          dec.approved >= 1 &&
          dec.approvedWithTaskGrant >= 1 &&
          dec.rejected >= 1 &&
          domApproved === String(dec.approved)
      );
      return { done, note: `badge=${badgeText},dom=${domApproved},approved=${Number(dec?.approved ?? -1)}` };
    }, "S9 automation metrics refresh", timeoutMs);

    const finalState = await getState();
    assert.equal(finalState.taskGrant ?? null, null);
    const metrics = finalState.automationMetrics;
    const sd = metrics.sessionDiscovery;
    assert.ok(sd && sd.validated >= 1, "Expected a validated session on the Check 9 hub_search");
    const note = page.locator("#metricsMetaNote");
    await note.waitFor({ state: "visible", timeout: timeoutMs });
    const counts = (await note.textContent()).match(/签发 (\d+) \/ 携带会话头 (\d+) \/ 确认有效 (\d+) \/ 首次检索 (\d+)/);
    assert.ok(counts, "Console must display the four discovery counters");
    assert.deepEqual(counts.slice(1).map(Number), [sd.issued, sd.header, sd.validated, sd.firstUse]);
    assert.equal(
      String((await page.locator("#metricsHumanApproved").textContent()) || "").trim(),
      String(metrics.approvalDecisions.approved),
      "DOM #metricsHumanApproved must match snapshot approvalDecisions.approved"
    );
    assert.match(String(await page.locator("#metricsRequestsNote").textContent()), /授权复用\s*\d+/);
    assert.match(String(await page.locator("#metricsHumanDecisionsNote").textContent()), /含临时授权:\s*\d+/);

    // 8) Privacy, history non-leakage, and cross-device isolation.
    const historyText = String((await page.locator("#approvalHistoryList").textContent()) || "");
    const finalBodyText = await page.locator("body").innerText();
    const settledTaskRows = (finalState.approvals || []).filter((a) => settledTaskApprovalIds.includes(a.id));
    assert.equal(settledTaskRows.length, settledTaskApprovalIds.length, "Expected all settled task approvals recorded");
    for (const row of settledTaskRows) {
      assert.equal(
        row?.external_summary?.projectTaskPlan,
        undefined,
        "Settled approval rows must not retain raw projectTaskPlan patch text"
      );
    }
    assertNoSecretLeak(
      [finalState.approvals, finalState.commands, finalState.externalServersState, historyText],
      "final Check 9 state/history"
    );
    assertNoSecretLeak(finalBodyText, "final Check 9 UI body", [root]);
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
        m.inDiffList && m.text === srcDiskPath,
        `Unexpected root path rendered outside allowed #diffList edit_file header (inDiffList=${m.inDiffList})`
      );
    }
    assertNoPatchLeak(
      [finalState.approvals, finalState.commands, historyText, finalBodyText],
      "final Check 9 history/UI/commands"
    );
    assertNoPatchLeak([settledTaskRows, historyText], "settled task approvals/history", ["v-one"]);

    if (otherDeviceId) {
      const otherState = await getState(`${baseUrl}/api/admin/devices/${encodeURIComponent(otherDeviceId)}`);
      assert.equal(otherState.mode, "readonly", "Check 9 on device B must leave device A in readonly mode");
      assert.equal(otherState.taskGrant ?? null, null, "Device A must not gain any task grant");
    }
  } finally {
    await page.setViewportSize(prevViewport).catch(() => {});
    await fs.writeFile(srcDiskPath, originalSrcDisk, "utf8").catch(() => {});
  }
}
