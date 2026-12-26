// Loopback-only synthetic HTTP MCP backend and real-Chromium Check 7 helper for task-scoped grants.
// Reuses the caller's existing Playwright page and online device without launching extra clients or browsers.

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";

const DEFAULT_TIMEOUT_MS = 10_000;
const POLL_INTERVAL_MS = 100;
const GRANT_TOOL_NAMES = ["observe", "other", "mandatory"];
const MAX_GRANT_TTL_MS = 300_000;

export async function waitUntil(predicate, label, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const deadline = performance.now() + timeoutMs;
  let lastNote = "";
  while (true) {
    let done = false;
    try {
      const res = await predicate();
      if (res && typeof res === "object" && "done" in res) {
        done = Boolean(res.done);
        if (res.note !== undefined) lastNote = String(res.note);
      } else {
        done = Boolean(res);
      }
    } catch {
      lastNote = "poll_error";
    }
    if (done) return;
    if (performance.now() >= deadline) {
      throw new Error(`Timed out waiting for ${label}${lastNote ? ` (last=${lastNote})` : ""}`);
    }
    const sleepMs = Math.min(POLL_INTERVAL_MS, Math.max(10, Math.ceil(deadline - performance.now())));
    await new Promise((resolve) => setTimeout(resolve, sleepMs));
  }
}

export function createTaskGrantHarness({
  page,
  baseUrl,
  deviceId,
  gatewayToken,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  const adminUrl = `${baseUrl}/api/admin/devices/${encodeURIComponent(deviceId)}`;
  const mcpUrl = `${baseUrl}/mcp/${encodeURIComponent(deviceId)}`;
  let rpcId = 1;

  const getState = async (targetAdminUrl = adminUrl) => {
    const r = await page.request.get(targetAdminUrl);
    assert.equal(r.status(), 200, "Expected HTTP 200 from admin device state endpoint");
    return (await r.json()).state;
  };

  const mcpPost = async (method, params, extraHeaders = {}) => {
    const r = await fetch(mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${gatewayToken}`,
        ...extraHeaders,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: rpcId++, method, params }),
    });
    assert.equal(r.status, 200, `Unexpected HTTP ${r.status} for ${method}`);
    const body = await r.json();
    assert.ok(!body.error, `${method} RPC error (code=${String(body.error?.code ?? "unknown")})`);
    return { value: body.result, sid: r.headers.get("mcp-session-id") };
  };

  const initSession = async (exclusive = true) => {
    const res = await mcpPost(
      "initialize",
      {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "isolated-browser-check", version: "1.0.0" },
      },
      exclusive ? { "X-MCP-Task": "new" } : {}
    );
    return res.sid;
  };

  const waitForApprovalStatus = async (apId, expectedStatus) => {
    await waitUntil(async () => {
      const st = await getState();
      const row = (st?.approvals || []).find((a) => a.id === apId);
      const status = typeof row?.status === "string" ? row.status : "missing";
      return { done: status === expectedStatus, note: status };
    }, `approval status=${expectedStatus}`, timeoutMs);
  };

  const waitForGrantRemaining = async (expectedRemaining, expectedId = "") => {
    await waitUntil(async () => {
      const st = await getState();
      const tg = st?.taskGrant;
      const done = Boolean(tg && tg.remaining === expectedRemaining && (!expectedId || tg.id === expectedId));
      const note = !tg ? "none" : `rem=${Number(tg.remaining ?? -1)},id_match=${!expectedId || tg.id === expectedId}`;
      return { done, note };
    }, `taskGrant remaining=${expectedRemaining}`, timeoutMs);
  };

  const waitForNoGrant = async () => {
    await waitUntil(async () => {
      const st = await getState();
      const barHidden = await page.evaluate(() => {
        const bar = document.getElementById("taskGrantBar");
        return !bar || bar.classList.contains("hidden");
      });
      if (st?.taskGrant) return { done: false, note: `grant_rem=${Number(st.taskGrant.remaining ?? -1)}` };
      if (!barHidden) return { done: false, note: "bar_visible" };
      return { done: true, note: "cleared" };
    }, "taskGrant cleared", timeoutMs);
  };

  const rejectPending = async (entry) => {
    await entry.card.locator("button[data-dec='reject']").click();
    await entry.card.waitFor({ state: "detached", timeout: timeoutMs });
    await waitForApprovalStatus(entry.approvalId, "rejected");
  };

  return {
    adminUrl,
    mcpUrl,
    getState,
    mcpPost,
    initSession,
    waitForApprovalStatus,
    waitForGrantRemaining,
    waitForNoGrant,
    rejectPending,
  };
}

export async function startSyntheticTaskGrantServer(stateDir, { fileName = "task-grant-servers.json" } = {}) {
  const calls = [];
  const server = http.createServer(async (req, res) => {
    if (req.method === "DELETE") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method !== "POST") {
      res.writeHead(405);
      res.end();
      return;
    }
    const parts = [];
    for await (const chunk of req) parts.push(chunk);
    let msg;
    try {
      msg = JSON.parse(Buffer.concat(parts).toString("utf8"));
    } catch {
      res.writeHead(400);
      res.end();
      return;
    }
    const emit = (result) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
    };
    if (msg.method === "notifications/initialized") {
      res.writeHead(202);
      res.end();
      return;
    }
    if (msg.method === "initialize") {
      emit({
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "instrument", version: "1.0.0" },
      });
      return;
    }
    if (msg.method === "tools/list") {
      emit({
        tools: GRANT_TOOL_NAMES.map((name) => ({
          name,
          description: "Return a synthetic loopback counter",
          annotations: { readOnlyHint: true },
          inputSchema: {
            type: "object",
            properties: { key: { type: "string" } },
            required: ["key"],
          },
        })),
      });
      return;
    }
    if (msg.method === "tools/call") {
      calls.push({ headers: { ...req.headers }, params: msg.params });
      emit({ content: [{ type: "text", text: `observed_${calls.length}` }] });
      return;
    }
    res.writeHead(400);
    res.end();
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const addr = server.address();
  const port = addr && typeof addr === "object" ? addr.port : 0;
  const serversFile = path.join(stateDir, fileName);

  try {
    await fs.writeFile(
      serversFile,
      JSON.stringify(
        {
          servers: {
            instrument: {
              enabled: true,
              transport: "http",
              url: `http://127.0.0.1:${port}/mcp`,
              toolPrefix: "meter__",
              approvalPolicy: "auto",
              taskGrantTools: ["observe", "mandatory"],
              approvalTools: ["mandatory"],
            },
          },
        },
        null,
        2
      ) + "\n",
      { encoding: "utf8", flag: "wx" }
    );
  } catch (err) {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    throw err;
  }

  return {
    port,
    serversFile,
    calls,
    async close() {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

export async function runTaskGrantBrowserCheck({
  page,
  baseUrl,
  deviceId,
  gatewayToken,
  otherDeviceId = "",
  calls,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  const {
    mcpUrl,
    getState,
    mcpPost,
    initSession,
    waitForApprovalStatus,
    waitForGrantRemaining,
    waitForNoGrant,
    rejectPending,
  } = createTaskGrantHarness({ page, baseUrl, deviceId, gatewayToken, timeoutMs });

  const runMeter = async (sid, key = "weather", tool = "observe") => {
    const res = await mcpPost(
      "tools/call",
      {
        name: "hub_call",
        arguments: {
          tool: `meter__${tool}`,
          arguments: { key },
          reason: "read synthetic loopback metric",
        },
      },
      sid ? { "Mcp-Session-Id": sid } : {}
    );
    return res.value;
  };

  const openPending = async (sid, key = "weather", tool = "observe") => {
    const before = calls.length;
    const output = await runMeter(sid, key, tool);
    assert.equal(calls.length, before, "Pending approval call must not dispatch to backend");
    assert.equal(output.isError, false, output.content?.[0]?.text || "Unexpected tool error");
    const parsed = JSON.parse(output.content[0].text);
    assert.equal(parsed.status, "APPROVAL_REQUIRED");
    assert.ok(parsed.approval_id, "APPROVAL_REQUIRED must include approval_id");
    const card = page.locator("#approvalList .ap-card", { hasText: parsed.approval_id });
    await card.waitFor({ state: "visible", timeout: timeoutMs });
    const row = (await getState()).approvals.find((a) => a.id === parsed.approval_id);
    return {
      approvalId: parsed.approval_id,
      card,
      tag: row?.external_summary?.taskGrantTag || "",
    };
  };

  const approveOrdinary = async (entry) => {
    const before = calls.length;
    await entry.card.locator("button[data-dec='approve']").click();
    await entry.card.waitFor({ state: "detached", timeout: timeoutMs });
    await waitForApprovalStatus(entry.approvalId, "executed");
    assert.equal(calls.length, before + 1, "Ordinary approval must dispatch exactly once");
  };

  const issuedGrantIds = [];
  const issueGrant = async (sid) => {
    const before = calls.length;
    const entry = await openPending(sid, "weather", "observe");
    assert.ok(entry.tag, "Eligible exclusive task session must show taskGrantTag");
    const checkbox = entry.card.locator("input[data-tg-optin]");
    const grantBtn = entry.card.locator("button[data-dec='approve-task-grant']");
    assert.equal(await checkbox.isChecked(), false, "Task grant checkbox must default to unchecked");
    assert.equal(await grantBtn.isDisabled(), true, "Task grant button must stay disabled when unchecked");

    await checkbox.check();
    await page.waitForFunction(
      (apId) => {
        const btn = document
          .getElementById("approvalList")
          ?.querySelector(`button[data-ap-id="${apId}"][data-dec="approve-task-grant"]`);
        return Boolean(btn && !btn.disabled);
      },
      entry.approvalId,
      { timeout: timeoutMs }
    );
    await grantBtn.click();
    await entry.card.waitFor({ state: "detached", timeout: timeoutMs });
    await waitForGrantRemaining(3, entry.approvalId);
    assert.equal(calls.length, before + 1, "Initial granted approval must dispatch exactly once");

    const grant = (await getState()).taskGrant;
    assert.equal(grant.id, entry.approvalId);
    assert.equal(grant.tag, entry.tag);
    assert.equal(grant.tool, "meter__observe");
    assert.ok(grant.expiresAt > Date.now() && grant.expiresAt <= Date.now() + MAX_GRANT_TTL_MS);
    issuedGrantIds.push(grant.id);

    await page.waitForSelector("#taskGrantBar:not(.hidden)", { timeout: timeoutMs });
    assert.equal(await page.textContent("#taskGrantTag"), entry.tag);
    assert.equal(await page.textContent("#taskGrantTool"), "meter__observe");
    assert.equal(await page.textContent("#taskGrantRemaining"), "3");
    assert.ok(
      !(await page.textContent("#taskGrantBar")).includes(grant.id),
      "Active grant bar must not expose public grant ID"
    );
    return grant;
  };

  const runRepeatedAuto = async (sid, expectedRemainingAfter) => {
    const before = calls.length;
    const res = await runMeter(sid, "weather", "observe");
    assert.equal(res.isError, false, res.content?.[0]?.text || "Unexpected repeat failure");
    assert.equal(calls.length, before + 1, "Repeat call must dispatch exactly once");
    assert.match(res.content[0].text, new RegExp(`observed_${calls.length}\\b`));
    if (expectedRemainingAfter === 0) {
      await waitForNoGrant();
    } else {
      await waitForGrantRemaining(expectedRemainingAfter);
      await page.waitForFunction(
        (rem) => document.getElementById("taskGrantRemaining")?.textContent?.trim() === String(rem),
        expectedRemainingAfter,
        { timeout: timeoutMs }
      );
    }
  };

  // Ensure device B is selected and its synthetic HTTP MCP tools have synced.
  await waitUntil(async () => {
    const devMatch = await page.evaluate((id) => document.getElementById("devId")?.textContent === id, deviceId);
    if (!devMatch) return { done: false, note: "device_mismatch" };
    const st = await getState();
    const ready = (st?.externalToolsState || []).some((t) => t.name === "meter__observe");
    return { done: ready, note: ready ? "synced" : "waiting_tools" };
  }, "device B meter__observe sync", timeoutMs);
  const startCalls = calls.length;

  // 1) Ordinary host without X-MCP-Task: new gets no session ID and no grant controls.
  assert.equal(await initSession(false), null, "Ordinary initialize must not return Mcp-Session-Id");
  const legacyEntry = await openPending(null, "weather", "observe");
  assert.equal(legacyEntry.tag, "", "No-session request must not receive taskGrantTag");
  assert.equal(await legacyEntry.card.locator("input[data-tg-optin]").count(), 0);
  assert.equal(await legacyEntry.card.locator("button[data-dec='approve-task-grant']").count(), 0);
  await rejectPending(legacyEntry);

  // 2) Two distinct exclusive task sessions under the same device token.
  const metricsBefore = (await getState()).automationMetrics;
  const sessA = await initSession(true);
  const sessB = await initSession(true);
  assert.ok(sessA && sessB && sessA !== sessB, "Independent task sessions must receive distinct IDs");

  // Verify admin sessionDiscovery metric deltas: headerless (0), sessA x2 (+2/+2/+1), sessB x1 (+1/+1/+1).
  const sdBefore = metricsBefore?.sessionDiscovery;
  assert.ok(sdBefore, "Expected sessionDiscovery in admin automationMetrics snapshot");
  const discBefore = metricsBefore.requests.discovery;
  const searchOnce = async (sid) => {
    const res = await mcpPost(
      "tools/call",
      { name: "hub_search", arguments: { query: "observe" } },
      sid ? { "Mcp-Session-Id": sid } : {}
    );
    assert.equal(res.value?.isError, false, res.value?.content?.[0]?.text || "Unexpected hub_search error");
  };
  await searchOnce(null);
  await searchOnce(sessA);
  await searchOnce(sessA);
  await searchOnce(sessB);
  const metricsAfter = (await getState()).automationMetrics;
  const sdAfter = metricsAfter?.sessionDiscovery;
  assert.ok(sdAfter, "Expected sessionDiscovery after hub_search calls");
  assert.equal(metricsAfter.windowStartedAt, metricsBefore.windowStartedAt, "Sampling window changed");
  assert.equal(sdAfter.issued - sdBefore.issued, 2, "Expected two newly issued task sessions");
  assert.equal(metricsAfter.requests.discovery - discBefore, 4, "Expected discovery delta=4");
  assert.equal(sdAfter.header - sdBefore.header, 3, "Expected header delta=3 (2x sessA + 1x sessB)");
  assert.equal(sdAfter.validated - sdBefore.validated, 3, "Expected validated delta=3 (2x sessA + 1x sessB)");
  assert.equal(sdAfter.firstUse - sdBefore.firstUse, 2, "Expected firstUse delta=2 (sessA once + sessB once)");
  assert.ok(sdAfter.firstUse <= sdAfter.issued, "Expected firstUse <= issued");
  assert.ok(
    sdAfter.firstUse <= sdAfter.validated &&
      sdAfter.validated <= sdAfter.header &&
      sdAfter.header <= metricsAfter.requests.discovery,
    "Expected sessionDiscovery monotonicity invariant"
  );

  // 3) Mandatory and non-whitelisted read-only tools are never grant-eligible.
  for (const excludedTool of ["mandatory", "other"]) {
    const excluded = await openPending(sessA, "weather", excludedTool);
    assert.equal(excluded.tag, "", `Tool '${excludedTool}' must not receive taskGrantTag`);
    assert.equal(await excluded.card.locator("input[data-tg-optin]").count(), 0);
    assert.equal(await excluded.card.locator("button[data-dec='approve-task-grant']").count(), 0);
    await rejectPending(excluded);
  }

  // 4) Checking opt-in box while clicking ordinary approve stays single-use and creates no grant.
  const ordinaryEntry = await openPending(sessA, "weather", "observe");
  assert.ok(ordinaryEntry.tag, "Eligible session must display taskGrantTag");
  assert.equal(await ordinaryEntry.card.locator("input[data-tg-optin]").isChecked(), false);
  assert.equal(await ordinaryEntry.card.locator("button[data-dec='approve-task-grant']").isDisabled(), true);
  await ordinaryEntry.card.locator("input[data-tg-optin]").check();
  await approveOrdinary(ordinaryEntry);
  assert.equal((await getState()).taskGrant ?? null, null, "Ordinary approve must not create a task grant");
  assert.equal(await page.locator("#taskGrantBar").evaluate((el) => el.classList.contains("hidden")), true);
  await rejectPending(await openPending(sessA, "weather", "observe"));
  assert.equal(calls.length, startCalls + 1);

  // 5) Explicit grant (1 + 3), cross-session isolation, changed args, no-session fallback, and exhaustion.
  await issueGrant(sessA);
  await runRepeatedAuto(sessA, 2);

  await rejectPending(await openPending(sessB, "weather", "observe"));
  await rejectPending(await openPending(sessA, "changed", "observe"));
  await rejectPending(await openPending(null, "weather", "observe"));
  assert.equal((await getState()).taskGrant?.remaining, 2, "Denied mismatches must not consume remaining repeats");
  assert.equal(calls.length, startCalls + 3);

  await runRepeatedAuto(sessA, 1);
  await runRepeatedAuto(sessA, 0);
  await rejectPending(await openPending(sessA, "weather", "observe"));
  assert.equal(calls.length, startCalls + 5, "Expected 1 ordinary + 1 grant initial + 3 repeats");

  // 6) Active revoke from Web Console stops further reuse immediately.
  await issueGrant(sessB);
  const revokeBtn = page.locator("#btnRevokeTaskGrant");
  await revokeBtn.waitFor({ state: "visible", timeout: timeoutMs });
  await revokeBtn.click();
  await page
    .locator("#toastRegion .toast:not(.is-error)", { hasText: "已撤销任务级临时授权" })
    .waitFor({ state: "visible", timeout: timeoutMs });
  await waitForNoGrant();
  await rejectPending(await openPending(sessB, "weather", "observe"));
  assert.equal(calls.length, startCalls + 6);

  // 7) HTTP DELETE destroys session grant and restores ordinary single-use approval.
  const sessC = await initSession(true);
  assert.ok(sessC && sessC !== sessA && sessC !== sessB);
  await issueGrant(sessC);
  const delRes = await fetch(mcpUrl, {
    method: "DELETE",
    headers: {
      Authorization: `Bearer ${gatewayToken}`,
      "Mcp-Session-Id": sessC,
    },
  });
  assert.ok(delRes.ok, `Expected DELETE session to succeed, got HTTP ${delRes.status}`);
  await waitForNoGrant();

  const restoredEntry = await openPending(sessC, "weather", "observe");
  await approveOrdinary(restoredEntry);
  assert.equal((await getState()).taskGrant ?? null, null, "Restored ordinary approval must not re-enable grant");
  assert.equal(calls.length, startCalls + 8, "Expected exact outbound count after DELETE and restored ordinary approval");

  // 8) Privacy checks: no session IDs, auth envelopes, internal keys, or gateway tokens leak.
  const finalState = await getState();
  const bodyText = (await page.locator("body").textContent()) || "";
  const observedAll = JSON.stringify([calls, finalState, bodyText]);
  for (const sid of [sessA, sessB, sessC]) {
    assert.ok(!observedAll.includes(sid), "Transport session ID leaked to backend, state, or UI");
  }
  assert.ok(!observedAll.includes(gatewayToken), "gatewayToken leaked to backend, state, or UI");
  const callsJson = JSON.stringify(calls);
  for (const forbidden of ["taskGrantContext", "__taskGrantContext", "taskGrantKey", "mcp-session-id", "x-mcp-task"]) {
    assert.ok(!callsJson.toLowerCase().includes(forbidden.toLowerCase()), `Forbidden field '${forbidden}' forwarded to external backend`);
  }
  for (const gid of issuedGrantIds) {
    assert.ok(!callsJson.includes(gid), "Grant ID must not be forwarded to external backend");
  }
  assert.equal(finalState.taskGrant ?? null, null);

  if (otherDeviceId) {
    const otherState = await getState(`${baseUrl}/api/admin/devices/${encodeURIComponent(otherDeviceId)}`);
    assert.equal(otherState.mode, "readonly", "Check 7 on device B must leave device A in readonly mode");
    assert.equal(otherState.taskGrant ?? null, null, "Device A must not gain any task grant");
  }
}
