// Explicit opt-in real-machine ego-browser verification (T3 live + T7 Windows background daemon).
// Disabled by default so CI / machines without ego-browser stay green.
// Enable explicitly with:
//   GEMINI_HUB_EGO_LIVE=1 GEMINI_HUB_EGO_TEST_PROFILE="<non-default profileId>" node test/ego-live.test.mjs
//
// Safety invariants:
// - NEVER touches default personal profile unless explicitly configured via isolated non-default profileId.
// - NEVER touches user spaces or user tabs; verifies listTaskSpaces() before & after.
// - Uses only local 127.0.0.1 random ports, synthetic credentials, isolated temp directories, and local wrangler dev.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { EgoBrowserServer } from "../client/ego-browser.mjs";
import { McpHub } from "../client/mcp-hub.mjs";
import { killProcessTree } from "../client/proc-util.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

if (process.env.GEMINI_HUB_EGO_LIVE !== "1") {
  console.log("[SKIP] Set GEMINI_HUB_EGO_LIVE=1 and GEMINI_HUB_EGO_TEST_PROFILE=<non-default profileId> to run live ego-browser tests.");
  process.exit(0);
}

const TEST_PROFILE = String(process.env.GEMINI_HUB_EGO_TEST_PROFILE || "").trim();
if (!TEST_PROFILE) {
  console.error("[FAIL] GEMINI_HUB_EGO_TEST_PROFILE must be set to a non-default ego-browser profileId (e.g. 'Profile 7').");
  process.exit(1);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 18792;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

async function waitForHealth(baseUrl, timeoutMs = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("wrangler dev health timeout");
}

async function mcpRpc(mcpUrl, token, id, method, params = {}) {
  const res = await fetch(mcpUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  assert.equal(res.status, 200, `MCP HTTP ${res.status}`);
  return await res.json();
}

function readEgoTaskSpacesSync() {
  const r = spawnSync("ego-browser", ["nodejs"], {
    input: 'console.log("GMH_SPACES=" + JSON.stringify((await listTaskSpaces()).map(s => ({ id: s.id, name: s.name, ownership: s.ownership }))));\n',
    encoding: "utf-8",
    windowsHide: true,
    timeout: 15000,
  });
  assert.equal(r.status, 0, `listTaskSpaces failed: ${r.stderr}`);
  const combined = `${r.stdout || ""}\n${r.stderr || ""}`;
  const m = combined.match(/GMH_SPACES=(\[[^\r\n]*\])/);
  assert.ok(m, `Could not parse listTaskSpaces output: ${combined.slice(0, 300)}`);
  return JSON.parse(m[1]);
}

function createDualLocalServers() {
  const stats = { hitsA: 0, hitsB: 0, bUrls: [] };
  const srvB = http.createServer((req, res) => {
    stats.hitsB++;
    stats.bUrls.push(req.url);
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<html><head><title>BlockedB</title></head><body>SECRET_B</body></html>");
  });
  const srvA = http.createServer((req, res) => {
    stats.hitsA++;
    const pb = srvB.address().port;
    const pa = srvA.address().port;
    if (req.url === "/redir") {
      res.writeHead(302, { Location: `http://127.0.0.1:${pb}/302-direct` });
      res.end();
      return;
    }
    if (req.url === "/hop1") {
      res.writeHead(302, { Location: `http://127.0.0.1:${pa}/hop2` });
      res.end();
      return;
    }
    if (req.url === "/hop2") {
      res.writeHead(302, { Location: `http://127.0.0.1:${pb}/302-multihop` });
      res.end();
      return;
    }
    if (req.url === "/sub") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(
        `<html><head><title>SubResA</title></head><body><h1>SubRes</h1>` +
          `<img src="http://127.0.0.1:${pb}/img.png">` +
          `<script>fetch("http://127.0.0.1:${pb}/sub-fetch").catch(()=>{});</script></body></html>`
      );
      return;
    }
    if (req.url === "/delayed") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(
        `<html><head><title>DelayA</title></head><body><div id="st">waiting</div>` +
          `<script>setTimeout(() => { fetch("http://127.0.0.1:${pb}/delayed-between-rounds").catch(() => { document.getElementById("st").textContent = "blocked"; }); }, 180);</script></body></html>`
      );
      return;
    }
    if (req.url === "/links") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(
        `<html><head><title>LinksA</title></head><body>` +
          `<a id="same" href="http://127.0.0.1:${pb}/click-same">Same</a> ` +
          `<a id="pop" target="_blank" href="http://127.0.0.1:${pb}/click-pop">Pop</a> ` +
          `<button id="wo" onclick="window.open('http://127.0.0.1:${pb}/win-open','_blank')">WOpen</button></body></html>`
      );
      return;
    }
    if (req.url === "/form") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(
        `<html><head><title>中文表单页</title></head><body>` +
          `<h1>中文受控页面</h1><label for="note">备注</label><input id="note" type="text" value="" />` +
          `<button id="btn" onclick="document.getElementById('out').textContent='已点击'">提交</button><div id="out">待操作</div></body></html>`
      );
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<html><head><title>OriginA</title></head><body><h1>Hello A 中文</h1></body></html>");
  });
  return { srvA, srvB, stats };
}

async function runLayer1LiveT3(portA, portB, stats) {
  const t0 = Date.now();
  const eng = new EgoBrowserServer("ego", {
    engine: "ego",
    profileMode: "isolated",
    profileId: TEST_PROFILE,
    blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
    allowedDomains: [`127.0.0.1:${portA}`],
    strictAllowlist: true,
  });
  const scenarioHitsB = {};
  const record = (label, fn) => async () => {
    const before = stats.hitsB;
    const res = await fn();
    scenarioHitsB[label] = stats.hitsB - before;
    assert.equal(scenarioHitsB[label], 0, `Scenario '${label}' hit blocked Server B ${scenarioHitsB[label]} times!`);
    return res;
  };

  try {
    const c = await eng.request("tools/call", { name: "task_create", arguments: { reason: "L1 T3" } });
    assert.equal(c.isError, false, c.content[0].text);
    const taskId = JSON.parse(c.content[0].text).task_id;

    // 1) A reachable
    const rA = await record("access_A", () =>
      eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/`, reason: "访问A" } })
    )();
    assert.equal(rA.isError, false, rA.content[0].text);
    assert.ok(stats.hitsA >= 1, "A counter must prove reachable");

    // 2) Direct B blocked
    const rB = await record("direct_B", () =>
      eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portB}/`, reason: "直达B" } })
    )();
    assert.equal(rB.isError, true);
    assert.match(rB.content[0].text, /Blocked by (local ego|device) domain policy/i, `Unexpected direct_B error: ${rB.content[0].text}`);

    // 3) Single-hop 302 A -> B (assert A actually served /redir AND worker intercepted redirect to B)
    const hitsABefore302 = stats.hitsA;
    const r302 = await record("redirect_302", () =>
      eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/redir`, reason: "302" } })
    )();
    assert.equal(r302.isError, true);
    assert.ok(stats.hitsA > hitsABefore302, "302 test must actually hit Server A /redir");
    assert.match(r302.content[0].text, /Navigation blocked by domain policy.*302-direct/i, `Unexpected 302 error: ${r302.content[0].text}`);

    // 4) Multi-hop 302 A -> A2 -> B (assert both hops on A fired AND redirect to B was blocked)
    const hitsABeforeHop = stats.hitsA;
    const rHop = await record("redirect_multihop", () =>
      eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/hop1`, reason: "多跳" } })
    )();
    assert.equal(rHop.isError, true);
    assert.ok(stats.hitsA >= hitsABeforeHop + 2, `Multihop must hit both /hop1 and /hop2 on A (delta=${stats.hitsA - hitsABeforeHop})`);
    assert.match(rHop.content[0].text, /Navigation blocked by domain policy.*302-multihop/i, `Unexpected multihop error: ${rHop.content[0].text}`);

    // 5) Subresources img + fetch to B (assert subresources were actively intercepted by Fetch guard)
    const rSub = await record("subresources", async () => {
      const r = await eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/sub`, reason: "子资源" } });
      await new Promise((res) => setTimeout(res, 250));
      return r;
    })();
    assert.equal(rSub.isError, false, rSub.content[0].text);
    const subMeta = JSON.parse(rSub.content[0].text);
    const blockedSubStr = JSON.stringify(subMeta.blockedSubresources || []);
    assert.ok(
      blockedSubStr.includes("/img.png") || blockedSubStr.includes("/sub-fetch"),
      `Expected blockedSubresources to record blocked B requests, got: ${blockedSubStr}`
    );

    // 6) Between-round delayed fetch to B (500ms gap; assert delayed script actually ran and hit BlockedByClient!)
    await record("delayed_between_rounds", async () => {
      const r1 = await eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/delayed`, reason: "延迟页" } });
      assert.equal(r1.isError, false);
      await new Promise((res) => setTimeout(res, 500));
      const r2 = await eng.request("tools/call", { name: "snapshot", arguments: { task_id: taskId, reason: "确认延迟请求被拦" } });
      assert.equal(r2.isError, false);
      assert.ok(r2.content[0].text.includes("blocked"), `Delayed fetch must transition DOM #st to 'blocked', got: ${r2.content[0].text.slice(0, 300)}`);
      assert.ok(!r2.content[0].text.includes("waiting"), "Delayed fetch DOM #st must no longer be 'waiting'");
      return r2;
    })();

    // 7) Click same-tab link to B
    await record("click_same_tab", async () => {
      const navL = await eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/links`, reason: "链接页" } });
      assert.equal(navL.isError, false, navL.content[0].text);
      const r = await eng.request("tools/call", { name: "click", arguments: { task_id: taskId, target: "#same", reason: "同页点击B" } });
      assert.equal(r.isError, true);
      assert.match(r.content[0].text, /Click navigation blocked by domain policy.*click-same/i, `Unexpected click_same_tab error: ${r.content[0].text}`);
      return r;
    })();

    // 8) Click popup <a target=_blank> to B
    await record("click_popup_blank", async () => {
      const navL = await eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/links`, reason: "弹窗链接页" } });
      assert.equal(navL.isError, false, navL.content[0].text);
      const r = await eng.request("tools/call", { name: "click", arguments: { task_id: taskId, target: "#pop", reason: "弹窗点击B" } });
      assert.equal(r.isError, true);
      assert.match(r.content[0].text, /Click navigation blocked by domain policy.*click-pop/i, `Unexpected click_popup_blank error: ${r.content[0].text}`);
      return r;
    })();

    // 9) Click window.open to B
    await record("click_window_open", async () => {
      const navL = await eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/links`, reason: "window.open页" } });
      assert.equal(navL.isError, false, navL.content[0].text);
      const r = await eng.request("tools/call", { name: "click", arguments: { task_id: taskId, target: "#wo", reason: "window.open到B" } });
      assert.equal(r.isError, true);
      assert.match(r.content[0].text, /Click navigation blocked by domain policy.*win-open/i, `Unexpected click_window_open error: ${r.content[0].text}`);
      return r;
    })();

    // 10) Hot policy tightening removes A -> immediate block with explicit device policy reason
    eng.applyDeviceDomainPolicy({ blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"], allowedDomains: [], strictAllowlist: true });
    const rTight = await eng.request("tools/call", { name: "navigate", arguments: { task_id: taskId, url: `http://127.0.0.1:${portA}/`, reason: "收紧后访问A" } });
    assert.equal(rTight.isError, true);
    assert.match(rTight.content[0].text, /Blocked by device domain policy/i, `Unexpected hot-tighten error: ${rTight.content[0].text}`);

    const fin = await eng.request("tools/call", { name: "task_finish", arguments: { task_id: taskId, reason: "L1收尾" } });
    assert.equal(fin.isError, false, fin.content[0].text);
    console.log(`[PASS] LIVE Layer 1 (Real CLI T3, ${Date.now() - t0}ms): hitsA=${stats.hitsA}, hitsB=${stats.hitsB}, scenarios=${JSON.stringify(scenarioHitsB)}`);
  } finally {
    await eng.stop();
  }
}

async function runLayer2SimulatedGateway(tmpDir, portA) {
  const t0 = Date.now();
  const cfgPath = path.join(tmpDir, "l2-servers.json");
  await fs.writeFile(
    cfgPath,
    JSON.stringify({
      servers: {
        ego: {
          enabled: true,
          engine: "ego",
          profileMode: "isolated",
          profileId: TEST_PROFILE,
          toolPrefix: "ego__",
          approvalPolicy: "always",
          strictAllowlist: true,
          blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
          allowedDomains: [`127.0.0.1:${portA}`],
        },
      },
    })
  );
  const hub = new McpHub({ configPath: cfgPath, projectRoot: ROOT, stateDir: tmpDir, requireEgoApprovalProof: true });
  await hub.start();
  let seq = 1;
  const proof = (toolName, taskId = "", epoch = undefined) => {
    const now = Date.now();
    return {
      approvalContext: {
        approvalId: `apr_l2_${seq++}_${crypto.randomBytes(3).toString("hex")}`,
        serverId: "ego",
        engine: "ego",
        requestedAt: now - 50,
        approvedAt: now,
        workerNow: now,
        expiresAt: now + 60_000,
        issuedTtlMs: 60_000,
        ...(epoch !== undefined ? { requestedEpoch: epoch } : {}),
        toolName,
        taskId,
      },
    };
  };
  try {
    const noProof = await hub.callTool("ego__task_create", { reason: "无信封应拒" });
    assert.equal(noProof.ok, false);
    assert.match(noProof.text, /out-of-band|approval/i);

    const c = await hub.callTool("ego__task_create", { reason: "L2创建" }, proof("ego__task_create"));
    assert.equal(c.ok, true, c.text);
    const taskId = JSON.parse(c.text).task_id;

    const nav = await hub.callTool("ego__navigate", { task_id: taskId, url: `http://127.0.0.1:${portA}/form`, reason: "开表单" }, proof("ego__navigate", taskId, 1));
    assert.equal(nav.ok, true, nav.text);

    const fill = await hub.callTool("ego__fill", { task_id: taskId, target: "#note", value: "合成测试值_中文_7788", reason: "填表" }, proof("ego__fill", taskId, 1));
    assert.equal(fill.ok, true, fill.text);
    assert.ok(!fill.text.includes("合成测试值_中文_7788"), "Fill output must redact value");

    const clk = await hub.callTool("ego__click", { task_id: taskId, target: "#btn", reason: "点按钮" }, proof("ego__click", taskId, 1));
    assert.equal(clk.ok, true, clk.text);

    const snap = await hub.callTool("ego__snapshot", { task_id: taskId, reason: "读快照" }, proof("ego__snapshot", taskId, 1));
    assert.equal(snap.ok, true, snap.text);
    assert.ok(snap.text.includes("已点击"), `Expected clicked text in snapshot: ${snap.text.slice(0, 300)}`);
    assert.ok(!snap.text.includes("合成测试值_中文_7788"), "Snapshot must scrub previously filled ordinary value");

    const fin = await hub.callTool("ego__task_finish", { task_id: taskId, reason: "L2清理" }, proof("ego__task_finish", taskId, 1));
    assert.equal(fin.ok, true, fin.text);
    console.log(`[PASS] LIVE Layer 2 (Real McpHub + Simulated Gateway -> Real CLI, ${Date.now() - t0}ms): 6/6 actions succeeded`);
  } finally {
    await hub.stop();
  }
}

async function runLayer3FullBackgroundDaemonT7(tmpDir, portA, portB, stats) {
  const t0 = Date.now();
  const adminPw = `adm_${crypto.randomBytes(12).toString("hex")}`;
  const clientToken = `tok_${crypto.randomBytes(12).toString("hex")}`;
  const sessionSecret = crypto.randomBytes(24).toString("hex");
  const wPort = await getFreePort();
  const baseUrl = `http://127.0.0.1:${wPort}`;
  const persistDir = path.join(tmpDir, "t7-wrangler-state");
  const wranglerScript = path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");

  const workerProc = spawn(
    process.execPath,
    [
      wranglerScript,
      "dev",
      "--local",
      "--ip",
      "127.0.0.1",
      "--port",
      String(wPort),
      "--persist-to",
      persistDir,
      "--var",
      `ADMIN_PASSWORD:${adminPw}`,
      "--var",
      `CLIENT_TOKEN:${clientToken}`,
      "--var",
      `SESSION_SECRET:${sessionSecret}`,
    ],
    { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], windowsHide: true }
  );

  const cfgPath = path.join(tmpDir, "t7-client-cfg.json");
  const srvPath = path.join(tmpDir, "t7-servers.json");
  const wsPath = path.join(tmpDir, "t7-ws");
  const logPath = path.join(tmpDir, "t7-daemon.log");
  await fs.mkdir(wsPath, { recursive: true });
  await fs.writeFile(
    srvPath,
    JSON.stringify({
      servers: {
        ego: {
          enabled: true,
          engine: "ego",
          profileMode: "isolated",
          profileId: TEST_PROFILE,
          toolPrefix: "ego__",
          timeoutSec: 60,
          approvalPolicy: "always",
          strictAllowlist: true,
          blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
          allowedDomains: [`127.0.0.1:${portA}`],
        },
      },
    })
  );

  let daemonProc = null;
  try {
    await waitForHealth(baseUrl, 30000);
    const loginRes = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: baseUrl },
      body: JSON.stringify({ password: adminPw }),
    });
    assert.equal(loginRes.status, 200);
    const cookie = (loginRes.headers.get("set-cookie") || "").split(";")[0];

    const adminFetch = async (p, opts = {}) => {
      const r = await fetch(`${baseUrl}${p}`, {
        ...opts,
        headers: {
          "Content-Type": "application/json",
          Origin: baseUrl,
          Cookie: cookie,
          ...(opts.headers || {}),
        },
      });
      return { status: r.status, json: await r.json().catch(() => ({})) };
    };

    // Spawn isolated Windows background daemon using exact scripts/client-daemon.ps1:88-114 Node flags + hidden window
    const daemonArgs = [
      "--max-semi-space-size=2",
      "--v8-pool-size=1",
      "--max-old-space-size=96",
      path.join(ROOT, "client", "index.mjs"),
      "--url",
      baseUrl,
      "--token",
      clientToken,
      "--name",
      "ego-t7-bg",
      "--config",
      cfgPath,
      "--servers",
      srvPath,
      "--workspace",
      wsPath,
      "--log-file",
      logPath,
    ];
    const startMs0 = Date.now();
    daemonProc = spawn(process.execPath, daemonArgs, {
      cwd: ROOT,
      stdio: ["ignore", "ignore", "ignore"],
      windowsHide: true,
    });

    // Wait for isolated client config to be written & device online
    let cfg = null;
    for (let i = 0; i < 40; i++) {
      try {
        cfg = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
        if (cfg.deviceId && cfg.gatewayToken && cfg.mcpUrl) break;
      } catch {}
      await new Promise((r) => setTimeout(r, 250));
    }
    assert.ok(cfg && cfg.deviceId, "Isolated background daemon failed to register");
    const startupMs = Date.now() - startMs0;

    // Wait for tools/list to expose ego__task_create
    for (let i = 0; i < 30; i++) {
      const lr = await mcpRpc(cfg.mcpUrl, cfg.gatewayToken, 1, "tools/list", {});
      if ((lr.result?.tools || []).some((t) => t.name === "ego__task_create")) break;
      await new Promise((r) => setTimeout(r, 250));
    }

    // Set device domain policy allowing portA
    const dp = await adminFetch(`/api/admin/devices/${encodeURIComponent(cfg.deviceId)}/domain-policy`, {
      method: "POST",
      body: JSON.stringify({
        blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
        allowedDomains: [`127.0.0.1:${portA}`],
        strictAllowlist: true,
      }),
    });
    assert.equal(dp.status, 200);

    let rpcSeq = 10;
    const callApproved = async (toolName, toolArgs) => {
      const req = await mcpRpc(cfg.mcpUrl, cfg.gatewayToken, rpcSeq++, "tools/call", {
        name: toolName,
        arguments: toolArgs,
      });
      const pending = JSON.parse(req.result.content[0].text);
      assert.equal(pending.status, "APPROVAL_REQUIRED", `Expected APPROVAL_REQUIRED for ${toolName}`);
      const dec = await adminFetch(
        `/api/admin/devices/${encodeURIComponent(cfg.deviceId)}/approvals/${pending.approval_id}`,
        { method: "POST", body: JSON.stringify({ decision: "approve" }) }
      );
      assert.equal(dec.status, 200, `Approve ${toolName} failed: ${JSON.stringify(dec.json)}`);
      const res = await mcpRpc(cfg.mcpUrl, cfg.gatewayToken, rpcSeq++, "tools/call", {
        name: toolName,
        arguments: { ...toolArgs, approval_id: pending.approval_id },
      });
      return { pending, dec, res };
    };

    const op0 = Date.now();
    const created = await callApproved("ego__task_create", { reason: "T7后台链路创建任务" });
    assert.equal(created.res.result.isError, false, created.res.result.content[0].text);
    const taskId = JSON.parse(created.res.result.content[0].text).task_id;

    const navA = await callApproved("ego__navigate", {
      task_id: taskId,
      url: `http://127.0.0.1:${portA}/form`,
      reason: "T7导航至A",
    });
    assert.equal(navA.res.result.isError, false, navA.res.result.content[0].text);

    const hitsBBefore = stats.hitsB;
    const navB = await callApproved("ego__navigate", {
      task_id: taskId,
      url: `http://127.0.0.1:${portB}/blocked-in-t7`,
      reason: "T7测试拦截B",
    });
    assert.equal(navB.res.result.isError, true);
    assert.match(navB.res.result.content[0].text, /Blocked by (local ego|device) domain policy/i, `Unexpected T7 navB error: ${navB.res.result.content[0].text}`);
    assert.equal(stats.hitsB - hitsBBefore, 0, "T7 full chain must have 0 hits on blocked Server B");

    const formVal = "T7OrdinarySecret_654321";
    const fill = await callApproved("ego__fill", {
      task_id: taskId,
      target: "#note",
      value: formVal,
      reason: "T7中文表单填写",
    });
    assert.equal(fill.res.result.isError, false);
    assert.ok(!fill.pending.command.includes(formVal), "T7 approval display must redact form value");

    const snap = await callApproved("ego__snapshot", {
      task_id: taskId,
      reason: "T7读取快照",
    });
    assert.equal(snap.res.result.isError, false);
    assert.ok(snap.res.result.content[0].text.includes("中文受控页面"));
    assert.ok(!snap.res.result.content[0].text.includes(formVal), "T7 snapshot must scrub previously filled ordinary form value");

    const fin0 = Date.now();
    const fin = await callApproved("ego__task_finish", {
      task_id: taskId,
      reason: "T7清理自建页",
    });
    assert.equal(fin.res.result.isError, false, fin.res.result.content[0].text);
    const cleanupMs = Date.now() - fin0;
    const opsMs = Date.now() - op0;

    // Verify zero secret leakage in daemon log and Worker state
    const daemonLogTxt = await fs.readFile(logPath, "utf-8").catch(() => "");
    assert.ok(!daemonLogTxt.includes(formVal), "Daemon log must not contain form value");
    const st = await adminFetch(`/api/admin/devices/${encodeURIComponent(cfg.deviceId)}`);
    assert.ok(!JSON.stringify(st.json.state).includes(formVal), "Worker state must not contain form value");

    console.log(
      `[PASS] LIVE Layer 3 (T7 Isolated Windows Background Daemon -> Local Worker -> Real CLI, total=${Date.now() - t0}ms, startup=${startupMs}ms, ops=${opsMs}ms, cleanup=${cleanupMs}ms): 6/6 approved ops completed, hitsB_delta=0`
    );
  } finally {
    if (daemonProc && daemonProc.exitCode === null) killProcessTree(daemonProc);
    if (workerProc && workerProc.exitCode === null) killProcessTree(workerProc);
  }
}

async function main() {
  const spacesBefore = readEgoTaskSpacesSync();
  const { srvA, srvB, stats } = createDualLocalServers();
  await new Promise((r) => srvB.listen(0, "127.0.0.1", r));
  await new Promise((r) => srvA.listen(0, "127.0.0.1", r));
  const portA = srvA.address().port;
  const portB = srvB.address().port;
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-ego-live-"));

  try {
    await runLayer1LiveT3(portA, portB, stats);
    await runLayer2SimulatedGateway(tmpDir, portA);
    await runLayer3FullBackgroundDaemonT7(tmpDir, portA, portB, stats);
  } finally {
    srvA.close();
    srvB.close();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }

  const spacesAfter = readEgoTaskSpacesSync();
  assert.deepEqual(
    spacesAfter,
    spacesBefore,
    `Task spaces changed after live test! before=${JSON.stringify(spacesBefore)} after=${JSON.stringify(spacesAfter)}`
  );
  console.log(`[PASS] Space hygiene verified: before=${spacesBefore.length}, after=${spacesAfter.length}, zero residual test spaces.`);
  console.log("ALL LIVE EGO-BROWSER TESTS (T3 LIVE + LAYER 2 + T7 DAEMON) PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
