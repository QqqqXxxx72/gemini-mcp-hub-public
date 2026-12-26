// Repeatable real Chromium Web Console regression test against isolated ephemeral wrangler dev + two temp clients.
// Covers: multi-device switching, rollback failure error toast (no false success), whole-batch rollback on disk,
// emergency stop/resume, approvalPolicy defaults, and task-scoped read-only grant browser flow.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  configureSyntheticProjectTest,
  detectProjectTestSupport,
  runProjectTestBrowserCheck,
} from "./helpers/project-test-browser.mjs";
import { runProjectTaskBrowserCheck } from "./helpers/project-task-browser.mjs";
import { runTaskGrantBrowserCheck, startSyntheticTaskGrantServer } from "./helpers/task-grant-browser.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 18789;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

async function loadDevVars() {
  const raw = await fs.readFile(path.join(ROOT, ".dev.vars"), "utf8");
  const vars = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) vars[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return vars;
}

async function waitHealth(baseUrl, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("wrangler dev health check timeout");
}

function startClient({ name, baseUrl, token, cfgPath, stateDir, wsDir, servers = "none" }) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      process.execPath,
      [
        path.join(ROOT, "client", "index.mjs"),
        "--url", baseUrl,
        "--token", token,
        "--name", name,
        "--config", cfgPath,
        "--state-dir", stateDir,
        "--workspace", wsDir,
        "--servers", servers,
      ],
      {
        cwd: ROOT,
        env: { ...process.env, USERPROFILE: stateDir, HOME: stateDir },
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      }
    );
    let logs = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`Client ${name} connect timeout:\n${logs}`));
      }
    }, 20000);
    const onData = async (chunk) => {
      logs += chunk.toString("utf8");
      if (!settled && (logs.includes("已连接到网关") || logs.includes("[ws] 已连接"))) {
        settled = true;
        clearTimeout(timer);
        try {
          const cfg = JSON.parse(await fs.readFile(cfgPath, "utf8"));
          resolve({ proc, cfg, logs });
        } catch (err) {
          reject(err);
        }
      }
    };
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    proc.once("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Client ${name} exited early (${code}):\n${logs}`));
      }
    });
  });
}

async function callMcp(baseUrl, devId, gwToken, toolName, args, acceptHeader = "application/json, text/event-stream") {
  const res = await fetch(`${baseUrl}/mcp/${devId}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: acceptHeader,
      Authorization: `Bearer ${gwToken}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: Date.now(),
      method: "tools/call",
      params: { name: toolName, arguments: args },
    }),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`MCP HTTP ${res.status}: ${text}`);
  let msg = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("data:")) {
      msg = JSON.parse(line.slice(5).trim());
    }
  }
  if (!msg) msg = JSON.parse(text);
  if (msg.error) throw new Error(msg.error.message || JSON.stringify(msg.error));
  return msg.result;
}

async function checkTypography(browser) {
  for (const file of ["console.css", "oauth.css"]) {
    const page = await browser.newPage();
    try {
      await page.addStyleTag({ path: path.join(ROOT, "public", file) });
      const errors = await page.evaluate(consolePage => {
        const panel = document.createElement("section");
        panel.className = consolePage ? "surface-section" : "sheet";
        document.body.appendChild(panel);
        const selectors = ["h1", "h2", "h3", "button", "button.sec"];
        if (consolePage) selectors.push("span.kpi-value", "span.metrics-value");
        const failures = [];
        for (const selector of selectors) {
          const [tag, cls] = selector.split(".");
          const node = document.createElement(tag);
          node.className = cls || "";
          node.textContent = "测试 123";
          panel.appendChild(node);
          const style = getComputedStyle(node);
          if (selector !== "button.sec" && style.fontWeight !== "590") failures.push(selector + " weight");
          if (tag === "button" && style.backdropFilter !== "none") failures.push(selector + " nested blur");
          if (tag.startsWith("h") && !["normal", "0px"].includes(style.letterSpacing)) failures.push(selector + " spacing");
        }
        return failures;
      }, file === "console.css");
      assert.deepEqual(errors, [], file);
    } finally {
      await page.close();
    }
  }
}

async function checkConsoleLayout(page) {
  const original = page.viewportSize();
  try {
    for (const width of [1440, 1024, 736, 390, 320]) {
      await page.setViewportSize({ width, height: 820 });
      await page.waitForFunction(() =>
        parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--bar-height")) ===
        document.querySelector(".topbar").offsetHeight
      );
      const failures = await page.evaluate(() => {
        const errors = [];
        const rect = selector => document.querySelector(selector).getBoundingClientRect();
        const bar = rect(".topbar");
        const center = document.body.clientWidth / 2;
        const nav = document.getElementById("sectionNav");
        const badge = document.getElementById("navPendingBadge");
        const saved = [badge.textContent, badge.className];
        badge.textContent = "99";
        badge.classList.remove("hidden");
        if (nav.scrollWidth > nav.clientWidth) errors.push("navigation overflow with pending count");
        [badge.textContent, badge.className] = saved;
        for (const selector of [".topbar", "#sectionNav", "#deviceContent", "#termDeck", "#policySection", "#wsSection"]) {
          const box = rect(selector);
          if (Math.abs(box.x + box.width / 2 - center) > 1) errors.push(selector + " off center");
        }
        for (const item of document.querySelectorAll(".topbar a, .top-actions button, #deviceSelect")) {
          const box = item.getBoundingClientRect();
          if (!box.width || box.left < bar.left || box.right > bar.right) errors.push(item.id || item.hash);
        }
        if (rect("#termDeck section + section").top < rect("#termDeck section").bottom) errors.push("audit stack");
        if (rect("#wsSection").top < rect("#policySection").bottom) errors.push("policy stack");
        return errors;
      });
      assert.deepEqual(failures, [], "toolbar and panel layout at " + width);
      await page.click('#sectionNav a[href="#termDeck"]');
      await page.waitForFunction(() => {
        const bottom = document.querySelector(".topbar").getBoundingClientRect().bottom;
        const gap = document.getElementById("termDeck").getBoundingClientRect().top - bottom;
        return gap > 0 && gap < 32 && document.querySelector("#sectionNav a[aria-current]")?.hash === "#termDeck";
      }, null, { timeout: 3000 });
      await page.evaluate(() => window.scrollTo(0, 0));
    }
  } finally {
    await page.setViewportSize(original);
  }
}

async function launchChromium() {
  const pwUrl = pathToFileURL(path.join(ROOT, "node_modules", "playwright-core", "index.mjs")).href;
  const { chromium } = await import(pwUrl);
  const attempts = [
    { headless: true, channel: "chrome" },
    { headless: true, channel: "msedge" },
    { headless: true },
  ];
  let lastErr = null;
  for (const opts of attempts) {
    try {
      return await chromium.launch(opts);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("Unable to launch headless Chromium");
}

async function run() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-console-browser-"));
  const persistDir = path.join(tmpDir, "wrangler-persist");
  const wsA = path.join(tmpDir, "ws-a");
  const wsB = path.join(tmpDir, "ws-b");
  const stA = path.join(tmpDir, "st-a");
  const stB = path.join(tmpDir, "st-b");
  await fs.mkdir(wsA, { recursive: true });
  await fs.mkdir(wsB, { recursive: true });
  await fs.mkdir(stA, { recursive: true });
  await fs.mkdir(stB, { recursive: true });

  await fs.writeFile(path.join(wsA, "single.txt"), "S0\n", "utf8");
  await fs.writeFile(path.join(wsA, "batch1.txt"), "B1_0\n", "utf8");
  await fs.writeFile(path.join(wsA, "batch2.txt"), "B2_0\n", "utf8");
  await fs.writeFile(path.join(wsB, "b_only.txt"), "ONLY_B\n", "utf8");

  let wranglerProc = null;
  let grantBackend = null;
  let cliA = null;
  let cliB = null;
  let browser = null;

  try {
    const vars = await loadDevVars();
    const port = await getFreePort();
    const baseUrl = `http://127.0.0.1:${port}`;
    const wranglerScript = path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");
    wranglerProc = spawn(
      process.execPath,
      [wranglerScript, "dev", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persistDir],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], windowsHide: true }
    );
    await waitHealth(baseUrl);

    grantBackend = await startSyntheticTaskGrantServer(stB);
    const projectTestSupport = await detectProjectTestSupport();
    const projectTestFixture = projectTestSupport.supported
      ? await configureSyntheticProjectTest(wsB, stB, grantBackend.serversFile, { allowTaskEdits: true })
      : null;
    cliA = await startClient({
      name: "VerifyDevA",
      baseUrl,
      token: vars.CLIENT_TOKEN,
      cfgPath: path.join(stA, "client-config.json"),
      stateDir: stA,
      wsDir: wsA,
    });
    cliB = await startClient({
      name: "VerifyDevB",
      baseUrl,
      token: vars.CLIENT_TOKEN,
      cfgPath: path.join(stB, "client-config.json"),
      stateDir: stB,
      wsDir: wsB,
      servers: grantBackend.serversFile,
    });

    // Verify newly registered devices default to fail-closed readonly before switching to auto for write tests
    const loginRes = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: vars.ADMIN_PASSWORD }),
    });
    assert.equal(loginRes.status, 200);
    const adminCookie = loginRes.headers.get("set-cookie").split(";")[0];
    for (const cli of [cliA, cliB]) {
      const initSnap = await fetch(`${baseUrl}/api/admin/devices/${encodeURIComponent(cli.cfg.deviceId)}`, {
        headers: { Cookie: adminCookie },
      }).then((r) => r.json());
      assert.equal(initSnap.state?.mode, "readonly", `Fresh device ${cli.cfg.name} must default to readonly`);
      assert.equal(initSnap.device?.gateway_token, undefined, "admin device GET must omit gateway_token");
      assert.equal(initSnap.device?.has_gateway_token, true, "admin device GET must set has_gateway_token: true");
      const setAutoRes = await fetch(`${baseUrl}/api/admin/devices/${encodeURIComponent(cli.cfg.deviceId)}/policy`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ mode: "auto" }),
      });
      assert.equal(setAutoRes.status, 200);
    }

    // 1) Seed single edit + 2-file batch edit on VerifyDevA
    const singleRes = await callMcp(baseUrl, cliA.cfg.deviceId, cliA.cfg.gatewayToken, "edit_file", {
      path: "single.txt",
      target: "S0",
      replacement: "S1",
    });
    assert.equal(singleRes.isError, false);

    const batchRes = await callMcp(baseUrl, cliA.cfg.deviceId, cliA.cfg.gatewayToken, "edit_files_batch", {
      files: [
        { path: "batch1.txt", target: "B1_0", replacement: "B1_1" },
        { path: "batch2.txt", target: "B2_0", replacement: "B2_1" },
      ],
    });
    assert.equal(batchRes.isError, false);

    // Grow single.txt > 5 MiB so restoring its pre-edit checkpoint triggers a genuine rollback failure
    await fs.writeFile(path.join(wsA, "single.txt"), Buffer.alloc(5 * 1024 * 1024 + 64, "Q"));

    browser = await launchChromium();
    await checkTypography(browser);
    const page = await browser.newPage();
    const pageErrors = [];
    page.on("pageerror", (e) => pageErrors.push(e?.message || String(e)));
    let trackStopDialogs = false;
    let unexpectedStopDialogs = 0;
    page.on("dialog", async (dlg) => {
      if (trackStopDialogs) unexpectedStopDialogs++;
      await dlg.accept();
    });

    const boot401Urls = [];
    const bootSessionStatuses = [];
    const onBootResponse = (res) => {
      const p = new URL(res.url()).pathname;
      if (p === "/api/auth/session") bootSessionStatuses.push(res.status());
      if (res.status() === 401) boot401Urls.push(p);
    };
    page.on("response", onBootResponse);
    await page.goto(baseUrl);
    await page.waitForSelector("#loginCard:not(.hidden)", { timeout: 10000 });
    page.off("response", onBootResponse);
    assert.deepEqual(bootSessionStatuses, [200], "Unauthenticated boot must probe GET /api/auth/session with 200");
    assert.deepEqual(boot401Urls, [], "Unauthenticated boot must not trigger 401 responses");
    await page.fill("#loginPw", vars.ADMIN_PASSWORD);
    await page.click("#loginForm button[type='submit']");
    await page.waitForSelector("#appMain:not(.hidden)", { timeout: 10000 });
    await page.waitForSelector("#sectionNav");
    await checkConsoleLayout(page);

    // Check 1: Multi-device switching settles on target device cleanly
    await page.selectOption("#deviceSelect", cliB.cfg.deviceId);
    await page.waitForFunction(
      (id) =>
        document.getElementById("devId")?.textContent === id &&
        document.getElementById("btnRotateToken")?.disabled === false,
      cliB.cfg.deviceId
    );
    assert.equal(await page.textContent("#devTitle"), "VerifyDevB");

    await page.selectOption("#deviceSelect", cliA.cfg.deviceId);
    await page.waitForFunction(
      (id) =>
        document.getElementById("devId")?.textContent === id &&
        document.getElementById("btnRotateToken")?.disabled === false,
      cliA.cfg.deviceId
    );
    assert.equal(await page.textContent("#devTitle"), "VerifyDevA");

    // Check 2: Rollback failure toast (single.txt > 5 MiB must show error toast, never false "已回滚")
    const singleDiffRow = page.locator("#diffList details.diff-item", { hasText: "single.txt" });
    const singleRollbackBtn = singleDiffRow.locator("button[data-rollback-id]");
    await singleRollbackBtn.waitFor({ state: "visible", timeout: 10000 });
    await singleRollbackBtn.click();
    const errToast = await page.waitForSelector("#toastRegion .toast.is-error", { timeout: 10000 });
    const errToastText = await errToast.textContent();
    assert.match(errToastText, /5 MiB|exceeds|回滚失败|Error/i);
    assert.doesNotMatch(errToastText, /已回滚/);
    assert.equal(await singleRollbackBtn.isDisabled(), false);
    await page.click("#toastRegion .toast.is-error .toast-close").catch(() => {});

    // Check 3: Whole-batch rollback on batch1.txt & batch2.txt restores both files on disk
    const batchBtn = await page.waitForSelector("button.diff-rollback-batch-btn", { timeout: 10000 });
    assert.match(await batchBtn.textContent(), /回滚整批 \(2 个文件\)/);
    await batchBtn.click();
    const okToast = await page.waitForSelector("#toastRegion .toast:not(.is-error)", { timeout: 10000 });
    assert.match(await okToast.textContent(), /已回滚/);

    assert.equal(await fs.readFile(path.join(wsA, "batch1.txt"), "utf8"), "B1_0\n");
    assert.equal(await fs.readFile(path.join(wsA, "batch2.txt"), "utf8"), "B2_0\n");

    // Check 4: Synthetic batch approval card renders full step details, hides raw write body, and rejects cleanly
    const synthBodySecret = "SYNTH_UI_BODY_NEVER_DISPLAYED_987654";
    const synthLongCmd = `echo synth_long_${"X".repeat(1060)}_UI_END && git status`;
    const batchApRes = await callMcp(
      baseUrl,
      cliA.cfg.deviceId,
      cliA.cfg.gatewayToken,
      "batch_tools",
      {
        mode: "sequential",
        reason: "合成批量核对测试（仅核对并拒绝，不执行高风险动作）",
        steps: [
          {
            tool: "write_file",
            id: "w1",
            arguments: { path: "synth-never-written.txt", content: `note=${synthBodySecret}` },
          },
          {
            tool: "run_command",
            id: "c1",
            arguments: { command: synthLongCmd, cwd: "." },
          },
          {
            tool: "delete_file",
            id: "d1",
            arguments: { path: "synth-never-deleted.txt" },
          },
        ],
      },
      "application/json"
    );
    assert.equal(batchApRes.isError, false);
    const batchAp = JSON.parse(batchApRes.content[0].text);
    assert.equal(batchAp.status, "APPROVAL_REQUIRED");
    assert.ok(batchAp.approval_id);

    const apCard = page.locator("#approvalList .ap-card", { hasText: batchAp.approval_id });
    await apCard.waitFor({ state: "visible", timeout: 10000 });
    const apCardText = await apCard.textContent();
    assert.match(apCardText, /批量操作共 3 步/);
    assert.match(apCardText, /synth-never-written\.txt/);
    assert.match(apCardText, /写入/);
    assert.match(apCardText, /仅展示元数据入库/);
    assert.ok(!apCardText.includes(synthBodySecret), "raw write body must never appear in approval card");
    assert.match(apCardText, /工作目录 \(cwd\): \./);
    assert.ok(apCardText.includes(synthLongCmd), "long step command must be shown in full without truncation");
    assert.match(apCardText, /synth-never-deleted\.txt/);
    assert.match(apCardText, /删除（写入）/);

    await apCard.locator("button[data-dec='reject']").click();
    const rejToast = page.locator("#toastRegion .toast:not(.is-error)", { hasText: "已拒绝该操作" });
    await rejToast.waitFor({ state: "visible", timeout: 10000 });
    assert.match(await rejToast.textContent(), /已拒绝该操作/);

    await apCard.waitFor({ state: "detached", timeout: 10000 });

    const histCard = page.locator("#approvalHistoryList .ap-card", { hasText: batchAp.approval_id });
    await histCard.waitFor({ state: "attached", timeout: 10000 });
    const histOpen = await page.locator("#approvalHistoryWrap").evaluate((el) => Boolean(el.open));
    if (!histOpen) {
      await page.locator("#approvalHistoryWrap > summary").click();
    }
    await histCard.waitFor({ state: "visible", timeout: 10000 });
    const histStatus = histCard.locator(".state-txt");
    await histStatus.waitFor({ state: "visible", timeout: 10000 });
    assert.equal((await histStatus.textContent())?.trim(), "rejected");
    const histCardText = await histCard.textContent();
    assert.ok(histCardText.includes(batchAp.approval_id));
    assert.ok(histCardText.includes(synthLongCmd), "history card must retain full step command for post-approval review");

    const serverCheck = await page.evaluate(async ({ devId, apId, cmdMarker }) => {
      const r = await fetch(`/api/admin/devices/${encodeURIComponent(devId)}`);
      if (!r.ok) return { error: `HTTP ${r.status}` };
      const j = await r.json();
      const row = (j?.state?.approvals || []).find((a) => a.id === apId);
      const ranCmd = (j?.state?.commands || []).some((c) => String(c.command || "").includes(cmdMarker));
      return {
        approval: row ? { id: row.id, status: row.status } : null,
        ranCmd,
      };
    }, { devId: cliA.cfg.deviceId, apId: batchAp.approval_id, cmdMarker: `synth_long_${"X".repeat(1060)}_UI_END` });
    assert.deepEqual(serverCheck, {
      approval: { id: batchAp.approval_id, status: "rejected" },
      ranCmd: false,
    });
    assert.equal(
      await fs.access(path.join(wsA, "synth-never-written.txt")).then(() => true).catch(() => false),
      false,
      "rejected batch write step must never touch disk"
    );

    // Check 5: Emergency automation stop on VerifyDevA isolates VerifyDevB, confirms stop, persists across reload,
    // and manually resumes into readonly with captured positive safe integer expectedEpoch.
    trackStopDialogs = true;
    await page.click("#btnStopAllAutomation");
    await page.waitForSelector("#automationStopBar.is-stopped", { timeout: 10000 });
    await page.waitForSelector("#btnResumeAutomation:not(.hidden)", { timeout: 10000 });
    await page.waitForFunction(
      () => (document.getElementById("automationStopNote")?.textContent || "").includes("客户端已确认停止"),
      null,
      { timeout: 10000 }
    );
    trackStopDialogs = false;
    assert.equal(unexpectedStopDialogs, 0, "emergency stop must not open confirm/alert dialog");

    const stoppedReadA = await callMcp(baseUrl, cliA.cfg.deviceId, cliA.cfg.gatewayToken, "read_file", {
      path: "batch1.txt",
    });
    assert.equal(stoppedReadA.isError, true);
    assert.match(stoppedReadA.content[0].text, /AUTOMATION STOPPED/i);

    const aliveReadB = await callMcp(baseUrl, cliB.cfg.deviceId, cliB.cfg.gatewayToken, "read_file", {
      path: "b_only.txt",
    });
    assert.equal(aliveReadB.isError, false);
    assert.match(aliveReadB.content[0].text, /ONLY_B/);

    const stopMetaBeforeReload = await page.evaluate(async (devId) => {
      const r = await fetch(`/api/admin/devices/${encodeURIComponent(devId)}`);
      if (!r.ok) return { error: `HTTP ${r.status}` };
      const j = await r.json();
      return j?.state?.automationStop || j?.meta?.automationStop || null;
    }, cliA.cfg.deviceId);
    assert.equal(stopMetaBeforeReload?.active, true);
    assert.equal(Number.isSafeInteger(stopMetaBeforeReload?.epoch) && stopMetaBeforeReload.epoch > 0, true);
    const stoppedEpoch = stopMetaBeforeReload.epoch;

    // Reload page and verify stop lock persists on VerifyDevA
    await page.reload();
    await page.waitForSelector("#appMain:not(.hidden)", { timeout: 10000 });
    await page.selectOption("#deviceSelect", cliA.cfg.deviceId);
    await page.waitForFunction(
      (id) =>
        document.getElementById("devId")?.textContent === id &&
        document.getElementById("btnStopAllAutomation")?.disabled === false,
      cliA.cfg.deviceId
    );
    await page.waitForSelector("#automationStopBar.is-stopped", { timeout: 10000 });
    await page.waitForSelector("#btnResumeAutomation:not(.hidden)", { timeout: 10000 });
    const stoppedAfterReloadA = await callMcp(baseUrl, cliA.cfg.deviceId, cliA.cfg.gatewayToken, "read_file", {
      path: "batch1.txt",
    });
    assert.equal(stoppedAfterReloadA.isError, true);
    assert.match(stoppedAfterReloadA.content[0].text, /AUTOMATION STOPPED/i);

    // Manually confirm resume -> sends captured expectedEpoch and restores readonly mode
    await page.click("#btnResumeAutomation");
    await page.waitForSelector("#resumeAutomationDialog[open]", { timeout: 10000 });
    const resumeReqPromise = page.waitForRequest(
      (req) =>
        req.method() === "POST" &&
        new URL(req.url()).pathname === `/api/admin/devices/${cliA.cfg.deviceId}/automation-resume`,
      { timeout: 10000 }
    );
    const resumeResPromise = page.waitForResponse(
      (res) =>
        res.request().method() === "POST" &&
        new URL(res.url()).pathname === `/api/admin/devices/${cliA.cfg.deviceId}/automation-resume`,
      { timeout: 10000 }
    );
    await page.click("#btnConfirmResumeAutomation");
    const resumeReq = await resumeReqPromise;
    const resumeRes = await resumeResPromise;
    assert.equal(resumeRes.status(), 200);
    assert.deepEqual(JSON.parse(resumeReq.postData() || "{}"), {
      confirm: true,
      expectedEpoch: stoppedEpoch,
    });

    await page.waitForSelector("#automationStopBar:not(.is-stopped)", { timeout: 10000 });
    await page.waitForFunction(
      () => document.getElementById("modePill")?.textContent?.trim() === "readonly",
      null,
      { timeout: 10000 }
    );
    assert.equal(await page.isChecked("#modeReadonly"), true);

    const roReadA = await callMcp(baseUrl, cliA.cfg.deviceId, cliA.cfg.gatewayToken, "read_file", {
      path: "batch1.txt",
    });
    assert.equal(roReadA.isError, false);
    assert.match(roReadA.content[0].text, /B1_0/);

    const roWriteA = await callMcp(baseUrl, cliA.cfg.deviceId, cliA.cfg.gatewayToken, "write_file", {
      path: "never-in-ro.txt",
      content: "should fail in readonly",
    });
    assert.equal(roWriteA.isError, true);
    assert.match(roWriteA.content[0].text, /READ-ONLY LOCKED/i);
    assert.equal(
      await fs.access(path.join(wsA, "never-in-ro.txt")).then(() => true).catch(() => false),
      false,
      "readonly mode after resume must block writes"
    );

    // Check 6: Verify readonly disables both add buttons on device A, then switch to online writable device B
    // (keeping A readonly), verify blank add & Context7 preset default to approvalPolicy='auto', preserve explicit
    // bypass across HTTP/SSE transport switches, reset on close, and never hit external hosts.
    await page.waitForFunction(
      () =>
        Boolean(document.getElementById("btnAddExtServer")?.disabled) &&
        Boolean(document.getElementById("btnQuickContext7")?.disabled),
      null,
      { timeout: 5000 }
    );
    assert.equal(await page.isDisabled("#btnAddExtServer"), true, "Readonly device A must disable btnAddExtServer");
    assert.equal(await page.isDisabled("#btnQuickContext7"), true, "Readonly device A must disable btnQuickContext7");

    const allowedOrigin = new URL(baseUrl).origin;
    await page.route("**/*", (route) => {
      try {
        const parsed = new URL(route.request().url());
        if (parsed.origin === allowedOrigin || parsed.protocol === "data:") {
          return route.continue();
        }
      } catch {}
      return route.abort();
    });

    await page.selectOption("#deviceSelect", cliB.cfg.deviceId);
    await page.waitForFunction(
      (id) =>
        document.getElementById("devId")?.textContent === id &&
        document.getElementById("btnAddExtServer")?.disabled === false &&
        document.getElementById("btnQuickContext7")?.disabled === false,
      cliB.cfg.deviceId,
      { timeout: 10000 }
    );
    assert.equal(await page.textContent("#devTitle"), "VerifyDevB");

    await page.click("#btnAddExtServer");
    await page.waitForSelector("#extServerDialog[open]", { timeout: 5000 });
    assert.equal(await page.inputValue("#extSrvApproval"), "auto", "Blank add dialog must default to auto");
    await page.selectOption("#extSrvApproval", "bypass");
    await page.selectOption("#extSrvTransport", "http");
    assert.equal(await page.inputValue("#extSrvTransport"), "http");
    assert.equal(await page.inputValue("#extSrvApproval"), "bypass", "Explicit bypass must persist when switching to HTTP");
    await page.selectOption("#extSrvTransport", "sse");
    assert.equal(await page.inputValue("#extSrvTransport"), "sse");
    assert.equal(await page.inputValue("#extSrvApproval"), "bypass", "Explicit bypass must persist when switching to SSE");
    await page.click("#btnPresetContext7");
    assert.equal(await page.inputValue("#extSrvId"), "context7");
    assert.equal(await page.inputValue("#extSrvTransport"), "http");
    assert.equal(await page.inputValue("#extSrvUrl"), "https://mcp.context7.com/mcp");
    assert.equal(await page.inputValue("#extSrvApproval"), "auto", "Context7 preset button must set approvalPolicy='auto'");
    await page.click("#btnCancelExtSrvDialog");
    await page.waitForSelector("#extServerDialog:not([open])", { state: "attached", timeout: 5000 });

    await page.click("#btnAddExtServer");
    await page.waitForSelector("#extServerDialog[open]", { timeout: 5000 });
    assert.equal(await page.inputValue("#extSrvApproval"), "auto", "Reopening blank add dialog must reset approvalPolicy to auto");
    await page.click("#btnCancelExtSrvDialog");
    await page.waitForSelector("#extServerDialog:not([open])", { state: "attached", timeout: 5000 });

    await page.click("#btnQuickContext7");
    await page.waitForSelector("#extServerDialog[open]", { timeout: 5000 });
    assert.equal(await page.inputValue("#extSrvId"), "context7");
    assert.equal(await page.inputValue("#extSrvTransport"), "http");
    assert.equal(await page.inputValue("#extSrvUrl"), "https://mcp.context7.com/mcp");
    assert.equal(await page.inputValue("#extSrvApproval"), "auto", "Quick Context7 button must default to auto");
    await page.click("#btnCancelExtSrvDialog");
    await page.waitForSelector("#extServerDialog:not([open])", { state: "attached", timeout: 5000 });

    // Check 7: Task-scoped read-only grant flow on online writable device B (device A remains readonly)
    await runTaskGrantBrowserCheck({
      page,
      baseUrl,
      deviceId: cliB.cfg.deviceId,
      gatewayToken: cliB.cfg.gatewayToken,
      otherDeviceId: cliA.cfg.deviceId,
      calls: grantBackend.calls,
    });

    // Check 8: Isolated builtin_test (project_test) browser flow on device B (device A remains readonly)
    if (projectTestFixture) {
      await runProjectTestBrowserCheck({
        page,
        baseUrl,
        deviceId: cliB.cfg.deviceId,
        gatewayToken: cliB.cfg.gatewayToken,
        otherDeviceId: cliA.cfg.deviceId,
        fixture: projectTestFixture,
      });

      // Check 9: Bounded project task edit+test (task_<24hex>) browser flow on device B (device A remains readonly)
      await runProjectTaskBrowserCheck({
        page,
        baseUrl,
        deviceId: cliB.cfg.deviceId,
        gatewayToken: cliB.cfg.gatewayToken,
        otherDeviceId: cliA.cfg.deviceId,
        fixture: projectTestFixture,
      });
    } else {
      console.log(`[SKIP] Check 8 & 9: project_test / project_task browser E2E (${projectTestSupport.reason})`);
    }

    assert.deepEqual(pageErrors, [], `Unexpected console pageerror: ${pageErrors.join("; ")}`);

    console.log(
      projectTestFixture
        ? "[PASS] Console Browser E2E: multi-device switch, rollback failure toast, whole-batch rollback, batch approval card, stop/isolate/reload/resume-readonly, approvalPolicy defaults, task-grant lifecycle, project_test flow, and project_task flow verified."
        : "[PASS] Console Browser E2E: multi-device switch, rollback failure toast, whole-batch rollback, batch approval card, stop/isolate/reload/resume-readonly, approvalPolicy defaults, and task-grant lifecycle verified (Check 8 & 9 skipped)."
    );
  } finally {
    if (browser) await browser.close().catch(() => {});
    if (cliA?.proc) cliA.proc.kill();
    if (cliB?.proc) cliB.proc.kill();
    if (grantBackend) await grantBackend.close().catch(() => {});
    if (wranglerProc) wranglerProc.kill();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

await run();
