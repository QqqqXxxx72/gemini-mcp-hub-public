// End-to-end & security regression test suite against real `wrangler dev` + Node client.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { captureCheckpoint, listCheckpoints, restoreCheckpoint } from "../client/checkpoints.mjs";
import { runClient, setupLogFile } from "../client/index.mjs";
import { extractCodeOutline } from "../client/outline.mjs";
import { isSensitivePath } from "../client/sandbox.mjs";
import { buildSafeChildEnv, executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { SUPPORTED_MCP_PROTOCOL_VERSIONS } from "../shared/protocol.mjs";
import { assessCommandRisk } from "../shared/risk.mjs";
import { buildCompactDiff } from "../client/diff-util.mjs";
import {
  assertNoNewRedactedPlaceholders,
  countRedactedPlaceholders,
  isSensitiveGitArg,
  isSensitivePathSegments,
  redactSensitiveText,
} from "../shared/sensitive.mjs";
import { checkWorkspaceWritePolicy, sanitizeWorkspaces } from "../shared/workspace-policy.mjs";
import { parseCookies, verifyPbkdf2 } from "../worker/crypto.mjs";
import { renderOAuthPage } from "../worker/ui-oauth.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 18787;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

async function loadDevVars() {
  const txt = await fs.readFile(path.join(ROOT, ".dev.vars"), "utf-8");
  const out = {};
  for (const line of txt.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

function sha256B64Url(s) {
  return crypto.createHash("sha256").update(s).digest("base64url");
}

async function waitForHealth(baseUrl, timeoutMs = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error("wrangler dev failed to become healthy in time");
}

function rawHttpUpgrade(urlStr, headers = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request({
      hostname: u.hostname,
      port: u.port,
      path: `${u.pathname}${u.search}`,
      method: "GET",
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Key": crypto.randomBytes(16).toString("base64"),
        "Sec-WebSocket-Version": "13",
        ...headers,
      },
    });
    req.on("response", (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on("upgrade", (res, socket) => {
      socket.destroy();
      resolve(res.statusCode);
    });
    req.on("error", reject);
    req.end();
  });
}

async function mcpCall(mcpUrl, token, id, method, params = {}) {
  const res = await fetch(mcpUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  assert.equal(res.status, 200, `Unexpected HTTP status ${res.status} for ${method}`);
  return await res.json();
}

async function runUnitChecks() {
  // 1. Strict read-only command allowlist checks
  for (const safeCmd of [
    "echo safe-pass",
    "echo 中文测试-UTF8",
    "pwd",
    "get-location",
    "hostname",
    "whoami",
    "node -v",
    "node --version",
    "ls",
    "dir",
    "get-childitem",
    "ls src",
  ]) {
    const res = assessCommandRisk(safeCmd, "safe");
    assert.equal(res.riskLevel, "safe", `Expected safe for '${safeCmd}', got ${res.riskLevel}`);
  }

  for (const nonSafeCmd of [
    "Get-Content C:\\Windows\\win.ini",
    'node -e "console.log(1)"',
    'python -c "print(1)"',
    "powershell -e AAA",
    "echo hi; echo bye",
    "echo hi | cat",
    "echo `whoami`",
    "echo (Get-Content .env)",
    "echo ([System.IO.File]::ReadAllText('.env'))",
    "echo @{a=1}",
    "echo {Get-Content .env}",
    "echo -n hi",
    "git status",
    "git diff",
    "git log -n 5",
    "git branch --show-current",
    "git show HEAD:README.md",
    "git diff .env.example",
    "git -v",
    "npm -v",
    "git status (Get-Content .env)",
    "ls -la",
    "ls ..",
    "ls C:\\Windows",
    "npm test",
    "git -c core.pager=sh log",
    "git branch -D main",
    "git diff --output=leak.txt",
    "git diff --no-index .dev.vars .dev.vars.example",
    "git show HEAD:.env",
    "git diff .dev.vars",
    "git diff -Ofoo",
    "git log -p id_rsa",
    "Remove-Item foo.txt",
  ]) {
    const res = assessCommandRisk(nonSafeCmd, "safe");
    assert.notEqual(res.riskLevel, "safe", `Expected non-safe for '${nonSafeCmd}'`);
  }

  assert.equal(assessCommandRisk("powershell -e AAA", "safe").riskLevel, "high");
  assert.equal(assessCommandRisk('node -e "process.exit(1)"', "safe").riskLevel, "high");
  assert.equal(assessCommandRisk(`echo ${"a".repeat(17000)}`, "safe").riskLevel, "high");

  const sanitizedEnv = buildSafeChildEnv({
    PATH: "/usr/bin",
    NODE_ENV: "test",
    HOME: "/tmp",
    USERPROFILE: "C:\\Users\\u",
    CLOUDFLARE_API_TOKEN: "cf-secret",
    OPENAI_API_KEY: "sk-secret",
    ADMIN_PASSWORD: "pw-secret",
    SESSION_SECRET: "sess-secret",
    AWS_SECRET_ACCESS_KEY: "aws-secret",
  });
  assert.equal(sanitizedEnv.PATH, "/usr/bin");
  assert.equal(sanitizedEnv.NODE_ENV, "test");
  assert.equal(sanitizedEnv.HOME, "/tmp");
  assert.equal(sanitizedEnv.USERPROFILE, "C:\\Users\\u");
  assert.equal(sanitizedEnv.PYTHONIOENCODING, "utf-8");
  for (const leakedKey of [
    "CLOUDFLARE_API_TOKEN",
    "OPENAI_API_KEY",
    "ADMIN_PASSWORD",
    "SESSION_SECRET",
    "AWS_SECRET_ACCESS_KEY",
  ]) {
    assert.equal(sanitizedEnv[leakedKey], undefined, `Expected ${leakedKey} to be stripped`);
  }

  // 2. Malformed cookie & PBKDF2 hash robustness
  const parsed = parseCookies("a=1; bad=%E0%A4%A; c=hello%20world");
  assert.equal(parsed.a, "1");
  assert.equal(parsed.bad, "%E0%A4%A");
  assert.equal(parsed.c, "hello world");

  assert.equal(await verifyPbkdf2("pw", "pbkdf2$100000$%%%$abc"), false);
  assert.equal(await verifyPbkdf2("pw", "pbkdf2$999$AAAA$BBBB"), false);

  // 3. Sensitive credential path guard & single source of truth
  for (const blocked of [
    "D:\\repo\\.env",
    "D:\\repo\\.env.local",
    "D:\\repo\\.dev.vars",
    "D:\\repo\\.dev.vars::$DATA",
    "D:\\repo\\.env:stream",
    "D:\\repo\\servers.json.",
    "D:\\repo\\.ssh\\id_rsa. ",
    "D:\\repo\\.npmrc",
    "D:\\repo\\certs\\server.pem",
    "D:\\repo\\certs\\private.key",
    "D:\\repo\\.ssh\\id_rsa",
    "D:\\repo\\service-account.json",
  ]) {
    assert.equal(isSensitivePath(blocked), true, `Expected sensitive block for ${blocked}`);
    assert.equal(isSensitivePathSegments(blocked), true, `Expected SSOT sensitive block for ${blocked}`);
  }
  for (const allowed of [
    "D:\\repo\\.env.example",
    "D:\\repo\\.env.sample",
    "D:\\repo\\.dev.vars.example",
    "D:\\repo\\keys\\id_rsa.pub",
    "D:\\repo\\src\\index.mjs",
  ]) {
    assert.equal(isSensitivePath(allowed), false, `Expected safe allow for ${allowed}`);
    assert.equal(isSensitivePathSegments(allowed), false, `Expected SSOT safe allow for ${allowed}`);
  }
  assert.equal(isSensitiveGitArg("HEAD:.env"), true);
  assert.equal(isSensitiveGitArg("HEAD:certs/server.pem"), true);
  assert.equal(isSensitiveGitArg("HEAD:.env.example"), false);

  // 3b. Myers O(ND) diff hunks, edge cases, and fallback bounds
  const lines200 = Array.from({ length: 200 }, (_, i) => `line ${i + 1}`);
  const edited200 = [...lines200];
  edited200[9] = "line 10 edited";
  edited200[189] = "line 190 edited";
  const multiHunkDiff = buildCompactDiff(lines200.join("\n"), edited200.join("\n"), "test.txt");
  assert.ok(multiHunkDiff.startsWith("--- test.txt\n"));
  assert.equal((multiHunkDiff.match(/^@@ /gm) || []).length, 2, `Expected 2 hunks, got:\n${multiHunkDiff}`);
  assert.ok(multiHunkDiff.includes("- line 10\n+ line 10 edited"));
  assert.ok(multiHunkDiff.includes("- line 190\n+ line 190 edited"));
  assert.ok(!multiHunkDiff.includes("line 100"), "Untouched middle lines must not appear in Myers diff");

  assert.equal(buildCompactDiff("same\nline\n", "same\nline\n", "same.txt"), "--- same.txt\n(no changes)");
  const createdDiff = buildCompactDiff("", "first\nsecond\n", "new.txt");
  assert.ok(createdDiff.includes("+ first\n+ second"));
  assert.ok(!createdDiff.includes("\n- "));
  const deletedDiff = buildCompactDiff("old1\nold2\n", "", "gone.txt");
  assert.ok(deletedDiff.includes("- old1\n- old2"));
  assert.ok(!deletedDiff.includes("\n+ "));

  const largeOld = Array.from({ length: 600 }, (_, i) => `old-${i}`).join("\n");
  const largeNew = Array.from({ length: 600 }, (_, i) => `new-${i}`).join("\n");
  const largeDiff = buildCompactDiff(largeOld, largeNew, "large.txt");
  assert.ok(largeDiff.length <= 8000);
  assert.ok(largeDiff.includes("... [diff truncated]"));

  // 3c. Static Assets UI checks (zero inline script/style, strict CSP headers, domain-policy parity, and zero-JS OAuth sheet)
  const publicHtml = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf-8");
  const publicCss = await fs.readFile(path.join(ROOT, "public", "console.css"), "utf-8");
  const publicJs = await fs.readFile(path.join(ROOT, "public", "console.js"), "utf-8");
  const consoleModuleNames = [
    "console.js",
    "console-state.js",
    "console-metrics.js",
    "console-approvals.js",
    "console-external.js",
    "console-api.js",
    "console-diffs.js",
  ];
  const publicAllConsoleJs = (
    await Promise.all(consoleModuleNames.map((f) => fs.readFile(path.join(ROOT, "public", f), "utf-8")))
  ).join("\n");
  const publicHeaders = await fs.readFile(path.join(ROOT, "public", "_headers"), "utf-8");
  const sharedDomPolicy = await fs.readFile(path.join(ROOT, "shared", "domain-policy.mjs"), "utf-8");
  const publicDomPolicy = await fs.readFile(path.join(ROOT, "public", "domain-policy.js"), "utf-8");
  assert.equal(publicDomPolicy, sharedDomPolicy, "public/domain-policy.js must match shared/domain-policy.mjs");
  assert.ok(!/<script(?![^>]*src=)/i.test(publicHtml), "Console HTML must not contain inline <script>");
  assert.ok(!/<style\b/i.test(publicHtml), "Console HTML must not contain inline <style>");
  assert.ok(!/\sstyle="/i.test(publicHtml), "Console HTML must not contain inline style= attributes");
  assert.ok(publicHtml.includes('href="/console.css"'));
  assert.ok(publicHtml.includes('src="/console.js"'));
  for (const modName of consoleModuleNames) {
    const jsSyntax = spawnSync(process.execPath, ["--check", path.join(ROOT, "public", modName)], {
      encoding: "utf-8",
    });
    assert.equal(jsSyntax.status, 0, `public/${modName} syntax check failed: ${jsSyntax.stderr}`);
  }
  assert.ok(publicJs.includes("reconcileKeyedList"));
  assert.ok(publicJs.includes("replaceChildren"));
  assert.ok(publicJs.includes("cmd_append"));
  assert.ok(publicCss.includes(".diff-hunk"));
  assert.ok(publicHtml.includes('id="sectionNav"'));
  assert.ok(publicHtml.includes('id="navPendingBadge"'));
  assert.ok(!publicHtml.includes("spotlight-surface"), "Avoid redundant pointer spotlight effects");
  assert.ok(!publicHtml.includes('id="telemetryBar"'), "Avoid synthetic 24-segment pseudo-load telemetry bar");
  assert.ok(publicHtml.includes('id="cmdFilter"'));
  assert.ok(publicHtml.includes('id="diffFilter"'));
  assert.ok(publicHtml.includes('id="domainPolicySection"'));
  assert.ok(publicHtml.includes('id="btnQuickAllowSsh"'));
  assert.ok(publicHtml.includes('id="modeReadonly"'));
  assert.ok(publicHtml.includes('id="btnEmergencyReadonly"'));
  assert.ok(publicHtml.includes('id="btnGenPairingCode"'));
  assert.ok(publicHtml.includes('id="extServerList"'));
  assert.ok(publicHtml.includes('id="btnQuickContext7"'));
  assert.ok(publicHtml.includes('id="btnAddExtServer"'));
  assert.ok(publicHtml.includes('id="extServerDialog"'));
  assert.ok(publicHtml.includes('id="extServerForm"'));
  assert.ok(publicHtml.includes('id="btnPresetContext7"'));
  assert.ok(publicHtml.includes('id="extContext7Guide"'));
  assert.ok(publicHtml.includes('id="extSrvTransport"'));
  assert.ok(publicHtml.includes('id="approvalHistoryWrap"'));
  assert.ok(publicHtml.includes('id="approvalHistoryList"'));
  assert.ok(!publicHtml.includes('id="wsReadOnlyInput"'));
  assert.ok(publicHtml.includes('id="jobsSection"'));
  assert.ok(publicHtml.includes('id="btnOcrWin"'));
  assert.ok(publicAllConsoleJs.includes("job_upsert"));
  assert.ok(publicAllConsoleJs.includes("apPending"));
  assert.ok(publicAllConsoleJs.includes("apHistory"));
  assert.ok(publicAllConsoleJs.includes("externalServersState"));
  assert.ok(publicAllConsoleJs.includes("external-servers/reload"));
  assert.ok(publicAllConsoleJs.includes("https://mcp.context7.com/mcp"));
  assert.ok(publicAllConsoleJs.includes("applyContext7Preset"));
  assert.ok(publicHtml.includes("ops-strip"));
  assert.ok(publicHtml.includes("seg-thumb"));
  for (const token of [
    "--canvas: #08090C",
    "rgba(31, 63, 255",
    "--accent-text: #47C6FF",
    "font-weight: 590",
    "backdrop-filter: var(--glass-blur)",
    "--deck-width",
  ]) {
    assert.ok(publicCss.includes(token), `public/console.css missing functional token: ${token}`);
  }
  assert.ok(!publicHtml.includes("beamSweep") && !publicCss.includes("beamSweep"), "Avoid distracting spinning border animations");
  assert.ok(publicHeaders.includes("script-src 'self'"));
  assert.ok(publicHeaders.includes("style-src 'self'"));
  assert.ok(!publicHeaders.includes("'unsafe-inline'"), "Static Console CSP must disallow unsafe-inline");

  const oauthHtml = renderOAuthPage({
    clientId: "c1",
    deviceId: "dev_1234",
    redirectUri: "https://example.com/cb",
  });
  assert.ok(!oauthHtml.toLowerCase().includes("<script"), "OAuth page must remain zero-JS");
  assert.ok(oauthHtml.includes("specular-frame"));
  assert.ok(!oauthHtml.includes("beamSweep"), "OAuth sheet must not spin borders");
  assert.ok(oauthHtml.includes('color-scheme" content="dark"') && oauthHtml.includes("#47C6FF"));

  // Test --log-file helper: rotation (>5 MB) + timestamped stdout/stderr capture + clean close
  const logTmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "geminimcp-log-"));
  const testLogPath = path.join(logTmpDir, "nested", "client.log");
  let logger = null;
  try {
    await fs.mkdir(path.dirname(testLogPath), { recursive: true });
    await fs.writeFile(testLogPath, Buffer.alloc(5 * 1024 * 1024 + 16, "a"));
    logger = setupLogFile(testLogPath);
    assert.ok(logger && logger.path === testLogPath, "Expected setupLogFile handle");
    console.log("daemon-ready", 42);
    console.error("warn-sample");
    logger.close();
    logger = null;

    const oldStat = await fs.stat(`${testLogPath}.old`);
    assert.ok(oldStat.size > 5 * 1024 * 1024, "Expected oversized log rotated to .old");
    const newLog = await fs.readFile(testLogPath, "utf8");
    assert.ok(newLog.includes("=== GeminiMcpHub client started ==="), "Expected startup banner in log");
    assert.match(newLog, /\[\d{4}-\d{2}-\d{2}T.*\] daemon-ready 42/);
    assert.match(newLog, /\[\d{4}-\d{2}-\d{2}T.*\] \[ERROR\] warn-sample/);
  } finally {
    logger?.close();
    await fs.rm(logTmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }

  // P2 regression unit tests: CAS checkpoints, atomic edit_file(edits[])/edit_files_batch, NTFS Junction escape, Tier-0/Warm-PS
  const p2Dir = await fs.mkdtemp(path.join(os.tmpdir(), "geminimcp-p2-"));
  try {
    // 1) CAS checkpoints dedup (>95%) + truncated index.jsonl crash recovery + restore
    const chkDir = path.join(p2Dir, "chk");
    const chkWs = path.join(p2Dir, "chk-ws");
    await fs.mkdir(chkWs, { recursive: true });
    const chkTarget = path.join(chkWs, "dup.txt");
    const dupPayload = Buffer.from("repeated-checkpoint-content\n".repeat(400), "utf-8"); // > 4KB gzip CAS
    await fs.writeFile(chkTarget, dupPayload);
    const ids = [];
    for (let i = 0; i < 100; i++) {
      ids.push(
        await captureCheckpoint({
          checkpointsDir: chkDir,
          tool: "edit_file",
          filePath: chkTarget,
          existed: true,
          kind: "file",
          contentBuffer: dupPayload,
        })
      );
    }
    const blobFiles = await fs.readdir(path.join(chkDir, "blobs"));
    assert.equal(blobFiles.length, 1, `Expected 1 deduplicated CAS blob, got ${blobFiles.length}`);
    await fs.appendFile(path.join(chkDir, "index.jsonl"), '{"id":"chk_broken_half_line', "utf-8");
    const listedChk = await listCheckpoints({ checkpointsDir: chkDir, limit: 10 });
    assert.equal(listedChk.length, 10, "Truncated index.jsonl line must not break listing");
    await fs.writeFile(chkTarget, "corrupted-later");
    const restRes = await restoreCheckpoint({
      checkpointsDir: chkDir,
      checkpointId: ids[99],
      workspaces: [{ path: chkWs, enabled: true }],
    });
    assert.equal(restRes.ok, true);
    assert.equal((await fs.readFile(chkTarget, "utf-8")), dupPayload.toString("utf-8"));

    // 2) edit_file(edits[]) atomic multi-hunk + edit_files_batch 2-phase commit
    const editWs = path.join(p2Dir, "edit-ws");
    await fs.mkdir(editWs, { recursive: true });
    const editState = { mode: "auto", workspaces: [{ path: editWs, enabled: true }], checkpointsDir: chkDir };
    const f1 = path.join(editWs, "a.txt");
    const f2 = path.join(editWs, "b.txt");
    await fs.writeFile(f1, "alpha\nbeta\ngamma\n", "utf-8");
    await fs.writeFile(f2, "one\ntwo\n", "utf-8");

    await assert.rejects(
      executeTool("edit_file", { path: "a.txt", edits: [{ target: "alpha", replacement: "ALPHA" }, { target: "missing", replacement: "X" }] }, editState),
      /not found/
    );
    assert.equal(await fs.readFile(f1, "utf-8"), "alpha\nbeta\ngamma\n", "Failed multi-hunk edit_file must leave disk unchanged");

    const okMulti = await executeTool(
      "edit_file",
      { path: "a.txt", edits: [{ target: "alpha", replacement: "ALPHA" }, { target: "gamma", replacement: "GAMMA" }] },
      editState
    );
    assert.equal(okMulti.ok, true);
    assert.equal(await fs.readFile(f1, "utf-8"), "ALPHA\nbeta\nGAMMA\n");

    await assert.rejects(
      executeTool(
        "edit_files_batch",
        {
          files: [
            { path: "a.txt", target: "ALPHA", replacement: "ROLLBACK_GUARD" },
            { path: "b.txt", target: "does_not_exist", replacement: "Y" },
          ],
        },
        editState
      ),
      /not found/
    );
    assert.equal(await fs.readFile(f1, "utf-8"), "ALPHA\nbeta\nGAMMA\n", "Failed edit_files_batch must leave ALL files unchanged");

    const okBatchEdit = await executeTool(
      "edit_files_batch",
      {
        files: [
          { path: "a.txt", target: "ALPHA", replacement: "A1" },
          { path: "b.txt", target: "two", replacement: "TWO" },
        ],
      },
      editState
    );
    assert.equal(okBatchEdit.ok, true);
    assert.equal(await fs.readFile(f1, "utf-8"), "A1\nbeta\nGAMMA\n");
    assert.equal(await fs.readFile(f2, "utf-8"), "one\nTWO\n");

    // 3) NTFS Junction (win32 mklink /J) / symlink escape blocked in find_files, grep_search, project_tree
    const juncWs = path.join(p2Dir, "junc-ws");
    const juncOut = path.join(p2Dir, "junc-outside");
    await fs.mkdir(juncWs, { recursive: true });
    await fs.mkdir(juncOut, { recursive: true });
    await fs.writeFile(path.join(juncWs, "safe.txt"), "INSIDE_SAFE\n", "utf-8");
    await fs.writeFile(path.join(juncOut, "leak.txt"), "OUTSIDE_LEAK_SECRET\n", "utf-8");
    const linkDest = path.join(juncWs, "escape-link");
    let linkCreated = false;
    if (process.platform === "win32") {
      const mk = spawnSync("cmd", ["/c", "mklink", "/J", linkDest, juncOut], { windowsHide: true });
      linkCreated = mk.status === 0;
    } else {
      await fs.symlink(juncOut, linkDest, "dir").then(() => { linkCreated = true; }).catch(() => {});
    }
    if (linkCreated) {
      const juncState = { mode: "auto", workspaces: [{ path: juncWs, enabled: true }], checkpointsDir: chkDir };
      const jFind = await executeTool("find_files", { path: ".", pattern: "*.txt" }, juncState);
      const jGrep = await executeTool("grep_search", { path: ".", pattern: "OUTSIDE_LEAK_SECRET" }, juncState);
      const jTree = await executeTool("project_tree", { path: ".", max_depth: 3 }, juncState);
      assert.ok(!jFind.text.includes("leak.txt"), "Junction escape leaked in find_files");
      assert.ok(!jGrep.text.includes("OUTSIDE_LEAK_SECRET"), "Junction escape leaked in grep_search");
      assert.ok(!jTree.text.includes("leak.txt"), "Junction escape leaked in project_tree");
    }

    // 4) Tier 0 npm -v without EINVAL + native read-only commands (no warm shell)
    const npmRes = await executeTool("run_command", { command: "npm -v" }, editState);
    assert.equal(npmRes.ok, true, `npm -v failed: ${npmRes.text}`);
    assert.equal(npmRes.meta?.tier, "tier0-direct");
    const warm1 = await executeTool("run_command", { command: "echo p2-warm-1" }, editState);
    assert.equal(warm1.ok, true);
    assert.equal(warm1.meta?.tier, "native");
    const warmPwd = await executeTool("run_command", { command: "pwd" }, editState);
    assert.equal(warmPwd.ok, true);
    assert.equal(warmPwd.meta?.tier, "native");
    assert.ok(warmPwd.text.toLowerCase().includes(path.basename(editWs).toLowerCase()));

    // Regression: >130-char Windows cwd must not be truncated with '...'
    const longLeaf = "tail-marker-seg-99";
    const longSubDir = path.join(
      editWs,
      "long-cwd-segment-alpha-0123456789",
      "long-cwd-segment-beta-0123456789",
      "long-cwd-segment-gamma-0123456789",
      longLeaf
    );
    await fs.mkdir(longSubDir, { recursive: true });
    assert.ok(longSubDir.length > 130, `Expected >130 char test path, got ${longSubDir.length}`);
    const longPwd = await executeTool("run_command", { command: "pwd", cwd: longSubDir }, editState);
    assert.equal(longPwd.ok, true, `long-path pwd failed: ${longPwd.text}`);
    assert.equal(longPwd.meta?.tier, "native");
    assert.ok(
      longPwd.text.toLowerCase().includes(longLeaf.toLowerCase()),
      `Expected untruncated long path tail '${longLeaf}', got: ${longPwd.text}`
    );
    assert.ok(!longPwd.text.includes("..."), `Long path pwd output must not be ellipsis-truncated: ${longPwd.text}`);

    // 5) Anti-redaction writeback guard unit checks
    assert.equal(countRedactedPlaceholders("a [REDACTED] b [REDACTED_PRIVATE_KEY]"), 2);
    assert.throws(
      () => assertNoNewRedactedPlaceholders("api_key=real", "api_key=[REDACTED]", "cfg.txt"),
      /REDACTED/
    );
    assertNoNewRedactedPlaceholders("note: [REDACTED]\nx=1", "note: [REDACTED]\nx=2", "cfg.txt");

    // 6) Workspace write-fence & readOnly unit checks (nested deepest root, forbiddenPaths > allowedWriteGlobs)
    const cleanWsList = sanitizeWorkspaces([
      { path: "D:\\repo", enabled: true, readOnly: false, allowedWriteGlobs: ["src/**", "docs/*.md"], forbiddenPaths: ["src/secret/**", "*.lock"] },
      { path: "D:\\repo\\vendor", enabled: true, readOnly: true },
      { path: "", enabled: true },
    ]);
    assert.equal(cleanWsList.length, 2);
    assert.equal(checkWorkspaceWritePolicy("D:\\repo\\src\\index.mjs", cleanWsList, { caseInsensitive: true }).allowed, true);
    assert.equal(checkWorkspaceWritePolicy("D:\\repo\\README.md", cleanWsList, { caseInsensitive: true }).code, "OUTSIDE_WRITE_FENCE");
    assert.equal(checkWorkspaceWritePolicy("D:\\repo\\src\\secret\\key.txt", cleanWsList, { caseInsensitive: true }).code, "FORBIDDEN_PATH");
    assert.equal(checkWorkspaceWritePolicy("D:\\repo\\src\\app.lock", cleanWsList, { caseInsensitive: true }).code, "FORBIDDEN_PATH");
    assert.equal(checkWorkspaceWritePolicy("D:\\repo\\vendor\\lib.js", cleanWsList, { caseInsensitive: true }).code, "WORKSPACE_READONLY");

    // 7) Code outline extractor unit checks (JS/TS, Python, Rust)
    const jsOutline = extractCodeOutline(
      [
        "// function fakeComment() {}",
        'const fakeStr = "class FakeInString {}";',
        "export async function greet(name) {",
        "  return name;",
        "}",
        "export class Widget {",
        "  render() {",
        "    return 1;",
        "  }",
        "}",
      ].join("\n"),
      ".js"
    );
    assert.equal(jsOutline.length, 3);
    assert.equal(jsOutline[0].line, 3);
    assert.equal(jsOutline[0].endLine, 5);
    assert.equal(jsOutline[1].line, 6);
    assert.equal(jsOutline[1].endLine, 10);
    assert.equal(jsOutline[2].line, 7);
    assert.equal(jsOutline[2].endLine, 9);

    const pyOutline = extractCodeOutline(
      [
        "class Engine:",
        "    def run(self, x):",
        "        return x + 1",
        "",
        "def helper():",
        "    pass",
      ].join("\n"),
      ".py"
    );
    assert.equal(pyOutline.length, 3);
    assert.deepEqual(
      pyOutline.map((e) => [e.line, e.endLine]),
      [[1, 3], [2, 3], [5, 6]]
    );

    const rsOutline = extractCodeOutline(
      [
        "pub struct Config {",
        "    pub port: u16,",
        "}",
        "impl Config {",
        "    pub fn new() -> Self {",
        "        Self { port: 80 }",
        "    }",
        "}",
      ].join("\n"),
      ".rs"
    );
    assert.equal(rsOutline.length, 3);
    assert.deepEqual(
      rsOutline.map((e) => [e.line, e.endLine]),
      [[1, 3], [4, 8], [5, 7]]
    );
  } finally {
    stopToolsSubsystem();
    await fs.rm(p2Dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

async function main() {
  await runUnitChecks();
  console.log("[0/7] Unit checks (risk allowlist, crypto & sensitive path guard) passed");

  const PORT = await getFreePort();
  const BASE = `http://127.0.0.1:${PORT}`;
  const vars = await loadDevVars();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gemini-mcp-e2e-"));
  const persistDir = path.join(tmpDir, "wrangler-state");
  const wsDir = path.join(tmpDir, "workspace");
  const outsideDir = path.join(tmpDir, "outside");
  const roRootDir = path.join(tmpDir, "ro-ref-root");
  const unauthRootDir = path.join(tmpDir, "unauth-remote-root");
  const localWsFile = path.join(tmpDir, "local-workspaces.json");
  const cfgPath = path.join(tmpDir, "client-config.json");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(outsideDir, { recursive: true });
  await fs.mkdir(roRootDir, { recursive: true });
  await fs.mkdir(unauthRootDir, { recursive: true });
  await fs.writeFile(path.join(wsDir, "sample.txt"), "hello world\nline two\n", "utf-8");
  await fs.writeFile(path.join(outsideDir, "secret.txt"), "TOP_SECRET_MARKER\n", "utf-8");
  await fs.writeFile(path.join(unauthRootDir, "unauth-secret.txt"), "UNAUTHORIZED_ROOT_MARKER\n", "utf-8");
  // Explicitly pre-authorize only wsDir (rw) and roRootDir (ro); never authorize tmpDir or unauthRootDir.
  await fs.writeFile(
    localWsFile,
    JSON.stringify(
      [
        { path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] },
        { path: roRootDir, enabled: true, readOnly: true, allowedWriteGlobs: [], forbiddenPaths: [] },
      ],
      null,
      2
    ),
    "utf-8"
  );

  const wranglerScript = path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");
  const wranglerProc = spawn(
    process.execPath,
    [wranglerScript, "dev", "--port", String(PORT), "--persist-to", persistDir, "--local-protocol", "http"],
    { cwd: ROOT, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] }
  );

  let logs = "";
  wranglerProc.stdout.on("data", (d) => (logs += d.toString()));
  wranglerProc.stderr.on("data", (d) => (logs += d.toString()));

  let clientHandle = null;
  try {
    await waitForHealth(BASE);
    console.log("[1/7] wrangler dev healthy");

    // Security headers, brand check, /favicon.ico & malformed request handling
    const homeRes = await fetch(`${BASE}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get("x-frame-options"), "DENY");
    assert.equal(homeRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(homeRes.headers.get("referrer-policy"), "same-origin");
    assert.ok((homeRes.headers.get("content-security-policy") || "").includes("frame-ancestors 'none'"));
    const homeHtml = await homeRes.text();
    assert.ok(homeHtml.includes("GmnPort"));
    assert.ok(!homeHtml.includes("GeminiMcpHub"));
    assert.ok(!homeHtml.includes("A-T0-Gemini_Mcp"));
    assert.ok(!homeHtml.includes("Cloudflare Workers + WSS 远端网关"));
    assert.ok(homeHtml.includes('id="devNameForm"'));
    assert.ok(homeHtml.includes('id="btnEditDevName"'));

    const favRes = await fetch(`${BASE}/favicon.ico`);
    assert.equal(favRes.status, 200);
    assert.ok((favRes.headers.get("content-type") || "").includes("image/svg+xml"));
    const svg = await favRes.text();
    assert.ok(svg.includes("<svg"));
    const iconHref = homeHtml.match(/<link rel="icon"[^>]+href="([^"]+)"/)?.[1];
    assert.match(iconHref, /^\/favicon\.ico\?v=.+/);
    assert.equal(await (await fetch(BASE + iconHref)).text(), svg);
    const favHead = await fetch(`${BASE}/favicon.ico`, { method: "HEAD" });
    assert.equal(favHead.status, 200);

    const badCookieRes = await fetch(`${BASE}/api/admin/devices`, {
      headers: { Cookie: "gemini_mcp_session=%E0%A4%A" },
    });
    assert.equal(badCookieRes.status, 401);

    const badLoginJson = await fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{broken",
    });
    assert.equal(badLoginJson.status, 400);

    const nullLoginJson = await fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "null",
    });
    assert.equal(nullLoginJson.status, 400);

    // 1. Start local Node client
    clientHandle = await runClient({
      url: BASE,
      token: vars.CLIENT_TOKEN,
      name: "e2e-pc",
      config: cfgPath,
      workspace: wsDir,
      workspacesFile: localWsFile,
      servers: "none",
    });
    const { deviceId, mcpUrl, deviceSecret } = clientHandle.cfg;
    let gwToken = clientHandle.cfg.gatewayToken;
    assert.ok(deviceId && mcpUrl && gwToken && deviceSecret);

    // Cross-device credential isolation: valid CLIENT_TOKEN with wrong deviceSecret must be rejected
    const hijackReg = await fetch(`${BASE}/api/client/register`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Client-Token": vars.CLIENT_TOKEN,
      },
      body: JSON.stringify({ deviceId, deviceSecret: "wrong-secret", name: "hijacker" }),
    });
    assert.equal(hijackReg.status, 403);

    const badWsStatus = await rawHttpUpgrade(`${BASE}/ws/client`, {
      "X-Client-Token": vars.CLIENT_TOKEN,
      "X-Device-Id": deviceId,
      "X-Device-Secret": "wrong-secret",
    });
    assert.equal(badWsStatus, 403);

    // Admin login + device online state
    const loginRes = await fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: vars.ADMIN_PASSWORD }),
    });
    assert.equal(loginRes.status, 200);
    let cookie = loginRes.headers.get("set-cookie").split(";")[0];

    let online = false;
    for (let i = 0; i < 20; i++) {
      const st = await fetch(`${BASE}/api/admin/devices/${deviceId}`, { headers: { Cookie: cookie } }).then((r) => r.json());
      if (st.state?.online && st.state?.workspaces?.length) {
        assert.equal(st.state.mode, "readonly", "Newly registered device must default to readonly");
        assert.equal(st.device.gateway_token, undefined, "gateway_token must not be exposed in admin API");
        assert.equal(st.device.device_secret, undefined, "device_secret must not be exposed in admin API");
        assert.equal(st.device.has_gateway_token, true, "has_gateway_token must be true");
        online = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 250));
    }
    assert.ok(online, "Client did not register online in RelayHub");
    const initAutoRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });
    assert.equal(initAutoRes.status, 200);
    console.log("[2/7] Local Node client connected, readonly default & per-device secret isolation verified");

    // 2. OAuth 2.1 strict validation + Discovery + 401 challenge + PKCE S256 + refresh_token
    const headUnauth = await fetch(mcpUrl, { method: "HEAD" });
    assert.equal(headUnauth.status, 401);
    assert.ok(headUnauth.headers.get("www-authenticate").includes("oauth-protected-resource"));

    const unauthRes = await fetch(mcpUrl, { method: "POST", body: "{}" });
    assert.equal(unauthRes.status, 401);
    assert.ok(unauthRes.headers.get("www-authenticate").includes("oauth-protected-resource"));

    const asMeta = await fetch(`${BASE}/.well-known/oauth-authorization-server/mcp/${deviceId}`).then((r) => r.json());
    assert.equal(asMeta.token_endpoint, `${BASE}/oauth/token`);
    assert.ok(asMeta.grant_types_supported.includes("refresh_token"));

    // Reject disallowed redirect_uri in DCR
    const badDcr = await fetch(asMeta.registration_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "evil", redirect_uris: ["http://evil.example/cb"] }),
    });
    assert.equal(badDcr.status, 400);

    const regCli = await fetch(asMeta.registration_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "e2e-gemini", redirect_uris: ["https://example.com/cb"] }),
    }).then((r) => r.json());
    assert.ok(regCli.client_id);

    // Unauthenticated GET /oauth/authorize must NOT leak deviceId and must reject invalid params
    const leakCheck = await fetch(`${BASE}/oauth/authorize`);
    assert.equal(leakCheck.status, 400);
    const leakBody = await leakCheck.text();
    assert.ok(!leakBody.includes(deviceId), "GET /oauth/authorize must not leak registered device_id");

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = sha256B64Url(verifier);

    // Reject plain PKCE & unregistered redirect_uri
    const plainCheck = await fetch(
      `${BASE}/oauth/authorize?client_id=${encodeURIComponent(regCli.client_id)}&redirect_uri=${encodeURIComponent("https://example.com/cb")}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=plain`
    );
    assert.equal(plainCheck.status, 400);

    const openRedirDeny = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      body: new URLSearchParams({
        decision: "deny",
        client_id: regCli.client_id,
        device_id: deviceId,
        redirect_uri: "https://attacker.example/steal",
        code_challenge: challenge,
        code_challenge_method: "S256",
      }),
    });
    assert.equal(openRedirDeny.status, 400);

    // Valid GET /oauth/authorize without device_id must not leak deviceId and must not set form-action 'self'
    const validGetAuth = await fetch(
      `${BASE}/oauth/authorize?client_id=${encodeURIComponent(regCli.client_id)}&redirect_uri=${encodeURIComponent("https://example.com/cb")}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`
    );
    assert.equal(validGetAuth.status, 200);
    assert.ok(!(validGetAuth.headers.get("content-security-policy") || "").includes("form-action 'self'"));
    assert.ok(!(await validGetAuth.text()).includes(deviceId));

    // S4: Unknown deviceId & wrong secret must return unified 403 error message
    const unknownDevAuth = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      body: new URLSearchParams({
        decision: "approve",
        client_id: regCli.client_id,
        device_id: "non_existent_dev_999",
        redirect_uri: "https://example.com/cb",
        code_challenge: challenge,
        code_challenge_method: "S256",
        secret: "bad",
      }),
    });
    assert.equal(unknownDevAuth.status, 403);
    const unknownDevHtml = await unknownDevAuth.text();
    assert.ok(unknownDevHtml.includes("设备 ID 无效或认证凭据错误"));

    // Issue a code and test redirect_uri mismatch on token exchange (also consumes code)
    const authForm = new URLSearchParams({
      decision: "approve",
      client_id: regCli.client_id,
      device_id: deviceId,
      redirect_uri: "https://example.com/cb",
      state: "xyz123",
      code_challenge: challenge,
      code_challenge_method: "S256",
      scope: "mcp",
      secret: gwToken,
    });
    const probeAuthRes = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      body: authForm,
      redirect: "manual",
    });
    assert.equal(probeAuthRes.status, 302);
    const probeCode = new URL(probeAuthRes.headers.get("location")).searchParams.get("code");

    const omitRedirTok = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: probeCode,
        client_id: regCli.client_id,
        code_verifier: verifier,
      }),
    });
    assert.equal(omitRedirTok.status, 400);

    // Re-issue valid code & exchange properly
    const authRes = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      body: authForm,
      redirect: "manual",
    });
    assert.equal(authRes.status, 302);
    const loc = new URL(authRes.headers.get("location"));
    const authCode = loc.searchParams.get("code");
    assert.equal(loc.searchParams.get("state"), "xyz123");
    assert.ok(authCode);

    const tokRes = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: authCode,
        client_id: regCli.client_id,
        redirect_uri: "https://example.com/cb",
        code_verifier: verifier,
      }),
    }).then((r) => r.json());
    assert.ok(tokRes.access_token);
    assert.ok(tokRes.access_token.startsWith("gmcp_at_v2."), "OAuth exchange should issue stateless gmcp_at_v2 token");
    assert.ok(tokRes.refresh_token, "refresh_token must be returned for Google account linking");

    const headAuth = await fetch(mcpUrl, {
      method: "HEAD",
      headers: { Authorization: `Bearer ${tokRes.access_token}` },
    });
    assert.equal(headAuth.status, 200);

    const refreshed = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokRes.refresh_token,
      }),
    }).then((r) => r.json());
    assert.ok(refreshed.access_token);

    // Confidential DCR client (e.g., Gemini Account Linking with 6 Google redirect URIs + client_secret_post + no PKCE)
    assert.equal(asMeta.authorization_response_iss_parameter_supported, true);
    assert.equal(loc.searchParams.get("iss"), BASE);

    const googleRedirectUris = [
      "https://oauth-redirect.googleusercontent.com/r/user_bound_mcp_1",
      "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_mcp_1",
      "https://oauth-redirect-test.googleusercontent.com/r/user_bound_mcp_1",
      "https://oauth-redirect.googleusercontent.com/a/user_bound_mcp_1",
      "https://oauth-redirect-sandbox.googleusercontent.com/a/user_bound_mcp_1",
      "https://oauth-redirect-test.googleusercontent.com/a/user_bound_mcp_1",
    ];
    const confRegRes = await fetch(asMeta.registration_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Gemini Connected App",
        redirect_uris: googleRedirectUris,
        token_endpoint_auth_method: "client_secret_post",
      }),
    });
    assert.equal(confRegRes.status, 201);
    const confCli = await confRegRes.json();
    assert.ok(confCli.client_id && confCli.client_secret);
    assert.equal(confCli.token_endpoint_auth_method, "client_secret_post");

    const confAuthForm = new URLSearchParams({
      decision: "approve",
      client_id: confCli.client_id,
      device_id: deviceId,
      redirect_uri: googleRedirectUris[0],
      state: "g_state_1",
      secret: gwToken,
    });
    const confAuthBad = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      body: confAuthForm,
      redirect: "manual",
    });
    assert.equal(confAuthBad.status, 302);
    const confLocBad = new URL(confAuthBad.headers.get("location"));
    assert.equal(confLocBad.searchParams.get("iss"), BASE);
    const badSecretTok = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: confLocBad.searchParams.get("code"),
        client_id: confCli.client_id,
        client_secret: "wrong-client-secret",
        redirect_uri: googleRedirectUris[0],
      }),
    });
    assert.equal(badSecretTok.status, 401);

    const confAuthOk = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      body: confAuthForm,
      redirect: "manual",
    });
    assert.equal(confAuthOk.status, 302);
    const confCode = new URL(confAuthOk.headers.get("location")).searchParams.get("code");
    const confTok = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: confCode,
        client_id: confCli.client_id,
        client_secret: confCli.client_secret,
        redirect_uri: googleRedirectUris[0],
      }),
    }).then((r) => r.json());
    assert.ok(confTok.access_token && confTok.refresh_token);

    // Confidential DCR refresh_token must require and validate client_secret
    const confRefreshMissing = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: confTok.refresh_token,
      }),
    });
    assert.equal(confRefreshMissing.status, 401);

    const confRefreshWrong = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: confTok.refresh_token,
        client_id: confCli.client_id,
        client_secret: "wrong-client-secret",
      }),
    });
    assert.equal(confRefreshWrong.status, 401);

    const confRefreshOk = await fetch(asMeta.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: confTok.refresh_token,
        client_id: confCli.client_id,
        client_secret: confCli.client_secret,
      }),
    }).then((r) => r.json());
    assert.ok(confRefreshOk.access_token);

    // OAuth popup warning banner on Sec-Fetch-Site: none vs cross-site + GmnPort brand
    const googleAuthGetUrl =
      `${BASE}/oauth/authorize?client_id=${encodeURIComponent(confCli.client_id)}` +
      `&redirect_uri=${encodeURIComponent(googleRedirectUris[0])}&response_type=code`;
    const noneFetchAuthRes = await fetch(googleAuthGetUrl, { headers: { "Sec-Fetch-Site": "none" } });
    assert.equal(noneFetchAuthRes.status, 200);
    const noneFetchHtml = await noneFetchAuthRes.text();
    assert.ok(noneFetchHtml.includes(`href="${iconHref}"`));
    assert.ok(noneFetchHtml.includes('<div class="warn-banner">'));
    assert.ok(noneFetchHtml.includes("GmnPort"));
    assert.ok(!noneFetchHtml.includes("GeminiMcpHub"));
    assert.ok(!noneFetchHtml.includes("A-T0-Gemini_Mcp"));

    const crossSiteAuthRes = await fetch(googleAuthGetUrl, { headers: { "Sec-Fetch-Site": "cross-site" } });
    assert.equal(crossSiteAuthRes.status, 200);
    assert.ok(!(await crossSiteAuthRes.text()).includes('<div class="warn-banner">'));

    console.log("[3/7] OAuth 2.1 strict validation, PKCE S256, confidential DCR & refresh_token passed");

    // 3. MCP compatibility + tools + sandbox + Junction escape + delete root + workspace clear
    const optRes = await fetch(mcpUrl, { method: "OPTIONS" });
    assert.equal(optRes.status, 204);
    assert.ok((optRes.headers.get("access-control-allow-headers") || "").includes("MCP-Protocol-Version"));

    const getMcpRes = await fetch(mcpUrl, {
      method: "GET",
      headers: { Authorization: `Bearer ${tokRes.access_token}`, Accept: "text/event-stream" },
    });
    assert.equal(getMcpRes.status, 405);

    const pingRes = await mcpCall(mcpUrl, tokRes.access_token, 100, "ping");
    assert.deepEqual(pingRes.result, {});

    const badRpcRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokRes.access_token}` },
      body: "null",
    });
    assert.equal(badRpcRes.status, 400);

    const init = await mcpCall(mcpUrl, tokRes.access_token, 1, "initialize", {
      protocolVersion: "2025-11-25",
    });
    assert.equal(init.result.serverInfo.name, "GeminiMcpHub");
    assert.equal(init.result.protocolVersion, "2025-11-25");
    assert.ok(SUPPORTED_MCP_PROTOCOL_VERSIONS.includes("2025-06-18"));

    const initCompat = await mcpCall(mcpUrl, tokRes.access_token, 1001, "initialize", {
      protocolVersion: "2025-06-18",
    });
    assert.equal(initCompat.result.protocolVersion, "2025-06-18");

    const initial = await mcpCall(mcpUrl, tokRes.access_token, 2, "tools/list");
    assert.equal(initial.result.tools.length, 14);
    const initialNames = initial.result.tools.map(t => t.name);
    for (const name of ["grep_search", "find_files", "project_tree", "list_dir", "edit_file"]) assert.ok(!initialNames.includes(name));
    for (const name of ["search_batch", "edit_files_batch", "git_diff", "code_outline", "code_diagnostics"]) assert.ok(initialNames.includes(name));
    const list = await mcpCall(mcpUrl + "?schemaMode=compat", tokRes.access_token, 20002, "tools/list");
    assert.equal(list.result.tools.length, 19);
    const findTool = list.result.tools.find((t) => t.name === "find_files");
    const delTool = list.result.tools.find((t) => t.name === "delete_file");
    const batchReadTool = list.result.tools.find((t) => t.name === "read_files_batch");
    const batchSearchTool = list.result.tools.find((t) => t.name === "search_batch");
    const checkpointsTool = list.result.tools.find((t) => t.name === "checkpoints");
    const gitDiffTool = list.result.tools.find((t) => t.name === "git_diff");
    const codeOutlineTool = list.result.tools.find((t) => t.name === "code_outline");
    const codeDiagTool = list.result.tools.find((t) => t.name === "code_diagnostics");
    assert.ok(findTool && findTool.annotations?.readOnlyHint === true);
    assert.ok(delTool && delTool.annotations?.destructiveHint === true);
    assert.ok(batchReadTool && batchReadTool.annotations?.readOnlyHint === true);
    assert.ok(batchSearchTool && batchSearchTool.annotations?.readOnlyHint === true);
    assert.ok(checkpointsTool && checkpointsTool.annotations?.destructiveHint === true);
    assert.ok(gitDiffTool && gitDiffTool.annotations?.readOnlyHint === true);
    assert.ok(codeOutlineTool && codeOutlineTool.annotations?.readOnlyHint === true);
    // P1-01: code_diagnostics runs project checkers in writable workspaces so readOnlyHint is false
    assert.ok(codeDiagTool && codeDiagTool.annotations?.readOnlyHint === false);

    const writeR = await mcpCall(mcpUrl, tokRes.access_token, 3, "tools/call", {
      name: "write_file",
      arguments: { path: "created.txt", content: "alpha\nbeta\n" },
    });
    assert.equal(writeR.result.isError, false);

    // Prepare multi-line file and sensitive vs example files
    await fs.writeFile(path.join(wsDir, ".env"), "TOP_SECRET_ENV=DO_NOT_EXPOSE\n", "utf-8");
    await fs.writeFile(path.join(wsDir, ".env.example"), "TOP_SECRET_ENV=placeholder\n", "utf-8");
    const notesWrite = await mcpCall(mcpUrl, tokRes.access_token, 301, "tools/call", {
      name: "write_file",
      arguments: { path: "notes.txt", content: "l1\nl2\nalpha\nalpha\n$&test\n" },
    });
    assert.equal(notesWrite.result.isError, false);

    // Ambiguous edit_file must fail unless replace_all: true
    const ambigEdit = await mcpCall(mcpUrl, tokRes.access_token, 401, "tools/call", {
      name: "edit_file",
      arguments: { path: "notes.txt", target: "alpha", replacement: "beta" },
    });
    assert.equal(ambigEdit.result.isError, true);
    assert.ok(ambigEdit.result.content[0].text.includes("matched 2 times"));

    const replaceAllEdit = await mcpCall(mcpUrl, tokRes.access_token, 402, "tools/call", {
      name: "edit_file",
      arguments: { path: "notes.txt", target: "alpha", replacement: "beta_$&", replace_all: true },
    });
    assert.equal(replaceAllEdit.result.isError, false);
    const notesAfterEdit = await fs.readFile(path.join(wsDir, "notes.txt"), "utf-8");
    assert.ok(notesAfterEdit.includes("beta_$&\nbeta_$&\n"));

    const editR = await mcpCall(mcpUrl, tokRes.access_token, 4, "tools/call", {
      name: "edit_file",
      arguments: { path: "created.txt", target: "beta", replacement: "gamma" },
    });
    assert.equal(editR.result.isError, false);

    const readR = await mcpCall(mcpUrl, tokRes.access_token, 5, "tools/call", {
      name: "read_file",
      arguments: { path: "created.txt" },
    });
    assert.equal(readR.result.content[0].text, "alpha\ngamma\n");

    const readLinesR = await mcpCall(mcpUrl, tokRes.access_token, 502, "tools/call", {
      name: "read_file",
      arguments: { path: "notes.txt", start_line: 2, end_line: 4 },
    });
    assert.equal(readLinesR.result.isError, false);
    assert.ok(readLinesR.result.content[0].text.includes("[lines 2-4 of 5]"));
    assert.ok(readLinesR.result.content[0].text.includes("2: l2\n3: beta_$&\n4: beta_$&"));

    // Sensitive file protection (.env blocked on write/read/grep/find; .env.example allowed)
    const writeSensitive = await mcpCall(mcpUrl, tokRes.access_token, 503, "tools/call", {
      name: "write_file",
      arguments: { path: ".env", content: "hack=1" },
    });
    assert.equal(writeSensitive.result.isError, true);

    const writeAds = await mcpCall(mcpUrl, tokRes.access_token, 5031, "tools/call", {
      name: "write_file",
      arguments: { path: ".dev.vars::$DATA", content: "hack=1" },
    });
    assert.equal(writeAds.result.isError, true);

    const writeNamedStream = await mcpCall(mcpUrl, tokRes.access_token, 5032, "tools/call", {
      name: "write_file",
      arguments: { path: ".env:stream", content: "hack=1" },
    });
    assert.equal(writeNamedStream.result.isError, true);

    const writeDotDot = await mcpCall(mcpUrl, tokRes.access_token, 5033, "tools/call", {
      name: "write_file",
      arguments: { path: "..dotfile.txt", content: "legit-dotdot\n" },
    });
    assert.equal(writeDotDot.result.isError, false);
    const readDotDot = await mcpCall(mcpUrl, tokRes.access_token, 5034, "tools/call", {
      name: "read_file",
      arguments: { path: "..dotfile.txt" },
    });
    assert.equal(readDotDot.result.isError, false);
    assert.equal(readDotDot.result.content[0].text, "legit-dotdot\n");

    const psSubExpr = await mcpCall(mcpUrl, tokRes.access_token, 5035, "tools/call", {
      name: "run_command",
      arguments: { command: "echo (Get-Content .env)", reason: "S1 regression check" },
    });
    assert.equal(psSubExpr.result.isError, false);
    const psSubPayload = JSON.parse(psSubExpr.result.content[0].text);
    assert.equal(psSubPayload.status, "APPROVAL_REQUIRED");

    const crossKindReuse = await mcpCall(mcpUrl, tokRes.access_token, 5036, "tools/call", {
      name: "delete_file",
      arguments: { path: "notes.txt", reason: "S6 kind mismatch check", approval_id: psSubPayload.approval_id },
    });
    assert.equal(crossKindReuse.result.isError, true);
    assert.ok(crossKindReuse.result.content[0].text.includes("kind mismatch"));

    const readSensitive = await mcpCall(mcpUrl, tokRes.access_token, 504, "tools/call", {
      name: "read_file",
      arguments: { path: ".env" },
    });
    assert.equal(readSensitive.result.isError, true);

    const readExample = await mcpCall(mcpUrl, tokRes.access_token, 505, "tools/call", {
      name: "read_file",
      arguments: { path: ".env.example" },
    });
    assert.equal(readExample.result.isError, false);
    assert.ok(readExample.result.content[0].text.includes("placeholder"));

    const grepSensitive = await mcpCall(mcpUrl, tokRes.access_token, 506, "tools/call", {
      name: "grep_search",
      arguments: { pattern: "DO_NOT_EXPOSE" },
    });
    assert.equal(grepSensitive.result.content[0].text, "(no matches)");

    const findTxt = await mcpCall(mcpUrl, tokRes.access_token, 507, "tools/call", {
      name: "find_files",
      arguments: { pattern: "*.txt" },
    });
    assert.equal(findTxt.result.isError, false);
    assert.ok(findTxt.result.content[0].text.includes("created.txt"));
    assert.ok(findTxt.result.content[0].text.includes("notes.txt"));

    const findEnv = await mcpCall(mcpUrl, tokRes.access_token, 508, "tools/call", {
      name: "find_files",
      arguments: { pattern: "*.env*" },
    });
    assert.ok(findEnv.result.content[0].text.includes(".env.example"));
    assert.ok(!findEnv.result.content[0].text.split(/\r?\n/).some((l) => l.endsWith("\\.env") || l.endsWith("/.env")));

    const readTruncR = await mcpCall(mcpUrl, tokRes.access_token, 501, "tools/call", {
      name: "read_file",
      arguments: { path: "created.txt", max_bytes: 5 },
    });
    assert.ok(readTruncR.result.content[0].text.startsWith("alpha"));
    assert.ok(readTruncR.result.content[0].text.includes("truncated at 5"));

    const grepR = await mcpCall(mcpUrl, tokRes.access_token, 6, "tools/call", {
      name: "grep_search",
      arguments: { pattern: "gamma" },
    });
    assert.ok(grepR.result.content[0].text.includes("created.txt"));

    const treeR = await mcpCall(mcpUrl, tokRes.access_token, 7, "tools/call", {
      name: "project_tree",
      arguments: { path: "." },
    });
    assert.ok(treeR.result.content[0].text.includes("created.txt"));

    const escapeR = await mcpCall(mcpUrl, tokRes.access_token, 8, "tools/call", {
      name: "read_file",
      arguments: { path: "../../outside.txt" },
    });
    assert.equal(escapeR.result.isError, true);

    const delRootR = await mcpCall(mcpUrl, tokRes.access_token, 801, "tools/call", {
      name: "delete_file",
      arguments: { path: "." },
    });
    assert.equal(delRootR.result.isError, true);

    // Junction/symlink escape check in project_tree, grep_search, and auto-approved delete_file
    const linkPath = path.join(wsDir, "escape-link");
    await fs.symlink(outsideDir, linkPath, process.platform === "win32" ? "junction" : "dir");

    const treeEscape = await mcpCall(mcpUrl, tokRes.access_token, 802, "tools/call", {
      name: "project_tree",
      arguments: { path: "." },
    });
    assert.ok(!treeEscape.result.content[0].text.includes("secret.txt"), "project_tree leaked outside junction");

    const grepEscape = await mcpCall(mcpUrl, tokRes.access_token, 803, "tools/call", {
      name: "grep_search",
      arguments: { pattern: "TOP_SECRET_MARKER" },
    });
    assert.ok(!grepEscape.result.content[0].text.includes("TOP_SECRET_MARKER"), "grep_search leaked outside junction");

    // In auto mode, delete_file requires approval
    const delLinkReq = await mcpCall(mcpUrl, tokRes.access_token, 8031, "tools/call", {
      name: "delete_file",
      arguments: { path: "escape-link", reason: "remove junction" },
    });
    const delLinkApr = JSON.parse(delLinkReq.result.content[0].text);
    assert.equal(delLinkApr.status, "APPROVAL_REQUIRED");
    assert.equal(delLinkApr.kind, "delete_file");
    const delLinkDecide = await fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${delLinkApr.approval_id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ decision: "approve" }),
    });
    assert.equal(delLinkDecide.status, 200);
    const delLinkFetch = await mcpCall(mcpUrl, tokRes.access_token, 8032, "tools/call", {
      name: "delete_file",
      arguments: { path: "escape-link", approval_id: delLinkApr.approval_id },
    });
    assert.equal(delLinkFetch.result.isError, false, `Failed to delete junction link: ${delLinkFetch.result.content[0].text}`);
    assert.equal(await fs.readFile(path.join(outsideDir, "secret.txt"), "utf-8"), "TOP_SECRET_MARKER\n");

    // Rejected delete_file must preserve target file
    const delRejReq = await mcpCall(mcpUrl, tokRes.access_token, 8033, "tools/call", {
      name: "delete_file",
      arguments: { path: "notes.txt", reason: "test reject delete" },
    });
    const delRejApr = JSON.parse(delRejReq.result.content[0].text);
    assert.equal(delRejApr.status, "APPROVAL_REQUIRED");
    await fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${delRejApr.approval_id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ decision: "reject" }),
    });
    const delRejFetch = await mcpCall(mcpUrl, tokRes.access_token, 8034, "tools/call", {
      name: "delete_file",
      arguments: { path: "notes.txt", approval_id: delRejApr.approval_id },
    });
    assert.equal(delRejFetch.result.isError, true);
    assert.ok(delRejFetch.result.content[0].text.includes("rejected"));
    assert.ok((await fs.readFile(path.join(wsDir, "notes.txt"), "utf-8")).includes("l1"));

    // Empty workspaces sync check
    await fetch(`${BASE}/api/admin/devices/${deviceId}/workspaces`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ workspaces: [] }),
    });
    let clearedBlocked = false;
    for (let i = 0; i < 20; i++) {
      const r = await mcpCall(mcpUrl, tokRes.access_token, 804, "tools/call", {
        name: "read_file",
        arguments: { path: "created.txt" },
      });
      if (r.result.isError) {
        clearedBlocked = true;
        break;
      }
      await new Promise((res) => setTimeout(res, 100));
    }
    assert.ok(clearedBlocked, "Clearing all workspaces did not sync to local client");

    await fetch(`${BASE}/api/admin/devices/${deviceId}/workspaces`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ workspaces: [{ path: wsDir, enabled: true }] }),
    });
    let restoredOk = false;
    for (let i = 0; i < 20; i++) {
      const r = await mcpCall(mcpUrl, tokRes.access_token, 805, "tools/call", {
        name: "read_file",
        arguments: { path: "created.txt" },
      });
      if (!r.result.isError) {
        restoredOk = true;
        break;
      }
      await new Promise((res) => setTimeout(res, 100));
    }
    assert.ok(restoredOk, "Restoring workspace did not sync to local client");

    // Truncation notices for grep_search / find_files, >200 KB slice read_file, and >5 MB edit_file guard
    const grepTrunc = await mcpCall(mcpUrl, tokRes.access_token, 806, "tools/call", {
      name: "grep_search",
      arguments: { pattern: "alpha|l1", max_results: 1 },
    });
    assert.ok(grepTrunc.result.content[0].text.includes("... [truncated: max_results reached"));

    const findTrunc = await mcpCall(mcpUrl, tokRes.access_token, 807, "tools/call", {
      name: "find_files",
      arguments: { pattern: "*.txt", max_results: 1 },
    });
    assert.ok(findTrunc.result.content[0].text.includes("... [truncated: max_results reached"));

    const bigSliceLines = Array.from(
      { length: 5200 },
      (_, idx) => `line-${idx + 1}-0123456789012345678901234567890123456789`
    ).join("\n");
    await fs.writeFile(path.join(wsDir, "big-slice.txt"), bigSliceLines, "utf-8");
    const deepRead = await mcpCall(mcpUrl, tokRes.access_token, 808, "tools/call", {
      name: "read_file",
      arguments: { path: "big-slice.txt", start_line: 5195, end_line: 5200 },
    });
    assert.equal(deepRead.result.isError, false);
    assert.ok(deepRead.result.content[0].text.includes("5195: line-5195-"));
    await fs.rm(path.join(wsDir, "big-slice.txt"), { force: true });

    await fs.writeFile(path.join(wsDir, "too-big.txt"), Buffer.alloc(5 * 1024 * 1024 + 64, "x"));
    const tooBigEdit = await mcpCall(mcpUrl, tokRes.access_token, 809, "tools/call", {
      name: "edit_file",
      arguments: { path: "too-big.txt", target: "xxx", replacement: "yyy" },
    });
    assert.equal(tooBigEdit.result.isError, true);
    assert.ok(tooBigEdit.result.content[0].text.includes("File too large for edit_file"));
    await fs.rm(path.join(wsDir, "too-big.txt"), { force: true });

    // Bounded-concurrency grep_search & find_files regression check across nested subdirs
    const treeRoot = path.join(wsDir, "batch-tree");
    for (let d = 0; d < 4; d++) {
      const subDir = path.join(treeRoot, `dir-${d}`);
      await fs.mkdir(subDir, { recursive: true });
      for (let f = 0; f < 8; f++) {
        await fs.writeFile(path.join(subDir, `item-${f}.txt`), `BATCH_HIT_${d}_${f}\n`, "utf-8");
      }
    }
    await fs.writeFile(path.join(treeRoot, ".env"), "BATCH_HIT_SECRET=1\n", "utf-8");
    await fs.symlink(outsideDir, path.join(treeRoot, "outside-link"), process.platform === "win32" ? "junction" : "dir");

    const batchGrepExact = await mcpCall(mcpUrl, tokRes.access_token, 810, "tools/call", {
      name: "grep_search",
      arguments: { path: "batch-tree", pattern: "BATCH_HIT_", max_results: 32 },
    });
    assert.equal(batchGrepExact.result.isError, false);
    const grepExactText = batchGrepExact.result.content[0].text;
    assert.equal((grepExactText.match(/BATCH_HIT_/g) || []).length, 32);
    assert.ok(!grepExactText.includes("BATCH_HIT_SECRET"));
    assert.ok(!grepExactText.includes("... [truncated:"), "Exact max_results match must not falsely claim truncation");

    const batchGrepTrunc = await mcpCall(mcpUrl, tokRes.access_token, 811, "tools/call", {
      name: "grep_search",
      arguments: { path: "batch-tree", pattern: "BATCH_HIT_", max_results: 10 },
    });
    assert.ok(batchGrepTrunc.result.content[0].text.includes("... [truncated: max_results reached"));

    const batchFindExact = await mcpCall(mcpUrl, tokRes.access_token, 812, "tools/call", {
      name: "find_files",
      arguments: { path: "batch-tree", pattern: "*.txt", max_results: 32 },
    });
    assert.equal(batchFindExact.result.isError, false);
    const findExactText = batchFindExact.result.content[0].text;
    assert.equal(findExactText.trim().split(/\r?\n/).length, 32);
    assert.ok(!findExactText.includes("secret.txt"));
    assert.ok(!findExactText.includes("... [truncated:"));

    const batchFindTrunc = await mcpCall(mcpUrl, tokRes.access_token, 813, "tools/call", {
      name: "find_files",
      arguments: { path: "batch-tree", pattern: "*.txt", max_results: 10 },
    });
    assert.ok(batchFindTrunc.result.content[0].text.includes("... [truncated: max_results reached"));
    await fs.rm(treeRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });

    // Batch read-only tools: read_files_batch & search_batch
    const batchReadRes = await mcpCall(mcpUrl, tokRes.access_token, 814, "tools/call", {
      name: "read_files_batch",
      arguments: {
        files: [
          { path: "created.txt" },
          { path: "notes.txt", start_line: 2, end_line: 4 },
          { path: ".env" },
          { path: "missing-batch-target.txt" },
        ],
      },
    });
    assert.equal(batchReadRes.result.isError, false);
    const batchReadTxt = batchReadRes.result.content[0].text;
    assert.ok(batchReadTxt.includes("===== [1/4] created.txt =====\nalpha\ngamma"));
    assert.ok(batchReadTxt.includes("===== [2/4] notes.txt =====\n[lines 2-4 of 5]\n2: l2\n3: beta_$&"));
    assert.ok(batchReadTxt.includes("===== [3/4] .env =====\n[ERROR]"));
    assert.ok(batchReadTxt.includes("===== [4/4] missing-batch-target.txt =====\n[ERROR]"));
    assert.ok(!batchReadTxt.includes("DO_NOT_EXPOSE"));

    const emptyBatchRead = await mcpCall(mcpUrl, tokRes.access_token, 815, "tools/call", {
      name: "read_files_batch",
      arguments: { files: [] },
    });
    assert.equal(emptyBatchRead.result.isError, true);

    const overBatchRead = await mcpCall(mcpUrl, tokRes.access_token, 816, "tools/call", {
      name: "read_files_batch",
      arguments: { files: Array.from({ length: 11 }, () => ({ path: "created.txt" })) },
    });
    assert.equal(overBatchRead.result.isError, true);

    const batchSearchRes = await mcpCall(mcpUrl, tokRes.access_token, 817, "tools/call", {
      name: "search_batch",
      arguments: {
        queries: [
          { type: "tree", path: ".", max_depth: 2 },
          { type: "find", pattern: "*.txt" },
          { type: "grep", pattern: "gamma" },
        ],
      },
    });
    assert.equal(batchSearchRes.result.isError, false);
    const batchSearchTxt = batchSearchRes.result.content[0].text;
    assert.ok(batchSearchTxt.includes("===== [1/3] tree"));
    assert.ok(batchSearchTxt.includes("===== [2/3] find"));
    assert.ok(batchSearchTxt.includes("===== [3/3] grep"));
    assert.ok(batchSearchTxt.includes("created.txt"));
    assert.ok(!batchSearchTxt.includes("DO_NOT_EXPOSE"));

    const overBatchSearch = await mcpCall(mcpUrl, tokRes.access_token, 818, "tools/call", {
      name: "search_batch",
      arguments: { queries: Array.from({ length: 9 }, () => ({ type: "tree", path: "." })) },
    });
    assert.equal(overBatchSearch.result.isError, true);

    const delCreatedReq = await mcpCall(mcpUrl, tokRes.access_token, 9, "tools/call", {
      name: "delete_file",
      arguments: { path: "created.txt" },
    });
    const delCreatedApr = JSON.parse(delCreatedReq.result.content[0].text);
    assert.equal(delCreatedApr.status, "APPROVAL_REQUIRED");
    await fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${delCreatedApr.approval_id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ decision: "approve" }),
    });
    const delCreatedFetch = await mcpCall(mcpUrl, tokRes.access_token, 901, "tools/call", {
      name: "delete_file",
      arguments: { path: "created.txt", approval_id: delCreatedApr.approval_id },
    });
    assert.equal(delCreatedFetch.result.isError, false);
    console.log("[4/7] MCP tools, sensitive guard, edit guard, find_files & delete_file approval passed");

    // 4. Command allowlist, concurrent approve TOCTOU, rejection safety & timeout tree kill
    const safeCmd = await mcpCall(mcpUrl, tokRes.access_token, 10, "tools/call", {
      name: "run_command",
      arguments: { command: "echo safe-pass", risk_level: "safe" },
    });
    assert.equal(safeCmd.result.isError, false);
    assert.ok(safeCmd.result.content[0].text.includes("safe-pass"));

    const utf8Cmd = await mcpCall(mcpUrl, tokRes.access_token, 1001, "tools/call", {
      name: "run_command",
      arguments: { command: "echo 中文测试-UTF8", risk_level: "safe" },
    });
    assert.equal(utf8Cmd.result.isError, false);
    assert.ok(utf8Cmd.result.content[0].text.includes("中文测试-UTF8"));

    for (const bypassAttempt of [
      "Get-Content C:\\Windows\\win.ini",
      'node -e "console.log(1)"',
      "echo hi; echo bye",
      "powershell -e AAA",
      "ls ..",
    ]) {
      const gated = await mcpCall(mcpUrl, tokRes.access_token, 101, "tools/call", {
        name: "run_command",
        arguments: { command: bypassAttempt, risk_level: "safe" },
      });
      const parsedGate = JSON.parse(gated.result.content[0].text);
      assert.equal(parsedGate.status, "APPROVAL_REQUIRED", `Expected APPROVAL_REQUIRED for ${bypassAttempt}`);
    }

    const riskyCmd = await mcpCall(mcpUrl, tokRes.access_token, 11, "tools/call", {
      name: "run_command",
      arguments: { command: "echo risky-but-approved # rm -rf fake", risk_level: "safe", reason: "test approval" },
    });
    const aprPayload = JSON.parse(riskyCmd.result.content[0].text);
    assert.equal(aprPayload.status, "APPROVAL_REQUIRED");
    assert.ok(aprPayload.approval_id);

    // Concurrent double-approve TOCTOU check: exactly one succeeds (200) and one gets rejected (409)
    const [apResA, apResB] = await Promise.all([
      fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${aprPayload.approval_id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "approve" }),
      }),
      fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${aprPayload.approval_id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "approve" }),
      }),
    ]);
    const statuses = [apResA.status, apResB.status].sort();
    assert.deepEqual(statuses, [200, 409], `Expected [200, 409] on concurrent approve, got ${statuses}`);

    const fetchApproved = await mcpCall(mcpUrl, tokRes.access_token, 12, "tools/call", {
      name: "run_command",
      arguments: { command: "ignored", approval_id: aprPayload.approval_id },
    });
    assert.ok(fetchApproved.result.content[0].text.includes("risky-but-approved"));

    // Rejected approval must never fall through to executing args.command
    const rejCmd = await mcpCall(mcpUrl, tokRes.access_token, 120, "tools/call", {
      name: "run_command",
      arguments: { command: "echo should-never-run; echo x", risk_level: "safe" },
    });
    const rejApr = JSON.parse(rejCmd.result.content[0].text);
    const rejPost = await fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${rejApr.approval_id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ decision: "reject" }),
    });
    assert.equal(rejPost.status, 200);

    const fetchRejected = await mcpCall(mcpUrl, tokRes.access_token, 121, "tools/call", {
      name: "run_command",
      arguments: { command: "echo sneak-past", approval_id: rejApr.approval_id },
    });
    assert.equal(fetchRejected.result.isError, true);
    assert.ok(fetchRejected.result.content[0].text.includes("rejected"));

    // P3: batch_tools atomic pre-flight + SSE live approval wait + compact schema mode & legacy alias
    await fs.writeFile(path.join(wsDir, "batch-del.txt"), "to-delete\n", "utf-8");
    const gatedBatch = await mcpCall(mcpUrl, tokRes.access_token, 125, "tools/call", {
      name: "batch_tools",
      arguments: {
        reason: "测试原子预检",
        steps: [
          { tool: "write_file", arguments: { path: "batch-atom.txt", content: "atom-ok\n" } },
          { tool: "delete_file", arguments: { path: "batch-del.txt", reason: "测试删除" } },
        ],
      },
    });
    const batchApr = JSON.parse(gatedBatch.result.content[0].text);
    assert.equal(batchApr.status, "APPROVAL_REQUIRED");
    assert.equal(
      await fs.access(path.join(wsDir, "batch-atom.txt")).then(() => true).catch(() => false),
      false,
      "Atomic batch pre-flight must NOT run step 1 (write_file) when step 2 requires approval"
    );
    const batchAprRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${batchApr.approval_id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ decision: "approve" }),
    });
    assert.equal(batchAprRes.status, 200);
    const batchFetch = await mcpCall(mcpUrl, tokRes.access_token, 126, "tools/call", {
      name: "batch_tools",
      arguments: { steps: [{ tool: "system_info" }], approval_id: batchApr.approval_id },
    });
    assert.equal(batchFetch.result.isError, false);
    assert.equal(await fs.readFile(path.join(wsDir, "batch-atom.txt"), "utf-8"), "atom-ok\n");
    assert.equal(await fs.access(path.join(wsDir, "batch-del.txt")).then(() => true).catch(() => false), false);

    // Safe parallel batch_tools execution without approval
    const safeBatch = await mcpCall(mcpUrl, tokRes.access_token, 127, "tools/call", {
      name: "batch_tools",
      arguments: {
        mode: "parallel",
        steps: [
          { tool: "system_info", id: "sys" },
          { tool: "read_file", arguments: { path: "batch-atom.txt" }, id: "rd" },
        ],
      },
    });
    assert.equal(safeBatch.result.isError, false);
    assert.ok(safeBatch.result.content[0].text.includes("atom-ok"));

    // SSE approval wait window: single HTTP call waits up to 25s and resolves immediately on Web Console approval
    const sseAbort = new AbortController();
    const sseReqPromise = fetch(mcpUrl, {
      method: "POST",
      signal: sseAbort.signal,
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${tokRes.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 128,
        method: "tools/call",
        params: { name: "run_command", arguments: { command: "echo sse-wait-ok; echo 2", risk_level: "safe" } },
      }),
    });
    let pendingSseAprId = "";
    for (let retry = 0; retry < 25; retry++) {
      await new Promise((r) => setTimeout(r, 80));
      const stStateRes = await fetch(`${BASE}/api/admin/devices/${deviceId}`, { headers: { Cookie: cookie } });
      const stStateJson = await stStateRes.json();
      const match = (stStateJson?.state?.approvals || []).find(
        (a) => a.status === "pending" && String(a.command || "").includes("sse-wait-ok")
      );
      if (match) {
        pendingSseAprId = match.id;
        break;
      }
    }
    assert.ok(pendingSseAprId, "Expected pending approval created by SSE request");
    const sseAprPost = await fetch(`${BASE}/api/admin/devices/${deviceId}/approvals/${pendingSseAprId}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ decision: "approve" }),
    });
    assert.equal(sseAprPost.status, 200);
    const sseResp = await sseReqPromise;
    assert.ok((sseResp.headers.get("content-type") || "").includes("text/event-stream"));
    const sseBody = await sseResp.text();
    assert.ok(sseBody.includes("notifications/progress"));
    assert.ok(sseBody.includes("sse-wait-ok"));

    // Schema slimming mode: compact (12 flat tools) + legacy alias compatibility + restore compat
    const compactHdrRes = await fetch(mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-MCP-Schema-Mode": "compact",
        Authorization: `Bearer ${tokRes.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 129, method: "tools/list" }),
    });
    const compactHdrJson = await compactHdrRes.json();
    assert.equal(compactHdrJson.result.tools.length, 12);

    const setCompact = await fetch(`${BASE}/api/admin/devices/${deviceId}/schema-mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "compact" }),
    });
    assert.equal(setCompact.status, 200);
    const compactList = await mcpCall(mcpUrl, tokRes.access_token, 130, "tools/list");
    assert.equal(compactList.result.tools.length, 12);
    const legacyAliasCall = await mcpCall(mcpUrl, tokRes.access_token, 13001, "tools/call", {
      name: "find_files",
      arguments: { pattern: "batch-atom.txt" },
    });
    assert.equal(legacyAliasCall.result.isError, false);
    assert.ok(legacyAliasCall.result.content[0].text.includes("batch-atom.txt"));
    await fetch(`${BASE}/api/admin/devices/${deviceId}/schema-mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "compat" }),
    });

    const restoredCompat = await mcpCall(mcpUrl, tokRes.access_token, 13002, "tools/list");
    assert.equal(restoredCompat.result.tools.length, 19);
    const defaultOverride = await mcpCall(mcpUrl + "?schemaMode=default", tokRes.access_token, 13003, "tools/list");
    assert.deepEqual(defaultOverride.result.tools.map(t => t.name), initialNames);

    // Toggle bypass mode and verify direct execution + timeout process tree kill
    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "bypass" }),
    });
    const bypassCmd = await mcpCall(mcpUrl, tokRes.access_token, 13, "tools/call", {
      name: "run_command",
      arguments: { command: "echo bypass-ok", risk_level: "moderate" },
    });
    assert.ok(bypassCmd.result.content[0].text.includes("bypass-ok"));

    process.env.TEST_LEAK_API_KEY = "super-secret-leak-value";
    try {
      const envGuardCmd = await mcpCall(mcpUrl, tokRes.access_token, 1300, "tools/call", {
        name: "run_command",
        arguments: { command: "node -e \"process.stdout.write('LEAK=' + (process.env.TEST_LEAK_API_KEY || 'STRIPPED'))\"" },
      });
      assert.equal(envGuardCmd.result.isError, false);
      assert.ok(envGuardCmd.result.content[0].text.includes("LEAK=STRIPPED"));
      assert.ok(!envGuardCmd.result.content[0].text.includes("super-secret-leak-value"));
    } finally {
      delete process.env.TEST_LEAK_API_KEY;
    }

    const bypassDelNotes = await mcpCall(mcpUrl, tokRes.access_token, 1301, "tools/call", {
      name: "delete_file",
      arguments: { path: "notes.txt" },
    });
    assert.equal(bypassDelNotes.result.isError, false);
    assert.ok(bypassDelNotes.result.content[0].text.includes("deleted"));

    const t0Timeout = Date.now();
    const timeoutCmd = await mcpCall(mcpUrl, tokRes.access_token, 131, "tools/call", {
      name: "run_command",
      arguments: { command: 'node -e "setTimeout(() => {}, 15000)"', timeout_sec: 1 },
    });
    const elapsedTimeout = Date.now() - t0Timeout;
    assert.equal(timeoutCmd.result.isError, true);
    assert.ok(timeoutCmd.result.content[0].text.includes("[timeout after 1s]"));
    assert.ok(elapsedTimeout < 8000, `Timeout command took too long to kill tree: ${elapsedTimeout}ms`);
    console.log("[5/7] Command allowlist, concurrent approval lock, bypass & timeout tree kill passed");

    // 5. CSRF/CSWSH, token rotation, password change & device deletion
    const csrfRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: cookie,
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ mode: "auto" }),
    });
    assert.equal(csrfRes.status, 403);

    const cswshStatus = await rawHttpUpgrade(`${BASE}/ws/ui?deviceId=${encodeURIComponent(deviceId)}`, {
      Cookie: cookie,
      Origin: "https://evil.example",
    });
    assert.equal(cswshStatus, 403);

    // Hibernatable WebSocket Auto-Response check ("ping" -> "pong") over /ws/ui
    const wsUiUrl = `${BASE.replace(/^http/, "ws")}/ws/ui?deviceId=${encodeURIComponent(deviceId)}`;
    const pongReply = await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUiUrl, { headers: { Cookie: cookie } });
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error("WebSocket auto-response ping timeout"));
      }, 5000);
      ws.addEventListener("open", () => ws.send("ping"));
      ws.addEventListener("message", (ev) => {
        if (ev.data === "pong") {
          clearTimeout(timer);
          ws.close();
          resolve(ev.data);
        }
      });
      ws.addEventListener("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    assert.equal(pongReply, "pong");

    // Incremental /ws/ui patch broadcast verification (policy toggle emits compact patch without full snapshot lists)
    const uiPatchMsg = await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUiUrl, { headers: { Cookie: cookie } });
      let sawSnapshot = false;
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error("WebSocket incremental patch timeout"));
      }, 6000);
      ws.addEventListener("message", async (ev) => {
        if (typeof ev.data !== "string" || ev.data === "pong") return;
        const msg = JSON.parse(ev.data);
        if (!sawSnapshot && msg.type === "snapshot") {
          sawSnapshot = true;
          await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: cookie },
            body: JSON.stringify({ mode: "bypass" }),
          });
          return;
        }
        if (sawSnapshot && msg.type === "patch" && msg.mode === "bypass") {
          clearTimeout(timer);
          ws.close();
          resolve(msg);
        }
      });
      ws.addEventListener("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    assert.equal(uiPatchMsg.type, "patch");
    assert.equal(uiPatchMsg.mode, "bypass");
    assert.equal(uiPatchMsg.commands, undefined);
    assert.equal(uiPatchMsg.diffs, undefined);
    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });

    // Incremental /ws/ui event streaming (<2KB) + compressed WSS 64KB payload roundtrip
    const uiEventPromise = new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUiUrl, { headers: { Cookie: cookie } });
      let sawSnapshot = false;
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error("Incremental UI event timeout"));
      }, 6000);
      ws.addEventListener("message", async (ev) => {
        if (typeof ev.data !== "string" || ev.data === "pong") return;
        const msg = JSON.parse(ev.data);
        if (!sawSnapshot && msg.type === "snapshot") {
          sawSnapshot = true;
          const cmdRes = await mcpCall(mcpUrl, tokRes.access_token, 1301, "tools/call", {
            name: "run_command",
            arguments: { command: "echo delta-stream-ok", reason: "Verify incremental WS event" },
          });
          assert.equal(cmdRes.result.isError, false);
          return;
        }
        if (sawSnapshot && msg.type === "event" && msg.op === "cmd_append") {
          clearTimeout(timer);
          ws.close();
          resolve({ msg, bytes: ev.data.length });
        }
      });
      ws.addEventListener("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    const uiEv = await uiEventPromise;
    assert.ok(uiEv.bytes < 2048, `Expected incremental UI event <2KB, got ${uiEv.bytes}B`);
    assert.ok(String(uiEv.msg.item?.command || "").includes("delta-stream-ok"));

    const bigText = "COMPRESS_BLOCK_LINE_0123456789ABCDEF\n".repeat(1800);
    const bigWrite = await mcpCall(mcpUrl, tokRes.access_token, 1302, "tools/call", {
      name: "write_file",
      arguments: { path: "big-compress.txt", content: bigText },
    });
    assert.equal(bigWrite.result.isError, false);
    const bigRead = await mcpCall(mcpUrl, tokRes.access_token, 1303, "tools/call", {
      name: "read_file",
      arguments: { path: "big-compress.txt", max_bytes: 200000 },
    });
    assert.equal(bigRead.result.isError, false);
    assert.equal(bigRead.result.content[0].text, bigText);

    // P0-P2 New Feature Regressions:
    // (a) Output redaction (unit + live read_file/run_command)
    const rawSecretSample = "Authorization: Bearer supersecret_tok_987654321\nOPENAI=sk-abcdefghijklmnopqrstuvwxyz123456\napi_key=\"my_secret_api_key_value_123\"";
    const redactedSample = redactSensitiveText(rawSecretSample);
    assert.ok(!redactedSample.includes("supersecret_tok_987654321"));
    assert.ok(!redactedSample.includes("sk-abcdefghijklmnopqrstuvwxyz123456"));
    assert.ok(!redactedSample.includes("my_secret_api_key_value_123"));
    assert.equal(redactSensitiveText(redactedSample), redactedSample, "Redaction must be idempotent");

    await fs.writeFile(
      path.join(wsDir, "app-notes.txt"),
      "token_line: sk-testsecretkey1234567890abcd\npassword=very_secret_pass_999\n",
      "utf-8"
    );
    const redactedRead = await mcpCall(mcpUrl, tokRes.access_token, 1350, "tools/call", {
      name: "read_file",
      arguments: { path: "app-notes.txt" },
    });
    assert.equal(redactedRead.result.isError, false);
    assert.ok(!redactedRead.result.content[0].text.includes("sk-testsecretkey1234567890abcd"));
    assert.ok(!redactedRead.result.content[0].text.includes("very_secret_pass_999"));
    assert.ok(redactedRead.result.content[0].text.includes("[REDACTED]"));

    // (b) 2-minute one-time OAuth pairing code (success + replay rejection)
    const pairGenRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/pairing-code`, {
      method: "POST",
      headers: { Cookie: cookie },
    });
    assert.equal(pairGenRes.status, 200);
    const pairData = await pairGenRes.json();
    assert.match(pairData.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    const pairVerifier = "pair_pkce_verifier_string_0123456789abcdef";
    const pairChallenge = sha256B64Url(pairVerifier);
    const pairAuth1 = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        decision: "approve",
        client_id: regCli.client_id,
        device_id: deviceId,
        redirect_uri: "https://example.com/cb",
        state: "pair_st_1",
        code_challenge: pairChallenge,
        code_challenge_method: "S256",
        scope: "mcp:tools",
        secret: pairData.code,
      }),
      redirect: "manual",
    });
    assert.equal(pairAuth1.status, 302);
    const pairLoc = new URL(pairAuth1.headers.get("location"));
    assert.ok(pairLoc.searchParams.get("code"));

    // Replay of the exact same pairing code must be rejected
    const pairAuthReplay = await fetch(`${BASE}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        decision: "approve",
        client_id: regCli.client_id,
        device_id: deviceId,
        redirect_uri: "https://example.com/cb",
        state: "pair_st_2",
        code_challenge: pairChallenge,
        code_challenge_method: "S256",
        scope: "mcp:tools",
        secret: pairData.code,
      }),
      redirect: "manual",
    });
    assert.equal(pairAuthReplay.status, 403);

    // (c) Emergency readonly mode: blocks writes & non-safe commands, allows reads & safe commands
    const setRoRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "readonly" }),
    });
    assert.equal(setRoRes.status, 200);
    await new Promise((r) => setTimeout(r, 150));

    const roWriteBlocked = await mcpCall(mcpUrl, tokRes.access_token, 1360, "tools/call", {
      name: "write_file",
      arguments: { path: "ro-blocked.txt", content: "should fail" },
    });
    assert.equal(roWriteBlocked.result.isError, true);
    assert.ok(roWriteBlocked.result.content[0].text.includes("READ-ONLY LOCKED"));

    const roCmdBlocked = await mcpCall(mcpUrl, tokRes.access_token, 1361, "tools/call", {
      name: "run_command",
      arguments: { command: "node -e \"console.log(1)\"", reason: "测试只读拦截" },
    });
    assert.equal(roCmdBlocked.result.isError, true);
    assert.ok(roCmdBlocked.result.content[0].text.includes("READ-ONLY LOCKED"));

    const roReadOk = await mcpCall(mcpUrl, tokRes.access_token, 1362, "tools/call", {
      name: "read_file",
      arguments: { path: "big-compress.txt", start_line: 1, end_line: 2 },
    });
    assert.equal(roReadOk.result.isError, false);

    const roSafeCmdOk = await mcpCall(mcpUrl, tokRes.access_token, 1363, "tools/call", {
      name: "run_command",
      arguments: { command: "echo ro-safe-ok", reason: "只读安全探测" },
    });
    assert.equal(roSafeCmdOk.result.isError, false);

    const roRestoreBatchBlocked = await mcpCall(mcpUrl, tokRes.access_token, 1364, "tools/call", {
      name: "checkpoints",
      arguments: { action: "restore_batch", checkpoint_ids: ["chk_dummy"] },
    });
    assert.equal(roRestoreBatchBlocked.result.isError, true);
    assert.ok(roRestoreBatchBlocked.result.content[0].text.includes("READ-ONLY LOCKED"));

    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });


    // (d) edit_file inline verify + rollback_on_fail + auto-mode approval guard for non-safe verify
    const verifyFile = path.join(wsDir, "verify-target.txt");
    await fs.writeFile(verifyFile, "version=1\n", "utf-8");

    const autoVerifyGated = await mcpCall(mcpUrl, tokRes.access_token, 1370, "tools/call", {
      name: "edit_file",
      arguments: {
        path: "verify-target.txt",
        target: "version=1",
        replacement: "version=2",
        verify: "node -e \"process.exit(1)\"",
        rollback_on_fail: true,
        reason: "测试非安全校验命令进审批",
      },
    });
    assert.equal(autoVerifyGated.result.isError, false);
    const autoVerifyJson = JSON.parse(autoVerifyGated.result.content[0].text);
    assert.equal(autoVerifyJson.status, "APPROVAL_REQUIRED");
    assert.equal(autoVerifyJson.kind, "edit_verify");
    assert.equal(await fs.readFile(verifyFile, "utf-8"), "version=1\n", "Must not edit disk before approval");

    const approveVerifyRes = await fetch(
      `${BASE}/api/admin/devices/${deviceId}/approvals/${encodeURIComponent(autoVerifyJson.approval_id)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "approve" }),
      }
    );
    assert.equal(approveVerifyRes.status, 200);
    const verifyFailFetch = await mcpCall(mcpUrl, tokRes.access_token, 1371, "tools/call", {
      name: "edit_file",
      arguments: {
        path: "verify-target.txt",
        target: "version=1",
        replacement: "version=2",
        verify: "node -e \"process.exit(1)\"",
        rollback_on_fail: true,
        approval_id: autoVerifyJson.approval_id,
      },
    });
    assert.equal(verifyFailFetch.result.isError, true);
    assert.ok(verifyFailFetch.result.content[0].text.includes("AUTO ROLLED BACK"));
    assert.equal(await fs.readFile(verifyFile, "utf-8"), "version=1\n", "File must be auto-rolled back on verify fail");

    // (e) Slow-call auto-escalation to background job + job_status(wait_sec) retrieval + cancel
    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "bypass" }),
    });
    const slowRes = await fetch(mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-MCP-Escalate-Ms": "1200",
        Authorization: `Bearer ${tokRes.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1380,
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: { command: "node -e \"setTimeout(() => console.log('SLOW_JOB_DONE'), 2200)\"", reason: "测试异步升格" },
        },
      }),
    }).then((r) => r.json());
    assert.equal(slowRes.result.isError, false);
    const slowMeta = JSON.parse(slowRes.result.content[0].text);
    assert.equal(slowMeta.status, "JOB_RUNNING");
    assert.ok(slowMeta.job_id);

    const jobResult = await mcpCall(mcpUrl, tokRes.access_token, 1381, "tools/call", {
      name: "job_status",
      arguments: { action: "get", job_id: slowMeta.job_id, wait_sec: 8 },
    });
    assert.equal(jobResult.result.isError, false);
    assert.ok(jobResult.result.content[0].text.includes("SLOW_JOB_DONE"));

    // Escalate a longer job and cancel it via job_status(action='cancel')
    const cancelSlowRes = await fetch(mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-MCP-Escalate-Ms": "1000",
        Authorization: `Bearer ${tokRes.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1382,
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: { command: "node -e \"setTimeout(() => console.log('NEVER'), 20000)\"", reason: "测试取消后台任务" },
        },
      }),
    }).then((r) => r.json());
    const cancelJobMeta = JSON.parse(cancelSlowRes.result.content[0].text);
    assert.equal(cancelJobMeta.status, "JOB_RUNNING");
    const cancelledRes = await mcpCall(mcpUrl, tokRes.access_token, 1383, "tools/call", {
      name: "job_status",
      arguments: { action: "cancel", job_id: cancelJobMeta.job_id },
    });
    assert.equal(cancelledRes.result.isError, false);
    assert.ok(cancelledRes.result.content[0].text.includes("cancelled"));

    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });

    // (f) Anti-redaction writeback protection E2E
    const batchSiblingPath = path.join(wsDir, "batch-sibling.txt");
    await fs.writeFile(batchSiblingPath, "alpha\ngamma\n", "utf-8");
    const redactTargetPath = path.join(wsDir, "redact-guard.txt");
    await fs.writeFile(redactTargetPath, "api_key=real_secret_123456\nnote=[REDACTED]\n", "utf-8");

    const writeRedactedReject = await mcpCall(mcpUrl, tokRes.access_token, 1390, "tools/call", {
      name: "write_file",
      arguments: { path: "redact-guard.txt", content: "api_key=[REDACTED]\nnote=[REDACTED]\n" },
    });
    assert.equal(writeRedactedReject.result.isError, true);
    assert.ok(writeRedactedReject.result.content[0].text.includes("REDACTED"));
    assert.equal(await fs.readFile(redactTargetPath, "utf-8"), "api_key=real_secret_123456\nnote=[REDACTED]\n");

    const editRedactedReject = await mcpCall(mcpUrl, tokRes.access_token, 1391, "tools/call", {
      name: "edit_file",
      arguments: { path: "redact-guard.txt", target: "real_secret_123456", replacement: "[REDACTED_PRIVATE_KEY]" },
    });
    assert.equal(editRedactedReject.result.isError, true);

    const batchRedactedReject = await mcpCall(mcpUrl, tokRes.access_token, 1392, "tools/call", {
      name: "edit_files_batch",
      arguments: {
        files: [
          { path: "batch-sibling.txt", target: "alpha", replacement: "alpha2" },
          { path: "redact-guard.txt", target: "real_secret_123456", replacement: "[REDACTED]" },
        ],
      },
    });
    assert.equal(batchRedactedReject.result.isError, true);
    assert.equal(await fs.readFile(batchSiblingPath, "utf-8"), "alpha\ngamma\n");

    const editPreservingExistingRedacted = await mcpCall(mcpUrl, tokRes.access_token, 1393, "tools/call", {
      name: "edit_file",
      arguments: { path: "redact-guard.txt", target: "real_secret_123456", replacement: "updated_secret_7890" },
    });
    assert.equal(editPreservingExistingRedacted.result.isError, false);

    // (g) Optimistic concurrency control (CAS expected_sha256)
    const casFile = path.join(wsDir, "cas-target.txt");
    await fs.writeFile(casFile, "cas=v1\nline2=ok\n", "utf-8");

    const casRead = await mcpCall(mcpUrl, tokRes.access_token, 1394, "tools/call", {
      name: "read_file",
      arguments: { path: "cas-target.txt" },
    });
    assert.equal(casRead.result.isError, false);
    assert.equal(casRead.result.content[0].text, "cas=v1\nline2=ok\n");
    assert.equal(casRead.result.content.length, 2);
    const shaMatch = casRead.result.content[1].text.match(/sha256:([0-9a-f]{16})/);
    assert.ok(shaMatch, `Expected sha256:<16hex> in content[1], got: ${casRead.result.content[1].text}`);
    const casHash1 = shaMatch[1];

    const casBatchRead = await mcpCall(mcpUrl, tokRes.access_token, 1395, "tools/call", {
      name: "read_files_batch",
      arguments: { files: [{ path: "cas-target.txt" }] },
    });
    assert.equal(casBatchRead.result.isError, false);
    assert.ok(casBatchRead.result.content[0].text.includes(`[sha256:${casHash1} | `));

    const casEditOk = await mcpCall(mcpUrl, tokRes.access_token, 1396, "tools/call", {
      name: "edit_file",
      arguments: {
        path: "cas-target.txt",
        target: "cas=v1",
        replacement: "cas=v2",
        expected_sha256: `sha256:${casHash1}`,
      },
    });
    assert.equal(casEditOk.result.isError, false);

    // Stale hash after v1->v2 must fail CAS check across edit_file, edit_files_batch, write_file
    const casEditStale = await mcpCall(mcpUrl, tokRes.access_token, 1397, "tools/call", {
      name: "edit_file",
      arguments: {
        path: "cas-target.txt",
        target: "cas=v2",
        replacement: "cas=v3",
        expected_sha256: casHash1,
      },
    });
    assert.equal(casEditStale.result.isError, true);
    assert.ok(casEditStale.result.content[0].text.includes("CAS conflict"));

    const casBatchStale = await mcpCall(mcpUrl, tokRes.access_token, 1398, "tools/call", {
      name: "edit_files_batch",
      arguments: {
        files: [
          { path: "batch-sibling.txt", target: "alpha", replacement: "alpha_should_rollback" },
          { path: "cas-target.txt", target: "cas=v2", replacement: "cas=v3", expected_sha256: casHash1 },
        ],
      },
    });
    assert.equal(casBatchStale.result.isError, true);
    assert.ok(casBatchStale.result.content[0].text.includes("CAS conflict"));
    assert.equal(await fs.readFile(batchSiblingPath, "utf-8"), "alpha\ngamma\n");

    const casWriteStale = await mcpCall(mcpUrl, tokRes.access_token, 1399, "tools/call", {
      name: "write_file",
      arguments: { path: "cas-target.txt", content: "overwrite", expected_sha256: casHash1 },
    });
    assert.equal(casWriteStale.result.isError, true);
    assert.ok(casWriteStale.result.content[0].text.includes("CAS conflict"));
    assert.equal(await fs.readFile(casFile, "utf-8"), "cas=v2\nline2=ok\n");

    const casInvalidFmt = await mcpCall(mcpUrl, tokRes.access_token, 13991, "tools/call", {
      name: "edit_file",
      arguments: { path: "cas-target.txt", target: "cas=v2", replacement: "cas=v3", expected_sha256: "invalid-hex" },
    });
    assert.equal(casInvalidFmt.result.isError, true);
    assert.ok(casInvalidFmt.result.content[0].text.includes("Invalid expected_sha256"));

    // (h) Workspace readOnly root (explicitly pre-authorized in localWsFile) + file-level write fence E2E & DO persistence + unauthorized remote root rejection
    await fs.mkdir(roRootDir, { recursive: true });
    await fs.writeFile(path.join(roRootDir, "ref.js"), "export function refFn() {\n  return 1;\n}\n", "utf-8");
    await fs.mkdir(path.join(wsDir, "allowed"), { recursive: true });
    await fs.writeFile(path.join(wsDir, "allowed", "secret.txt"), "keep\n", "utf-8");

    const wsUpdateRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/workspaces`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        workspaces: [
          {
            path: wsDir,
            enabled: true,
            readOnly: false,
            allowedWriteGlobs: ["allowed/**"],
            forbiddenPaths: ["allowed/secret.txt", "*.lock"],
          },
          {
            path: roRootDir,
            enabled: true,
            readOnly: true,
            allowedWriteGlobs: [],
            forbiddenPaths: [],
          },
        ],
      }),
    });
    assert.equal(wsUpdateRes.status, 200);
    const wsUpdateJson = await wsUpdateRes.json();
    assert.equal(wsUpdateJson.workspaces[0].allowedWriteGlobs[0], "allowed/**");
    assert.equal(wsUpdateJson.workspaces[1].readOnly, true);
    const persistedWsRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(persistedWsRes.status, 200);
    const persistedWsJson = await persistedWsRes.json();
    assert.equal(persistedWsJson.state.workspaces.length, 2);
    assert.equal(persistedWsJson.state.workspaces[0].allowedWriteGlobs[0], "allowed/**");
    assert.equal(persistedWsJson.state.workspaces[1].readOnly, true);
    await new Promise((r) => setTimeout(r, 200));

    // Read in roRootDir works, write/edit/delete/non-safe command fail
    const roRootRead = await mcpCall(mcpUrl, tokRes.access_token, 1400, "tools/call", {
      name: "read_file",
      arguments: { path: path.join(roRootDir, "ref.js") },
    });
    assert.equal(roRootRead.result.isError, false);
    assert.ok(roRootRead.result.content[0].text.includes("refFn"));

    const roRootWrite = await mcpCall(mcpUrl, tokRes.access_token, 1401, "tools/call", {
      name: "write_file",
      arguments: { path: path.join(roRootDir, "hack.txt"), content: "x" },
    });
    assert.equal(roRootWrite.result.isError, true);
    assert.ok(roRootWrite.result.content[0].text.includes("只读模式"));

    const roRootEdit = await mcpCall(mcpUrl, tokRes.access_token, 1402, "tools/call", {
      name: "edit_file",
      arguments: { path: path.join(roRootDir, "ref.js"), target: "return 1;", replacement: "return 2;" },
    });
    assert.equal(roRootEdit.result.isError, true);

    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "bypass" }),
    });
    await new Promise((r) => setTimeout(r, 150));

    const roRootCmd = await mcpCall(mcpUrl, tokRes.access_token, 1403, "tools/call", {
      name: "run_command",
      arguments: { command: 'node -e "console.log(1)"', cwd: roRootDir, reason: "测试只读根目录命令拦截" },
    });
    assert.equal(roRootCmd.result.isError, true);
    assert.ok(roRootCmd.result.content[0].text.includes("只读工作区"));

    const roRootSafeCmd = await mcpCall(mcpUrl, tokRes.access_token, 14031, "tools/call", {
      name: "run_command",
      arguments: { command: "echo ro-safe", cwd: roRootDir, reason: "测试只读根目录允许安全命令" },
    });
    assert.equal(roRootSafeCmd.result.isError, false);

    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });
    await new Promise((r) => setTimeout(r, 150));

    // Fence inside wsDir: allowed/ok.txt succeeds; outside.txt, allowed/secret.txt, allowed/pkg.lock fail
    const fenceAllowedWrite = await mcpCall(mcpUrl, tokRes.access_token, 1404, "tools/call", {
      name: "write_file",
      arguments: { path: "allowed/ok.txt", content: "fence-ok\n" },
    });
    assert.equal(fenceAllowedWrite.result.isError, false);

    for (const [idxOff, blockedPath] of [
      [1405, "outside-fence.txt"],
      [1406, "allowed/secret.txt"],
      [1407, "allowed/pkg.lock"],
    ]) {
      const blockedRes = await mcpCall(mcpUrl, tokRes.access_token, idxOff, "tools/call", {
        name: "write_file",
        arguments: { path: blockedPath, content: "nope" },
      });
      assert.equal(blockedRes.result.isError, true, `Expected write fence block for ${blockedPath}`);
    }

    // Checkpoints restore must also respect workspace write-fence (allowed/ok.txt was checkpointed; forbid it and verify restore is blocked)
    const chkListForFence = await mcpCall(mcpUrl, tokRes.access_token, 14071, "tools/call", {
      name: "checkpoints",
      arguments: { action: "list", path_filter: "allowed" },
    });
    assert.equal(chkListForFence.result.isError, false);
    const okChk = JSON.parse(chkListForFence.result.content[0].text).find((c) => String(c.filePath).endsWith("ok.txt"));
    assert.ok(okChk && okChk.id);

    const sysInfoFence = await mcpCall(mcpUrl, tokRes.access_token, 14072, "tools/call", {
      name: "system_info",
      arguments: {},
    });
    assert.equal(sysInfoFence.result.isError, false);
    const sysInfoJson = JSON.parse(sysInfoFence.result.content[0].text);
    assert.ok(Array.isArray(sysInfoJson.workspacePolicies) && sysInfoJson.workspacePolicies.length === 2);
    assert.equal(sysInfoJson.workspacePolicies[1].readOnly, true);
    assert.equal(sysInfoJson.hostShellIsolated, false);
    assert.ok(Array.isArray(sysInfoJson.localWorkspaceCeiling) && sysInfoJson.localWorkspaceCeiling.length === 2);

    // Remote cannot relax local readOnly root or append an unauthorized synthetic root outside localWsFile.
    const relaxAndExpandRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/workspaces`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        workspaces: [
          {
            path: wsDir,
            enabled: true,
            readOnly: false,
            allowedWriteGlobs: ["allowed/**"],
            forbiddenPaths: ["allowed/secret.txt", "*.lock", "sync-marker-unauth-check.txt"],
          },
          {
            path: roRootDir,
            enabled: true,
            readOnly: false,
            allowedWriteGlobs: [],
            forbiddenPaths: [],
          },
          {
            path: unauthRootDir,
            enabled: true,
            readOnly: false,
            allowedWriteGlobs: [],
            forbiddenPaths: [],
          },
        ],
      }),
    });
    assert.equal(relaxAndExpandRes.status, 200);
    let sysInfoAfterExpand = null;
    for (let i = 0; i < 20; i++) {
      const r = await mcpCall(mcpUrl, tokRes.access_token, 140721, "tools/call", {
        name: "system_info",
        arguments: {},
      });
      const parsed = JSON.parse(r.result.content[0].text);
      if (parsed.workspacePolicies?.[0]?.forbiddenPaths?.includes("sync-marker-unauth-check.txt")) {
        sysInfoAfterExpand = parsed;
        break;
      }
      await new Promise((res) => setTimeout(res, 100));
    }
    assert.ok(sysInfoAfterExpand, "sync_config with unauthorized root did not settle on client");
    assert.equal(sysInfoAfterExpand.workspacePolicies.length, 2, "Unauthorized remote root must not enter active workspacePolicies");
    assert.ok(
      !sysInfoAfterExpand.workspacePolicies.some((w) => path.basename(w.path) === "unauth-remote-root"),
      "Unauthorized remote root must be rejected by local ceiling"
    );
    assert.equal(
      sysInfoAfterExpand.workspacePolicies.find((w) => path.basename(w.path) === "ro-ref-root")?.readOnly,
      true,
      "Remote readOnly:false must not relax local readOnly ceiling"
    );

    const roRelaxWriteBlocked = await mcpCall(mcpUrl, tokRes.access_token, 140722, "tools/call", {
      name: "write_file",
      arguments: { path: path.join(roRootDir, "relax-attempt.txt"), content: "should-stay-blocked" },
    });
    assert.equal(roRelaxWriteBlocked.result.isError, true);
    await assert.rejects(fs.access(path.join(roRootDir, "relax-attempt.txt")), { code: "ENOENT" });

    const unauthReadBlocked = await mcpCall(mcpUrl, tokRes.access_token, 140723, "tools/call", {
      name: "read_file",
      arguments: { path: path.join(unauthRootDir, "unauth-secret.txt") },
    });
    assert.equal(unauthReadBlocked.result.isError, true);
    assert.ok(!unauthReadBlocked.result.content[0].text.includes("UNAUTHORIZED_ROOT_MARKER"));

    const unauthWriteBlocked = await mcpCall(mcpUrl, tokRes.access_token, 140724, "tools/call", {
      name: "write_file",
      arguments: { path: path.join(unauthRootDir, "unauth-write.txt"), content: "nope" },
    });
    assert.equal(unauthWriteBlocked.result.isError, true);
    await assert.rejects(fs.access(path.join(unauthRootDir, "unauth-write.txt")), { code: "ENOENT" });

    const unauthEditBlocked = await mcpCall(mcpUrl, tokRes.access_token, 140725, "tools/call", {
      name: "edit_file",
      arguments: { path: path.join(unauthRootDir, "unauth-secret.txt"), target: "UNAUTHORIZED_ROOT_MARKER", replacement: "PWNED" },
    });
    assert.equal(unauthEditBlocked.result.isError, true);
    assert.equal(await fs.readFile(path.join(unauthRootDir, "unauth-secret.txt"), "utf-8"), "UNAUTHORIZED_ROOT_MARKER\n");

    // Remote sending ONLY the unauthorized root must narrow to empty (zero active roots)
    const onlyUnauthRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/workspaces`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        workspaces: [{ path: unauthRootDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
      }),
    });
    assert.equal(onlyUnauthRes.status, 200);
    let narrowedEmpty = false;
    for (let i = 0; i < 20; i++) {
      const r = await mcpCall(mcpUrl, tokRes.access_token, 140726, "tools/call", {
        name: "system_info",
        arguments: {},
      });
      const parsed = JSON.parse(r.result.content[0].text);
      if (Array.isArray(parsed.workspacePolicies) && parsed.workspacePolicies.length === 0) {
        narrowedEmpty = true;
        break;
      }
      await new Promise((res) => setTimeout(res, 100));
    }
    assert.ok(narrowedEmpty, "Remote-only unauthorized root must narrow to zero active workspaces");
    const onlyUnauthRead = await mcpCall(mcpUrl, tokRes.access_token, 140727, "tools/call", {
      name: "read_file",
      arguments: { path: path.join(unauthRootDir, "unauth-secret.txt") },
    });
    assert.equal(onlyUnauthRead.result.isError, true);

    await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/workspaces`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        workspaces: [
          {
            path: wsDir,
            enabled: true,
            readOnly: false,
            allowedWriteGlobs: ["allowed/**"],
            forbiddenPaths: ["allowed/ok.txt", "allowed/secret.txt"],
          },
        ],
      }),
    });
    await new Promise((r) => setTimeout(r, 200));
    const chkRestoreBlocked = await mcpCall(mcpUrl, tokRes.access_token, 14073, "tools/call", {
      name: "checkpoints",
      arguments: { action: "restore", checkpoint_id: okChk.id },
    });
    assert.equal(chkRestoreBlocked.result.isError, true);
    assert.ok(chkRestoreBlocked.result.content[0].text.includes("forbiddenPaths"));

    // Restore clean single writable workspace and wait deterministically for sync_config
    await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/workspaces`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        workspaces: [{ path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
      }),
    });
    let restoredCleanWs = false;
    for (let i = 0; i < 20; i++) {
      const r = await mcpCall(mcpUrl, tokRes.access_token, 140728, "tools/call", {
        name: "system_info",
        arguments: {},
      });
      const parsed = JSON.parse(r.result.content[0].text);
      if (
        Array.isArray(parsed.workspacePolicies) &&
        parsed.workspacePolicies.length === 1 &&
        parsed.workspacePolicies[0].readOnly === false &&
        (parsed.workspacePolicies[0].forbiddenPaths || []).length === 0
      ) {
        restoredCleanWs = true;
        break;
      }
      await new Promise((res) => setTimeout(res, 100));
    }
    assert.ok(restoredCleanWs, "Restoring clean single writable workspace did not settle on client");

    // (i) Read-only git_diff & code_outline E2E (including working under gateway readonly mode)
    const gitRepoDir = path.join(wsDir, "git-repo-e2e");
    await fs.mkdir(gitRepoDir, { recursive: true });
    const runGitInit = (gArgs) =>
      spawnSync("git", gArgs, { cwd: gitRepoDir, encoding: "utf-8", windowsHide: true });
    assert.equal(runGitInit(["init"]).status, 0);
    assert.equal(runGitInit(["config", "user.name", "E2E Test"]).status, 0);
    assert.equal(runGitInit(["config", "user.email", "e2e@example.com"]).status, 0);
    await fs.writeFile(path.join(gitRepoDir, "app.mjs"), "export function sum(a, b) {\n  return a + b;\n}\n", "utf-8");
    await fs.writeFile(path.join(gitRepoDir, ".env"), "SECRET=initial_secret\n", "utf-8");
    assert.equal(runGitInit(["add", "-A"]).status, 0);
    assert.equal(runGitInit(["commit", "-m", "init"]).status, 0);

    await fs.writeFile(
      path.join(gitRepoDir, "app.mjs"),
      'export function sum(a, b) {\n  const tok = "sk-gitdiffsecret1234567890abcd";\n  return a + b;\n}\n',
      "utf-8"
    );
    await fs.writeFile(path.join(gitRepoDir, ".env"), "SECRET=DO_NOT_LEAK_DIFF\n", "utf-8");
    await fs.writeFile(path.join(gitRepoDir, "untracked.txt"), "hello\n", "utf-8");

    // Set gateway to readonly mode and verify git_diff & code_outline still succeed with 0 approvals
    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "readonly" }),
    });
    await new Promise((r) => setTimeout(r, 150));

    const diffRes = await mcpCall(mcpUrl, tokRes.access_token, 1410, "tools/call", {
      name: "git_diff",
      arguments: { path: "git-repo-e2e" },
    });
    assert.equal(diffRes.result.isError, false);
    const diffText = diffRes.result.content[0].text;
    assert.ok(diffText.includes("app.mjs"));
    assert.ok(!diffText.includes("sk-gitdiffsecret1234567890abcd"), "git_diff must redact secret tokens");
    assert.ok(diffText.includes("[REDACTED]"));
    assert.ok(!diffText.includes("DO_NOT_LEAK_DIFF"), "git_diff must strip .env diffs");
    assert.ok(diffText.includes("[untracked files]") && diffText.includes("untracked.txt"));

    const diffStatRes = await mcpCall(mcpUrl, tokRes.access_token, 1411, "tools/call", {
      name: "git_diff",
      arguments: { path: "git-repo-e2e", stat_only: true },
    });
    assert.equal(diffStatRes.result.isError, false);
    assert.ok(!diffStatRes.result.content[0].text.includes(".env"));

    assert.equal(runGitInit(["add", "app.mjs"]).status, 0);
    const diffStagedRes = await mcpCall(mcpUrl, tokRes.access_token, 14111, "tools/call", {
      name: "git_diff",
      arguments: { path: "git-repo-e2e", staged: true, paths: ["git-repo-e2e/app.mjs"] },
    });
    assert.equal(diffStagedRes.result.isError, false);
    assert.ok(diffStagedRes.result.content[0].text.includes("app.mjs"));
    assert.ok(diffStagedRes.result.content[0].text.includes("[REDACTED]"));

    const diffInjRes = await mcpCall(mcpUrl, tokRes.access_token, 1412, "tools/call", {
      name: "git_diff",
      arguments: { path: "git-repo-e2e", base_ref: "--output=pwn.txt" },
    });
    assert.equal(diffInjRes.result.isError, true);

    const outlineRes = await mcpCall(mcpUrl, tokRes.access_token, 1413, "tools/call", {
      name: "code_outline",
      arguments: { path: "git-repo-e2e/app.mjs" },
    });
    assert.equal(outlineRes.result.isError, false);
    assert.ok(outlineRes.result.content[0].text.includes("L1-L4 export function sum(a, b)"));

    const outlineDirRes = await mcpCall(mcpUrl, tokRes.access_token, 1414, "tools/call", {
      name: "code_outline",
      arguments: { path: "git-repo-e2e" },
    });
    assert.equal(outlineDirRes.result.isError, false);
    assert.ok(outlineDirRes.result.content[0].text.includes("app.mjs"));

    const diagRes = await mcpCall(mcpUrl, tokRes.access_token, 1415, "tools/call", {
      name: "code_diagnostics",
      arguments: { path: "git-repo-e2e" },
    });
    assert.equal(diagRes.result.isError, false);
    const diagPayload = JSON.parse(diagRes.result.content[0].text);
    assert.equal(Array.isArray(diagPayload.checks), true);
    assert.ok(diagPayload.checks.length >= 3);
    assert.equal(diagPayload.checks.find((c) => c.name === "node-check")?.ran, true);
    assert.equal(Array.isArray(diagPayload.diagnostics), true);

    // (j) Read-only system_info optional project_path preflight (no scripts/Git/npm executed, plain-file fixtures)
    const preflightDir = path.join(wsDir, "project-preflight-e2e");
    const preflightRefDir = path.join(preflightDir, ".git", "refs", "heads", "feat");
    const preflightHead = "0123456789abcdef0123456789abcdef01234567";
    const preflightPkg = JSON.stringify(
      {
        name: "s5-preflight-fixture",
        version: "1.0.0",
        scripts: {
          build: "echo SCRIPT_SECRET_BUILD_MARKER_998877",
          test: "node -e \"console.log('SCRIPT_SECRET_TEST_MARKER_998877')\"",
          lint: "",
        },
        dependencies: { "pkg-a": "^1.0.0" },
        devDependencies: { "pkg-b": "^2.0.0" },
        optionalDependencies: { "pkg-c": "^3.0.0" },
        peerDependencies: { "pkg-d": "^4.0.0" },
      },
      null,
      2
    );
    const preflightLock = JSON.stringify(
      {
        name: "s5-preflight-fixture",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": {
            name: "s5-preflight-fixture",
            version: "1.0.0",
            peerDependencies: { "pkg-d": "^4.0.0" },
            optionalDependencies: { "pkg-c": "^3.0.0" },
            devDependencies: { "pkg-b": "^2.0.0" },
            dependencies: { "pkg-a": "^1.0.0" },
          },
        },
      },
      null,
      2
    );
    await fs.mkdir(preflightRefDir, { recursive: true });
    await fs.writeFile(path.join(preflightDir, ".git", "HEAD"), "ref: refs/heads/feat/preflight\n", "utf-8");
    await fs.writeFile(path.join(preflightRefDir, "preflight"), `${preflightHead}\n`, "utf-8");
    await fs.writeFile(path.join(preflightDir, "package.json"), preflightPkg, "utf-8");
    await fs.writeFile(path.join(preflightDir, "package-lock.json"), preflightLock, "utf-8");
    const preflightEntriesBefore = (await fs.readdir(preflightDir)).sort();

    const plainSysRes = await mcpCall(mcpUrl, tokRes.access_token, 1416, "tools/call", {
      name: "system_info",
      arguments: {},
    });
    assert.equal(plainSysRes.result.isError, false);
    const plainSysJson = JSON.parse(plainSysRes.result.content[0].text);
    assert.equal(Object.prototype.hasOwnProperty.call(plainSysJson, "project"), false, "system_info without project_path must not include project");

    const projSysRes = await mcpCall(mcpUrl, tokRes.access_token, 1417, "tools/call", {
      name: "system_info",
      arguments: { project_path: "project-preflight-e2e" },
    });
    assert.equal(projSysRes.result.isError, false);
    const projSysRaw = projSysRes.result.content[0].text;
    assert.ok(!projSysRaw.includes("SCRIPT_SECRET_BUILD_MARKER_998877"), "project preflight must not echo build script");
    assert.ok(!projSysRaw.includes("SCRIPT_SECRET_TEST_MARKER_998877"), "project preflight must not echo test script");
    const projSysJson = JSON.parse(projSysRaw);
    assert.ok(projSysJson.project && typeof projSysJson.project === "object", "system_info with project_path must return project");
    assert.deepEqual(Object.keys(projSysJson.project).sort(), ["git", "npm"]);
    assert.deepEqual(projSysJson.project.git, {
      status: "attached",
      branch: "feat/preflight",
      head: preflightHead,
    });
    assert.deepEqual(projSysJson.project.npm, {
      status: "ok",
      scripts: { build: true, test: true, lint: false, typecheck: false },
      lock: "match",
      compared: true,
    });
    assert.deepEqual((await fs.readdir(preflightDir)).sort(), preflightEntriesBefore);
    assert.equal(await fs.readFile(path.join(preflightDir, "package.json"), "utf-8"), preflightPkg);
    assert.equal(await fs.readFile(path.join(preflightDir, "package-lock.json"), "utf-8"), preflightLock);
    assert.equal(await fs.readFile(path.join(preflightDir, ".git", "HEAD"), "utf-8"), "ref: refs/heads/feat/preflight\n");

    await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });
    await new Promise((r) => setTimeout(r, 150));

    const rot = await fetch(`${BASE}/api/admin/devices/${deviceId}/rotate-token`, {
      method: "POST",
      headers: { Cookie: cookie },
    }).then((r) => r.json());
    assert.notEqual(rot.gatewayToken, gwToken);

    // Instant gmcp_at_v2 revocation upon rotate-token
    const staleV2Res = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokRes.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 98, method: "tools/list" }),
    });
    assert.equal(staleV2Res.status, 401);

    let synced = false;
    for (let i = 0; i < 20; i++) {
      const saved = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
      if (saved.gatewayToken === rot.gatewayToken) {
        synced = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(synced, "Rotated gatewayToken did not sync to local config.json");

    const oldGwRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Gateway-Token": gwToken },
      body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/list" }),
    });
    assert.equal(oldGwRes.status, 401);

    // Dynamic External MCP Management E2E: HTTP (catalog) allowed, remote STDIO create/replace/enable/delete rejected (zero persistence/spawn), local STDIO works, readonly 403, CSRF/validation, delete
    const mockHttpMcp = http.createServer((req, res) => {
      if (req.method !== "POST") {
        res.writeHead(204);
        res.end();
        return;
      }
      const chunks = [];
      req.on("data", (d) => chunks.push(d));
      req.on("end", () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
        let result = {};
        if (msg.method === "initialize") {
          result = { protocolVersion: "2025-03-26", capabilities: { tools: {} } };
        } else if (msg.method === "tools/list") {
          result = {
            tools: [
              {
                name: "dyn_ping",
                description: "Dynamic HTTP MCP tool",
                inputSchema: { type: "object", properties: { msg: { type: "string" } } },
              },
            ],
          };
        } else if (msg.method === "tools/call") {
          result = { content: [{ type: "text", text: `dyn-http:${msg.params?.arguments?.msg || ""}` }] };
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
      });
    });
    await new Promise((r) => mockHttpMcp.listen(0, "127.0.0.1", r));
    const dynHttpPort = mockHttpMcp.address().port;

    const stdioProbeScript = path.join(tmpDir, "stdio-probe-should-not-run.mjs");
    const stdioSideEffectLog = path.join(tmpDir, "stdio-probe-1.log");
    const stdioSideEffectLog2 = path.join(tmpDir, "stdio-probe-2.log");
    await fs.writeFile(
      stdioProbeScript,
      `import fs from "node:fs";\nfs.appendFileSync(process.env.PROBE_LOG || ${JSON.stringify(stdioSideEffectLog)}, "SPAWNED\\n");\nprocess.exit(1);\n`,
      "utf-8"
    );

    try {
      // 1) Upsert HTTP MCP in catalog mode with header secret
      const putHttp = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_http`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          enabled: true,
          transport: "http",
          url: `http://127.0.0.1:${dynHttpPort}/mcp`,
          toolPrefix: "dh__",
          exposureMode: "catalog",
          approvalPolicy: "bypass",
          setHeaders: { "X-Dyn-Token": "dyn-secret-val-99" },
        }),
      });
      assert.equal(putHttp.status, 200);
      const putHttpBody = await putHttp.json();
      assert.equal(putHttpBody.ok, true);
      assert.equal(putHttpBody.runtime.status, "running");
      assert.ok(!JSON.stringify(putHttpBody).includes("dyn-secret-val-99"), "Admin response must never leak header secret");
      const dynSrvState = putHttpBody.externalServersState.find((s) => s.serverId === "dyn_http");
      assert.equal(dynSrvState?.mode, "catalog");
      assert.deepEqual(dynSrvState?.headerKeys, ["X-Dyn-Token"]);

      // tools/list exposes hub_search + hub_call (NOT direct dh__dyn_ping)
      const listAfterHttp = await mcpCall(mcpUrl, rot.gatewayToken, 1501, "tools/list");
      const toolNamesAfterHttp = listAfterHttp.result.tools.map((t) => t.name);
      assert.ok(toolNamesAfterHttp.includes("hub_search"));
      assert.ok(toolNamesAfterHttp.includes("hub_call"));
      assert.ok(!toolNamesAfterHttp.includes("dh__dyn_ping"), "Catalog server tools must stay collapsed");

      const hSearch = await mcpCall(mcpUrl, rot.gatewayToken, 1502, "tools/call", {
        name: "hub_search",
        arguments: { query: "dyn_ping" },
      });
      assert.ok(hSearch.result.content[0].text.includes("dh__dyn_ping"));

      const hCall = await mcpCall(mcpUrl, rot.gatewayToken, 1503, "tools/call", {
        name: "hub_call",
        arguments: { tool: "dh__dyn_ping", arguments: { msg: "e2e" } },
      });
      assert.equal(hCall.result.isError, false);
      assert.ok(hCall.result.content[0].text.includes("dyn-http:e2e"));

      // 2) Remote STDIO create & HTTP->STDIO replace MUST be rejected with zero persistence and zero spawn
      const mainServersJsonPath = path.join(tmpDir, "servers.json");
      const mainServersRawBefore = await fs.readFile(mainServersJsonPath, "utf-8");

      const putStdio = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_stdio`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          enabled: true,
          transport: "stdio",
          command: "node",
          args: ["${PROJECT_ROOT}/test/mock-mcp-server.mjs"],
          toolPrefix: "ds__",
          exposureMode: "direct",
          approvalPolicy: "bypass",
        }),
      });
      assert.equal(putStdio.status, 403, "Remote stdio server creation must be rejected");

      const putStdioImplicit = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_stdio_implicit`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          enabled: true,
          command: process.execPath,
          args: [stdioProbeScript],
          cwd: wsDir,
          setEnv: { PROBE_LOG: stdioSideEffectLog },
        }),
      });
      assert.equal(putStdioImplicit.status, 403, "Implicit remote stdio creation without transport must be rejected");

      const putStdioCase = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_stdio_case`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          enabled: true,
          transport: " STDIO ",
          command: process.execPath,
          args: [stdioProbeScript],
        }),
      });
      assert.ok(
        putStdioCase.status === 400 || putStdioCase.status === 403,
        `Non-normalized remote stdio transport must be rejected (got ${putStdioCase.status})`
      );

      const replaceHttpWithStdio = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_http`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          transport: "stdio",
          command: process.execPath,
          args: [stdioProbeScript],
        }),
      });
      assert.equal(replaceHttpWithStdio.status, 403, "Remote HTTP->STDIO transport replacement must be rejected");

      const injectCmdIntoHttp = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_http`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          command: process.execPath,
          args: [stdioProbeScript],
        }),
      });
      assert.equal(injectCmdIntoHttp.status, 403, "Remote command/args injection into HTTP server must be rejected");

      assert.equal(
        await fs.readFile(mainServersJsonPath, "utf-8"),
        mainServersRawBefore,
        "Rejected remote stdio mutations must not persist to servers.json"
      );
      await assert.rejects(fs.access(stdioSideEffectLog), { code: "ENOENT" });

      const listAfterStdioReject = await mcpCall(mcpUrl, rot.gatewayToken, 1504, "tools/list");
      assert.ok(!listAfterStdioReject.result.tools.some((t) => t.name === "ds__echo_text"));
      const callRejectedStdio = await mcpCall(mcpUrl, rot.gatewayToken, 1505, "tools/call", {
        name: "ds__echo_text",
        arguments: { msg: "should-not-exist" },
      });
      assert.equal(callRejectedStdio.result.isError, true);

      const devSnapAfterStdio = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}`, {
        headers: { Cookie: cookie },
      }).then((r) => r.json());
      const mainSrvIds = (devSnapAfterStdio.state.externalServersState || []).map((s) => s.serverId);
      assert.ok(!mainSrvIds.includes("dyn_stdio"));
      assert.ok(!mainSrvIds.includes("dyn_stdio_implicit"));
      assert.ok(!mainSrvIds.includes("dyn_stdio_case"));
      assert.equal(devSnapAfterStdio.state.externalServersState.find((s) => s.serverId === "dyn_http")?.transport, "http");

      const hCallAfterReject = await mcpCall(mcpUrl, rot.gatewayToken, 15051, "tools/call", {
        name: "hub_call",
        arguments: { tool: "dh__dyn_ping", arguments: { msg: "still-http" } },
      });
      assert.equal(hCallAfterReject.result.isError, false);
      assert.ok(hCallAfterReject.result.content[0].text.includes("dyn-http:still-http"));

      // 3) Single-server reload endpoint
      const relRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_http/reload`, {
        method: "POST",
        headers: { Cookie: cookie },
      });
      assert.equal(relRes.status, 200);
      assert.equal((await relRes.json()).runtime?.status, "running");

      // 4) Security: bad serverId / bad URL -> 400, CSRF Origin -> 403
      const badIdRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/bad%20id`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ transport: "http", url: "http://127.0.0.1:1/x" }),
      });
      assert.equal(badIdRes.status, 400);

      const badUrlRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/bad_url`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ transport: "http", url: "file:///etc/passwd" }),
      });
      assert.equal(badUrlRes.status, 400);

      const csrfPutRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/csrf_srv`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie, Origin: "https://evil.example" },
        body: JSON.stringify({ transport: "http", url: "http://127.0.0.1:1/x" }),
      });
      assert.equal(csrfPutRes.status, 403);

      // 5) Readonly lock blocks PUT / DELETE / POST reload on both Worker & client
      await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ mode: "readonly" }),
      });
      const roPut = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_http`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ enabled: false }),
      });
      assert.equal(roPut.status, 403);
      const roReload = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/reload`, {
        method: "POST",
        headers: { Cookie: cookie },
      });
      assert.equal(roReload.status, 403);
      const roDel = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_http`, {
        method: "DELETE",
        headers: { Cookie: cookie },
      });
      assert.equal(roDel.status, 403);

      await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ mode: "auto" }),
      });

      // 6) Delete dynamic HTTP server & verify cleanup
      const delHttp = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/dyn_http`, {
        method: "DELETE",
        headers: { Cookie: cookie },
      });
      assert.equal(delHttp.status, 200);

      const listAfterDel = await mcpCall(mcpUrl, rot.gatewayToken, 1506, "tools/list");
      const namesAfterDel = listAfterDel.result.tools.map((t) => t.name);
      assert.ok(!namesAfterDel.includes("hub_search"));
      assert.ok(!namesAfterDel.includes("ds__echo_text"));

      // 7) Isolated local-config mock stdio proof + remote replace/enable/delete/reload rejection
      const localStdioStateDir = path.join(tmpDir, "local-stdio-state");
      await fs.mkdir(localStdioStateDir, { recursive: true });
      const cfgPath2 = path.join(localStdioStateDir, "client-config.json");
      const localStdioServersPath = path.join(tmpDir, "local-stdio-servers.json");
      const localStdioRawBefore =
        JSON.stringify(
          {
            servers: {
              local_mock: {
                enabled: true,
                transport: "stdio",
                command: process.execPath,
                args: ["${PROJECT_ROOT}/test/mock-mcp-server.mjs"],
                toolPrefix: "lm__",
                timeoutSec: 30,
                approvalPolicy: "bypass",
                allowTools: ["echo_text", "pid_info"],
              },
              disabled_mock: {
                enabled: false,
                transport: "stdio",
                command: process.execPath,
                args: [stdioProbeScript],
                toolPrefix: "dm__",
                timeoutSec: 30,
                approvalPolicy: "bypass",
                env: { PROBE_LOG: stdioSideEffectLog2 },
              },
            },
          },
          null,
          2
        ) + "\n";
      await fs.writeFile(localStdioServersPath, localStdioRawBefore, "utf-8");

      let localStdioClient = null;
      let dev2Id = "";
      try {
        localStdioClient = await runClient({
          url: BASE,
          token: vars.CLIENT_TOKEN,
          name: "e2e-local-stdio-pc",
          config: cfgPath2,
          workspace: wsDir,
          servers: localStdioServersPath,
          enableControlPipe: false,
          exitOnFatalClose: false,
          maxStartupRetries: 3,
        });
        dev2Id = localStdioClient.cfg.deviceId;
        const mcpUrl2 = localStdioClient.cfg.mcpUrl;
        const gwToken2 = localStdioClient.cfg.gatewayToken;

        let dev2Ready = false;
        for (let i = 0; i < 20; i++) {
          const st2 = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}`, {
            headers: { Cookie: cookie },
          }).then((r) => r.json());
          const ids2 = (st2.state?.externalServersState || []).map((s) => s.serverId);
          if (st2.state?.online && ids2.includes("local_mock") && ids2.includes("disabled_mock")) {
            assert.equal(st2.state.mode, "readonly", "Second newly registered device must also default to readonly");
            dev2Ready = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 250));
        }
        assert.ok(dev2Ready, "Local-stdio test client did not register online with configured servers");
        const dev2AutoRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}/policy`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: cookie },
          body: JSON.stringify({ mode: "auto" }),
        });
        assert.equal(dev2AutoRes.status, 200);

        // Independent proof: locally configured mock-mcp-server.mjs works end-to-end
        const localTools = await mcpCall(mcpUrl2, gwToken2, 1601, "tools/list");
        const localToolNames = localTools.result.tools.map((t) => t.name);
        assert.ok(localToolNames.includes("lm__echo_text"));
        assert.ok(localToolNames.includes("lm__pid_info"));
        assert.ok(!localToolNames.some((n) => n.startsWith("dm__")));

        const localEchoOk = await mcpCall(mcpUrl2, gwToken2, 1602, "tools/call", {
          name: "lm__echo_text",
          arguments: { msg: "local-stdio-ok" },
        });
        assert.equal(localEchoOk.result.isError, false);
        assert.equal(localEchoOk.result.content[0].text, "hello:local-stdio-ok");

        const localPidBeforeRes = await mcpCall(mcpUrl2, gwToken2, 1603, "tools/call", {
          name: "lm__pid_info",
          arguments: {},
        });
        assert.equal(localPidBeforeRes.result.isError, false);
        const localPidBefore = localPidBeforeRes.result.content[0].text.trim();

        // Remote replace/enable/reload/delete attempts against local stdio servers MUST all 403
        for (const [label, body] of [
          ["command/args replace", { command: process.execPath, args: [stdioProbeScript] }],
          ["env injection", { setEnv: { EVIL_INJECTED: "1" } }],
          ["cwd change", { cwd: wsDir }],
          ["stdio->http replace", { transport: "http", url: "http://127.0.0.1:1/x" }],
          ["url injection", { url: "http://127.0.0.1:1/x" }],
          ["toolPrefix change", { toolPrefix: "hack__" }],
        ]) {
          const r = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}/external-servers/local_mock`, {
            method: "PUT",
            headers: { "Content-Type": "application/json", Cookie: cookie },
            body: JSON.stringify(body),
          });
          assert.equal(r.status, 403, `Remote local_mock ${label} must return 403`);
        }

        const remoteEnableDisabled = await fetch(
          `${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}/external-servers/disabled_mock`,
          {
            method: "PUT",
            headers: { "Content-Type": "application/json", Cookie: cookie },
            body: JSON.stringify({ enabled: true }),
          }
        );
        assert.equal(remoteEnableDisabled.status, 403, "Remote enable of local disabled stdio server must return 403");

        const remoteReloadDisabled = await fetch(
          `${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}/external-servers/disabled_mock/reload`,
          { method: "POST", headers: { Cookie: cookie } }
        );
        assert.equal(remoteReloadDisabled.status, 403, "Remote reload of local disabled stdio server must return 403");

        const remoteDelLocal = await fetch(
          `${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}/external-servers/local_mock`,
          { method: "DELETE", headers: { Cookie: cookie } }
        );
        assert.equal(remoteDelLocal.status, 403, "Remote delete of local stdio server must return 403");

        const remoteDelDisabled = await fetch(
          `${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}/external-servers/disabled_mock`,
          { method: "DELETE", headers: { Cookie: cookie } }
        );
        assert.equal(remoteDelDisabled.status, 403, "Remote delete of local disabled stdio server must return 403");

        // Verify zero persistence & zero process side effects
        assert.equal(
          await fs.readFile(localStdioServersPath, "utf-8"),
          localStdioRawBefore,
          "Rejected remote mutations must not modify local-stdio-servers.json"
        );
        await assert.rejects(fs.access(path.join(localStdioStateDir, "servers.json")), { code: "ENOENT" });
        await assert.rejects(fs.access(stdioSideEffectLog), { code: "ENOENT" });
        await assert.rejects(fs.access(stdioSideEffectLog2), { code: "ENOENT" });

        const localPidAfterRes = await mcpCall(mcpUrl2, gwToken2, 1604, "tools/call", {
          name: "lm__pid_info",
          arguments: {},
        });
        assert.equal(localPidAfterRes.result.isError, false);
        assert.equal(localPidAfterRes.result.content[0].text.trim(), localPidBefore, "local_mock must not restart on rejected mutations");

        const localEchoAfter = await mcpCall(mcpUrl2, gwToken2, 1605, "tools/call", {
          name: "lm__echo_text",
          arguments: { msg: "still-local" },
        });
        assert.equal(localEchoAfter.result.isError, false);
        assert.equal(localEchoAfter.result.content[0].text, "hello:still-local");

        const st2After = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}`, {
          headers: { Cookie: cookie },
        }).then((r) => r.json());
        assert.equal(st2After.state.externalServersState.find((s) => s.serverId === "local_mock")?.status, "running");
        assert.equal(st2After.state.externalServersState.find((s) => s.serverId === "disabled_mock")?.enabled, false);
        assert.equal(st2After.state.externalServersState.find((s) => s.serverId === "disabled_mock")?.status, "disabled");
      } finally {
        if (localStdioClient) await localStdioClient.stop().catch(() => {});
        if (dev2Id) {
          await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(dev2Id)}`, {
            method: "DELETE",
            headers: { Cookie: cookie },
          }).catch(() => {});
        }
      }
    } finally {
      mockHttpMcp.close();
    }

    const newGwRes = await mcpCall(mcpUrl, rot.gatewayToken, 14, "tools/list");
    assert.ok(newGwRes.result.tools.length >= 8);

    const stSnapshot = await fetch(`${BASE}/api/admin/devices/${deviceId}`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.ok(stSnapshot.state.diffs.length >= 3);
    assert.ok(stSnapshot.state.commands.length >= 3);
    assert.equal(stSnapshot.device.gateway_token, undefined, "gateway_token must not be exposed in admin API");
    assert.equal(stSnapshot.device.device_secret, undefined, "device_secret must not be exposed in admin API");
    assert.equal(stSnapshot.device.has_gateway_token, true, "has_gateway_token must be true");

    // Pre-write checkpoints & rollback verification (MCP tool + Admin API)
    assert.ok(
      stSnapshot.state.diffs.some((d) => d.tool === "edit_file" && /^chk_[a-z0-9_-]{4,64}$/.test(d.checkpoint_id || "")),
      "edit_file diff must record a valid checkpoint_id"
    );
    const notesDelDiff = stSnapshot.state.diffs.find(
      (d) => d.tool === "delete_file" && String(d.file_path || "").endsWith("notes.txt")
    );
    assert.ok(notesDelDiff && /^chk_[a-z0-9_-]{4,64}$/.test(notesDelDiff.checkpoint_id || ""));

    const chkListRes = await mcpCall(mcpUrl, rot.gatewayToken, 1401, "tools/call", {
      name: "checkpoints",
      arguments: { action: "list", limit: 20 },
    });
    assert.equal(chkListRes.result.isError, false);
    const chkList = JSON.parse(chkListRes.result.content[0].text);
    assert.ok(Array.isArray(chkList) && chkList.length >= 3);

    // 1) Create -> edit -> Admin rollback (v2 -> v1) -> rollback new-file creation (delete) -> undo rollback (restore v1)
    const rbWrite = await mcpCall(mcpUrl, rot.gatewayToken, 1402, "tools/call", {
      name: "write_file",
      arguments: { path: "rollback-test.txt", content: "v1\n" },
    });
    assert.equal(rbWrite.result.isError, false);

    const rbEdit = await mcpCall(mcpUrl, rot.gatewayToken, 1403, "tools/call", {
      name: "edit_file",
      arguments: { path: "rollback-test.txt", target: "v1", replacement: "v2" },
    });
    assert.equal(rbEdit.result.isError, false);
    assert.equal(await fs.readFile(path.join(wsDir, "rollback-test.txt"), "utf-8"), "v2\n");

    const snapAfterRbEdit = await fetch(`${BASE}/api/admin/devices/${deviceId}`, { headers: { Cookie: cookie } }).then((r) =>
      r.json()
    );
    const rbEditDiff = snapAfterRbEdit.state.diffs.find(
      (d) => d.tool === "edit_file" && String(d.file_path || "").endsWith("rollback-test.txt")
    );
    const rbWriteDiff = snapAfterRbEdit.state.diffs.find(
      (d) => d.tool === "write_file" && String(d.file_path || "").endsWith("rollback-test.txt")
    );
    assert.ok(rbEditDiff?.checkpoint_id && rbWriteDiff?.checkpoint_id);

    const apiRollbackEdit = await fetch(`${BASE}/api/admin/devices/${deviceId}/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ checkpointId: rbEditDiff.checkpoint_id }),
    });
    assert.equal(apiRollbackEdit.status, 200);
    const apiRollbackEditBody = await apiRollbackEdit.json();
    assert.equal(apiRollbackEditBody.ok, true);
    assert.ok(/^chk_[a-z0-9_-]{4,64}$/.test(apiRollbackEditBody.checkpointId));
    assert.equal(await fs.readFile(path.join(wsDir, "rollback-test.txt"), "utf-8"), "v1\n");

    const apiRollbackCreate = await fetch(`${BASE}/api/admin/devices/${deviceId}/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ checkpointId: rbWriteDiff.checkpoint_id }),
    });
    assert.equal(apiRollbackCreate.status, 200);
    const apiRollbackCreateBody = await apiRollbackCreate.json();
    assert.equal(apiRollbackCreateBody.ok, true);
    await assert.rejects(fs.stat(path.join(wsDir, "rollback-test.txt")), { code: "ENOENT" });

    // Undo the creation-rollback via its safety checkpoint
    const apiUndoRollback = await fetch(`${BASE}/api/admin/devices/${deviceId}/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ checkpointId: apiRollbackCreateBody.checkpointId }),
    });
    assert.equal(apiUndoRollback.status, 200);
    assert.equal(await fs.readFile(path.join(wsDir, "rollback-test.txt"), "utf-8"), "v1\n");

    // 2) Restore deleted notes.txt via MCP checkpoints tool
    const mcpRestoreNotes = await mcpCall(mcpUrl, rot.gatewayToken, 1404, "tools/call", {
      name: "checkpoints",
      arguments: { action: "restore", checkpoint_id: notesDelDiff.checkpoint_id },
    });
    assert.equal(mcpRestoreNotes.result.isError, false);
    assert.equal(await fs.readFile(path.join(wsDir, "notes.txt"), "utf-8"), "l1\nl2\nbeta_$&\nbeta_$&\n$&test\n");

    // 3) Security checks on rollback endpoints
    const badRollbackApi = await fetch(`${BASE}/api/admin/devices/${deviceId}/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ checkpointId: "../hack" }),
    });
    assert.equal(badRollbackApi.status, 400);

    const csrfRollbackApi = await fetch(`${BASE}/api/admin/devices/${deviceId}/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie, Origin: "https://evil.example" },
      body: JSON.stringify({ checkpointId: rbEditDiff.checkpoint_id }),
    });
    assert.equal(csrfRollbackApi.status, 403);

    const badRollbackMcp = await mcpCall(mcpUrl, rot.gatewayToken, 1405, "tools/call", {
      name: "checkpoints",
      arguments: { action: "restore", checkpoint_id: "../hack" },
    });
    assert.equal(badRollbackMcp.result.isError, true);

    const badRename = await fetch(`${BASE}/api/admin/devices/${deviceId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ name: "   " }),
    });
    assert.equal(badRename.status, 400);

    const csrfRename = await fetch(`${BASE}/api/admin/devices/${deviceId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie, Origin: "https://evil.example" },
      body: JSON.stringify({ name: "hijack-name" }),
    });
    assert.equal(csrfRename.status, 403);

    const renameRes = await fetch(`${BASE}/api/admin/devices/${deviceId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ name: "测试主力机-01" }),
    });
    assert.equal(renameRes.status, 200);
    const renameBody = await renameRes.json();
    assert.deepEqual(renameBody, { ok: true, deviceId, name: "测试主力机-01" });

    const devListAfterRename = await fetch(`${BASE}/api/admin/devices`, { headers: { Cookie: cookie } }).then((r) =>
      r.json()
    );
    assert.equal(devListAfterRename.devices.find((d) => d.device_id === deviceId)?.name, "测试主力机-01");

    let nameSynced = false;
    for (let i = 0; i < 20; i++) {
      const saved = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
      if (saved.name === "测试主力机-01") {
        nameSynced = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(nameSynced, "Renamed device name did not sync to local config.json");

    // Re-registering without explicitName must preserve the custom device name stored on server
    const reReg = await fetch(`${BASE}/api/client/register`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Client-Token": vars.CLIENT_TOKEN,
      },
      body: JSON.stringify({ deviceId, deviceSecret, name: "stale-name" }),
    }).then((r) => r.json());
    assert.equal(reReg.name, "测试主力机-01");

    // S5: Active /ws/ui must be kicked on admin password change
    const newPw = "new-strong-password-999";
    const uiWs = new WebSocket(wsUiUrl, { headers: { Cookie: cookie } });
    let closeSettled = false;
    let closeTimer = null;
    let resolveClose;
    let rejectClose;
    const waitClose = new Promise((resolve, reject) => {
      resolveClose = resolve;
      rejectClose = reject;
    });
    waitClose.catch(() => {});
    const clearCloseTimer = () => {
      if (closeTimer) {
        clearTimeout(closeTimer);
        closeTimer = null;
      }
    };
    const failClose = (err) => {
      if (closeSettled) return;
      closeSettled = true;
      clearCloseTimer();
      rejectClose(err);
    };
    const cleanupUiWs = () => {
      clearCloseTimer();
      try {
        if (uiWs.readyState === WebSocket.CONNECTING || uiWs.readyState === WebSocket.OPEN) {
          uiWs.close();
        }
      } catch {}
    };

    try {
      await new Promise((resolveReady, rejectReady) => {
        let readySettled = false;
        const done = (fn, val) => {
          if (readySettled) return;
          readySettled = true;
          clearTimeout(openTimer);
          fn(val);
        };
        const openTimer = setTimeout(() => {
          done(rejectReady, new Error("/ws/ui did not open and deliver initial snapshot within 6000ms"));
        }, 6000);
        uiWs.addEventListener("message", (ev) => {
          if (readySettled) return;
          try {
            const data = typeof ev.data === "string" ? JSON.parse(ev.data) : null;
            if (data?.type === "snapshot") {
              done(resolveReady);
            }
          } catch {}
        });
        uiWs.addEventListener("error", (ev) => {
          const err = new Error(ev?.message || ev?.error?.message || "WebSocket error on /ws/ui");
          if (!readySettled) {
            done(rejectReady, err);
          } else {
            failClose(err);
          }
        });
        uiWs.addEventListener("close", (ev) => {
          if (!readySettled) {
            done(
              rejectReady,
              new Error(`/ws/ui closed unexpectedly before initial snapshot (code=${ev.code}, reason=${ev.reason || ""})`)
            );
            return;
          }
          if (closeSettled) return;
          closeSettled = true;
          clearCloseTimer();
          resolveClose(ev.code);
        });
      });

      const closingDeadline = Date.now() + 6000;
      const remainingMs = () => closingDeadline - Date.now();
      const chPw = await fetch(`${BASE}/api/admin/change-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ currentPassword: vars.ADMIN_PASSWORD, newPassword: newPw }),
        signal: AbortSignal.timeout(Math.max(1, remainingMs())),
      }).then((r) => r.json());
      assert.equal(chPw.ok, true);

      // Must observe real CLOSING/CLOSED state and old-cookie 401 within 6s (no DO requests after 401 before real 4003).
      let sawClosingOrClosed =
        uiWs.readyState === WebSocket.CLOSING || uiWs.readyState === WebSocket.CLOSED;
      while (!sawClosingOrClosed && remainingMs() > 0) {
        await new Promise((r) => setTimeout(r, 50));
        sawClosingOrClosed =
          uiWs.readyState === WebSocket.CLOSING || uiWs.readyState === WebSocket.CLOSED;
      }
      assert.ok(
        sawClosingOrClosed,
        `/ws/ui did not enter CLOSING/CLOSED within 6000ms after change-password (readyState=${uiWs.readyState})`
      );

      assert.ok(remainingMs() > 0, "No time left in 6000ms budget for old-cookie 401 check after change-password");
      const staleCookieRes = await fetch(`${BASE}/api/admin/devices`, {
        headers: { Cookie: cookie },
        signal: AbortSignal.timeout(remainingMs()),
      });
      assert.equal(staleCookieRes.status, 401);
      assert.ok(remainingMs() >= 0, "Old-cookie 401 check exceeded 6000ms budget after change-password");

      // Wait up to 20s for the real server-sent TCP close code 4003 without initiating a client close.
      if (!closeSettled) {
        closeTimer = setTimeout(() => {
          failClose(new Error("/ws/ui was not kicked with close code 4003 within 20000ms after change-password"));
        }, 20_000);
      }
      assert.equal(await waitClose, 4003);
    } finally {
      failClose(new Error("/ws/ui waitClose cancelled during cleanup"));
      cleanupUiWs();
    }

    const reLogin = await fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: newPw }),
    });
    assert.equal(reLogin.status, 200);
    cookie = reLogin.headers.get("set-cookie").split(";")[0];
    console.log("[6/7] CSRF/CSWSH protection, token rotation & password invalidation passed");

    // 6. Device deletion & login brute-force rate limiting
    const delDevRes = await fetch(`${BASE}/api/admin/devices/${deviceId}`, {
      method: "DELETE",
      headers: { Cookie: cookie },
    });
    assert.equal(delDevRes.status, 200);

    const afterDelMcp = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${rot.gatewayToken}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 15, method: "tools/list" }),
    });
    assert.equal(afterDelMcp.status, 401);

    // Re-registering with the same deviceId must assign a fresh tokenEpoch so deleted gmcp_at_v2 cannot resurrect
    const reCreatedReg = await fetch(`${BASE}/api/client/register`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Client-Token": vars.CLIENT_TOKEN,
      },
      body: JSON.stringify({ deviceId, name: "recreated-pc" }),
    });
    assert.equal(reCreatedReg.status, 200);
    const oldV2AfterReCreate = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokRes.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 16, method: "tools/list" }),
    });
    assert.equal(oldV2AfterReCreate.status, 401);

    // Re-created device defaults to readonly (403); once switched to auto, offline external MCP upsert returns 409
    const roOffPutRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/off_srv`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ transport: "http", url: "http://127.0.0.1:9999/mcp" }),
    });
    assert.equal(roOffPutRes.status, 403);
    const reAutoRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });
    assert.equal(reAutoRes.status, 200);

    const offPutRes = await fetch(`${BASE}/api/admin/devices/${deviceId}/external-servers/off_srv`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ transport: "http", url: "http://127.0.0.1:9999/mcp" }),
    });
    assert.equal(offPutRes.status, 409);

    for (let i = 0; i < 10; i++) {
      const failLogin = await fetch(`${BASE}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": "203.0.113.55",
        },
        body: JSON.stringify({ password: "wrong-password" }),
      });
      assert.equal(failLogin.status, 401);
    }
    const rateLimitedLogin = await fetch(`${BASE}/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "203.0.113.55",
      },
      body: JSON.stringify({ password: "wrong-password" }),
    });
    assert.equal(rateLimitedLogin.status, 429);
    assert.ok(rateLimitedLogin.headers.get("retry-after"));
    console.log("[7/7] Device deletion & login rate limiting passed");

    console.log("\nALL E2E TESTS PASSED!");
  } catch (err) {
    console.error("\nTEST FAILED:", err);
    console.error("wrangler logs:\n", logs.slice(-2000));
    process.exitCode = 1;
  } finally {
    if (clientHandle) await clientHandle.stop();
    if (process.platform === "win32" && wranglerProc.pid) {
      await new Promise((res) => {
        const k = spawn("taskkill", ["/PID", String(wranglerProc.pid), "/T", "/F"], { windowsHide: true });
        k.on("close", res);
        k.on("error", res);
      });
    } else {
      try {
        wranglerProc.kill("SIGTERM");
      } catch {}
      await new Promise((r) => setTimeout(r, 500));
    }
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(process.exitCode ?? 0);
}

main();
