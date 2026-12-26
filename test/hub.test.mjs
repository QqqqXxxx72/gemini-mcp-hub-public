// Integration & smoke tests for McpHub, dynamic tools/list, multimodal content passthrough,
// external tool approval gating, and in-process Playwright tool discovery.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { InProcessBrowserServer } from "../client/browser-engine.mjs";
import { runClient } from "../client/index.mjs";
import { isWindowsOcrSupported, recognizeImageBuffer, setOcrRunnerForTest } from "../client/ocr.mjs";
import { HttpMcpServer } from "../client/http-mcp.mjs";
import {
  McpHub,
  buildEffectiveServerArgs,
  evaluateDomainPolicy,
  isDomainAllowed,
  isDomainBlocked,
  normalizeDomainRule,
} from "../client/mcp-hub.mjs";
import { isSensitivePath } from "../client/sandbox.mjs";
import { DEFAULT_TOOLS_SCHEMA } from "../shared/protocol.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 18788;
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

async function runMockHubLifecycleTests(tmpDir) {
  assert.equal(isDomainAllowed("https://sub.example.org/docs", ["example.org"]), true);
  assert.equal(isDomainAllowed("https://example.org/", ["example.org"]), true);
  assert.equal(isDomainAllowed("https://evil.com/", ["example.org"]), false);
  assert.equal(isDomainAllowed("file:///etc/passwd", ["example.org"]), false);

  const loopbackBlock = ["localhost", "127.0.0.1", "::1", "0.0.0.0"];
  assert.equal(isDomainBlocked("http://127.0.0.1:3456/", loopbackBlock), true);
  assert.equal(isDomainBlocked("http://localhost:8787/health", loopbackBlock), true);
  assert.equal(isDomainBlocked("http://[::1]:8080/", loopbackBlock), true);
  assert.equal(isDomainBlocked("http://0.0.0.0:9000/", loopbackBlock), true);
  assert.equal(isDomainBlocked("http://127.0.0.2/", loopbackBlock), true);
  assert.equal(isDomainBlocked("https://www.example.org/", loopbackBlock), false);

  // Rule normalization & port-specific policy evaluation
  assert.equal(normalizeDomainRule("http://127.0.0.1:3456/index.html"), "127.0.0.1:3456");
  assert.equal(normalizeDomainRule("*.Example.ORG"), "example.org");
  assert.equal(normalizeDomainRule("http://[::1]:8080/test"), "[::1]:8080");

  const exceptionPolicy = {
    blockedDomains: loopbackBlock,
    allowedDomains: ["127.0.0.1:3456"],
    strictAllowlist: false,
  };
  assert.equal(evaluateDomainPolicy("http://127.0.0.1:3456/", exceptionPolicy).allowed, true);
  assert.equal(evaluateDomainPolicy("http://127.0.0.1:8080/", exceptionPolicy).allowed, false);
  assert.equal(evaluateDomainPolicy("http://localhost:3456/", exceptionPolicy).allowed, false);
  assert.equal(evaluateDomainPolicy("https://github.com/org/repo", exceptionPolicy).allowed, true);

  const strictPolicy = {
    blockedDomains: loopbackBlock,
    allowedDomains: ["127.0.0.1:3456", "example.org"],
    strictAllowlist: true,
  };
  assert.equal(evaluateDomainPolicy("http://127.0.0.1:3456/", strictPolicy).allowed, true);
  assert.equal(evaluateDomainPolicy("https://sub.example.org/", strictPolicy).allowed, true);
  assert.equal(evaluateDomainPolicy("https://github.com/", strictPolicy).allowed, false);
  assert.equal(evaluateDomainPolicy("file:///C:/Users/secret.txt", exceptionPolicy).allowed, false);
  assert.equal(evaluateDomainPolicy("javascript:alert(1)", exceptionPolicy).allowed, false);
  assert.equal(evaluateDomainPolicy("http://localhost./", exceptionPolicy).allowed, false);
  assert.equal(evaluateDomainPolicy("http://[::ffff:127.0.0.1]/", exceptionPolicy).allowed, false);
  assert.equal(evaluateDomainPolicy("http://[::]/", exceptionPolicy).allowed, false);

  // Playwright CLI args dynamic rewrite (omits overlapping 127.0.0.1 from --blocked-origins while keeping others)
  const samplePwArgs = [
    "node_modules/@playwright/mcp/cli.js",
    "--browser",
    "chrome",
    "--blocked-origins",
    "http://localhost;http://127.0.0.1",
    "--ignore-roots",
  ];
  const excArgs = buildEffectiveServerArgs(samplePwArgs, exceptionPolicy);
  const excBlockedIdx = excArgs.indexOf("--blocked-origins");
  assert.ok(excBlockedIdx >= 0);
  const excBlockedVal = excArgs[excBlockedIdx + 1];
  assert.ok(excBlockedVal.includes("http://localhost"));
  assert.ok(excBlockedVal.includes("[::1]"));
  assert.ok(!excBlockedVal.includes("127.0.0.1"), "127.0.0.1 must be omitted from --blocked-origins when 127.0.0.1:3456 is allowed");
  assert.equal(excArgs.indexOf("--allowed-origins"), -1, "Non-strict mode must not pass --allowed-origins");

  const strictArgs = buildEffectiveServerArgs(samplePwArgs, strictPolicy);
  const strictAllowedIdx = strictArgs.indexOf("--allowed-origins");
  assert.ok(strictAllowedIdx >= 0);
  assert.ok(strictArgs[strictAllowedIdx + 1].includes("http://127.0.0.1:3456"));
  assert.ok(strictArgs[strictAllowedIdx + 1].includes("*.example.org"));

  assert.equal(isSensitivePath("servers.json"), true);
  assert.equal(isSensitivePath("C:\\Projects\\my-hub\\servers.json"), true);
  assert.equal(isSensitivePath("C:\\Projects\\my-hub\\servers.json.bak"), true);
  assert.equal(isSensitivePath("C:\\Users\\test\\.gemini-mcp-hub\\config.json"), true);
  assert.equal(isSensitivePath("C:\\Users\\test\\.gemini-mcp\\config.json"), true);
  assert.equal(isSensitivePath("servers.example.json"), false);

  const mockServersPath = path.join(tmpDir, "mock-servers.json");
  await fs.writeFile(
    mockServersPath,
    JSON.stringify(
      {
        servers: {
          mock: {
            enabled: true,
            command: "node",
            args: ["${PROJECT_ROOT}/test/mock-mcp-server.mjs"],
            toolPrefix: "mock__",
            timeoutSec: 30,
            approvalPolicy: "bypass",
            approvalTools: ["gated_action"],
            blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
            allowedDomains: ["allowed.example.com"],
            allowTools: [
              "echo_text",
              "return_image",
              "oversized_image",
              "visit_url",
              "gated_action",
              "pid_info",
              "exit_now",
              "denied_secret",
            ],
            denyTools: ["denied_secret"],
          },
          broken: {
            enabled: true,
            command: "node",
            args: ["${PROJECT_ROOT}/test/nonexistent-server.mjs"],
            startTimeoutSec: 5,
          },
        },
      },
      null,
      2
    )
  );

  const hub = new McpHub({ configPath: mockServersPath, projectRoot: ROOT, stateDir: tmpDir });
  try {
    await hub.start();
    const names = hub.getExposedSchemas().map((t) => t.name);
    assert.ok(names.includes("mock__echo_text"));
    assert.ok(names.includes("mock__return_image"));
    assert.ok(!names.includes("mock__denied_secret"), "denyTools should exclude denied_secret");
    assert.equal(hub.getToolPolicies().mock__gated_action.requireApproval, true);
    assert.equal(hub.getToolPolicies().mock__gated_action.mandatoryApproval, true);
    assert.equal(hub.getToolPolicies().mock__gated_action.noBatch, true);
    assert.equal(hub.getToolPolicies().mock__echo_text.requireApproval, false);
    assert.equal(hub.getToolPolicies().mock__echo_text.mandatoryApproval, false);
    assert.equal(hub.getToolPolicies().mock__echo_text.noBatch, false);

    const gatedSchema = hub.getExposedSchemas().find((t) => t.name === "mock__gated_action");
    assert.ok(gatedSchema?.inputSchema?.properties?.reason, "Expected injected reason property on external schema");
    assert.ok(gatedSchema?.inputSchema?.required?.includes("reason"), "Expected reason in required for approval tool");

    // Injected reason should be stripped before reaching mock-mcp-server.mjs
    const echoWithReason = await hub.callTool("mock__echo_text", { msg: "sample", reason: "读取页面内容" });
    assert.equal(echoWithReason.ok, true);
    assert.equal(echoWithReason.text, "hello:sample");

    // Domain allowlist checks
    const okNav = await hub.callTool("mock__visit_url", { url: "https://sub.allowed.example.com/q/1" });
    assert.equal(okNav.ok, true);
    assert.ok(okNav.text.includes("visited:https://sub.allowed.example.com/q/1"));

    const blockedNav = await hub.callTool("mock__visit_url", { url: "https://evil.example.net/hack" });
    assert.equal(blockedNav.ok, false);
    assert.ok(blockedNav.text.includes("allowedDomains"));

    const blockedLoopback = await hub.callTool("mock__visit_url", { url: "http://127.0.0.1:3456" });
    assert.equal(blockedLoopback.ok, false);
    assert.ok(blockedLoopback.text.includes("blockedDomains"));

    // Crash recovery check
    const pid1Res = await hub.callTool("mock__pid_info", {});
    assert.equal(pid1Res.ok, true);
    const pid1 = pid1Res.text.trim();

    const crashRes = await hub.callTool("mock__exit_now", {});
    assert.equal(crashRes.ok, false);

    const pid2Res = await hub.callTool("mock__pid_info", {});
    assert.equal(pid2Res.ok, true);
    const pid2 = pid2Res.text.trim();
    assert.notEqual(pid1, pid2, "Server should auto-restart with a new PID after crash");
  } finally {
    await hub.stop();
  }

  // Verify approvalPolicy: "auto" marks exposed tools as requireApproval: true (matches servers.example.json)
  const autoCfgPath = path.join(tmpDir, "auto-servers.json");
  await fs.writeFile(
    autoCfgPath,
    JSON.stringify({
      servers: {
        auto_mock: {
          enabled: true,
          command: "node",
          args: ["${PROJECT_ROOT}/test/mock-mcp-server.mjs"],
          toolPrefix: "am__",
          approvalPolicy: "auto",
          allowTools: ["echo_text"],
        },
      },
    })
  );
  const autoHub = new McpHub({ configPath: autoCfgPath, projectRoot: ROOT, stateDir: tmpDir });
  try {
    await autoHub.start();
    assert.equal(autoHub.getToolPolicies().am__echo_text?.requireApproval, true, "approvalPolicy:'auto' must require approval");
    assert.equal(autoHub.getToolPolicies().am__echo_text?.mandatoryApproval, false, "approvalPolicy:'auto' alone must not be mandatoryApproval");
    assert.equal(autoHub.getToolPolicies().am__echo_text?.noBatch, false, "approvalPolicy:'auto' alone must remain batchable");
  } finally {
    await autoHub.stop();
  }
  console.log("[1/3] McpHub unit, filtering, domain guard & crash recovery passed");
  return mockServersPath;
}

async function runFullHubE2E(tmpDir, mockServersPath) {
  const vars = await loadDevVars();
  const port = await getFreePort();
  const BASE = `http://127.0.0.1:${port}`;
  const persistDir = path.join(tmpDir, "wrangler-state");
  const cfgPath = path.join(tmpDir, "client-config.json");
  const wsDir = path.join(tmpDir, "workspace");
  await fs.mkdir(wsDir, { recursive: true });

  const wranglerScript = path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");
  const wranglerProc = spawn(
    process.execPath,
    [wranglerScript, "dev", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persistDir],
    {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    }
  );
  let logs = "";
  wranglerProc.stdout.on("data", (d) => (logs += d.toString()));
  wranglerProc.stderr.on("data", (d) => (logs += d.toString()));

  let clientHandle = null;
  try {
    await waitForHealth(BASE);

    const loginRes = await fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: vars.ADMIN_PASSWORD }),
    });
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.get("set-cookie").split(";")[0];

    clientHandle = await runClient({
      url: BASE,
      token: vars.CLIENT_TOKEN,
      name: "hub-e2e-pc",
      config: cfgPath,
      workspace: wsDir,
      servers: mockServersPath,
    });
    const { deviceId, mcpUrl, gatewayToken } = clientHandle.cfg;

    // Wait briefly for hello externalTools sync to settle
    await new Promise((r) => setTimeout(r, 300));

    // Fresh device defaults to fail-closed readonly before switching to auto for hub E2E
    const initStateRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(initStateRes.status, 200);
    const initStateJson = await initStateRes.json();
    assert.equal(initStateJson.state?.mode, "readonly", "Newly registered device must default to readonly");
    assert.equal(initStateJson.device?.gateway_token, undefined, "admin device GET must omit gateway_token");
    assert.equal(initStateJson.device?.has_gateway_token, true, "admin device GET must set has_gateway_token: true");
    const initAutoRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "auto" }),
    });
    assert.equal(initAutoRes.status, 200);
    await new Promise((r) => setTimeout(r, 150));

    // 1. Dynamic tools/list includes default built-ins (14) + 7 mock tools
    const defaultBuiltins = DEFAULT_TOOLS_SCHEMA.length;
    const listRes = await mcpCall(mcpUrl, gatewayToken, 1, "tools/list");
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.equal(
      toolNames.length,
      defaultBuiltins + 7,
      `Expected ${defaultBuiltins + 7} tools, got ${toolNames.length}: ${toolNames.join(",")}`
    );
    assert.ok(toolNames.includes("read_file"));
    assert.ok(toolNames.includes("mock__echo_text"));
    assert.ok(!toolNames.includes("mock__denied_secret"));

    // 2. External text tool call (with injected reason stripped downstream)
    const echoRes = await mcpCall(mcpUrl, gatewayToken, 2, "tools/call", {
      name: "mock__echo_text",
      arguments: { msg: "sample", reason: "读取示例页面" },
    });
    assert.equal(echoRes.result.isError, false);
    assert.equal(echoRes.result.content[0].text, "hello:sample");

    // 3. Multimodal image content block passthrough
    const imgRes = await mcpCall(mcpUrl, gatewayToken, 3, "tools/call", {
      name: "mock__return_image",
      arguments: {},
    });
    assert.equal(imgRes.result.isError, false);
    assert.equal(imgRes.result.content.length, 2);
    assert.equal(imgRes.result.content[0].text, "image-ready");
    assert.equal(imgRes.result.content[1].type, "image");
    assert.equal(imgRes.result.content[1].mimeType, "image/png");
    assert.ok(imgRes.result.content[1].data.startsWith("iVBORw0KGgo"));

    // 4. Oversized image payload guard (>750KB) keeps WebSocket alive
    const bigRes = await mcpCall(mcpUrl, gatewayToken, 4, "tools/call", {
      name: "mock__oversized_image",
      arguments: {},
    });
    assert.equal(bigRes.result.isError, false);
    assert.equal(bigRes.result.content[0].type, "text");
    assert.ok(bigRes.result.content[0].text.includes("exceeds 750KB relay limit"));

    // 5. Mandatory approval-gated external tool (local approvalTools) in auto mode
    const gatedCall = await mcpCall(mcpUrl, gatewayToken, 5, "tools/call", {
      name: "mock__gated_action",
      arguments: { target: "submit-quiz", reason: "提交测验" },
    });
    const gatedPayload = JSON.parse(gatedCall.result.content[0].text);
    assert.equal(gatedPayload.status, "APPROVAL_REQUIRED");
    assert.equal(gatedPayload.reason, "提交测验");
    assert.equal(gatedPayload.risk_level, "high");
    assert.equal(gatedPayload.mandatory_approval, true);
    assert.ok(gatedPayload.approval_id);

    const approveRes = await fetch(
      `${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/approvals/${encodeURIComponent(gatedPayload.approval_id)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "approve" }),
      }
    );
    assert.equal(approveRes.status, 200);
    const approveJson = await approveRes.json();
    assert.equal(approveJson.status, "executed");

    const fetchApproved = await mcpCall(mcpUrl, gatewayToken, 6, "tools/call", {
      name: "mock__gated_action",
      arguments: { target: "submit-quiz", approval_id: gatedPayload.approval_id },
    });
    assert.equal(fetchApproved.result.isError, false);
    assert.equal(fetchApproved.result.content[0].text, "gated-ok:submit-quiz");

    // 6. External tool audit log records in RelayHub commands table
    const stateRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(stateRes.status, 200);
    const devState = await stateRes.json();
    const auditCmds = devState?.state?.commands || [];
    assert.ok(
      auditCmds.some((c) => String(c.command).includes("mock__echo_text") && c.cwd === "hub:mock" && c.status === "ok"),
      "Expected mock__echo_text external tool audit entry"
    );
    assert.ok(
      auditCmds.some(
        (c) =>
          String(c.command).includes("mock__gated_action") &&
          String(c.command).includes("submit-quiz") &&
          c.cwd === "hub:mock" &&
          c.risk_level === "high" &&
          c.status === "ok"
      ),
      "Expected approved mock__gated_action mandatory-approval audit entry with risk_level='high'"
    );

    // 7. Live 3-state external tool toggle via Admin API (disabled / approval / allow / default)
    const setExtMode = async (toolName, mode) => {
      const r = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/external-tools`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ toolName, mode }),
      });
      return { status: r.status, json: await r.json() };
    };
    const setEchoMode = async (mode) => {
      const out = await setExtMode("mock__echo_text", mode);
      assert.equal(out.status, 200);
      return out.json;
    };
    const setGatewayMode = async (mode) => {
      const r = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/policy`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ mode }),
      });
      assert.equal(r.status, 200);
      await new Promise((res) => setTimeout(res, 150));
    };

    const disRes = await setEchoMode("disabled");
    assert.equal(disRes.externalToolsState.find((t) => t.name === "mock__echo_text")?.mode, "disabled");
    const listDisabled = await mcpCall(mcpUrl, gatewayToken, 7, "tools/list");
    assert.ok(!listDisabled.result.tools.some((t) => t.name === "mock__echo_text"), "Disabled tool must be hidden");
    const callDisabled = await mcpCall(mcpUrl, gatewayToken, 8, "tools/call", {
      name: "mock__echo_text",
      arguments: { msg: "blocked" },
    });
    assert.equal(callDisabled.result.isError, true);
    assert.ok(callDisabled.result.content[0].text.includes("disabled in Web Console"));

    await setEchoMode("approval");
    const listApproval = await mcpCall(mcpUrl, gatewayToken, 9, "tools/list");
    assert.ok(listApproval.result.tools.some((t) => t.name === "mock__echo_text"));

    // Independent positive case for ordinary optional approval (non-mandatory -> risk_level='medium' in audit)
    const callOptApproval = await mcpCall(mcpUrl, gatewayToken, 901, "tools/call", {
      name: "mock__echo_text",
      arguments: { msg: "opt-approved", reason: "测试普通可选审批正例" },
    });
    const optAprPayload = JSON.parse(callOptApproval.result.content[0].text);
    assert.equal(optAprPayload.status, "APPROVAL_REQUIRED");
    assert.equal(optAprPayload.risk_level, "moderate");
    assert.notEqual(optAprPayload.mandatory_approval, true);
    assert.ok(optAprPayload.approval_id);

    const optApproveRes = await fetch(
      `${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/approvals/${encodeURIComponent(optAprPayload.approval_id)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "approve" }),
      }
    );
    assert.equal(optApproveRes.status, 200);
    assert.equal((await optApproveRes.json()).status, "executed");

    const fetchOptApproved = await mcpCall(mcpUrl, gatewayToken, 902, "tools/call", {
      name: "mock__echo_text",
      arguments: { msg: "opt-approved", approval_id: optAprPayload.approval_id },
    });
    assert.equal(fetchOptApproved.result.isError, false);
    assert.equal(fetchOptApproved.result.content[0].text, "hello:opt-approved");

    const optStateRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(optStateRes.status, 200);
    const optAuditCmds = (await optStateRes.json())?.state?.commands || [];
    assert.ok(
      optAuditCmds.some(
        (c) =>
          String(c.command).includes("mock__echo_text") &&
          String(c.command).includes("opt-approved") &&
          c.cwd === "hub:mock" &&
          c.risk_level === "medium" &&
          c.status === "ok"
      ),
      "Expected approved mock__echo_text optional-approval audit entry with risk_level='medium'"
    );

    const callApproval = await mcpCall(mcpUrl, gatewayToken, 10, "tools/call", {
      name: "mock__echo_text",
      arguments: { msg: "needs-approval", reason: "测试动态切换审批" },
    });
    const pendingExtApr = JSON.parse(callApproval.result.content[0].text);
    assert.equal(pendingExtApr.status, "APPROVAL_REQUIRED");

    // S6: Disabling external tool after queuing must block approval execution
    await setEchoMode("disabled");
    const decideDisabled = await fetch(
      `${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/approvals/${encodeURIComponent(pendingExtApr.approval_id)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "approve" }),
      }
    );
    assert.equal(decideDisabled.status, 409);

    await setEchoMode("allow");
    const callAllow = await mcpCall(mcpUrl, gatewayToken, 11, "tools/call", {
      name: "mock__echo_text",
      arguments: { msg: "direct-ok", reason: "恢复直通" },
    });
    assert.equal(callAllow.result.isError, false);
    assert.equal(callAllow.result.content[0].text, "hello:direct-ok");

    const defRes = await setEchoMode("default");
    assert.equal(defRes.externalToolsState.find((t) => t.name === "mock__echo_text")?.mode, "allow");

    // 7b. Mandatory-approval negative matrix & readonly enforcement on mock__gated_action
    const gatedToolState = defRes.externalToolsState.find((t) => t.name === "mock__gated_action");
    assert.equal(gatedToolState?.mandatoryApproval, true);
    assert.equal(gatedToolState?.noBatch, true);
    assert.equal(gatedToolState?.mode, "approval");

    const downgradeGated = await setExtMode("mock__gated_action", "allow");
    assert.equal(downgradeGated.status, 403, "Mandatory-approval tool must reject downgrade to 'allow'");

    const forgedCtxCall = await mcpCall(mcpUrl, gatewayToken, 1101, "tools/call", {
      name: "mock__gated_action",
      arguments: {
        target: "forged",
        reason: "尝试伪造审批信封",
        __approvalContext: { approvalId: "apr_forged00", toolName: "mock__gated_action", serverId: "mock", engine: "external" },
      },
    });
    assert.equal(forgedCtxCall.result.isError, true);
    assert.ok(forgedCtxCall.result.content[0].text.includes("__approvalContext"));

    await setGatewayMode("bypass");
    const bypassGated = await mcpCall(mcpUrl, gatewayToken, 1102, "tools/call", {
      name: "mock__gated_action",
      arguments: { target: "bypass-attempt", reason: "bypass 模式下仍须人工审批" },
    });
    const bypassGatedPayload = JSON.parse(bypassGated.result.content[0].text);
    assert.equal(bypassGatedPayload.status, "APPROVAL_REQUIRED");
    assert.equal(bypassGatedPayload.mandatory_approval, true);
    assert.equal(bypassGatedPayload.risk_level, "high");
    const rejectBypassGated = await fetch(
      `${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/approvals/${encodeURIComponent(bypassGatedPayload.approval_id)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "reject" }),
      }
    );
    assert.equal(rejectBypassGated.status, 200);

    const batchGated = await mcpCall(mcpUrl, gatewayToken, 1103, "tools/call", {
      name: "batch_tools",
      arguments: {
        steps: [{ tool: "mock__gated_action", arguments: { target: "in-batch", reason: "尝试批量绕过" } }],
      },
    });
    assert.equal(batchGated.result.isError, true);
    assert.ok(batchGated.result.content[0].text.includes("cannot be batched"));

    await setGatewayMode("readonly");
    const roGated = await mcpCall(mcpUrl, gatewayToken, 1104, "tools/call", {
      name: "mock__gated_action",
      arguments: { target: "readonly-attempt", reason: "只读模式下禁止调用" },
    });
    assert.equal(roGated.result.isError, true);
    assert.ok(roGated.result.content[0].text.includes("READ-ONLY LOCKED"));

    const roEcho = await mcpCall(mcpUrl, gatewayToken, 1105, "tools/call", {
      name: "mock__echo_text",
      arguments: { msg: "readonly-blocked" },
    });
    assert.equal(roEcho.result.isError, true);
    assert.ok(roEcho.result.content[0].text.includes("READ-ONLY LOCKED"));

    await setGatewayMode("auto");

    // 8. Live browser domain blacklist/whitelist + port exception hot-reload
    const initBlockedLocal = await mcpCall(mcpUrl, gatewayToken, 12, "tools/call", {
      name: "mock__visit_url",
      arguments: { url: "http://127.0.0.1:3456/" },
    });
    assert.equal(initBlockedLocal.result.isError, true);
    assert.ok(initBlockedLocal.result.content[0].text.includes("blockedDomains"));

    const setDomainPolicy = async (payload) => {
      const r = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/domain-policy`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify(payload),
      });
      assert.equal(r.status, 200);
      return await r.json();
    };

    const allowSshRes = await setDomainPolicy({
      blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
      allowedDomains: ["127.0.0.1:3456"],
      strictAllowlist: false,
    });
    assert.deepEqual(allowSshRes.domainPolicy.allowedDomains, ["127.0.0.1:3456"]);
    assert.equal(allowSshRes.domainPolicy.strictAllowlist, false);

    // Wait briefly for WebSocket sync_config to apply in client hub
    await new Promise((r) => setTimeout(r, 250));

    const allowSshVisit = await mcpCall(mcpUrl, gatewayToken, 13, "tools/call", {
      name: "mock__visit_url",
      arguments: { url: "http://127.0.0.1:3456/" },
    });
    assert.equal(allowSshVisit.result.isError, false);
    assert.ok(allowSshVisit.result.content[0].text.includes("visited:http://127.0.0.1:3456/"));

    const otherLocalPort = await mcpCall(mcpUrl, gatewayToken, 14, "tools/call", {
      name: "mock__visit_url",
      arguments: { url: "http://127.0.0.1:8080/" },
    });
    assert.equal(otherLocalPort.result.isError, true);
    assert.ok(otherLocalPort.result.content[0].text.includes("blockedDomains"));

    const publicSiteOpen = await mcpCall(mcpUrl, gatewayToken, 15, "tools/call", {
      name: "mock__visit_url",
      arguments: { url: "https://github.com/test" },
    });
    assert.equal(publicSiteOpen.result.isError, false);

    // Enable strict allowlist mode -> public site blocked while 127.0.0.1:3456 stays allowed
    await setDomainPolicy({
      blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
      allowedDomains: ["127.0.0.1:3456"],
      strictAllowlist: true,
    });
    await new Promise((r) => setTimeout(r, 250));

    const strictBlockPublic = await mcpCall(mcpUrl, gatewayToken, 16, "tools/call", {
      name: "mock__visit_url",
      arguments: { url: "https://github.com/test" },
    });
    assert.equal(strictBlockPublic.result.isError, true);
    assert.ok(strictBlockPublic.result.content[0].text.includes("allowedDomains"));

    const resetDomRes = await setDomainPolicy({ reset: true });
    assert.deepEqual(resetDomRes.domainPolicy.allowedDomains, ["allowed.example.com"]);
    assert.equal(resetDomRes.domainPolicy.strictAllowlist, true);

    // 9. External MCP catalog mode (hub_search + hub_call) & policy enforcement
    const setServerMode = async (serverId, mode) => {
      const r = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/external-servers`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ serverId, mode }),
      });
      assert.equal(r.status, 200);
      return await r.json();
    };
    const catOn = await setServerMode("mock", "catalog");
    assert.equal(catOn.externalServersState.find((s) => s.serverId === "mock")?.mode, "catalog");
    const catList = await mcpCall(mcpUrl, gatewayToken, 17, "tools/list");
    const catNames = catList.result.tools.map((t) => t.name);
    assert.equal(
      catNames.length,
      defaultBuiltins + 2,
      `Expected ${defaultBuiltins} built-ins + 2 catalog tools, got ${catNames.length}`
    );
    assert.ok(catNames.includes("hub_search"));
    assert.ok(catNames.includes("hub_call"));
    assert.ok(!catNames.includes("mock__echo_text"));

    const searchRes = await mcpCall(mcpUrl, gatewayToken, 18, "tools/call", {
      name: "hub_search",
      arguments: { query: "echo", server_id: "mock" },
    });
    assert.equal(searchRes.result.isError, false);
    const searchJson = JSON.parse(searchRes.result.content[0].text);
    assert.ok(searchJson.tools.some((t) => t.name === "mock__echo_text"));

    const hubCallOk = await mcpCall(mcpUrl, gatewayToken, 19, "tools/call", {
      name: "hub_call",
      arguments: { tool: "mock__echo_text", arguments: { msg: "catalog-ok" }, reason: "测试目录调用" },
    });
    assert.equal(hubCallOk.result.isError, false);
    assert.equal(hubCallOk.result.content[0].text, "hello:catalog-ok");

    await setGatewayMode("bypass");
    const catGatedBypass = await mcpCall(mcpUrl, gatewayToken, 2001, "tools/call", {
      name: "hub_call",
      arguments: { tool: "mock__gated_action", arguments: { target: "cat-bypass" }, reason: "catalog bypass 仍须强制审批" },
    });
    const catGatedPayload = JSON.parse(catGatedBypass.result.content[0].text);
    assert.equal(catGatedPayload.status, "APPROVAL_REQUIRED");
    assert.equal(catGatedPayload.mandatory_approval, true);
    assert.equal(catGatedPayload.risk_level, "high");
    const rejectCatGated = await fetch(
      `${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/approvals/${encodeURIComponent(catGatedPayload.approval_id)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ decision: "reject" }),
      }
    );
    assert.equal(rejectCatGated.status, 200);

    const catBatchGated = await mcpCall(mcpUrl, gatewayToken, 2002, "tools/call", {
      name: "batch_tools",
      arguments: {
        steps: [
          {
            tool: "hub_call",
            arguments: { tool: "mock__gated_action", arguments: { target: "cat-batch" }, reason: "尝试目录批量绕过" },
          },
        ],
      },
    });
    assert.equal(catBatchGated.result.isError, true);
    assert.ok(catBatchGated.result.content[0].text.includes("cannot be batched"));
    await setGatewayMode("auto");

    await setEchoMode("disabled");
    const hubCallDisabled = await mcpCall(mcpUrl, gatewayToken, 20, "tools/call", {
      name: "hub_call",
      arguments: { tool: "mock__echo_text", arguments: { msg: "blocked" } },
    });
    assert.equal(hubCallDisabled.result.isError, true);
    await setEchoMode("default");
    await setServerMode("mock", "direct");
    const restoredList = await mcpCall(mcpUrl, gatewayToken, 21, "tools/list");
    assert.equal(restoredList.result.tools.length, defaultBuiltins + 7);

    // 10. Windows offline OCR fallback on ImageContent (preserving original image block)
    const ocrRes = await fetch(`${BASE}/api/admin/devices/${encodeURIComponent(deviceId)}/ocr-mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "win_ocr" }),
    });
    assert.equal(ocrRes.status, 200);
    await new Promise((r) => setTimeout(r, 250));
    setOcrRunnerForTest(async () => ({ ok: true, text: "CAPTURED_OCR_TEXT" }));
    try {
      const imgWithOcr = await mcpCall(mcpUrl, gatewayToken, 22, "tools/call", {
        name: "mock__return_image",
        arguments: {},
      });
      assert.equal(imgWithOcr.result.isError, false);
      assert.equal(imgWithOcr.result.content.length, 2);
      assert.ok(imgWithOcr.result.content[0].text.includes("image-ready"));
      assert.ok(imgWithOcr.result.content[0].text.includes("[Offline OCR]\nCAPTURED_OCR_TEXT"));
      assert.equal(imgWithOcr.result.content[1].type, "image");
    } finally {
      setOcrRunnerForTest(null);
    }
    if (isWindowsOcrSupported()) {
      const png10x10 = Buffer.from(
        "iVBORw0KGgoAAAANSUhEUgAAAAoAAAAKCAIAAAACUFjqAAAADklEQVR4nGP4z8DAwMDAwMDAAh4AAWAAAX4AAAAASUVORK5CYII=",
        "base64"
      );
      const realOcr = await recognizeImageBuffer(png10x10, { mimeType: "image/png" });
      assert.equal(realOcr.ok, true, `Real Windows OCR failed: ${realOcr.error}`);
    }
  } catch (err) {
    console.error("wrangler logs:\n", logs.slice(-2000));
    throw err;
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
      await new Promise((r) => setTimeout(r, 400));
    }
  }
  console.log("[2/3] Full Worker + RelayHub + Client + McpHub E2E passed");
}

async function runRealPlaywrightSmokeTest(tmpDir) {
  const pwServersPath = path.join(tmpDir, "pw-servers.json");
  await fs.writeFile(
    pwServersPath,
    JSON.stringify(
      {
        servers: {
          playwright: {
            enabled: true,
            engine: "inprocess",
            allowUnsafeBrowserCode: true,
            args: ["--browser", "chrome", "--isolated"],
            toolPrefix: "pw__",
            timeoutSec: 60,
            approvalPolicy: "bypass",
            approvalTools: ["browser_run_code_unsafe", "browser_evaluate"],
            allowTools: [
              "browser_navigate",
              "browser_navigate_back",
              "browser_snapshot",
              "browser_click",
              "browser_type",
              "browser_fill_form",
              "browser_select_option",
              "browser_press_key",
              "browser_wait_for",
              "browser_tabs",
              "browser_evaluate",
              "browser_run_code_unsafe",
              "browser_take_screenshot",
              "browser_handle_dialog",
              "browser_hover",
              "browser_close",
            ],
          },
        },
      },
      null,
      2
    )
  );

  const hub = new McpHub({ configPath: pwServersPath, projectRoot: ROOT, stateDir: tmpDir });
  try {
    await hub.start();
    const names = hub.getExposedSchemas().map((t) => t.name);
    assert.equal(names.length, 16, `Expected 16 curated pw__ tools, got ${names.length}`);
    for (const reqTool of [
      "pw__browser_navigate",
      "pw__browser_snapshot",
      "pw__browser_click",
      "pw__browser_fill_form",
      "pw__browser_run_code_unsafe",
      "pw__browser_take_screenshot",
    ]) {
      assert.ok(names.includes(reqTool), `Missing expected Playwright tool ${reqTool}`);
    }
    const schemasByName = new Map(hub.getExposedSchemas().map((t) => [t.name, t]));
    const policies = hub.getToolPolicies();
    for (const gatedTool of ["pw__browser_run_code_unsafe", "pw__browser_evaluate"]) {
      assert.equal(policies[gatedTool]?.requireApproval, true, `Expected requireApproval=true for ${gatedTool}`);
      assert.equal(policies[gatedTool]?.mandatoryApproval, true, `Expected mandatoryApproval=true for ${gatedTool}`);
      assert.equal(policies[gatedTool]?.noBatch, true, `Expected noBatch=true for ${gatedTool}`);
      assert.ok(
        schemasByName.get(gatedTool)?.inputSchema?.required?.includes("reason"),
        `Expected reason in required for ${gatedTool}`
      );
    }
  } finally {
    await hub.stop();
  }
  console.log("[3/4] In-process Playwright discovery smoke test passed");
}

async function runBrowserEngineP2Tests() {
  let s2Hits = 0;
  const s2 = http.createServer((_req, res) => {
    s2Hits++;
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><head><title>TargetS2</title></head><body><h1>SECRET_S2</h1></body></html>");
  });
  const s1 = http.createServer((req, res) => {
    if (req.url === "/redir") {
      res.writeHead(302, { Location: `http://127.0.0.1:${s2.address().port}/sec` });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(
      "<html><head><title>OriginS1</title></head><body><button id='btn' onclick=\"document.getElementById('out').textContent='DONE'\">Go</button><div id='out'>INIT</div></body></html>"
    );
  });
  await new Promise((r) => s2.listen(0, "127.0.0.1", r));
  await new Promise((r) => s1.listen(0, "127.0.0.1", r));
  const p1 = s1.address().port;
  const p2 = s2.address().port;

  const eng = new InProcessBrowserServer("pw", {
    args: ["--browser", "chrome", "--isolated", "--headless"],
    blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
    allowedDomains: [`127.0.0.1:${p1}`],
    strictAllowlist: true,
  });

  try {
    const rOk = await eng.request("tools/call", {
      name: "browser_navigate",
      arguments: { url: `http://127.0.0.1:${p1}/` },
    });
    assert.equal(rOk.isError, false);
    assert.ok(rOk.content[0].text.includes("OriginS1"));

    const rPortBlocked = await eng.request("tools/call", {
      name: "browser_navigate",
      arguments: { url: `http://127.0.0.1:${p2}/` },
    });
    assert.equal(rPortBlocked.isError, true, "Different port 127.0.0.1:p2 must be blocked");

    let redirThrew = false;
    try {
      const rRedir = await eng.request("tools/call", {
        name: "browser_navigate",
        arguments: { url: `http://127.0.0.1:${p1}/redir` },
      });
      if (rRedir.isError) redirThrew = true;
    } catch {
      redirThrew = true;
    }
    assert.equal(redirThrew, true, "HTTP 302 redirect to blocked port must abort");
    assert.equal(s2Hits, 0, "Zero requests may hit blocked 302 destination server");

    // Batch execution recovery after aborted 302 redirect + forbidden unsafe action gate
    const rBatch = await eng.request("tools/call", {
      name: "browser_batch",
      arguments: {
        steps: [
          { action: "navigate", url: `http://127.0.0.1:${p1}/` },
          { action: "click", target: "#btn" },
          { action: "wait_for", text: "DONE", time: 5 },
        ],
      },
    });
    assert.equal(rBatch.isError, false);
    assert.ok(rBatch.content[0].text.includes("DONE"));

    const rGateBatch = await eng.request("tools/call", {
      name: "browser_batch",
      arguments: { steps: [{ action: "evaluate", function: "() => 1" }] },
    });
    assert.equal(rGateBatch.isError, true);

    const rShot = await eng.request("tools/call", { name: "browser_take_screenshot", arguments: {} });
    const img = rShot.content.find((c) => c.type === "image");
    assert.equal(img?.mimeType, "image/jpeg");

    // Hot <5ms domain policy reload without killing Chromium instance
    const browserBefore = eng.browser;
    const tPol0 = performance.now();
    eng.applyDomainPolicy({
      blockedDomains: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
      allowedDomains: [`127.0.0.1:${p1}`, `127.0.0.1:${p2}`],
      strictAllowlist: true,
    });
    const tPolMs = performance.now() - tPol0;
    assert.ok(tPolMs < 5, `Hot domain policy reload took too long: ${tPolMs}ms`);
    assert.equal(eng.browser, browserBefore, "Hot domain policy must not kill active Chrome");

    const rNowAllowed = await eng.request("tools/call", {
      name: "browser_navigate",
      arguments: { url: `http://127.0.0.1:${p2}/` },
    });
    assert.equal(rNowAllowed.isError, false);
    assert.ok(rNowAllowed.content[0].text.includes("TargetS2"));
    assert.equal(s2Hits, 1);
  } finally {
    await eng.stop();
    s1.close();
    s2.close();
  }
  console.log("[4/4] InProcessBrowserServer P2 domain redirect, batch & hot-policy tests passed");
}

async function runHttpAndSseTransportTests() {
  // 1. Streamable HTTP MCP Server (JSON + SSE responses + Mcp-Session-Id + AbortSignal + timeout + DELETE)
  let deletedSessionId = "";
  let seenAuthHeader = "";
  const httpSrv = http.createServer((req, res) => {
    if (req.method === "DELETE") {
      deletedSessionId = String(req.headers["mcp-session-id"] || "");
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method !== "POST") {
      res.writeHead(405);
      res.end();
      return;
    }
    seenAuthHeader = String(req.headers["x-test-secret"] || "");
    const chunks = [];
    req.on("data", (d) => chunks.push(d));
    req.on("end", () => {
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
      if (msg.method === "notifications/initialized") {
        res.writeHead(202, { "Mcp-Session-Id": "sess-http-1" });
        res.end();
        return;
      }
      if (msg.method === "initialize") {
        res.writeHead(200, { "Content-Type": "application/json", "Mcp-Session-Id": "sess-http-1" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            result: { protocolVersion: "2025-03-26", capabilities: { tools: {} } },
          })
        );
        return;
      }
      if (msg.method === "tools/list") {
        res.writeHead(200, { "Content-Type": "text/event-stream", "Mcp-Session-Id": "sess-http-1" });
        const body = {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            tools: [
              {
                name: "ping_http",
                description: "HTTP ping tool",
                inputSchema: { type: "object", properties: { v: { type: "string" } } },
              },
              {
                name: "slow_http",
                description: "Slow HTTP tool",
                inputSchema: { type: "object", properties: {} },
              },
            ],
          },
        };
        res.end(`event: message\ndata: ${JSON.stringify(body)}\n\n`);
        return;
      }
      if (msg.method === "tools/call" && msg.params?.name === "slow_http") {
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "late" }] } }));
          }
        }, 3000);
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: `http:${msg.params?.arguments?.v || ""}` }] },
        })
      );
    });
  });
  await new Promise((r) => httpSrv.listen(0, "127.0.0.1", r));
  const httpPort = httpSrv.address().port;

  const httpClient = new HttpMcpServer("http_test", {
    transport: "http",
    url: `http://127.0.0.1:${httpPort}/mcp`,
    headers: { "X-Test-Secret": "hdr-secret-999" },
  });
  try {
    const tools = await httpClient.ensureStarted();
    assert.equal(tools.length, 2);
    assert.equal(seenAuthHeader, "hdr-secret-999");

    const callRes = await httpClient.request("tools/call", { name: "ping_http", arguments: { v: "ok" } }, 5000);
    assert.equal(callRes.content[0].text, "http:ok");

    await assert.rejects(
      httpClient.request("tools/call", { name: "slow_http", arguments: {} }, 200),
      /timed out/
    );

    const ac = new AbortController();
    setTimeout(() => ac.abort(), 100);
    await assert.rejects(
      httpClient.request("tools/call", { name: "slow_http", arguments: {} }, 5000, ac.signal),
      /aborted/
    );
  } finally {
    await httpClient.stop();
    httpSrv.close();
  }
  assert.equal(deletedSessionId, "sess-http-1");

  // 2. Legacy SSE MCP Server (GET /sse -> endpoint event, POST /messages -> 202 + SSE reply)
  const sseClients = new Set();
  const sseSrv = http.createServer((req, res) => {
    if (req.method === "GET" && req.url === "/sse") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
      res.write("event: endpoint\ndata: /messages?sid=sse1\n\n");
      sseClients.add(res);
      req.on("close", () => sseClients.delete(res));
      return;
    }
    if (req.method === "POST" && req.url?.startsWith("/messages")) {
      const chunks = [];
      req.on("data", (d) => chunks.push(d));
      req.on("end", () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
        res.writeHead(202);
        res.end("Accepted");
        if (msg.method === "notifications/initialized") return;
        let result;
        if (msg.method === "initialize") {
          result = { protocolVersion: "2024-11-05", capabilities: { tools: {} } };
        } else if (msg.method === "tools/list") {
          result = {
            tools: [{ name: "ping_sse", description: "SSE ping tool", inputSchema: { type: "object", properties: { x: { type: "string" } } } }],
          };
        } else if (msg.params?.name === "slow_sse") {
          return;
        } else {
          result = { content: [{ type: "text", text: `sse:${msg.params?.arguments?.x || ""}` }] };
        }
        const frame = `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result })}\n\n`;
        for (const c of sseClients) c.write(frame);
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => sseSrv.listen(0, "127.0.0.1", r));
  const ssePort = sseSrv.address().port;

  const sseClient = new HttpMcpServer("sse_test", {
    transport: "sse",
    url: `http://127.0.0.1:${ssePort}/sse`,
  });
  try {
    const tools = await sseClient.ensureStarted();
    assert.equal(tools.length, 1);
    assert.equal(tools[0].name, "ping_sse");
    const callRes = await sseClient.request("tools/call", { name: "ping_sse", arguments: { x: "hi" } }, 5000);
    assert.equal(callRes.content[0].text, "sse:hi");

    const ac = new AbortController();
    setTimeout(() => ac.abort(), 80);
    await assert.rejects(
      sseClient.request("tools/call", { name: "slow_sse", arguments: {} }, 5000, ac.signal),
      /aborted/
    );
  } finally {
    await sseClient.stop();
    for (const c of sseClients) c.end();
    sseSrv.close();
  }
  console.log("[5/6] Streamable HTTP & Legacy SSE MCP client transport tests passed");
}

async function runHubDynamicLifecycleTests(tmpDir) {
  const fakeRoot = path.join(tmpDir, "fake-root");
  const fakeState = path.join(tmpDir, "fake-state");
  await fs.mkdir(fakeRoot, { recursive: true });
  await fs.mkdir(fakeState, { recursive: true });

  const rootServersPath = path.join(fakeRoot, "servers.json");
  const initialRootContent =
    JSON.stringify(
      {
        servers: {
          mock: {
            enabled: true,
            command: "node",
            args: [`${ROOT}/test/mock-mcp-server.mjs`],
            toolPrefix: "mock__",
            timeoutSec: 30,
            approvalPolicy: "bypass",
            approvalTools: ["gated_action"],
            allowTools: ["echo_text", "pid_info", "gated_action"],
            blockedDomains: ["localhost"],
          },
        },
      },
      null,
      2
    ) + "\n";
  await fs.writeFile(rootServersPath, initialRootContent, "utf-8");

  const closedPort = await getFreePort();
  let transientSrv = null;

  const hub = new McpHub({
    configPath: rootServersPath,
    projectRoot: fakeRoot,
    stateDir: fakeState,
  });

  try {
    await hub.start();
    const pidBefore = (await hub.callTool("mock__pid_info", {})).text.trim();

    // Upsert transient HTTP server while its port is closed -> persists cleanly to fakeState/servers.json without touching fakeRoot/servers.json
    const addClosed = await hub.upsertServer("transient_http", {
      enabled: true,
      transport: "http",
      url: `http://127.0.0.1:${closedPort}/mcp`,
      toolPrefix: "th__",
      approvalPolicy: "bypass",
      timeoutSec: 30,
      setHeaders: { Authorization: "Bearer secret-header-123" },
    });
    assert.equal(addClosed.ok, true);
    assert.equal(addClosed.runtime.status, "error");
    assert.equal(await fs.readFile(rootServersPath, "utf-8"), initialRootContent, "Root servers.json must never be mutated");

    const stateServersPath = path.join(fakeState, "servers.json");
    const savedStateJson = JSON.parse(await fs.readFile(stateServersPath, "utf-8"));
    assert.ok(savedStateJson.servers.transient_http, "Migrated servers.json must include new server");
    assert.ok(savedStateJson.servers.mock, "Migrated servers.json must preserve existing servers");

    // Existing running mock server must NOT have been restarted
    assert.equal((await hub.callTool("mock__pid_info", {})).text.trim(), pidBefore);

    // Edit mock server: must preserve allowTools / blockedDomains / approvalTools and redact env values from summary
    const editMock = await hub.upsertServer("mock", {
      timeoutSec: 45,
      setEnv: { TEST_API_KEY: "top-secret-env-val" },
    });
    assert.equal(editMock.ok, true);
    const afterEditJson = JSON.parse(await fs.readFile(stateServersPath, "utf-8"));
    assert.deepEqual(afterEditJson.servers.mock.allowTools, ["echo_text", "pid_info", "gated_action"]);
    assert.deepEqual(afterEditJson.servers.mock.blockedDomains, ["localhost"]);
    assert.deepEqual(afterEditJson.servers.mock.approvalTools, ["gated_action"]);
    assert.equal(afterEditJson.servers.mock.timeoutSec, 45);
    assert.equal(afterEditJson.servers.mock.env.TEST_API_KEY, "top-secret-env-val");

    const sumStr = JSON.stringify(hub.getConfiguredServersSummary());
    assert.ok(!sumStr.includes("top-secret-env-val"), "Summary must never leak env value");
    assert.ok(!sumStr.includes("secret-header-123"), "Summary must never leak header value");
    const mockSummary = hub.getConfiguredServersSummary().find((s) => s.serverId === "mock");
    assert.deepEqual(mockSummary.envKeys, ["TEST_API_KEY"]);

    // Explicitly unset env key
    await hub.upsertServer("mock", { unsetEnvKeys: ["TEST_API_KEY"] });
    const afterUnsetJson = JSON.parse(await fs.readFile(stateServersPath, "utf-8"));
    assert.equal(afterUnsetJson.servers.mock.env, undefined);

    const pidAfterMockRestart = (await hub.callTool("mock__pid_info", {})).text.trim();

    // Bring up the transient HTTP server and single-server reload without disturbing mock
    transientSrv = http.createServer((req, res) => {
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
        if (msg.method === "initialize") result = { protocolVersion: "2025-03-26", capabilities: { tools: {} } };
        else if (msg.method === "tools/list") {
          result = { tools: [{ name: "ping", description: "Ping", inputSchema: { type: "object", properties: {} } }] };
        } else if (msg.method === "tools/call") {
          result = {
            content: [
              {
                type: "text",
                text: `ok:hasBearer=${req.headers.authorization === "Bearer secret-header-123"};Authorization: ${req.headers.authorization || ""}`,
              },
            ],
          };
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
      });
    });
    await new Promise((r) => transientSrv.listen(closedPort, "127.0.0.1", r));

    const reloaded = await hub.reloadServer("transient_http");
    assert.equal(reloaded.ok, true);
    assert.equal(reloaded.runtime.status, "running");
    assert.equal((await hub.callTool("mock__pid_info", {})).text.trim(), pidAfterMockRestart, "Single-server reload must not touch other running servers");

    const pingRes = await hub.callTool("th__ping", {});
    assert.equal(pingRes.ok, true);
    assert.ok(pingRes.text.includes("hasBearer=true"), `Expected configured Authorization header to be forwarded, got: ${pingRes.text}`);
    assert.ok(!pingRes.text.includes("secret-header-123"), `Authorization header output must pass redaction, got: ${pingRes.text}`);
    assert.ok(pingRes.text.includes("[REDACTED]"), `Expected redacted marker, got: ${pingRes.text}`);

    // Delete transient_http
    const delRes = await hub.deleteServer("transient_http");
    assert.equal(delRes.ok, true);
    assert.ok(!hub.hasTool("th__ping"));
    assert.equal(hub.getConfiguredServersSummary().some((s) => s.serverId === "transient_http"), false);
  } finally {
    await hub.stop();
    if (transientSrv) transientSrv.close();
  }
  console.log("[6/6] McpHub stateDir migration, field preservation, single-server reload & deletion tests passed");
}

async function main() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gemini-mcp-hub-test-"));
  try {
    const mockServersPath = await runMockHubLifecycleTests(tmpDir);
    await runFullHubE2E(tmpDir, mockServersPath);
    await runRealPlaywrightSmokeTest(tmpDir);
    await runBrowserEngineP2Tests();
    await runHttpAndSseTransportTests();
    await runHubDynamicLifecycleTests(tmpDir);
    console.log("\nALL HUB TESTS PASSED!");
  } catch (err) {
    console.error("\nHUB TEST FAILED:", err);
    process.exitCode = 1;
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(process.exitCode ?? 0);
}

main();
