// S6 config role offline tests (role: config).
// Covers strict preflightEdits validation, startup rejection before registration,
// config preservation across init/register and sync_config token/name rotation,
// remote/CLI/MCP-arg override resistance, trusted state propagation, and system_info output.
// Runs directly via: node test/edit-preflight-config.test.mjs

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { parsePreflightEdits, runClient } from "../client/index.mjs";
import { normalizePreflightMode, resolvePreflightMode } from "../client/local-authority.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s6-config");
const IS_WIN = process.platform === "win32";
const SYNTH_WIN_SHA = "a".repeat(64);
const SYNTH_WIN_CFG = {
  helperPath: "C:\\synthetic-s6-missing\\GmhSyntaxCheck.exe",
  sha256: SYNTH_WIN_SHA,
};

async function makeTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, `${prefix}-`));
}

async function exists(filePath) {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(predicate, label, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

function encodeWsTextFrame(str) {
  const payload = Buffer.from(str, "utf-8");
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x81;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function decodeWsFrames(buf, onText) {
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const b0 = buf[offset];
    const b1 = buf[offset + 1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let hdr = 2;
    if (len === 126) {
      if (offset + 4 > buf.length) break;
      len = buf.readUInt16BE(offset + 2);
      hdr = 4;
    } else if (len === 127) {
      if (offset + 10 > buf.length) break;
      len = Number(buf.readBigUInt64BE(offset + 2));
      hdr = 10;
    }
    const maskBytes = masked ? 4 : 0;
    if (offset + hdr + maskBytes + len > buf.length) break;
    const start = offset + hdr + maskBytes;
    const data = Buffer.from(buf.subarray(start, start + len));
    if (masked) {
      const mask = buf.subarray(offset + hdr, offset + hdr + 4);
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
    }
    offset = start + len;
    if (opcode === 0x01) {
      onText(data.toString("utf-8"));
    }
  }
  return buf.subarray(offset);
}

async function startMockGateway({ onHello } = {}) {
  const clients = [];
  const pendingRpcs = new Map();
  let registerHits = 0;
  let rpcSeq = 0;
  let baseUrl = "";

  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/client/register") {
      registerHits++;
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            deviceId: "dev_s6_cfg_synth",
            deviceSecret: "sec_s6_cfg_synth",
            name: "s6-cfg-synth",
            mcpUrl: `${baseUrl}/mcp/dev_s6_cfg_synth`,
            wsUrl: `${baseUrl.replace("http:", "ws:")}/ws/client`,
            gatewayToken: "gw_s6_cfg_initial",
          })
        );
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    const entry = {
      socket,
      messages: [],
      sendJson(obj) {
        socket.write(encodeWsTextFrame(JSON.stringify(obj)));
      },
      rpc(msg, timeoutMs = 8000) {
        const id = `rpc_${++rpcSeq}`;
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            pendingRpcs.delete(id);
            reject(new Error(`RPC timeout for ${msg.type} ${msg.name || ""}`));
          }, timeoutMs);
          pendingRpcs.set(id, { resolve, reject, timer });
          this.sendJson({ ...msg, id });
        });
      },
    };
    clients.push(entry);
    let rx = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      rx = decodeWsFrames(rx, (text) => {
        if (text === "ping") {
          socket.write(encodeWsTextFrame("pong"));
          return;
        }
        let msg;
        try {
          msg = JSON.parse(text);
        } catch {
          return;
        }
        entry.messages.push(msg);
        if (msg.type === "hello") {
          const reply = onHello?.(msg, entry);
          if (reply) entry.sendJson(reply);
          return;
        }
        if (msg.type === "tool_result" && msg.id && pendingRpcs.has(msg.id)) {
          const p = pendingRpcs.get(msg.id);
          pendingRpcs.delete(msg.id);
          clearTimeout(p.timer);
          p.resolve(msg);
        }
      });
    });
    socket.on("error", () => {});
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  return {
    baseUrl,
    getRegisterHits: () => registerHits,
    resetRegisterHits: () => {
      registerHits = 0;
    },
    async waitForHello(timeoutMs = 5000) {
      await waitFor(
        () => clients.some((c) => c.messages.some((m) => m.type === "hello")),
        "client hello",
        timeoutMs
      );
      return clients.find((c) => c.messages.some((m) => m.type === "hello"));
    },
    async close() {
      for (const p of pendingRpcs.values()) {
        clearTimeout(p.timer);
        p.reject(new Error("Mock gateway closed"));
      }
      pendingRpcs.clear();
      for (const c of clients) {
        try {
          c.socket.destroy();
        } catch {}
      }
      await new Promise((r) => server.close(r));
    },
  };
}

// 1. Strict enum and dependency checks in parsePreflightEdits
function testParsePreflightEdits() {
  assert.equal(parsePreflightEdits(undefined), "off");
  assert.equal(parsePreflightEdits(undefined, { hasWindowsSyntaxCheck: true }), "off");
  assert.equal(parsePreflightEdits("off"), "off");
  assert.equal(parsePreflightEdits("off", { hasWindowsSyntaxCheck: true }), "off");
  assert.equal(parsePreflightEdits("json"), "json");
  assert.equal(parsePreflightEdits("json", { hasWindowsSyntaxCheck: true }), "json");
  assert.equal(parsePreflightEdits("json-js", { hasWindowsSyntaxCheck: true }), "json-js");

  assert.throws(
    () => parsePreflightEdits("json-js", { hasWindowsSyntaxCheck: false }),
    /windowsSyntaxCheck/i
  );
  assert.throws(() => parsePreflightEdits("json-js"), /windowsSyntaxCheck/i);

  const badSentinel = "S6_BAD_MODE_SENTINEL_9911";
  const invalidValues = [
    null,
    true,
    false,
    0,
    1,
    123,
    {},
    [],
    "",
    " ",
    "OFF",
    "JSON",
    " json ",
    "json-js ",
    "js",
    "all",
    "true",
    badSentinel,
  ];
  for (const bad of invalidValues) {
    assert.throws(
      () => parsePreflightEdits(bad, { hasWindowsSyntaxCheck: true }),
      (err) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes(badSentinel), `Error must not echo raw invalid value: ${err.message}`);
        return true;
      },
      `Expected reject for ${JSON.stringify(bad)}`
    );
  }
  console.log("[PASS] 1. parsePreflightEdits strict enum, dependency & no-echo validation");
}

function testSharedPreflightHelpers() {
  assert.equal(normalizePreflightMode(undefined), "off");
  assert.equal(normalizePreflightMode("off"), "off");
  assert.equal(normalizePreflightMode("json"), "json");
  assert.equal(normalizePreflightMode("json-js"), "json-js");
  assert.throws(() => normalizePreflightMode("JSON"), /\[PREFLIGHT\] invalid preflightEdits mode/);
  assert.throws(() => normalizePreflightMode(null), /\[PREFLIGHT\] invalid preflightEdits mode/);
  assert.equal(resolvePreflightMode(undefined, undefined), "off");
  assert.equal(resolvePreflightMode("json", undefined), "json");
  assert.equal(resolvePreflightMode(undefined, "json-js"), "json-js");
  assert.equal(resolvePreflightMode("json", "json"), "json");
  assert.throws(() => resolvePreflightMode("json", "off"), /\[PREFLIGHT\] preflightEdits policy changed/);
  assert.throws(() => resolvePreflightMode("off", "BAD"), /\[PREFLIGHT\] invalid preflightEdits mode/);
  console.log("[PASS] 1b. shared normalizePreflightMode & resolvePreflightMode helpers");
}

// 2. Startup rejects invalid preflightEdits / missing or bad windowsSyntaxCheck BEFORE registration or config write
async function testStartupRejectionBeforeRegister(gw) {
  const dir = await makeTempDir("reject");
  const wsDir = path.join(dir, "ws");
  const cfgPath = path.join(dir, "config.json");
  await fs.mkdir(wsDir, { recursive: true });

  const cases = [
    { label: "null", extra: { preflightEdits: null } },
    { label: "boolean", extra: { preflightEdits: true } },
    { label: "number", extra: { preflightEdits: 2 } },
    { label: "array", extra: { preflightEdits: ["json"] } },
    { label: "object", extra: { preflightEdits: { mode: "json" } } },
    { label: "empty string", extra: { preflightEdits: "" } },
    { label: "uppercase JSON", extra: { preflightEdits: "JSON" } },
    { label: "padded json", extra: { preflightEdits: " json " } },
    { label: "unknown mode", extra: { preflightEdits: "js" } },
    { label: "json-js without windowsSyntaxCheck", extra: { preflightEdits: "json-js" } },
    {
      label: "json-js with invalid windowsSyntaxCheck sha256",
      extra: {
        preflightEdits: "json-js",
        windowsSyntaxCheck: { helperPath: SYNTH_WIN_CFG.helperPath, sha256: "not-a-hash" },
      },
    },
    {
      label: "json-js with invalid windowsSyntaxCheck basename",
      extra: {
        preflightEdits: "json-js",
        windowsSyntaxCheck: { helperPath: "C:\\synthetic-s6-missing\\node.exe", sha256: SYNTH_WIN_SHA },
      },
    },
  ];

  gw.resetRegisterHits();
  for (const tc of cases) {
    const rawCfg = JSON.stringify({
      serverUrl: gw.baseUrl,
      clientToken: "ct_s6_synth",
      defaultWorkspace: wsDir,
      ...tc.extra,
    });
    await fs.writeFile(cfgPath, rawCfg, "utf-8");
    await assert.rejects(
      () =>
        runClient({
          subcommand: "init",
          config: cfgPath,
          servers: "none",
          maxStartupRetries: 1,
        }),
      `Expected startup rejection for ${tc.label}`
    );
    assert.equal(gw.getRegisterHits(), 0, `Must not register gateway on invalid config (${tc.label})`);
    const afterRaw = await fs.readFile(cfgPath, "utf-8");
    assert.equal(afterRaw, rawCfg, `Must not rewrite config.json on rejection (${tc.label})`);
  }

  // On win32, config.json inside a local workspace root must also be rejected for json-js before register.
  if (IS_WIN) {
    const innerCfgPath = path.join(wsDir, "config.json");
    const innerRaw = JSON.stringify({
      serverUrl: gw.baseUrl,
      clientToken: "ct_s6_synth",
      defaultWorkspace: wsDir,
      preflightEdits: "json-js",
      windowsSyntaxCheck: SYNTH_WIN_CFG,
    });
    await fs.writeFile(innerCfgPath, innerRaw, "utf-8");
    await assert.rejects(
      () =>
        runClient({
          subcommand: "init",
          config: innerCfgPath,
          servers: "none",
          maxStartupRetries: 1,
        }),
      /工作区之外|outside/i
    );
    assert.equal(gw.getRegisterHits(), 0, "Must not register when json-js config is inside workspace");
    assert.equal(await fs.readFile(innerCfgPath, "utf-8"), innerRaw);
  }

  // Config inside a local workspace root must also be rejected for "json" mode before register (all platforms).
  const jsonInnerCfgPath = path.join(wsDir, "config-json-inside.json");
  const jsonInnerRaw = JSON.stringify({
    serverUrl: gw.baseUrl,
    clientToken: "ct_s6_synth",
    defaultWorkspace: wsDir,
    preflightEdits: "json",
  });
  await fs.writeFile(jsonInnerCfgPath, jsonInnerRaw, "utf-8");
  await assert.rejects(
    () =>
      runClient({
        subcommand: "init",
        config: jsonInnerCfgPath,
        servers: "none",
        maxStartupRetries: 1,
      }),
    /工作区之外|outside/i
  );
  assert.equal(gw.getRegisterHits(), 0, "Must not register when json config is inside workspace");
  assert.equal(await fs.readFile(jsonInnerCfgPath, "utf-8"), jsonInnerRaw);

  const nestedDir = path.join(wsDir, "sub");
  await fs.mkdir(nestedDir, { recursive: true });
  const nestedCfgPath = path.join(nestedDir, "config.json");
  const nestedRaw = JSON.stringify({
    serverUrl: gw.baseUrl,
    clientToken: "ct_s6_synth",
    defaultWorkspace: wsDir,
    preflightEdits: "json",
  });
  await fs.writeFile(nestedCfgPath, nestedRaw, "utf-8");
  await assert.rejects(
    () =>
      runClient({
        subcommand: "init",
        config: nestedCfgPath,
        servers: "none",
        maxStartupRetries: 1,
      }),
    /工作区之外|outside/i
  );
  assert.equal(gw.getRegisterHits(), 0, "Must not register when nested json config is inside workspace");
  assert.equal(await fs.readFile(nestedCfgPath, "utf-8"), nestedRaw);

  console.log("[PASS] 2. startup rejects invalid preflightEdits and dependency failures before register/save");
}

// 3. init/register preserves explicit preflightEdits and leaves omitted key absent
async function testInitPreservesConfig(gw) {
  const dir = await makeTempDir("init");
  const wsDir = path.join(dir, "ws");
  await fs.mkdir(wsDir, { recursive: true });

  // Omitted stays omitted (preserves original config merge behavior)
  const omittedCfgPath = path.join(dir, "omitted.json");
  await fs.writeFile(
    omittedCfgPath,
    JSON.stringify({ serverUrl: gw.baseUrl, clientToken: "ct_s6", defaultWorkspace: wsDir }),
    "utf-8"
  );
  await runClient({ subcommand: "init", config: omittedCfgPath, servers: "none", maxStartupRetries: 1 });
  const omittedSaved = JSON.parse(await fs.readFile(omittedCfgPath, "utf-8"));
  assert.equal(Object.prototype.hasOwnProperty.call(omittedSaved, "preflightEdits"), false);

  // Explicit "off" is preserved
  const offCfgPath = path.join(dir, "off.json");
  await fs.writeFile(
    offCfgPath,
    JSON.stringify({ serverUrl: gw.baseUrl, clientToken: "ct_s6", defaultWorkspace: wsDir, preflightEdits: "off" }),
    "utf-8"
  );
  await runClient({ subcommand: "init", config: offCfgPath, servers: "none", maxStartupRetries: 1 });
  const offSaved = JSON.parse(await fs.readFile(offCfgPath, "utf-8"));
  assert.equal(offSaved.preflightEdits, "off");

  // Explicit "json" is preserved without windowsSyntaxCheck
  const jsonCfgPath = path.join(dir, "json.json");
  await fs.writeFile(
    jsonCfgPath,
    JSON.stringify({ serverUrl: gw.baseUrl, clientToken: "ct_s6", defaultWorkspace: wsDir, preflightEdits: "json" }),
    "utf-8"
  );
  await runClient({ subcommand: "init", config: jsonCfgPath, servers: "none", maxStartupRetries: 1 });
  const jsonSaved = JSON.parse(await fs.readFile(jsonCfgPath, "utf-8"));
  assert.equal(jsonSaved.preflightEdits, "json");
  assert.equal(Object.prototype.hasOwnProperty.call(jsonSaved, "windowsSyntaxCheck"), false);

  // On win32, "json-js" with syntactically valid windowsSyntaxCheck (missing helper file on disk)
  // succeeds at startup/init and preserves both fields intact.
  if (IS_WIN) {
    const jsCfgPath = path.join(dir, "json-js.json");
    await fs.writeFile(
      jsCfgPath,
      JSON.stringify({
        serverUrl: gw.baseUrl,
        clientToken: "ct_s6",
        defaultWorkspace: wsDir,
        preflightEdits: "json-js",
        windowsSyntaxCheck: SYNTH_WIN_CFG,
      }),
      "utf-8"
    );
    await runClient({ subcommand: "init", config: jsCfgPath, servers: "none", maxStartupRetries: 1 });
    const jsSaved = JSON.parse(await fs.readFile(jsCfgPath, "utf-8"));
    assert.equal(jsSaved.preflightEdits, "json-js");
    assert.deepEqual(jsSaved.windowsSyntaxCheck, SYNTH_WIN_CFG);
  }

  // Compatibility: "off" and omitted preflightEdits remain allowed when config.json is inside workspace.
  const offInsideCfgPath = path.join(wsDir, "off-inside.json");
  await fs.writeFile(
    offInsideCfgPath,
    JSON.stringify({ serverUrl: gw.baseUrl, clientToken: "ct_s6", defaultWorkspace: wsDir, preflightEdits: "off" }),
    "utf-8"
  );
  await runClient({ subcommand: "init", config: offInsideCfgPath, servers: "none", maxStartupRetries: 1 });
  assert.equal(JSON.parse(await fs.readFile(offInsideCfgPath, "utf-8")).preflightEdits, "off");

  const omittedInsideCfgPath = path.join(wsDir, "omitted-inside.json");
  await fs.writeFile(
    omittedInsideCfgPath,
    JSON.stringify({ serverUrl: gw.baseUrl, clientToken: "ct_s6", defaultWorkspace: wsDir }),
    "utf-8"
  );
  await runClient({ subcommand: "init", config: omittedInsideCfgPath, servers: "none", maxStartupRetries: 1 });
  assert.equal(Object.prototype.hasOwnProperty.call(JSON.parse(await fs.readFile(omittedInsideCfgPath, "utf-8")), "preflightEdits"), false);

  console.log("[PASS] 3. init/register preserves preflightEdits without altering omitted-key behavior");
}

// 4. Full loopback mock-gateway session: sync_config rotation preservation, remote/CLI/arg resistance, valid & stopped sessions
async function testLoopbackSyncAndTrustedState() {
  // 4a. local "json": remote tries to downgrade to "off" and inject windowsSyntaxCheck during token/name rotation
  {
    const dir = await makeTempDir("ws-json");
    const wsDir = path.join(dir, "ws");
    const cfgPath = path.join(dir, "config.json");
    await fs.mkdir(wsDir, { recursive: true });
    await fs.writeFile(
      cfgPath,
      JSON.stringify({
        serverUrl: "",
        clientToken: "ct_s6",
        defaultWorkspace: wsDir,
        preflightEdits: "json",
      }),
      "utf-8"
    );

    const gw = await startMockGateway({
      onHello: (_msg, client) => {
        client.sendJson({
          type: "sync_config",
          connId: "conn_s6_1",
          workspacesVersion: 1,
          mode: "auto",
          ocrMode: "off",
          gatewayToken: "gw_s6_rotated_1",
          deviceName: "s6-renamed-1",
          preflightEdits: "off",
          windowsSyntaxCheck: SYNTH_WIN_CFG,
          workspaces: [{ path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
        });
      },
    });
    let handle = null;
    try {
      const cfgData = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
      cfgData.serverUrl = gw.baseUrl;
      await fs.writeFile(cfgPath, JSON.stringify(cfgData), "utf-8");

      handle = await runClient({
        config: cfgPath,
        servers: "none",
        preflightEdits: "off", // CLI override attempt must be ignored
        "preflight-edits": "off",
        maxStartupRetries: 1,
      });
      const client = await gw.waitForHello();

      await waitFor(async () => {
        const saved = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
        return saved.gatewayToken === "gw_s6_rotated_1" && saved.deviceName === undefined && saved.name === "s6-renamed-1";
      }, "rotated config save");

      const savedAfterSync = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
      assert.equal(savedAfterSync.preflightEdits, "json", "sync_config rotation must preserve local preflightEdits");
      assert.equal(
        Object.prototype.hasOwnProperty.call(savedAfterSync, "windowsSyntaxCheck"),
        false,
        "remote sync_config must not inject windowsSyntaxCheck"
      );
      assert.equal(handle.state.preflightEdits, "json");

      // Valid session + valid policy: system_info reports canonical string and ignores MCP args overrides
      const sysRes = await client.rpc({
        type: "tool_call",
        name: "system_info",
        args: { preflightEdits: "off", preflight_edits: "json-js" },
      });
      assert.equal(sysRes.ok, true, sysRes.text);
      const sysObj = JSON.parse(sysRes.text);
      assert.equal(sysObj.preflightEdits, "json");
      assert.equal(sysObj.windowsSyntaxCheckEnabled, false);
      assert.ok(!sysRes.text.includes(SYNTH_WIN_SHA));

      // Valid JSON write succeeds under active auto session
      const okWrite = await client.rpc({
        type: "tool_call",
        name: "write_file",
        args: { path: "valid.json", content: '{"ok":true}\n', preflightEdits: "off" },
      });
      assert.equal(okWrite.ok, true, okWrite.text);
      assert.equal(await fs.readFile(path.join(wsDir, "valid.json"), "utf-8"), '{"ok":true}\n');

      // Invalid JSON write is blocked even when args try preflightEdits: "off"
      const badWrite = await client.rpc({
        type: "tool_call",
        name: "write_file",
        args: { path: "broken.json", content: '{"secret":"SYNTH_CFG_SECRET_1"', preflightEdits: "off" },
      });
      assert.equal(badWrite.ok, false);
      assert.match(badWrite.text, /\[PREFLIGHT\]/);
      assert.ok(!badWrite.text.includes("SYNTH_CFG_SECRET_1"));
      assert.equal(await exists(path.join(wsDir, "broken.json")), false);

      // Readonly mode blocks writes while system_info still shows canonical local preflightEdits
      client.sendJson({
        type: "sync_config",
        connId: "conn_s6_1",
        workspacesVersion: 2,
        mode: "readonly",
        preflightEdits: "off",
        workspaces: [{ path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
      });
      await waitFor(() => handle.state.mode === "readonly", "readonly transition");
      const roSys = await client.rpc({ type: "tool_call", name: "system_info", args: {} });
      assert.equal(roSys.ok, true, roSys.text);
      assert.equal(JSON.parse(roSys.text).preflightEdits, "json");
      const roWrite = await client.rpc({
        type: "tool_call",
        name: "write_file",
        args: { path: "ro.json", content: "{}" },
      });
      assert.equal(roWrite.ok, false);
      assert.match(roWrite.text, /READ-ONLY LOCKED/);
      assert.equal(await exists(path.join(wsDir, "ro.json")), false);

      // Automation stop blocks tool calls cleanly
      client.sendJson({
        type: "automation_stop",
        connId: "conn_s6_1",
        epoch: 1,
        reason: "synthetic test stop",
      });
      await waitFor(
        () => client.messages.some((m) => m.type === "automation_stop_ack" && m.epoch === 1),
        "automation_stop_ack"
      );
      const stoppedSys = await client.rpc({ type: "tool_call", name: "system_info", args: {} });
      assert.equal(stoppedSys.ok, false);
      assert.match(stoppedSys.text, /AUTOMATION STOPPED/);
    } finally {
      await handle?.stop().catch(() => {});
      await gw.close();
    }
  }

  // 4b. omitted local config stays "off" even when remote tries to force "json-js"
  {
    const dir = await makeTempDir("ws-omitted");
    const wsDir = path.join(dir, "ws");
    const cfgPath = path.join(dir, "config.json");
    await fs.mkdir(wsDir, { recursive: true });
    const gw = await startMockGateway({
      onHello: (_msg, client) => {
        client.sendJson({
          type: "sync_config",
          connId: "conn_s6_2",
          workspacesVersion: 1,
          mode: "auto",
          ocrMode: "off",
          gatewayToken: "gw_s6_rotated_2",
          preflightEdits: "json-js",
          workspaces: [{ path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
        });
      },
    });
    let handle = null;
    try {
      await fs.writeFile(
        cfgPath,
        JSON.stringify({ serverUrl: gw.baseUrl, clientToken: "ct_s6", defaultWorkspace: wsDir }),
        "utf-8"
      );
      handle = await runClient({
        config: cfgPath,
        servers: "none",
        preflightEdits: "json-js",
        maxStartupRetries: 1,
      });
      const client = await gw.waitForHello();
      await waitFor(async () => {
        const saved = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
        return saved.gatewayToken === "gw_s6_rotated_2";
      }, "rotated config save (omitted)");
      const saved = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
      assert.equal(Object.prototype.hasOwnProperty.call(saved, "preflightEdits"), false);
      assert.equal(handle.state.preflightEdits, "off");

      const sysRes = await client.rpc({
        type: "tool_call",
        name: "system_info",
        args: { preflightEdits: "json-js" },
      });
      assert.equal(sysRes.ok, true, sysRes.text);
      assert.equal(JSON.parse(sysRes.text).preflightEdits, "off");
    } finally {
      await handle?.stop().catch(() => {});
      await gw.close();
    }
  }

  // 4c. win32 only: local "json-js" with missing helper binary starts, survives rotation, hides path/hash,
  // and fails closed on .mjs write instead of downgrading.
  if (IS_WIN) {
    const dir = await makeTempDir("ws-json-js");
    const wsDir = path.join(dir, "ws");
    const cfgPath = path.join(dir, "config.json");
    await fs.mkdir(wsDir, { recursive: true });
    const gw = await startMockGateway({
      onHello: (_msg, client) => {
        client.sendJson({
          type: "sync_config",
          connId: "conn_s6_3",
          workspacesVersion: 1,
          mode: "auto",
          ocrMode: "off",
          gatewayToken: "gw_s6_rotated_3",
          preflightEdits: "off",
          windowsSyntaxCheck: null,
          workspaces: [{ path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
        });
      },
    });
    let handle = null;
    try {
      await fs.writeFile(
        cfgPath,
        JSON.stringify({
          serverUrl: gw.baseUrl,
          clientToken: "ct_s6",
          defaultWorkspace: wsDir,
          preflightEdits: "json-js",
          windowsSyntaxCheck: SYNTH_WIN_CFG,
        }),
        "utf-8"
      );
      handle = await runClient({
        config: cfgPath,
        servers: "none",
        maxStartupRetries: 1,
      });
      const client = await gw.waitForHello();
      await waitFor(async () => {
        const saved = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
        return saved.gatewayToken === "gw_s6_rotated_3";
      }, "rotated config save (json-js)");
      const saved = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
      assert.equal(saved.preflightEdits, "json-js");
      assert.deepEqual(saved.windowsSyntaxCheck, SYNTH_WIN_CFG);
      assert.equal(handle.state.preflightEdits, "json-js");

      const sysRes = await client.rpc({
        type: "tool_call",
        name: "system_info",
        args: { preflightEdits: "off" },
      });
      assert.equal(sysRes.ok, true, sysRes.text);
      assert.ok(!sysRes.text.includes(SYNTH_WIN_CFG.helperPath), "system_info must not leak helperPath");
      assert.ok(!sysRes.text.includes(SYNTH_WIN_SHA), "system_info must not leak sha256");
      const sysObj = JSON.parse(sysRes.text);
      assert.equal(sysObj.preflightEdits, "json-js");
      assert.equal(sysObj.windowsSyntaxCheckEnabled, true);

      const mjsWrite = await client.rpc({
        type: "tool_call",
        name: "write_file",
        args: { path: "check.mjs", content: "export const x = 1;\n", preflightEdits: "off" },
      });
      assert.equal(mjsWrite.ok, false, "missing helper must fail closed instead of downgrading");
      assert.match(mjsWrite.text, /\[PREFLIGHT\]/);
      assert.ok(!mjsWrite.text.includes(SYNTH_WIN_CFG.helperPath));
      assert.ok(!mjsWrite.text.includes(SYNTH_WIN_SHA));
      assert.equal(await exists(path.join(wsDir, "check.mjs")), false);
    } finally {
      await handle?.stop().catch(() => {});
      await gw.close();
    }
  }

  console.log("[PASS] 4. loopback sync_config rotation preservation, override resistance & session lifecycle");
}

// 5. Direct executeTool("system_info") and state-to-live consistency matrix
async function testExecuteToolSystemInfoMatrix() {
  const dir = await makeTempDir("tools-sys");
  const wsDir = path.join(dir, "ws");
  const chkDir = path.join(dir, "checkpoints");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(chkDir, { recursive: true });
  const workspaces = [{ path: wsDir, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }];
  const base = {
    mode: "readonly",
    workspaces,
    localWorkspaces: workspaces,
    checkpointsDir: chkDir,
    disableHostCommands: true,
    allowProjectDiagnostics: false,
  };

  // Default omitted -> "off", existing fields intact, no project field
  const defRes = await executeTool("system_info", {}, base);
  assert.equal(defRes.ok, true, defRes.text);
  const defObj = JSON.parse(defRes.text);
  assert.equal(defObj.preflightEdits, "off");
  assert.equal(defObj.mode, "readonly");
  assert.equal(defObj.disableHostCommands, true);
  assert.equal(defObj.windowsSyntaxCheckEnabled, false);
  assert.equal(defObj.hostShellIsolated, false);
  assert.equal(Object.prototype.hasOwnProperty.call(defObj, "project"), false);
  for (const key of [
    "host",
    "platform",
    "arch",
    "node",
    "ocrMode",
    "outputRedaction",
    "allowProjectDiagnostics",
    "trustedLocalMcpServersCount",
    "enabledWorkspaces",
    "localWorkspaceCeiling",
    "workspacePolicies",
  ]) {
    assert.equal(Object.prototype.hasOwnProperty.call(defObj, key), true, `Missing system_info field: ${key}`);
  }

  // Canonical modes & MCP args ignored
  for (const mode of ["off", "json", "json-js"]) {
    const res = await executeTool(
      "system_info",
      { preflightEdits: mode === "off" ? "json-js" : "off", preflight_edits: "bad" },
      { ...base, preflightEdits: mode, windowsSyntaxCheck: mode === "json-js" ? SYNTH_WIN_CFG : null }
    );
    assert.equal(res.ok, true, res.text);
    const obj = JSON.parse(res.text);
    assert.equal(obj.preflightEdits, mode);
    if (mode === "json-js") {
      assert.equal(obj.windowsSyntaxCheckEnabled, true);
      assert.ok(!res.text.includes(SYNTH_WIN_CFG.helperPath));
      assert.ok(!res.text.includes(SYNTH_WIN_SHA));
    }
  }

  // liveState supplies preflightEdits when omitted from base state
  const fromLive = await executeTool("system_info", {}, {
    ...base,
    getLiveState: () => ({ ...base, preflightEdits: "json", policyInvalidated: false }),
  });
  assert.equal(fromLive.ok, true, fromLive.text);
  assert.equal(JSON.parse(fromLive.text).preflightEdits, "json");

  // Invalid state.preflightEdits fails closed (never reports fake "off")
  for (const bad of [null, true, 123, "", "JSON", " json ", "js", {}, []]) {
    const res = await executeTool("system_info", {}, { ...base, preflightEdits: bad });
    assert.equal(res.ok, false, `Expected failure for state.preflightEdits=${JSON.stringify(bad)}`);
    assert.match(res.text, /\[PREFLIGHT\]/);
  }

  // Invalid liveState.preflightEdits fails closed
  const badLive = await executeTool("system_info", {}, {
    ...base,
    preflightEdits: "json",
    getLiveState: () => ({ ...base, preflightEdits: "INVALID", policyInvalidated: false }),
  });
  assert.equal(badLive.ok, false);
  assert.match(badLive.text, /\[PREFLIGHT\]/);

  // State vs liveState mismatch fails closed (live cannot silently downgrade state.preflightEdits)
  const mismatchSys = await executeTool("system_info", {}, {
    ...base,
    preflightEdits: "json",
    getLiveState: () => ({ ...base, preflightEdits: "off", policyInvalidated: false }),
  });
  assert.equal(mismatchSys.ok, false);
  assert.match(mismatchSys.text, /\[PREFLIGHT\]/);

  const mismatchWrite = await executeTool(
    "write_file",
    { path: "bypass.json", content: "{bad" },
    {
      ...base,
      mode: "auto",
      preflightEdits: "json",
      getLiveState: () => ({ ...base, mode: "auto", preflightEdits: "off", policyInvalidated: false }),
    }
  );
  assert.equal(mismatchWrite.ok, false);
  assert.match(mismatchWrite.text, /\[PREFLIGHT\]/);
  assert.equal(await exists(path.join(wsDir, "bypass.json")), false);

  // Policy invalidated rejects even with valid preflightEdits
  const invRes = await executeTool("system_info", {}, {
    ...base,
    preflightEdits: "json",
    getLiveState: () => ({ ...base, preflightEdits: "json", policyInvalidated: true }),
  });
  assert.equal(invRes.ok, false);

  // Empty state defaults to "off"
  const emptyRes = await executeTool("system_info", {}, {});
  assert.equal(emptyRes.ok, true);
  assert.equal(JSON.parse(emptyRes.text).preflightEdits, "off");

  console.log("[PASS] 5. executeTool system_info & state/liveState preflightEdits matrix");
}

async function main() {
  testParsePreflightEdits();
  testSharedPreflightHelpers();
  const gw = await startMockGateway();
  try {
    await testStartupRejectionBeforeRegister(gw);
    await testInitPreservesConfig(gw);
  } finally {
    await gw.close();
  }
  await testLoopbackSyncAndTrustedState();
  await testExecuteToolSystemInfoMatrix();
  console.log("ALL S6 config tests passed!");
}

try {
  await main();
} finally {
  stopToolsSubsystem();
  await fs.rm(SCRATCH_BASE, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
}
