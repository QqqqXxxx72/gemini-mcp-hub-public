// S4 integration tests: local-only windowsSyntaxCheck wiring across
// client/index.mjs, client/tools.mjs, client/diagnostics.mjs, and the real
// Windows AppContainer helper (built via scripts/build-windows-syntax.ps1 into
// a unique isolated scratch directory when Framework64 csc.exe is present).

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import fsSync from "node:fs";
import http from "node:http";
import path from "node:path";
import { promisify } from "node:util";
import {
  runCodeDiagnostics,
  setDiagnosticsRunnerForTest,
} from "../client/diagnostics.mjs";
import { runClient } from "../client/index.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s4-integration");
const CSC_PATH = path.join(
  process.env.WINDIR || "C:\\Windows",
  "Microsoft.NET",
  "Framework64",
  "v4.0.30319",
  "csc.exe"
);
const BUILD_SCRIPT = path.join(ROOT, "scripts", "build-windows-syntax.ps1");
const HAS_WIN_CSC = process.platform === "win32" && fsSync.existsSync(CSC_PATH) && fsSync.existsSync(BUILD_SCRIPT);

async function makeScratchDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, prefix));
}

async function buildHelperInto(outDir) {
  const psArgs = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", BUILD_SCRIPT, "-OutputDirectory", outDir];
  let stdout = "";
  try {
    ({ stdout } = await execFileAsync("pwsh", psArgs, { cwd: ROOT, windowsHide: true, timeout: 60_000 }));
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
    ({ stdout } = await execFileAsync("powershell.exe", psArgs, { cwd: ROOT, windowsHide: true, timeout: 60_000 }));
  }
  const outMatch = stdout.match(/^OUTPUT=(.+)$/m);
  const hashMatch = stdout.match(/^SHA256=([0-9a-f]{64})$/im);
  assert.ok(outMatch && hashMatch, `Unexpected build script output:\n${stdout}`);
  return {
    helperPath: outMatch[1].trim(),
    sha256: hashMatch[1].trim().toLowerCase(),
  };
}

function encodeWsTextFrame(str) {
  const payload = Buffer.from(str, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  if (payload.length < 65536) {
    const hdr = Buffer.alloc(4);
    hdr[0] = 0x81;
    hdr[1] = 126;
    hdr.writeUInt16BE(payload.length, 2);
    return Buffer.concat([hdr, payload]);
  }
  const hdr = Buffer.alloc(10);
  hdr[0] = 0x81;
  hdr[1] = 127;
  hdr.writeBigUInt64BE(BigInt(payload.length), 2);
  return Buffer.concat([hdr, payload]);
}

function parseWsFrames(buf) {
  const frames = [];
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const b0 = buf[offset];
    const b1 = buf[offset + 1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let pos = offset + 2;
    if (len === 126) {
      if (pos + 2 > buf.length) break;
      len = buf.readUInt16BE(pos);
      pos += 2;
    } else if (len === 127) {
      if (pos + 8 > buf.length) break;
      len = Number(buf.readBigUInt64BE(pos));
      pos += 8;
    }
    const maskBytes = masked ? 4 : 0;
    if (pos + maskBytes + len > buf.length) break;
    const data = Buffer.from(buf.subarray(pos + maskBytes, pos + maskBytes + len));
    if (masked) {
      const mask = buf.subarray(pos, pos + 4);
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
    }
    frames.push({ opcode, data });
    offset = pos + maskBytes + len;
  }
  return { frames, remaining: buf.subarray(offset) };
}

function startLoopbackMockGateway({ onHelloSync }) {
  let activeSocket = null;
  let helloResolve = null;
  const helloPromise = new Promise((r) => {
    helloResolve = r;
  });
  let rpcSeq = 0;
  const pending = new Map();
  let registerHits = 0;

  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/client/register") {
      registerHits++;
      req.resume();
      req.on("end", () => {
        const body = JSON.stringify({
          deviceId: "dev_wsx_synth",
          deviceSecret: "sec_wsx_synth",
          name: "wsx-synth",
          mcpUrl: `${baseUrl}/mcp/dev_wsx_synth`,
          wsUrl: `${baseUrl.replace("http:", "ws:")}/ws/client`,
          gatewayToken: "gw_initial_1",
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(body);
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    if (req.url !== "/ws/client") {
      socket.destroy();
      return;
    }
    const key = req.headers["sec-websocket-key"];
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    activeSocket = socket;
    let rx = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      const parsed = parseWsFrames(rx);
      rx = parsed.remaining;
      for (const f of parsed.frames) {
        if (f.opcode === 0x08) {
          socket.end();
          return;
        }
        if (f.opcode !== 0x01) continue;
        const txt = f.data.toString("utf8");
        if (txt === "ping") {
          socket.write(encodeWsTextFrame("pong"));
          continue;
        }
        let msg;
        try {
          msg = JSON.parse(txt);
        } catch {
          continue;
        }
        if (msg.type === "hello") {
          const syncMsg = onHelloSync?.(msg);
          if (syncMsg) socket.write(encodeWsTextFrame(JSON.stringify(syncMsg)));
          helloResolve?.(msg);
        } else if (msg.type === "tool_result" && pending.has(msg.id)) {
          const p = pending.get(msg.id);
          pending.delete(msg.id);
          p.resolve(msg);
        }
      }
    });
    socket.on("error", () => {});
  });

  let baseUrl = "";
  return {
    async start() {
      await new Promise((r) => server.listen(0, "127.0.0.1", r));
      const { port } = server.address();
      baseUrl = `http://127.0.0.1:${port}`;
      return baseUrl;
    },
    getRegisterHits: () => registerHits,
    waitForHello: () => helloPromise,
    rpc(msg, timeoutMs = 10_000) {
      return new Promise((resolve, reject) => {
        const id = `rpc_${++rpcSeq}`;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`Mock RPC timeout: ${msg.name}`));
        }, timeoutMs);
        pending.set(id, {
          resolve: (res) => {
            clearTimeout(timer);
            resolve(res);
          },
        });
        activeSocket.write(encodeWsTextFrame(JSON.stringify({ ...msg, id })));
      });
    },
    async close() {
      try {
        activeSocket?.destroy();
      } catch {}
      await new Promise((r) => server.close(() => r()));
    },
  };
}

async function testDisabledBaselineAndNoLazyLoad(tmpDir) {
  const ws = path.join(tmpDir, "baseline-ws");
  const cfgPath = path.join(ws, "config-inside-when-disabled.json");
  await fs.mkdir(ws, { recursive: true });
  await fs.writeFile(path.join(ws, "ok.mjs"), "export const x = 1;\n", "utf-8");
  // When windowsSyntaxCheck is NOT enabled, cfg inside workspace stays compatible with existing behavior.
  await fs.writeFile(cfgPath, JSON.stringify({ defaultWorkspace: ws }), "utf-8");

  const sys = await executeTool("system_info", {}, { mode: "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }] });
  assert.equal(sys.ok, true);
  const sysJson = JSON.parse(sys.text);
  assert.equal(sysJson.windowsSyntaxCheckEnabled, false);
  assert.equal(sysJson.hostShellIsolated, false);
  assert.equal("windowsSyntaxCheck" in sysJson, false);

  let runnerCalls = 0;
  setDiagnosticsRunnerForTest(async () => {
    runnerCalls++;
    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, maxBufferExceeded: false, spawnError: null };
  });
  try {
    const diag = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true, readOnly: false }], {
      gatewayMode: "auto",
      allowProjectDiagnostics: true,
    });
    assert.equal(diag.ok, true);
    assert.equal(runnerCalls, 1, "Unconfigured baseline must keep existing node-check runner behavior");
    assert.equal(diag.meta.executionMode, undefined);
    assert.equal(diag.meta.windowsSyntaxCheck, undefined);

    // Spoofed MCP arg windowsSyntaxCheck must be ignored when local state does not enable it
    runnerCalls = 0;
    const spoofed = await executeTool(
      "code_diagnostics",
      { path: ".", windowsSyntaxCheck: { helperPath: "C:\\fake\\GmhSyntaxCheck.exe", sha256: "a".repeat(64) } },
      { mode: "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }], allowProjectDiagnostics: true }
    );
    assert.equal(spoofed.ok, true);
    assert.equal(runnerCalls, 1, "MCP args must not activate windowsSyntaxCheck");
    assert.equal(spoofed.meta.windowsSyntaxCheck, undefined);
  } finally {
    setDiagnosticsRunnerForTest(null);
  }

  // Verify runClient(init) without windowsSyntaxCheck does NOT import client/windows-syntax.mjs
  // Use module.register() data-URL hook for Node >= 22.12.0 compatibility (no registerHooks).
  const lazyLogFile = path.join(tmpDir, "lazy-import-log.txt");
  const lazyHookSrc = `
import fs from "node:fs";
let logFile = "";
export async function initialize(data) {
  logFile = data?.logFile || "";
}
export async function resolve(specifier, context, nextResolve) {
  const res = await nextResolve(specifier, context);
  if (logFile && res?.url) {
    fs.appendFileSync(logFile, res.url + "\\n", "utf-8");
  }
  return res;
}
`;
  const lazyHookUrl = `data:text/javascript;base64,${Buffer.from(lazyHookSrc, "utf-8").toString("base64")}`;
  const probeScript = [
    `import path from "node:path";`,
    `import http from "node:http";`,
    `import { register } from "node:module";`,
    `import { pathToFileURL } from "node:url";`,
    `const parentUrl = pathToFileURL(path.join(process.cwd(), "package.json")).href;`,
    `register(${JSON.stringify(lazyHookUrl)}, parentUrl, { data: { logFile: ${JSON.stringify(lazyLogFile)} } });`,
    `const srv = http.createServer((req, res) => { req.resume(); req.on("end", () => { res.writeHead(200, {"Content-Type":"application/json"}); res.end(JSON.stringify({ deviceId:"d", deviceSecret:"s", name:"n", mcpUrl:"http://127.0.0.1/m", wsUrl:"ws://127.0.0.1/w", gatewayToken:"g" })); }); });`,
    `await new Promise((r) => srv.listen(0, "127.0.0.1", r));`,
    `const url = "http://127.0.0.1:" + srv.address().port;`,
    `const { runClient } = await import(${JSON.stringify(new URL("../client/index.mjs", import.meta.url).href)});`,
    `await runClient({ subcommand: "init", url, token: "t", config: ${JSON.stringify(cfgPath)}, workspace: ${JSON.stringify(ws)}, maxStartupRetries: 1, enableControlPipe: false });`,
    `await new Promise((r) => srv.close(() => r()));`,
    `console.log("LAZY_OK");`,
  ].join("\n");
  const { stdout } = await execFileAsync(process.execPath, ["--input-type=module", "-e", probeScript], {
    cwd: ROOT,
    windowsHide: true,
    timeout: 15_000,
  });
  assert.match(stdout, /LAZY_OK/);
  const loadedUrls = (await fs.readFile(lazyLogFile, "utf-8")).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  assert.ok(
    loadedUrls.some((u) => u.endsWith("/client/index.mjs")),
    `Loader hook must observe client/index.mjs; saw ${loadedUrls.slice(0, 10).join(", ")}`
  );
  assert.ok(
    loadedUrls.some((u) => u.endsWith("/client/local-authority.mjs")),
    `Loader hook must observe client/local-authority.mjs; saw ${loadedUrls.slice(0, 10).join(", ")}`
  );
  assert.ok(
    !loadedUrls.some((u) => u.includes("windows-syntax")),
    `windows-syntax.mjs must not be imported when disabled; saw ${loadedUrls.filter((u) => u.includes("windows-syntax")).join(", ")}`
  );
  // Verify original mode keeps "8 MiB" on maxBufferExceeded while isolated mode reports protocol limit (never "8 MiB") and redacts errors
  const origRunnerCalls = [];
  setDiagnosticsRunnerForTest(async () => {
    origRunnerCalls.push(1);
    return { exitCode: -1, stdout: "", stderr: "", timedOut: false, cancelled: false, maxBufferExceeded: true, spawnError: null };
  });
  try {
    const origMax = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true, readOnly: false }], {
      gatewayMode: "auto",
      allowProjectDiagnostics: true,
    });
    assert.equal(origMax.ok, false);
    assert.equal(origRunnerCalls.length, 1);
    assert.match(origMax.text, /Output exceeded max buffer \(8 MiB\)\./);
  } finally {
    setDiagnosticsRunnerForTest(null);
  }

  console.log("[PASS] 1. disabled baseline, spoofed arg ignored, cfg inside ws allowed when disabled, lazy import verified");
}

async function testIsolatedMaxBufferAndErrorRedaction(tmpDir) {
  const ws = path.join(tmpDir, "maxbuf-ws");
  const binDir = path.join(tmpDir, "maxbuf-bin");
  await fs.mkdir(ws, { recursive: true });
  await fs.mkdir(binDir, { recursive: true });
  await fs.writeFile(path.join(ws, "a.mjs"), "export const a = 1;\n", "utf-8");

  const helperPath = path.join(binDir, "GmhSyntaxCheck.exe");
  const helperBytes = Buffer.from("synthetic-helper-stub-bytes");
  await fs.writeFile(helperPath, helperBytes);
  const sha256 = crypto.createHash("sha256").update(helperBytes).digest("hex");
  const workspaces = [{ path: ws, enabled: true, readOnly: false }];

  // 2a) Real windows-syntax.mjs + diagnostics.mjs offline via mock spawn emitting >256B stderr
  const wsxMod = await import("../client/windows-syntax.mjs");
  const { EventEmitter } = await import("node:events");
  const synthToken = "sk-proj-SYNTHETIC0123456789ABCDEF";
  let mode = "overflow";
  let runnerCalls = 0;
  setDiagnosticsRunnerForTest(async () => {
    runnerCalls++;
    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, maxBufferExceeded: false, spawnError: null };
  });
  wsxMod._setWindowsSyntaxHooksForTest({
    platform: "win32",
    killTree: () => {},
    spawn: () => {
      const child = new EventEmitter();
      child.stdin = Object.assign(new EventEmitter(), { write: () => true, end: () => {} });
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.kill = () => true;
      setImmediate(() => {
        if (mode === "overflow") {
          child.stderr.emit("data", Buffer.alloc(400, "E"));
          child.emit("close", 2);
        } else {
          child.emit("error", new Error(`boom ${helperPath} ${sha256} Bearer ${synthToken}`));
        }
      });
      return child;
    },
  });
  try {
    const overRes = await runCodeDiagnostics({ path: "a.mjs" }, workspaces, {
      gatewayMode: "auto",
      allowProjectDiagnostics: true,
      windowsSyntaxCheck: { helperPath, sha256 },
    });
    assert.equal(overRes.ok, false);
    assert.equal(overRes.meta.status, "failed");
    assert.equal(overRes.meta.executionMode, "windows-isolated");
    assert.equal(runnerCalls, 0);
    assert.ok(!overRes.text.includes("8 MiB"), `Isolated maxBufferExceeded must not report 8 MiB: ${overRes.text}`);
    assert.match(overRes.text, /protocol output limit/i);

    mode = "redact";
    const redRes = await runCodeDiagnostics({ path: "a.mjs" }, workspaces, {
      gatewayMode: "auto",
      allowProjectDiagnostics: true,
      windowsSyntaxCheck: { helperPath, sha256 },
    });
    assert.equal(redRes.ok, false);
    assert.equal(redRes.meta.status, "failed");
    assert.equal(runnerCalls, 0);
    assert.ok(!redRes.text.includes(helperPath), "must scrub helperPath");
    assert.ok(!redRes.text.includes(sha256), "must scrub sha256");
    assert.ok(!redRes.text.includes(synthToken), "must redact bearer secret");
  } finally {
    wsxMod._setWindowsSyntaxHooksForTest(null);
    setDiagnosticsRunnerForTest(null);
  }

  // 2b) Stubbed windows-syntax module returning maxBufferExceeded:true with spawnError:null must never emit "8 MiB"
  // Use module.register() data-URL hook for Node >= 22.12.0 compatibility (no registerHooks).
  const diagUrl = new URL("../client/diagnostics.mjs", import.meta.url).href;
  const stubLogFile = path.join(tmpDir, "stub-hook-log.txt");
  const stubSource = `
    import fs from "node:fs";
    const logFile = ${JSON.stringify(stubLogFile)};
    export function parseWindowsSyntaxCheck(v) { return Object.freeze({ helperPath: v.helperPath, sha256: v.sha256 }); }
    export async function checkWindowsSyntax() {
      fs.appendFileSync(logFile, "STUB_CHECK_CALLED\\n", "utf-8");
      return { exitCode: -1, stdout: "", stderr: "", timedOut: false, cancelled: false, maxBufferExceeded: true, spawnError: null };
    }
  `;
  const stubDataUrl = `data:text/javascript;base64,${Buffer.from(stubSource, "utf8").toString("base64")}`;
  const stubHookSrc = `
import fs from "node:fs";
let stubUrl = "";
let logFile = "";
export async function initialize(data) {
  stubUrl = data?.stubUrl || "";
  logFile = data?.logFile || "";
}
export async function resolve(specifier, context, nextResolve) {
  if (specifier === "./windows-syntax.mjs") {
    if (logFile) fs.appendFileSync(logFile, "STUB_RESOLVED\\n", "utf-8");
    return { url: stubUrl, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}
`;
  const stubHookUrl = `data:text/javascript;base64,${Buffer.from(stubHookSrc, "utf-8").toString("base64")}`;
  const probeScript = [
    `import assert from "node:assert/strict";`,
    `import path from "node:path";`,
    `import { register } from "node:module";`,
    `import { pathToFileURL } from "node:url";`,
    `const parentUrl = pathToFileURL(path.join(process.cwd(), "package.json")).href;`,
    `register(${JSON.stringify(stubHookUrl)}, parentUrl, { data: { stubUrl: ${JSON.stringify(stubDataUrl)}, logFile: ${JSON.stringify(stubLogFile)} } });`,
    `const { runCodeDiagnostics } = await import(${JSON.stringify(diagUrl)});`,
    `const r = await runCodeDiagnostics({ path: "a.mjs" }, ${JSON.stringify(workspaces)}, { gatewayMode: "auto", allowProjectDiagnostics: true, windowsSyntaxCheck: { helperPath: ${JSON.stringify(helperPath)}, sha256: ${JSON.stringify(sha256)} } });`,
    `assert.equal(r.ok, false);`,
    `assert.equal(r.meta.status, "failed");`,
    `assert.equal(r.meta.executionMode, "windows-isolated");`,
    `assert.ok(!r.text.includes("8 MiB"), r.text);`,
    `assert.match(r.text, /protocol output limit/i);`,
    `console.log("ISOLATED_MAXBUF_NULL_ERR_OK");`,
  ].join("\n");
  const { stdout } = await execFileAsync(process.execPath, ["--input-type=module", "-e", probeScript], {
    cwd: ROOT,
    windowsHide: true,
    timeout: 15_000,
  });
  assert.match(stdout, /ISOLATED_MAXBUF_NULL_ERR_OK/);
  const stubLog = await fs.readFile(stubLogFile, "utf-8");
  assert.match(stubLog, /STUB_RESOLVED/, "Loader hook must intercept ./windows-syntax.mjs");
  assert.match(stubLog, /STUB_CHECK_CALLED/, "Stubbed checkWindowsSyntax must actually execute");
  console.log("[PASS] 1b. isolated maxBufferExceeded message (no 8 MiB) and error redaction verified offline");
}

async function testInvalidConfigsAndCfgBoundary(tmpDir) {
  const wsEnabled = path.join(tmpDir, "ws-enabled");
  const wsDisabled = path.join(tmpDir, "ws-disabled");
  const trustedDir = path.join(tmpDir, "trusted-cfg");
  await fs.mkdir(wsEnabled, { recursive: true });
  await fs.mkdir(wsDisabled, { recursive: true });
  await fs.mkdir(trustedDir, { recursive: true });
  await fs.writeFile(path.join(wsEnabled, "a.mjs"), "export const a = 1;\n", "utf-8");

  const validFakeHelper = path.join(trustedDir, "GmhSyntaxCheck.exe");
  const validFakeHash = "a".repeat(64);
  const workspaces = [{ path: wsEnabled, enabled: true, readOnly: false }];

  const gw = startLoopbackMockGateway({ onHelloSync: () => null });
  const baseUrl = await gw.start();
  try {
    // Malformed / invalid windowsSyntaxCheck values must abort startup before registration
    const badConfigs = [
      { label: "null", value: null },
      { label: "empty object", value: {} },
      { label: "extra key", value: { helperPath: validFakeHelper, sha256: validFakeHash, extra: true } },
      { label: "bad sha256", value: { helperPath: validFakeHelper, sha256: "not-a-hash" } },
      { label: "wrong filename", value: { helperPath: path.join(trustedDir, "other.exe"), sha256: validFakeHash } },
      { label: "relative path", value: { helperPath: "GmhSyntaxCheck.exe", sha256: validFakeHash } },
    ];
    for (const tc of badConfigs) {
      const p = path.join(trustedDir, `bad-${tc.label.replace(/\W+/g, "-")}.json`);
      await fs.writeFile(p, JSON.stringify({ defaultWorkspace: wsEnabled, windowsSyntaxCheck: tc.value }), "utf-8");
      await assert.rejects(
        () => runClient({ subcommand: "init", url: baseUrl, token: "t", config: p, workspace: wsEnabled, maxStartupRetries: 1, enableControlPipe: false }),
        `Expected startup failure for invalid windowsSyntaxCheck (${tc.label})`
      );
    }

    // Config located inside enabled local MCP workspace must be rejected
    const cfgInEnabledWs = path.join(wsEnabled, "config.json");
    await fs.writeFile(
      cfgInEnabledWs,
      JSON.stringify({
        defaultWorkspace: wsEnabled,
        workspaces: [{ path: wsEnabled, enabled: true, readOnly: false }],
        windowsSyntaxCheck: { helperPath: validFakeHelper, sha256: validFakeHash },
      }),
      "utf-8"
    );
    await assert.rejects(
      () => runClient({ subcommand: "init", url: baseUrl, token: "t", config: cfgInEnabledWs, maxStartupRetries: 1, enableControlPipe: false }),
      /工作区|workspace/i
    );

    // Config located inside disabled local MCP workspace must also be rejected
    const cfgInDisabledWs = path.join(wsDisabled, "config.json");
    await fs.writeFile(
      cfgInDisabledWs,
      JSON.stringify({
        defaultWorkspace: wsEnabled,
        workspaces: [
          { path: wsEnabled, enabled: true, readOnly: false },
          { path: wsDisabled, enabled: false, readOnly: true },
        ],
        windowsSyntaxCheck: { helperPath: validFakeHelper, sha256: validFakeHash },
      }),
      "utf-8"
    );
    await assert.rejects(
      () => runClient({ subcommand: "init", url: baseUrl, token: "t", config: cfgInDisabledWs, maxStartupRetries: 1, enableControlPipe: false }),
      /工作区|workspace/i
    );
    assert.equal(gw.getRegisterHits(), 0, "Invalid configs and in-workspace configs must fail before contacting gateway");
  } finally {
    await gw.close();
  }

  // Symlink config pointing into workspace (skip only if OS denies symlink creation)
  const symlinkCfg = path.join(trustedDir, "link-to-ws-cfg.json");
  let symlinkCreated = false;
  try {
    await fs.symlink(path.join(wsEnabled, "config.json"), symlinkCfg, "file");
    symlinkCreated = true;
  } catch {}
  if (symlinkCreated) {
    await assert.rejects(
      () => runClient({ subcommand: "init", url: "http://127.0.0.1:9", token: "t", config: symlinkCfg, maxStartupRetries: 1, enableControlPipe: false }),
      /工作区|workspace/i
    );
  }

  // runCodeDiagnostics with invalid windowsSyntaxCheck fails closed, never calls execChecker, leaks neither path nor hash
  let runnerCalls = 0;
  setDiagnosticsRunnerForTest(async () => {
    runnerCalls++;
    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, maxBufferExceeded: false, spawnError: null };
  });
  try {
    const badDiag = await runCodeDiagnostics({ path: "." }, workspaces, {
      gatewayMode: "auto",
      allowProjectDiagnostics: true,
      windowsSyntaxCheck: { helperPath: validFakeHelper, sha256: "bad" },
    });
    assert.equal(badDiag.ok, false);
    assert.equal(badDiag.meta.status, "failed");
    assert.equal(badDiag.meta.executionMode, "windows-isolated");
    assert.equal(runnerCalls, 0);
    assert.ok(!badDiag.text.includes(validFakeHelper), "must not leak helperPath");
    assert.ok(!badDiag.text.includes("GmhSyntaxCheck.exe"), "must not leak helper filename path");
  } finally {
    setDiagnosticsRunnerForTest(null);
  }
  console.log("[PASS] 2. invalid config, in-workspace config (enabled/disabled/symlink), and fail-closed diagnostics verified");
}

async function testRealHelperIntegration(tmpDir) {
  if (!HAS_WIN_CSC) {
    console.log("[SKIP] 3. real Windows helper integration skipped (non-Windows or Framework64 csc.exe missing)");
    return;
  }

  const binDir = path.join(tmpDir, "trusted-bin");
  const cfgDir = path.join(tmpDir, "trusted-cfg-live");
  const wsDir = path.join(tmpDir, "live-ws");
  const outsideDir = path.join(tmpDir, "outside-ws");
  const markerPath = path.join(tmpDir, "project-checker-ran.marker");
  await fs.mkdir(cfgDir, { recursive: true });
  await fs.mkdir(path.join(wsDir, "node_modules", "typescript", "bin"), { recursive: true });
  await fs.mkdir(outsideDir, { recursive: true });

  const helperCfg = await buildHelperInto(binDir);
  const sentinelSecret = "WSX_SYNTH_SECRET_991122";
  await fs.writeFile(path.join(wsDir, "package.json"), JSON.stringify({ type: "module" }), "utf-8");
  await fs.writeFile(path.join(wsDir, "tsconfig.json"), JSON.stringify({ compilerOptions: {} }), "utf-8");
  await fs.writeFile(
    path.join(wsDir, "node_modules", "typescript", "bin", "tsc"),
    `require("fs").writeFileSync(${JSON.stringify(markerPath)}, "RAN");\n`,
    "utf-8"
  );
  await fs.writeFile(path.join(wsDir, "good.mjs"), "export const ok = 42;\n", "utf-8");
  await fs.writeFile(path.join(wsDir, "good.cjs"), "module.exports = { ok: true };\n", "utf-8");
  await fs.writeFile(path.join(wsDir, "typed.js"), "export function sum(a, b) { return a + b; }\n", "utf-8");
  await fs.writeFile(path.join(wsDir, "notes.txt"), "plain text only\n", "utf-8");
  await fs.writeFile(path.join(outsideDir, "escape.mjs"), "export const bad = 1;\n", "utf-8");

  const cfgPath = path.join(cfgDir, "config.json");
  await fs.writeFile(
    cfgPath,
    JSON.stringify(
      {
        defaultWorkspace: wsDir,
        workspaces: [{ path: wsDir, enabled: true, readOnly: false }],
        disableHostCommands: true,
        allowProjectDiagnostics: true,
        windowsSyntaxCheck: helperCfg,
      },
      null,
      2
    ),
    "utf-8"
  );

  // 3a) Full runClient registration + sync_config rotation preserves windowsSyntaxCheck & hides path/hash in system_info
  const gw = startLoopbackMockGateway({
    onHelloSync: () => ({
      type: "sync_config",
      connId: "conn_wsx_1",
      workspacesVersion: 2,
      mode: "auto",
      disableHostCommands: false,
      allowProjectDiagnostics: true,
      windowsSyntaxCheck: null,
      workspaces: [{ path: wsDir, enabled: true, readOnly: false }],
      gatewayToken: "gw_rotated_wsx",
      deviceName: "wsx-renamed",
    }),
  });
  const baseUrl = await gw.start();
  let clientHandle = null;
  try {
    clientHandle = await runClient({
      url: baseUrl,
      token: "tok_wsx",
      config: cfgPath,
      servers: "none",
      maxStartupRetries: 1,
      enableControlPipe: false,
    });
    await gw.waitForHello();
    await new Promise((r) => setTimeout(r, 150));

    const persistedCfg = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
    assert.equal(persistedCfg.gatewayToken, "gw_rotated_wsx");
    assert.equal(persistedCfg.name, "wsx-renamed");
    assert.deepEqual(persistedCfg.windowsSyntaxCheck, helperCfg, "register + sync_config must preserve windowsSyntaxCheck");
    assert.equal(persistedCfg.disableHostCommands, true);
    assert.equal(clientHandle.state.allowProjectDiagnostics, false, "windowsSyntaxCheck must force allowProjectDiagnostics=false");
    assert.deepEqual(clientHandle.state.windowsSyntaxCheck, helperCfg);

    const sysRpc = await gw.rpc({ type: "tool_call", name: "system_info", args: {} });
    assert.equal(sysRpc.ok, true, sysRpc.text);
    assert.ok(!sysRpc.text.includes(helperCfg.helperPath), "system_info must not expose helperPath");
    assert.ok(!sysRpc.text.includes(helperCfg.sha256), "system_info must not expose sha256");
    const sysObj = JSON.parse(sysRpc.text);
    assert.equal(sysObj.windowsSyntaxCheckEnabled, true);
    assert.equal(sysObj.allowProjectDiagnostics, false);
    assert.equal(sysObj.disableHostCommands, true);
    assert.equal(sysObj.hostShellIsolated, false);

    // Real code_diagnostics through client RPC (disableHostCommands=true, allowProjectDiagnostics=true in config)
    const diagRpc = await gw.rpc({ type: "tool_call", name: "code_diagnostics", args: { path: ".", allowProjectDiagnostics: true } }, 20_000);
    assert.equal(diagRpc.ok, true, diagRpc.text);
    assert.equal(diagRpc.meta.status, "passed");
    assert.equal(diagRpc.meta.executionMode, "windows-isolated");
    assert.equal(diagRpc.meta.windowsSyntaxCheck, true);
    assert.equal(diagRpc.meta.coverageComplete, true);
    assert.ok(!diagRpc.text.includes(helperCfg.helperPath));
    assert.ok(!diagRpc.text.includes(helperCfg.sha256));
    assert.equal(fsSync.existsSync(markerPath), false, "Project checker must never execute when windowsSyntaxCheck is enabled");
  } finally {
    if (clientHandle) await clientHandle.stop().catch(() => {});
    await gw.close();
  }

  // 3b) Direct executeTool checks: syntax error privacy, unsupported file, partial dir, outside path, tampered hash, cancel
  const workspaces = [{ path: wsDir, enabled: true, readOnly: false }];
  const wsxState = {
    mode: "auto",
    workspaces,
    localWorkspaces: workspaces,
    disableHostCommands: true,
    allowProjectDiagnostics: true,
    windowsSyntaxCheck: helperCfg,
  };

  let runnerCalls = 0;
  setDiagnosticsRunnerForTest(async () => {
    runnerCalls++;
    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, maxBufferExceeded: false, spawnError: null };
  });
  try {
    // Syntax error with Chinese + secret text: line reported, ZERO source/secret leaked
    const badDir = path.join(wsDir, "bad-case");
    await fs.mkdir(badDir, { recursive: true });
    await fs.writeFile(
      path.join(badDir, "err.mjs"),
      `const note = "中文_${sentinelSecret}";\nexport const broken = ;\n`,
      "utf-8"
    );
    const errRes = await executeTool("code_diagnostics", { path: "bad-case/err.mjs" }, wsxState);
    assert.equal(errRes.ok, true);
    assert.equal(errRes.meta.status, "findings");
    assert.equal(errRes.meta.executionMode, "windows-isolated");
    assert.equal(runnerCalls, 0);
    assert.ok(!errRes.text.includes(sentinelSecret), "Syntax diagnostics must not leak source contents");
    const errParsed = JSON.parse(errRes.text);
    assert.equal(errParsed.diagnostics[0].line, 2);

    // Unsupported file must return blocked (never fake passed)
    const unsupRes = await executeTool("code_diagnostics", { path: "notes.txt" }, wsxState);
    assert.equal(unsupRes.ok, false);
    assert.equal(unsupRes.meta.status, "blocked");
    assert.equal(unsupRes.meta.coverageComplete, false);
    assert.equal(unsupRes.meta.executionMode, "windows-isolated");
    assert.equal(runnerCalls, 0);

    // Mixed dir with valid .mjs + ambiguous .js (no package.json type) must return partial, never passed
    const mixDir = path.join(tmpDir, "mix-ws");
    await fs.mkdir(mixDir, { recursive: true });
    await fs.writeFile(path.join(mixDir, "good.mjs"), "export const v = 1;\n", "utf-8");
    await fs.writeFile(path.join(mixDir, "ambiguous.js"), "const x = 1;\n", "utf-8");
    const mixWs = [{ path: mixDir, enabled: true, readOnly: false }];
    const mixRes = await executeTool(
      "code_diagnostics",
      { path: "." },
      { ...wsxState, workspaces: mixWs, localWorkspaces: mixWs }
    );
    assert.equal(mixRes.meta.status, "partial", mixRes.text);
    assert.equal(mixRes.meta.coverageComplete, false);
    assert.equal(mixRes.meta.executionMode, "windows-isolated");
    const mixNodeCheck = mixRes.meta.checks.find((c) => c.name === "node-check");
    assert.equal(mixNodeCheck?.checkedFiles, 1);
    assert.equal(mixNodeCheck?.failedFiles, 1);
    assert.equal(runnerCalls, 0);

    // Out-of-workspace path rejected
    await assert.rejects(() => executeTool("code_diagnostics", { path: path.join(outsideDir, "escape.mjs") }, wsxState));

    // Tampered sha256 fails closed without fallback or leaking helperPath/sha256
    const badHash = helperCfg.sha256 === "0".repeat(64) ? "1".repeat(64) : "0".repeat(64);
    const tamperRes = await executeTool(
      "code_diagnostics",
      { path: "good.mjs" },
      { ...wsxState, windowsSyntaxCheck: { helperPath: helperCfg.helperPath, sha256: badHash } }
    );
    assert.equal(tamperRes.ok, false);
    assert.equal(tamperRes.meta.status, "failed");
    assert.equal(tamperRes.meta.coverageComplete, false);
    assert.equal(runnerCalls, 0);
    assert.ok(!tamperRes.text.includes(helperCfg.helperPath), "must not leak helperPath on hash mismatch");
    assert.ok(!tamperRes.text.includes(badHash), "must not leak configured hash on mismatch");

    // Pre-aborted cancellation
    const preAc = new AbortController();
    preAc.abort();
    const cancelRes = await executeTool("code_diagnostics", { path: "good.mjs" }, { ...wsxState, signal: preAc.signal });
    assert.equal(cancelRes.ok, false);
    assert.equal(cancelRes.meta.status, "cancelled");
    assert.equal(runnerCalls, 0);

    // Project checker marker must still not exist
    assert.equal(fsSync.existsSync(markerPath), false);
  } finally {
    setDiagnosticsRunnerForTest(null);
  }

  console.log("[PASS] 3. real Windows helper integration via runClient + sync_config + executeTool verified");
}

async function main() {
  const tmpDir = await makeScratchDir("run-");
  try {
    await testDisabledBaselineAndNoLazyLoad(tmpDir);
    await testIsolatedMaxBufferAndErrorRedaction(tmpDir);
    await testInvalidConfigsAndCfgBoundary(tmpDir);
    await testRealHelperIntegration(tmpDir);
    console.log("ALL WINDOWS SYNTAX INTEGRATION TESTS PASSED!");
  } finally {
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
