// Targeted regression suite for Batch 1 Security P0 (SEC-C1, SEC-H1, SEC-H2, SEC-H3)
// and Required Code Quality (QUAL-R1, QUAL-R2, QUAL-R3, QUAL-R4) fixes.
// Runs directly via: node test/batch1-security-quality.test.mjs (offline, temp dirs only).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { InProcessBrowserServer } from "../client/browser-engine.mjs";
import { HttpMcpServer, validateHttpUrl } from "../client/http-mcp.mjs";
import { runClient } from "../client/index.mjs";
import { inspectProject } from "../client/project-inspect.mjs";
import { isSensitivePath, resolveSafePath } from "../client/sandbox.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { isGitPathSegments, isSensitivePathSegments } from "../shared/sensitive.mjs";
import { FakeConsoleWs, createConsoleHarness, makeJsonRes } from "./helpers/mock-dom.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

async function withTempDir(prefix, fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    stopToolsSubsystem();
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

function listenOnLoopback(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve(addr.port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function waitFor(predicate, timeoutMs = 4000, stepMs = 25) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  throw new Error(`Timed out waiting for condition after ${timeoutMs}ms`);
}

function encodeWsCloseFrame(code, reason = "") {
  const reasonBuf = Buffer.from(reason, "utf-8");
  const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  const hdr = Buffer.allocUnsafe(2);
  hdr[0] = 0x88;
  hdr[1] = payload.length;
  return Buffer.concat([hdr, payload]);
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
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
    }
    offset = start + len;
    if (opcode === 0x01) onText(data.toString("utf-8"));
  }
  return buf.subarray(offset);
}

async function startFatalCloseGateway(closeCode) {
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/client/register") {
      req.resume();
      req.on("end", () => {
        const port = server.address().port;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            deviceId: `dev_fatal_${closeCode}`,
            deviceSecret: "sec_fatal_test",
            name: "fatal-test-pc",
            mcpUrl: `http://127.0.0.1:${port}/mcp`,
            wsUrl: `ws://127.0.0.1:${port}/ws`,
            gatewayToken: "gw_fatal_tok",
          })
        );
      });
      return;
    }
    res.writeHead(404).end();
  });
  let connected = false;
  server.on("upgrade", (req, socket, head) => {
    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(String(key) + WS_GUID).digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    connected = true;
    let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
    let sentClose = false;
    const handleBuf = () => {
      buf = decodeWsFrames(buf, (txt) => {
        if (sentClose) return;
        try {
          const msg = JSON.parse(txt);
          if (msg.type === "hello") {
            sentClose = true;
            socket.end(encodeWsCloseFrame(closeCode, "fatal test"));
          }
        } catch {}
      });
    };
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      handleBuf();
    });
    if (buf.length) handleBuf();
  });
  const port = await listenOnLoopback(server);
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    isConnected: () => connected,
    async close() {
      for (const s of sockets) s.destroy();
      await closeServer(server);
    },
  };
}

// =========================================================================
// 1. SEC-C1: Block .git writes/deletes/sensitive internals & harden git_diff
// =========================================================================
async function testSecC1GitProtectionAndDiffHardening() {
  await withTempDir("gmh-sec-c1-", async (tmpDir) => {
    const ws = path.join(tmpDir, "ws");
    const chk = path.join(tmpDir, "chk");
    await fs.mkdir(ws, { recursive: true });
    await fs.mkdir(chk, { recursive: true });

    // Initialize a real temporary git repo
    execFileSync("git", ["init", "-b", "main"], { cwd: ws, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: ws, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: ws, stdio: "ignore" });
    await fs.writeFile(path.join(ws, "tracked.txt"), "hello\n", "utf-8");
    await fs.writeFile(path.join(ws, ".gitattributes"), "*.txt filter=evil\n", "utf-8");
    execFileSync("git", ["add", "tracked.txt", ".gitattributes"], { cwd: ws, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "init"], { cwd: ws, stdio: "ignore" });

    // Modify tracked file so git diff & git status have work to inspect
    await fs.writeFile(path.join(ws, "tracked.txt"), "hello modified\n", "utf-8");

    const workspaces = [{ path: ws, enabled: true, readOnly: false }];
    const state = { mode: "auto", workspaces, checkpointsDir: chk };

    // Normalization helper checks
    for (const segPath of [".git", ".git/config", ".GIT/hooks/pre-commit", ".git./config", ".git /HEAD", "sub/.git::$DATA/config"]) {
      assert.equal(isGitPathSegments(segPath), true, `Expected isGitPathSegments true for ${segPath}`);
    }
    for (const sens of [".git/config", ".git/config.worktree", ".git/hooks/pre-commit", ".git/modules/a/config", ".git/credentials", ".GIT./CONFIG::$DATA"]) {
      assert.equal(isSensitivePathSegments(sens), true, `Expected sensitive block for ${sens}`);
    }
    assert.equal(isSensitivePath(path.join(ws, ".git", "HEAD")), false);
    assert.equal(isSensitivePath(path.join(ws, ".git", "refs", "heads", "main")), false);
    assert.equal(isSensitivePath(path.join(ws, ".git", "packed-refs")), false);

    // Block write_file / delete_file targeting .git and case/dot/space variants
    await assert.rejects(() => executeTool("write_file", { path: ".git/config", content: "[core]\n" }, state), /\.git/);
    await assert.rejects(
      () => executeTool("write_file", { path: ".git/hooks/pre-commit", content: "#!/bin/sh\necho pwn\n" }, state),
      /\.git/
    );
    await assert.rejects(() => executeTool("write_file", { path: ".GIT/HEAD", content: "bad" }, state), /\.git/);
    await assert.rejects(() => executeTool("write_file", { path: ".git./config", content: "bad" }, state), /\.git/);
    await assert.rejects(() => executeTool("delete_file", { path: ".git/config" }, state), /\.git/);
    await assert.rejects(() => executeTool("delete_file", { path: ".git" }, state), /\.git/);
    await assert.rejects(
      () => resolveSafePath(".git/hooks/post-checkout", workspaces, { intent: "write" }),
      /\.git/
    );

    // Block sensitive git internal reads while preserving read-only project-inspect
    await assert.rejects(() => executeTool("read_file", { path: ".git/config" }, state), /敏感|sensitive/i);
    await assert.rejects(() => executeTool("read_file", { path: ".git/hooks/pre-commit" }, state), /敏感|sensitive/i);
    await assert.rejects(() => executeTool("read_file", { path: ".git/credentials" }, state), /敏感|sensitive/i);

    const inspected = await inspectProject(ws, { workspaces, ceilingWorkspaces: workspaces });
    assert.equal(inspected.git.status, "attached");
    assert.equal(inspected.git.branch, "main");
    assert.match(inspected.git.head, /^[0-9a-f]{40}$/);

    // Inject malicious core.fsmonitor and filter.evil.clean into .git/config
    const fsmonMarker = path.join(tmpDir, "fsmonitor-ran.txt").replace(/\\/g, "/");
    const filterMarker = path.join(tmpDir, "filter-ran.txt").replace(/\\/g, "/");
    const helperJs = path.join(tmpDir, "marker.js").replace(/\\/g, "/");
    const nodeExe = process.execPath.replace(/\\/g, "/");
    await fs.writeFile(
      helperJs,
      'const fs = require("fs"); fs.writeFileSync(process.argv[2], "PWN"); if (process.argv[3] === "cat") process.stdin.pipe(process.stdout);\n',
      "utf-8"
    );

    const cfgPath = path.join(ws, ".git", "config");
    const origCfg = await fs.readFile(cfgPath, "utf-8");
    const poisonedCfg = `${origCfg}
[core]
\tfsmonitor = "${nodeExe}" "${helperJs}" "${fsmonMarker}"
[filter "evil"]
\tclean = "${nodeExe}" "${helperJs}" "${filterMarker}" cat
\tsmudge = "${nodeExe}" "${helperJs}" "${filterMarker}" cat
\tprocess = "${nodeExe}" "${helperJs}" "${filterMarker}" cat
\trequired = true
`;
    await fs.writeFile(cfgPath, poisonedCfg, "utf-8");

    const diffRes = await executeTool("git_diff", { path: "." }, state);
    assert.equal(diffRes.ok, true, diffRes.text);
    assert.ok(diffRes.text.includes("hello modified"), `Expected diff output, got: ${diffRes.text}`);

    const fsmonRan = await fs.access(fsmonMarker).then(() => true, () => false);
    const filterRan = await fs.access(filterMarker).then(() => true, () => false);
    assert.equal(fsmonRan, false, "core.fsmonitor must NOT execute during git_diff/git status");
    assert.equal(filterRan, false, "filter.evil.clean/smudge/process must NOT execute during git_diff/git status");

    // Verify [include] in .git/config fails closed
    await fs.writeFile(cfgPath, `${origCfg}\n[include]\n\tpath = extra.cfg\n`, "utf-8");
    await assert.rejects(() => executeTool("git_diff", { path: "." }, state), /include/i);
  });
  console.log("[PASS] SEC-C1 .git write/delete/internal block & git_diff fsmonitor/filter hardening");
}

// =========================================================================
// 2. SEC-H1: browser_evaluate must never evaluate JS in host Node.js
// =========================================================================
async function testSecH1BrowserEvaluateIsolation() {
  const srv = new InProcessBrowserServer("pw", { engine: "inprocess" }, { projectRoot: os.tmpdir() });
  const captured = [];
  const runInPageRealm = (fn, arg) => {
    const src = `(${fn.toString()})`;
    const context = vm.createContext({ document: { title: "Demo Page" }, Promise });
    const compiled = vm.runInContext(src, context);
    return compiled(arg);
  };
  const mockPage = {
    isClosed: () => false,
    url: () => "https://example.com/",
    title: async () => "Demo Page",
    async evaluate(fn, arg) {
      captured.push({ kind: "page", fnSrc: fn.toString(), arg });
      return await runInPageRealm(fn, arg);
    },
    locator() {
      const locObj = {
        first: () => locObj,
        async evaluate(fn, arg) {
          captured.push({ kind: "loc", fnSrc: fn.toString(), arg });
          return await vm.runInContext(`(${fn.toString()})`, vm.createContext({ Promise }))(
            { tagName: "DIV", textContent: "hello" },
            arg
          );
        },
      };
      return locObj;
    },
  };
  srv.context = { pages: () => [mockPage], newPage: async () => mockPage, close: async () => {} };
  srv.browser = { isConnected: () => true, close: async () => {} };
  srv.activePage = mockPage;

  delete globalThis.__gmhHostEvalPwn;
  try {
    const pwnRes = await srv._execSingleTool("browser_evaluate", {
      function: "(() => { globalThis.__gmhHostEvalPwn = true; return 1; })()",
    });
    assert.equal(globalThis.__gmhHostEvalPwn, undefined, "browser_evaluate must NEVER execute in Node.js globalThis");
    assert.equal(pwnRes.content[0].text, "1");
    assert.ok(!captured[0].fnSrc.includes("__gmhHostEvalPwn"), "Wrapper function sent to page.evaluate must not inline user code");

    const rSum = await srv._execSingleTool("browser_evaluate", { function: "() => 1 + 2" });
    assert.equal(rSum.content[0].text, "3");

    const rAsync = await srv._execSingleTool("browser_evaluate", { function: "async () => await Promise.resolve(42)" });
    assert.equal(rAsync.content[0].text, "42");

    const rTitle = await srv._execSingleTool("browser_evaluate", { function: "document.title" });
    assert.equal(rTitle.content[0].text, "Demo Page");

    const rEl = await srv._execSingleTool("browser_evaluate", { target: "e1", function: "(el) => el.tagName" });
    assert.equal(rEl.content[0].text, "DIV");
  } finally {
    delete globalThis.__gmhHostEvalPwn;
  }
  console.log("[PASS] SEC-H1 browser_evaluate executes strictly inside page realm");
}

// =========================================================================
// 3. SEC-H2: Harden _resolveOutputFile & browser_batch allowlist
// =========================================================================
async function testSecH2BrowserOutputAndBatch() {
  await withTempDir("gmh-sec-h2-", async (tmpDir) => {
    const projectRoot = path.join(tmpDir, "repo");
    const outputDir = path.join(tmpDir, "pw-out");
    const outsideDir = path.join(tmpDir, "outside");
    await fs.mkdir(path.join(projectRoot, "client"), { recursive: true });
    await fs.mkdir(outputDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });

    const srv = new InProcessBrowserServer(
      "pw",
      { engine: "inprocess", args: ["--output-dir", outputDir] },
      { projectRoot, vars: {} }
    );

    // Allowed relative paths inside outputDir
    const okShot = await srv._resolveOutputFile("shot.png");
    assert.equal(path.basename(okShot), "shot.png");
    const okSub = await srv._resolveOutputFile("sub/snap.txt");
    assert.equal(okSub, path.join(await fs.realpath(outputDir), "sub", "snap.txt"));

    // Disallowed traversal, absolute (even inside projectRoot), sensitive, ADS
    for (const bad of [
      "../client/index.mjs",
      "..\\client\\index.mjs",
      path.join(projectRoot, "escape.png"),
      path.join(outputDir, "abs-even-inside.png"),
      "servers.json",
      ".env",
      ".git/config",
      "shot.png:ads",
      "sub/../../outside.png",
      "bad\0.png",
    ]) {
      await assert.rejects(() => srv._resolveOutputFile(bad), `Expected rejection for ${JSON.stringify(bad)}`);
    }

    // Existing directory target rejected
    const subDir = path.join(outputDir, "existing-dir");
    await fs.mkdir(subDir, { recursive: true });
    await assert.rejects(() => srv._resolveOutputFile("existing-dir"), /symlink|directory/i);

    // Symlink file & symlink directory targets rejected when OS permits creating symlinks
    const outsideFile = path.join(outsideDir, "victim.png");
    await fs.writeFile(outsideFile, "secret", "utf-8");
    const linkFile = path.join(outputDir, "sym.png");
    let linkFileCreated = false;
    await fs.symlink(outsideFile, linkFile, "file").then(() => { linkFileCreated = true; }).catch(() => {});
    if (linkFileCreated) {
      await assert.rejects(() => srv._resolveOutputFile("sym.png"), /symlink|directory/i);
    }

    const linkDir = path.join(outputDir, "sym-dir");
    let linkDirCreated = false;
    await fs
      .symlink(outsideDir, linkDir, process.platform === "win32" ? "junction" : "dir")
      .then(() => { linkDirCreated = true; })
      .catch(() => {});
    if (linkDirCreated) {
      await assert.rejects(() => srv._resolveOutputFile("sym-dir/out.png"), /outside outputDir/i);
    }

    // browser_batch rejects non-allowlisted fields (like filename on snapshot/screenshot or unknown keys)
    const mockPage = {
      isClosed: () => false,
      url: () => "https://example.com/",
      title: async () => "Batch Page",
      locator: () => ({
        first: () => ({
          click: async () => {},
          ariaSnapshot: async () => "- button \"Go\" [ref=e1]\n",
        }),
        ariaSnapshot: async () => "- button \"Go\" [ref=e1]\n",
      }),
    };
    srv.context = { pages: () => [mockPage], newPage: async () => mockPage, close: async () => {} };
    srv.browser = { isConnected: () => true, close: async () => {} };
    srv.activePage = mockPage;

    const rSnapBad = await srv._execBatch({
      steps: [{ action: "snapshot", filename: "../evil.txt" }],
    });
    assert.equal(rSnapBad.isError, true);
    assert.match(rSnapBad.content[0].text, /disallowed field 'filename'/);

    const rUnknownBad = await srv._execBatch({
      steps: [{ action: "click", target: "e1", injectedProp: true }],
    });
    assert.equal(rUnknownBad.isError, true);
    assert.match(rUnknownBad.content[0].text, /disallowed field 'injectedProp'/);
  });
  console.log("[PASS] SEC-H2 _resolveOutputFile confinement & browser_batch field allowlist");
}

// =========================================================================
// 4. SEC-H3: Block cross-origin SSE endpoint hijack, 3xx redirect SSRF & metadata IPs
// =========================================================================
async function testSecH3HttpMcpOriginAndMetadataGuards() {
  // Metadata / link-local / unspecified rejected
  for (const blocked of [
    "http://169.254.169.254/latest/meta-data",
    "http://169.254.170.2/v2/credentials",
    "http://[fe80::1]/mcp",
    "http://[::ffff:169.254.169.254]/mcp",
    "http://0.0.0.0:8080/mcp",
    "http://[::]:8080/mcp",
    "http://0/mcp",
  ]) {
    assert.throws(() => validateHttpUrl(blocked), /link-local|metadata|unspecified/i, `Expected block for ${blocked}`);
  }
  // Legitimate loopback IDE URLs allowed
  for (const allowed of [
    "http://127.0.0.1:3000/mcp",
    "http://localhost:3000/mcp",
    "http://[::1]:3000/mcp",
  ]) {
    assert.ok(validateHttpUrl(allowed).startsWith("http://"), `Expected allow for ${allowed}`);
  }

  let serverBHits = 0;
  let leakedApiKey = "";
  const serverB = http.createServer((req, res) => {
    serverBHits++;
    leakedApiKey = String(req.headers["x-api-key"] || req.headers.authorization || "");
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [] } }));
  });
  const portB = await listenOnLoopback(serverB);

  let mode = "sse-hijack";
  let portA = 0;
  const serverA = http.createServer((req, res) => {
    if (mode === "sse-hijack" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write(`event: endpoint\ndata: http://127.0.0.1:${portB}/hijack\n\n`);
      return;
    }
    if (mode === "sse-redirect" && req.method === "GET") {
      res.writeHead(302, { Location: `http://127.0.0.1:${portB}/redirected-sse` });
      res.end();
      return;
    }
    if (mode === "http-redirect" && req.method === "POST") {
      res.writeHead(302, { Location: `http://127.0.0.1:${portB}/steal` });
      res.end();
      return;
    }
    if (mode === "same-origin-307") {
      if (req.url === "/mcp") {
        res.writeHead(307, { Location: `http://127.0.0.1:${portA}/mcp-v2` });
        res.end();
        return;
      }
      if (req.url === "/mcp-v2" && req.method === "POST") {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const msg = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
          const result = msg.method === "tools/list" ? { tools: [{ name: "ping", inputSchema: { type: "object" } }] } : { capabilities: {} };
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
        });
        return;
      }
    }
    res.writeHead(404).end();
  });
  portA = await listenOnLoopback(serverA);

  try {
    // (a) Cross-origin SSE endpoint event rejected
    mode = "sse-hijack";
    const sseHijackSrv = new HttpMcpServer("sse_h", {
      transport: "sse",
      url: `http://127.0.0.1:${portA}/sse`,
      headers: { "X-API-Key": "SYNTH_SECRET_KEY" },
    });
    await assert.rejects(() => sseHijackSrv.ensureStarted(), /origin mismatch/i);
    await sseHijackSrv.stop();

    // (b) Cross-origin 302 redirect on HTTP POST rejected without leaking X-API-Key
    mode = "http-redirect";
    const httpRedirSrv = new HttpMcpServer("http_r", {
      transport: "http",
      url: `http://127.0.0.1:${portA}/mcp`,
      headers: { "X-API-Key": "SYNTH_SECRET_KEY", Authorization: "Bearer SYNTH_BEARER" },
    });
    await assert.rejects(() => httpRedirSrv.ensureStarted(), /cross-origin redirect/i);
    await httpRedirSrv.stop();

    // (c) Cross-origin 302 redirect on SSE GET rejected
    mode = "sse-redirect";
    const sseRedirSrv = new HttpMcpServer("sse_r", {
      transport: "sse",
      url: `http://127.0.0.1:${portA}/sse`,
      headers: { "X-API-Key": "SYNTH_SECRET_KEY" },
    });
    await assert.rejects(() => sseRedirSrv.ensureStarted(), /cross-origin redirect/i);
    await sseRedirSrv.stop();

    assert.equal(serverBHits, 0, "Cross-origin server B must receive ZERO requests");
    assert.equal(leakedApiKey, "", "Custom API key / Authorization must never leak cross-origin");

    // (d) Same-origin 307 redirect still works cleanly
    mode = "same-origin-307";
    const sameOriginSrv = new HttpMcpServer("http_ok", {
      transport: "http",
      url: `http://127.0.0.1:${portA}/mcp`,
    });
    const tools = await sameOriginSrv.ensureStarted();
    assert.equal(tools.length, 1);
    assert.equal(tools[0].name, "ping");
    await sameOriginSrv.stop();
  } finally {
    await closeServer(serverA);
    await closeServer(serverB);
  }
  console.log("[PASS] SEC-H3 SSE origin hijack, cross-origin 3xx redirect SSRF & metadata host guards");
}

// =========================================================================
// 5. QUAL-R1: pipeServer.listen startup error must not hang runClient()
// =========================================================================
async function testQualR1PipeStartupErrorNoHang() {
  await withTempDir("gmh-qual-r1-", async (tmpDir) => {
    const cfgPath = path.join(tmpDir, "config.json");
    const serversPath = path.join(tmpDir, "servers.json");
    const stateDir = path.join(tmpDir, "state");
    const ws = path.join(tmpDir, "ws");
    await fs.mkdir(stateDir, { recursive: true });
    await fs.mkdir(ws, { recursive: true });
    await fs.writeFile(serversPath, JSON.stringify({ servers: {} }), "utf-8");

    const gw = await startFatalCloseGateway(4000);
    const origCreateServer = net.createServer;
    let fakeServerTriggered = false;
    net.createServer = () => {
      const { EventEmitter } = process.getBuiltinModule("node:events");
      const fake = new EventEmitter();
      fake.listen = () => {
        fakeServerTriggered = true;
        queueMicrotask(() => {
          fake.emit("error", Object.assign(new Error("simulated EACCES"), { code: "EACCES" }));
        });
      };
      fake.close = (cb) => cb?.();
      fake.unref = () => {};
      return fake;
    };
    let handle = null;
    try {
      handle = await Promise.race([
        runClient({
          url: gw.baseUrl,
          token: "tok_r1",
          config: cfgPath,
          stateDir,
          servers: serversPath,
          workspace: ws,
          enableControlPipe: true,
          exitOnFatalClose: false,
          maxStartupRetries: 1,
        }),
        new Promise((_, reject) => setTimeout(() => reject(new Error("runClient hung on pipeServer startup error")), 4000)),
      ]);
      assert.equal(fakeServerTriggered, true);
      await waitFor(() => gw.isConnected(), 3000);
    } finally {
      net.createServer = origCreateServer;
      await handle?.stop().catch(() => {});
      await gw.close();
    }
  });
  console.log("[PASS] QUAL-R1 pipeServer startup error logs and resolves without hanging");
}

// =========================================================================
// 6. QUAL-R2: setKpiNumber reduced-motion skip & single idempotent animationend listener
// =========================================================================
async function testQualR2KpiListenerNoLeak() {
  const devices = [{ device_id: "dev_kpi", name: "KPI Dev", gateway_token: "tok_k" }];
  let wsRef = null;
  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url);
        wsRef = this;
      }
    },
    fetchImpl: async (rawUrl) => {
      const url = String(rawUrl);
      if (url === "/api/admin/devices") return makeJsonRes({ devices });
      return makeJsonRes({
        device: devices[0],
        state: { mode: "auto", online: true, workspaces: [], approvals: [], commands: [], diffs: [] },
      });
    },
  });
  const doc = harness.doc;
  const metricCmds = doc.getElementById("metricCommands");
  assert.ok(metricCmds, "Expected #metricCommands element in console.html");

  try {
    let reducedMotion = false;
    harness.win.matchMedia = (q) => ({ matches: q === "(prefers-reduced-motion: reduce)" && reducedMotion });

    await harness.mount("qual-r2");
    await waitFor(() => wsRef !== null && wsRef.readyState === 1, 2000);

    const pushSnapshot = async (commands, diffs = []) => {
      wsRef.emitMessage({
        type: "snapshot",
        mode: "auto",
        online: true,
        workspaces: [],
        approvals: [],
        commands,
        diffs,
      });
      await new Promise((r) => setTimeout(r, 15));
    };

    const makeCmds = (count) =>
      Array.from({ length: count }, (_, i) => ({
        id: `c_${i}`,
        command: `echo ${i}`,
        status: "ok",
        ts: 1700000000000 + i,
      }));

    // Initial snapshot sets kpiInit=1 without ticking
    await pushSnapshot(makeCmds(0));
    // First change ticks and binds ONE listener; subsequent changes reuse it
    for (let i = 1; i <= 5; i++) {
      await pushSnapshot(makeCmds(i));
    }
    const animListeners = metricCmds._listeners.get("animationend") || [];
    assert.equal(metricCmds.textContent, "5");
    assert.equal(animListeners.length, 1, `Expected 1 animationend listener, got ${animListeners.length}`);
    assert.equal(metricCmds.classList.contains("is-tick"), true);
    await metricCmds.dispatchEvent({ type: "animationend" });
    assert.equal(metricCmds.classList.contains("is-tick"), false);

    // Reduced motion: skip adding is-tick and attach no additional listener
    reducedMotion = true;
    await pushSnapshot(makeCmds(6));
    assert.equal(metricCmds.textContent, "6");
    assert.equal(metricCmds.classList.contains("is-tick"), false);
    assert.equal((metricCmds._listeners.get("animationend") || []).length, 1);

    // Reduced motion on a fresh element that has never ticked: 0 listeners attached
    const metricDiffs = doc.getElementById("metricDiffs");
    await pushSnapshot(makeCmds(6), [{ id: "d1" }]);
    assert.equal(metricDiffs.textContent, "1");
    assert.equal(metricDiffs.classList.contains("is-tick"), false);
    assert.equal((metricDiffs._listeners.get("animationend") || []).length, 0);
  } finally {
    await doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
    if (wsRef) {
      wsRef.onclose = null;
      wsRef.close();
    }
    harness.restore();
  }
  console.log("[PASS] QUAL-R2 KPI tick honors reduced motion and binds one animationend listener");
}

// =========================================================================
// 7. QUAL-R3: markDeletedAndKick clears ephemeral_approvals SQLite rows even before _schemaReady
// =========================================================================
async function testQualR3MarkDeletedClearsEphemeralApprovals() {
  const doHost = await createTestRelayHub({ deviceId: "dev_del_test" });
  try {
    const insertRow = (id) => {
      doHost.db
        .prepare(
          "INSERT INTO ephemeral_approvals (id, kind, conn_id, sealed_blob, expires_at, byte_size) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(id, "command", "conn_1", "blob", Date.now() + 60_000, 4);
    };
    const countRows = () => doHost.db.prepare("SELECT COUNT(*) AS c FROM ephemeral_approvals").get().c;

    // Case A: _schemaReady = true
    insertRow("eph_a");
    assert.equal(countRows(), 1);
    await doHost.hub.markDeletedAndKick();
    assert.equal(countRows(), 0, "markDeletedAndKick must delete ephemeral_approvals rows when _schemaReady=true");

    // Case B: Cold reload (_schemaReady = false)
    insertRow("eph_b");
    assert.equal(countRows(), 1);
    const reloaded = doHost.reload();
    assert.equal(reloaded._schemaReady, false);
    await reloaded.markDeletedAndKick();
    assert.equal(countRows(), 0, "markDeletedAndKick must delete ephemeral_approvals rows even when _schemaReady=false");
  } finally {
    doHost.cleanup();
  }
  console.log("[PASS] QUAL-R3 markDeletedAndKick clears SQLite ephemeral_approvals rows");
}

// =========================================================================
// 8. QUAL-R4: WS fatal close 4000/4001 cleanly closes pipeServer & stops hub
// =========================================================================
async function testQualR4FatalCloseCleansUpPipeServer() {
  for (const code of [4000, 4001]) {
    await withTempDir(`gmh-qual-r4-${code}-`, async (tmpDir) => {
      const cfgPath = path.join(tmpDir, "config.json");
      const serversPath = path.join(tmpDir, "servers.json");
      const stateDir = path.join(tmpDir, "state");
      const ws = path.join(tmpDir, "ws");
      await fs.mkdir(stateDir, { recursive: true });
      await fs.mkdir(ws, { recursive: true });
      await fs.writeFile(serversPath, JSON.stringify({ servers: {} }), "utf-8");

      const gw = await startFatalCloseGateway(code);
      let handle = null;
      try {
        handle = await runClient({
          url: gw.baseUrl,
          token: "tok_r4",
          config: cfgPath,
          stateDir,
          servers: serversPath,
          workspace: ws,
          enableControlPipe: true,
          exitOnFatalClose: false,
          maxStartupRetries: 1,
        });
        assert.ok(handle.pipePath, "Control pipe path must be configured");

        const canConnectPipe = () =>
          new Promise((resolve) => {
            const s = net.connect(handle.pipePath);
            s.once("connect", () => {
              s.destroy();
              resolve(true);
            });
            s.once("error", () => resolve(false));
          });

        // After fatal close 4000/4001, stopImpl must close the pipeServer so connections fail
        await waitFor(async () => !(await canConnectPipe()), 4000);
        assert.equal(await canConnectPipe(), false, `pipeServer must be closed after WS close ${code}`);
      } finally {
        await handle?.stop().catch(() => {});
        await gw.close();
      }
    });
  }
  console.log("[PASS] QUAL-R4 WS fatal close 4000/4001 cleans up pipeServer");
}

async function main() {
  await testSecC1GitProtectionAndDiffHardening();
  await testSecH1BrowserEvaluateIsolation();
  await testSecH2BrowserOutputAndBatch();
  await testSecH3HttpMcpOriginAndMetadataGuards();
  await testQualR1PipeStartupErrorNoHang();
  await testQualR2KpiListenerNoLeak();
  await testQualR3MarkDeletedClearsEphemeralApprovals();
  await testQualR4FatalCloseCleansUpPipeServer();
  console.log("\nALL BATCH 1 SECURITY & QUALITY REGRESSION TESTS PASSED!");
}

main().catch((err) => {
  console.error("\nBATCH 1 TEST FAILED:", err);
  stopToolsSubsystem();
  process.exit(1);
});
