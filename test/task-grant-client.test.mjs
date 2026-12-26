// Task-grant v1 client unit & loopback integration tests (pure synthetic data).
// Runs directly via: node test/task-grant-client.test.mjs

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { runClient } from "../client/index.mjs";
import { McpHub } from "../client/mcp-hub.mjs";
import {
  MAX_CONSUMED_GRANT_IDS,
  MAX_TASK_GRANT_TTL_MS,
  TaskGrantManager,
  isEligibleForTaskGrant,
  validateTaskGrantContext,
} from "../client/task-grant.mjs";
import { stopToolsSubsystem } from "../client/tools.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "task-grant-client");

async function createTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, `${prefix}-`));
}

// Synthetic loopback HTTP + Legacy SSE read-only MCP server recording every request for leak assertions.
async function startSyntheticMcpServer() {
  const requests = [];
  const sseClients = new Set();
  let nextDelayMs = 0;
  let nextFailStatus = 0;
  let holdNextResolve = null;
  let onNextCallEntered = null;

  const toolsList = [
    {
      name: "ro_query",
      description: "Read-only query tool",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: true },
    },
    {
      name: "ro_query_2",
      description: "Second read-only query tool",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: true },
    },
    {
      name: "ro_not_listed",
      description: "Read-only tool not in taskGrantTools",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: true },
    },
    {
      name: "rw_action",
      description: "Write tool with readOnlyHint=false",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: false },
    },
    {
      name: "no_hint",
      description: "Tool omitting readOnlyHint",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
    },
    {
      name: "str_hint",
      description: "Tool with string readOnlyHint='true'",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: "true" },
    },
    {
      name: "browser_evaluate",
      description: "Mandatory approval original tool name",
      inputSchema: { type: "object", properties: {} },
      annotations: { readOnlyHint: true },
    },
    {
      name: "normal_read",
      description: "Unrelated tool to verify selective revoke",
      inputSchema: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: true },
    },
  ];

  const handleRpc = async (msg, reqHeaders, rawBody, replyFn) => {
    requests.push({
      method: msg.method,
      name: msg.params?.name || "",
      args: msg.params?.arguments || null,
      headers: { ...reqHeaders },
      rawBody,
    });
    if (msg.method === "notifications/initialized") {
      replyFn(202, null);
      return;
    }
    if (msg.method === "initialize") {
      replyFn(200, {
        jsonrpc: "2.0",
        id: msg.id,
        result: { protocolVersion: "2025-03-26", capabilities: { tools: {} } },
      });
      return;
    }
    if (msg.method === "tools/list") {
      replyFn(200, {
        jsonrpc: "2.0",
        id: msg.id,
        result: { tools: toolsList },
      });
      return;
    }
    if (msg.method === "tools/call") {
      if (nextFailStatus > 0) {
        const st = nextFailStatus;
        nextFailStatus = 0;
        replyFn(st, { error: "synthetic failure" });
        return;
      }
      const isSlowTarget = msg.params?.name === "ro_query";
      if (isSlowTarget && onNextCallEntered) {
        const cb = onNextCallEntered;
        onNextCallEntered = null;
        cb();
      }
      if (isSlowTarget && holdNextResolve) {
        const holder = holdNextResolve;
        holdNextResolve = null;
        await holder.promise;
      } else if (isSlowTarget && nextDelayMs > 0) {
        const d = nextDelayMs;
        nextDelayMs = 0;
        await new Promise((r) => setTimeout(r, d));
      }
      replyFn(200, {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: `ok:${msg.params?.name}:${msg.params?.arguments?.q || ""}` }],
        },
      });
      return;
    }
    replyFn(404, { error: "unknown method" });
  };

  const server = http.createServer((req, res) => {
    if (req.method === "DELETE") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === "GET" && req.url === "/sse") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
      res.write("event: endpoint\ndata: /messages?sid=synth1\n\n");
      sseClients.add(res);
      req.on("close", () => sseClients.delete(res));
      return;
    }
    if (req.method === "POST" && (req.url === "/mcp" || req.url?.startsWith("/messages"))) {
      const isSsePost = req.url?.startsWith("/messages");
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf-8");
        const msg = JSON.parse(rawBody);
        if (isSsePost) {
          res.writeHead(202);
          res.end("Accepted");
          void handleRpc(msg, req.headers, rawBody, (_status, body) => {
            if (!body) return;
            const frame = `event: message\ndata: ${JSON.stringify(body)}\n\n`;
            for (const c of sseClients) c.write(frame);
          });
        } else {
          void handleRpc(msg, req.headers, rawBody, (status, body) => {
            if (res.writableEnded || res.destroyed) return;
            if (!body) {
              res.writeHead(status);
              res.end();
              return;
            }
            res.writeHead(status, { "Content-Type": "application/json" });
            res.end(JSON.stringify(body));
          });
        }
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  return {
    httpUrl: `http://127.0.0.1:${port}/mcp`,
    sseUrl: `http://127.0.0.1:${port}/sse`,
    requests,
    setNextDelayMs(ms) { nextDelayMs = ms; },
    setNextFailStatus(st) { nextFailStatus = st; },
    holdNextRoQuery() {
      let release;
      const entered = new Promise((r) => { onNextCallEntered = r; });
      const promise = new Promise((r) => { release = r; });
      holdNextResolve = { promise };
      return { entered, release };
    },
    clearRequests() { requests.length = 0; },
    async close() {
      for (const c of sseClients) c.end();
      server.closeAllConnections?.();
      await new Promise((r) => server.close(r));
    },
  };
}

// Loopback RFC6455 mock gateway for runClient tests.
async function startMockGateway() {
  const clients = [];
  let seq = 1;
  const pendingRpcs = new Map();

  function encodeTextFrame(str) {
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

  function decodeFrames(buf, onText) {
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
        len = buf.readUInt16BE(2);
        hdr = 4;
      } else if (len === 127) {
        if (offset + 10 > buf.length) break;
        len = Number(buf.readBigUInt64BE(2));
        hdr = 10;
      }
      const maskBytes = masked ? 4 : 0;
      if (offset + hdr + maskBytes + len > buf.length) break;
      const payloadStart = offset + hdr + maskBytes;
      const data = Buffer.from(buf.subarray(payloadStart, payloadStart + len));
      if (masked) {
        const mask = buf.subarray(offset + hdr, offset + hdr + 4);
        for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
      }
      offset = payloadStart + len;
      if (opcode === 0x01) onText(data.toString("utf-8"));
    }
    return buf.subarray(offset);
  }

  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/client/register") {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const port = server.address().port;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            deviceId: "dev_tg_synth",
            deviceSecret: "sec_tg_synth",
            name: "tg-synth-pc",
            mcpUrl: `http://127.0.0.1:${port}/mcp`,
            wsUrl: `ws://127.0.0.1:${port}/ws`,
            gatewayToken: "gw_tg_token",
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
        if (!socket.destroyed) socket.write(encodeTextFrame(JSON.stringify(obj)));
      },
      startRpc(msg, timeoutMs = 8000) {
        const id = msg.id || `rpc_${seq++}`;
        const promise = new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            pendingRpcs.delete(id);
            reject(new Error(`RPC timeout for ${id}`));
          }, timeoutMs);
          pendingRpcs.set(id, { resolve, reject, timer });
          this.sendJson({ ...msg, id });
        });
        return { id, promise };
      },
      rpc(msg, timeoutMs = 8000) {
        return this.startRpc(msg, timeoutMs).promise;
      },
    };
    clients.push(entry);
    let rx = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      rx = decodeFrames(rx, (text) => {
        if (text === "ping") {
          socket.write(encodeTextFrame("pong"));
          return;
        }
        let msg;
        try { msg = JSON.parse(text); } catch { return; }
        entry.messages.push(msg);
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
  return {
    baseUrl: `http://127.0.0.1:${server.address().port}`,
    clients,
    async waitForClientHello(index = 0, timeoutMs = 5000) {
      const t0 = Date.now();
      while (Date.now() - t0 < timeoutMs) {
        const c = clients[index];
        if (c && c.messages.some((m) => m.type === "hello")) return c;
        await new Promise((r) => setTimeout(r, 20));
      }
      throw new Error(`Timed out waiting for hello on client #${index}`);
    },
    async close() {
      for (const p of pendingRpcs.values()) {
        clearTimeout(p.timer);
        p.reject(new Error("Gateway closed"));
      }
      pendingRpcs.clear();
      for (const c of clients) c.socket.destroy();
      server.closeAllConnections?.();
      await new Promise((r) => server.close(r));
    },
  };
}

function makeGrantCtx({ id = `apr_${crypto.randomBytes(6).toString("hex")}`, key, seq, ttlMs = 60_000 }) {
  return { id, key, seq, ttlMs };
}

function assertNoLeak(mcpSrv, secrets) {
  for (const r of mcpSrv.requests) {
    const hdrStr = JSON.stringify(r.headers);
    for (const s of secrets) {
      if (!s) continue;
      assert.ok(!r.rawBody.includes(s), `External MCP request body leaked secret ${s}`);
      assert.ok(!hdrStr.includes(s), `External MCP request headers leaked secret ${s}`);
    }
  }
}

// =========================================================================
// Test 1: Pure TaskGrantManager unit checks (validation, seq, args, TTL, capacity)
// =========================================================================
async function testTaskGrantManagerUnit() {
  const key = crypto.randomBytes(16).toString("hex");
  const route = {
    serverId: "doc",
    originalName: "ro_query",
    engine: "external",
    transport: "http",
    approvalPolicy: "auto",
    mandatoryApproval: false,
    noBatch: false,
    redactArgs: false,
    readOnlyHint: true,
    inLocalTaskGrantTools: true,
    taskGrantKey: key,
    mountId: "mnt_1",
  };
  assert.equal(isEligibleForTaskGrant(route), true);
  assert.equal(isEligibleForTaskGrant({ ...route, engine: "ego" }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, engine: "playwright" }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, transport: "stdio" }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, approvalPolicy: "bypass" }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, approvalPolicy: "always" }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, mandatoryApproval: true }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, noBatch: true }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, redactArgs: true }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, readOnlyHint: false }), false);
  assert.equal(isEligibleForTaskGrant({ ...route, inLocalTaskGrantTools: false }), false);

  // Strict context shape validation
  for (const bad of [
    null,
    undefined,
    [],
    "bad",
    { id: "apr_123456", key, seq: 0, ttlMs: 1000, extra: 1 },
    { id: "bad_id", key, seq: 0, ttlMs: 1000 },
    { id: "apr_12345", key, seq: 0, ttlMs: 1000 },
    { id: "apr_123456", key: key.toUpperCase(), seq: 0, ttlMs: 1000 },
    { id: "apr_123456", key: key.slice(0, 31), seq: 0, ttlMs: 1000 },
    { id: "apr_123456", key, seq: "0", ttlMs: 1000 },
    { id: "apr_123456", key, seq: -1, ttlMs: 1000 },
    { id: "apr_123456", key, seq: 4, ttlMs: 1000 },
    { id: "apr_123456", key, seq: 0.5, ttlMs: 1000 },
    { id: "apr_123456", key, seq: 0, ttlMs: 0 },
    { id: "apr_123456", key, seq: 0, ttlMs: -5 },
    { id: "apr_123456", key, seq: 0, ttlMs: MAX_TASK_GRANT_TTL_MS + 1 },
    { id: "apr_123456", key, seq: 0, ttlMs: "1000" },
    { id: "apr_123456", key, seq: 0, ttlMs: 1000.5 },
    Object.assign(Object.create({ id: "apr_123456" }), { key, seq: 0, ttlMs: 1000 }),
  ]) {
    assert.equal(validateTaskGrantContext(bad).ok, false, `Expected invalid context: ${JSON.stringify(bad)}`);
  }

  const mgr = new TaskGrantManager({ maxConsumedIds: 2 });
  const t0 = 10_000;
  const g1 = makeGrantCtx({ id: "apr_grant_01", key, seq: 0, ttlMs: 5000 });
  const argsJson = JSON.stringify({ q: "hooks", limit: 3 });

  // seq=1 before seq=0 fails
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0, nowMonoMs: t0 }).ok,
    false
  );

  // seq=0 initializes once
  const a0 = mgr.authorize({ ctx: g1, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0, nowMonoMs: t0 });
  assert.equal(a0.ok, true, a0.error);

  // seq=1 before seq=0 begins/completes fails
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 5, nowMonoMs: t0 + 5 }).ok,
    false,
    "seq=1 must fail before seq=0 completes"
  );

  // seq=1 while seq=0 is in flight (before release) fails — even after markSucceeded
  const h0 = mgr.beginInFlightCall(g1.id, 0, route.serverId);
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 6, nowMonoMs: t0 + 6 }).ok,
    false,
    "seq=1 must fail while seq=0 is in flight"
  );
  assert.equal(h0.markSucceeded(t0 + 7), true);
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 7, nowMonoMs: t0 + 7 }).ok,
    false,
    "seq=1 must fail until seq=0 handle is released"
  );
  h0.release();

  // Replayed / delayed seq=0 fails
  assert.equal(
    mgr.authorize({ ctx: g1, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false
  );

  // Skipping seq=0 -> seq=2 fails and must not consume seq=2
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 2, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false,
    "Skipping seq=0 -> seq=2 must fail"
  );

  // Exact verbatim JSON.stringify mismatch (key order / value / extra key / route / session / epoch / mount) fails
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson: JSON.stringify({ limit: 3, q: "hooks" }), connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false
  );
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query_2", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false
  );
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route: { ...route, mountId: "mnt_2" }, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false
  );
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s2", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false
  );
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 2, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false
  );
  // Attempting to extend ttlMs beyond initialTtlMs fails!
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 6000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false
  );

  // Valid strict sequential 1 -> 2 -> 3 with single-in-flight enforcement
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    true
  );
  // Calling seq=2 before seq=1 begins/releases fails
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 2, ttlMs: 3000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 15, nowMonoMs: t0 + 15 }).ok,
    false,
    "seq=2 must fail while seq=1 is pending"
  );
  const h1 = mgr.beginInFlightCall(g1.id, 1, route.serverId);
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 2, ttlMs: 3000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 18, nowMonoMs: t0 + 18 }).ok,
    false,
    "seq=2 must fail while seq=1 is in flight"
  );
  assert.equal(h1.markSucceeded(t0 + 19), true);
  h1.release();

  // Duplicate seq=1 fails
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 1, ttlMs: 3000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 20, nowMonoMs: t0 + 20 }).ok,
    false
  );
  // Skipping seq=1 -> seq=3 fails and does not consume seq=3
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 3, ttlMs: 3000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 25, nowMonoMs: t0 + 25 }).ok,
    false,
    "Skipping seq=1 -> seq=3 must fail"
  );
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 2, ttlMs: 3000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 30, nowMonoMs: t0 + 30 }).ok,
    true
  );
  const h2 = mgr.beginInFlightCall(g1.id, 2, route.serverId);
  assert.equal(h2.markSucceeded(t0 + 35), true);
  h2.release();

  // Queue delay exceeding remaining TTL fails without consuming seq=3
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 3, ttlMs: 100 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 50, nowMonoMs: t0 + 200 }).ok,
    false
  );
  assert.equal(
    mgr.authorize({ ctx: { ...g1, seq: 3, ttlMs: 1000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 250, nowMonoMs: t0 + 250 }).ok,
    true
  );
  const h3 = mgr.beginInFlightCall(g1.id, 3, route.serverId);
  assert.equal(h3.markSucceeded(t0 + 255), true);
  h3.release();

  // seq=0 released without markSucceeded must NOT allow seq=1
  const mgrSeq = new TaskGrantManager();
  const gNoOk = makeGrantCtx({ id: "apr_no_ok1", key, seq: 0, ttlMs: 5000 });
  assert.equal(
    mgrSeq.authorize({ ctx: gNoOk, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0, nowMonoMs: t0 }).ok,
    true
  );
  const hNoOk = mgrSeq.beginInFlightCall(gNoOk.id, 0, route.serverId);
  hNoOk.release();
  assert.equal(
    mgrSeq.authorize({ ctx: { ...gNoOk, seq: 1, ttlMs: 4000 }, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 10, nowMonoMs: t0 + 10 }).ok,
    false,
    "seq=1 must fail if seq=0 was released without succeeding"
  );

  // Monotonic expiry check in isGrantActive / markSucceeded
  const gExp = makeGrantCtx({ id: "apr_exp_01", key, seq: 0, ttlMs: 100 });
  assert.equal(
    mgrSeq.authorize({ ctx: gExp, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 100, nowMonoMs: t0 + 100 }).ok,
    true
  );
  const hExp = mgrSeq.beginInFlightCall(gExp.id, 0, route.serverId);
  assert.equal(hExp.isGrantActive(t0 + 199), true, "Grant must remain active 1ms before expiry");
  assert.equal(hExp.isGrantActive(t0 + 200), false, "Grant must be inactive at monotonic expiry boundary");
  assert.equal(hExp.isAborted(), true, "Expired active grant must abort in-flight handle");
  assert.equal(hExp.markSucceeded(t0 + 200), false, "Expired grant must reject markSucceeded");
  hExp.release();

  // Capacity exhausted (2 unexpired tombstones: g1, then g2) -> g3 rejected until expiry!
  const g2 = makeGrantCtx({ id: "apr_grant_02", key, seq: 0, ttlMs: 5000 });
  const g3 = makeGrantCtx({ id: "apr_grant_03", key, seq: 0, ttlMs: 5000 });
  assert.equal(
    mgr.authorize({ ctx: g2, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 300, nowMonoMs: t0 + 300 }).ok,
    true
  );
  // Delayed revoke of g1 must NOT revoke active g2
  assert.equal(mgr.revoke("apr_grant_01", "late_revoke").clearedActive, false);
  const fullRes = mgr.authorize({ ctx: g3, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: t0 + 310, nowMonoMs: t0 + 310 });
  assert.equal(fullRes.ok, false);
  assert.match(fullRes.error, /ledger is full/i);
  // After max TTL passes, tombstones prune and g3 succeeds
  const afterExp = t0 + MAX_TASK_GRANT_TTL_MS + 1000;
  assert.equal(
    mgr.authorize({ ctx: g3, exposedName: "doc__ro_query", route, argsJson, connSessionId: "s1", policyEpoch: 1, receivedAtMonoMs: afterExp, nowMonoMs: afterExp }).ok,
    true
  );

  // Default cap constant check
  assert.equal(MAX_CONSUMED_GRANT_IDS >= 500, true);
  console.log("[PASS] 1. TaskGrantManager unit checks (validation, seq, verbatim args, TTL, capacity)");
}

// =========================================================================
// Test 2: McpHub eligibility, key rotation, remote lock, forgery & leak guard
// =========================================================================
async function testHubPolicyAndRemoteProtection(tmpDir) {
  const mcpSrv = await startSyntheticMcpServer();
  const cfgPath = path.join(tmpDir, "tg-servers.json");
  const initialCfg = {
    servers: {
      doc_http: {
        enabled: true,
        transport: "http",
        url: mcpSrv.httpUrl,
        toolPrefix: "dh__",
        timeoutSec: 30,
        approvalPolicy: "auto",
        taskGrantTools: ["ro_query", "ro_query_2", "rw_action", "no_hint", "str_hint", "browser_evaluate", "dh__ro_not_listed"],
        approvalTools: ["ro_query_2"],
      },
      doc_sse: {
        enabled: true,
        transport: "sse",
        url: mcpSrv.sseUrl,
        toolPrefix: "ds__",
        timeoutSec: 30,
        approvalPolicy: "auto",
        taskGrantTools: ["ro_query"],
      },
      doc_bypass: {
        enabled: true,
        transport: "http",
        url: mcpSrv.httpUrl,
        toolPrefix: "db__",
        timeoutSec: 30,
        approvalPolicy: "bypass",
        taskGrantTools: ["ro_query"],
      },
      doc_always: {
        enabled: true,
        transport: "http",
        url: mcpSrv.httpUrl,
        toolPrefix: "da__",
        timeoutSec: 30,
        approvalPolicy: "always",
        taskGrantTools: ["ro_query"],
      },
      doc_default: {
        enabled: true,
        transport: "http",
        url: mcpSrv.httpUrl,
        toolPrefix: "dd__",
        timeoutSec: 30,
        approvalPolicy: "auto",
      },
      doc_stdio: {
        enabled: true,
        transport: "stdio",
        command: process.execPath,
        args: [path.join(ROOT, "test", "mock-mcp-server.mjs")],
        toolPrefix: "st__",
        timeoutSec: 30,
        approvalPolicy: "auto",
        taskGrantTools: ["echo_text"],
      },
      doc_off: {
        enabled: false,
        transport: "http",
        url: mcpSrv.httpUrl,
        toolPrefix: "do__",
        timeoutSec: 30,
        approvalPolicy: "auto",
        taskGrantTools: ["ro_query"],
      },
    },
  };
  await fs.writeFile(cfgPath, JSON.stringify(initialCfg, null, 2) + "\n", "utf-8");

  const hub = new McpHub({ configPath: cfgPath, projectRoot: tmpDir, stateDir: tmpDir });
  try {
    await hub.start();
    const policies = hub.getToolPolicies();

    // Only doc_http.ro_query and doc_sse.ro_query qualify!
    const httpKey1 = policies.dh__ro_query?.taskGrantKey;
    const sseKey1 = policies.ds__ro_query?.taskGrantKey;
    assert.match(httpKey1 || "", /^[0-9a-f]{32}$/);
    assert.match(sseKey1 || "", /^[0-9a-f]{32}$/);
    assert.notEqual(httpKey1, sseKey1);

    for (const ineligible of [
      "dh__ro_query_2", // in approvalTools => mandatoryApproval
      "dh__ro_not_listed", // prefixed name in taskGrantTools must NOT match
      "dh__rw_action", // readOnlyHint: false
      "dh__no_hint", // omitted readOnlyHint
      "dh__str_hint", // string "true" !== true
      "dh__browser_evaluate", // mandatory original name
      "dh__normal_read", // not listed
      "db__ro_query", // bypass
      "da__ro_query", // always
      "dd__ro_query", // no default allowlist
      "st__echo_text", // stdio
    ]) {
      assert.equal(Object.prototype.hasOwnProperty.call(policies[ineligible] || {}, "taskGrantKey"), false, `${ineligible} must NOT have taskGrantKey`);
    }

    // Never expose taskGrantKey in configured server summary
    const summaryStr = JSON.stringify(hub.getConfiguredServersSummary());
    assert.ok(!summaryStr.includes(httpKey1));
    assert.ok(!summaryStr.includes(sseKey1));
    assert.ok(!summaryStr.includes("taskGrantKey"));

    // Forged args fields MUST be rejected (with and without top-level taskGrantContext)
    for (const forgedKey of ["taskGrantContext", "__taskGrantContext", "taskGrantKey", "__taskGrantKey", "taskGrant", "__taskGrant"]) {
      const rForged = await hub.callTool("dh__ro_query", { q: "x", [forgedKey]: { id: "apr_fake01", key: httpKey1, seq: 0, ttlMs: 5000 } });
      assert.equal(rForged.ok, false, `Must reject forged arg key ${forgedKey}`);
      assert.match(rForged.text, new RegExp(forgedKey));
    }

    // Remote config protection on taskGrantTools server
    const beforeDisk = await fs.readFile(cfgPath, "utf-8");
    const remoteRejects = [
      ["add taskGrantTools to new server", () => hub.upsertServer("evil_tg", { enabled: true, transport: "http", url: mcpSrv.httpUrl, approvalPolicy: "auto", taskGrantTools: ["ro_query"] }, { remote: true })],
      ["modify taskGrantTools", () => hub.upsertServer("doc_http", { taskGrantTools: ["normal_read"] }, { remote: true })],
      ["clear taskGrantTools", () => hub.upsertServer("doc_http", { taskGrantTools: [] }, { remote: true })],
      ["replace url", () => hub.upsertServer("doc_http", { url: mcpSrv.sseUrl }, { remote: true })],
      ["change transport http->sse", () => hub.upsertServer("doc_http", { transport: "sse" }, { remote: true })],
      ["change toolPrefix", () => hub.upsertServer("doc_http", { toolPrefix: "dh2__" }, { remote: true })],
      ["inject setHeaders", () => hub.upsertServer("doc_http", { setHeaders: { Authorization: "Bearer bad" } }, { remote: true })],
      ["unset headers", () => hub.upsertServer("doc_http", { unsetHeaderKeys: ["Authorization"] }, { remote: true })],
      ["lower approvalPolicy auto->bypass", () => hub.upsertServer("doc_http", { approvalPolicy: "bypass" }, { remote: true })],
      ["re-enable disabled taskGrantTools server", () => hub.upsertServer("doc_off", { enabled: true }, { remote: true })],
      ["reload disabled taskGrantTools server", () => hub.reloadServer("doc_off", { remote: true })],
    ];
    for (const [label, fn] of remoteRejects) {
      const r = await fn();
      assert.equal(r.ok, false, `Expected reject: ${label}`);
      assert.equal(r.status, 403, `Expected 403 for ${label}, got ${r.status} (${r.error})`);
    }
    assert.equal(await fs.readFile(cfgPath, "utf-8"), beforeDisk, "Rejected remote mutations must not modify servers.json");

    // Normal grant flow (seq=0..3) + zero leak to external server
    mcpSrv.clearRequests();
    const g = makeGrantCtx({ id: "apr_hub_01", key: httpKey1, seq: 0, ttlMs: 30_000 });
    const hold0 = mcpSrv.holdNextRoQuery();
    const r0Promise = hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: g });
    await hold0.entered;
    assert.equal(mcpSrv.requests.filter((r) => r.name === "ro_query").length, 1);
    // Premature seq=1 while seq=0 is in flight MUST be rejected without reaching the synthetic server
    const rPre1 = await hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, seq: 1, ttlMs: 25_000 } });
    assert.equal(rPre1.ok, false, "Premature seq=1 while seq=0 is in flight must fail");
    assert.equal(mcpSrv.requests.filter((r) => r.name === "ro_query").length, 1, "Premature seq=1 must not hit synthetic server");
    hold0.release();
    const r0 = await r0Promise;
    assert.equal(r0.ok, true, r0.text);
    assert.equal(r0.text, "ok:ro_query:react");

    // Skipping seq=0 -> seq=2 MUST be rejected without reaching the synthetic server
    const rSkip2 = await hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, seq: 2, ttlMs: 25_000 } });
    assert.equal(rSkip2.ok, false, "Skipping seq=0 -> seq=2 must fail");
    assert.equal(mcpSrv.requests.filter((r) => r.name === "ro_query").length, 1, "Skipped seq=2 must not hit synthetic server");

    // Valid seq=1; premature seq=2 while seq=1 is in flight must NOT hit synthetic server
    const hold1 = mcpSrv.holdNextRoQuery();
    const r1Promise = hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, seq: 1, ttlMs: 25_000 } });
    await hold1.entered;
    assert.equal(mcpSrv.requests.filter((r) => r.name === "ro_query").length, 2);
    const rPre2 = await hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, seq: 2, ttlMs: 20_000 } });
    assert.equal(rPre2.ok, false, "Premature seq=2 while seq=1 is in flight must fail");
    assert.equal(mcpSrv.requests.filter((r) => r.name === "ro_query").length, 2, "Premature seq=2 must not hit synthetic server");
    hold1.release();
    const r1 = await r1Promise;
    assert.equal(r1.ok, true, r1.text);

    // Remaining contiguous sequence 2 -> 3 succeeds
    const r2 = await hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, seq: 2, ttlMs: 20_000 } });
    assert.equal(r2.ok, true, r2.text);
    const r3 = await hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, seq: 3, ttlMs: 15_000 } });
    assert.equal(r3.ok, true, r3.text);
    assert.equal(mcpSrv.requests.filter((r) => r.name === "ro_query").length, 4);
    assertNoLeak(mcpSrv, [httpKey1, "apr_hub_01", "taskGrantContext", "taskGrantKey", "approval_id"]);

    // Hot reload rotates taskGrantKey and revokes active grant
    const rel = await hub.reloadServer("doc_http", { remote: true });
    assert.equal(rel.ok, true);
    const httpKey2 = hub.getToolPolicies().dh__ro_query?.taskGrantKey;
    assert.match(httpKey2 || "", /^[0-9a-f]{32}$/);
    assert.notEqual(httpKey2, httpKey1, "Reload must mint a fresh random taskGrantKey");
    const afterReloadOld = await hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, seq: 2, ttlMs: 20_000 } });
    assert.equal(afterReloadOld.ok, false);
    const afterReloadNewKey = await hub.callTool("dh__ro_query", { q: "react", approval_id: "apr_hub_01" }, { taskGrantContext: { ...g, key: httpKey2, seq: 2, ttlMs: 20_000 } });
    assert.equal(afterReloadNewKey.ok, false, "Reloaded server must not continue old grant even with new key");

    // In-flight seq=0 timeout revokes grant so seq=1 fails!
    const gTo = makeGrantCtx({ id: "apr_hub_to", key: httpKey2, seq: 0, ttlMs: 60 });
    mcpSrv.setNextDelayMs(250);
    const rTo = await hub.callTool("dh__ro_query", { q: "slow" }, { taskGrantContext: gTo });
    assert.equal(rTo.ok, false);
    const rAfterTo = await hub.callTool("dh__ro_query", { q: "slow" }, { taskGrantContext: { ...gTo, seq: 1, ttlMs: 50 } });
    assert.equal(rAfterTo.ok, false, "Timed-out seq=0 must revoke grant");

    // Late response resolving after monotonic expiry must NOT return ok:true or unlock seq=1
    const docSrv = hub.servers.get("doc_http");
    const origRequest = docSrv.request.bind(docSrv);
    const gLate = makeGrantCtx({ id: "apr_hub_late", key: httpKey2, seq: 0, ttlMs: 40 });
    docSrv.request = async (...reqArgs) => {
      await new Promise((r) => setTimeout(r, 80));
      return { content: [{ type: "text", text: "late-ok" }] };
    };
    let rLate;
    try {
      rLate = await hub.callTool("dh__ro_query", { q: "late" }, { taskGrantContext: gLate });
    } finally {
      docSrv.request = origRequest;
    }
    assert.equal(rLate.ok, false, "Late seq=0 response after monotonic expiry must not return ok:true");
    assert.equal(
      (await hub.callTool("dh__ro_query", { q: "late" }, { taskGrantContext: { ...gLate, seq: 1, ttlMs: 30 } })).ok,
      false,
      "Expired late seq=0 must not allow seq=1"
    );

    // SSE eligible tool grant works & explicit domain policy change revokes active grant
    const gSse = makeGrantCtx({ id: "apr_sse_01", key: sseKey1, seq: 0, ttlMs: 30_000 });
    assert.equal((await hub.callTool("ds__ro_query", { q: "sse" }, { taskGrantContext: gSse })).ok, true);
    await hub.applyDomainPolicy({ blockedDomains: ["localhost", "127.0.0.1", "evil.example"], allowedDomains: ["127.0.0.1"], strictAllowlist: false });
    const afterDom = await hub.callTool("ds__ro_query", { q: "sse" }, { taskGrantContext: { ...gSse, seq: 1, ttlMs: 25_000 } });
    assert.equal(afterDom.ok, false, "Domain policy change must revoke active grant");

    // Explicit remote disable (enabled: false) works and revokes grant
    const curKey = hub.getToolPolicies().dh__ro_query?.taskGrantKey;
    const gDis = makeGrantCtx({ id: "apr_dis_01", key: curKey, seq: 0, ttlMs: 30_000 });
    assert.equal((await hub.callTool("dh__ro_query", { q: "pre" }, { taskGrantContext: gDis })).ok, true);
    assert.equal((await hub.upsertServer("doc_http", { enabled: false }, { remote: true })).ok, true);
    assert.equal(hub.hasTool("dh__ro_query"), false);
  } finally {
    await hub.stop();
    await mcpSrv.close();
  }

  console.log("[PASS] 2. McpHub eligibility, key rotation, remote lock, forgery & leak guard");
}

// =========================================================================
// Test 3: Full runClient lifecycle (revoke, selective abort, delayed seq=0,
//         queued revoke, stop, readonly, duplicate sync, reconnect)
// =========================================================================
async function testRunClientTaskGrantLifecycle(tmpDir) {
  const mcpSrv = await startSyntheticMcpServer();
  const wsDir = path.join(tmpDir, "tg-ws");
  const cfgPath = path.join(tmpDir, "tg-cfg.json");
  const srvPath = path.join(tmpDir, "tg-cli-servers.json");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.writeFile(path.join(wsDir, "a.txt"), "hello", "utf-8");
  await fs.writeFile(
    srvPath,
    JSON.stringify({
      servers: {
        doc: {
          enabled: true,
          transport: "http",
          url: mcpSrv.httpUrl,
          toolPrefix: "doc__",
          timeoutSec: 30,
          approvalPolicy: "auto",
          taskGrantTools: ["ro_query"],
        },
      },
    }),
    "utf-8"
  );

  const gw = await startMockGateway();
  let handle = null;
  try {
    handle = await runClient({
      url: gw.baseUrl,
      token: "tok_tg_synth",
      config: cfgPath,
      workspace: wsDir,
      servers: srvPath,
      maxStartupRetries: 1,
    });
    const p1 = await gw.waitForClientHello(0);
    const hello1 = p1.messages.find((m) => m.type === "hello");
    const key1 = hello1?.externalPolicies?.doc__ro_query?.taskGrantKey;
    assert.match(key1 || "", /^[0-9a-f]{32}$/);
    assert.equal(Object.prototype.hasOwnProperty.call(hello1?.externalPolicies?.doc__normal_read || {}, "taskGrantKey"), false);

    p1.sendJson({
      type: "sync_config",
      connId: "c1",
      workspacesVersion: 1,
      mode: "auto",
      workspaces: [{ path: wsDir, enabled: true, readOnly: false }],
    });
    await new Promise((r) => setTimeout(r, 80));

    // Built-in tool must reject top-level taskGrantContext
    const builtinBad = await p1.rpc({
      type: "tool_call",
      name: "read_file",
      args: { path: "a.txt" },
      taskGrantContext: makeGrantCtx({ id: "apr_builtin01", key: key1, seq: 0, ttlMs: 10_000 }),
    });
    assert.equal(builtinBad.ok, false);

    // 3a) Valid seq=0 -> duplicate identical sync_config keeps grant alive -> seq=1 succeeds
    const g1 = makeGrantCtx({ id: "apr_ws_001", key: key1, seq: 0, ttlMs: 30_000 });
    const r1Init = await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "v1" }, taskGrantContext: g1 });
    assert.equal(r1Init.ok, true, r1Init.text);
    p1.sendJson({
      type: "sync_config",
      connId: "c1",
      workspacesVersion: 1,
      mode: "auto",
      workspaces: [{ path: wsDir, enabled: true, readOnly: false }],
    });
    await new Promise((r) => setTimeout(r, 60));
    const r1Next = await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "v1" }, taskGrantContext: { ...g1, seq: 1, ttlMs: 25_000 } });
    assert.equal(r1Next.ok, true, r1Next.text);

    // 3b) Pre-revoked grant ID rejects delayed seq=0!
    p1.sendJson({ type: "task_grant_revoke", id: "apr_ws_delayed0" });
    await new Promise((r) => setTimeout(r, 40));
    const delayedRes = await p1.rpc({
      type: "tool_call",
      name: "doc__ro_query",
      args: { q: "late" },
      taskGrantContext: makeGrantCtx({ id: "apr_ws_delayed0", key: key1, seq: 0, ttlMs: 30_000 }),
    });
    assert.equal(delayedRes.ok, false, "Delayed seq=0 after task_grant_revoke must be rejected");

    // 3c) Selective abort on in-flight task_grant_revoke: unrelated normal_read MUST succeed!
    const hold = mcpSrv.holdNextRoQuery();
    const gAbort = makeGrantCtx({ id: "apr_ws_abort", key: key1, seq: 0, ttlMs: 30_000 });
    const inflightGrant = p1.startRpc({ type: "tool_call", name: "doc__ro_query", args: { q: "hold" }, taskGrantContext: gAbort }, 1500);
    inflightGrant.promise.catch(() => {});
    await hold.entered;
    const unrelatedRes = await p1.rpc({ type: "tool_call", name: "doc__normal_read", args: { q: "keep" } });
    assert.equal(unrelatedRes.ok, true, unrelatedRes.text);
    p1.sendJson({ type: "task_grant_revoke", id: "apr_ws_abort" });
    await new Promise((r) => setTimeout(r, 60));
    hold.release();
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(p1.messages.some((m) => m.type === "tool_result" && m.id === inflightGrant.id && m.ok === true), false, "Revoked in-flight grant call must not emit ok:true");
    // Unrelated call still ok afterwards; revoked grant cannot proceed
    assert.equal((await p1.rpc({ type: "tool_call", name: "doc__normal_read", args: { q: "still" } })).ok, true);
    const postRevoke = await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "hold" }, taskGrantContext: { ...gAbort, seq: 1, ttlMs: 25_000 } });
    assert.equal(postRevoke.ok, false);

    // 3d) tool_cancel on in-flight seq=0 revokes grant so seq=1 fails
    const holdCancel = mcpSrv.holdNextRoQuery();
    const gCan = makeGrantCtx({ id: "apr_ws_can0", key: key1, seq: 0, ttlMs: 30_000 });
    const canRpc = p1.startRpc({ type: "tool_call", name: "doc__ro_query", args: { q: "cancelme" }, taskGrantContext: gCan }, 1500);
    canRpc.promise.catch(() => {});
    await holdCancel.entered;
    p1.sendJson({ type: "tool_cancel", id: canRpc.id });
    await new Promise((r) => setTimeout(r, 60));
    holdCancel.release();
    await new Promise((r) => setTimeout(r, 60));
    assert.equal((await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "cancelme" }, taskGrantContext: { ...gCan, seq: 1, ttlMs: 25_000 } })).ok, false);

    // 3e) readonly switch revokes grant
    const gRo = makeGrantCtx({ id: "apr_ws_ro1", key: key1, seq: 0, ttlMs: 30_000 });
    const rRo0 = await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "ro" }, taskGrantContext: gRo });
    assert.equal(rRo0.ok, true, rRo0.text);
    p1.sendJson({ type: "sync_config", connId: "c1", workspacesVersion: 2, mode: "readonly", workspaces: [{ path: wsDir, enabled: true, readOnly: false }] });
    await new Promise((r) => setTimeout(r, 60));
    assert.equal((await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "ro" }, taskGrantContext: { ...gRo, seq: 1, ttlMs: 25_000 } })).ok, false);

    // 3f) automation_stop revokes grant and blocks new grant calls
    p1.sendJson({ type: "sync_config", connId: "c1", workspacesVersion: 3, mode: "auto", workspaces: [{ path: wsDir, enabled: true, readOnly: false }] });
    await new Promise((r) => setTimeout(r, 60));
    const gStop = makeGrantCtx({ id: "apr_ws_stop", key: key1, seq: 0, ttlMs: 30_000 });
    assert.equal((await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "st" }, taskGrantContext: gStop })).ok, true);
    p1.sendJson({ type: "automation_stop", connId: "c1", epoch: 1, reason: "test" });
    await new Promise((r) => setTimeout(r, 60));
    const afterStop = await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "st" }, taskGrantContext: { ...gStop, seq: 1, ttlMs: 25_000 } });
    assert.equal(afterStop.ok, false);
    // Resume into readonly then switch back to auto -> old grant still dead
    p1.sendJson({ type: "sync_config", connId: "c1", workspacesVersion: 4, mode: "auto", workspaces: [{ path: wsDir, enabled: true, readOnly: false }], automationStop: { active: false, epoch: 2 } });
    await new Promise((r) => setTimeout(r, 60));
    p1.sendJson({ type: "sync_config", connId: "c1", workspacesVersion: 5, mode: "auto", workspaces: [{ path: wsDir, enabled: true, readOnly: false }] });
    await new Promise((r) => setTimeout(r, 60));
    assert.equal((await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "st" }, taskGrantContext: { ...gStop, seq: 1, ttlMs: 25_000 } })).ok, false);

    // 3g) Disconnect & reconnect revokes active grant and rejects seq=1 on new socket
    const gDisc = makeGrantCtx({ id: "apr_ws_disc", key: key1, seq: 0, ttlMs: 30_000 });
    assert.equal((await p1.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "dc" }, taskGrantContext: gDisc })).ok, true);
    p1.socket.destroy();
    const p2 = await gw.waitForClientHello(1);
    p2.sendJson({ type: "sync_config", connId: "c2", workspacesVersion: 1, mode: "auto", workspaces: [{ path: wsDir, enabled: true, readOnly: false }] });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal((await p2.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "dc" }, taskGrantContext: { ...gDisc, seq: 1, ttlMs: 25_000 } })).ok, false);

    // 3h) Queued call behind initial sync_config: revoked queued grant never fires while unrelated queued call completes
    p2.socket.destroy();
    const p3 = await gw.waitForClientHello(2);
    mcpSrv.clearRequests();
    const gQueued = makeGrantCtx({ id: "apr_ws_queued", key: key1, seq: 0, ttlMs: 30_000 });
    const queuedGrant = p3.startRpc({ type: "tool_call", name: "doc__ro_query", args: { q: "qrev" }, taskGrantContext: gQueued }, 2000);
    queuedGrant.promise.catch(() => {});
    const queuedNormal = p3.startRpc({ type: "tool_call", name: "doc__normal_read", args: { q: "qok" } }, 2000);
    await new Promise((r) => setTimeout(r, 40));
    p3.sendJson({ type: "task_grant_revoke", id: "apr_ws_queued" });
    await new Promise((r) => setTimeout(r, 40));
    p3.sendJson({ type: "sync_config", connId: "c3", workspacesVersion: 1, mode: "auto", workspaces: [{ path: wsDir, enabled: true, readOnly: false }] });
    const normalQueuedRes = await queuedNormal.promise;
    assert.equal(normalQueuedRes.ok, true, normalQueuedRes.text);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(mcpSrv.requests.some((r) => r.name === "ro_query" && r.args?.q === "qrev"), false, "Revoked queued grant must never hit external MCP");
    assert.equal(p3.messages.some((m) => m.type === "tool_result" && m.id === queuedGrant.id && m.ok === true), false);

    // 3i) Ordinary non-granted call (old Worker compatibility) still works & handle.stop() aborts in-flight grant call
    assert.equal((await p3.rpc({ type: "tool_call", name: "doc__ro_query", args: { q: "plain" } })).ok, true);
    const holdStop = mcpSrv.holdNextRoQuery();
    const gHStop = makeGrantCtx({ id: "apr_ws_hstop", key: key1, seq: 0, ttlMs: 30_000 });
    const hStopRpc = p3.startRpc({ type: "tool_call", name: "doc__ro_query", args: { q: "onstop" }, taskGrantContext: gHStop }, 1500);
    hStopRpc.promise.catch(() => {});
    await holdStop.entered;
    assertNoLeak(mcpSrv, [key1, "apr_ws_001", "apr_ws_abort", "apr_ws_disc", "apr_ws_queued", "apr_ws_hstop", "taskGrantContext", "taskGrantKey"]);
    await handle.stop();
    handle = null;
    holdStop.release();
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(p3.messages.some((m) => m.type === "tool_result" && m.id === hStopRpc.id && m.ok === true), false, "Stopped client must not emit ok:true for in-flight grant call");
  } finally {
    if (handle) await handle.stop();
    await gw.close();
    await mcpSrv.close();
  }

  console.log("[PASS] 3. runClient task-grant lifecycle (revoke, selective abort, cancel, readonly, stop, reconnect)");
}

async function main() {
  const tmpDir = await createTempDir("run");
  try {
    await testTaskGrantManagerUnit();
    await testHubPolicyAndRemoteProtection(tmpDir);
    await testRunClientTaskGrantLifecycle(tmpDir);
    console.log("\nALL TASK GRANT CLIENT TESTS PASSED!");
  } finally {
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("\nTASK GRANT CLIENT TEST FAILED:", err);
  stopToolsSubsystem();
  process.exit(1);
});
