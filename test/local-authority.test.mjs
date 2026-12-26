// S1 Local Authority & Execution Boundary verification suite (synthetic data only).
// Runs directly via: node test/local-authority.test.mjs

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import vm from "node:vm";
import { isMutatingFileToolCall, normalizeCheckpointAction, requiresMandatoryApproval } from "../shared/operation-policy.mjs";
import { captureCheckpoint, restoreCheckpoint, restoreCheckpointsBatch } from "../client/checkpoints.mjs";
import { discoverInitialContext } from "../client/context-discovery.mjs";
import {
  runCodeDiagnostics,
  setDiagnosticsRunnerForTest,
} from "../client/diagnostics.mjs";
import { queryNativeFileIndex } from "../client/fast-search.mjs";
import { executeWriteFile, recoverPendingTransactions } from "../client/file-tx.mjs";
import { runClient, parseCliArgs } from "../client/index.mjs";
import {
  MAX_CONSUMED_APPROVAL_IDS,
  narrowWorkspacesToLocalCeiling,
  parseStrictLocalBoolean,
  recordConsumedApprovalId,
  resolveLocalAuthorityOptions,
  validateLocalWorkspaceEntries,
  verifyApprovalContextEnvelope,
} from "../client/local-authority.mjs";
import { EgoBrowserServer } from "../client/ego-browser.mjs";
import { McpHub } from "../client/mcp-hub.mjs";
import { recognizeImageBuffer, setOcrRunnerForTest } from "../client/ocr.mjs";
import { invalidateRealRootsCache, resolveRealCanonical, resolveSafePath } from "../client/sandbox.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "authority-client");

async function createTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, `${prefix}-`));
}

async function tryCreateDirLink(targetDir, linkPath) {
  try {
    await fs.symlink(targetDir, linkPath, process.platform === "win32" ? "junction" : "dir");
    return true;
  } catch {
    return false;
  }
}

function makeApprovalEnvelope({
  approvalId = `apr_${crypto.randomBytes(6).toString("hex")}`,
  toolName,
  serverId,
  engine,
  offsetMs = 0,
  ttlMs = 60_000,
  issuedTtlMs = ttlMs,
  extra = {},
}) {
  const workerNow = Date.now() + offsetMs;
  return {
    approvalId,
    toolName,
    serverId,
    engine,
    requestedAt: workerNow - 50,
    approvedAt: workerNow,
    workerNow,
    expiresAt: workerNow + ttlMs,
    issuedTtlMs,
    ...extra,
  };
}

// Minimal RFC6455 loopback mock gateway for runClient tests (zero external deps, ephemeral port 0).
async function startMockGateway({ wsPayloadOnConnect = null } = {}) {
  const clients = [];
  let lastConfig = null;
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
        len = buf.readUInt16BE(offset + 2);
        hdr = 4;
      } else if (len === 127) {
        if (offset + 10 > buf.length) break;
        len = Number(buf.readBigUInt64BE(offset + 2));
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
      if (opcode === 0x01) {
        onText(data.toString("utf-8"));
      }
    }
    return buf.subarray(offset);
  }

  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/client/register") {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const addr = server.address();
        const port = addr.port;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            deviceId: "dev_synth_s1",
            deviceSecret: "sec_synth_s1",
            name: "synth-pc",
            mcpUrl: `http://127.0.0.1:${port}/mcp`,
            wsUrl: `ws://127.0.0.1:${port}/ws`,
            gatewayToken: "gw_synth_token_1",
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
        socket.write(encodeTextFrame(JSON.stringify(obj)));
      },
      rpc(msg, timeoutMs = 8000) {
        const id = `rpc_${seq++}`;
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            pendingRpcs.delete(id);
            reject(new Error(`RPC timeout for ${msg.type} ${msg.name || msg.serverId || ""}`));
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
      rx = decodeFrames(rx, (text) => {
        if (text === "ping") {
          socket.write(encodeTextFrame("pong"));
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
          if (typeof wsPayloadOnConnect === "function") {
            const p = wsPayloadOnConnect(msg, entry);
            if (p) {
              lastConfig = p;
              entry.sendJson(p);
            }
          }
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
  const port = server.address().port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    clients,
    getLastConfig: () => lastConfig,
    async waitForClientHello(timeoutMs = 5000) {
      const t0 = Date.now();
      while (Date.now() - t0 < timeoutMs) {
        const c = clients.find((x) => x.messages.some((m) => m.type === "hello"));
        if (c) return c;
        await new Promise((r) => setTimeout(r, 25));
      }
      throw new Error("Timed out waiting for client hello");
    },
    async close() {
      for (const p of pendingRpcs.values()) {
        clearTimeout(p.timer);
        p.reject(new Error("Mock gateway closed"));
      }
      pendingRpcs.clear();
      for (const c of clients) c.socket.destroy();
      await new Promise((r) => server.close(r));
    },
  };
}

// =========================================================================
// Test 1: Shared policy classification, readonly parity & queued tightening
// =========================================================================
async function testSharedPolicyAndReadonlyTightening(tmpDir) {
  assert.equal(isMutatingFileToolCall("write_file", {}), true);
  assert.equal(isMutatingFileToolCall("edit_file", {}), true);
  assert.equal(isMutatingFileToolCall("edit_files_batch", {}), true);
  assert.equal(isMutatingFileToolCall("delete_file", {}), true);
  assert.equal(isMutatingFileToolCall("checkpoints", { action: "restore" }), true);
  assert.equal(isMutatingFileToolCall("checkpoints", { action: "restore_batch" }), true);
  assert.equal(isMutatingFileToolCall("checkpoints", { action: " RESTORE_BATCH " }), true);
  assert.equal(isMutatingFileToolCall("checkpoints", { action: "list" }), false);
  assert.equal(isMutatingFileToolCall("checkpoints", { action: "unknown_action" }), false);
  assert.equal(isMutatingFileToolCall("checkpoints", { action: "" }), false);
  assert.equal(isMutatingFileToolCall("checkpoints", null), false);
  assert.equal(isMutatingFileToolCall("read_file", { path: "a.txt" }), false);
  assert.equal(normalizeCheckpointAction({ action: " Restore_Batch " }), "restore_batch");
  assert.equal(normalizeCheckpointAction(["restore"]), "");

  assert.equal(requiresMandatoryApproval({ engine: "ego" }), true);
  assert.equal(requiresMandatoryApproval({ approvalPolicy: "always" }), true);
  assert.equal(requiresMandatoryApproval({ mandatoryApproval: true }), true);
  assert.equal(requiresMandatoryApproval({ originalName: "browser_evaluate", engine: "playwright", approvalPolicy: "bypass" }), true);
  assert.equal(requiresMandatoryApproval({ originalName: "BROWSER_RUN_CODE_UNSAFE", engine: "external", approvalPolicy: "bypass" }), true);
  assert.equal(
    requiresMandatoryApproval({ engine: "playwright", originalName: "browser_click", approvalPolicy: "auto", mandatoryApproval: false }),
    false
  );
  assert.equal(
    requiresMandatoryApproval({ engine: "external", originalName: "echo_text", approvalPolicy: "bypass", mandatoryApproval: false }),
    false
  );

  const ws = path.join(tmpDir, "ro-ws");
  const chkDir = path.join(tmpDir, "ro-chk");
  await fs.mkdir(ws, { recursive: true });
  const fileA = path.join(ws, "a.txt");
  const fileB = path.join(ws, "b.txt");
  await fs.writeFile(fileA, "modified-a", "utf-8");
  await fs.writeFile(fileB, "modified-b", "utf-8");

  const chkA = await captureCheckpoint({
    checkpointsDir: chkDir,
    tool: "edit_file",
    filePath: fileA,
    existed: true,
    kind: "file",
    contentBuffer: Buffer.from("orig-a", "utf-8"),
  });
  const chkB = await captureCheckpoint({
    checkpointsDir: chkDir,
    tool: "edit_file",
    filePath: fileB,
    existed: true,
    kind: "file",
    contentBuffer: Buffer.from("orig-b", "utf-8"),
  });

  const roState = {
    mode: "readonly",
    workspaces: [{ path: ws, enabled: true, readOnly: false }],
    checkpointsDir: chkDir,
  };

  for (const [toolName, args] of [
    ["write_file", { path: "a.txt", content: "hack" }],
    ["edit_file", { path: "a.txt", target: "modified-a", replacement: "hack" }],
    ["edit_files_batch", { files: [{ path: "a.txt", target: "modified-a", replacement: "hack" }] }],
    ["delete_file", { path: "a.txt" }],
    ["checkpoints", { action: "restore", checkpoint_id: chkA }],
    ["checkpoints", { action: "restore_batch", checkpoint_ids: [chkA, chkB] }],
    ["checkpoints", { action: "RESTORE_BATCH", checkpoint_ids: [chkA, chkB] }],
  ]) {
    const r = await executeTool(toolName, args, roState);
    assert.equal(r.ok, false, `readonly must reject ${toolName} ${JSON.stringify(args)}`);
    assert.match(r.text, /READ-ONLY LOCKED/);
  }
  assert.equal(await fs.readFile(fileA, "utf-8"), "modified-a");
  assert.equal(await fs.readFile(fileB, "utf-8"), "modified-b");

  // Unknown checkpoint action throws and never mutates files
  await assert.rejects(
    executeTool("checkpoints", { action: "restore_magic", checkpoint_ids: [chkA] }, { ...roState, mode: "auto" }),
    /action must be/
  );
  assert.equal(await fs.readFile(fileA, "utf-8"), "modified-a");

  // Query operations still work in readonly mode
  const listRes = await executeTool("checkpoints", { action: "list" }, roState);
  assert.equal(listRes.ok, true);
  assert.ok(listRes.text.includes(chkA));
  const readRes = await executeTool("read_file", { path: "a.txt" }, roState);
  assert.equal(readRes.ok, true);
  assert.equal(readRes.text, "modified-a");

  // Queued tightening before apply: flip mode to readonly between first and second live-state check
  let callsSingle = 0;
  await assert.rejects(
    restoreCheckpoint({
      checkpointsDir: chkDir,
      checkpointId: chkA,
      workspaces: [{ path: ws, enabled: true, readOnly: false }],
      getLiveState: () => {
        callsSingle++;
        return { mode: callsSingle >= 2 ? "readonly" : "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }] };
      },
    }),
    /READ-ONLY LOCKED/
  );
  assert.equal(await fs.readFile(fileA, "utf-8"), "modified-a");

  let callsBatch = 0;
  await assert.rejects(
    restoreCheckpointsBatch({
      checkpointsDir: chkDir,
      checkpointIds: [chkA, chkB],
      workspaces: [{ path: ws, enabled: true, readOnly: false }],
      getLiveState: () => {
        callsBatch++;
        return { mode: callsBatch >= 2 ? "readonly" : "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }] };
      },
    }),
    /READ-ONLY LOCKED/
  );
  assert.equal(await fs.readFile(fileA, "utf-8"), "modified-a");
  assert.equal(await fs.readFile(fileB, "utf-8"), "modified-b");

  // Write queued tightening before rename
  let writeCalls = 0;
  await assert.rejects(
    executeWriteFile(
      { path: "a.txt", content: "queued-overwrite" },
      {
        mode: "auto",
        workspaces: [{ path: ws, enabled: true, readOnly: false }],
        checkpointsDir: chkDir,
        getLiveState: () => {
          writeCalls++;
          return { mode: writeCalls >= 3 ? "readonly" : "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }] };
        },
      }
    ),
    /READ-ONLY LOCKED/
  );
  assert.equal(await fs.readFile(fileA, "utf-8"), "modified-a");

  // Positive control: writable auto mode batch restore and single restore work properly
  const autoState = { mode: "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }], checkpointsDir: chkDir };
  const restoreBatchOk = await executeTool("checkpoints", { action: "restore_batch", checkpoint_ids: [chkA, chkB] }, autoState);
  assert.equal(restoreBatchOk.ok, true, restoreBatchOk.text);
  assert.equal(await fs.readFile(fileA, "utf-8"), "orig-a");
  assert.equal(await fs.readFile(fileB, "utf-8"), "orig-b");

  await fs.writeFile(fileA, "changed-again", "utf-8");
  const restoreOneOk = await executeTool("checkpoints", { action: "restore", checkpoint_id: chkA }, autoState);
  assert.equal(restoreOneOk.ok, true, restoreOneOk.text);
  assert.equal(await fs.readFile(fileA, "utf-8"), "orig-a");

  console.log("[PASS] 1. shared policy classification, readonly parity & queued tightening");
}

// =========================================================================
// Test 2: Local workspace ceiling, alias/symlink escape & empty list
// =========================================================================
async function testLocalWorkspaceCeilingAndNarrowing(tmpDir) {
  invalidateRealRootsCache();
  const rootA = path.join(tmpDir, "rootA");
  const subA = path.join(rootA, "sub");
  const docsA = path.join(rootA, "docs");
  const vendorA = path.join(rootA, "vendor");
  const rootB = path.join(tmpDir, "rootB");
  const outside = path.join(tmpDir, "outside");
  const chkDir = path.join(tmpDir, "ws-chk");
  for (const d of [rootA, subA, docsA, vendorA, rootB, outside]) {
    await fs.mkdir(d, { recursive: true });
  }
  await fs.writeFile(path.join(rootA, "AGENTS.md"), "# Secret Project Rule\n", "utf-8");
  await fs.writeFile(path.join(subA, "ok.txt"), "sub-ok", "utf-8");
  await fs.writeFile(path.join(docsA, "guide.md"), "doc-ok", "utf-8");
  await fs.writeFile(path.join(vendorA, "lib.js"), "export const v = 1;\n", "utf-8");
  await fs.writeFile(path.join(rootB, "ro.txt"), "ro-b", "utf-8");
  await fs.writeFile(path.join(outside, "secret.txt"), "OUTSIDE", "utf-8");

  const linkOut = path.join(rootA, "link-out");
  const linkAlias = path.join(rootA, "link-alias");
  const linkedOutOk = await tryCreateDirLink(outside, linkOut);
  const linkedAliasOk = await tryCreateDirLink(subA, linkAlias);

  const localValidated = await validateLocalWorkspaceEntries(
    [
      { path: rootA, enabled: true, readOnly: false, allowedWriteGlobs: ["sub/**", "docs/**"], forbiddenPaths: ["sub/locked.txt"] },
      { path: vendorA, enabled: true, readOnly: true, allowedWriteGlobs: [], forbiddenPaths: [] },
      { path: rootB, enabled: true, readOnly: true, allowedWriteGlobs: [], forbiddenPaths: [] },
      { path: "", enabled: true },
      { path: "relative/path", enabled: true },
      { path: rootA, enabled: "false" },
      { path: rootA, readOnly: "no" },
      { path: rootA, allowedWriteGlobs: "sub/**" },
      { path: rootA, forbiddenPaths: [123] },
      null,
    ],
    resolveRealCanonical
  );
  assert.equal(localValidated.entries.length, 3);
  assert.equal(localValidated.rejected.length, 7);

  // Empty remote list MUST preserve zero permissions
  const emptyRes = await narrowWorkspacesToLocalCeiling([], localValidated.entries, resolveRealCanonical);
  assert.equal(emptyRes.valid, true);
  assert.deepEqual(emptyRes.entries, []);

  // Context discovery with empty workspaces returns nothing even with ceiling
  const emptyCtx = await discoverInitialContext([], { ceilingWorkspaces: localValidated.entries, includeGlobal: false });
  assert.equal(emptyCtx.instructions, "");

  // Reject invalid / empty / traversal / outside / device / alias / symlink-escape remote entries
  const attackEntries = [
    null,
    "",
    { path: "" },
    { path: "   " },
    { path: "sub" },
    { path: path.join(rootA, "..", "outside") },
    { path: outside },
    { path: tmpDir }, // parent of rootA
    ...(process.platform === "win32"
      ? [
          { path: `\\\\?\\${rootA}` },
          { path: `${rootA}\\sub ` },
          { path: `${rootA}:ads` },
        ]
      : []),
    ...(linkedOutOk ? [{ path: linkOut }] : []),
    ...(linkedAliasOk ? [{ path: linkAlias }] : []),
  ];
  const attackRes = await narrowWorkspacesToLocalCeiling(attackEntries, localValidated.entries, resolveRealCanonical);
  assert.equal(attackRes.valid, true);
  assert.equal(attackRes.entries.length, 0, "All invalid/outside/alias/symlink-escape entries must be rejected");
  assert.equal(attackRes.rejected.length, attackEntries.length);

  // Attempt to relax local readOnly and strip forbiddenPaths/allowedWriteGlobs
  const relaxAttempt = await narrowWorkspacesToLocalCeiling(
    [
      { path: rootA, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] },
      { path: rootB, enabled: true, readOnly: false, allowedWriteGlobs: ["**"], forbiddenPaths: [] },
    ],
    localValidated.entries,
    resolveRealCanonical
  );
  assert.equal(relaxAttempt.valid, true);
  assert.ok(relaxAttempt.clampedCount > 0);
  const effB = relaxAttempt.entries.find((e) => path.resolve(e.path).toLowerCase() === path.resolve(rootB).toLowerCase());
  assert.equal(effB?.readOnly, true, "Remote must not relax local readOnly on rootB");
  const effVendor = relaxAttempt.entries.find((e) => path.resolve(e.path).toLowerCase() === path.resolve(vendorA).toLowerCase());
  assert.equal(effVendor?.readOnly, true, "Nested local readOnly vendor root must remain readOnly");
  const effA = relaxAttempt.entries.find((e) => path.resolve(e.path).toLowerCase() === path.resolve(rootA).toLowerCase());
  assert.deepEqual(effA?.forbiddenPaths, ["sub/locked.txt"]);
  assert.deepEqual(effA?.allowedWriteGlobs, ["sub/**", "docs/**"]);

  // Verify execution boundary enforces ceiling independently (even if remote state tried to widen or drop globs)
  const tamperedRemoteState = {
    mode: "auto",
    workspaces: [{ path: rootA, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }, { path: outside, enabled: true, readOnly: false }],
    localWorkspaces: localValidated.entries,
    checkpointsDir: chkDir,
  };
  await assert.rejects(executeTool("read_file", { path: path.join(outside, "secret.txt") }, tamperedRemoteState), /上限|拒绝访问/);
  await assert.rejects(executeTool("write_file", { path: path.join(rootA, "root-level.txt"), content: "x" }, tamperedRemoteState), /allowedWriteGlobs|上限/);
  await assert.rejects(executeTool("write_file", { path: path.join(subA, "locked.txt"), content: "x" }, tamperedRemoteState), /forbiddenPaths|上限/);
  await assert.rejects(executeTool("write_file", { path: path.join(vendorA, "lib.js"), content: "x" }, tamperedRemoteState), /只读模式|上限/);
  const okWrite = await executeTool("write_file", { path: path.join(subA, "allowed.txt"), content: "ok-data" }, tamperedRemoteState);
  assert.equal(okWrite.ok, true, okWrite.text);

  // Subtle regression: non-readOnly nested local entry must NOT shadow remote parent's allowedWriteGlobs
  const parentR = path.join(tmpDir, "shadow-parent");
  const childR = path.join(parentR, "child");
  await fs.mkdir(childR, { recursive: true });
  await fs.mkdir(path.join(parentR, "docs"), { recursive: true });
  const localShadowCeil = await validateLocalWorkspaceEntries(
    [
      { path: parentR, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] },
      { path: childR, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: ["nope.txt"] },
    ],
    resolveRealCanonical
  );
  const remoteNarrowed = await narrowWorkspacesToLocalCeiling(
    [{ path: parentR, enabled: true, readOnly: false, allowedWriteGlobs: ["docs/**"], forbiddenPaths: [] }],
    localShadowCeil.entries,
    resolveRealCanonical
  );
  assert.equal(remoteNarrowed.entries.length, 1, "Non-readOnly nested local entry must not be injected to shadow remote allow-globs");
  const shadowState = {
    mode: "auto",
    workspaces: remoteNarrowed.entries,
    localWorkspaces: localShadowCeil.entries,
    checkpointsDir: chkDir,
  };
  await assert.rejects(executeTool("write_file", { path: path.join(childR, "evil.js"), content: "x" }, shadowState), /allowedWriteGlobs/);
  assert.equal((await executeTool("write_file", { path: path.join(parentR, "docs", "ok.md"), content: "ok" }, shadowState)).ok, true);

  // Recovery respects ceilingWorkspaces & empty workspace list
  const txDir = path.join(chkDir, "transactions");
  await fs.mkdir(txDir, { recursive: true });
  const txFile = path.join(txDir, "tx_test_empty.json");
  await fs.writeFile(
    txFile,
    JSON.stringify({
      txId: "tx_test_empty",
      status: "committing",
      files: [{ filePath: path.join(rootA, "sub", "allowed.txt"), checkpointId: "", prevSha256: "aaa", nextSha256: "bbb" }],
    }),
    "utf-8"
  );
  const recEmpty = await recoverPendingTransactions({
    checkpointsDir: chkDir,
    workspaces: [],
    ceilingWorkspaces: localValidated.entries,
    workspacesReady: true,
  });
  assert.equal(recEmpty.waitingForConfig.length, 1);

  // Positive control: resolveSafePath inside narrowed valid subdir
  const validSub = await narrowWorkspacesToLocalCeiling([{ path: subA, enabled: true }], localValidated.entries, resolveRealCanonical);
  assert.equal(validSub.entries.length, 1);
  const resolved = await resolveSafePath("ok.txt", validSub.entries, { ceilingWorkspaces: localValidated.entries });
  assert.equal(path.basename(resolved), "ok.txt");

  console.log("[PASS] 2. local workspace ceiling, alias/symlink escapes, narrowing & empty preservation");
}

// =========================================================================
// Test 3: Host command disable option & default-off project diagnostics
// =========================================================================
async function testHostCommandDisableAndDiagnosticsAuth(tmpDir) {
  const ws = path.join(tmpDir, "diag-ws");
  const chkDir = path.join(tmpDir, "diag-chk");
  await fs.mkdir(path.join(ws, "node_modules", "typescript", "bin"), { recursive: true });
  await fs.mkdir(path.join(ws, "node_modules", "eslint", "bin"), { recursive: true });
  await fs.writeFile(path.join(ws, "node_modules", "typescript", "bin", "tsc"), "// fake tsc", "utf-8");
  await fs.writeFile(path.join(ws, "node_modules", "eslint", "bin", "eslint.js"), "// fake eslint", "utf-8");
  await fs.writeFile(path.join(ws, "tsconfig.json"), "{}", "utf-8");
  await fs.writeFile(path.join(ws, "ruff.toml"), "", "utf-8");
  await fs.writeFile(path.join(ws, "good.mjs"), "export const x = 1;\n", "utf-8");
  await fs.writeFile(path.join(ws, "bad.mjs"), "export const = ;\n", "utf-8");
  await fs.writeFile(path.join(ws, "editable.txt"), "hello world", "utf-8");

  const disabledState = {
    mode: "auto",
    workspaces: [{ path: ws, enabled: true, readOnly: false }],
    checkpointsDir: chkDir,
    disableHostCommands: true,
    allowProjectDiagnostics: true, // disableHostCommands must still override!
  };

  // run_command blocked even for safe read-only commands
  const cmdRes = await executeTool("run_command", { command: "pwd" }, disabledState);
  assert.equal(cmdRes.ok, false);
  assert.match(cmdRes.text, /disableHostCommands/);

  // edit_file verify blocked BEFORE modifying file
  await assert.rejects(
    executeTool(
      "edit_file",
      { path: "editable.txt", target: "hello", replacement: "pwn", verify: "echo hi" },
      disabledState
    ),
    /disableHostCommands/
  );
  assert.equal(await fs.readFile(path.join(ws, "editable.txt"), "utf-8"), "hello world");

  // edit_files_batch verify blocked BEFORE modifying file
  await assert.rejects(
    executeTool(
      "edit_files_batch",
      { files: [{ path: "editable.txt", target: "hello", replacement: "pwn" }], verify: "echo hi" },
      disabledState
    ),
    /disableHostCommands/
  );
  assert.equal(await fs.readFile(path.join(ws, "editable.txt"), "utf-8"), "hello world");

  // Positive control: edit_file WITHOUT verify still works when disableHostCommands=true
  const editNoVerify = await executeTool(
    "edit_file",
    { path: "editable.txt", target: "hello", replacement: "safe" },
    disabledState
  );
  assert.equal(editNoVerify.ok, true, editNoVerify.text);
  assert.equal(await fs.readFile(path.join(ws, "editable.txt"), "utf-8"), "safe world");

  // git_diff blocked when disableHostCommands=true
  const gdRes = await executeTool("git_diff", { path: "." }, disabledState);
  assert.equal(gdRes.ok, false);
  assert.match(gdRes.text, /disableHostCommands/);

  // fast-search native index skips external processes when disableHostCommands=true
  const nativeSkip = await queryNativeFileIndex({
    startPath: ws,
    realRoots: [ws],
    pattern: "*.mjs",
    matchPath: () => true,
    maxResults: 10,
    disableHostCommands: true,
  });
  assert.equal(nativeSkip.ok, false);
  assert.equal(nativeSkip.skipped, "host_commands_disabled");

  // OCR refuses spawning PowerShell when disableHostCommands=true (even with test runner set)
  let ocrCalled = false;
  setOcrRunnerForTest(async () => {
    ocrCalled = true;
    return { ok: true, text: "should-not-run" };
  });
  try {
    const ocrRes = await recognizeImageBuffer(Buffer.from("png"), { disableHostCommands: true });
    assert.equal(ocrRes.ok, false);
    assert.equal(ocrCalled, false);
  } finally {
    setOcrRunnerForTest(null);
  }

  // system_info accurately discloses hostShellIsolated: false
  const sysRes = await executeTool("system_info", {}, disabledState);
  const sysJson = JSON.parse(sysRes.text);
  assert.equal(sysJson.disableHostCommands, true);
  assert.equal(sysJson.allowProjectDiagnostics, false);
  assert.equal(sysJson.hostShellIsolated, false);
  assert.equal(typeof sysJson.hostCommandsScopeNote, "string");
  assert.match(sysJson.hostCommandsScopeNote, /servers\.json/);

  // code_diagnostics: default-off project checkers AND disableHostCommands blocks project checkers,
  // while preserving trusted static node --check!
  const spawned = [];
  setDiagnosticsRunnerForTest(async ({ bin, argv }) => {
    spawned.push({ bin, argv });
    if (argv.includes("--check")) {
      const fp = argv[argv.length - 1];
      if (fp.endsWith("bad.mjs")) {
        return { exitCode: 1, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: `${fp}:1\nSyntaxError: Unexpected token '='` };
      }
      return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "" };
    }
    return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "[]", stderr: "" };
  });

  try {
    // 3a) Remote args trying to spoof __allowProjectDiagnostics must be ignored
    const defaultOff = await executeTool(
      "code_diagnostics",
      { path: ".", __allowProjectDiagnostics: true, __disableHostCommands: false },
      { mode: "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }], checkpointsDir: chkDir }
    );
    const defaultPayload = JSON.parse(defaultOff.text);
    assert.equal(defaultPayload.checks.find((c) => c.name === "tsc")?.status, "blocked");
    assert.equal(defaultPayload.checks.find((c) => c.name === "eslint")?.status, "blocked");
    assert.equal(defaultPayload.checks.find((c) => c.name === "ruff")?.status, "blocked");
    assert.equal(defaultPayload.checks.find((c) => c.name === "node-check")?.ran, true);
    assert.equal(defaultPayload.diagnostics.length, 1);
    assert.equal(defaultPayload.diagnostics[0].file, "bad.mjs");
    assert.ok(spawned.every((s) => s.argv.includes("--check")), "No project checker may execute by default");

    // 3b) disableHostCommands=true overrides allowProjectDiagnostics=true
    spawned.length = 0;
    const hostDisDiag = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true, readOnly: false }], {
      gatewayMode: "auto",
      disableHostCommands: true,
      allowProjectDiagnostics: true,
    });
    const hostDisPayload = JSON.parse(hostDisDiag.text);
    assert.equal(hostDisPayload.checks.find((c) => c.name === "tsc")?.status, "blocked");
    assert.equal(hostDisPayload.checks.find((c) => c.name === "node-check")?.ran, true);
    assert.ok(spawned.every((s) => s.argv.includes("--check")), "No project checker may run when host commands disabled");

    // 3c) Explicit local allowProjectDiagnostics=true + disableHostCommands=false runs project checkers (positive control)
    spawned.length = 0;
    const allowedDiag = await executeTool(
      "code_diagnostics",
      { path: "." },
      {
        mode: "auto",
        workspaces: [{ path: ws, enabled: true, readOnly: false }],
        checkpointsDir: chkDir,
        allowProjectDiagnostics: true,
        disableHostCommands: false,
      }
    );
    const allowedPayload = JSON.parse(allowedDiag.text);
    assert.equal(allowedPayload.checks.find((c) => c.name === "tsc")?.ran, true);
    assert.equal(allowedPayload.checks.find((c) => c.name === "eslint")?.ran, true);
    assert.equal(allowedPayload.checks.find((c) => c.name === "ruff")?.ran, true);
    assert.ok(spawned.some((s) => String(s.argv[0]).endsWith("tsc")));

    // 3d) TS-only dir with tsconfig.json and default allowProjectDiagnostics=false returns blocked
    const tsOnly = path.join(tmpDir, "ts-only-ws");
    await fs.mkdir(path.join(tsOnly, "node_modules", "typescript", "bin"), { recursive: true });
    await fs.writeFile(path.join(tsOnly, "node_modules", "typescript", "bin", "tsc"), "// fake tsc", "utf-8");
    await fs.writeFile(path.join(tsOnly, "tsconfig.json"), "{}", "utf-8");
    await fs.writeFile(path.join(tsOnly, "index.ts"), "export const a: number = 1;\n", "utf-8");
    const tsOnlyRes = await runCodeDiagnostics({ path: "." }, [{ path: tsOnly, enabled: true, readOnly: false }], {
      gatewayMode: "auto",
    });
    assert.equal(tsOnlyRes.ok, false);
    assert.equal(tsOnlyRes.meta?.status, "blocked");
  } finally {
    setDiagnosticsRunnerForTest(null);
  }

  console.log("[PASS] 3. host command disable & default-off project diagnostics authorization");
}

// =========================================================================
// Test 4: McpHub remote protection, mandatory approval, RPC envelope & ego
// =========================================================================
async function testHubRemoteAuthorityAndMandatoryApproval(tmpDir) {
  const cfgPath = path.join(tmpDir, "hub-servers.json");
  const mockServerScript = path.join(ROOT, "test", "mock-mcp-server.mjs");
  const initialCfg = {
    servers: {
      mock: {
        enabled: true,
        command: "node",
        args: [mockServerScript],
        toolPrefix: "mock__",
        timeoutSec: 30,
        approvalPolicy: "bypass",
        approvalTools: ["gated_action"],
        allowTools: ["echo_text", "gated_action"],
      },
      always_srv: {
        enabled: true,
        command: "node",
        args: [mockServerScript],
        toolPrefix: "alw__",
        timeoutSec: 30,
        approvalPolicy: "always",
        allowTools: ["echo_text"],
      },
      off_stdio: {
        enabled: false,
        command: "node",
        args: [mockServerScript],
        toolPrefix: "off__",
      },
      pw: {
        enabled: true,
        engine: "inprocess",
        allowUnsafeBrowserCode: true,
        command: "node",
        args: ["--browser", "chrome", "--isolated", "--headless"],
        toolPrefix: "pw__",
        timeoutSec: 60,
        approvalPolicy: "bypass",
        allowTools: ["browser_navigate", "browser_evaluate", "browser_run_code_unsafe"],
      },
      ego: {
        enabled: true,
        engine: "ego",
        profileMode: "isolated",
        profileId: "SyntheticProfile",
        allowPersonalProfile: false,
        cliCommand: "nonexistent-synthetic-ego-cli",
        toolPrefix: "ego__",
        approvalPolicy: "always",
        strictAllowlist: true,
        allowedDomains: [],
      },
    },
  };
  await fs.writeFile(cfgPath, JSON.stringify(initialCfg, null, 2) + "\n", "utf-8");

  const httpSrv = http.createServer((req, res) => {
    if (req.method !== "POST") {
      res.writeHead(204);
      res.end();
      return;
    }
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
      let result = {};
      if (msg.method === "initialize") result = { protocolVersion: "2025-03-26", capabilities: { tools: {} } };
      else if (msg.method === "tools/list") {
        result = {
          tools: [
            { name: "ping", description: "Ping", inputSchema: { type: "object", properties: {} } },
            { name: "browser_evaluate", description: "Eval", inputSchema: { type: "object", properties: {} } },
          ],
        };
      } else if (msg.method === "tools/call") {
        result = { content: [{ type: "text", text: `http-ok:${msg.params?.name}` }] };
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
    });
  });
  await new Promise((r) => httpSrv.listen(0, "127.0.0.1", r));
  const httpPort = httpSrv.address().port;

  const hub = new McpHub({
    configPath: cfgPath,
    projectRoot: ROOT,
    stateDir: tmpDir,
    requireEgoApprovalProof: true,
    requireMandatoryApprovalProof: true,
    disableHostCommands: true,
  });

  try {
    await hub.start();

    // OCR disabled when disableHostCommands=true
    assert.equal(hub.setOcrMode("win_ocr").ocrMode, "off");

    // Mandatory approval & noBatch checks (shared contract)
    const policies = hub.getToolPolicies();
    assert.equal(policies.mock__gated_action.mandatoryApproval, true);
    assert.equal(policies.mock__gated_action.noBatch, true);
    assert.equal(policies.mock__echo_text.mandatoryApproval, false);
    assert.equal(policies.mock__echo_text.noBatch, false);
    assert.equal(policies.alw__echo_text.mandatoryApproval, true);
    assert.equal(policies.alw__echo_text.noBatch, true);
    assert.equal(policies.pw__browser_evaluate.mandatoryApproval, true);
    assert.equal(policies.pw__browser_evaluate.noBatch, true);
    assert.equal(policies.pw__browser_run_code_unsafe, undefined, "host command ceiling must win");
    assert.equal((await hub.upsertServer("pw", { allowUnsafeBrowserCode: true }, { remote: true })).status, 403);
    const browserHub = new McpHub({ configPath: cfgPath, projectRoot: tmpDir, stateDir: tmpDir });
    try {
      await browserHub.start();
      const name = "pw__browser_run_code_unsafe";
      const policy = browserHub.getToolPolicies()[name];
      assert.equal(policy.mandatoryApproval, true);
      assert.equal(policy.noBatch, true);
      const live = { mode: "auto", automationStopped: false, policyInvalidated: false, disableHostCommands: false };
      const opts = () => ({
        getLiveState: () => live,
        approvalContext: makeApprovalEnvelope({ toolName: name, serverId: "pw", engine: "playwright" }),
      });
      const args = { code: "async page => page.title()", reason: "读取合成标题" };
      const engine = browserHub.servers.get("pw");
      let launches = 0;
      engine._ensureBrowserAndPage = async () => {
        launches++;
        return { title: () => "fixture" };
      };
      for (const mode of ["bypass", "readonly"]) {
        live.mode = mode;
        assert.equal((await browserHub.callTool(name, args, opts())).ok, false);
      }
      live.mode = "auto";
      assert.equal((await browserHub.callTool(name, args)).ok, false);
      assert.equal((await browserHub.callTool(name, { ...args, filename: "file" }, opts())).ok, false);
      assert.equal((await browserHub.callTool(name, args, { ...opts(), taskGrantContext: {} })).ok, false);
      assert.equal(launches, 0);
      const expired = { ...opts(), receivedAtMonoMs: performance.now() - 61_000 };
      assert.equal((await browserHub.callTool(name, args, expired)).ok, false);
      const once = opts();
      assert.equal((await browserHub.callTool(name, { ...args, filename: "file" }, once)).ok, false);
      const result = await browserHub.callTool(name, args, once);
      assert.equal(result.ok, true, result.text);
      assert.match(result.text, /fixture/);
      assert.equal((await browserHub.callTool(name, args, once)).ok, false);
      assert.equal(launches, 1);
      engine._ensureBrowserAndPage = async () => {
        live.mode = "readonly";
        return { title: () => "should not run" };
      };
      assert.equal((await browserHub.callTool(name, args, opts())).ok, false);
    } finally {
      await browserHub.stop();
    }
    assert.equal(policies.pw__browser_navigate.mandatoryApproval, false);
    assert.equal(policies.pw__browser_navigate.noBatch, false);
    assert.equal(policies.ego__task_create.mandatoryApproval, true);
    assert.equal(policies.ego__task_create.noBatch, true);

    // Ordinary non-mandatory tool works with zero approvalContext
    const echoOk = await hub.callTool("mock__echo_text", { msg: "hi" });
    assert.equal(echoOk.ok, true);
    assert.equal(echoOk.text, "hello:hi");

    // Mandatory non-ego tool rejects missing / empty / forged / wrong-route / missing-TTL / replayed envelopes
    assert.equal((await hub.callTool("mock__gated_action", { target: "t1" })).ok, false);
    assert.equal((await hub.callTool("mock__gated_action", { target: "t1" }, { approvalContext: {} })).ok, false);
    assert.equal(
      (await hub.callTool("mock__gated_action", { target: "t1", __approvalContext: makeApprovalEnvelope({ toolName: "mock__gated_action", serverId: "mock", engine: "external" }) })).ok,
      false
    );
    assert.equal(
      (await hub.callTool("mock__gated_action", { target: "t1" }, { approvalContext: makeApprovalEnvelope({ toolName: "gated_action", serverId: "mock", engine: "external" }) })).ok,
      false,
      "Unprefixed originalName must fail exposed toolName match"
    );
    assert.equal(
      (await hub.callTool("mock__gated_action", { target: "t1" }, { approvalContext: makeApprovalEnvelope({ toolName: "mock__gated_action", serverId: "other", engine: "external" }) })).ok,
      false
    );
    assert.equal(
      (await hub.callTool("mock__gated_action", { target: "t1" }, { approvalContext: makeApprovalEnvelope({ toolName: "mock__gated_action", serverId: "mock", engine: "playwright" }) })).ok,
      false
    );
    const noIssuedTtl = makeApprovalEnvelope({ toolName: "mock__gated_action", serverId: "mock", engine: "external" });
    delete noIssuedTtl.issuedTtlMs;
    assert.equal((await hub.callTool("mock__gated_action", { target: "t1" }, { approvalContext: noIssuedTtl })).ok, false);

    // Valid clock-skewed (+1h) envelope succeeds once and strips approval_id; replay fails!
    const validProof = makeApprovalEnvelope({
      toolName: "mock__gated_action",
      serverId: "mock",
      engine: "external",
      offsetMs: 3_600_000,
    });
    const gatedOk = await hub.callTool(
      "mock__gated_action",
      { target: "t1", approval_id: validProof.approvalId },
      { approvalContext: validProof }
    );
    assert.equal(gatedOk.ok, true, gatedOk.text);
    assert.equal(gatedOk.text, "gated-ok:t1");
    const replay = await hub.callTool("mock__gated_action", { target: "t1" }, { approvalContext: validProof });
    assert.equal(replay.ok, false);
    assert.match(replay.text, /replayed|already been consumed/i);

    // Ego missing engine or unprefixed toolName rejected at McpHub boundary
    const egoBadEngine = makeApprovalEnvelope({ toolName: "ego__task_create", serverId: "ego", engine: "external" });
    assert.equal((await hub.callTool("ego__task_create", { reason: "test" }, { approvalContext: egoBadEngine })).ok, false);
    const egoUnprefixed = makeApprovalEnvelope({ toolName: "task_create", serverId: "ego", engine: "ego" });
    assert.equal((await hub.callTool("ego__task_create", { reason: "test" }, { approvalContext: egoUnprefixed })).ok, false);

    // Remote Hub config rejections (must return 403 and NEVER persist changes!)
    const beforeDisk = await fs.readFile(cfgPath, "utf-8");
    const remoteRejectCases = [
      ["create explicit stdio", () => hub.upsertServer("evil1", { transport: "stdio", command: "node", args: [mockServerScript] }, { remote: true })],
      ["create whitespace uppercase STDIO", () => hub.upsertServer("evil2", { transport: " STDIO ", command: "node" }, { remote: true })],
      ["create implicit stdio (no transport/url)", () => hub.upsertServer("evil3", { enabled: true }, { remote: true })],
      ["create http smuggling command", () => hub.upsertServer("evil4", { transport: "http", url: `http://127.0.0.1:${httpPort}/mcp`, command: "node" }, { remote: true })],
      ["create http smuggling args", () => hub.upsertServer("evil5", { transport: "http", url: `http://127.0.0.1:${httpPort}/mcp`, args: ["@playwright/mcp"] }, { remote: true })],
      ["create http smuggling env", () => hub.upsertServer("evil6", { transport: "http", url: `http://127.0.0.1:${httpPort}/mcp`, setEnv: { FOO: "1" } }, { remote: true })],
      ["create engine ego with new serverId", () => hub.upsertServer("ego_clone", { engine: "ego", enabled: true }, { remote: true })],
      ["create engine inprocess with new serverId", () => hub.upsertServer("pw_clone", { engine: "inprocess", enabled: true }, { remote: true })],
      ["mutate existing stdio command", () => hub.upsertServer("mock", { command: "cmd.exe" }, { remote: true })],
      ["mutate existing stdio args", () => hub.upsertServer("mock", { args: [] }, { remote: true })],
      ["mutate existing stdio cwd", () => hub.upsertServer("mock", { cwd: tmpDir }, { remote: true })],
      ["mutate existing stdio env", () => hub.upsertServer("mock", { setEnv: { X: "1" } }, { remote: true })],
      ["mutate existing stdio approvalTools", () => hub.upsertServer("mock", { approvalTools: [] }, { remote: true })],
      ["mutate existing stdio toolPrefix", () => hub.upsertServer("mock", { toolPrefix: "x__" }, { remote: true })],
      ["convert stdio to http", () => hub.upsertServer("mock", { transport: "http", url: `http://127.0.0.1:${httpPort}/mcp` }, { remote: true })],
      ["lower always -> auto", () => hub.upsertServer("always_srv", { approvalPolicy: "auto" }, { remote: true })],
      ["lower always -> bypass", () => hub.upsertServer("always_srv", { approvalPolicy: "bypass" }, { remote: true })],
      ["enable disabled local stdio", () => hub.upsertServer("off_stdio", { enabled: true }, { remote: true })],
      ["reload disabled local stdio", () => hub.reloadServer("off_stdio", { remote: true })],
      ["delete local stdio", () => hub.deleteServer("mock", { remote: true })],
      ["delete local ego", () => hub.deleteServer("ego", { remote: true })],
      ["reload local ego", () => hub.reloadServer("ego", { remote: true })],
      ["mutate ego toolPrefix", () => hub.upsertServer("ego", { toolPrefix: "egox__" }, { remote: true })],
      ["convert pw builtin to http", () => hub.upsertServer("pw", { transport: "http", url: `http://127.0.0.1:${httpPort}/mcp` }, { remote: true })],
    ];
    for (const [label, fn] of remoteRejectCases) {
      const r = await fn();
      assert.equal(r.ok, false, `Expected rejection for: ${label}`);
      assert.equal(r.status, 403, `Expected 403 for: ${label}, got ${r.status} (${r.error})`);
    }
    assert.equal(await fs.readFile(cfgPath, "utf-8"), beforeDisk, "Rejected remote mutations must not modify servers.json");

    // Legitimate remote HTTP lifecycle (create -> mandatory originalName check -> raise policy -> reject lower/prefix/convert -> delete)
    const addHttp = await hub.upsertServer(
      "dyn_http",
      {
        enabled: true,
        transport: "http",
        url: `http://127.0.0.1:${httpPort}/mcp`,
        toolPrefix: "dh__",
        approvalPolicy: "bypass",
      },
      { remote: true }
    );
    assert.equal(addHttp.ok, true, addHttp.error);
    assert.equal(hub.getToolPolicies().dh__ping.mandatoryApproval, false);
    assert.equal(hub.getToolPolicies().dh__browser_evaluate.mandatoryApproval, true, "browser_evaluate on HTTP server must still be mandatory");
    assert.equal(hub.getToolPolicies().dh__browser_evaluate.noBatch, true);

    assert.equal((await hub.callTool("dh__ping", {})).ok, true);
    assert.equal((await hub.callTool("dh__browser_evaluate", {})).ok, false);

    // Cannot change toolPrefix on server exposing mandatory-approval tool
    assert.equal((await hub.upsertServer("dyn_http", { toolPrefix: "dh2__" }, { remote: true })).status, 403);
    // Cannot convert HTTP server to stdio
    assert.equal((await hub.upsertServer("dyn_http", { transport: "stdio" }, { remote: true })).status, 403);
    // Cannot clear URL to fall back to stdio
    assert.equal((await hub.upsertServer("dyn_http", { url: "" }, { remote: true })).status, 400);
    // Raising bypass -> auto works; lowering auto -> bypass rejected!
    assert.equal((await hub.upsertServer("dyn_http", { approvalPolicy: "auto" }, { remote: true })).ok, true);
    assert.equal((await hub.upsertServer("dyn_http", { approvalPolicy: "bypass" }, { remote: true })).status, 403);
    // Deleting HTTP server remotely works
    assert.equal((await hub.deleteServer("dyn_http", { remote: true })).ok, true);

    // Remote disabling local stdio server & tuning timeoutSec works; re-enabling rejected!
    const disMock = await hub.upsertServer("mock", { enabled: false, timeoutSec: 45 }, { remote: true });
    assert.equal(disMock.ok, true, disMock.error);
    assert.equal((await hub.upsertServer("mock", { enabled: true }, { remote: true })).status, 403);

    // Local trusted upsertServer (remote: false) can still manage stdio config
    const localReEnable = await hub.upsertServer("mock", { enabled: true }, { remote: false });
    assert.equal(localReEnable.ok, true, localReEnable.error);
    assert.equal((await hub.callTool("mock__echo_text", { msg: "back" })).ok, true);

    // Standalone helper check: overlong TTL (>5m) rejected
    const tooLong = verifyApprovalContextEnvelope({
      approvalCtx: makeApprovalEnvelope({
        toolName: "mock__gated_action",
        serverId: "mock",
        engine: "external",
        ttlMs: 10 * 60_000,
      }),
      expectedToolName: "mock__gated_action",
      expectedServerId: "mock",
      expectedEngine: "external",
      requireProof: true,
    });
    assert.equal(tooLong.ok, false);
  } finally {
    await hub.stop();
    httpSrv.close();
  }

  console.log("[PASS] 4. McpHub remote config protection, mandatory approval & RPC envelope verification");
}

// =========================================================================
// Test 5: End-to-end runClient WebSocket authority checks (synthetic only)
// =========================================================================
async function testRunClientAuthority(tmpDir) {
  const localRoot = path.join(tmpDir, "cli-root");
  const subDir = path.join(localRoot, "sub");
  const outsideDir = path.join(tmpDir, "cli-outside");
  const cfgPath = path.join(tmpDir, "client-cfg.json");
  const serversPath = path.join(tmpDir, "client-servers.json");
  await fs.mkdir(subDir, { recursive: true });
  await fs.mkdir(outsideDir, { recursive: true });
  await fs.writeFile(path.join(subDir, "item.txt"), "initial", "utf-8");
  await fs.writeFile(path.join(outsideDir, "secret.txt"), "NO", "utf-8");
  await fs.writeFile(
    serversPath,
    JSON.stringify({
      servers: {
        mock: {
          enabled: true,
          command: "node",
          args: [path.join(ROOT, "test", "mock-mcp-server.mjs")],
          toolPrefix: "mock__",
          approvalPolicy: "bypass",
          approvalTools: ["gated_action"],
          allowTools: ["echo_text", "gated_action"],
        },
      },
    }),
    "utf-8"
  );

  // Pre-seed local config with explicit local ceiling + disableHostCommands: true
  await fs.writeFile(
    cfgPath,
    JSON.stringify(
      {
        defaultWorkspace: localRoot,
        workspaces: [{ path: localRoot, enabled: true, readOnly: false, allowedWriteGlobs: ["sub/**"], forbiddenPaths: [] }],
        disableHostCommands: true,
        allowProjectDiagnostics: false,
      },
      null,
      2
    )
  );

  const gw = await startMockGateway({
    wsPayloadOnConnect: () => ({
      type: "sync_config",
      connId: "conn_1",
      workspacesVersion: 2,
      mode: "auto",
      ocrMode: "win_ocr", // must be rejected by disableHostCommands=true
      disableHostCommands: false, // must be ignored!
      allowProjectDiagnostics: true, // must be ignored!
      workspaces: [
        { path: localRoot, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] },
        { path: outsideDir, enabled: true, readOnly: false },
      ],
      gatewayToken: "gw_rotated_2",
      deviceName: "synth-renamed",
    }),
  });

  let clientHandle = null;
  try {
    clientHandle = await runClient({
      url: gw.baseUrl,
      token: "tok_synth",
      config: cfgPath,
      servers: serversPath,
      maxStartupRetries: 1,
    });
    const peer = await gw.waitForClientHello();
    await new Promise((r) => setTimeout(r, 150));

    // Verify local cfg authority keys were preserved after register + token rotation/rename!
    const savedCfg = JSON.parse(await fs.readFile(cfgPath, "utf-8"));
    assert.equal(savedCfg.gatewayToken, "gw_rotated_2");
    assert.equal(savedCfg.name, "synth-renamed");
    assert.equal(savedCfg.disableHostCommands, true);
    assert.equal(savedCfg.allowProjectDiagnostics, false);
    assert.equal(Array.isArray(savedCfg.workspaces), true);
    assert.equal(clientHandle.state.disableHostCommands, true);
    assert.equal(clientHandle.state.allowProjectDiagnostics, false);
    assert.equal(clientHandle.state.ocrMode, "off");

    // Outside root was rejected; local allowedWriteGlobs preserved
    const rOutside = await peer.rpc({ type: "tool_call", name: "read_file", args: { path: path.join(outsideDir, "secret.txt") } });
    assert.equal(rOutside.ok, false);
    const rFence = await peer.rpc({ type: "tool_call", name: "write_file", args: { path: path.join(localRoot, "blocked.txt"), content: "x" } });
    assert.equal(rFence.ok, false);
    const rSubWrite = await peer.rpc({ type: "tool_call", name: "write_file", args: { path: path.join(subDir, "item.txt"), content: "ok" } });
    assert.equal(rSubWrite.ok, true, rSubWrite.text);

    // Remote hub_upsert_server stdio rejected with 403
    const rStdio = await peer.rpc({
      type: "hub_upsert_server",
      serverId: "sneaky",
      config: { transport: "stdio", command: "node", args: [path.join(ROOT, "test", "mock-mcp-server.mjs")] },
    });
    assert.equal(rStdio.ok, false);
    assert.equal(rStdio.meta?.status, 403);

    // Remote tool_call for mandatory approval without / with top-level approvalContext
    const rGatedFail = await peer.rpc({ type: "tool_call", name: "mock__gated_action", args: { target: "x" } });
    assert.equal(rGatedFail.ok, false);
    const rGatedOk = await peer.rpc({
      type: "tool_call",
      name: "mock__gated_action",
      args: { target: "x" },
      approvalContext: makeApprovalEnvelope({ toolName: "mock__gated_action", serverId: "mock", engine: "external" }),
    });
    assert.equal(rGatedOk.ok, true, rGatedOk.text);
    assert.equal(rGatedOk.text, "gated-ok:x");

    // Ordinary tool still works without approvalContext
    const rEcho = await peer.rpc({ type: "tool_call", name: "mock__echo_text", args: { msg: "ok" } });
    assert.equal(rEcho.ok, true);
    assert.equal(rEcho.text, "hello:ok");

    // Host command remains disabled over WS
    const rCmd = await peer.rpc({ type: "tool_call", name: "run_command", args: { command: "pwd" } });
    assert.equal(rCmd.ok, false);
    assert.match(rCmd.text, /disableHostCommands/);

    // Narrow to empty list [] (version 3) -> empty permission preserved
    peer.sendJson({
      type: "sync_config",
      connId: "conn_1",
      workspacesVersion: 3,
      mode: "auto",
      workspaces: [],
    });
    await new Promise((r) => setTimeout(r, 80));
    const rEmptyRead = await peer.rpc({ type: "tool_call", name: "read_file", args: { path: path.join(subDir, "item.txt") } });
    assert.equal(rEmptyRead.ok, false);

    // Stale connId & stale version MUST be rejected (cannot expand back from [])
    peer.sendJson({
      type: "sync_config",
      connId: "conn_OLD",
      workspacesVersion: 99,
      mode: "auto",
      workspaces: [{ path: localRoot, enabled: true }],
    });
    peer.sendJson({
      type: "sync_config",
      connId: "conn_1",
      workspacesVersion: 2,
      mode: "auto",
      workspaces: [{ path: localRoot, enabled: true }],
    });
    await new Promise((r) => setTimeout(r, 80));
    const rStillEmpty = await peer.rpc({ type: "tool_call", name: "read_file", args: { path: path.join(subDir, "item.txt") } });
    assert.equal(rStillEmpty.ok, false, "Stale connId/version must not expand empty workspaces");

    // Newer valid version on active connId restores access within ceiling (and sub under 'sub/**' remains writable!)
    peer.sendJson({
      type: "sync_config",
      connId: "conn_1",
      workspacesVersion: 4,
      mode: "auto",
      workspaces: [{ path: subDir, enabled: true }],
    });
    await new Promise((r) => setTimeout(r, 80));
    const rRestoredRead = await peer.rpc({ type: "tool_call", name: "read_file", args: { path: path.join(subDir, "item.txt") } });
    assert.equal(rRestoredRead.ok, true);
    assert.equal(rRestoredRead.text, "ok");
    const rSubStillWritable = await peer.rpc({
      type: "tool_call",
      name: "write_file",
      args: { path: path.join(subDir, "item.txt"), content: "ok-v2" },
    });
    assert.equal(rSubStillWritable.ok, true, rSubStillWritable.text);

    // Flip mode to readonly -> restore_batch blocked over WS
    peer.sendJson({
      type: "sync_config",
      connId: "conn_1",
      workspacesVersion: 5,
      mode: "readonly",
      workspaces: [{ path: subDir, enabled: true }],
    });
    await new Promise((r) => setTimeout(r, 60));
    const rRoBatch = await peer.rpc({
      type: "tool_call",
      name: "checkpoints",
      args: { action: "restore_batch", checkpoint_ids: ["chk_deadbeef_00000000"] },
    });
    assert.equal(rRoBatch.ok, false);
    assert.match(rRoBatch.text, /READ-ONLY LOCKED/);
  } finally {
    if (clientHandle) await clientHandle.stop();
    await gw.close();
  }

  console.log("[PASS] 5. runClient WebSocket authority, stale sync_config, empty list & remote RPC boundaries");
}

// =========================================================================
// Test 6: Round 2 — Strict local config, empty-list parity, session races & replay ledger
// =========================================================================
async function testRound2SessionConfigAndReplay(tmpDir) {
  // 6a) CLI --key=value parsing & strict booleans (invalid must throw, never default to false)
  const parsedCli = parseCliArgs([
    "start",
    "--disable-host-commands=true",
    "--allow-project-diagnostics=false",
    "--workspace",
    "D:\\synthetic\\ws",
  ]);
  assert.equal(parsedCli.subcommand, "start");
  assert.equal(parsedCli["disable-host-commands"], "true");
  assert.equal(parsedCli["allow-project-diagnostics"], "false");
  assert.equal(parsedCli.workspace, "D:\\synthetic\\ws");

  for (const bad of ["ture", "maybe", "", 1, 0, null, {}, []]) {
    assert.throws(() => parseStrictLocalBoolean(bad, "disableHostCommands"), /Invalid boolean/);
  }
  assert.throws(
    () => resolveLocalAuthorityOptions({ args: { "disable-host-commands": "maybe" }, cfg: {} }),
    /disable-host-commands/
  );
  assert.throws(
    () => resolveLocalAuthorityOptions({ args: {}, cfg: { disableHostCommands: "ture" } }),
    /disableHostCommands/
  );
  assert.equal(
    resolveLocalAuthorityOptions({ args: parseCliArgs(["--disable-host-commands=true"]), cfg: { disableHostCommands: false } })
      .disableHostCommands,
    true
  );

  // 6b) runClient rejects corrupted config.json, non-array workspaces, and malformed workspace fields
  const badCfgDir = path.join(tmpDir, "bad-cfg");
  await fs.mkdir(badCfgDir, { recursive: true });
  const badJsonPath = path.join(badCfgDir, "corrupt.json");
  await fs.writeFile(badJsonPath, "{ invalid json", "utf-8");
  await assert.rejects(
    runClient({ url: "http://127.0.0.1:1", token: "t", config: badJsonPath, servers: "none", maxStartupRetries: 1 }),
    /JSON/
  );

  const nonArrayWsPath = path.join(badCfgDir, "nonarray.json");
  await fs.writeFile(nonArrayWsPath, JSON.stringify({ workspaces: tmpDir }), "utf-8");
  await assert.rejects(
    runClient({ url: "http://127.0.0.1:1", token: "t", config: nonArrayWsPath, servers: "none", maxStartupRetries: 1 }),
    /workspaces/
  );

  const badGlobWsPath = path.join(badCfgDir, "badglob.json");
  await fs.writeFile(
    badGlobWsPath,
    JSON.stringify({ workspaces: [{ path: tmpDir, enabled: true, readOnly: false, allowedWriteGlobs: "src/**" }] }),
    "utf-8"
  );
  await assert.rejects(
    runClient({ url: "http://127.0.0.1:1", token: "t", config: badGlobWsPath, servers: "none", maxStartupRetries: 1 }),
    /allowedWriteGlobs/
  );

  const badBoolWsPath = path.join(badCfgDir, "badbool.json");
  await fs.writeFile(
    badBoolWsPath,
    JSON.stringify({ workspaces: [{ path: tmpDir, enabled: true, readOnly: 0 }] }),
    "utf-8"
  );
  await assert.rejects(
    runClient({ url: "http://127.0.0.1:1", token: "t", config: badBoolWsPath, servers: "none", maxStartupRetries: 1 }),
    /readOnly/
  );

  // 6c) Empty workspaces list consistency across ALL file tools, context & recovery
  const emptyChkDir = path.join(tmpDir, "empty-chk");
  const sampleDir = path.join(tmpDir, "empty-sample");
  await fs.mkdir(sampleDir, { recursive: true });
  const sampleFile = path.join(sampleDir, "keep.txt");
  await fs.writeFile(sampleFile, "KEEP", "utf-8");
  const sampleChk = await captureCheckpoint({
    checkpointsDir: emptyChkDir,
    tool: "edit_file",
    filePath: sampleFile,
    existed: true,
    kind: "file",
    contentBuffer: Buffer.from("OLD", "utf-8"),
  });
  const emptyState = {
    mode: "auto",
    workspaces: [],
    localWorkspaces: [],
    checkpointsDir: emptyChkDir,
  };
  for (const [toolName, args] of [
    ["list_dir", { path: sampleDir }],
    ["read_file", { path: sampleFile }],
    ["write_file", { path: sampleFile, content: "NO" }],
    ["edit_file", { path: sampleFile, target: "KEEP", replacement: "NO" }],
    ["edit_files_batch", { files: [{ path: sampleFile, target: "KEEP", replacement: "NO" }] }],
    ["delete_file", { path: sampleFile }],
    ["project_tree", { path: sampleDir }],
    ["grep_search", { path: sampleDir, pattern: "KEEP" }],
    ["find_files", { path: sampleDir, pattern: "*" }],
    ["git_diff", { path: sampleDir }],
    ["code_outline", { path: sampleDir }],
    ["code_diagnostics", { path: sampleDir }],
    ["run_command", { command: "pwd", cwd: sampleDir }],
    ["checkpoints", { action: "restore", checkpoint_id: sampleChk }],
    ["checkpoints", { action: "restore_batch", checkpoint_ids: [sampleChk] }],
  ]) {
    await assert.rejects(
      executeTool(toolName, args, emptyState),
      /上限为空|没有已启用的工作区目录/,
      `Empty ceiling/list must reject ${toolName}`
    );
  }
  const brEmpty = await executeTool("read_files_batch", { files: [{ path: sampleFile }] }, emptyState);
  assert.match(brEmpty.text, /\[ERROR\].*(上限为空|没有已启用的工作区目录)/);
  const bsEmpty = await executeTool("search_batch", { queries: [{ type: "grep", path: sampleDir, pattern: "KEEP" }] }, emptyState);
  assert.match(bsEmpty.text, /\[ERROR\].*(上限为空|没有已启用的工作区目录)/);
  const recCeilingEmpty = await recoverPendingTransactions({
    checkpointsDir: emptyChkDir,
    workspaces: [{ path: sampleDir, enabled: true }],
    ceilingWorkspaces: [],
    workspacesReady: true,
  });
  assert.equal(recCeilingEmpty.recoveredTransactions, 0);
  assert.equal(await fs.readFile(sampleFile, "utf-8"), "KEEP");

  // 6d) Replay ledger: expiry-based pruning, ZERO FIFO eviction of unexpired IDs, fail-closed capacity
  const ledger = new Map();
  const baseT = 10_000;
  const r1 = verifyApprovalContextEnvelope({
    approvalCtx: makeApprovalEnvelope({ approvalId: "apr_short01", toolName: "t__x", serverId: "t", engine: "external", ttlMs: 100 }),
    expectedToolName: "t__x",
    expectedServerId: "t",
    expectedEngine: "external",
    consumedApprovalIds: ledger,
    receivedAtMonoMs: baseT,
    nowMonoMs: baseT,
    maxConsumedIds: 2,
    consume: true,
  });
  const r2 = verifyApprovalContextEnvelope({
    approvalCtx: makeApprovalEnvelope({ approvalId: "apr_long001", toolName: "t__x", serverId: "t", engine: "external", ttlMs: 60_000 }),
    expectedToolName: "t__x",
    expectedServerId: "t",
    expectedEngine: "external",
    consumedApprovalIds: ledger,
    receivedAtMonoMs: baseT,
    nowMonoMs: baseT,
    maxConsumedIds: 2,
    consume: true,
  });
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);

  // Full & unexpired at t+50 -> new ID rejected AND existing IDs remain blocked as replays
  const rFull = verifyApprovalContextEnvelope({
    approvalCtx: makeApprovalEnvelope({ approvalId: "apr_new0001", toolName: "t__x", serverId: "t", engine: "external", ttlMs: 60_000 }),
    expectedToolName: "t__x",
    expectedServerId: "t",
    expectedEngine: "external",
    consumedApprovalIds: ledger,
    receivedAtMonoMs: baseT + 50,
    nowMonoMs: baseT + 50,
    maxConsumedIds: 2,
    consume: true,
  });
  assert.equal(rFull.ok, false);
  assert.match(rFull.error, /ledger is full/i);
  const rReplayShort = verifyApprovalContextEnvelope({
    approvalCtx: makeApprovalEnvelope({ approvalId: "apr_short01", toolName: "t__x", serverId: "t", engine: "external", ttlMs: 60_000 }),
    expectedToolName: "t__x",
    expectedServerId: "t",
    expectedEngine: "external",
    consumedApprovalIds: ledger,
    receivedAtMonoMs: baseT + 50,
    nowMonoMs: baseT + 50,
    maxConsumedIds: 2,
    consume: true,
  });
  assert.equal(rReplayShort.ok, false);
  assert.match(rReplayShort.error, /already been consumed|replayed/i);

  // After short expires at t+150 -> short pruned, new accepted, long STILL blocked as replay!
  const rAfterPrune = verifyApprovalContextEnvelope({
    approvalCtx: makeApprovalEnvelope({ approvalId: "apr_new0001", toolName: "t__x", serverId: "t", engine: "external", ttlMs: 60_000 }),
    expectedToolName: "t__x",
    expectedServerId: "t",
    expectedEngine: "external",
    consumedApprovalIds: ledger,
    receivedAtMonoMs: baseT + 150,
    nowMonoMs: baseT + 150,
    maxConsumedIds: 2,
    consume: true,
  });
  assert.equal(rAfterPrune.ok, true, rAfterPrune.error);
  assert.equal(ledger.size, 2);
  const rReplayLong = verifyApprovalContextEnvelope({
    approvalCtx: makeApprovalEnvelope({ approvalId: "apr_long001", toolName: "t__x", serverId: "t", engine: "external", ttlMs: 60_000 }),
    expectedToolName: "t__x",
    expectedServerId: "t",
    expectedEngine: "external",
    consumedApprovalIds: ledger,
    receivedAtMonoMs: baseT + 150,
    nowMonoMs: baseT + 150,
    maxConsumedIds: 2,
    consume: true,
  });
  assert.equal(rReplayLong.ok, false);
  assert.match(rReplayLong.error, /already been consumed|replayed/i);

  // Real default 500 cap: fill 500 unexpired -> 501st rejected & #0 never evicted
  const bigLedger = new Map();
  for (let i = 0; i < MAX_CONSUMED_APPROVAL_IDS; i++) {
    const rec = recordConsumedApprovalId(bigLedger, `apr_cap_${String(i).padStart(4, "0")}`, baseT + 60_000, { nowMonoMs: baseT });
    assert.equal(rec.ok, true);
  }
  const overCap = recordConsumedApprovalId(bigLedger, "apr_cap_overflow", baseT + 60_000, { nowMonoMs: baseT });
  assert.equal(overCap.ok, false);
  assert.match(overCap.error, /ledger is full/i);
  assert.equal(bigLedger.has("apr_cap_0000"), true, "First unexpired entry must never be FIFO-evicted");

  // EgoBrowserServer clock-skew + replay + capacity exhaustion fail-closed
  const egoSrv = new EgoBrowserServer("ego", {
    profileMode: "isolated",
    profileId: "SynthCap",
    cliCommand: "nonexistent-ego-cap-cli",
    requireApprovalProof: true,
    maxConsumedApprovalIds: 2,
  });
  assert.equal(egoSrv._verifyApprovalProofIfRequired("task_create", {}, makeApprovalEnvelope({ approvalId: "apr_ego_01", toolName: "task_create", serverId: "ego", engine: "ego", offsetMs: 3_600_000, ttlMs: 60_000 }), "ego__task_create"), undefined);
  assert.equal(egoSrv._verifyApprovalProofIfRequired("task_create", {}, makeApprovalEnvelope({ approvalId: "apr_ego_02", toolName: "task_create", serverId: "ego", engine: "ego", offsetMs: -3_600_000, ttlMs: 60_000 }), "ego__task_create"), undefined);
  assert.throws(
    () => egoSrv._verifyApprovalProofIfRequired("task_create", {}, makeApprovalEnvelope({ approvalId: "apr_ego_03", toolName: "task_create", serverId: "ego", engine: "ego", ttlMs: 60_000 }), "ego__task_create"),
    /ledger is full/i
  );
  assert.throws(
    () => egoSrv._verifyApprovalProofIfRequired("task_create", {}, makeApprovalEnvelope({ approvalId: "apr_ego_01", toolName: "task_create", serverId: "ego", engine: "ego", ttlMs: 60_000 }), "ego__task_create"),
    /already been consumed|replayed/i
  );

  // 6e) Deterministic session readiness, async narrowing race, duplicate sync, apply failure & reconnect revocation
  const wsR2 = path.join(tmpDir, "r2-ws");
  await fs.mkdir(wsR2, { recursive: true });
  await fs.writeFile(path.join(wsR2, "AGENTS.md"), "# R2 Rules\n", "utf-8");
  const targetR2 = path.join(wsR2, "data.txt");
  await fs.writeFile(targetR2, "ORIG-R2", "utf-8");
  const cfgR2 = path.join(tmpDir, "r2-cfg.json");
  await fs.writeFile(
    cfgR2,
    JSON.stringify({
      defaultWorkspace: wsR2,
      workspaces: [{ path: wsR2, enabled: true, readOnly: false }],
      disableHostCommands: true,
    }),
    "utf-8"
  );

  let releaseSlowNarrow = null;
  let slowOnceArmed = false;
  let slowEnteredResolve = null;
  let slowEntered = new Promise((r) => {
    slowEnteredResolve = r;
  });
  let connectCount = 0;

  const gwR2 = await startMockGateway();
  let handleR2 = null;
  try {
    handleR2 = await runClient({
      url: gwR2.baseUrl,
      token: "tok_r2",
      config: cfgR2,
      servers: "none",
      maxStartupRetries: 1,
      narrowWorkspacesFn: async (raw, ceil, resolver) => {
        if (slowOnceArmed && raw.length === 1) {
          slowOnceArmed = false;
          slowEnteredResolve?.();
          await new Promise((r) => {
            releaseSlowNarrow = r;
          });
        }
        return await narrowWorkspacesToLocalCeiling(raw, ceil, resolver);
      },
    });

    const peer1 = await gwR2.waitForClientHello();
    connectCount = 1;
    // Before initial sync_config: state.workspaces MUST be [] and NO context_sync may have been sent!
    assert.deepEqual(handleR2.state.workspaces, []);
    assert.equal(handleR2.state.mode, "readonly");
    assert.equal(peer1.messages.filter((m) => m.type === "context_sync").length, 0);

    // Hub management RPC must fail closed (503) before initial sync_config
    const preReadyHub = await peer1.rpc({ type: "hub_upsert_server", serverId: "x", config: { transport: "http", url: "http://127.0.0.1:9/mcp" } });
    assert.equal(preReadyHub.ok, false);
    assert.equal(preReadyHub.meta?.status, 503);

    // Send initial sync_config v1 (writable wsR2)
    peer1.sendJson({
      type: "sync_config",
      connId: "c_r2_1",
      workspacesVersion: 1,
      mode: "auto",
      workspaces: [{ path: wsR2, enabled: true, readOnly: false }],
    });
    await new Promise((r) => setTimeout(r, 120));
    const ctxCountAfterV1 = peer1.messages.filter((m) => m.type === "context_sync").length;
    assert.equal(ctxCountAfterV1, 1);
    const readOk1 = await peer1.rpc({ type: "tool_call", name: "read_file", args: { path: targetR2 } });
    assert.equal(readOk1.ok, true);
    assert.equal(readOk1.text, "ORIG-R2");

    // Identical duplicate sync_config must NOT trigger redundant context_sync
    peer1.sendJson({
      type: "sync_config",
      connId: "c_r2_1",
      workspacesVersion: 1,
      mode: "auto",
      workspaces: [{ path: wsR2, enabled: true, readOnly: false }],
    });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(peer1.messages.filter((m) => m.type === "context_sync").length, ctxCountAfterV1);

    // Start slow async narrowing (v2: wsR2 readOnly:false), supersede with v3: [] BEFORE v2 resolves!
    slowOnceArmed = true;
    peer1.sendJson({
      type: "sync_config",
      connId: "c_r2_1",
      workspacesVersion: 2,
      mode: "auto",
      workspaces: [{ path: wsR2, enabled: true, readOnly: true }],
    });
    await slowEntered;
    // While v2 is applying: state.workspaces MUST be empty and hub management blocked (503)
    assert.deepEqual(handleR2.state.workspaces, []);
    const midApplyHub = await peer1.rpc({ type: "hub_upsert_server", serverId: "x", config: { transport: "http", url: "http://127.0.0.1:9/mcp" } });
    assert.equal(midApplyHub.ok, false);
    assert.equal(midApplyHub.meta?.status, 503);

    // Supersede with v3: []
    peer1.sendJson({
      type: "sync_config",
      connId: "c_r2_1",
      workspacesVersion: 3,
      mode: "auto",
      workspaces: [],
    });
    await new Promise((r) => setTimeout(r, 80));
    // Now release stale v2 -> MUST be discarded!
    releaseSlowNarrow?.();
    await new Promise((r) => setTimeout(r, 80));
    assert.deepEqual(handleR2.state.workspaces, [], "Superseded async narrow result must not resurrect wsR2");
    const afterEmptyRead = await peer1.rpc({ type: "tool_call", name: "read_file", args: { path: targetR2 } });
    assert.equal(afterEmptyRead.ok, false);

    // Invalid non-array workspaces triggers fail-closed state (503 on hub RPC, tool rejected)
    peer1.sendJson({
      type: "sync_config",
      connId: "c_r2_1",
      workspacesVersion: 4,
      mode: "auto",
      workspaces: "NOT_AN_ARRAY",
    });
    await new Promise((r) => setTimeout(r, 60));
    const failHub = await peer1.rpc({ type: "hub_upsert_server", serverId: "x", config: { transport: "http", url: "http://127.0.0.1:9/mcp" } });
    assert.equal(failHub.ok, false);
    assert.equal(failHub.meta?.status, 503);
    const failWrite = await peer1.rpc({ type: "tool_call", name: "write_file", args: { path: targetR2, content: "NO" } });
    assert.equal(failWrite.ok, false);
    assert.equal(await fs.readFile(targetR2, "utf-8"), "ORIG-R2");

    // Re-sync valid v5, then start slow v6, FORCE disconnect while v6 is pending, reconnect peer2,
    // send empty [] on peer2, then release stale v6 from peer1 -> MUST NOT leak into peer2!
    peer1.sendJson({
      type: "sync_config",
      connId: "c_r2_1",
      workspacesVersion: 5,
      mode: "auto",
      workspaces: [{ path: wsR2, enabled: true, readOnly: false }],
    });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal((await peer1.rpc({ type: "tool_call", name: "read_file", args: { path: targetR2 } })).ok, true);

    slowEntered = new Promise((r) => {
      slowEnteredResolve = r;
    });
    releaseSlowNarrow = null;
    slowOnceArmed = true;
    // Send v6 with a distinct scope (readOnly: true) so it enters slow narrowWorkspacesFn rather than duplicate fast path.
    peer1.sendJson({
      type: "sync_config",
      connId: "c_r2_1",
      workspacesVersion: 6,
      mode: "auto",
      workspaces: [{ path: wsR2, enabled: true, readOnly: true }],
    });
    await slowEntered;

    // Destroy peer1 -> triggers reconnect revocation
    peer1.socket.destroy();
    const waitStart = Date.now();
    while (gwR2.clients.length < 2 && Date.now() - waitStart < 5000) {
      await new Promise((r) => setTimeout(r, 30));
    }
    assert.ok(gwR2.clients.length >= 2, "Expected client reconnect");
    const peer2 = gwR2.clients[gwR2.clients.length - 1];
    // Wait for peer2 hello
    const helloWait = Date.now();
    while (!peer2.messages.some((m) => m.type === "hello") && Date.now() - helloWait < 5000) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.deepEqual(handleR2.state.workspaces, [], "Reconnect must clear old connection workspaces");
    assert.equal(handleR2.state.mode, "readonly", "Reconnect must reset mode to readonly until sync_config");
    assert.equal(peer2.messages.filter((m) => m.type === "context_sync").length, 0);

    // Release stale v6 from peer1 while peer2 hasn't synced yet -> MUST be discarded!
    releaseSlowNarrow?.();
    await new Promise((r) => setTimeout(r, 80));
    assert.deepEqual(handleR2.state.workspaces, [], "Stale async narrowing from old socket must not leak into new connection");

    // Hub management still blocked (503) on peer2 before its own sync_config
    const p2PreHub = await peer2.rpc({ type: "hub_upsert_server", serverId: "x", config: { transport: "http", url: "http://127.0.0.1:9/mcp" } });
    assert.equal(p2PreHub.ok, false);
    assert.equal(p2PreHub.meta?.status, 503);

    // Now peer2 syncs readonly mode + wsR2 -> write blocked, read allowed, file bytes intact!
    peer2.sendJson({
      type: "sync_config",
      connId: "c_r2_2",
      workspacesVersion: 1,
      mode: "readonly",
      workspaces: [{ path: wsR2, enabled: true, readOnly: false }],
    });
    await new Promise((r) => setTimeout(r, 120));
    const p2Read = await peer2.rpc({ type: "tool_call", name: "read_file", args: { path: targetR2 } });
    assert.equal(p2Read.ok, true);
    assert.equal(p2Read.text, "ORIG-R2");
    const p2Write = await peer2.rpc({ type: "tool_call", name: "write_file", args: { path: targetR2, content: "NO" } });
    assert.equal(p2Write.ok, false);
    assert.equal(await fs.readFile(targetR2, "utf-8"), "ORIG-R2");
    assert.equal(connectCount, 1);
  } finally {
    releaseSlowNarrow?.();
    if (handleR2) await handleR2.stop();
    await gwR2.close();
  }

  console.log("[PASS] 6. strict local config, empty-list parity, replay expiry/cap & reconnect/race lifecycle");
}

// =========================================================================
// Test 7: Strict JSON boolean validation for upsertServer `enabled` field
//         (pure synthetic mocks — zero external processes, zero credentials)
// =========================================================================
async function testUpsertServerStrictEnabledBoolean(tmpDir) {
  const cfgPath = path.join(tmpDir, "strict-enabled-servers.json");
  const initialServers = {
    off_ego: {
      enabled: false,
      engine: "ego",
      profileMode: "isolated",
      profileId: "SynthProfile",
      allowPersonalProfile: false,
      cliCommand: "nonexistent-never-spawn",
      toolPrefix: "ego_off__",
      approvalPolicy: "always",
      strictAllowlist: true,
      allowedDomains: [],
    },
    on_ego: {
      enabled: true,
      engine: "ego",
      profileMode: "isolated",
      profileId: "SynthProfile",
      allowPersonalProfile: false,
      cliCommand: "nonexistent-never-spawn",
      toolPrefix: "ego_on__",
      approvalPolicy: "always",
      strictAllowlist: true,
      allowedDomains: [],
    },
    off_stdio: {
      enabled: false,
      transport: "stdio",
      command: "nonexistent-never-spawn",
      args: [],
      toolPrefix: "off_s__",
    },
    on_stdio: {
      enabled: true,
      transport: "stdio",
      command: "nonexistent-never-spawn",
      args: [],
      toolPrefix: "on_s__",
    },
    off_http: {
      enabled: false,
      transport: "http",
      url: "http://127.0.0.1:9/mcp",
      toolPrefix: "off_h__",
    },
    on_http: {
      enabled: true,
      transport: "http",
      url: "http://127.0.0.1:9/mcp",
      toolPrefix: "on_h__",
    },
  };
  const initialDisk = JSON.stringify({ servers: initialServers }, null, 2) + "\n";
  await fs.writeFile(cfgPath, initialDisk, "utf-8");

  const hub = new McpHub({ configPath: cfgPath, projectRoot: tmpDir, stateDir: tmpDir });
  let persistCalls = 0;
  let startCalls = 0;
  let stopCalls = 0;
  const startArgs = [];

  for (const [id, entry] of Object.entries(initialServers)) {
    hub.rawServers.set(id, JSON.parse(JSON.stringify(entry)));
    hub.serverRuntime.set(id, {
      status: entry.enabled ? "running" : "disabled",
      error: "",
      warning: "",
      toolCount: 0,
    });
  }

  hub._persistRawConfig = async () => {
    persistCalls++;
    const body = JSON.stringify({ servers: Object.fromEntries(hub.rawServers.entries()) }, null, 2) + "\n";
    await fs.writeFile(cfgPath, body, "utf-8");
    return cfgPath;
  };
  hub._startSingleServer = async (id, entry) => {
    startCalls++;
    startArgs.push({ id, enabled: entry.enabled });
    hub.serverRuntime.set(id, {
      status: entry.enabled === false ? "disabled" : "running",
      error: "",
      warning: "",
      toolCount: 0,
    });
  };
  hub._stopSingleServer = async () => {
    stopCalls++;
  };

  const snapState = () => ({
    raw: JSON.stringify(Object.fromEntries(hub.rawServers.entries())),
    runtime: JSON.stringify(Object.fromEntries(hub.serverRuntime.entries())),
  });
  const baseSnap = snapState();

  const invalidValues = ["true", "false", "1", "0", "", 1, 0, null, {}, []];
  const targets = [
    ["off_ego", {}],
    ["on_ego", {}],
    ["off_stdio", {}],
    ["on_stdio", {}],
    ["off_http", {}],
    ["on_http", {}],
    ["new_http", { transport: "http", url: "http://127.0.0.1:9/mcp" }],
  ];

  // 7a) Every non-boolean `enabled` must return explicit 400 with zero side effects (remote & local)
  for (const remote of [true, false]) {
    for (const [serverId, extra] of targets) {
      for (const badVal of invalidValues) {
        const res = await hub.upsertServer(serverId, { ...extra, enabled: badVal }, { remote });
        assert.equal(res.ok, false, `Expected failure for ${serverId} remote=${remote} enabled=${JSON.stringify(badVal)}`);
        assert.equal(res.status, 400, `Expected 400 for ${serverId} remote=${remote} enabled=${JSON.stringify(badVal)}, got ${res.status} (${res.error})`);
        assert.match(res.error, /enabled must be a boolean/i);
      }
      const inheritedBad = Object.assign(Object.create({ enabled: "true" }), extra);
      const resInh = await hub.upsertServer(serverId, inheritedBad, { remote });
      assert.equal(resInh.ok, false);
      assert.equal(resInh.status, 400);
      assert.match(resInh.error, /enabled must be a boolean/i);
    }
  }
  assert.equal(persistCalls, 0, "Invalid enabled values must never persist");
  assert.equal(startCalls, 0, "Invalid enabled values must never trigger start");
  assert.equal(stopCalls, 0, "Invalid enabled values must never trigger stop");
  assert.deepEqual(snapState(), baseSnap, "Invalid enabled values must not mutate rawServers or runtime");
  assert.equal(await fs.readFile(cfgPath, "utf-8"), initialDisk, "servers.json must remain byte-identical");

  // 7b) Default (omitted / undefined) semantics preserved
  const createDefault = await hub.upsertServer(
    "new_http_default",
    { transport: "http", url: "http://127.0.0.1:9/mcp" },
    { remote: true }
  );
  assert.equal(createDefault.ok, true, createDefault.error);
  assert.equal(hub.rawServers.get("new_http_default")?.enabled, true);

  const keepOffHttp = await hub.upsertServer("off_http", { timeoutSec: 45, enabled: undefined }, { remote: true });
  assert.equal(keepOffHttp.ok, true, keepOffHttp.error);
  assert.equal(hub.rawServers.get("off_http")?.enabled, false);

  const keepOnHttp = await hub.upsertServer("on_http", { timeoutSec: 45 }, { remote: true });
  assert.equal(keepOnHttp.ok, true, keepOnHttp.error);
  assert.equal(hub.rawServers.get("on_http")?.enabled, true);

  const keepOffEgo = await hub.upsertServer("off_ego", { timeoutSec: 45 }, { remote: true });
  assert.equal(keepOffEgo.ok, true, keepOffEgo.error);
  assert.equal(hub.rawServers.get("off_ego")?.enabled, false);

  // 7c) Valid true/false regressions (remote cannot re-enable ego/stdio, can disable; local can toggle both)
  const pBefore = persistCalls;
  const sBefore = startCalls;
  assert.equal((await hub.upsertServer("off_ego", { enabled: true }, { remote: true })).status, 403);
  assert.equal((await hub.upsertServer("off_stdio", { enabled: true }, { remote: true })).status, 403);
  assert.equal(persistCalls, pBefore);
  assert.equal(startCalls, sBefore);

  assert.equal((await hub.upsertServer("on_ego", { enabled: false }, { remote: true })).ok, true);
  assert.equal(hub.rawServers.get("on_ego")?.enabled, false);
  assert.equal((await hub.upsertServer("on_stdio", { enabled: false }, { remote: true })).ok, true);
  assert.equal(hub.rawServers.get("on_stdio")?.enabled, false);
  assert.equal((await hub.upsertServer("on_http", { enabled: false }, { remote: true })).ok, true);
  assert.equal(hub.rawServers.get("on_http")?.enabled, false);
  assert.equal((await hub.upsertServer("off_http", { enabled: true }, { remote: true })).ok, true);
  assert.equal(hub.rawServers.get("off_http")?.enabled, true);

  // Built-in ego stays protected against upsertServer re-enable (must edit local servers.json),
  // whereas local stdio toggle (true/false) and ego disable (false) succeed.
  assert.equal((await hub.upsertServer("off_ego", { enabled: true }, { remote: false })).status, 403);
  assert.equal(hub.rawServers.get("off_ego")?.enabled, false);
  assert.equal((await hub.upsertServer("off_stdio", { enabled: true }, { remote: false })).ok, true);
  assert.equal(hub.rawServers.get("off_stdio")?.enabled, true);
  assert.equal((await hub.upsertServer("off_stdio", { enabled: false }, { remote: false })).ok, true);
  assert.equal(hub.rawServers.get("off_stdio")?.enabled, false);
  assert.equal(stopCalls, 0);

  console.log("[PASS] 7. upsertServer strict JSON boolean validation for enabled (synthetic mock)");
}

function extractFunctionSource(source, fnName) {
  const marker = `function ${fnName}(`;
  const start = source.indexOf(marker);
  assert.ok(start >= 0, `Could not find ${marker} in console.js`);
  const braceStart = source.indexOf("{", start);
  assert.ok(braceStart >= 0, `Could not find body brace for ${fnName}`);
  let depth = 0;
  let quote = "";
  let escaped = false;
  for (let i = braceStart; i < source.length; i++) {
    const ch = source[i];
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        quote = "";
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  throw new Error(`Unclosed function body for ${fnName}`);
}

// =========================================================================
// Test 8: Approval policy defaults (Context7, new HTTP/SSE/API, blank modal,
//         presets, reset) and legacy omitted/explicit/always/stdio/builtin preservation
// =========================================================================
async function testApprovalPolicyDefaultsAndLegacyPreservation(tmpDir) {
  // 8a) servers.example.json: Context7 stays disabled with approvalPolicy='auto'
  const exampleRaw = JSON.parse(await fs.readFile(path.join(ROOT, "servers.example.json"), "utf-8"));
  assert.equal(exampleRaw.servers?.context7?.enabled, false, "context7 example must stay disabled");
  assert.equal(exampleRaw.servers?.context7?.approvalPolicy, "auto", "context7 example must default to auto");
  assert.equal(exampleRaw.servers?.playwright?.enabled, false);
  assert.equal(exampleRaw.servers?.playwright?.approvalPolicy, "auto");
  assert.equal(exampleRaw.servers?.playwright_cdp?.enabled, false);
  assert.equal(exampleRaw.servers?.playwright_cdp?.approvalPolicy, "auto");
  assert.equal(exampleRaw.servers?.ego?.enabled, false);
  assert.equal(exampleRaw.servers?.ego?.approvalPolicy, "always");

  // 8b) Real McpHub.upsertServer disk persistence with stubbed _startSingleServer (zero external processes/network)
  const cfgPath = path.join(tmpDir, "policy-defaults-servers.json");
  const initialDiskObj = {
    servers: {
      legacy_http: {
        enabled: true,
        transport: "http",
        url: "http://127.0.0.1:9/mcp",
        toolPrefix: "lh__",
        timeoutSec: 30,
      },
      legacy_stdio: {
        enabled: true,
        transport: "stdio",
        command: "nonexistent-never-spawn",
        args: [],
        toolPrefix: "ls__",
        timeoutSec: 30,
      },
      legacy_pw: {
        enabled: true,
        engine: "inprocess",
        command: "nonexistent-never-spawn",
        args: ["--browser", "chrome"],
        toolPrefix: "pw__",
        timeoutSec: 30,
      },
      explicit_bypass_http: {
        enabled: true,
        transport: "http",
        url: "http://127.0.0.1:9/mcp",
        toolPrefix: "eb__",
        approvalPolicy: "bypass",
        timeoutSec: 30,
      },
      explicit_auto_http: {
        enabled: true,
        transport: "http",
        url: "http://127.0.0.1:9/mcp",
        toolPrefix: "ea__",
        approvalPolicy: "auto",
        timeoutSec: 30,
      },
      explicit_always_http: {
        enabled: true,
        transport: "http",
        url: "http://127.0.0.1:9/mcp",
        toolPrefix: "al__",
        approvalPolicy: "always",
        timeoutSec: 30,
      },
      ego_srv: {
        enabled: false,
        engine: "ego",
        profileMode: "isolated",
        profileId: "SynthProfile",
        allowPersonalProfile: false,
        cliCommand: "nonexistent-never-spawn",
        toolPrefix: "ego__",
        approvalPolicy: "always",
        strictAllowlist: true,
        allowedDomains: [],
      },
    },
  };
  await fs.writeFile(cfgPath, JSON.stringify(initialDiskObj, null, 2) + "\n", "utf-8");

  const hub = new McpHub({ configPath: cfgPath, projectRoot: tmpDir, stateDir: tmpDir });
  for (const [id, entry] of Object.entries(initialDiskObj.servers)) {
    hub.rawServers.set(id, JSON.parse(JSON.stringify(entry)));
    hub.serverRuntime.set(id, {
      status: entry.enabled === false ? "disabled" : "running",
      error: "",
      warning: "",
      toolCount: 0,
    });
  }
  hub._startSingleServer = async (id, entry) => {
    hub.serverRuntime.set(id, {
      status: entry.enabled === false ? "disabled" : "running",
      error: "",
      warning: "",
      toolCount: 0,
    });
  };
  hub._stopSingleServer = async () => {};

  const readPersisted = async () => JSON.parse(await fs.readFile(cfgPath, "utf-8")).servers;

  // Create HTTP, SSE (remote) and stdio (local) omitting approvalPolicy -> MUST persist 'auto'
  const addHttpAuto = await hub.upsertServer(
    "new_http_auto",
    { enabled: true, transport: "http", url: "http://127.0.0.1:9/mcp" },
    { remote: true }
  );
  assert.equal(addHttpAuto.ok, true, addHttpAuto.error);

  const addSseAuto = await hub.upsertServer(
    "new_sse_auto",
    { enabled: true, transport: "sse", url: "http://127.0.0.1:9/sse" },
    { remote: true }
  );
  assert.equal(addSseAuto.ok, true, addSseAuto.error);

  const addLocalStdioAuto = await hub.upsertServer(
    "new_stdio_auto",
    { enabled: true, transport: "stdio", command: "nonexistent-never-spawn", args: [] },
    { remote: false }
  );
  assert.equal(addLocalStdioAuto.ok, true, addLocalStdioAuto.error);

  // Explicit bypass / always on create MUST be preserved
  const addHttpBypass = await hub.upsertServer(
    "new_http_bypass",
    { enabled: true, transport: "http", url: "http://127.0.0.1:9/mcp", approvalPolicy: "bypass" },
    { remote: true }
  );
  assert.equal(addHttpBypass.ok, true, addHttpBypass.error);

  const addHttpAlways = await hub.upsertServer(
    "new_http_always",
    { enabled: true, transport: "http", url: "http://127.0.0.1:9/mcp", approvalPolicy: "always" },
    { remote: true }
  );
  assert.equal(addHttpAlways.ok, true, addHttpAlways.error);

  // Edit existing legacy omitted-policy, explicit, always, stdio, builtin & ego WITHOUT approvalPolicy
  assert.equal((await hub.upsertServer("legacy_http", { timeoutSec: 55 }, { remote: true })).ok, true);
  assert.equal((await hub.upsertServer("legacy_stdio", { timeoutSec: 55 }, { remote: false })).ok, true);
  assert.equal((await hub.upsertServer("legacy_pw", { timeoutSec: 55 }, { remote: false })).ok, true);
  assert.equal((await hub.upsertServer("explicit_bypass_http", { timeoutSec: 55 }, { remote: true })).ok, true);
  assert.equal((await hub.upsertServer("explicit_auto_http", { timeoutSec: 55 }, { remote: true })).ok, true);
  assert.equal((await hub.upsertServer("explicit_always_http", { timeoutSec: 55 }, { remote: true })).ok, true);
  assert.equal((await hub.upsertServer("ego_srv", { timeoutSec: 55 }, { remote: true })).ok, true);

  // Downgrades remain blocked with 403
  assert.equal((await hub.upsertServer("explicit_auto_http", { approvalPolicy: "bypass" }, { remote: true })).status, 403);
  assert.equal((await hub.upsertServer("explicit_always_http", { approvalPolicy: "auto" }, { remote: true })).status, 403);
  assert.equal((await hub.upsertServer("ego_srv", { approvalPolicy: "auto" }, { remote: true })).status, 403);

  const saved = await readPersisted();
  assert.equal(saved.new_http_auto.approvalPolicy, "auto");
  assert.equal(saved.new_sse_auto.approvalPolicy, "auto");
  assert.equal(saved.new_stdio_auto.approvalPolicy, "auto");
  assert.equal(saved.new_http_bypass.approvalPolicy, "bypass");
  assert.equal(saved.new_http_always.approvalPolicy, "always");

  // Existing legacy omitted-policy configs must NOT be silently rewritten on disk
  assert.equal(Object.prototype.hasOwnProperty.call(saved.legacy_http, "approvalPolicy"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(saved.legacy_stdio, "approvalPolicy"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(saved.legacy_pw, "approvalPolicy"), false);
  assert.equal(saved.explicit_bypass_http.approvalPolicy, "bypass");
  assert.equal(saved.explicit_auto_http.approvalPolicy, "auto");
  assert.equal(saved.explicit_always_http.approvalPolicy, "always");
  assert.equal(saved.ego_srv.approvalPolicy, "always");

  const summaryById = new Map(hub.getConfiguredServersSummary().map((s) => [s.serverId, s]));
  assert.equal(summaryById.get("new_http_auto").approvalPolicy, "auto");
  assert.equal(summaryById.get("new_http_bypass").approvalPolicy, "bypass");
  assert.equal(summaryById.get("legacy_http").approvalPolicy, "bypass");
  assert.equal(summaryById.get("legacy_stdio").approvalPolicy, "bypass");
  assert.equal(summaryById.get("legacy_pw").approvalPolicy, "bypass");
  assert.equal(summaryById.get("explicit_auto_http").approvalPolicy, "auto");
  assert.equal(summaryById.get("explicit_always_http").approvalPolicy, "always");
  assert.equal(summaryById.get("ego_srv").approvalPolicy, "always");

  // 8c) HTML default & copy verification (no browser)
  const html = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf-8");
  const selectMatch = html.match(/<select[^>]*id="extSrvApproval"[^>]*>([\s\S]*?)<\/select>/i);
  assert.ok(selectMatch, "Missing #extSrvApproval select in public/index.html");
  const selectBody = selectMatch[1];
  const autoOptMatch = selectBody.match(/<option[^>]*value="auto"[^>]*>([^<]*)<\/option>/i);
  const bypassOptMatch = selectBody.match(/<option[^>]*value="bypass"[^>]*>([^<]*)<\/option>/i);
  assert.ok(autoOptMatch, "Missing auto option in #extSrvApproval");
  assert.match(autoOptMatch[0], /\bselected\b/i, "auto option must be selected by default in HTML");
  assert.ok(bypassOptMatch && !/\bselected\b/i.test(bypassOptMatch[0]), "bypass option must not be selected by default");
  assert.match(autoOptMatch[1], /全局|覆盖|强制/, "auto option text should clarify global/override/mandatory rules");

  // 8d) UI dialog logic via direct ESM import of public/console-external.js (blank add, quick preset, direct preset, edit legacy, close reset)
  const { createExternalMcpController } = await import("../public/console-external.js");
  const elements = new Map();
  const makeEl = (id, defaults = {}) => {
    const classSet = new Set(defaults.classes || []);
    const el = {
      id,
      value: defaults.value ?? "",
      defaultValue: defaults.value ?? "",
      checked: Boolean(defaults.checked),
      defaultChecked: Boolean(defaults.checked),
      readOnly: false,
      disabled: false,
      textContent: "",
      children: [],
      attributes: new Map(),
      classList: {
        add: (...cls) => cls.forEach((c) => classSet.add(c)),
        remove: (...cls) => cls.forEach((c) => classSet.delete(c)),
        toggle: (c, force) => {
          const on = force === undefined ? !classSet.has(c) : Boolean(force);
          if (on) classSet.add(c);
          else classSet.delete(c);
          return on;
        },
        contains: (c) => classSet.has(c),
      },
      setAttribute: (k, v) => el.attributes.set(k, String(v)),
      removeAttribute: (k) => el.attributes.delete(k),
      appendChild: (c) => { el.children.push(c); return c; },
      addEventListener: () => {},
      replaceChildren: (...nodes) => { el.children = nodes; },
      focus: () => {},
      showModal: () => { el.open = true; },
      reset: () => {
        for (const field of elements.values()) {
          if (field.isFormField) {
            field.value = field.defaultValue;
            field.checked = field.defaultChecked;
          }
        }
      },
    };
    elements.set(id, el);
    return el;
  };

  makeEl("extServerDialog");
  makeEl("extServerForm");
  makeEl("extPresetBar");
  makeEl("extSrvDialogTitle");
  makeEl("extSrvId", { value: "" }).isFormField = true;
  makeEl("extSrvPrefix", { value: "" }).isFormField = true;
  makeEl("extSrvTransport", { value: "stdio" }).isFormField = true;
  makeEl("extSrvExposure", { value: "catalog" }).isFormField = true;
  makeEl("extSrvApproval", { value: "auto" }).isFormField = true;
  makeEl("extSrvTimeout", { value: "60" }).isFormField = true;
  makeEl("extSrvEnabled", { checked: true }).isFormField = true;
  makeEl("extSrvCommand", { value: "" }).isFormField = true;
  makeEl("extSrvArgs", { value: "" }).isFormField = true;
  makeEl("extSrvCwd", { value: "" }).isFormField = true;
  makeEl("extSrvUrl", { value: "" }).isFormField = true;
  makeEl("extKvRows");
  makeEl("extSrvFormErr");
  makeEl("extContext7Guide");
  makeEl("extStdioFields");
  makeEl("extHttpFields");
  makeEl("extKvHeading");
  makeEl("extExistingKeysList");

  const prevDocDesc = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", {
    configurable: true,
    writable: true,
    enumerable: true,
    value: {
      getElementById: (id) => elements.get(id) || null,
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: (tag) => makeEl(tag),
      createDocumentFragment: () => ({ children: [], appendChild(c) { this.children.push(c); return c; } }),
    },
  });
  const extCtrl = createExternalMcpController({
    api: async () => ({}),
    getCurrentState: () => null,
    captureActionContext: () => ({ deviceId: "dev_ui_test", seq: 1 }),
    isSameActionContext: () => true,
    renderState: () => {},
    showToast: () => {},
    openDialogModal: (dlg) => { dlg.removeAttribute("data-closing"); dlg.showModal(); },
    closeDialogAnimated: async () => {},
    supportsTopLayerExit: () => false,
  });
  const sandbox = {
    openExtServerDialog: (srv, preset) => extCtrl.openExtServerDialog(srv, preset),
    applyContext7Preset: () => extCtrl.applyContext7Preset(),
    __closeDialog: () => extCtrl.handleCloseDialog(elements.get("extServerDialog")),
  };
  try {
  // Blank add modal defaults to auto
  sandbox.openExtServerDialog(null);
  assert.equal(elements.get("extSrvApproval").value, "auto", "Blank add modal must default to auto");

  // User explicitly chooses bypass and closes -> reset returns default auto
  elements.get("extSrvApproval").value = "bypass";
  sandbox.__closeDialog();
  assert.equal(elements.get("extSrvApproval").value, "auto", "Closing modal must reset approvalPolicy back to auto");

  // Quick Context7 preset defaults to auto (and HTTP + context7 URL + enabled)
  sandbox.openExtServerDialog(null, "context7");
  assert.equal(elements.get("extSrvId").value, "context7");
  assert.equal(elements.get("extSrvTransport").value, "http");
  assert.equal(elements.get("extSrvUrl").value, "https://mcp.context7.com/mcp");
  assert.equal(elements.get("extSrvEnabled").checked, true);
  assert.equal(elements.get("extSrvApproval").value, "auto", "Quick Context7 preset must default to auto");

  // Clicking preset after selecting bypass resets back to auto
  elements.get("extSrvApproval").value = "bypass";
  sandbox.applyContext7Preset();
  assert.equal(elements.get("extSrvApproval").value, "auto", "Direct Context7 preset button must set auto");

  // Edit modes preserve explicit bypass / always and legacy omitted-policy (bypass)
  sandbox.openExtServerDialog({ serverId: "exp_b", transport: "http", url: "http://127.0.0.1:9/mcp", approvalPolicy: "bypass" });
  assert.equal(elements.get("extSrvApproval").value, "bypass");
  sandbox.openExtServerDialog({ serverId: "exp_a", transport: "http", url: "http://127.0.0.1:9/mcp", approvalPolicy: "always" });
  assert.equal(elements.get("extSrvApproval").value, "always");
  sandbox.openExtServerDialog({ serverId: "leg_http", transport: "http", url: "http://127.0.0.1:9/mcp" });
  assert.equal(elements.get("extSrvApproval").value, "bypass", "Legacy edit without approvalPolicy must preserve bypass view");
  } finally {
    if (!prevDocDesc) delete globalThis.document;
    else Object.defineProperty(globalThis, "document", prevDocDesc);
  }

  console.log("[PASS] 8. approvalPolicy defaults (auto) & legacy config preservation (example/API/UI)");
}

async function main() {
  const tmpDir = await createTempDir("run");
  try {
    await testSharedPolicyAndReadonlyTightening(tmpDir);
    await testLocalWorkspaceCeilingAndNarrowing(tmpDir);
    await testHostCommandDisableAndDiagnosticsAuth(tmpDir);
    await testHubRemoteAuthorityAndMandatoryApproval(tmpDir);
    await testRunClientAuthority(tmpDir);
    await testRound2SessionConfigAndReplay(tmpDir);
    await testUpsertServerStrictEnabledBoolean(tmpDir);
    await testApprovalPolicyDefaultsAndLegacyPreservation(tmpDir);
    console.log("\nALL S1 LOCAL AUTHORITY TESTS PASSED!");
  } finally {
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("\nLOCAL AUTHORITY TEST FAILED:", err);
  stopToolsSubsystem();
  process.exit(1);
});
