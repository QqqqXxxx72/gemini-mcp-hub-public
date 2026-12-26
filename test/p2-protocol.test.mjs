// Phase 2 regression tests: P2-01 (console rollback error truth), P2-02 (batch whole-rollback & DO diff schema),
// P2-03 (browser engine cancellation & timeout), P2-04 (HTTP/SSE MCP strict JSON-RPC validation),
// P2-05 (verify_timeout_sec / batch_tools timeout budgets & 38s job escalation),
// S3-MATRIX (non-native external command approval matrix in Auto/ReadOnly & native safe bypass).

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { FakeConsoleWs, createConsoleHarness, makeJsonRes } from "./helpers/mock-dom.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { InProcessBrowserServer } from "../client/browser-engine.mjs";
import { HttpMcpServer } from "../client/http-mcp.mjs";
import { normalizeMcpContent } from "../client/mcp-hub.mjs";

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function getLatestToasts(doc) {
  const region = doc.getElementById("toastRegion");
  return (region?.children || []).map((t) => ({
    text: t.children?.[0]?.textContent || t.textContent || "",
    isError: t.classList?.contains("is-error") || false,
    close: () => t.querySelector(".toast-close")?.dispatchEvent({ type: "click" }),
  }));
}

async function clearToasts(doc) {
  for (const t of [...(doc.getElementById("toastRegion")?.children || [])]) {
    await t.querySelector(".toast-close")?.dispatchEvent({ type: "click" });
  }
}

async function testP2_01_ConsoleRollbackFailureTruth() {
  // 1) DO rollbackCheckpoint must return error field when client ok=false
  const doHost = await createTestRelayHub({ deviceId: "dev_p201", mode: "auto" });
  try {
    doHost.attachClient({
      onSend(msg, _raw, ws) {
        if (msg?.type === "tool_call") {
          setTimeout(() => {
            void doHost.hub.webSocketMessage(
              ws,
              JSON.stringify({
                type: "tool_result",
                id: msg.id,
                ok: false,
                text: "Error: Current file exceeds 5 MiB limit.",
                meta: {},
              })
            );
          }, 5);
        }
      },
    });
    const rbFail = await doHost.hub.rollbackCheckpoint("chk_fail01");
    assert.equal(rbFail.ok, false);
    assert.equal(rbFail.status, 400);
    assert.match(String(rbFail.error || ""), /5 MiB/i, "DO rollbackCheckpoint must include descriptive error on failure");
  } finally {
    doHost.cleanup();
  }

  // 2) Console rollbackCheckpoint error truth across HTTP 400(no error field), 200 ok:false, 500 non-JSON, network reject, and 200 ok:true
  let nextRollbackHandler = async () => makeJsonRes({ ok: true, checkpointId: "chk_undo" }, 200);
    const devState = {
    device: { device_id: "dev_p201", name: "Rollback Box", gateway_token: "tok_rb" },
    state: {
      online: true,
      deviceName: "Rollback Box",
      mode: "auto",
      ocrMode: "off",
      workspaces: [{ path: "C:\\ws", enabled: true, readOnly: false }],
      domainPolicy: { blockedDomains: [], allowedDomains: [], strictAllowlist: false },
      externalToolsState: [],
      externalServersState: [],
      approvals: [],
      commands: [],
      diffs: [
        {
          id: "dif_1",
          tool: "edit_file",
          file_path: "a.txt",
          diff_text: "@@ -1 +1 @@\n-old\n+new",
          checkpoint_id: "chk_abc123",
          created_at: Date.now(),
        },
      ],
      jobs: [],
    },
  };

  const harness = await createConsoleHarness({
    WebSocketImpl: FakeConsoleWs,
    fetchImpl: async (url, opts = {}) => {
      const u = String(url);
      if (u === "/api/admin/devices") {
        return makeJsonRes({ devices: [{ device_id: "dev_p201", name: "Rollback Box" }] });
      }
      if (u.startsWith("/api/admin/devices/dev_p201?meta=1")) {
        return makeJsonRes(devState);
      }
      if (u === "/api/admin/devices/dev_p201/rollback" && opts.method === "POST") {
        return await nextRollbackHandler(JSON.parse(opts.body || "{}"));
      }
      return makeJsonRes({ ok: true });
    },
  });

  try {
    await harness.mount("p201");
    await wait(30);
    const diffList = harness.doc.getElementById("diffList");
    const btn = diffList.querySelector("button[data-rollback-id]");
    assert.ok(btn, "Single-file rollback button must render");

    const triggerClick = async () => {
      await clearToasts(harness.doc);
      await diffList.dispatchEvent({ type: "click", target: btn });
      await wait(30);
      return getLatestToasts(harness.doc);
    };

    // Case A: HTTP 400 with { ok: false, text: "Error: Snapshot missing" } and NO error field
    nextRollbackHandler = async () => makeJsonRes({ ok: false, text: "Error: Snapshot missing" }, 400);
    let toasts = await triggerClick();
    assert.ok(toasts.length >= 1);
    assert.equal(toasts.at(-1).isError, true, "HTTP 400 ok:false without error field must show error toast");
    assert.doesNotMatch(toasts.at(-1).text, /已回滚/);
    assert.match(toasts.at(-1).text, /Snapshot missing/);
    assert.equal(btn.disabled, false);

    // Case B: HTTP 200 with { ok: false, text: "Error: Conflict modified externally" }
    nextRollbackHandler = async () => makeJsonRes({ ok: false, text: "Error: Conflict modified externally" }, 200);
    toasts = await triggerClick();
    assert.equal(toasts.at(-1).isError, true, "HTTP 200 ok:false must show error toast, never false success");
    assert.doesNotMatch(toasts.at(-1).text, /已回滚/);
    assert.equal(btn.disabled, false);

    // Case C: HTTP 500 non-JSON HTML / plain text
    nextRollbackHandler = async () => ({
      ok: false,
      status: 500,
      headers: { get: () => "text/plain" },
      text: async () => "Internal Worker Error",
      json: async () => {
        throw new SyntaxError("Unexpected token I");
      },
    });
    toasts = await triggerClick();
    assert.equal(toasts.at(-1).isError, true);
    assert.doesNotMatch(toasts.at(-1).text, /SyntaxError|Unexpected token/);
    assert.match(toasts.at(-1).text, /500|Internal Worker Error/);
    assert.equal(btn.disabled, false);

    // Case D: Network rejection
    nextRollbackHandler = async () => {
      throw new TypeError("Failed to fetch");
    };
    toasts = await triggerClick();
    assert.equal(toasts.at(-1).isError, true);
    assert.match(toasts.at(-1).text, /Failed to fetch/);
    assert.equal(btn.disabled, false);

    // Case E: True success HTTP 200 { ok: true, checkpointId: "chk_undo" }
    nextRollbackHandler = async () => makeJsonRes({ ok: true, checkpointId: "chk_undo" }, 200);
    toasts = await triggerClick();
    assert.equal(toasts.at(-1).isError, false);
    assert.match(toasts.at(-1).text, /已回滚:\s*a\.txt/);
    assert.equal(btn.disabled, false);
  } finally {
    await clearToasts(harness.doc);
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" });
    await wait(20);
    harness.restore();
  }
  console.log("[PASS] P2-01 Console rollback failure truth & DO error payload");
}

async function testP2_02_BatchDiffWholeRollback() {
  // 1) Client executeTool edit_files_batch + checkpoints restore_batch
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-p202-"));
  const stateDir = path.join(tmpDir, ".state");
  const wsDir = path.join(tmpDir, "ws");
  await fs.mkdir(wsDir, { recursive: true });
  const aPath = path.join(wsDir, "a.txt");
  const bPath = path.join(wsDir, "b.txt");
  await fs.writeFile(aPath, "A0\nkeep\n", "utf8");
  await fs.writeFile(bPath, "B0\nkeep\n", "utf8");

  const chkDir = path.join(stateDir, "checkpoints");
  const state = { workspaces: [{ path: wsDir, enabled: true, readOnly: false }], checkpointsDir: chkDir };

  try {
    const batchRes = await executeTool(
      "edit_files_batch",
      {
        files: [
          { path: "a.txt", target: "A0", replacement: "A1" },
          { path: "b.txt", target: "B0", replacement: "B1" },
        ],
        summary: "two-file update",
      },
      state
    );
    assert.equal(batchRes.ok, true, batchRes.text);
    assert.match(String(batchRes.meta?.batchId || ""), /^btx_/);
    assert.equal(batchRes.meta?.files?.length, 2);
    const chks = batchRes.meta.files.map((f) => f.checkpointId);
    assert.equal(chks.length, 2);
    assert.equal(await fs.readFile(aPath, "utf8"), "A1\nkeep\n");
    assert.equal(await fs.readFile(bPath, "utf8"), "B1\nkeep\n");

    // Pre-flight check: if one file exceeds 5 MiB, restore_batch MUST fail before touching the other file
    await fs.writeFile(bPath, Buffer.alloc(5 * 1024 * 1024 + 32, "Z"));
    await assert.rejects(
      () =>
        executeTool(
          "checkpoints",
          { action: "restore_batch", checkpoint_ids: chks, batch_id: batchRes.meta.batchId },
          state
        ),
      /5 MiB|limit/i,
      "restore_batch must fail when any file exceeds 5 MiB"
    );
    assert.equal(await fs.readFile(aPath, "utf8"), "A1\nkeep\n", "a.txt must stay untouched when pre-flight fails");

    // Restore valid size on b.txt, then simulate mid-restore write failure via EACCES on rename to b.txt
    await fs.writeFile(bPath, "B1\nkeep\n", "utf8");
    const origRename = fs.rename;
    let renameCallsToB = 0;
    fs.rename = async (from, to) => {
      if (path.resolve(to) === path.resolve(bPath)) {
        renameCallsToB++;
        const err = new Error("Simulated EACCES on b.txt");
        err.code = "EACCES";
        throw err;
      }
      return origRename(from, to);
    };
    try {
      await assert.rejects(
        () =>
          executeTool(
            "checkpoints",
            { action: "restore_batch", checkpoint_ids: chks, batch_id: batchRes.meta.batchId },
            state
          ),
        /EACCES|reverted/i
      );
      assert.ok(renameCallsToB >= 1);
      assert.equal(await fs.readFile(aPath, "utf8"), "A1\nkeep\n", "Compensating rollback must restore a.txt on mid-batch restore error");
    } finally {
      fs.rename = origRename;
    }

    // Real whole-batch restore succeeds for both files
    const goodRestore = await executeTool(
      "checkpoints",
      { action: "restore_batch", checkpoint_ids: chks, batch_id: batchRes.meta.batchId },
      state
    );
    assert.equal(goodRestore.ok, true, goodRestore.text);
    assert.equal(await fs.readFile(aPath, "utf8"), "A0\nkeep\n");
    assert.equal(await fs.readFile(bPath, "utf8"), "B0\nkeep\n");
  } finally {
    await stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  // 2) DO diffs schema + _recordDiffIfPresent + batch rollbackCheckpoint
  const doHost = await createTestRelayHub({ deviceId: "dev_p202", mode: "auto" });
  try {
    const sentCalls = [];
    doHost.attachClient({
      onSend(msg, _raw, ws) {
        if (msg?.type === "tool_call") {
          sentCalls.push(msg);
          setTimeout(() => {
            void doHost.hub.webSocketMessage(
              ws,
              JSON.stringify({
                type: "tool_result",
                id: msg.id,
                ok: true,
                text: "Restored 2 files.",
                meta: {
                  files: [
                    { filePath: "a.txt", checkpointId: "chk_u1", diff: "--- a.txt" },
                    { filePath: "b.txt", checkpointId: "chk_u2", diff: "--- b.txt" },
                  ],
                },
              })
            );
          }, 5);
        }
      },
    });
    doHost.hub._recordDiffIfPresent("edit_files_batch", { summary: "2 files" }, {
      ok: true,
      meta: {
        batchId: "btx_99",
        filePath: "2 files",
        diff: "=== FILE 1 ===\n--- a.txt\n=== FILE 2 ===\n--- b.txt",
        checkpointId: "chk_b101",
        files: [
          { filePath: "a.txt", checkpointId: "chk_b101", diff: "--- a.txt" },
          { filePath: "b.txt", checkpointId: "chk_b102", diff: "--- b.txt" },
        ],
      },
    });
    const diffs = doHost.hub._queryDiffs();
    assert.equal(diffs.length, 1);
    assert.equal(diffs[0].batch_id, "btx_99");
    assert.ok(Array.isArray(diffs[0].batch_items), "DO diff must expose batch_items array");
    assert.deepEqual(
      diffs[0].batch_items.map((x) => [x.filePath, x.checkpointId]),
      [
        ["a.txt", "chk_b101"],
        ["b.txt", "chk_b102"],
      ]
    );

    const rbRes = await doHost.hub.rollbackCheckpoint({
      checkpointIds: ["chk_b101", "chk_b102"],
      batchId: "btx_99",
    });
    assert.equal(rbRes.ok, true, JSON.stringify(rbRes));
    const call = sentCalls.at(-1);
    assert.equal(call.name, "checkpoints");
    assert.equal(call.args.action, "restore_batch");
    assert.deepEqual(call.args.checkpoint_ids, ["chk_b101", "chk_b102"]);
  } finally {
    doHost.cleanup();
  }

  // 3) Console UI distinction: batch whole-rollback vs single-file rollback vs missing checkpoint vs legacy single diff
  const posted = [];
  const devState = {
    device: { device_id: "dev_p202", name: "Batch Console", gateway_token: "tok" },
    state: {
      online: true,
      deviceName: "Batch Console",
      mode: "auto",
      ocrMode: "off",
      workspaces: [{ path: "C:\\ws", enabled: true, readOnly: false }],
      domainPolicy: { blockedDomains: [], allowedDomains: [], strictAllowlist: false },
      externalToolsState: [],
      externalServersState: [],
      approvals: [],
      commands: [],
      diffs: [
        {
          id: "dif_batch1",
          tool: "edit_files_batch",
          file_path: "2 files (two-file update)",
          diff_text: "=== FILE 1 ===\n-A0\n+A1\n=== FILE 2 ===\n-B0\n+B1",
          checkpoint_id: "chk_b1",
          batch_id: "btx_10",
          batch_items: [
            { filePath: "a.txt", checkpointId: "chk_b1" },
            { filePath: "b.txt", checkpointId: "chk_b2" },
          ],
          created_at: Date.now(),
        },
        {
          id: "dif_partial",
          tool: "edit_files_batch",
          file_path: "2 files (partial missing)",
          diff_text: "...",
          checkpoint_id: "chk_p1",
          batch_id: "btx_partial",
          batch_items: [
            { filePath: "p1.txt", checkpointId: "chk_p1" },
            { filePath: "p2.txt", checkpointId: "" },
          ],
          created_at: Date.now() - 10,
        },
        {
          id: "dif_legacy",
          tool: "edit_file",
          file_path: "legacy.txt",
          diff_text: "@@ -1 +1 @@\n-x\n+y",
          checkpoint_id: "chk_leg1",
          created_at: Date.now() - 20,
        },
      ],
      jobs: [],
    },
  };

  const harness = await createConsoleHarness({
    WebSocketImpl: FakeConsoleWs,
    fetchImpl: async (url, opts = {}) => {
      const u = String(url);
      if (u === "/api/admin/devices") return makeJsonRes({ devices: [{ device_id: "dev_p202", name: "Batch Console" }] });
      if (u.startsWith("/api/admin/devices/dev_p202?meta=1")) return makeJsonRes(devState);
      if (u === "/api/admin/devices/dev_p202/rollback" && opts.method === "POST") {
        const body = JSON.parse(opts.body || "{}");
        posted.push(body);
        return makeJsonRes({ ok: true, checkpointIds: body.checkpointIds || [] });
      }
      return makeJsonRes({ ok: true });
    },
  });

  try {
    await harness.mount("p202");
    await wait(30);
    const diffList = harness.doc.getElementById("diffList");
    const items = diffList.children;
    assert.equal(items.length, 3);

    // Batch diff item renders whole-batch button AND per-file rollback items
    const batchBtn = items[0].querySelector("button[data-rollback-batch]");
    assert.ok(batchBtn, "Multi-file batch diff must render whole-batch rollback button");
    assert.match(batchBtn.textContent, /整批|全部/);
    const singleBtnsInBatch = items[0].querySelectorAll("button[data-rollback-id]");
    assert.equal(singleBtnsInBatch.length, 2, "Expanded/per-file list must offer each file's single rollback button");

    await diffList.dispatchEvent({ type: "click", target: batchBtn });
    await wait(30);
    assert.equal(posted.length, 1);
    assert.deepEqual(posted[0].checkpointIds, ["chk_b1", "chk_b2"]);
    assert.equal(posted[0].batchId, "btx_10");

    // Partial missing checkpoint diff: whole-batch button disabled/unavailable, single available file rollback remains enabled
    const partialBatchBtn = items[1].querySelector("button[data-rollback-batch]");
    if (partialBatchBtn) {
      assert.equal(partialBatchBtn.disabled, true, "Whole-batch button must be disabled when any file lacks checkpoint");
    }
    const partialSingleBtn = items[1].querySelector("button[data-rollback-id='chk_p1']");
    assert.ok(partialSingleBtn && !partialSingleBtn.disabled, "Available single file in partial batch can still roll back");

    // Legacy single-file diff without batch_items still renders single rollback button cleanly
    assert.equal(items[2].querySelector("button[data-rollback-batch]"), null);
    assert.ok(items[2].querySelector("button[data-rollback-id='chk_leg1']"));
  } finally {
    await clearToasts(harness.doc);
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" });
    await wait(20);
    harness.restore();
  }
  console.log("[PASS] P2-02 Batch diff whole-rollback & pre-flight safety");
}

async function testP2_03_BrowserCancelAndTimeout() {
  const srv = new InProcessBrowserServer("pw", {});
  let clicks = 0;
  let fills = 0;
  let waitCalls = 0;
  let closeCalled = 0;
  const fakeBrowser = {
    isConnected: () => true,
    close: async () => {
      closeCalled++;
    },
  };
  const fakePage = {
    isClosed: () => false,
    url: () => "https://example.com/",
    title: async () => "Example",
    locator(sel) {
      const target = String(sel);
      return {
        click: async () => {
          clicks++;
        },
        fill: async () => {
          fills++;
          await wait(60);
        },
        waitFor: async () => {},
        first() {
          return this;
        },
        async count() {
          return 1;
        },
        toString: () => target,
      };
    },
    getByText() {
      return {
        first: () => ({
          waitFor: async () => {
            await wait(300);
          },
        }),
      };
    },
    keyboard: { press: async () => {} },
  };
  srv.browser = fakeBrowser;
  srv.activePage = fakePage;
  srv._ensureBrowserAndPage = async () => fakePage;
  srv._captureSnapshotText = async () => "- button \"OK\" [ref=e1]";
  srv._lastSnapshots.set(fakePage, "- button \"OK\" [ref=e1]");

  // Track unhandled rejections to verify late errors are safely swallowed
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);

  try {
    // 1) Internal timeout MUST abort _execBatch so click step never executes after wait_for times out
    await assert.rejects(
      () =>
        srv.request(
          "tools/call",
          {
            name: "browser_batch",
            arguments: {
              steps: [
                { action: "wait_for", time: 0.25 },
                { action: "click", target: "e1" },
              ],
            },
          },
          40
        ),
      /timed out/i
    );
    await wait(320);
    assert.equal(clicks, 0, "Step 2 click MUST NOT run after step 1 wait_for times out");

    // 2) External AbortSignal + stop_on_error: false MUST still stop immediately and skip next step
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 30);
    await assert.rejects(
      () =>
        srv.request(
          "tools/call",
          {
            name: "browser_batch",
            arguments: {
              stop_on_error: false,
              steps: [
                { action: "wait_for", time: 0.3 },
                { action: "click", target: "e1" },
              ],
            },
          },
          5000,
          ac.signal
        ),
      /cancel|abort/i
    );
    await wait(320);
    assert.equal(clicks, 0, "Step 2 click MUST NOT run after external abort even when stop_on_error=false");

    // 3) browser_fill_form aborts between fields when signal is aborted
    fills = 0;
    const acFill = new AbortController();
    setTimeout(() => acFill.abort(), 35);
    await assert.rejects(
      () =>
        srv.request(
          "tools/call",
          {
            name: "browser_fill_form",
            arguments: {
              fields: [
                { target: "e1", value: "one" },
                { target: "e2", value: "two" },
                { target: "e3", value: "three" },
              ],
            },
          },
          5000,
          acFill.signal
        ),
      /cancel|abort/i
    );
    await wait(120);
    assert.ok(fills < 3, `browser_fill_form should stop between fields after abort (ran ${fills}/3)`);

    // 4) Subsequent normal request still works and CDP/connected browser was NOT closed by task timeouts/aborts
    const okRes = await srv.request(
      "tools/call",
      {
        name: "browser_batch",
        arguments: { steps: [{ action: "click", target: "e1" }] },
      },
      2000
    );
    assert.equal(okRes.isError, false);
    assert.equal(clicks, 1);
    assert.equal(closeCalled, 0, "Timed out/aborted tasks must NOT close shared browser instance");
    assert.equal(unhandled.length, 0, "Timed out tasks must not emit unhandledRejection");
    void waitCalls;
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
  console.log("[PASS] P2-03 Browser Engine cancellation, timeout isolation & stop_on_error guard");
}

async function testP2_04_HttpMcpStrictProtocol() {
  let behavior = "ok";
  let sseClientRes = null;

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const rawBody = Buffer.concat(chunks).toString("utf8");

    if (req.url === "/sse" && req.method === "GET") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      sseClientRes = res;
      res.write("event: endpoint\ndata: /sse-post\n\n");
      return;
    }

    if (req.url === "/sse-post" && req.method === "POST") {
      const msg = JSON.parse(rawBody || "{}");
      if (msg.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      res.writeHead(202).end();
      setTimeout(() => {
        if (!sseClientRes || sseClientRes.writableEnded) return;
        let payload;
        if (msg.method === "initialize") {
          payload = { jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26", serverInfo: { name: "mock-sse" } } };
        } else if (msg.method === "tools/list") {
          payload = { jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "ping", inputSchema: { type: "object" } }] } };
        } else {
          payload = { jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "sse-ok" }] } };
        }
        sseClientRes.write(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
      }, 10);
      return;
    }

    const msg = JSON.parse(rawBody || "{}");
    if (msg.method === "initialize") {
      res.writeHead(200, { "content-type": "application/json", "mcp-session-id": "sess_p204" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26", serverInfo: { name: "mock" } } }));
      return;
    }
    if (msg.method === "notifications/initialized") {
      res.writeHead(202).end();
      return;
    }
    if (msg.method === "tools/list") {
      if (behavior === "out_of_order_array") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify([
            { jsonrpc: "2.0", id: 99999, result: { tools: [{ name: "wrong" }] } },
            { jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "ping", inputSchema: { type: "object" } }] } },
          ])
        );
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "ping", inputSchema: { type: "object" } }] } }));
      return;
    }
    if (msg.method === "tools/call") {
      if (behavior === "wrong_id") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 99999, result: { content: [{ type: "text", text: "WRONG_ID" }] } }));
        return;
      }
      if (behavior === "accepted_202") {
        res.writeHead(202).end();
        return;
      }
      if (behavior === "empty_200") {
        res.writeHead(200, { "content-type": "application/json" }).end("");
        return;
      }
      if (behavior === "missing_result_field") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id }));
        return;
      }
      if (behavior === "missing_content") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { status: "mystery" } }));
        return;
      }
      if (behavior === "streamable_sse") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(`data: ${JSON.stringify({ jsonrpc: "2.0", id: 99999, result: { content: [{ type: "text", text: "NO" }] } })}\n\n`);
        res.write(`data: ${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "stream-ok" }] } })}\n\n`);
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "json-ok" }] } }));
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;

  const client = new HttpMcpServer("m_http", { transport: "http", url: `http://127.0.0.1:${port}/mcp` });
  const sseClient = new HttpMcpServer("m_sse", { transport: "sse", url: `http://127.0.0.1:${port}/sse` });
  try {
    // 1) Out-of-order array picks matching id, and notifications/initialized accepts 202
    behavior = "out_of_order_array";
    const tools = await client.ensureStarted();
    assert.deepEqual(
      tools.map((t) => t.name),
      ["ping"]
    );

    // 2) Wrong JSON-RPC id on non-batch/single object MUST reject (never fall back to list[0])
    behavior = "wrong_id";
    await assert.rejects(
      () => client.request("tools/call", { name: "ping", arguments: {} }, 2000),
      /id|match|response/i,
      "Mismatched JSON-RPC response id must fail loudly"
    );

    // 3) 202 Accepted on non-notification request MUST fail (never return {})
    behavior = "accepted_202";
    await assert.rejects(
      () => client.request("tools/call", { name: "ping", arguments: {} }, 2000),
      /202|empty|response|result/i,
      "HTTP 202 on tools/call request with id must reject loudly"
    );

    // 4) Empty 200 body on request MUST fail
    behavior = "empty_200";
    await assert.rejects(
      () => client.request("tools/call", { name: "ping", arguments: {} }, 2000),
      /empty|response|result/i,
      "Empty HTTP 200 body on tools/call must reject loudly"
    );

    // 5) Missing 'result' property on JSON-RPC envelope MUST fail
    behavior = "missing_result_field";
    await assert.rejects(
      () => client.request("tools/call", { name: "ping", arguments: {} }, 2000),
      /result|malformed/i
    );

    // 6) normalizeMcpContent rejects malformed undefined/empty-envelope non-content result rather than returning "(empty result)"
    assert.throws(
      () => normalizeMcpContent(undefined, false, { requireValidResult: true }),
      /empty|malformed|invalid/i
    );
    behavior = "missing_content";
    const rawMissingContent = await client.request("tools/call", { name: "ping", arguments: {} }, 2000);
    assert.throws(
      () => normalizeMcpContent(rawMissingContent, false, { requireValidResult: true }),
      /content|structuredContent|malformed/i
    );
    // Valid structuredContent or explicit empty text content still works
    assert.equal(normalizeMcpContent({ structuredContent: { a: 1 } }, false, { requireValidResult: true }).content[0].type, "text");

    // 7) Valid Streamable HTTP SSE skips mismatched ID and accepts matching ID
    behavior = "streamable_sse";
    const sseRes = await client.request("tools/call", { name: "ping", arguments: {} }, 2000);
    assert.equal(sseRes.content[0].text, "stream-ok");

    // 8) Legacy SSE compatibility (GET /sse endpoint -> POST 202 -> SSE message matching id)
    await sseClient.ensureStarted();
    const legRes = await sseClient.request("tools/call", { name: "ping", arguments: {} }, 2000);
    assert.equal(legRes.content[0].text, "sse-ok");
  } finally {
    await client.stop().catch(() => {});
    await sseClient.stop().catch(() => {});
    if (sseClientRes && !sseClientRes.writableEnded) sseClientRes.end();
    await new Promise((r) => server.close(r));
  }
  console.log("[PASS] P2-04 HTTP/SSE MCP strict JSON-RPC validation & malformed result rejection");
}

async function testP2_05_TimeoutsAndBatchEscalation() {
  const doHost = await createTestRelayHub({ deviceId: "dev_p205", mode: "auto" });
  const rpcTimeouts = [];
  let delayNextMs = 0;

  try {
    doHost.attachClient({
      onSend(msg, _raw, ws) {
        if (msg?.type === "tool_call") {
          const respond = () => {
            if (!doHost.hub.pendingRpc.has(msg.id)) return;
            void doHost.hub.webSocketMessage(
              ws,
              JSON.stringify({
                type: "tool_result",
                id: msg.id,
                ok: true,
                text: `ran:${msg.name}`,
                meta: msg.name === "edit_file" ? { filePath: "x.txt", diff: "@@ -1 +1 @@\n-a\n+b", checkpointId: "chk_p205" } : {},
              })
            );
          };
          if (delayNextMs > 0) setTimeout(respond, delayNextMs);
          else setTimeout(respond, 5);
        }
      },
    });

    const origCallClient = doHost.hub._callClient.bind(doHost.hub);
    doHost.hub._callClient = async (method, params, timeoutMs, customId) => {
      if (method === "tool_call") {
        rpcTimeouts.push({ name: params?.name, timeoutMs });
      }
      return origCallClient(method, params, timeoutMs, customId);
    };

    // 1) Direct batch_tools containing edit_file with verify_timeout_sec=120 must NOT be clipped at 45000 ms
    rpcTimeouts.length = 0;
    const directBatchRes = await doHost.hub._handleToolCall("batch_tools", {
      steps: [
        {
          tool: "edit_file",
          arguments: { path: "x.txt", target: "a", replacement: "b", verify: "pwd", verify_timeout_sec: 120 },
        },
      ],
    });
    assert.equal(directBatchRes.isError, false, directBatchRes.content?.[0]?.text);
    const editCall = rpcTimeouts.find((x) => x.name === "edit_file");
    assert.ok(editCall, "edit_file inside batch_tools must have been called");
    assert.ok(editCall.timeoutMs >= 135000, `batch_tools edit_file verify_timeout_sec=120 expected >=135000ms, got ${editCall.timeoutMs}`);

    // 2) Sequential multi-step approval exceeding 300s (two 180s verify steps) must NOT be clipped down to 300s
    const seqApRes = await doHost.hub._handleToolCall("batch_tools", {
      mode: "sequential",
      steps: [
        { tool: "edit_file", arguments: { path: "x.txt", target: "a", replacement: "b", verify: "rm -rf ./tmp1 && test", verify_timeout_sec: 180 } },
        { tool: "edit_files_batch", arguments: { files: [{ path: "x.txt", target: "a", replacement: "b" }], verify: "rm -rf ./tmp2 && test", verify_timeout_sec: 180 } },
      ],
    });
    const seqParsed = JSON.parse(seqApRes.content[0].text);
    assert.equal(seqParsed.status, "APPROVAL_REQUIRED");
    const seqRow = doHost.hub.sql.exec("SELECT timeout_sec FROM approvals WHERE id = ?", seqParsed.approval_id).toArray()[0];
    assert.ok(seqRow.timeout_sec > 360, `Sequential 2x180s approval budget must exceed 360s, got ${seqRow.timeout_sec}`);
    rpcTimeouts.length = 0;
    const approveSeq = await doHost.hub.decideApproval(seqParsed.approval_id, "approve");
    assert.equal(approveSeq.ok, true);
    assert.ok(rpcTimeouts.every((c) => c.timeoutMs >= 195000), `Expected >=195000ms per 180s step, got ${JSON.stringify(rpcTimeouts)}`);

    // 3) Parallel multi-step budget uses max+margin, NOT sequential sum
    const parApRes = await doHost.hub._handleToolCall("batch_tools", {
      mode: "parallel",
      steps: [
        { tool: "run_command", arguments: { command: "rm -rf ./p1", timeout_sec: 120 } },
        { tool: "run_command", arguments: { command: "rm -rf ./p2", timeout_sec: 120 } },
        { tool: "edit_file", arguments: { path: "x.txt", target: "a", replacement: "b", verify: "rm -rf ./p3 && test", verify_timeout_sec: 150 } },
      ],
    });
    const parParsed = JSON.parse(parApRes.content[0].text);
    assert.equal(parParsed.status, "APPROVAL_REQUIRED");
    const parRow = doHost.hub.sql.exec("SELECT timeout_sec FROM approvals WHERE id = ?", parParsed.approval_id).toArray()[0];
    assert.ok(parRow.timeout_sec >= 160 && parRow.timeout_sec <= 220, `Parallel batch budget should track max step + margin (~165-200s), not sum (~400s), got ${parRow.timeout_sec}`);

    // 4) Direct batch_tools exceeding escalateMs escalates to JOB_RUNNING and supports job_status cancellation
    delayNextMs = 250;
    const escRes = await doHost.hub._handleToolCall(
      "batch_tools",
      {
        mode: "sequential",
        steps: [
          { tool: "edit_file", arguments: { path: "x.txt", target: "a", replacement: "b", verify: "pwd", verify_timeout_sec: 120 } },
          { tool: "run_command", arguments: { command: "echo ok", timeout_sec: 10 } },
        ],
      },
      { escalateMs: 40 }
    );
    const escText = escRes.content?.[0]?.text || "";
    const escJson = JSON.parse(escText);
    assert.equal(escJson.status, "JOB_RUNNING", `Long batch_tools must escalate to JOB_RUNNING, got: ${escText}`);
    const cancelRes = await doHost.hub.cancelJob(escJson.job_id);
    assert.equal(cancelRes.ok, true);
    assert.equal(cancelRes.status, "cancelled");
    await wait(300);
    const diffsAfterCancel = doHost.hub._queryDiffs();
    assert.ok(
      diffsAfterCancel.some((d) => String(d.diff_text || "").includes("UNVERIFIED")),
      "Cancelling a batch job running an edit+verify step should leave an UNVERIFIED audit trail"
    );

    // 5) Non-cancelled escalated batch_tools finishes in background and is retrieved via job_status(get)
    delayNextMs = 120;
    const escDoneRes = await doHost.hub._handleToolCall(
      "batch_tools",
      {
        mode: "sequential",
        steps: [
          { tool: "edit_file", arguments: { path: "y.txt", target: "a", replacement: "b", verify: "pwd", verify_timeout_sec: 120 } },
        ],
      },
      { escalateMs: 30 }
    );
    const escDoneJson = JSON.parse(escDoneRes.content[0].text);
    assert.equal(escDoneJson.status, "JOB_RUNNING");
    const pollRes = await doHost.hub._handleToolCall("job_status", { action: "get", job_id: escDoneJson.job_id, wait_sec: 3 });
    assert.equal(pollRes.isError, false, pollRes.content?.[0]?.text);
    assert.match(pollRes.content[0].text, /ran:edit_file/);
  } finally {
    doHost.cleanup();
  }
  console.log("[PASS] P2-05 Timeout alignment, sequential/parallel budget & batch job escalation");
}

async function testS3_ExternalCommandApprovalMatrix() {
  const doHost = await createTestRelayHub({ deviceId: "dev_s3_matrix", mode: "auto" });
  const sentRpcCalls = [];
  const issues = [];
  const parseJsonSafe = (res) => {
    try {
      return JSON.parse(String(res?.content?.[0]?.text || ""));
    } catch {
      return null;
    }
  };
  const expectPendingApproval = (label, res, rpcStart) => {
    const parsed = parseJsonSafe(res);
    const sent = sentRpcCalls.length - rpcStart;
    if (parsed?.status !== "APPROVAL_REQUIRED" || !parsed?.approval_id) {
      issues.push(`${label}: expected APPROVAL_REQUIRED in Auto mode, got ${JSON.stringify(res?.content?.[0]?.text || res)} (rpcSent=${sent})`);
      return null;
    }
    if (sent !== 0) {
      issues.push(`${label}: expected 0 RPCs before approval, got ${sent}`);
    }
    return parsed.approval_id;
  };
  const expectReadonlyBlocked = (label, res, rpcStart) => {
    const sent = sentRpcCalls.length - rpcStart;
    const text = String(res?.content?.[0]?.text || "");
    if (!res?.isError || !/READ-ONLY LOCKED/i.test(text)) {
      issues.push(`${label}: expected READ-ONLY LOCKED error in ReadOnly mode, got isError=${Boolean(res?.isError)} text=${JSON.stringify(text)} (rpcSent=${sent})`);
    }
    if (sent !== 0) {
      issues.push(`${label}: expected 0 RPCs in ReadOnly mode, got ${sent}`);
    }
  };

  try {
    doHost.attachClient({
      onSend(msg, _raw, ws) {
        if (msg?.type === "tool_call") {
          sentRpcCalls.push({ id: msg.id, name: msg.name, args: structuredClone(msg.args) });
          setTimeout(() => {
            if (!doHost.hub.pendingRpc.has(msg.id)) return;
            void doHost.hub.webSocketMessage(
              ws,
              JSON.stringify({
                type: "tool_result",
                id: msg.id,
                ok: true,
                text: `mock:${msg.name}`,
                meta: msg.name === "edit_file" ? { filePath: "a.txt", diff: "@@ -1 +1 @@\n-old\n+new", checkpointId: "chk_s3" } : {},
              })
            );
          }, 5);
        }
      },
    });

    // 1) Auto mode: single run_command for git status / git log / npm -v must require approval (even if model claims risk_level="safe")
    const gitStatusArgs = { command: "git status", cwd: "sub/dir", timeout_sec: 15, risk_level: "safe" };
    let rpcStart = sentRpcCalls.length;
    const gitStatusApId = expectPendingApproval(
      "Auto run_command(git status)",
      await doHost.hub._handleToolCall("run_command", gitStatusArgs),
      rpcStart
    );

    rpcStart = sentRpcCalls.length;
    const gitLogApId = expectPendingApproval(
      "Auto run_command(git log -n 5)",
      await doHost.hub._handleToolCall("run_command", { command: "git log -n 5", risk_level: "safe" }),
      rpcStart
    );

    rpcStart = sentRpcCalls.length;
    expectPendingApproval(
      "Auto run_command(npm -v)",
      await doHost.hub._handleToolCall("run_command", { command: "npm -v", risk_level: "safe" }),
      rpcStart
    );

    // 2) Auto mode: edit_file / edit_files_batch verify using git status / git log / npm -v must require approval
    rpcStart = sentRpcCalls.length;
    expectPendingApproval(
      "Auto edit_file(verify=git status)",
      await doHost.hub._handleToolCall("edit_file", {
        path: "a.txt",
        target: "old",
        replacement: "new",
        verify: "git status",
        verify_timeout_sec: 20,
      }),
      rpcStart
    );

    rpcStart = sentRpcCalls.length;
    expectPendingApproval(
      "Auto edit_file(verify=git log -n 1)",
      await doHost.hub._handleToolCall("edit_file", {
        path: "a.txt",
        target: "old",
        replacement: "new",
        verify: "git log -n 1",
      }),
      rpcStart
    );

    const npmVerifyArgs = {
      path: "a.txt",
      target: "old",
      replacement: "new",
      verify: "npm -v",
      verify_timeout_sec: 25,
    };
    rpcStart = sentRpcCalls.length;
    const npmVerifyApId = expectPendingApproval(
      "Auto edit_file(verify=npm -v)",
      await doHost.hub._handleToolCall("edit_file", npmVerifyArgs),
      rpcStart
    );

    rpcStart = sentRpcCalls.length;
    expectPendingApproval(
      "Auto edit_files_batch(verify=git status)",
      await doHost.hub._handleToolCall("edit_files_batch", {
        files: [{ path: "a.txt", target: "old", replacement: "new" }],
        verify: "git status",
      }),
      rpcStart
    );

    // 3) Auto mode: batch_tools containing git status / git log / npm -v or verify=npm -v must require approval
    const batchCases = [
      ["Auto batch_tools(run_command git status)", [{ tool: "run_command", arguments: { command: "git status" } }]],
      ["Auto batch_tools(run_command git log -n 1)", [{ tool: "run_command", arguments: { command: "git log -n 1" } }]],
      ["Auto batch_tools(run_command npm -v)", [{ tool: "run_command", arguments: { command: "npm -v" } }]],
      [
        "Auto batch_tools(edit_file verify=npm -v)",
        [{ tool: "edit_file", arguments: { path: "a.txt", target: "old", replacement: "new", verify: "npm -v" } }],
      ],
    ];
    let npmBatchApId = null;
    for (const [label, steps] of batchCases) {
      rpcStart = sentRpcCalls.length;
      const apId = expectPendingApproval(label, await doHost.hub._handleToolCall("batch_tools", { steps }), rpcStart);
      if (label === "Auto batch_tools(run_command npm -v)") npmBatchApId = apId;
    }

    // 4) Reject blocks execution with zero client RPCs
    for (const [label, apId] of [
      ["Reject run_command(git log -n 5)", gitLogApId],
      ["Reject batch_tools(npm -v)", npmBatchApId],
    ]) {
      if (!apId) continue;
      rpcStart = sentRpcCalls.length;
      const rej = await doHost.hub.decideApproval(apId, "reject");
      const statusRow = doHost.hub.sql.exec("SELECT status FROM approvals WHERE id = ?", apId).toArray()[0];
      if (!rej?.ok || rej?.status !== "rejected" || statusRow?.status !== "rejected") {
        issues.push(`${label}: unexpected reject result ${JSON.stringify(rej)} db=${statusRow?.status}`);
      }
      if (sentRpcCalls.length !== rpcStart) {
        issues.push(`${label}: expected 0 RPCs on reject, got ${sentRpcCalls.length - rpcStart}`);
      }
    }

    // 5) Approve preserves exact original command and arguments unchanged
    if (gitStatusApId) {
      rpcStart = sentRpcCalls.length;
      const apRes = await doHost.hub.decideApproval(gitStatusApId, "approve");
      const dispatched = sentRpcCalls.slice(rpcStart);
      const statusRow = doHost.hub.sql.exec("SELECT status FROM approvals WHERE id = ?", gitStatusApId).toArray()[0];
      if (!apRes?.ok || statusRow?.status !== "executed") {
        issues.push(`Approve run_command(git status): unexpected result ${JSON.stringify(apRes)} db=${statusRow?.status}`);
      } else if (dispatched.length !== 1 || dispatched[0].name !== "run_command") {
        issues.push(`Approve run_command(git status): expected 1 run_command RPC, got ${JSON.stringify(dispatched)}`);
      } else {
        assert.deepEqual(dispatched[0].args, { command: "git status", cwd: "sub/dir", timeout_sec: 15, compact: true });
      }
    }

    // 5b) Approve preserves explicit compact: false unchanged
    {
      rpcStart = sentRpcCalls.length;
      const rawApId = expectPendingApproval(
        "Auto run_command(git status, compact=false)",
        await doHost.hub._handleToolCall("run_command", { ...gitStatusArgs, compact: false }),
        rpcStart
      );
      if (rawApId) {
        rpcStart = sentRpcCalls.length;
        const apRes = await doHost.hub.decideApproval(rawApId, "approve");
        const dispatched = sentRpcCalls.slice(rpcStart);
        if (!apRes?.ok || dispatched.length !== 1 || dispatched[0].name !== "run_command") {
          issues.push(`Approve run_command(git status, compact=false): unexpected result ${JSON.stringify(apRes)}`);
        } else {
          assert.deepEqual(dispatched[0].args, { command: "git status", cwd: "sub/dir", timeout_sec: 15, compact: false });
        }
      }
    }

    if (npmVerifyApId) {
      rpcStart = sentRpcCalls.length;
      const apRes = await doHost.hub.decideApproval(npmVerifyApId, "approve");
      const dispatched = sentRpcCalls.slice(rpcStart);
      const statusRow = doHost.hub.sql.exec("SELECT status FROM approvals WHERE id = ?", npmVerifyApId).toArray()[0];
      if (!apRes?.ok || statusRow?.status !== "executed") {
        issues.push(`Approve edit_file(verify=npm -v): unexpected result ${JSON.stringify(apRes)} db=${statusRow?.status}`);
      } else if (dispatched.length !== 1 || dispatched[0].name !== "edit_file") {
        issues.push(`Approve edit_file(verify=npm -v): expected 1 edit_file RPC, got ${JSON.stringify(dispatched)}`);
      } else {
        assert.deepEqual(dispatched[0].args, npmVerifyArgs);
      }
    }

    // 6) ReadOnly mode rejects git status / git log / npm -v across single, verify, and batch_tools with zero RPCs
    await doHost.hub.setPolicy("readonly");
    const roCases = [
      ["ReadOnly run_command(git status)", "run_command", { command: "git status" }],
      ["ReadOnly run_command(git log -n 5)", "run_command", { command: "git log -n 5" }],
      ["ReadOnly run_command(npm -v)", "run_command", { command: "npm -v" }],
      [
        "ReadOnly edit_file(verify=git status)",
        "edit_file",
        { path: "a.txt", target: "old", replacement: "new", verify: "git status" },
      ],
      [
        "ReadOnly batch_tools(run_command git status)",
        "batch_tools",
        { steps: [{ tool: "run_command", arguments: { command: "git status" } }] },
      ],
      [
        "ReadOnly batch_tools(run_command git log -n 1)",
        "batch_tools",
        { steps: [{ tool: "run_command", arguments: { command: "git log -n 1" } }] },
      ],
      [
        "ReadOnly batch_tools(run_command npm -v)",
        "batch_tools",
        { steps: [{ tool: "run_command", arguments: { command: "npm -v" } }] },
      ],
    ];
    for (const [label, tool, args] of roCases) {
      rpcStart = sentRpcCalls.length;
      expectReadonlyBlocked(label, await doHost.hub._handleToolCall(tool, args), rpcStart);
    }

    // 7) Native safe literal examples still bypass approval in Auto and remain allowed in ReadOnly
    const nativeSafeCommands = [
      "pwd",
      "Get-Location",
      "echo hello",
      "echo 你好世界",
      "node -v",
      "node --version",
      "hostname",
      "whoami",
      "ls",
      "ls sub",
    ];
    const approvalsCountBeforeNative = doHost.hub.sql.exec("SELECT COUNT(*) AS n FROM approvals").toArray()[0].n;
    await doHost.hub.setPolicy("auto");
    for (const cmd of nativeSafeCommands) {
      rpcStart = sentRpcCalls.length;
      const res = await doHost.hub._handleToolCall("run_command", { command: cmd });
      const dispatched = sentRpcCalls.slice(rpcStart);
      if (res?.isError || dispatched.length !== 1 || dispatched[0].name !== "run_command" || dispatched[0].args?.command !== cmd) {
        issues.push(`Auto native safe(${cmd}): expected direct 1 RPC without approval, got res=${JSON.stringify(res)} dispatched=${JSON.stringify(dispatched)}`);
      }
    }
    await doHost.hub.setPolicy("readonly");
    for (const cmd of ["pwd", "echo ok", "node -v"]) {
      rpcStart = sentRpcCalls.length;
      const res = await doHost.hub._handleToolCall("run_command", { command: cmd });
      const dispatched = sentRpcCalls.slice(rpcStart);
      if (res?.isError || dispatched.length !== 1 || dispatched[0].args?.command !== cmd) {
        issues.push(`ReadOnly native safe(${cmd}): expected direct 1 RPC, got res=${JSON.stringify(res)} dispatched=${JSON.stringify(dispatched)}`);
      }
    }
    const approvalsCountAfterNative = doHost.hub.sql.exec("SELECT COUNT(*) AS n FROM approvals").toArray()[0].n;
    if (approvalsCountAfterNative !== approvalsCountBeforeNative) {
      issues.push(`Native safe commands unexpectedly created approvals: before=${approvalsCountBeforeNative} after=${approvalsCountAfterNative}`);
    }

    assert.equal(issues.length, 0, `S3 external command approval matrix failed (${issues.length}):\n- ${issues.join("\n- ")}`);
  } finally {
    doHost.cleanup();
  }
  console.log("[PASS] S3-MATRIX External commands require approval/ReadOnly block while native safe literals bypass");
}

async function main() {
  const cases = [
    ["P2-01", testP2_01_ConsoleRollbackFailureTruth],
    ["P2-02", testP2_02_BatchDiffWholeRollback],
    ["P2-03", testP2_03_BrowserCancelAndTimeout],
    ["P2-04", testP2_04_HttpMcpStrictProtocol],
    ["P2-05", testP2_05_TimeoutsAndBatchEscalation],
    ["S3-MATRIX", testS3_ExternalCommandApprovalMatrix],
  ];
  let failed = 0;
  for (const [id, fn] of cases) {
    try {
      await fn();
    } catch (err) {
      failed++;
      console.error(`[FAIL-REPRO ${id}]`, err?.stack || err);
    }
  }
  if (failed > 0) {
    process.exit(1);
  }
  console.log("All Phase 2 regression tests passed.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
