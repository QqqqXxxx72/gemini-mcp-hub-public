// Second-round P1 fault-injection regression tests (P1-06 through P1-10 + idempotency).
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { WebSocketServer } from "ws";

import {
  MAX_CHECKPOINTS,
  captureCheckpoint,
  listCheckpoints,
  restoreCheckpoint,
  restoreCheckpointsBatch,
} from "../client/checkpoints.mjs";
import {
  executeEditFilesBatch,
  recoverPendingTransactions,
  sha256BufferHex,
} from "../client/file-tx.mjs";
import { runClient } from "../client/index.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const rmTempDir = (dir) => fs.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });

async function makeTempEnv(prefix) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  const wsDir = path.join(tmpDir, "ws");
  const chkDir = path.join(tmpDir, "checkpoints");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(chkDir, { recursive: true });
  return {
    tmpDir,
    wsDir,
    chkDir,
    workspaces: [{ path: wsDir, enabled: true, readOnly: false }],
    state: { workspaces: [{ path: wsDir, enabled: true, readOnly: false }], checkpointsDir: chkDir },
  };
}

// ============================================================================
// Test 1 (P1-06): 批量提交与 sync_config 恢复并发执行
// ============================================================================
async function test1_P1_06_ConcurrentCommitAndRecovery() {
  const env = await makeTempEnv("gmh-p106-");
  const aPath = path.join(env.wsDir, "a.txt");
  const bPath = path.join(env.wsDir, "b.txt");
  await fs.writeFile(aPath, "A0\nkeep\n", "utf8");
  await fs.writeFile(bPath, "B0\nkeep\n", "utf8");

  const origRename = fs.rename;
  let releaseCommit;
  const commitPaused = new Promise((r) => {
    releaseCommit = r;
  });
  let hitRenameA;
  const renameAReached = new Promise((r) => {
    hitRenameA = r;
  });
  let intercepted = false;

  fs.rename = async (from, to) => {
    if (!intercepted && path.resolve(to) === path.resolve(aPath)) {
      intercepted = true;
      // Let a.txt commit succeed, then pause BEFORE b.txt renames so journal is "committing" & b.tmp still exists!
      const res = await origRename(from, to);
      hitRenameA();
      await commitPaused;
      return res;
    }
    return origRename(from, to);
  };

  let batchPromise = null;
  let recPromise1 = null;
  let recPromise2 = null;
  try {
    batchPromise = executeEditFilesBatch(
      {
        files: [
          { path: "a.txt", target: "A0", replacement: "A1" },
          { path: "b.txt", target: "B0", replacement: "B1" },
        ],
      },
      env.state,
      { runShell: async () => ({ ok: true, text: "" }) }
    );

    await renameAReached;

    // Trigger concurrent recovery (just like sync_config arriving mid-commit)
    recPromise1 = recoverPendingTransactions({
      checkpointsDir: env.chkDir,
      workspaces: env.workspaces,
    });
    recPromise2 = recoverPendingTransactions({
      checkpointsDir: env.chkDir,
      workspaces: env.workspaces,
    });

    // Give concurrent recovery a chance to try racing the active commit
    await wait(60);
    releaseCommit();

    const [batchRes, rec1, rec2] = await Promise.all([batchPromise, recPromise1, recPromise2]);
    assert.equal(batchRes.ok, true, `Active batch commit must succeed: ${batchRes.text}`);
    assert.equal(await fs.readFile(aPath, "utf8"), "A1\nkeep\n", "a.txt must retain committed content");
    assert.equal(await fs.readFile(bPath, "utf8"), "B1\nkeep\n", "b.txt must retain committed content");
    assert.equal(rec1.recoveredTransactions, 0, "Recovery must NOT recover an active transaction");
    assert.equal(rec2.recoveredTransactions, 0, "Concurrent recovery #2 must NOT recover an active transaction");
    assert.equal(rec1.restored.length, 0);
    assert.equal(rec2.restored.length, 0);
  } finally {
    releaseCommit();
    fs.rename = origRename;
    await Promise.allSettled([batchPromise, recPromise1, recPromise2].filter(Boolean));
    await rmTempDir(env.tmpDir).catch(() => {});
  }
  console.log("[PASS] Test 1 (P1-06): Concurrent batch commit + sync_config recovery");
}

// ============================================================================
// Test 2 (P1-07): 成功提交后模拟事务日志 unlink 抛出 EBUSY
// ============================================================================
async function test2_P1_07_JournalUnlinkEbusyAfterCommit() {
  const env = await makeTempEnv("gmh-p107-");
  const f1 = path.join(env.wsDir, "f1.txt");
  const f2 = path.join(env.wsDir, "f2.txt");
  await fs.writeFile(f1, "OLD_1\n", "utf8");
  await fs.writeFile(f2, "OLD_2\n", "utf8");

  const txDir = path.join(env.chkDir, "transactions");
  const origUnlink = fs.unlink;
  let blockJournalUnlink = true;
  let ebusyHits = 0;

  fs.unlink = async (p) => {
    const abs = path.resolve(String(p));
    if (blockJournalUnlink && abs.startsWith(path.resolve(txDir)) && abs.endsWith(".json")) {
      ebusyHits++;
      const err = new Error("EBUSY: resource busy or locked");
      err.code = "EBUSY";
      throw err;
    }
    return origUnlink(p);
  };

  try {
    const res = await executeEditFilesBatch(
      {
        files: [
          { path: "f1.txt", target: "OLD_1", replacement: "NEW_1" },
          { path: "f2.txt", target: "OLD_2", replacement: "NEW_2" },
        ],
      },
      env.state,
      { runShell: async () => ({ ok: true, text: "" }) }
    );
    assert.equal(res.ok, true, res.text);
    assert.ok(ebusyHits >= 1, "Simulated EBUSY must have hit journal unlink");
    assert.equal(await fs.readFile(f1, "utf8"), "NEW_1\n");
    assert.equal(await fs.readFile(f2, "utf8"), "NEW_2\n");

    // Journal remains on disk due to EBUSY and MUST already carry terminal status "committed"
    const txFiles = (await fs.readdir(txDir)).filter((n) => n.endsWith(".json"));
    assert.equal(txFiles.length, 1, "Leftover journal must still exist when unlink threw EBUSY");
    const jData = JSON.parse(await fs.readFile(path.join(txDir, txFiles[0]), "utf8"));
    assert.equal(jData.status, "committed", `Journal status must be persisted as 'committed' before unlink, got '${jData.status}'`);

    // Subsequent recovery while unlink STILL throws EBUSY must NOT roll back committed files
    const recWhileBusy = await recoverPendingTransactions({
      checkpointsDir: env.chkDir,
      workspaces: env.workspaces,
    });
    assert.equal(recWhileBusy.recoveredTransactions, 0, "Committed journal must not be rolled back");
    assert.equal(recWhileBusy.restored.length, 0);
    assert.equal(await fs.readFile(f1, "utf8"), "NEW_1\n", "f1.txt must NOT be rolled back after EBUSY");
    assert.equal(await fs.readFile(f2, "utf8"), "NEW_2\n", "f2.txt must NOT be rolled back after EBUSY");

    // Once EBUSY clears, recovery cleans up the terminal committed journal harmlessly
    blockJournalUnlink = false;
    const recAfterClear = await recoverPendingTransactions({
      checkpointsDir: env.chkDir,
      workspaces: env.workspaces,
    });
    assert.equal(recAfterClear.recoveredTransactions, 0);
    assert.equal(await fs.readFile(f1, "utf8"), "NEW_1\n");
    assert.equal(await fs.readFile(f2, "utf8"), "NEW_2\n");
    const remaining = (await fs.readdir(txDir).catch(() => [])).filter((n) => n.endsWith(".json"));
    assert.equal(remaining.length, 0, "Terminal committed journal should be cleaned up once unlink succeeds");
  } finally {
    fs.unlink = origUnlink;
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] Test 2 (P1-07): Committed terminal journal survives EBUSY unlink without false rollback");
}

// ============================================================================
// Test 3 (P1-08): 默认工作区与第二工作区组成同一个崩溃遗留事务 + 启动/写入协调
// ============================================================================
async function test3_P1_08_CrossWorkspaceCrashRecoveryAndCoordination() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-p108-"));
  const ws1 = path.join(tmpDir, "ws-default");
  const ws2 = path.join(tmpDir, "ws-second");
  const chkDir = path.join(tmpDir, "checkpoints");
  const txDir = path.join(chkDir, "transactions");
  await fs.mkdir(ws1, { recursive: true });
  await fs.mkdir(ws2, { recursive: true });
  await fs.mkdir(txDir, { recursive: true });

  const fileA = path.join(ws1, "alpha.txt");
  const fileB = path.join(ws2, "beta.txt");
  const prevA = Buffer.from("ALPHA_V0\n", "utf8");
  const nextA = Buffer.from("ALPHA_V1\n", "utf8");
  const prevB = Buffer.from("BETA_V0\n", "utf8");
  const nextB = Buffer.from("BETA_V1\n", "utf8");

  try {
    // 3a) Unit/API-level cross-workspace preflight: incomplete config -> waiting_for_config -> full config -> full restore
    await fs.writeFile(fileA, nextA);
    await fs.writeFile(fileB, nextB);
    const chkA = await captureCheckpoint({
      checkpointsDir: chkDir,
      tool: "edit_files_batch",
      filePath: fileA,
      existed: true,
      kind: "file",
      contentBuffer: prevA,
    });
    const chkB = await captureCheckpoint({
      checkpointsDir: chkDir,
      tool: "edit_files_batch",
      filePath: fileB,
      existed: true,
      kind: "file",
      contentBuffer: prevB,
    });

    const txId = "tx_cross_ws_001";
    const jPath = path.join(txDir, `${txId}.json`);
    await fs.writeFile(
      jPath,
      JSON.stringify(
        {
          txId,
          tool: "edit_files_batch",
          status: "committing",
          createdAt: Date.now() - 5000,
          files: [
            {
              filePath: fileA,
              checkpointId: chkA,
              prevSha256: sha256BufferHex(prevA),
              nextSha256: sha256BufferHex(nextA),
              tmpPath: "",
              stepStatus: "committed",
            },
            {
              filePath: fileB,
              checkpointId: chkB,
              prevSha256: sha256BufferHex(prevB),
              nextSha256: sha256BufferHex(nextB),
              tmpPath: "",
              stepStatus: "committed",
            },
          ],
        },
        null,
        2
      ),
      "utf8"
    );

    const incompleteWs = [{ path: ws1, enabled: true, readOnly: false }];
    const fullWs = [
      { path: ws1, enabled: true, readOnly: false },
      { path: ws2, enabled: true, readOnly: false },
    ];

    const r1 = await recoverPendingTransactions({ checkpointsDir: chkDir, workspaces: incompleteWs });
    assert.equal(r1.restored.length, 0, "Must NOT partially restore alpha.txt when beta.txt workspace is missing");
    assert.equal(r1.conflicts.length, 0, "Missing workspace must NOT be classified as conflict");
    assert.equal(r1.failed.length, 0, "Missing workspace must NOT be classified as permanent failure");
    assert.equal(r1.waitingForConfig?.length, 1, "Must report waitingForConfig when workspace config is incomplete");
    assert.equal(await fs.readFile(fileA, "utf8"), "ALPHA_V1\n", "alpha.txt must remain untouched while waiting_for_config");
    assert.equal(await fs.readFile(fileB, "utf8"), "BETA_V1\n", "beta.txt must remain untouched while waiting_for_config");

    const jWaiting = JSON.parse(await fs.readFile(jPath, "utf8"));
    assert.equal(jWaiting.status, "waiting_for_config", "Journal must transition to waiting_for_config, not recovery_conflict");

    // Now full workspaces arrive -> recover BOTH files completely
    const r2 = await recoverPendingTransactions({ checkpointsDir: chkDir, workspaces: fullWs });
    assert.equal(r2.recoveredTransactions, 1);
    assert.equal(r2.restored.length, 2, "Both default-workspace and second-workspace files must be restored");
    assert.equal(r2.conflicts.length, 0);
    assert.equal(r2.failed.length, 0);
    assert.equal(r2.waitingForConfig?.length || 0, 0);
    assert.equal(await fs.readFile(fileA, "utf8"), "ALPHA_V0\n");
    assert.equal(await fs.readFile(fileB, "utf8"), "BETA_V0\n");

    // 3b) Distinguish real content conflict (recovery_conflict) vs restore failure (recovery_failed)
    const conflictFile = path.join(ws1, "conflict.txt");
    await fs.writeFile(conflictFile, "EXTERNAL_USER_CONTENT\n", "utf8");
    const chkConflict = await captureCheckpoint({
      checkpointsDir: chkDir,
      tool: "edit_files_batch",
      filePath: conflictFile,
      existed: true,
      kind: "file",
      contentBuffer: Buffer.from("ORIG_C\n", "utf8"),
    });
    const jConflictPath = path.join(txDir, "tx_real_conflict.json");
    await fs.writeFile(
      jConflictPath,
      JSON.stringify({
        txId: "tx_real_conflict",
        tool: "edit_files_batch",
        status: "committing",
        createdAt: Date.now() - 4000,
        files: [
          {
            filePath: conflictFile,
            checkpointId: chkConflict,
            prevSha256: sha256BufferHex(Buffer.from("ORIG_C\n", "utf8")),
            nextSha256: sha256BufferHex(Buffer.from("NEXT_C\n", "utf8")),
            tmpPath: "",
          },
        ],
      }),
      "utf8"
    );

    const failFile = path.join(ws2, "restore_fail.txt");
    const failNext = Buffer.from("FAIL_NEXT\n", "utf8");
    await fs.writeFile(failFile, failNext);
    const jFailPath = path.join(txDir, "tx_restore_fail.json");
    await fs.writeFile(
      jFailPath,
      JSON.stringify({
        txId: "tx_restore_fail",
        tool: "edit_files_batch",
        status: "committing",
        createdAt: Date.now() - 3000,
        files: [
          {
            filePath: failFile,
            checkpointId: "chk_missing9999",
            prevSha256: sha256BufferHex(Buffer.from("FAIL_PREV\n", "utf8")),
            nextSha256: sha256BufferHex(failNext),
            tmpPath: "",
          },
        ],
      }),
      "utf8"
    );

    const r3 = await recoverPendingTransactions({ checkpointsDir: chkDir, workspaces: fullWs });
    assert.equal(r3.conflicts.length, 1);
    assert.equal(r3.failed.length, 1);
    assert.equal(JSON.parse(await fs.readFile(jConflictPath, "utf8")).status, "recovery_conflict");
    assert.equal(JSON.parse(await fs.readFile(jFailPath, "utf8")).status, "recovery_failed");
    assert.equal(await fs.readFile(conflictFile, "utf8"), "EXTERNAL_USER_CONTENT\n");

    // 3c) Live client/index.mjs startup + sync_config + immediate write-tool coordination
    const clientStateDir = path.join(tmpDir, "client-state");
    const clientChkDir = path.join(clientStateDir, "checkpoints");
    const clientTxDir = path.join(clientChkDir, "transactions");
    await fs.mkdir(clientTxDir, { recursive: true });
    const cfgPath = path.join(clientStateDir, "client-config.json");
    await fs.writeFile(
      cfgPath,
      JSON.stringify({
        deviceId: "dev_p108_e2e",
        deviceSecret: "sec_p108_e2e",
        gatewayToken: "gw_p108_e2e",
        name: "P108Test",
      }),
      "utf8"
    );

    await fs.writeFile(fileA, nextA);
    await fs.writeFile(fileB, nextB);
    const cChkA = await captureCheckpoint({
      checkpointsDir: clientChkDir,
      tool: "edit_files_batch",
      filePath: fileA,
      existed: true,
      kind: "file",
      contentBuffer: prevA,
    });
    const cChkB = await captureCheckpoint({
      checkpointsDir: clientChkDir,
      tool: "edit_files_batch",
      filePath: fileB,
      existed: true,
      kind: "file",
      contentBuffer: prevB,
    });
    await fs.writeFile(
      path.join(clientTxDir, "tx_client_startup.json"),
      JSON.stringify({
        txId: "tx_client_startup",
        tool: "edit_files_batch",
        status: "committing",
        createdAt: Date.now() - 2000,
        files: [
          {
            filePath: fileA,
            checkpointId: cChkA,
            prevSha256: sha256BufferHex(prevA),
            nextSha256: sha256BufferHex(nextA),
            tmpPath: "",
          },
          {
            filePath: fileB,
            checkpointId: cChkB,
            prevSha256: sha256BufferHex(prevB),
            nextSha256: sha256BufferHex(nextB),
            tmpPath: "",
          },
        ],
      }),
      "utf8"
    );

    let port = 0;
    const server = http.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          deviceId: "dev_p108_e2e",
          deviceSecret: "sec_p108_e2e",
          name: "P108Test",
          gatewayToken: "gw_p108_e2e",
          mcpUrl: `http://127.0.0.1:${port}/mcp/dev_p108_e2e`,
          wsUrl: `ws://127.0.0.1:${port}/ws/client/dev_p108_e2e`,
        })
      );
    });
    const wss = new WebSocketServer({ server });
    let clientHandle = null;
    try {
      let onHello;
      const helloPromise = new Promise((r) => {
        onHello = r;
      });
      let onToolResult;
      const toolResultPromise = new Promise((r) => {
        onToolResult = r;
      });
      let wsConn = null;
      wss.on("connection", (ws) => {
        wsConn = ws;
        ws.on("message", (raw) => {
          const text = raw.toString("utf8");
          if (text === "ping") {
            ws.send("pong");
            return;
          }
          const msg = JSON.parse(text);
          if (msg.type === "hello") onHello(msg);
          if (msg.type === "tool_result" && msg.id === "rpc_write_after_sync") onToolResult(msg);
        });
      });
      await new Promise((r) => server.listen(0, "127.0.0.1", r));
      port = server.address().port;

      const localWsFile = path.join(clientStateDir, "local-workspaces.json");
      await fs.writeFile(localWsFile, JSON.stringify(fullWs, null, 2), "utf8");

      clientHandle = await runClient({
        url: `http://127.0.0.1:${port}`,
        token: "tok_test",
        name: "P108Test",
        config: cfgPath,
        stateDir: clientStateDir,
        workspace: ws1,
        workspacesFile: localWsFile,
        servers: "none",
        enableControlPipe: false,
        exitOnFatalClose: false,
      });

      await helloPromise;
      // Before sync_config arrives, startup MUST NOT have partially rolled back alpha.txt
      assert.equal(await fs.readFile(fileA, "utf8"), "ALPHA_V1\n", "Startup must wait for full workspaces config before recovery");
      assert.equal(await fs.readFile(fileB, "utf8"), "BETA_V1\n");

      // Send sync_config with BOTH workspaces AND immediately fire a write tool_call targeting alpha.txt expecting ALPHA_V0!
      wsConn.send(
        JSON.stringify({
          type: "sync_config",
          mode: "auto",
          ocrMode: "off",
          workspaces: fullWs,
        })
      );
      wsConn.send(
        JSON.stringify({
          type: "tool_call",
          id: "rpc_write_after_sync",
          name: "edit_file",
          args: { path: fileA, target: "ALPHA_V0", replacement: "ALPHA_V2" },
        })
      );

      const writeRes = await toolResultPromise;
      assert.equal(writeRes.ok, true, `Write after sync_config must wait for recovery first: ${writeRes.text}`);
      assert.equal(await fs.readFile(fileA, "utf8"), "ALPHA_V2\n", "alpha.txt should be restored to V0 then edited to V2");
      assert.equal(await fs.readFile(fileB, "utf8"), "BETA_V0\n", "beta.txt should be fully restored to V0");
    } finally {
      if (clientHandle) await clientHandle.stop().catch(() => {});
      await new Promise((r) => wss.close(r));
      await new Promise((r) => server.close(r));
    }
  } finally {
    await stopToolsSubsystem();
    await rmTempDir(tmpDir);
  }
  console.log("[PASS] Test 3 (P1-08): Cross-workspace waiting_for_config, recovery & write coordination");
}

// ============================================================================
// Test 4 (P1-09): 第 101 个快照创建时模拟 index.jsonl 原子替换失败
// ============================================================================
async function test4_P1_09_EvictionIndexReplaceFailurePreservesBlobs() {
  const env = await makeTempEnv("gmh-p109-");
  const target = path.join(env.wsDir, "history.txt");
  const origRename = fs.rename;

  try {
    const ids = [];
    for (let i = 1; i <= MAX_CHECKPOINTS; i++) {
      const content = Buffer.from(`UNIQUE_CONTENT_VERSION_${i}_${crypto.randomBytes(6).toString("hex")}\n`, "utf8");
      const cid = await captureCheckpoint({
        checkpointsDir: env.chkDir,
        tool: "edit_file",
        filePath: target,
        existed: true,
        kind: "file",
        contentBuffer: content,
      });
      ids.push({ id: cid, content: content.toString("utf8") });
    }

    const oldest = ids[0];
    const indexPath = path.resolve(path.join(env.chkDir, "index.jsonl"));
    let renameFaultTriggered = false;

    fs.rename = async (from, to) => {
      if (path.resolve(String(to)) === indexPath) {
        renameFaultTriggered = true;
        const err = new Error("Simulated EACCES replacing index.jsonl");
        err.code = "EACCES";
        throw err;
      }
      return origRename(from, to);
    };

    await assert.rejects(
      () =>
        captureCheckpoint({
          checkpointsDir: env.chkDir,
          tool: "edit_file",
          filePath: target,
          existed: true,
          kind: "file",
          contentBuffer: Buffer.from("VERSION_101_FAILING_COMPACT\n", "utf8"),
        }),
      /EACCES|index\.jsonl/i,
      "101st checkpoint must fail when index.jsonl atomic replace fails"
    );
    assert.equal(renameFaultTriggered, true, "Simulated index.jsonl rename failure must have triggered");

    // Restore fs.rename and verify ALL 100 original checkpoints (especially #1 oldest!) are intact & restorable
    fs.rename = origRename;
    const rawIdxLines = (await fs.readFile(indexPath, "utf8")).trim().split(/\r?\n/).filter(Boolean);
    assert.equal(rawIdxLines.length, MAX_CHECKPOINTS, "index.jsonl must still contain all 100 original entries");
    assert.ok(rawIdxLines.some((l) => JSON.parse(l).id === oldest.id), "Oldest checkpoint #1 must remain in index.jsonl");

    await fs.writeFile(target, "CURRENT_LIVE\n", "utf8");
    const restored = await restoreCheckpoint({
      checkpointsDir: env.chkDir,
      checkpointId: oldest.id,
      workspaces: env.workspaces,
    });
    assert.equal(restored.ok, true, restored.text);
    assert.equal(await fs.readFile(target, "utf8"), oldest.content, "Oldest checkpoint #1 blob must NOT have been deleted before index commit");
  } finally {
    fs.rename = origRename;
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] Test 4 (P1-09): Eviction deletes unreferenced blobs ONLY after index.jsonl succeeds");
}

// ============================================================================
// Test 5 (P1-10): 整批恢复过程中外部修改第一个文件，第二个文件恢复失败
// ============================================================================
async function test5_P1_10_BatchRestoreCompensatingExternalConflict() {
  const env = await makeTempEnv("gmh-p110-");
  const f1 = path.join(env.wsDir, "one.txt");
  const f2 = path.join(env.wsDir, "two.txt");
  const f3 = path.join(env.wsDir, "three.txt");
  await fs.writeFile(f1, "ONE_V0\n", "utf8");
  await fs.writeFile(f2, "TWO_V0\n", "utf8");
  await fs.writeFile(f3, "THREE_V0\n", "utf8");

  const origRename = fs.rename;
  try {
    // Part A: 2-file batch -> file 1 restored, externally modified before file 2 fails -> status "conflict"
    const editRes = await executeTool(
      "edit_files_batch",
      {
        files: [
          { path: "one.txt", target: "ONE_V0", replacement: "ONE_V1" },
          { path: "two.txt", target: "TWO_V0", replacement: "TWO_V1" },
        ],
      },
      env.state
    );
    assert.equal(editRes.ok, true);
    const [chk1, chk2] = editRes.meta.files.map((f) => f.checkpointId);
    const batchId = editRes.meta.batchId;

    let injectedExternalEdit = false;
    fs.rename = async (from, to) => {
      if (path.resolve(String(to)) === path.resolve(f2) && !injectedExternalEdit) {
        injectedExternalEdit = true;
        // File 1 was already restored to ONE_V0; external process edits File 1 now!
        await fs.writeFile(f1, "ONE_EXTERNAL_USER_EDIT\n", "utf8");
        const err = new Error("Simulated EACCES restoring two.txt");
        err.code = "EACCES";
        throw err;
      }
      return origRename(from, to);
    };

    const rbRes = await restoreCheckpointsBatch({
      checkpointsDir: env.chkDir,
      checkpointIds: [chk1, chk2],
      workspaces: env.workspaces,
      batchId,
    });
    fs.rename = origRename;

    assert.equal(injectedExternalEdit, true);
    assert.equal(rbRes.ok, false, "Batch restore with compensating conflict must return ok=false");
    assert.equal(rbRes.meta?.rollbackStatus, "conflict", `Expected rollbackStatus='conflict', got '${rbRes.meta?.rollbackStatus}'`);
    assert.equal(rbRes.meta?.rolledBack, false);
    assert.equal(
      await fs.readFile(f1, "utf8"),
      "ONE_EXTERNAL_USER_EDIT\n",
      "Compensating revert MUST preserve external modification on file 1"
    );
    assert.equal(await fs.readFile(f2, "utf8"), "TWO_V1\n", "File 2 must remain unchanged after apply failure");
    assert.equal(rbRes.meta?.files?.length, 2, "Must provide per-file restore statuses");
    const st1 = rbRes.meta.files.find((x) => path.resolve(x.filePath) === path.resolve(f1));
    const st2 = rbRes.meta.files.find((x) => path.resolve(x.filePath) === path.resolve(f2));
    assert.equal(st1?.status, "conflict");
    assert.match(String(st1?.checkpointId || ""), /^chk_/);
    assert.equal(st1?.restoredFrom, chk1);
    assert.equal(st2?.status, "apply_failed");
    assert.match(String(st2?.checkpointId || ""), /^chk_/);
    assert.equal(st2?.restoredFrom, chk2);

    // Verify RelayHub DO audit recording when rollbackCheckpoint receives this conflict result
    const doHost = await createTestRelayHub({ deviceId: "dev_p110", mode: "auto" });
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
                  ok: rbRes.ok,
                  text: rbRes.text,
                  meta: rbRes.meta,
                })
              );
            }, 5);
          }
        },
      });
      const doRb = await doHost.hub.rollbackCheckpoint({ checkpointIds: [chk1, chk2], batchId });
      assert.equal(doRb.ok, false);
      assert.equal(doRb.rollbackStatus, "conflict");
      assert.equal(doRb.files?.length, 2);
      const diffs = doHost.hub._queryDiffs();
      assert.equal(diffs.length, 1, "DO must persist rollback_batch conflict audit diff");
      assert.equal(diffs[0].tool, "rollback_batch");
      assert.equal(diffs[0].batch_id, batchId);
      assert.equal(diffs[0].batch_items?.length, 2);
      assert.equal(diffs[0].batch_items[0].status, "conflict");
      assert.match(String(diffs[0].batch_items[0].checkpointId || ""), /^chk_/);
    } finally {
      doHost.cleanup();
    }

    // Part B: 3-file batch -> file 1 cleanly reverted, file 2 externally modified (conflict), file 3 fails -> status "partial"
    await fs.writeFile(f1, "ONE_V0\n", "utf8");
    await fs.writeFile(f2, "TWO_V0\n", "utf8");
    await fs.writeFile(f3, "THREE_V0\n", "utf8");
    const edit3 = await executeTool(
      "edit_files_batch",
      {
        files: [
          { path: "one.txt", target: "ONE_V0", replacement: "ONE_V2" },
          { path: "two.txt", target: "TWO_V0", replacement: "TWO_V2" },
          { path: "three.txt", target: "THREE_V0", replacement: "THREE_V2" },
        ],
      },
      env.state
    );
    const chks3 = edit3.meta.files.map((f) => f.checkpointId);
    let injectedPartB = false;
    fs.rename = async (from, to) => {
      if (path.resolve(String(to)) === path.resolve(f3) && !injectedPartB) {
        injectedPartB = true;
        await fs.writeFile(f2, "TWO_EXTERNAL_EDIT\n", "utf8");
        const err = new Error("Simulated EACCES restoring three.txt");
        err.code = "EACCES";
        throw err;
      }
      return origRename(from, to);
    };
    const partialRes = await restoreCheckpointsBatch({
      checkpointsDir: env.chkDir,
      checkpointIds: chks3,
      workspaces: env.workspaces,
      batchId: edit3.meta.batchId,
    });
    fs.rename = origRename;

    assert.equal(partialRes.ok, false);
    assert.equal(partialRes.meta?.rollbackStatus, "partial", `Expected rollbackStatus='partial', got '${partialRes.meta?.rollbackStatus}'`);
    assert.equal(await fs.readFile(f1, "utf8"), "ONE_V2\n", "Untouched file 1 must be cleanly reverted to pre-restore ONE_V2");
    assert.equal(await fs.readFile(f2, "utf8"), "TWO_EXTERNAL_EDIT\n", "Externally modified file 2 must be preserved");
    assert.equal(await fs.readFile(f3, "utf8"), "THREE_V2\n");
    assert.equal(partialRes.meta.files[0].status, "reverted");
    assert.equal(partialRes.meta.files[1].status, "conflict");
    assert.equal(partialRes.meta.files[2].status, "apply_failed");
  } finally {
    fs.rename = origRename;
    await stopToolsSubsystem();
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] Test 5 (P1-10): restoreCheckpointsBatch external modification fingerprint check & audit");
}

// ============================================================================
// Test 6: 重复执行恢复程序，验证所有终态事务具有幂等性
// ============================================================================
async function test6_RepeatedRecoveryAllTerminalStatesIdempotent() {
  const env = await makeTempEnv("gmh-p1-idemp-");
  const txDir = path.join(env.chkDir, "transactions");
  await fs.mkdir(txDir, { recursive: true });

  const cases = [
    { name: "committed", content: "COMMITTED_DATA\n", expectFileUnlinked: true },
    { name: "rolled_back", content: "ROLLED_BACK_DATA\n", expectFileUnlinked: true },
    { name: "recovered", content: "RECOVERED_DATA\n", expectFileUnlinked: true },
    { name: "recovery_conflict", content: "USER_CONFLICT_DATA\n", expectFileUnlinked: false },
    { name: "recovery_failed", content: "FAILED_DATA\n", expectFileUnlinked: false },
    { name: "rollback_failed", content: "RB_FAILED_DATA\n", expectFileUnlinked: false },
  ];

  try {
    const fileMap = new Map();
    for (const c of cases) {
      const fp = path.join(env.wsDir, `${c.name}.txt`);
      const prevBuf = Buffer.from(`PREV_${c.name}\n`, "utf8");
      const curBuf = Buffer.from(c.content, "utf8");
      await fs.writeFile(fp, curBuf);
      const cid = await captureCheckpoint({
        checkpointsDir: env.chkDir,
        tool: "edit_files_batch",
        filePath: fp,
        existed: true,
        kind: "file",
        contentBuffer: prevBuf,
      });
      fileMap.set(c.name, { fp, expected: c.content, jPath: path.join(txDir, `tx_${c.name}.json`) });
      await fs.writeFile(
        path.join(txDir, `tx_${c.name}.json`),
        JSON.stringify({
          txId: `tx_${c.name}`,
          tool: "edit_files_batch",
          status: c.name,
          createdAt: Date.now() - 1000,
          files: [
            {
              filePath: fp,
              checkpointId: cid,
              prevSha256: sha256BufferHex(prevBuf),
              nextSha256: sha256BufferHex(curBuf),
              tmpPath: "",
            },
          ],
        }),
        "utf8"
      );
    }

    // Also include one genuine crashed "committing" tx to verify it recovers once, then stays idempotent
    const crashPath = path.join(env.wsDir, "crashed.txt");
    const crashPrev = Buffer.from("CRASH_V0\n", "utf8");
    const crashNext = Buffer.from("CRASH_V1\n", "utf8");
    await fs.writeFile(crashPath, crashNext);
    const crashCid = await captureCheckpoint({
      checkpointsDir: env.chkDir,
      tool: "edit_files_batch",
      filePath: crashPath,
      existed: true,
      kind: "file",
      contentBuffer: crashPrev,
    });
    await fs.writeFile(
      path.join(txDir, "tx_crashed_active.json"),
      JSON.stringify({
        txId: "tx_crashed_active",
        tool: "edit_files_batch",
        status: "committing",
        createdAt: Date.now() - 1000,
        files: [
          {
            filePath: crashPath,
            checkpointId: crashCid,
            prevSha256: sha256BufferHex(crashPrev),
            nextSha256: sha256BufferHex(crashNext),
            tmpPath: "",
          },
        ],
      }),
      "utf8"
    );

    // Run #1: only tx_crashed_active should recover
    const r1 = await recoverPendingTransactions({ checkpointsDir: env.chkDir, workspaces: env.workspaces });
    assert.equal(r1.recoveredTransactions, 1, "Only the genuinely uncommitted transaction should be recovered");
    assert.equal(r1.restored.length, 1);
    assert.equal(await fs.readFile(crashPath, "utf8"), "CRASH_V0\n");

    for (const c of cases) {
      const info = fileMap.get(c.name);
      assert.equal(await fs.readFile(info.fp, "utf8"), info.expected, `Terminal '${c.name}' file must NOT be mutated`);
      const exists = await fs.access(info.jPath).then(() => true, () => false);
      assert.equal(exists, !c.expectFileUnlinked, `Journal persistence mismatch for terminal '${c.name}'`);
    }

    // Runs #2 and #3: strictly idempotent no-op across all remaining journals
    for (let run = 2; run <= 3; run++) {
      const r = await recoverPendingTransactions({ checkpointsDir: env.chkDir, workspaces: env.workspaces });
      assert.equal(r.recoveredTransactions, 0, `Repeat recovery run #${run} must recover 0 transactions`);
      assert.equal(r.restored.length, 0);
      assert.equal(r.conflicts.length, 0);
      assert.equal(r.failed.length, 0);
      assert.equal(await fs.readFile(crashPath, "utf8"), "CRASH_V0\n");
      for (const c of cases) {
        const info = fileMap.get(c.name);
        assert.equal(await fs.readFile(info.fp, "utf8"), info.expected);
      }
    }
  } finally {
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] Test 6: Repeated recovery is strictly idempotent across all terminal states");
}

const tests = [
  ["Test 1 (P1-06)", test1_P1_06_ConcurrentCommitAndRecovery],
  ["Test 2 (P1-07)", test2_P1_07_JournalUnlinkEbusyAfterCommit],
  ["Test 3 (P1-08)", test3_P1_08_CrossWorkspaceCrashRecoveryAndCoordination],
  ["Test 4 (P1-09)", test4_P1_09_EvictionIndexReplaceFailurePreservesBlobs],
  ["Test 5 (P1-10)", test5_P1_10_BatchRestoreCompensatingExternalConflict],
  ["Test 6 (Idempotency)", test6_RepeatedRecoveryAllTerminalStatesIdempotent],
];

let failed = 0;
for (const [label, fn] of tests) {
  try {
    await fn();
  } catch (err) {
    failed++;
    console.error(`[FAIL] ${label}: ${err?.stack || err}`);
  }
}
if (failed > 0) {
  console.error(`\n${failed}/${tests.length} Round-2 P1 tests FAILED.`);
  process.exit(1);
}
console.log("\nALL ROUND-2 P1 FAULT-INJECTION TESTS PASSED!");
