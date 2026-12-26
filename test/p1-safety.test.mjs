// Phase 1 regression tests: P1-01 (batch atomicity/rollback/crash recovery), P1-02 (path locks & CAS),
// P1-03 (rollback failure truth & audit), P1-04 (console multi-device race), P1-05 (mandatory safety checkpoints).

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  MAX_CHECKPOINT_BYTES,
  MAX_TOTAL_BLOB_BYTES,
  captureCheckpoint,
  listCheckpoints,
  pinCheckpoints,
  restoreCheckpoint,
  unpinCheckpoints,
} from "../client/checkpoints.mjs";
import * as fileTx from "../client/tools.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { setNativeSearchRunnerForTest, resetNativeSearchCachesForTest } from "../client/fast-search.mjs";
import { fsIndexManager } from "../client/fs-index.mjs";
import { isSensitivePath } from "../client/sandbox.mjs";
import { isSensitivePathSegments } from "../shared/sensitive.mjs";
import { createConsoleHarness } from "./helpers/mock-dom.mjs";

const FIVE_MIB = 5 * 1024 * 1024;

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function createDeferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function withPatchedFs(patches, fn) {
  const originals = {};
  for (const [k, impl] of Object.entries(patches)) {
    originals[k] = fs[k];
    fs[k] = impl;
  }
  try {
    return await fn(originals);
  } finally {
    for (const [k, orig] of Object.entries(originals)) {
      fs[k] = orig;
    }
  }
}

async function runP101Tests(baseDir) {
  const ws = path.join(baseDir, "p1-01-ws");
  const chkDir = path.join(baseDir, "p1-01-chk");
  await fs.mkdir(ws, { recursive: true });
  const state = { mode: "auto", workspaces: [{ path: ws, enabled: true }], checkpointsDir: chkDir };

  const fileA = path.join(ws, "a.txt");
  const fileB = path.join(ws, "b.txt");
  const origA = Buffer.from("\uFEFFalpha\r\nbeta\r\n", "utf-8");
  const origB = Buffer.from("one\r\ntwo\r\n", "utf-8");

  const resetFiles = async () => {
    await fs.writeFile(fileA, origA);
    await fs.writeFile(fileB, origB);
  };

  // Case 1: 2nd file checkpoint creation fails
  await resetFiles();
  let appendCount = 0;
  await withPatchedFs(
    {
      appendFile: async function (...args) {
        if (String(args[0]).endsWith("index.jsonl")) {
          appendCount++;
          if (appendCount === 2) {
            const err = new Error("ENOSPC: simulated checkpoint append failure on second file");
            err.code = "ENOSPC";
            throw err;
          }
        }
        return await this._origAppendFile(...args);
      },
    },
    async (orig) => {
      fs._origAppendFile = orig.appendFile;
      try {
        await assert.rejects(
          executeTool(
            "edit_files_batch",
            {
              files: [
                { path: "a.txt", target: "alpha", replacement: "ALPHA" },
                { path: "b.txt", target: "one", replacement: "ONE" },
              ],
            },
            state
          ),
          /ENOSPC|checkpoint/i
        );
      } finally {
        delete fs._origAppendFile;
      }
    }
  );
  assert.deepEqual(await fs.readFile(fileA), origA, "P1-01 Case 1: fileA must remain byte-for-byte unchanged");
  assert.deepEqual(await fs.readFile(fileB), origB, "P1-01 Case 1: fileB must remain byte-for-byte unchanged");

  // Case 2: 2nd file temp file preparation fails
  await resetFiles();
  let wsWriteCount = 0;
  await withPatchedFs(
    {
      writeFile: async function (...args) {
        const target = path.resolve(String(args[0]));
        const inWs = target.toLowerCase().startsWith(path.resolve(ws).toLowerCase());
        if (inWs) {
          wsWriteCount++;
          if (wsWriteCount === 2) {
            const err = new Error("EIO: simulated temp/second file write failure");
            err.code = "EIO";
            throw err;
          }
        }
        return await this._origWriteFile(...args);
      },
    },
    async (orig) => {
      fs._origWriteFile = orig.writeFile;
      try {
        await assert.rejects(
          executeTool(
            "edit_files_batch",
            {
              files: [
                { path: "a.txt", target: "alpha", replacement: "ALPHA" },
                { path: "b.txt", target: "one", replacement: "ONE" },
              ],
            },
            state
          ),
          /EIO/
        );
      } finally {
        delete fs._origWriteFile;
      }
    }
  );
  assert.deepEqual(await fs.readFile(fileA), origA, "P1-01 Case 2: fileA must remain byte-for-byte unchanged");
  assert.deepEqual(await fs.readFile(fileB), origB, "P1-01 Case 2: fileB must remain byte-for-byte unchanged");
  const wsEntriesAfterTmpFail = await fs.readdir(ws);
  assert.deepEqual(
    wsEntriesAfterTmpFail.filter((n) => n.includes(".tmp") || n.includes(".gmh-tmp")),
    [],
    "P1-01 Case 2: temp files must be cleaned up"
  );

  // Case 3: 2nd file target replacement fails (after 1st file was replaced -> must reverse-rollback 1st file!)
  await resetFiles();
  await withPatchedFs(
    {
      rename: async function (src, dest) {
        if (path.resolve(String(dest)).toLowerCase() === path.resolve(fileB).toLowerCase()) {
          const err = new Error("EACCES: simulated target replace failure on fileB");
          err.code = "EACCES";
          throw err;
        }
        return await this._origRename(src, dest);
      },
      writeFile: async function (...args) {
        const dest = path.resolve(String(args[0]));
        if (dest.toLowerCase() === path.resolve(fileB).toLowerCase()) {
          const err = new Error("EACCES: simulated direct write failure on fileB");
          err.code = "EACCES";
          throw err;
        }
        return await this._origWriteFile(...args);
      },
    },
    async (orig) => {
      fs._origRename = orig.rename;
      fs._origWriteFile = orig.writeFile;
      try {
        await assert.rejects(
          executeTool(
            "edit_files_batch",
            {
              files: [
                { path: "a.txt", target: "alpha", replacement: "ALPHA" },
                { path: "b.txt", target: "one", replacement: "ONE" },
              ],
            },
            state
          ),
          /EACCES/
        );
      } finally {
        delete fs._origRename;
        delete fs._origWriteFile;
      }
    }
  );
  assert.deepEqual(await fs.readFile(fileA), origA, "P1-01 Case 3: fileA must be rolled back byte-for-byte");
  assert.deepEqual(await fs.readFile(fileB), origB, "P1-01 Case 3: fileB must remain byte-for-byte unchanged");
  const wsEntriesAfterRenameFail = await fs.readdir(ws);
  assert.deepEqual(
    wsEntriesAfterRenameFail.filter((n) => n.includes(".tmp") || n.includes(".gmh-tmp")),
    [],
    "P1-01 Case 3: leftover temp files must be cleaned up"
  );

  // Case 4: Successful edit preserves CRLF & BOM byte-for-byte
  await resetFiles();
  const okBatch = await executeTool(
    "edit_files_batch",
    {
      files: [
        { path: "a.txt", target: "alpha", replacement: "ALPHA" },
        { path: "b.txt", target: "one", replacement: "ONE" },
      ],
    },
    state
  );
  assert.equal(okBatch.ok, true);
  assert.deepEqual(await fs.readFile(fileA), Buffer.from("\uFEFFALPHA\r\nbeta\r\n", "utf-8"));
  assert.deepEqual(await fs.readFile(fileB), Buffer.from("ONE\r\ntwo\r\n", "utf-8"));

  // Case 5: Compensating rollback also fails -> must report affected file, reason & recovery checkpointId
  await resetFiles();
  let renameInterceptMode = true;
  let aReplacedOnce = false;
  await withPatchedFs(
    {
      rename: async function (src, dest) {
        const destAbs = path.resolve(String(dest)).toLowerCase();
        if (renameInterceptMode && destAbs === path.resolve(fileB).toLowerCase()) {
          const err = new Error("EACCES: replace B failed");
          err.code = "EACCES";
          throw err;
        }
        if (renameInterceptMode && destAbs === path.resolve(fileA).toLowerCase() && String(src).includes("restore") === false) {
          // Allow initial replace of A, fail subsequent rollback replace of A
          if (!aReplacedOnce) {
            aReplacedOnce = true;
            return await this._origRename(src, dest);
          }
          const err = new Error("EIO: rollback replace A failed");
          err.code = "EIO";
          throw err;
        }
        return await this._origRename(src, dest);
      },
      writeFile: async function (...args) {
        const destAbs = path.resolve(String(args[0])).toLowerCase();
        if (renameInterceptMode && destAbs === path.resolve(fileA).toLowerCase()) {
          const err = new Error("EIO: rollback fallback write A failed");
          err.code = "EIO";
          throw err;
        }
        return await this._origWriteFile(...args);
      },
    },
    async (orig) => {
      fs._origRename = orig.rename;
      fs._origWriteFile = orig.writeFile;
      try {
        let caughtErr = null;
        try {
          await executeTool(
            "edit_files_batch",
            {
              files: [
                { path: "a.txt", target: "alpha", replacement: "ALPHA" },
                { path: "b.txt", target: "one", replacement: "ONE" },
              ],
            },
            state
          );
        } catch (err) {
          caughtErr = err;
        }
        assert.ok(caughtErr, "Expected error when commit & rollback both fail");
        assert.match(caughtErr.message, /a\.txt/i);
        assert.match(caughtErr.message, /chk_/);
        assert.match(caughtErr.message, /EIO|rollback/i);
        assert.ok(!/all.*restored|fully rolled back/i.test(caughtErr.message));
      } finally {
        renameInterceptMode = false;
        delete fs._origRename;
        delete fs._origWriteFile;
      }
    }
  );

  // Case 6: Crash recovery journal (on restart: restore committed-before-crash, keep untouched, preserve externally modified)
  assert.equal(typeof fileTx.recoverPendingTransactions, "function", "recoverPendingTransactions must be exported");
  await resetFiles();
  const fileC = path.join(ws, "c.txt");
  const origC = Buffer.from("gamma\r\ndelta\r\n", "utf-8");
  await fs.writeFile(fileC, origC);

  const cidA = await captureCheckpoint({ checkpointsDir: chkDir, tool: "edit_files_batch", filePath: fileA, existed: true, kind: "file", contentBuffer: origA });
  const cidB = await captureCheckpoint({ checkpointsDir: chkDir, tool: "edit_files_batch", filePath: fileB, existed: true, kind: "file", contentBuffer: origB });
  const cidC = await captureCheckpoint({ checkpointsDir: chkDir, tool: "edit_files_batch", filePath: fileC, existed: true, kind: "file", contentBuffer: origC });

  const newA = Buffer.from("\uFEFFALPHA\r\nbeta\r\n", "utf-8");
  const newB = Buffer.from("ONE\r\ntwo\r\n", "utf-8");
  const extC = Buffer.from("EXTERNAL_MOD_KEEP_ME\r\n", "utf-8");
  const newC = Buffer.from("GAMMA\r\ndelta\r\n", "utf-8");

  await fs.writeFile(fileA, newA); // committed before crash
  await fs.writeFile(fileB, origB); // not yet replaced before crash
  await fs.writeFile(fileC, extC); // replaced or externally modified after crash
  const leftoverTmp = path.join(ws, ".gmh-tmp-crash-leftover");
  await fs.writeFile(leftoverTmp, "stale");

  const txDir = path.join(chkDir, "transactions");
  await fs.mkdir(txDir, { recursive: true });
  await fs.writeFile(
    path.join(txDir, "tx_crash_1.json"),
    JSON.stringify({
      txId: "tx_crash_1",
      status: "committing",
      createdAt: Date.now(),
      files: [
        { filePath: fileA, checkpointId: cidA, prevSha256: sha256Hex(origA), nextSha256: sha256Hex(newA), tmpPath: leftoverTmp },
        { filePath: fileB, checkpointId: cidB, prevSha256: sha256Hex(origB), nextSha256: sha256Hex(newB), tmpPath: path.join(ws, ".gmh-tmp-missing") },
        { filePath: fileC, checkpointId: cidC, prevSha256: sha256Hex(origC), nextSha256: sha256Hex(newC), tmpPath: "" },
      ],
    })
  );

  const recReport = await fileTx.recoverPendingTransactions({ checkpointsDir: chkDir, workspaces: state.workspaces });
  assert.equal(recReport.recoveredTransactions, 1);
  assert.deepEqual(await fs.readFile(fileA), origA, "Crash recovery must restore fileA to origA");
  assert.deepEqual(await fs.readFile(fileB), origB, "Crash recovery must keep fileB at origB");
  assert.deepEqual(await fs.readFile(fileC), extC, "Crash recovery must preserve externally modified fileC");
  assert.equal(recReport.conflicts.length, 1);
  assert.equal(path.resolve(recReport.conflicts[0].filePath), path.resolve(fileC));
  assert.equal(recReport.conflicts[0].checkpointId, cidC);
  await assert.rejects(fs.stat(leftoverTmp), { code: "ENOENT" });

  console.log("[P1-01] All batch commit/rollback/crash-recovery checks passed");
}

async function runP102Tests(baseDir) {
  const ws = path.join(baseDir, "p1-02-ws");
  const sub = path.join(ws, "sub");
  const chkDir = path.join(baseDir, "p1-02-chk");
  await fs.mkdir(sub, { recursive: true });
  const state = { mode: "auto", workspaces: [{ path: ws, enabled: true }], checkpointsDir: chkDir };

  // Case 1: Two concurrent write_file calls carrying identical expected_sha256 with readFile barrier
  const raceFile = path.join(ws, "race.txt");
  const v1 = Buffer.from("version-1\n", "utf-8");
  await fs.writeFile(raceFile, v1);
  const hash1 = sha256Hex(v1);

  let readArrivals = 0;
  const bothReadGate = createDeferred();
  await withPatchedFs(
    {
      readFile: async function (...args) {
        const res = await this._origReadFile(...args);
        if (path.resolve(String(args[0])).toLowerCase() === path.resolve(raceFile).toLowerCase()) {
          readArrivals++;
          if (readArrivals === 1) {
            // Only wait briefly if second request can enter concurrently (reproduces old bug);
            // with per-path lock, request 2 waits outside the lock so release after 80ms!
            await Promise.race([bothReadGate.promise, new Promise((r) => setTimeout(r, 80))]);
          } else if (readArrivals === 2) {
            bothReadGate.resolve();
          }
        }
        return res;
      },
    },
    async (orig) => {
      fs._origReadFile = orig.readFile;
      try {
        const [r1, r2] = await Promise.allSettled([
          executeTool("write_file", { path: "race.txt", content: "writer-1\n", expected_sha256: hash1 }, state),
          executeTool("write_file", { path: "race.txt", content: "writer-2\n", expected_sha256: hash1 }, state),
        ]);
        const fulfilled = [r1, r2].filter((r) => r.status === "fulfilled");
        const rejected = [r1, r2].filter((r) => r.status === "rejected");
        assert.equal(fulfilled.length, 1, `Expected exactly 1 CAS winner, got ${fulfilled.length}`);
        assert.equal(rejected.length, 1, `Expected exactly 1 CAS loser, got ${rejected.length}`);
        assert.match(rejected[0].reason.message, /CAS conflict/);
        const winnerContent = fulfilled[0].value.meta.diff.includes("writer-1") ? "writer-1\n" : "writer-2\n";
        assert.equal(await fs.readFile(raceFile, "utf-8"), winnerContent);
      } finally {
        delete fs._origReadFile;
      }
    }
  );

  // Case 2: Windows case insensitivity & relative path alias & symlink/junction
  const caseFile = path.join(ws, "CaseFile.txt");
  const cv1 = Buffer.from("case-v1\n", "utf-8");
  await fs.writeFile(caseFile, cv1);
  const cHash1 = sha256Hex(cv1);
  const [c1, c2] = await Promise.allSettled([
    executeTool("edit_file", { path: "CaseFile.txt", target: "case-v1", replacement: "case-A", expected_sha256: cHash1 }, state),
    executeTool("edit_file", { path: "./sub/../casefile.txt", target: "case-v1", replacement: "case-B", expected_sha256: cHash1 }, state),
  ]);
  assert.equal([c1, c2].filter((r) => r.status === "fulfilled").length, 1, "Case-insensitive / alias paths must serialize");
  assert.equal([c1, c2].filter((r) => r.status === "rejected").length, 1);

  // Case 3: Single write vs batch crossing + reverse-order overlapping batches [A,B] and [B,A]
  const ovA = path.join(ws, "ovA.txt");
  const ovB = path.join(ws, "ovB.txt");
  await fs.writeFile(ovA, "init-a\n");
  await fs.writeFile(ovB, "init-b\n");
  const hOvA = sha256Hex(Buffer.from("init-a\n"));
  const hOvB = sha256Hex(Buffer.from("init-b\n"));

  const [b1, b2, s1] = await Promise.allSettled([
    executeTool(
      "edit_files_batch",
      {
        files: [
          { path: "ovA.txt", target: "init-a", replacement: "batch1-a", expected_sha256: hOvA },
          { path: "ovB.txt", target: "init-b", replacement: "batch1-b", expected_sha256: hOvB },
        ],
      },
      state
    ),
    executeTool(
      "edit_files_batch",
      {
        files: [
          { path: "ovB.txt", target: "init-b", replacement: "batch2-b", expected_sha256: hOvB },
          { path: "ovA.txt", target: "init-a", replacement: "batch2-a", expected_sha256: hOvA },
        ],
      },
      state
    ),
    executeTool("write_file", { path: "ovA.txt", content: "single-a\n", expected_sha256: hOvA }, state),
  ]);
  const ovWins = [b1, b2, s1].filter((r) => r.status === "fulfilled");
  const ovFails = [b1, b2, s1].filter((r) => r.status === "rejected");
  assert.equal(ovWins.length, 1, "Only 1 overlapping CAS operation may succeed without deadlock");
  assert.equal(ovFails.length, 2);

  // Case 4: Unrelated files run concurrently without blocking
  const unA = path.join(ws, "unrelA.txt");
  const unB = path.join(ws, "unrelB.txt");
  await fs.writeFile(unA, "u1");
  await fs.writeFile(unB, "u2");
  const lockEnter = createDeferred();
  let bCompletedWhileAHeld = false;
  await withPatchedFs(
    {
      rename: async function (src, dest) {
        if (path.resolve(String(dest)).toLowerCase() === path.resolve(unA).toLowerCase()) {
          await Promise.race([lockEnter.promise, new Promise((r) => setTimeout(r, 300))]);
        }
        return await this._origRename(src, dest);
      },
    },
    async (orig) => {
      fs._origRename = orig.rename;
      try {
        const pA = executeTool("write_file", { path: "unrelA.txt", content: "u1-next" }, state);
        const pB = executeTool("write_file", { path: "unrelB.txt", content: "u2-next" }, state).then((res) => {
          bCompletedWhileAHeld = true;
          lockEnter.resolve();
          return res;
        });
        await Promise.all([pA, pB]);
        assert.equal(bCompletedWhileAHeld, true, "Unrelated file writes must not block each other");
      } finally {
        delete fs._origRename;
      }
    }
  );

  // Case 5: AbortSignal cancel while waiting for lock & exception inside lock release locks cleanly
  const abortFile = path.join(ws, "abort.txt");
  await fs.writeFile(abortFile, "a0");
  const holdEntered = createDeferred();
  const holdWrite = createDeferred();
  let releasedOnce = false;
  await withPatchedFs(
    {
      rename: async function (src, dest) {
        if (path.resolve(String(dest)).toLowerCase() === path.resolve(abortFile).toLowerCase() && !releasedOnce) {
          releasedOnce = true;
          holdEntered.resolve();
          await holdWrite.promise;
        }
        return await this._origRename(src, dest);
      },
    },
    async (orig) => {
      fs._origRename = orig.rename;
      try {
        const holder = executeTool("write_file", { path: "abort.txt", content: "a1" }, state);
        await holdEntered.promise;
        const ac = new AbortController();
        const waiter = executeTool("write_file", { path: "abort.txt", content: "a2" }, { ...state, signal: ac.signal });
        setTimeout(() => ac.abort(new Error("cancelled")), 30);
        await assert.rejects(waiter, /abort|cancel/i);
        holdWrite.resolve();
        await holder;
      } finally {
        delete fs._origRename;
      }
    }
  );
  // Lock must be released; subsequent write must succeed
  const afterAbort = await executeTool("write_file", { path: "abort.txt", content: "a3" }, state);
  assert.equal(afterAbort.ok, true);

  // Case 6: Verify-time external modification detected before auto-rollback
  const extVerFile = path.join(ws, "ext-verify.txt");
  await fs.writeFile(extVerFile, "v0\n");
  // During verify command, overwrite ext-verify.txt externally and exit 1
  const verCmd = `node -e "require('fs').writeFileSync(process.argv[1],'EXTERNAL_DURING_VERIFY\\n');process.exit(1)" "${extVerFile.replace(/\\/g, "\\\\")}"`;
  const verConflictRes = await executeTool(
    "edit_file",
    {
      path: "ext-verify.txt",
      target: "v0",
      replacement: "v1",
      verify: verCmd,
      rollback_on_fail: true,
    },
    state
  );
  assert.equal(verConflictRes.ok, false);
  assert.equal(verConflictRes.meta.rolledBack, false);
  assert.equal(await fs.readFile(extVerFile, "utf-8"), "EXTERNAL_DURING_VERIFY\n", "Auto-rollback must not overwrite external modification made during verify");
  assert.equal(verConflictRes.meta.files?.[0]?.rollbackStatus, "conflict");

  // Also test exception inside lock releases locks cleanly
  await assert.rejects(
    executeTool("edit_file", { path: "ext-verify.txt", target: "DOES_NOT_EXIST", replacement: "X" }, state),
    /not found/
  );
  const afterEx = await executeTool("write_file", { path: "ext-verify.txt", content: "after-ex\n" }, state);
  assert.equal(afterEx.ok, true);

  console.log("[P1-02] All concurrency lock & CAS checks passed");
}

async function runP103Tests(baseDir) {
  const ws = path.join(baseDir, "p1-03-ws");
  const chkDir = path.join(baseDir, "p1-03-chk");
  await fs.mkdir(ws, { recursive: true });
  const state = { mode: "auto", workspaces: [{ path: ws, enabled: true }], checkpointsDir: chkDir };

  const f1 = path.join(ws, "f1.txt");
  const f2 = path.join(ws, "f2.txt");
  const f3 = path.join(ws, "f3.txt");
  await fs.writeFile(f1, "f1-old\n");
  await fs.writeFile(f2, "f2-old\n");
  await fs.writeFile(f3, "f3-old\n");

  // Case 1: 3-file batch verify fails + 1 of 3 restores fails with I/O error
  let f2RestoreFails = true;
  await withPatchedFs(
    {
      rename: async function (src, dest) {
        if (f2RestoreFails && path.resolve(String(dest)).toLowerCase() === path.resolve(f2).toLowerCase() && String(src).includes(".tmp")) {
          const err = new Error("EIO: simulated restore failure on f2");
          err.code = "EIO";
          throw err;
        }
        return await this._origRename(src, dest);
      },
      writeFile: async function (...args) {
        if (f2RestoreFails && path.resolve(String(args[0])).toLowerCase() === path.resolve(f2).toLowerCase()) {
          const err = new Error("EIO: simulated fallback restore failure on f2");
          err.code = "EIO";
          throw err;
        }
        return await this._origWriteFile(...args);
      },
    },
    async (orig) => {
      fs._origRename = orig.rename;
      fs._origWriteFile = orig.writeFile;
      try {
        // Pre-seed f1/f2/f3 edits via batch with failing verify; note f2 hook fails only on restoreCheckpoint's writeFileAtomic!
        // To let phase 2 staging/rename succeed on f2 first, trigger failure only AFTER verify runs:
        f2RestoreFails = false;
      } finally {
        delete fs._origRename;
        delete fs._origWriteFile;
      }
    }
  );

  // Use a clean wrapper that enables f2 restore failure once verify has started (i.e. when blobs are read back)
  let readBlobCount = 0;
  await withPatchedFs(
    {
      readFile: async function (...args) {
        const p = String(args[0]);
        if (p.includes(`${path.sep}blobs${path.sep}`) || p.endsWith(".bin")) {
          readBlobCount++;
        }
        return await this._origReadFile(...args);
      },
      writeFile: async function (...args) {
        const p = path.resolve(String(args[0])).toLowerCase();
        if (readBlobCount > 0 && p === path.resolve(f2).toLowerCase()) {
          const err = new Error("EIO: simulated restore failure on f2");
          err.code = "EIO";
          throw err;
        }
        return await this._origWriteFile(...args);
      },
      rename: async function (src, dest) {
        const p = path.resolve(String(dest)).toLowerCase();
        if (readBlobCount > 0 && p === path.resolve(f2).toLowerCase()) {
          const err = new Error("EIO: simulated restore rename failure on f2");
          err.code = "EIO";
          throw err;
        }
        return await this._origRename(src, dest);
      },
    },
    async (orig) => {
      fs._origReadFile = orig.readFile;
      fs._origWriteFile = orig.writeFile;
      fs._origRename = orig.rename;
      try {
        const res = await executeTool(
          "edit_files_batch",
          {
            files: [
              { path: "f1.txt", target: "f1-old", replacement: "f1-new" },
              { path: "f2.txt", target: "f2-old", replacement: "f2-new" },
              { path: "f3.txt", target: "f3-old", replacement: "f3-new" },
            ],
            verify: 'node -e "console.error(\'VERIFY_BOOM\'); process.exit(3)"',
            rollback_on_fail: true,
          },
          state
        );
        assert.equal(res.ok, false);
        assert.equal(res.meta.rolledBack, false, "P1-03: partial rollback failure must NOT return rolledBack=true");
        assert.equal(res.meta.rollbackStatus, "partial");
        assert.equal(res.meta.verifyExitCode, 3);
        assert.ok(res.meta.verifyStderr.includes("VERIFY_BOOM") || res.text.includes("VERIFY_BOOM"));
        assert.equal(await fs.readFile(f1, "utf-8"), "f1-old\n", "f1 should be restored");
        assert.equal(await fs.readFile(f2, "utf-8"), "f2-new\n", "f2 should retain modified content after failed restore");
        assert.equal(await fs.readFile(f3, "utf-8"), "f3-old\n", "f3 should be restored");
        assert.ok(Array.isArray(res.meta.files) && res.meta.files.length === 3);
        const s1 = res.meta.files.find((x) => path.resolve(x.filePath) === path.resolve(f1));
        const s2 = res.meta.files.find((x) => path.resolve(x.filePath) === path.resolve(f2));
        const s3 = res.meta.files.find((x) => path.resolve(x.filePath) === path.resolve(f3));
        assert.equal(s1.rollbackStatus, "restored");
        assert.equal(s2.rollbackStatus, "failed");
        assert.ok(s2.rollbackError.includes("EIO"));
        assert.match(s2.checkpointId, /^chk_/);
        assert.ok(res.meta.diff.includes("f2-new") && !res.meta.diff.includes("f1-new"), "meta.diff should reflect remaining modified file(s)");
        assert.equal(s3.rollbackStatus, "restored");
      } finally {
        delete fs._origReadFile;
        delete fs._origWriteFile;
        delete fs._origRename;
      }
    }
  );

  // Case 2: All restored successfully -> rolledBack === true
  await fs.writeFile(f1, "f1-old\n");
  await fs.writeFile(f2, "f2-old\n");
  const allOkRb = await executeTool(
    "edit_files_batch",
    {
      files: [
        { path: "f1.txt", target: "f1-old", replacement: "f1-new" },
        { path: "f2.txt", target: "f2-old", replacement: "f2-new" },
      ],
      verify: 'node -e "process.exit(1)"',
      rollback_on_fail: true,
    },
    state
  );
  assert.equal(allOkRb.ok, false);
  assert.equal(allOkRb.meta.rolledBack, true);
  assert.equal(allOkRb.meta.rollbackStatus, "restored");
  assert.equal(await fs.readFile(f1, "utf-8"), "f1-old\n");
  assert.equal(await fs.readFile(f2, "utf-8"), "f2-old\n");

  // Case 3: rollback_on_fail=false keeps changes and sets rolledBack === false
  const keptRes = await executeTool(
    "edit_file",
    {
      path: "f1.txt",
      target: "f1-old",
      replacement: "f1-kept",
      verify: 'node -e "process.exit(2)"',
      rollback_on_fail: false,
    },
    state
  );
  assert.equal(keptRes.ok, false);
  assert.equal(keptRes.meta.rolledBack, false);
  assert.equal(await fs.readFile(f1, "utf-8"), "f1-kept\n");

  // Case 4: Verify cancelled via AbortSignal still executes rollback when rollback_on_fail=true
  await fs.writeFile(f1, "f1-before-cancel\n");
  const cancelAc = new AbortController();
  setTimeout(() => cancelAc.abort(new Error("RPC cancelled")), 120);
  const cancelRes = await executeTool(
    "edit_file",
    {
      path: "f1.txt",
      target: "f1-before-cancel",
      replacement: "f1-during-cancel",
      verify: 'node -e "setTimeout(() => {}, 5000)"',
      rollback_on_fail: true,
    },
    { ...state, signal: cancelAc.signal }
  );
  assert.equal(cancelRes.ok, false);
  assert.equal(cancelRes.meta.rolledBack, true);
  assert.equal(cancelRes.meta.verifyStatus, "cancelled");
  assert.equal(await fs.readFile(f1, "utf-8"), "f1-before-cancel\n");

  console.log("[P1-03] All verify/rollback result truth checks passed");
}

async function runP104Tests() {
  const devADeferred = createDeferred();
  const devBDeferred = createDeferred();
  const devA2Deferred = createDeferred();
  let devACallCount = 0;
  const postedActions = [];
  const sockets = [];

  class FakeWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.sent = [];
      sockets.push(this);
      setTimeout(() => {
        if (this.readyState === 0) {
          this.readyState = 1;
          this.onopen?.();
        }
      }, 5);
    }
    send(data) { this.sent.push(data); }
    close() {
      this.readyState = 3;
      this.onclose?.();
    }
    emitMessage(obj) {
      this.onmessage?.({ data: typeof obj === "string" ? obj : JSON.stringify(obj) });
    }
  }

  const makeState = (id, name, wsPath, mode) => ({
    device: { device_id: id, name, gateway_token: `tok_${id}` },
    meta: {
      online: true,
      deviceName: name,
      mode,
      ocrMode: "off",
      workspaces: [{ path: wsPath, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }],
      domainPolicy: { blockedDomains: [], allowedDomains: [], strictAllowlist: false },
      externalToolsState: [],
      externalServersState: [],
      approvals: [],
      commands: [],
      diffs: [],
      jobs: [],
    },
  });

  const devAInfo = makeState("dev_A", "Device A", "C:\\ws-A", "auto");
  const devBInfo = makeState("dev_B", "Device B", "C:\\ws-B", "readonly");

  const makeJsonRes = (data, status = 200) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    text: async () => JSON.stringify(data),
    json: async () => data,
  });

  const harness = await createConsoleHarness({
    WebSocketImpl: FakeWebSocket,
    fetchImpl: async (url, opts = {}) => {
      const u = String(url);
      if (u === "/api/admin/devices") {
        return makeJsonRes({
          devices: [
            { device_id: "dev_A", name: "Device A" },
            { device_id: "dev_B", name: "Device B" },
          ],
        });
      }
      if (u.startsWith("/api/admin/devices/dev_A?meta=1")) {
        devACallCount++;
        const info = devACallCount === 1 ? await devADeferred.promise : await devA2Deferred.promise;
        return makeJsonRes(info);
      }
      if (u.startsWith("/api/admin/devices/dev_B?meta=1")) {
        const info = await devBDeferred.promise;
        return makeJsonRes(info);
      }
      if (opts.method === "POST" || opts.method === "PUT" || opts.method === "PATCH" || opts.method === "DELETE") {
        const body = opts.body ? JSON.parse(opts.body) : {};
        postedActions.push({ url: u, method: opts.method, body });
        return makeJsonRes({ ok: true, ...body });
      }
      return makeJsonRes({ ok: true });
    },
  });

  try {
    await harness.mount("p104-1");
    const sel = harness.doc.getElementById("deviceSelect");
    assert.equal(sel.value, "dev_A");

    // Controls should be disabled while device A is still loading
    assert.equal(harness.doc.getElementById("btnRotateToken").disabled, true, "Mutation buttons must be disabled while device loads");

    // Switch to B while A is still pending
    sel.value = "dev_B";
    await sel.dispatchEvent({ type: "change" });

    // B resolves first!
    devBDeferred.resolve(devBInfo);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(harness.doc.getElementById("devId").textContent, "dev_B");
    assert.equal(harness.doc.getElementById("devTitle").textContent, "Device B");
    assert.equal(harness.doc.getElementById("modeReadonly").checked, true);

    // Now stale A resolves later!
    devADeferred.resolve(devAInfo);
    await new Promise((r) => setTimeout(r, 30));

    // Must remain on B!
    assert.equal(sel.value, "dev_B", "P1-04: device selector must remain dev_B");
    assert.equal(harness.doc.getElementById("devId").textContent, "dev_B", "P1-04: stale A response overwrote devId");
    assert.equal(harness.doc.getElementById("devTitle").textContent, "Device B", "P1-04: stale A response overwrote devTitle");
    assert.equal(harness.doc.getElementById("modeReadonly").checked, true, "P1-04: stale A response overwrote mode");

    // Any stale socket from A emitting late snapshot must be ignored
    for (const s of sockets) {
      if (s.url.includes("dev_A")) {
        s.emitMessage({ type: "snapshot", ...devAInfo.meta, deviceId: "dev_A" });
      }
    }
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(harness.doc.getElementById("devTitle").textContent, "Device B");

    // Trigger workspace toggle on B -> must submit to dev_B with B's workspace (C:\ws-B), NOT A's!
    const wsBtn = harness.doc.getElementById("wsList").querySelector('button[data-ws-action="toggle"]');
    assert.ok(wsBtn, "Expected workspace toggle button for B");
    await harness.doc.getElementById("wsList").dispatchEvent({
      type: "click",
      target: wsBtn,
    });
    await new Promise((r) => setTimeout(r, 20));
    const wsPost = postedActions.find((p) => p.url.includes("/workspaces"));
    assert.ok(wsPost, "Expected POST to workspaces");
    assert.ok(wsPost.url.includes("/dev_B/workspaces"), `Expected dev_B target, got ${wsPost.url}`);
    assert.equal(wsPost.body.workspaces[0].path, "C:\\ws-B", "Submitted workspaces must come from B, not A");

    // Also test A -> B -> A quick switch where A2 finishes before an old A1 socket or error
    sel.value = "dev_A";
    await sel.dispatchEvent({ type: "change" });
    devA2Deferred.resolve(makeState("dev_A", "Device A2", "C:\\ws-A2", "bypass"));
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(harness.doc.getElementById("devTitle").textContent, "Device A2");
    assert.equal(harness.doc.getElementById("modeBypass").checked, true);

    // Late message on earlier dev_A socket (sockets[0]) must be ignored because A2 is a newer socket
    if (sockets[0] && sockets[0].url.includes("dev_A")) {
      sockets[0].emitMessage({ type: "snapshot", ...devAInfo.meta, deviceName: "STALE_A1", deviceId: "dev_A" });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(harness.doc.getElementById("devTitle").textContent, "Device A2");
    }

    // Logout must disconnect WS, stop ping timer, and reset UI
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(harness.doc.getElementById("loginCard").classList.contains("hidden"), false);
  } finally {
    await harness.doc.getElementById("btnLogout").dispatchEvent({ type: "click" }).catch(() => {});
    harness.restore();
  }

  console.log("[P1-04] All multi-device async race checks passed");
}

async function runP105Tests(baseDir) {
  const ws = path.join(baseDir, "p1-05-ws");
  const chkDir = path.join(baseDir, "p1-05-chk");
  await fs.mkdir(ws, { recursive: true });
  const state = { mode: "auto", workspaces: [{ path: ws, enabled: true }], checkpointsDir: chkDir };

  // Boundary: 5 MiB - 1, 5 MiB, 5 MiB + 1
  const minus1Buf = Buffer.alloc(FIVE_MIB - 1, 0x61); // 'a'
  const exactBuf = Buffer.alloc(FIVE_MIB, 0x62); // 'b'
  const plus1Buf = Buffer.alloc(FIVE_MIB + 1, 0x63); // 'c'

  const fMinus1 = path.join(ws, "minus1.txt");
  const fExact = path.join(ws, "exact5m.txt");
  const fPlus1 = path.join(ws, "plus1.txt");

  await fs.writeFile(fMinus1, minus1Buf);
  const wMinus1 = await executeTool("write_file", { path: "minus1.txt", content: "small" }, state);
  assert.equal(wMinus1.ok, true);
  assert.match(wMinus1.meta.checkpointId, /^chk_/);
  await restoreCheckpoint({ checkpointsDir: chkDir, checkpointId: wMinus1.meta.checkpointId, workspaces: state.workspaces });
  assert.deepEqual(await fs.readFile(fMinus1), minus1Buf);

  await fs.writeFile(fExact, exactBuf);
  const wExact = await executeTool("write_file", { path: "exact5m.txt", content: "small" }, state);
  assert.equal(wExact.ok, true);
  assert.match(wExact.meta.checkpointId, /^chk_/);
  await restoreCheckpoint({ checkpointsDir: chkDir, checkpointId: wExact.meta.checkpointId, workspaces: state.workspaces });
  assert.deepEqual(await fs.readFile(fExact), exactBuf);

  // 5 MiB + 1: write_file overwrite must REFUSE and keep original file intact!
  await fs.writeFile(fPlus1, plus1Buf);
  await assert.rejects(
    executeTool("write_file", { path: "plus1.txt", content: "overwrite-attempt" }, state),
    /5\s*MiB|5242880|checkpoint|snapshot/i
  );
  assert.deepEqual(await fs.readFile(fPlus1), plus1Buf, "P1-05: >5MiB file must NOT be overwritten without snapshot");

  // 5 MiB + 1: delete_file must REFUSE and keep original file intact!
  await assert.rejects(
    executeTool("delete_file", { path: "plus1.txt", reason: "test delete" }, state),
    /5\s*MiB|5242880|checkpoint|snapshot/i
  );
  assert.deepEqual(await fs.readFile(fPlus1), plus1Buf, "P1-05: >5MiB file must NOT be deleted without snapshot");

  // 5 MiB + 1 restore scenario:
  // 1) Create 4-byte file via write_file (records chkCreate: existed=false) and edit to 4 bytes (records chkEdit: "abcd")
  const growFile = path.join(ws, "grow.bin");
  const wCreate = await executeTool("write_file", { path: "grow.bin", content: "abcd" }, state);
  const wEdit = await executeTool("write_file", { path: "grow.bin", content: "wxyz" }, state);
  // 2) File grows externally to 5 MiB + 1
  const bigCurrent = Buffer.alloc(FIVE_MIB + 1, 0x64);
  await fs.writeFile(growFile, bigCurrent);
  // 3) Restoring to 4-byte checkpoint OR creation checkpoint must REFUSE and keep 5 MiB + 1 bytes intact!
  await assert.rejects(
    restoreCheckpoint({ checkpointsDir: chkDir, checkpointId: wEdit.meta.checkpointId, workspaces: state.workspaces }),
    /5\s*MiB|5242880|safety|snapshot/i
  );
  assert.deepEqual(await fs.readFile(growFile), bigCurrent, "P1-05: restore must not overwrite 5MiB+1 file without safety snapshot");

  await assert.rejects(
    restoreCheckpoint({ checkpointsDir: chkDir, checkpointId: wCreate.meta.checkpointId, workspaces: state.workspaces }),
    /5\s*MiB|5242880|safety|snapshot/i
  );
  assert.deepEqual(await fs.readFile(growFile), bigCurrent, "P1-05: restore to creation must not delete 5MiB+1 file without safety snapshot");

  // 4) If file is exactly 5 MiB, restore to 4 bytes succeeds AND produces usable safety checkpoint to undo!
  const exactCurrent = Buffer.alloc(FIVE_MIB, 0x65);
  await fs.writeFile(growFile, exactCurrent);
  const rOk = await restoreCheckpoint({ checkpointsDir: chkDir, checkpointId: wEdit.meta.checkpointId, workspaces: state.workspaces });
  assert.equal(rOk.ok, true);
  assert.equal(await fs.readFile(growFile, "utf-8"), "abcd");
  assert.match(rOk.meta.checkpointId, /^chk_/);
  const undoOk = await restoreCheckpoint({ checkpointsDir: chkDir, checkpointId: rOk.meta.checkpointId, workspaces: state.workspaces });
  assert.equal(undoOk.ok, true);
  assert.deepEqual(await fs.readFile(growFile), exactCurrent);

  // Missing checkpointsDir -> must refuse destructive operations
  const smallFile = path.join(ws, "small.txt");
  await fs.writeFile(smallFile, "keep-me");
  await assert.rejects(
    executeTool("write_file", { path: "small.txt", content: "lost" }, { mode: "auto", workspaces: state.workspaces, checkpointsDir: "" }),
    /checkpoint/i
  );
  assert.equal(await fs.readFile(smallFile, "utf-8"), "keep-me");
  await assert.rejects(
    executeTool("delete_file", { path: "small.txt", reason: "test" }, { mode: "auto", workspaces: state.workspaces, checkpointsDir: "" }),
    /checkpoint/i
  );
  assert.equal(await fs.readFile(smallFile, "utf-8"), "keep-me");

  // Snapshot write failure during delete_file -> must refuse and keep file
  await withPatchedFs(
    {
      appendFile: async function (...args) {
        if (String(args[0]).endsWith("index.jsonl")) {
          const err = new Error("ENOSPC: simulated checkpoint write failure");
          err.code = "ENOSPC";
          throw err;
        }
        return await this._origAppendFile(...args);
      },
    },
    async (orig) => {
      fs._origAppendFile = orig.appendFile;
      try {
        await assert.rejects(
          executeTool("delete_file", { path: "small.txt", reason: "test" }, state),
          /ENOSPC/
        );
      } finally {
        delete fs._origAppendFile;
      }
    }
  );
  assert.equal(await fs.readFile(smallFile, "utf-8"), "keep-me");

  // Total storage capacity insufficient during pinned multi-file batch (> 50 MiB across active pinned checkpoints)
  const capChkDir = path.join(baseDir, "p1-05-cap-chk");
  const capWs = path.join(baseDir, "p1-05-cap-ws");
  await fs.mkdir(capWs, { recursive: true });
  const makeLowCompressUtf8 = (targetBytes) => {
    const raw = crypto.randomBytes(Math.ceil((targetBytes * 2) / 3));
    let out = "";
    for (let i = 0; i + 1 < raw.length; i += 2) {
      const v = (raw[i] << 8) | raw[i + 1];
      const cp = 0x0800 + (v % (0xd7ff - 0x0800));
      out += String.fromCharCode(cp);
    }
    return out.slice(0, Math.floor(targetBytes / 3));
  };
  // Pre-pin 4 distinct ~4.1 MiB (compressed) checkpoints (~16.4 MiB)
  const prePinned = [];
  for (let i = 0; i < 4; i++) {
    const p = path.join(capWs, `pin_${i}.txt`);
    const body = makeLowCompressUtf8(5_100_000);
    await fs.writeFile(p, body, "utf-8");
    const cid = await captureCheckpoint({
      checkpointsDir: capChkDir,
      tool: "edit_files_batch",
      filePath: p,
      existed: true,
      kind: "file",
      contentBuffer: Buffer.from(body, "utf-8"),
      pin: true,
    });
    prePinned.push(cid);
  }
  const batchFiles = [];
  for (let i = 0; i < 10; i++) {
    const p = path.join(capWs, `big_${i}.txt`);
    const body = makeLowCompressUtf8(5_100_000);
    await fs.writeFile(p, `${body}\nTAIL_${i}\n`, "utf-8");
    batchFiles.push({ path: `big_${i}.txt`, target: `TAIL_${i}`, replacement: `NEW_${i}` });
  }
  try {
    await assert.rejects(
      executeTool("edit_files_batch", { files: batchFiles }, { mode: "auto", workspaces: [{ path: capWs, enabled: true }], checkpointsDir: capChkDir }),
      /budget|capacity|50|MAX_TOTAL_BLOB_BYTES/i
    );
  } finally {
    unpinCheckpoints(capChkDir, prePinned);
  }
  for (let i = 0; i < 10; i++) {
    const content = await fs.readFile(path.join(capWs, `big_${i}.txt`), "utf-8");
    assert.ok(content.endsWith(`TAIL_${i}\n`), `File big_${i}.txt must remain unmodified on checkpoint capacity failure`);
  }

  console.log("[P1-05] All mandatory safety checkpoint boundary & failure checks passed");
}

async function runP103SensitiveBackupTests(baseDir) {
  const blockedSamples = [
    "servers.json",
    "servers.json.bak",
    "SERVERS.JSON.BAK",
    "sub/nested/servers.json.bak",
    "servers.json.bak.1",
    "servers.json.old",
    "servers.json.orig",
    "servers.json.tmp",
    "servers.json.temp",
    "servers.json.swp",
    "servers.json~",
    "servers.json-bak",
    ".servers.json.swp",
    "#servers.json#",
    ".#servers.json",
    "servers.bak.json",
    "servers.local.json",
    "servers.json.bak. ",
    "servers.json.bak::$DATA",
    ".dev.vars.local",
    ".dev.vars.bak",
    ".dev.vars~",
    ".env~",
  ];
  for (const s of blockedSamples) {
    assert.equal(isSensitivePathSegments(s), true, `Expected sensitive segments block for ${JSON.stringify(s)}`);
    assert.equal(isSensitivePath(path.join(baseDir, s.replace(/:\$DATA$/i, ""))), true, `Expected sensitive block for ${JSON.stringify(s)}`);
  }

  const allowedSamples = [
    "servers.example.json",
    "sub/servers.example.json",
    ".dev.vars.example",
    ".env.example",
    "mock-servers.json",
    "pw-servers.json",
    "servers.schema.json",
    "servers.mjs",
  ];
  for (const s of allowedSamples) {
    assert.equal(isSensitivePathSegments(s), false, `Expected example/unrelated file allowed: ${JSON.stringify(s)}`);
    assert.equal(isSensitivePath(path.join(baseDir, s)), false, `Expected allowed path for ${JSON.stringify(s)}`);
  }

  // Synthetic workspace verification across all supported read/list/search/diff paths
  const ws = path.join(baseDir, "p1-03-sens-ws");
  await fs.mkdir(path.join(ws, "sub"), { recursive: true });
  const secretMarker = "SYNTH_BAK_SECRET_MARKER_987654";
  const exampleMarker = "SYNTH_EXAMPLE_PUBLIC_MARKER_123456";
  const synthExampleToken = "SYNTH_EXAMPLE_CLIENT_TOKEN_555666";
  await fs.writeFile(path.join(ws, "servers.json"), `{"secret":"${secretMarker}"}\n`);
  await fs.writeFile(path.join(ws, "servers.json.bak"), `{"secret":"${secretMarker}"}\n`);
  await fs.writeFile(path.join(ws, "sub", "SERVERS.JSON.OLD"), `{"secret":"${secretMarker}"}\n`);
  await fs.writeFile(path.join(ws, ".dev.vars.bak"), `TOKEN=${secretMarker}\n`);
  await fs.writeFile(path.join(ws, "servers.example.json"), `{"note":"${exampleMarker}"}\n`);
  await fs.writeFile(
    path.join(ws, ".dev.vars.example"),
    `PUBLIC_NOTE=${exampleMarker}\nCLIENT_TOKEN=${synthExampleToken}\n`
  );
  await fs.writeFile(path.join(ws, "normal.mjs"), `export const ok = "${exampleMarker}";\n`);

  const state = { mode: "auto", workspaces: [{ path: ws, enabled: true }], checkpointsDir: path.join(baseDir, "p1-03-sens-chk") };

  // read_file
  await assert.rejects(executeTool("read_file", { path: "servers.json.bak" }, state), /敏感|sensitive/i);
  await assert.rejects(executeTool("read_file", { path: "sub/SERVERS.JSON.OLD" }, state), /敏感|sensitive/i);
  await assert.rejects(executeTool("read_file", { path: ".dev.vars.bak" }, state), /敏感|sensitive/i);
  const readEx = await executeTool("read_file", { path: "servers.example.json" }, state);
  assert.equal(readEx.ok, true);
  assert.ok(readEx.text.includes(exampleMarker));
  const readEnvEx = await executeTool("read_file", { path: ".dev.vars.example" }, state);
  assert.equal(readEnvEx.ok, true);
  assert.ok(readEnvEx.text.includes(`PUBLIC_NOTE=${exampleMarker}`), ".dev.vars.example non-sensitive value must be preserved");
  assert.ok(!readEnvEx.text.includes(synthExampleToken), ".dev.vars.example synthetic CLIENT_TOKEN must be redacted");
  assert.ok(readEnvEx.text.includes("CLIENT_TOKEN=[REDACTED]"), ".dev.vars.example CLIENT_TOKEN should be redacted to [REDACTED]");

  // read_files_batch
  const batchRead = await executeTool(
    "read_files_batch",
    { files: [{ path: "servers.json.bak" }, { path: "servers.example.json" }, { path: ".dev.vars.bak" }] },
    state
  );
  assert.equal(batchRead.ok, true);
  assert.ok(!batchRead.text.includes(secretMarker));
  assert.ok(batchRead.text.includes(exampleMarker));
  assert.ok(batchRead.text.includes("[ERROR]"));

  // list_dir
  const listRes = await executeTool("list_dir", { path: "." }, state);
  assert.equal(listRes.ok, true);
  assert.ok(!listRes.text.includes("servers.json.bak"));
  assert.ok(!listRes.text.includes(".dev.vars.bak"));
  assert.ok(!/\bservers\.json\b/i.test(listRes.text));
  assert.ok(listRes.text.includes("servers.example.json"));
  assert.ok(listRes.text.includes(".dev.vars.example"));

  // project_tree
  const treeRes = await executeTool("project_tree", { path: ".", max_depth: 3 }, state);
  assert.equal(treeRes.ok, true);
  assert.ok(!treeRes.text.includes("servers.json.bak"));
  assert.ok(!treeRes.text.includes("SERVERS.JSON.OLD"));
  assert.ok(!treeRes.text.includes(".dev.vars.bak"));
  assert.ok(treeRes.text.includes("servers.example.json"));

  // grep_search
  const grepRes = await executeTool("grep_search", { pattern: secretMarker, path: "." }, state);
  assert.equal(grepRes.ok, true);
  assert.ok(!grepRes.text.includes(secretMarker));
  const grepEx = await executeTool("grep_search", { pattern: exampleMarker, path: "." }, state);
  assert.ok(grepEx.text.includes("servers.example.json"));

  // find_files (cold native-index returning sensitive backups + warm FS index)
  try {
    resetNativeSearchCachesForTest();
    fsIndexManager.stopAll();
    setNativeSearchRunnerForTest(async () => ({
      ok: true,
      backend: "mock_sens",
      paths: [
        path.join(ws, "servers.json.bak"),
        path.join(ws, "sub", "SERVERS.JSON.OLD"),
        path.join(ws, "servers.example.json"),
      ],
    }));
    const findNative = await executeTool("find_files", { pattern: "*servers*", path: "." }, state);
    assert.ok(!findNative.text.includes("servers.json.bak"));
    assert.ok(!findNative.text.includes("SERVERS.JSON.OLD"));
    assert.ok(findNative.text.includes("servers.example.json"));

    fsIndexManager.stopAll();
    setNativeSearchRunnerForTest(async () => ({ ok: false, backend: "none", paths: [] }));
    const findFs = await executeTool("find_files", { pattern: "*servers*", path: "." }, state);
    assert.ok(!findFs.text.includes("servers.json.bak"));
    assert.ok(!findFs.text.includes("SERVERS.JSON.OLD"));
    assert.ok(findFs.text.includes("servers.example.json"));
  } finally {
    setNativeSearchRunnerForTest(null);
    resetNativeSearchCachesForTest();
  }

  // git_diff (synthetic repo)
  const gitCheck = spawnSync("git", ["--version"], { encoding: "utf-8" });
  if (gitCheck.status === 0) {
    const gitInit = spawnSync("git", ["init"], { cwd: ws, encoding: "utf-8" });
    assert.equal(gitInit.status, 0);
    spawnSync("git", ["config", "user.email", "test@example.invalid"], { cwd: ws });
    spawnSync("git", ["config", "user.name", "Test User"], { cwd: ws });
    spawnSync("git", ["add", "servers.json.bak", "servers.example.json", "normal.mjs"], { cwd: ws });
    spawnSync("git", ["commit", "-m", "init"], { cwd: ws });
    await fs.writeFile(path.join(ws, "servers.json.bak"), `{"secret":"${secretMarker}_MOD"}\n`);
    await fs.writeFile(path.join(ws, "servers.example.json"), `{"note":"${exampleMarker}_MOD"}\n`);
    await fs.writeFile(path.join(ws, "servers.json.old"), `{"secret":"${secretMarker}_UNTRACKED"}\n`);

    const diffRes = await executeTool("git_diff", { path: "." }, state);
    assert.equal(diffRes.ok, true);
    assert.ok(!diffRes.text.includes(secretMarker));
    assert.ok(!diffRes.text.includes("servers.json.old"));
    assert.ok(diffRes.text.includes("servers.example.json"));

    const statRes = await executeTool("git_diff", { path: ".", stat_only: true }, state);
    assert.equal(statRes.ok, true);
    assert.ok(!statRes.text.includes("servers.json.bak"));
    assert.ok(statRes.text.includes("servers.example.json"));

    await assert.rejects(executeTool("git_diff", { path: ".", paths: ["servers.json.bak"] }, state), /sensitive|敏感/i);
  }
  console.log("[P1-03-SENS] All sensitive config backup protection checks passed");
}

async function main() {
  const only = process.argv[2] || "";
  const baseDir = await fs.mkdtemp(path.join(os.tmpdir(), "geminimcp-p1-"));
  try {
    if (!only || only === "p1-01") await runP101Tests(baseDir);
    if (!only || only === "p1-02") await runP102Tests(baseDir);
    if (!only || only === "p1-03") await runP103Tests(baseDir);
    if (!only || only === "p1-04") await runP104Tests();
    if (!only || only === "p1-05") await runP105Tests(baseDir);
    if (!only || only === "p1-sens") await runP103SensitiveBackupTests(baseDir);
    console.log("\nALL P1 SAFETY TESTS PASSED!");
  } finally {
    stopToolsSubsystem();
    await fs.rm(baseDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
