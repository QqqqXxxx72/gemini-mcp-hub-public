// Deterministic regression suite for post-H4 independent audit findings:
// 1. P1: delete_file pre-unlink re-verification against original snapshot bytes
// 2. P1: CAS blob deduplication vs concurrent prune race (plain + gzip + restart)
// 3. P1: Approved batch_tools execution timeout lifecycle (alarm, SQL, legacy compat, guards, coexistence)
// Usage: node test/post-h4-regressions.test.mjs [delete|cas|approval ...]

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import {
  MAX_CHECKPOINTS,
  captureCheckpoint,
  listCheckpoints,
  pinCheckpoints,
  restoreCheckpoint,
  unpinCheckpoints,
} from "../client/checkpoints.mjs";
import { executeDeleteFile, sha256BufferHex } from "../client/file-tx.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const execFileAsync = promisify(execFile);
const rmTempDir = (dir) => fs.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function makeTempEnv(prefix) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  const wsDir = path.join(tmpDir, "ws");
  const chkDir = path.join(tmpDir, "checkpoints");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(chkDir, { recursive: true });
  const workspaces = [{ path: wsDir, enabled: true, readOnly: false }];
  return {
    tmpDir,
    wsDir,
    chkDir,
    workspaces,
    state: { mode: "auto", workspaces, checkpointsDir: chkDir },
  };
}

function createFakeClock(startMs = 1_700_000_000_000) {
  const origDateNow = Date.now;
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  let now = startMs;
  let nextId = 1;
  const timers = new Map();

  Date.now = () => now;
  globalThis.setTimeout = (fn, delay = 0, ...args) => {
    const id = nextId++;
    const ms = Math.max(0, Number(delay) || 0);
    timers.set(id, { id, at: now + ms, fn, args });
    return id;
  };
  globalThis.clearTimeout = (id) => {
    timers.delete(id);
  };

  const flushMicrotasks = async (ticks = 64) => {
    for (let i = 0; i < ticks; i++) {
      await Promise.resolve();
    }
  };

  return {
    now: () => now,
    pendingTimers: () => timers.size,
    async advanceTo(targetMs) {
      await flushMicrotasks();
      while (true) {
        let next = null;
        for (const t of timers.values()) {
          if (t.at <= targetMs) {
            if (!next || t.at < next.at || (t.at === next.at && t.id < next.id)) {
              next = t;
            }
          }
        }
        if (!next) break;
        timers.delete(next.id);
        now = next.at;
        next.fn(...next.args);
        await flushMicrotasks();
      }
      now = Math.max(now, targetMs);
      await flushMicrotasks();
    },
    async advanceBy(deltaMs) {
      await this.advanceTo(now + deltaMs);
    },
    flushMicrotasks,
    restore() {
      Date.now = origDateNow;
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
      timers.clear();
    },
  };
}

async function withPatchedFs(overrides, fn) {
  const originals = {};
  for (const [k, impl] of Object.entries(overrides)) {
    originals[k] = fs[k];
    fs[k] = impl;
  }
  try {
    return await fn();
  } finally {
    for (const [k, orig] of Object.entries(originals)) {
      fs[k] = orig;
    }
  }
}

async function restoreInFreshProcess(chkDir, checkpointId, workspaces) {
  const script = `
    import { restoreCheckpoint } from ${JSON.stringify(new URL("../client/checkpoints.mjs", import.meta.url).href)};
    const res = await restoreCheckpoint({
      checkpointsDir: process.argv[1],
      checkpointId: process.argv[2],
      workspaces: JSON.parse(process.argv[3]),
    });
    console.log(JSON.stringify({ ok: res.ok, filePath: res.meta?.filePath || "" }));
  `;
  const { stdout } = await execFileAsync(
    process.execPath,
    ["--input-type=module", "-e", script, chkDir, checkpointId, JSON.stringify(workspaces)],
    { windowsHide: true }
  );
  return JSON.parse(stdout.trim());
}

async function testIssue1_DeleteFileReverify() {
  const env = await makeTempEnv("gmh-r3-del-");
  try {
    const fileA = path.join(env.wsDir, "target.txt");
    const runConflictCase = async (name, initialContent, mutateAfterSnapshot, assertAfter) => {
      await fs.rm(fileA, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      await fs.writeFile(fileA, initialContent, "utf-8");
      const origSha = sha256BufferHex(Buffer.from(initialContent, "utf-8"));
      let injected = false;
      const origAppendFile = fs.appendFile;
      let thrown = null;
      await withPatchedFs(
        {
          async appendFile(p, data, opts) {
            const ret = await origAppendFile.call(fs, p, data, opts);
            if (!injected && String(p).endsWith("index.jsonl")) {
              injected = true;
              await mutateAfterSnapshot();
            }
            return ret;
          },
        },
        async () => {
          try {
            await executeDeleteFile({ path: "target.txt" }, env.state);
          } catch (err) {
            thrown = err;
          }
        }
      );
      assert.equal(injected, true, `${name}: appendFile hook must trigger`);
      assert.ok(thrown, `${name}: delete_file must reject on external conflict`);
      assert.equal(thrown.code, "ECONFLICT", `${name}: expected ECONFLICT error code, got ${thrown.code || thrown.message}`);
      assert.equal(thrown.meta?.conflict, true, `${name}: err.meta.conflict must be true`);
      assert.ok(thrown.meta?.checkpointId, `${name}: err.meta.checkpointId must be present for audit`);
      assert.equal(thrown.meta?.expectedSha256, origSha, `${name}: expectedSha256 must match original saved bytes`);
      await assertAfter(thrown);
    };

    // 1a. Different-length external edit ("start" -> "externally-edited")
    await runConflictCase(
      "diff-length-edit",
      "start",
      () => fs.writeFile(fileA, "externally-edited", "utf-8"),
      async (err) => {
        const cur = await fs.readFile(fileA, "utf-8");
        assert.equal(cur, "externally-edited", "diff-length-edit: external bytes must remain intact");
        assert.equal(err.meta.currentSha256, sha256BufferHex(Buffer.from("externally-edited", "utf-8")));
        assert.equal(err.meta.reason, "modified");
        await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: err.meta.checkpointId, workspaces: env.workspaces });
        assert.equal(await fs.readFile(fileA, "utf-8"), "start", "checkpoint must still restore original 'start'");
      }
    );

    // 1b. Same-length external edit ("start" -> "START")
    await runConflictCase(
      "same-length-edit",
      "start",
      () => fs.writeFile(fileA, "START", "utf-8"),
      async (err) => {
        assert.equal(await fs.readFile(fileA, "utf-8"), "START", "same-length-edit: external bytes must remain intact");
        assert.equal(err.meta.reason, "modified");
        assert.equal(err.meta.currentSha256, sha256BufferHex(Buffer.from("START", "utf-8")));
      }
    );

    // 1c. External removal
    await runConflictCase(
      "external-remove",
      "start",
      () => fs.unlink(fileA),
      async (err) => {
        assert.equal(err.meta.reason, "deleted");
        await assert.rejects(() => fs.lstat(fileA), { code: "ENOENT" });
      }
    );

    // 1d. Type change (regular file replaced by directory)
    await runConflictCase(
      "type-changed-dir",
      "start",
      async () => {
        await fs.unlink(fileA);
        await fs.mkdir(fileA);
      },
      async (err) => {
        assert.equal(err.meta.reason, "type_changed");
        assert.equal((await fs.lstat(fileA)).isDirectory(), true);
      }
    );

    // 1e. Symlink replacement (if platform allows symlink creation)
    const outsideTarget = path.join(env.tmpDir, "outside.txt");
    await fs.writeFile(outsideTarget, "outside-secret", "utf-8");
    let symlinkSupported = true;
    try {
      const probe = path.join(env.wsDir, "probe-link");
      await fs.symlink(outsideTarget, probe);
      await fs.unlink(probe);
    } catch {
      symlinkSupported = false;
    }
    if (symlinkSupported) {
      await runConflictCase(
        "symlink-replaced",
        "start",
        async () => {
          await fs.unlink(fileA);
          await fs.symlink(outsideTarget, fileA);
        },
        async () => {
          assert.equal((await fs.lstat(fileA)).isSymbolicLink(), true, "symlink replacement must be preserved");
          assert.equal(await fs.readFile(outsideTarget, "utf-8"), "outside-secret");
        }
      );

      // Normal symlink deletion preserves existing semantics (unlinks symlink, keeps target)
      const linkPath = path.join(env.wsDir, "direct-link");
      await fs.symlink(outsideTarget, linkPath);
      const delLinkRes = await executeDeleteFile({ path: "direct-link" }, env.state);
      assert.equal(delLinkRes.ok, true);
      await assert.rejects(() => fs.lstat(linkPath), { code: "ENOENT" });
      assert.equal(await fs.readFile(outsideTarget, "utf-8"), "outside-secret");
    }

    // 1f. Normal regular file delete + restore
    await fs.rm(fileA, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    await fs.writeFile(fileA, "normal-delete-body", "utf-8");
    const delOk = await executeDeleteFile({ path: "target.txt" }, env.state);
    assert.equal(delOk.ok, true);
    assert.ok(delOk.meta.checkpointId);
    await assert.rejects(() => fs.lstat(fileA), { code: "ENOENT" });
    await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: delOk.meta.checkpointId, workspaces: env.workspaces });
    assert.equal(await fs.readFile(fileA, "utf-8"), "normal-delete-body");

    // 1g. Empty directory normal delete + conflict when replaced with file after checkpoint
    const emptyDir = path.join(env.wsDir, "empty-dir");
    await fs.mkdir(emptyDir);
    const delDirOk = await executeDeleteFile({ path: "empty-dir" }, env.state);
    assert.equal(delDirOk.ok, true);
    assert.ok(delDirOk.meta.checkpointId);
    await assert.rejects(() => fs.lstat(emptyDir), { code: "ENOENT" });
    await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: delDirOk.meta.checkpointId, workspaces: env.workspaces });
    assert.equal((await fs.lstat(emptyDir)).isDirectory(), true);

    let dirInjected = false;
    let dirErr = null;
    const origAppend2 = fs.appendFile;
    await withPatchedFs(
      {
        async appendFile(p, data, opts) {
          const ret = await origAppend2.call(fs, p, data, opts);
          if (!dirInjected && String(p).endsWith("index.jsonl")) {
            dirInjected = true;
            await fs.rmdir(emptyDir);
            await fs.writeFile(emptyDir, "now-a-file", "utf-8");
          }
          return ret;
        },
      },
      async () => {
        try {
          await executeDeleteFile({ path: "empty-dir" }, env.state);
        } catch (err) {
          dirErr = err;
        }
      }
    );
    assert.equal(dirInjected, true);
    assert.equal(dirErr?.code, "ECONFLICT");
    assert.equal(await fs.readFile(emptyDir, "utf-8"), "now-a-file");
  } finally {
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] Issue 1 (delete): pre-unlink verification (edit/same-len/remove/type/symlink/normal/dir)");
}

async function runCasRaceScenario({ label, makePayload }) {
  const env = await makeTempEnv(`gmh-r3-cas-${label}-`);
  try {
    const fileA = path.join(env.wsDir, "cas.bin");
    const firstBuf = makePayload(0);
    const otherBufs = [];
    for (let i = 1; i <= MAX_CHECKPOINTS; i++) {
      otherBufs.push(makePayload(i));
    }

    // Seed 100 distinct snapshots (index 0 is oldest entry #1)
    await captureCheckpoint({
      checkpointsDir: env.chkDir,
      tool: "edit_file",
      filePath: fileA,
      existed: true,
      kind: "file",
      contentBuffer: firstBuf,
    });
    for (let i = 1; i < MAX_CHECKPOINTS; i++) {
      await captureCheckpoint({
        checkpointsDir: env.chkDir,
        tool: "edit_file",
        filePath: fileA,
        existed: true,
        kind: "file",
        contentBuffer: otherBufs[i - 1],
      });
    }

    const beforeList = await listCheckpoints({ checkpointsDir: env.chkDir, limit: 50 });
    assert.equal(beforeList.length, 50);

    // Pause the 101st distinct snapshot right BEFORE compactIndexUnlocked renames index.jsonl.tmp -> index.jsonl
    const prunePaused = createDeferred();
    const releasePrune = createDeferred();
    const origRename = fs.rename;
    let pausedOnce = false;
    let cap102Promise = null;
    let id102 = "";
    const opsOrder = [];
    const origUnlink = fs.unlink;

    await withPatchedFs(
      {
        async rename(src, dest) {
          if (!pausedOnce && String(dest).endsWith("index.jsonl")) {
            pausedOnce = true;
            opsOrder.push("index_rename_paused");
            prunePaused.resolve();
            await releasePrune.promise;
            const ret = await origRename.call(fs, src, dest);
            opsOrder.push("index_renamed");
            return ret;
          }
          return await origRename.call(fs, src, dest);
        },
        async unlink(p) {
          const ps = String(p);
          if (ps.includes(`${path.sep}blobs${path.sep}`) && !ps.includes(".tmp-")) {
            opsOrder.push("blob_unlinked");
          }
          return await origUnlink.call(fs, p);
        },
      },
      async () => {
        const cap101Promise = captureCheckpoint({
          checkpointsDir: env.chkDir,
          tool: "edit_file",
          filePath: fileA,
          existed: true,
          kind: "file",
          contentBuffer: otherBufs[MAX_CHECKPOINTS - 1],
        });

        await prunePaused.promise;

        // Start #102 reusing entry #1's content; it hits knownBlobs synchronously before queuing on dirLock
        cap102Promise = captureCheckpoint({
          checkpointsDir: env.chkDir,
          tool: "edit_file",
          filePath: fileA,
          existed: true,
          kind: "file",
          contentBuffer: firstBuf,
        });
        // Flush microtasks so #102 has completed ensureCasBlob cache lookup and entered dirLock queue
        for (let i = 0; i < 16; i++) await Promise.resolve();

        // Release #101 so it persists index.jsonl FIRST and then unlinks entry #1's blob
        releasePrune.resolve();
        await cap101Promise;
        id102 = await cap102Promise;
      }
    );

    assert.equal(pausedOnce, true, `${label}: prune barrier must trigger`);
    const renameIdx = opsOrder.indexOf("index_renamed");
    const unlinkIdx = opsOrder.indexOf("blob_unlinked");
    assert.ok(renameIdx >= 0 && unlinkIdx > renameIdx, `${label}: index must be persisted BEFORE blob cleanup (${opsOrder.join(",")})`);

    // Immediate restore must return exact bytes
    await fs.writeFile(fileA, "overwrite-before-restore", "utf-8");
    await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: id102, workspaces: env.workspaces });
    const restoredNow = await fs.readFile(fileA);
    assert.ok(restoredNow.equals(firstBuf), `${label}: immediate restore bytes mismatch`);

    // Fresh process reload of index.jsonl must also restore exact bytes
    await fs.writeFile(fileA, "overwrite-before-restart", "utf-8");
    const restartRes = await restoreInFreshProcess(env.chkDir, id102, env.workspaces);
    assert.equal(restartRes.ok, true);
    const restoredRestart = await fs.readFile(fileA);
    assert.ok(restoredRestart.equals(firstBuf), `${label}: fresh-process restore bytes mismatch`);

    // Entry count must remain capped at MAX_CHECKPOINTS
    const lines = (await fs.readFile(path.join(env.chkDir, "index.jsonl"), "utf-8")).trim().split("\n").filter(Boolean);
    assert.equal(lines.length, MAX_CHECKPOINTS, `${label}: index.jsonl must stay within MAX_CHECKPOINTS`);
  } finally {
    await rmTempDir(env.tmpDir);
  }
}

async function testIssue2_CasDedupPruneRace() {
  // Plain (< 4 KiB)
  await runCasRaceScenario({
    label: "plain",
    makePayload: (i) => Buffer.from(`plain-entry-${String(i).padStart(4, "0")}-${"x".repeat(64)}`, "utf-8"),
  });
  // Gzip (>= 4 KiB)
  await runCasRaceScenario({
    label: "gzip",
    makePayload: (i) => Buffer.from(`gzip-entry-${String(i).padStart(4, "0")}\n${"A".repeat(8192)}`, "utf-8"),
  });

  // Additional edge cases: parallel same-content cold writes, invalidated cache, pinned ID, cleanup failure
  const env = await makeTempEnv("gmh-r3-cas-edge-");
  try {
    const fileA = path.join(env.wsDir, "edge.bin");
    const plainBuf = Buffer.from("concurrent-cold-plain-payload");
    const gzBuf = Buffer.from(`concurrent-cold-gz-${"Z".repeat(6000)}`);

    const [plainIds, gzIds] = await Promise.all([
      Promise.all(
        Array.from({ length: 8 }, () =>
          captureCheckpoint({ checkpointsDir: env.chkDir, tool: "edit_file", filePath: fileA, existed: true, kind: "file", contentBuffer: plainBuf })
        )
      ),
      Promise.all(
        Array.from({ length: 8 }, () =>
          captureCheckpoint({ checkpointsDir: env.chkDir, tool: "edit_file", filePath: fileA, existed: true, kind: "file", contentBuffer: gzBuf })
        )
      ),
    ]);
    const blobsAfterParallel = await fs.readdir(path.join(env.chkDir, "blobs"));
    assert.equal(blobsAfterParallel.length, 2, "parallel same-content writes must deduplicate to 2 blobs (plain + gz)");

    await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: plainIds[7], workspaces: env.workspaces });
    assert.ok((await fs.readFile(fileA)).equals(plainBuf));
    await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: gzIds[7], workspaces: env.workspaces });
    assert.ok((await fs.readFile(fileA)).equals(gzBuf));

    // Cache invalidated externally: remove plain blob directly while RAM cache still lists it
    const plainSha = sha256BufferHex(plainBuf);
    await fs.unlink(path.join(env.chkDir, "blobs", plainSha));
    const recreatedId = await captureCheckpoint({
      checkpointsDir: env.chkDir,
      tool: "edit_file",
      filePath: fileA,
      existed: true,
      kind: "file",
      contentBuffer: plainBuf,
    });
    await fs.writeFile(fileA, "changed", "utf-8");
    await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: recreatedId, workspaces: env.workspaces });
    assert.ok((await fs.readFile(fileA)).equals(plainBuf), "invalidated cache must recreate missing blob before persisting index");

    // Pinned oldest entry survives prune + cleanup failure (EPERM on unlink) must not fail capture or rollback index
    const pinnedBuf = Buffer.from("pinned-survivor-payload");
    const pinnedId = await captureCheckpoint({
      checkpointsDir: env.chkDir,
      tool: "edit_file",
      filePath: fileA,
      existed: true,
      kind: "file",
      contentBuffer: pinnedBuf,
    });
    pinCheckpoints(env.chkDir, [pinnedId]);
    try {
      for (let i = 0; i < MAX_CHECKPOINTS; i++) {
        await captureCheckpoint({
          checkpointsDir: env.chkDir,
          tool: "edit_file",
          filePath: fileA,
          existed: true,
          kind: "file",
          contentBuffer: Buffer.from(`fill-${i}-${crypto.randomBytes(8).toString("hex")}`),
        });
      }
      const origUnlink = fs.unlink;
      let unlinkFailedOnce = false;
      let surviveId = "";
      await withPatchedFs(
        {
          async unlink(p) {
            if (!unlinkFailedOnce && String(p).includes(`${path.sep}blobs${path.sep}`)) {
              unlinkFailedOnce = true;
              const e = new Error("EPERM simulated cleanup failure");
              e.code = "EPERM";
              throw e;
            }
            return await origUnlink.call(fs, p);
          },
        },
        async () => {
          surviveId = await captureCheckpoint({
            checkpointsDir: env.chkDir,
            tool: "edit_file",
            filePath: fileA,
            existed: true,
            kind: "file",
            contentBuffer: Buffer.from("after-cleanup-eperm"),
          });
        }
      );
      assert.equal(unlinkFailedOnce, true, "cleanup EPERM hook must run");
      await fs.writeFile(fileA, "overwrite-pinned", "utf-8");
      await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: pinnedId, workspaces: env.workspaces });
      assert.ok((await fs.readFile(fileA)).equals(pinnedBuf), "pinned checkpoint must survive prune");
      await restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: surviveId, workspaces: env.workspaces });
      assert.equal(await fs.readFile(fileA, "utf-8"), "after-cleanup-eperm");
    } finally {
      unpinCheckpoints(env.chkDir, [pinnedId]);
    }
  } finally {
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] Issue 2 (cas): concurrent dedup/prune race (plain + gzip + restart + edge cases)");
}

function makeBatchSteps10ReadsPlusDelete() {
  const steps = [];
  for (let i = 0; i < 10; i++) {
    steps.push({ tool: "read_file", arguments: { path: `r${i}.txt` }, id: `r${i}` });
  }
  steps.push({ tool: "delete_file", arguments: { path: "mock-only-never-deleted.txt" }, id: "del" });
  return steps;
}

async function testIssue3_ApprovedBatchTimeoutLifecycle() {
  const clock = createFakeClock();
  try {
    // 3a. Normal slow batch (10 x 44s reads + 1 mock delete_file): alarm at 440s MUST keep executing and settle once!
    const doNormal = await createTestRelayHub({ mode: "auto" });
    try {
      const dispatched = [];
      const approvalUpserts = [];
      const cancels = [];
      const uiWs = doNormal.attachUi({
        onSend(msg) {
          if (msg?.op === "approval_upsert") approvalUpserts.push(msg.item);
        },
      });
      assert.ok(uiWs);
      doNormal.attachClient({
        onSend(msg, _raw, ws) {
          if (msg?.type === "tool_cancel") {
            cancels.push(msg.id);
            return;
          }
          if (msg?.type !== "tool_call") return;
          dispatched.push({ id: msg.id, name: msg.name, at: Date.now() });
          const delayMs = msg.name === "read_file" ? 44_000 : 1_000;
          setTimeout(() => {
            doNormal.hub.webSocketMessage(
              ws,
              JSON.stringify({
                type: "tool_result",
                id: msg.id,
                ok: true,
                text: `mock-ok:${msg.name}`,
                meta: {},
              })
            );
          }, delayMs);
        },
      });

      const reqRes = await doNormal.hub._handleToolCall("batch_tools", {
        mode: "sequential",
        steps: makeBatchSteps10ReadsPlusDelete(),
      });
      const apPayload = JSON.parse(reqRes.content[0].text);
      assert.equal(apPayload.status, "APPROVAL_REQUIRED");
      const apId = apPayload.approval_id;

      const decidePromise = doNormal.hub.decideApproval(apId, "approve");
      await clock.flushMicrotasks();

      const scheduled = doNormal.getScheduledAlarm();
      assert.ok(scheduled >= clock.now() + 509_000, `alarm should follow 510s execution budget, got delta=${scheduled - clock.now()}ms`);

      // Advance to t = 440s (reads still finishing, BEFORE 510s execution budget)
      await clock.advanceBy(440_000);
      await doNormal.hub.alarm();
      const rowAt440 = doNormal.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apId);
      assert.equal(rowAt440.status, "executing", `approval must remain 'executing' at 440s (got '${rowAt440.status}')`);
      assert.equal(cancels.length, 0, "no cancel may be sent at 440s");

      // Finish remaining reads + mock delete
      await clock.advanceBy(5_000);
      const decideRes = await decidePromise;
      assert.equal(decideRes.ok, true);
      assert.equal(decideRes.status, "executed");
      assert.equal(dispatched.filter((d) => d.name === "delete_file").length, 1, "mock delete_file must run once after 440s");
      assert.equal(doNormal.hub._getActiveApprovalCount(), 0);
      assert.equal(approvalUpserts.filter((u) => u.id === apId && u.status === "executed").length, 1, "must broadcast executed exactly once");
      assert.equal(approvalUpserts.filter((u) => u.id === apId && u.status === "error").length, 0, "must never emit error");
    } finally {
      doNormal.cleanup();
    }

    // 3b. Real timeout at 510s while mock delete_file is in flight + late result + repeat alarm
    const doTimeout = await createTestRelayHub({ mode: "auto" });
    try {
      const dispatched = [];
      const cancels = [];
      const approvalUpserts = [];
      let deleteRpcId = "";
      let clientWs = null;
      doTimeout.attachUi({
        onSend(msg) {
          if (msg?.op === "approval_upsert") approvalUpserts.push(msg.item);
        },
      });
      clientWs = doTimeout.attachClient({
        onSend(msg, _raw, ws) {
          if (msg?.type === "tool_cancel") {
            cancels.push(msg.id);
            return;
          }
          if (msg?.type !== "tool_call") return;
          dispatched.push({ id: msg.id, name: msg.name, at: Date.now() });
          if (msg.name === "read_file") {
            setTimeout(() => {
              doTimeout.hub.webSocketMessage(
                ws,
                JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "mock-read-ok", meta: {} })
              );
            }, 44_000);
          } else if (msg.name === "delete_file") {
            deleteRpcId = msg.id;
            // Intentionally hang past 510s so alarm times out while write tool is in flight
          }
        },
      });

      const apPayload = JSON.parse(
        (await doTimeout.hub._handleToolCall("batch_tools", { mode: "sequential", steps: makeBatchSteps10ReadsPlusDelete() }))
          .content[0].text
      );
      const apId = apPayload.approval_id;
      const decidePromise = doTimeout.hub.decideApproval(apId, "approve");
      await clock.flushMicrotasks();

      // Advance to 442s: 10 reads finished (440s), mock delete_file dispatched and hanging
      await clock.advanceBy(442_000);
      assert.ok(deleteRpcId, "mock delete_file should be in-flight at 442s");

      // Simulate clock drift / DO alarm firing at exact 510s elapsed while mock delete_file is still in flight
      doTimeout.db.prepare("UPDATE approvals SET started_at = ? WHERE id = ?").run(clock.now() - 510_000, apId);
      await doTimeout.hub.alarm();
      const rowAfterTimeout = doTimeout.db.prepare("SELECT status, rpc_id FROM approvals WHERE id = ?").get(apId);
      assert.equal(rowAfterTimeout.status, "error", "real timeout at 510s must transition to error");
      assert.equal(doTimeout.hub._getActiveApprovalCount(), 0);
      assert.ok(cancels.includes(deleteRpcId), "in-flight step RPC must receive tool_cancel on real timeout");

      const unverifiedDiffs = doTimeout.db
        .prepare("SELECT tool, diff_text FROM diffs WHERE diff_text LIKE '%UNVERIFIED%'")
        .all();
      assert.ok(unverifiedDiffs.some((d) => d.tool === "delete_file"), "in-flight write must record UNVERIFIED audit");

      const decideRes = await decidePromise;
      assert.equal(decideRes.ok, false, "timed out decideApproval must not report ok=true");

      // Repeat alarm() must be idempotent
      await doTimeout.hub.alarm();
      await doTimeout.hub.alarm();
      assert.equal(doTimeout.hub._getActiveApprovalCount(), 0);

      const upsertCountBeforeLate = approvalUpserts.length;
      // Late tool_result for cancelled delete_file step RPC must ONLY supplement audit
      await doTimeout.hub.webSocketMessage(
        clientWs,
        JSON.stringify({
          type: "tool_result",
          id: deleteRpcId,
          ok: true,
          text: "late-mock-delete-ok",
          meta: { filePath: "mock-only-never-deleted.txt", diff: "- old" },
        })
      );
      assert.equal(doTimeout.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apId).status, "error");
      assert.equal(doTimeout.hub._getActiveApprovalCount(), 0);
      assert.equal(approvalUpserts.length, upsertCountBeforeLate, "late result must not re-broadcast approval_upsert");
      const lateDiffs = doTimeout.db.prepare("SELECT diff_text FROM diffs WHERE diff_text LIKE '%LATE RESULT%'").all();
      assert.ok(lateDiffs.length >= 1, "late result must supplement audit log");
    } finally {
      doTimeout.cleanup();
    }

    // 3c. Legacy timeout while still on step 10 must NOT dispatch step 11 (mock delete_file)
    const doStop = await createTestRelayHub({ mode: "auto" });
    try {
      const dispatched = [];
      doStop.attachClient({
        onSend(msg, _raw, ws) {
          if (msg?.type !== "tool_call") return;
          dispatched.push({ id: msg.id, name: msg.name });
          // Stall step 1 (read_file) for 600s; wait - single step RPC times out at 45s unless step succeeds at 44s.
          // Make steps 1..9 take 44s, and insert an expired-at-440s scenario by making step 10 hang while alarm fires at 510s.
          if (dispatched.length <= 10) {
            // Delay 10th step beyond 510s (Wait: step 1..10 run sequentially with 45s per-step RPC timeout; force alarm at 510s)
            setTimeout(() => {
              doStop.hub.webSocketMessage(
                ws,
                JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok", meta: {} })
              );
            }, 44_000);
          }
        },
      });
      const apIdLegacy = "apr_legacy01";
      const legacySteps = makeBatchSteps10ReadsPlusDelete();
      const startedAt = clock.now();
      doStop.db
        .prepare(
          `INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, started_at, rpc_id)
           VALUES (?, 'batch_tools', ?, 'legacy batch', '', 360, 'high', '', '["destructive_delete"]', 'executing', ?, ?, 'rpc_legacy01')`
        )
        .run(apIdLegacy, JSON.stringify({ steps: legacySteps, mode: "sequential", stopOnError: true }), startedAt, startedAt);
      doStop.hub._activeApprovalCount = -1;

      await clock.advanceBy(440_000);
      await doStop.hub.alarm();
      assert.equal(doStop.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apIdLegacy).status, "executing", "legacy batch_tools approval must stay executing at 440s");

      await clock.advanceBy(70_000);
      await doStop.hub.alarm();
      assert.equal(doStop.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apIdLegacy).status, "error", "legacy batch_tools approval must time out at 510s");
      assert.equal(doStop.hub._getActiveApprovalCount(), 0);

      // Late result with WRONG rpc_id must not mutate or overwrite terminal state
      const wsDummy = doStop.attachClient();
      await doStop.hub.webSocketMessage(
        wsDummy,
        JSON.stringify({ type: "tool_result", id: "rpc_wrong99", ok: true, text: "wrong-rpc", meta: {} })
      );
      assert.equal(doStop.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apIdLegacy).status, "error");
    } finally {
      doStop.cleanup();
    }

    // 3d. Real timeout during read_file stops subsequent mock delete_file + coexistence with background job
    const doCoexist = await createTestRelayHub({ mode: "auto" });
    try {
      const dispatched = [];
      let clientWs = null;
      clientWs = doCoexist.attachClient({
        onSend(msg) {
          if (msg?.type === "tool_call") dispatched.push({ id: msg.id, name: msg.name });
        },
      });
      const shortSteps = [
        { tool: "run_command", arguments: { command: "echo mock-slow-step", timeout_sec: 120 }, id: "s1" },
        { tool: "delete_file", arguments: { path: "must-not-run.txt" }, id: "d1" },
      ];
      const apPayload = JSON.parse(
        (await doCoexist.hub._handleToolCall("batch_tools", { mode: "sequential", steps: shortSteps })).content[0].text
      );
      const apId = apPayload.approval_id;
      const decideP = doCoexist.hub.decideApproval(apId, "approve");
      await clock.flushMicrotasks();

      // Batch budget: run_command(120+10=130s) + delete_file(45s) + margin(15s) = 190s
      // Insert a normal background job with a shorter timeout (60s -> expires at 75s)
      doCoexist.hub._insertRunningJob({
        jobId: "job_coex1",
        rpcId: "rpc_coex1",
        toolName: "run_command",
        summary: "sleep-job",
        startedAt: clock.now(),
        maxTimeoutMs: 60_000,
      });

      // At 76s: job expires, approval stays executing!
      await clock.advanceBy(76_000);
      await doCoexist.hub.alarm();
      assert.equal(doCoexist.db.prepare("SELECT status FROM jobs WHERE id = 'job_coex1'").get().status, "error");
      assert.equal(doCoexist.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apId).status, "executing");
      assert.equal(doCoexist.hub._getActiveJobCount(), 0);
      assert.equal(doCoexist.hub._getActiveApprovalCount(), 1);

      // Simulate alarm firing at exact 190s budget while step 1 is still in flight: mock delete_file MUST NEVER be dispatched
      doCoexist.db.prepare("UPDATE approvals SET started_at = ? WHERE id = ?").run(clock.now() - 190_000, apId);
      await doCoexist.hub.alarm();
      assert.equal(doCoexist.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apId).status, "error");
      assert.equal(dispatched.filter((d) => d.name === "delete_file").length, 0, "timed-out batch must never dispatch subsequent mock delete_file");
      assert.equal(doCoexist.hub._getActiveApprovalCount(), 0);

      // Respond late to step 1 -> must not dispatch step 2 or flip approval to executed
      await doCoexist.hub.webSocketMessage(
        clientWs,
        JSON.stringify({ type: "tool_result", id: dispatched[0].id, ok: true, text: "late-cmd", meta: {} })
      );
      await decideP;
      assert.equal(dispatched.filter((d) => d.name === "delete_file").length, 0);
      assert.equal(doCoexist.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apId).status, "error");
    } finally {
      doCoexist.cleanup();
    }

    // 3e. Real deadlineTimer fires at MAX_BATCH_EXECUTION_TIMEOUT_MS (3600s) with no DB timestamp edits
    const doDeadline = await createTestRelayHub({ mode: "auto" });
    try {
      const cancels = [];
      const dispatched = [];
      doDeadline.attachClient({
        onSend(msg, _raw, ws) {
          if (msg?.type === "tool_cancel") {
            cancels.push(msg.id);
            return;
          }
          if (msg?.type !== "tool_call") return;
          dispatched.push({ id: msg.id, name: msg.name });
          if (dispatched.length < 12) {
            setTimeout(() => {
              doDeadline.hub.webSocketMessage(
                ws,
                JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "cmd-ok", meta: {} })
              );
            }, 305_000);
          }
          // Step 12 starts at 3355s and hangs past the 3600s cap (3355 + 310 = 3665s > 3600s)
        },
      });
      const cappedSteps = Array.from({ length: 12 }, (_, i) => ({
        tool: "run_command",
        arguments: { command: i === 11 ? "echo final-step" : "echo step", timeout_sec: 300 },
        id: `c${i}`,
      }));
      cappedSteps[11] = { tool: "run_command", arguments: { command: "rm -rf /tmp/mock-never-run", timeout_sec: 300 }, id: "c11" };
      const apPayload = JSON.parse(
        (await doDeadline.hub._handleToolCall("batch_tools", { mode: "sequential", steps: cappedSteps })).content[0].text
      );
      const apId = apPayload.approval_id;
      const decideP = doDeadline.hub.decideApproval(apId, "approve");
      await clock.flushMicrotasks();

      // Advance to exact 3600s cap; deadlineTimer must settle 'error' and cancel step 12
      await clock.advanceBy(3_600_000);
      const decideRes = await decideP;
      assert.equal(decideRes.ok, false);
      assert.equal(doDeadline.db.prepare("SELECT status FROM approvals WHERE id = ?").get(apId).status, "error");
      assert.equal(doDeadline.hub._getActiveApprovalCount(), 0);
      assert.equal(dispatched.length, 12);
      assert.ok(cancels.includes(dispatched[11].id), "deadlineTimer must send tool_cancel for hanging final step");
    } finally {
      doDeadline.cleanup();
    }
  } finally {
    clock.restore();
  }
  console.log("[PASS] Issue 3 (approval): 440s executing, 510s timeout/cancel/UNVERIFIED/late-audit, legacy, coexistence");
}

async function main() {
  const filters = process.argv.slice(2).map((s) => s.toLowerCase());
  const allCases = [
    ["delete", testIssue1_DeleteFileReverify],
    ["cas", testIssue2_CasDedupPruneRace],
    ["approval", testIssue3_ApprovedBatchTimeoutLifecycle],
  ];
  const selected = filters.length ? allCases.filter(([id]) => filters.includes(id)) : allCases;
  let failed = 0;
  for (const [id, fn] of selected) {
    try {
      await fn();
    } catch (err) {
      failed++;
      console.error(`[FAIL ${id.toUpperCase()}] ${err?.stack || err}`);
    }
  }
  if (failed > 0) {
    console.error(`\n${failed}/${selected.length} post-H4 regression group(s) FAILED.`);
    process.exit(1);
  }
  console.log(`\nALL ${selected.length} POST-H4 REGRESSION GROUP(S) PASSED!`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
