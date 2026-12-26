// Deterministic regression suite covering H1-H4 and P2 fixes.
// Usage: node test/h1-h4-p2.test.mjs [h1|h2|h3|h4|p2 ...]

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import {
  MAX_CHECKPOINTS,
  MAX_CHECKPOINT_BYTES,
  MAX_TOTAL_BLOB_BYTES,
  captureCheckpoint,
  listCheckpoints,
  pinCheckpoints,
  restoreCheckpoint,
  restoreCheckpointsBatch,
  unpinCheckpoints,
} from "../client/checkpoints.mjs";
import {
  executeDeleteFile,
  executeEditFile,
  executeEditFilesBatch,
  executeWriteFile,
  recoverPendingTransactions,
  sha256BufferHex,
} from "../client/file-tx.mjs";
import { HttpMcpServer } from "../client/http-mcp.mjs";
import { StdioMcpServer } from "../client/stdio-mcp.mjs";
import { stopToolsSubsystem } from "../client/tools.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const FIVE_MIB = 5 * 1024 * 1024;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const rmTempDir = (dir) => fs.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });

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

function makeLowCompressUtf8(targetBytes) {
  const raw = crypto.randomBytes(Math.ceil((targetBytes * 2) / 3));
  let out = "";
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const v = (raw[i] << 8) | raw[i + 1];
    const cp = 0x0800 + (v % (0xd7ff - 0x0800));
    out += String.fromCharCode(cp);
  }
  return out.slice(0, Math.floor(targetBytes / 3));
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

  const flushMicrotasks = async () => {
    for (let i = 0; i < 64; i++) {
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
    restore() {
      Date.now = origDateNow;
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
      timers.clear();
    },
  };
}

// ============================================================================
// H1: Edit result expansion & checkpoint capacity reservation
// ============================================================================
async function testH1_EditExpansionAndQuota() {
  const env = await makeTempEnv("gmh-h1-");
  try {
    // H1-1: Exact repro - 5,400 'x' replaced with 1,000 'y' each -> 5,400,000 bytes
    const reproFile = path.join(env.wsDir, "repro.txt");
    const reproOrig = "x".repeat(5400);
    await fs.writeFile(reproFile, reproOrig, "utf8");
    let verifyCalled = false;
    await assert.rejects(
      () =>
        executeEditFile(
          {
            path: "repro.txt",
            target: "x",
            replacement: "y".repeat(1000),
            replace_all: true,
            verify: "node -e 'process.exit(1)'",
            rollback_on_fail: true,
          },
          env.state,
          {
            runShell: async () => {
              verifyCalled = true;
              return { ok: false, text: "fail", meta: { exitCode: 1 } };
            },
          }
        ),
      /5\s*MiB|5242880|MAX_EDIT_BYTES|exceeds/i,
      "H1-1: Expanding 5,400B -> 5.4MB via replace_all must be rejected before write"
    );
    assert.equal(verifyCalled, false, "H1-1: verify must not run when edit exceeds 5 MiB");
    assert.equal(await fs.readFile(reproFile, "utf8"), reproOrig, "H1-1: target must remain untouched");
    const wsFilesAfterRepro = await fs.readdir(env.wsDir);
    assert.deepEqual(
      wsFilesAfterRepro.filter((f) => f.includes(".gmh-tmp")),
      [],
      "H1-1: no temp files may remain"
    );

    // H1-2: Exact 5 MiB succeeds and verify-fail rollback restores byte-for-byte; 5 MiB + 1 fails
    const exactFile = path.join(env.wsDir, "exact.txt");
    const exactOrig = "A".repeat(10);
    await fs.writeFile(exactFile, exactOrig, "utf8");
    const exactRes = await executeEditFile(
      {
        path: "exact.txt",
        target: exactOrig,
        replacement: "B".repeat(FIVE_MIB),
        verify: "fail-cmd",
        rollback_on_fail: true,
      },
      env.state,
      {
        runShell: async () => ({ ok: false, text: "verify failed", meta: { exitCode: 2 } }),
      }
    );
    assert.equal(exactRes.ok, false);
    assert.equal(exactRes.meta?.rolledBack, true, "H1-2: exact 5 MiB edit must roll back cleanly on verify failure");
    assert.equal(await fs.readFile(exactFile, "utf8"), exactOrig);

    await assert.rejects(
      () =>
        executeEditFile(
          { path: "exact.txt", target: exactOrig, replacement: "B".repeat(FIVE_MIB + 1) },
          env.state,
          { runShell: async () => ({ ok: true, text: "" }) }
        ),
      /5\s*MiB|5242880|exceeds/i,
      "H1-2: 5 MiB + 1 byte must be rejected"
    );
    assert.equal(await fs.readFile(exactFile, "utf8"), exactOrig);

    // H1-3: UTF-8 Chinese (3B/char) & emoji (4B/char) counted by UTF-8 bytes, not JS .length
    const utf8File = path.join(env.wsDir, "utf8.txt");
    await fs.writeFile(utf8File, "TAG", "utf8");
    const maxChinese = Math.floor(FIVE_MIB / 3); // 1,747,626 chars -> 5,242,878 bytes
    const chineseOver = "中".repeat(maxChinese + 1); // 5,242,881 bytes (JS length only 1.7M)
    await assert.rejects(
      () =>
        executeEditFile(
          { path: "utf8.txt", target: "TAG", replacement: chineseOver },
          env.state,
          { runShell: async () => ({ ok: true, text: "" }) }
        ),
      /5\s*MiB|5242880|exceeds/i,
      "H1-3: Chinese UTF-8 byte expansion must be rejected even when JS length < 5M"
    );
    const maxEmoji = Math.floor(FIVE_MIB / 4); // 1,310,720 emojis -> exactly 5,242,880 bytes
    const emojiExact = "😀".repeat(maxEmoji);
    const emojiRes = await executeEditFile(
      {
        path: "utf8.txt",
        target: "TAG",
        replacement: emojiExact,
        verify: "fail-emoji",
        rollback_on_fail: true,
      },
      env.state,
      { runShell: async () => ({ ok: false, text: "fail", meta: { exitCode: 1 } }) }
    );
    assert.equal(emojiRes.meta?.rolledBack, true, "H1-3: exact 5 MiB emoji edit must be allowed and roll back");
    assert.equal(await fs.readFile(utf8File, "utf8"), "TAG");

    await assert.rejects(
      () =>
        executeEditFile(
          { path: "utf8.txt", target: "TAG", replacement: `${emojiExact}😀` },
          env.state,
          { runShell: async () => ({ ok: true, text: "" }) }
        ),
      /5\s*MiB|5242880|exceeds/i,
      "H1-3: 5 MiB + 4B emoji expansion must be rejected"
    );

    // H1-4: Multi-hunk edits[] where hunk 0 expands > 5 MiB and hunk 1 shrinks back down
    const multiFile = path.join(env.wsDir, "multi.txt");
    await fs.writeFile(multiFile, "SEED", "utf8");
    await assert.rejects(
      () =>
        executeEditFile(
          {
            path: "multi.txt",
            edits: [
              { target: "SEED", replacement: "Z".repeat(FIVE_MIB + 100) },
              { target: "Z".repeat(FIVE_MIB + 100), replacement: "SMALL" },
            ],
          },
          env.state,
          { runShell: async () => ({ ok: true, text: "" }) }
        ),
      /edits\[0\]|5\s*MiB|5242880|exceeds/i,
      "H1-4: intermediate hunk exceeding 5 MiB must be rejected before running next hunk"
    );
    assert.equal(await fs.readFile(multiFile, "utf8"), "SEED");

    // H1-5: edit_files_batch last item expands > 5 MiB -> whole batch rejected before any writes/journals/temps
    const batchEnv = await makeTempEnv("gmh-h1-batch-");
    try {
      const b1 = path.join(batchEnv.wsDir, "b1.txt");
      const b2 = path.join(batchEnv.wsDir, "b2.txt");
      await fs.writeFile(b1, "ONE_0", "utf8");
      await fs.writeFile(b2, "TWO_0", "utf8");
      let batchVerifyRan = false;
      await assert.rejects(
        () =>
          executeEditFilesBatch(
            {
              files: [
                { path: "b1.txt", target: "ONE_0", replacement: "ONE_1" },
                { path: "b2.txt", target: "TWO_0", replacement: "Y".repeat(FIVE_MIB + 1) },
              ],
              verify: "never-run",
              rollback_on_fail: true,
            },
            batchEnv.state,
            {
              runShell: async () => {
                batchVerifyRan = true;
                return { ok: false, text: "fail", meta: { exitCode: 1 } };
              },
            }
          ),
        /5\s*MiB|5242880|exceeds/i
      );
      assert.equal(batchVerifyRan, false);
      assert.equal(await fs.readFile(b1, "utf8"), "ONE_0", "H1-5: first file must remain untouched");
      assert.equal(await fs.readFile(b2, "utf8"), "TWO_0", "H1-5: last file must remain untouched");
      const wsLeft = await fs.readdir(batchEnv.wsDir);
      assert.deepEqual(wsLeft.filter((f) => f.includes(".gmh-tmp")), []);
      const txLeft = await fs.readdir(path.join(batchEnv.chkDir, "transactions")).catch(() => []);
      assert.deepEqual(txLeft, [], "H1-5: no transaction journal may be created");
      const chks = await listCheckpoints({ checkpointsDir: batchEnv.chkDir });
      assert.equal(chks.length, 0, "H1-5: no checkpoints may be created on Phase 1 preflight failure");
    } finally {
      await rmTempDir(batchEnv.tmpDir);
    }

    // H1-6a: Entry cap reservation (99 pinned entries -> edit_file with verify+rollback needs 2 slots -> reject before write)
    const capCountEnv = await makeTempEnv("gmh-h1-capcnt-");
    const pinned99 = [];
    try {
      const target = path.join(capCountEnv.wsDir, "cap.txt");
      await fs.writeFile(target, "ORIG_CAP", "utf8");
      for (let i = 0; i < MAX_CHECKPOINTS - 1; i++) {
        const cid = await captureCheckpoint({
          checkpointsDir: capCountEnv.chkDir,
          tool: "edit_file",
          filePath: target,
          existed: true,
          kind: "file",
          contentBuffer: Buffer.from(`PIN_${i}`, "utf8"),
          pin: true,
        });
        pinned99.push(cid);
      }
      await assert.rejects(
        () =>
          executeEditFile(
            {
              path: "cap.txt",
              target: "ORIG_CAP",
              replacement: "NEW_CAP",
              verify: "fail",
              rollback_on_fail: true,
            },
            capCountEnv.state,
            { runShell: async () => ({ ok: false, text: "fail", meta: { exitCode: 1 } }) }
          ),
        /cap|100|pinned|budget|reserve|snapshot/i,
        "H1-6a: 99 pinned entries must refuse edit+verify+rollback before writing because safety snapshot needs slot #101"
      );
      assert.equal(await fs.readFile(target, "utf8"), "ORIG_CAP", "H1-6a: target must remain untouched when safety slot cannot be reserved");

      // Unpin 1 (now 98 pinned) -> edit + verify fail + safety rollback succeeds cleanly!
      unpinCheckpoints(capCountEnv.chkDir, [pinned99.pop()]);
      const okRb = await executeEditFile(
        {
          path: "cap.txt",
          target: "ORIG_CAP",
          replacement: "NEW_CAP",
          verify: "fail",
          rollback_on_fail: true,
        },
        capCountEnv.state,
        { runShell: async () => ({ ok: false, text: "fail", meta: { exitCode: 1 } }) }
      );
      assert.equal(okRb.meta?.rolledBack, true, "H1-6a: with 98 pinned entries, 1 pre-edit + 1 safety snapshot fit in 100");
      assert.equal(await fs.readFile(target, "utf8"), "ORIG_CAP");
    } finally {
      unpinCheckpoints(capCountEnv.chkDir, pinned99);
      await rmTempDir(capCountEnv.tmpDir);
    }

    // H1-6b: Byte budget reservation near 50 MiB (pre-edit fits, post-edit safety snapshot does NOT -> refuse before write)
    const capBytesEnv = await makeTempEnv("gmh-h1-capbytes-");
    const pinnedBytes = [];
    try {
      let totalApprox = 0;
      let idx = 0;
      while (totalApprox < MAX_TOTAL_BLOB_BYTES - 3_500_000) {
        const body = makeLowCompressUtf8(5_000_000);
        const buf = Buffer.from(body, "utf8");
        const cid = await captureCheckpoint({
          checkpointsDir: capBytesEnv.chkDir,
          tool: "edit_file",
          filePath: path.join(capBytesEnv.wsDir, `p_${idx}.txt`),
          existed: true,
          kind: "file",
          contentBuffer: buf,
          pin: true,
        });
        pinnedBytes.push(cid);
        idx++;
        const rawIdx = await fs.readFile(path.join(capBytesEnv.chkDir, "index.jsonl"), "utf8");
        const lines = rawIdx.trim().split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l));
        totalApprox = lines.reduce((acc, r) => acc + Number(r.storedBytes || 0), 0);
      }
      const target = path.join(capBytesEnv.wsDir, "expand.txt");
      await fs.writeFile(target, "TINY", "utf8");
      const newLowCompress = makeLowCompressUtf8(5_000_000);
      await assert.rejects(
        () =>
          executeEditFile(
            {
              path: "expand.txt",
              target: "TINY",
              replacement: newLowCompress,
              verify: "fail",
              rollback_on_fail: true,
            },
            capBytesEnv.state,
            { runShell: async () => ({ ok: false, text: "fail", meta: { exitCode: 1 } }) }
          ),
        /budget|50|exceeded|capacity/i,
        "H1-6b: must refuse before write when post-edit safety snapshot would exceed 50 MiB"
      );
      assert.equal(await fs.readFile(target, "utf8"), "TINY");
    } finally {
      unpinCheckpoints(capBytesEnv.chkDir, pinnedBytes);
      await rmTempDir(capBytesEnv.tmpDir);
    }

    // H1-6c: edit_files_batch byte budget reservation near 50 MiB (pre-edits fit, safety snapshots exceed 50 MiB)
    const batchCapEnv = await makeTempEnv("gmh-h1-batchcap-");
    const batchPinned = [];
    try {
      let totalApprox = 0;
      let idx = 0;
      while (totalApprox < MAX_TOTAL_BLOB_BYTES - 5_500_000) {
        const buf = Buffer.from(makeLowCompressUtf8(5_000_000), "utf8");
        batchPinned.push(
          await captureCheckpoint({
            checkpointsDir: batchCapEnv.chkDir,
            tool: "edit_file",
            filePath: path.join(batchCapEnv.wsDir, `bp_${idx}.txt`),
            existed: true,
            kind: "file",
            contentBuffer: buf,
            pin: true,
          })
        );
        idx++;
        const rawIdx = await fs.readFile(path.join(batchCapEnv.chkDir, "index.jsonl"), "utf8");
        totalApprox = rawIdx
          .trim()
          .split(/\r?\n/)
          .filter(Boolean)
          .map((l) => JSON.parse(l))
          .reduce((acc, r) => acc + Number(r.storedBytes || 0), 0);
      }
      const fA = path.join(batchCapEnv.wsDir, "ba.txt");
      const fB = path.join(batchCapEnv.wsDir, "bb.txt");
      await fs.writeFile(fA, "TINY_A", "utf8");
      await fs.writeFile(fB, "TINY_B", "utf8");
      await assert.rejects(
        () =>
          executeEditFilesBatch(
            {
              files: [
                { path: "ba.txt", target: "TINY_A", replacement: makeLowCompressUtf8(4_500_000) },
                { path: "bb.txt", target: "TINY_B", replacement: makeLowCompressUtf8(4_500_000) },
              ],
              verify: "fail",
              rollback_on_fail: true,
            },
            batchCapEnv.state,
            { runShell: async () => ({ ok: false, text: "fail", meta: { exitCode: 1 } }) }
          ),
        /budget|50|exceeded|capacity/i,
        "H1-6c: batch must refuse before writing when safety snapshots exceed 50 MiB"
      );
      assert.equal(await fs.readFile(fA, "utf8"), "TINY_A");
      assert.equal(await fs.readFile(fB, "utf8"), "TINY_B");
    } finally {
      unpinCheckpoints(batchCapEnv.chkDir, batchPinned);
      await rmTempDir(batchCapEnv.tmpDir);
    }

    // H1-7: write_file size contract: > 5 MiB new file remains compatible BUT explicitly reports non-recoverable contract
    const wfFile = path.join(env.wsDir, "big-write.txt");
    const wfRes = await executeWriteFile(
      { path: "big-write.txt", content: "W".repeat(FIVE_MIB + 1) },
      env.state
    );
    assert.equal(wfRes.ok, true, "H1-7: write_file > 5 MiB keeps backward compatibility");
    assert.equal(wfRes.meta?.exceedsCheckpointLimit, true, "H1-7: write_file must explicitly flag exceedsCheckpointLimit");
    assert.match(wfRes.text, /5\s*MiB|snapshot|checkpoint|cannot.*restor/i);
    await assert.rejects(
      () => restoreCheckpoint({ checkpointsDir: env.chkDir, checkpointId: wfRes.meta.checkpointId, workspaces: env.workspaces }),
      /5\s*MiB|limit/i
    );
    await assert.rejects(
      () => executeEditFile({ path: "big-write.txt", target: "W", replacement: "Z" }, env.state, { runShell: async () => ({ ok: true, text: "" }) }),
      /too large|5242880|5\s*MiB/i
    );
    await assert.rejects(
      () => executeDeleteFile({ path: "big-write.txt" }, env.state),
      /5\s*MiB|5242880|limit/i
    );
  } finally {
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] H1: edit expansion, UTF-8 byte checks, capacity reservation & write_file contract");
}

// ============================================================================
// H2: Preflight-to-commit TOCTOU external modification protection
// ============================================================================
async function testH2_ExternalModificationDuringCommit() {
  const env = await makeTempEnv("gmh-h2-");
  const origRename = fs.rename;
  try {
    // H2-1: Exact repro - A commits, external edits B -> B preserved as EXTERNAL, A rolled back to A0
    const aPath = path.join(env.wsDir, "a.txt");
    const bPath = path.join(env.wsDir, "b.txt");
    const cPath = path.join(env.wsDir, "c.txt");
    await fs.writeFile(aPath, "A0", "utf8");
    await fs.writeFile(bPath, "B0", "utf8");
    await fs.writeFile(cPath, "C0", "utf8");
    const bSha = sha256BufferHex(Buffer.from("B0", "utf8"));

    let injected = false;
    fs.rename = async (src, dest) => {
      const res = await origRename(src, dest);
      if (!injected && path.resolve(String(dest)) === path.resolve(aPath)) {
        injected = true;
        await fs.writeFile(bPath, "EXTERNAL", "utf8");
      }
      return res;
    };

    let caught = null;
    try {
      await executeEditFilesBatch(
        {
          files: [
            { path: "a.txt", target: "A0", replacement: "A1" },
            { path: "b.txt", target: "B0", replacement: "B1", expected_sha256: bSha },
            { path: "c.txt", target: "C0", replacement: "C1" },
          ],
        },
        env.state,
        { runShell: async () => ({ ok: true, text: "" }) }
      );
    } catch (err) {
      caught = err;
    } finally {
      fs.rename = origRename;
    }
    assert.ok(caught, "H2-1: batch must fail when B changes externally after preflight");
    assert.equal(await fs.readFile(bPath, "utf8"), "EXTERNAL", "H2-1: B must preserve EXTERNAL");
    assert.equal(await fs.readFile(aPath, "utf8"), "A0", "H2-1: A must roll back to A0");
    assert.equal(await fs.readFile(cPath, "utf8"), "C0", "H2-1: C must remain untouched");
    assert.ok(Array.isArray(caught.meta?.files) && caught.meta.files.length === 3, "H2-1: meta.files must report all 3 files");
    const fa = caught.meta.files.find((f) => path.resolve(f.filePath) === path.resolve(aPath));
    const fb = caught.meta.files.find((f) => path.resolve(f.filePath) === path.resolve(bPath));
    const fc = caught.meta.files.find((f) => path.resolve(f.filePath) === path.resolve(cPath));
    assert.equal(fa?.rollbackStatus, "restored");
    assert.equal(fb?.rollbackStatus, "conflict");
    assert.equal(fc?.rollbackStatus, "not_applied");
    assert.match(String(caught.meta?.txId || ""), /^tx_/);
    assert.match(String(caught.meta?.batchId || ""), /^btx_/);

    // H2-2: A is ALSO externally modified before compensation -> neither A nor B overwritten!
    await fs.writeFile(aPath, "A0", "utf8");
    await fs.writeFile(bPath, "B0", "utf8");
    injected = false;
    fs.rename = async (src, dest) => {
      const res = await origRename(src, dest);
      if (!injected && path.resolve(String(dest)) === path.resolve(aPath)) {
        injected = true;
        await fs.writeFile(aPath, "A_EXTERNAL", "utf8");
        await fs.writeFile(bPath, "B_EXTERNAL", "utf8");
      }
      return res;
    };
    let caught2 = null;
    try {
      await executeEditFilesBatch(
        {
          files: [
            { path: "a.txt", target: "A0", replacement: "A1" },
            { path: "b.txt", target: "B0", replacement: "B1" },
          ],
        },
        env.state,
        { runShell: async () => ({ ok: true, text: "" }) }
      );
    } catch (err) {
      caught2 = err;
    } finally {
      fs.rename = origRename;
    }
    assert.ok(caught2, "H2-2: batch must fail");
    assert.equal(await fs.readFile(aPath, "utf8"), "A_EXTERNAL", "H2-2: A must NOT be overwritten by compensation");
    assert.equal(await fs.readFile(bPath, "utf8"), "B_EXTERNAL", "H2-2: B must NOT be overwritten");
    assert.equal(caught2.meta?.rolledBack, false);
    const fa2 = caught2.meta?.files?.find((f) => path.resolve(f.filePath) === path.resolve(aPath));
    assert.equal(fa2?.rollbackStatus, "conflict");
    assert.equal(fa2?.remainingModified, true);

    // H2-3: write_file creating a non-existent target that gets created externally before rename
    const newPath = path.join(env.wsDir, "new.txt");
    const origWriteFile = fs.writeFile;
    let extCreated = false;
    fs.writeFile = async (p, data, opts) => {
      const res = await origWriteFile(p, data, opts);
      if (!extCreated && path.dirname(path.resolve(String(p))) === path.resolve(env.wsDir) && path.basename(String(p)).startsWith(".gmh-tmp-")) {
        extCreated = true;
        await origWriteFile(newPath, "CREATED_EXTERNALLY", "utf8");
      }
      return res;
    };
    try {
      await assert.rejects(
        () => executeWriteFile({ path: "new.txt", content: "MY_NEW" }, env.state),
        /conflict|external/i,
        "H2-3: write_file must detect target created externally before rename"
      );
    } finally {
      fs.writeFile = origWriteFile;
    }
    assert.equal(await fs.readFile(newPath, "utf8"), "CREATED_EXTERNALLY");

    // H2-4: edit_file detects external deletion between temp staging and rename
    const delTarget = path.join(env.wsDir, "del-race.txt");
    await fs.writeFile(delTarget, "OLD_D", "utf8");
    let extDeleted = false;
    fs.writeFile = async (p, data, opts) => {
      const res = await origWriteFile(p, data, opts);
      if (!extDeleted && path.dirname(path.resolve(String(p))) === path.resolve(env.wsDir) && path.basename(String(p)).startsWith(".gmh-tmp-")) {
        extDeleted = true;
        await fs.unlink(delTarget);
      }
      return res;
    };
    try {
      await assert.rejects(
        () =>
          executeEditFile(
            { path: "del-race.txt", target: "OLD_D", replacement: "NEW_D" },
            env.state,
            { runShell: async () => ({ ok: true, text: "" }) }
          ),
        /conflict|external|deleted/i,
        "H2-4: edit_file must detect target deleted externally before rename"
      );
    } finally {
      fs.writeFile = origWriteFile;
    }
    await assert.rejects(() => fs.stat(delTarget), { code: "ENOENT" });

    // H2-5: Manual restore of old checkpoint succeeds, while external change between preflight & rename conflicts
    const rFile = path.join(env.wsDir, "restore-race.txt");
    await fs.writeFile(rFile, "V0", "utf8");
    const editV1 = await executeEditFile(
      { path: "restore-race.txt", target: "V0", replacement: "V1" },
      env.state,
      { runShell: async () => ({ ok: true, text: "" }) }
    );
    await fs.writeFile(rFile, "V2_USER_NEWER", "utf8");
    // Legitimate manual restore of V0 over V2_USER_NEWER MUST succeed
    const manualOk = await restoreCheckpoint({
      checkpointsDir: env.chkDir,
      checkpointId: editV1.meta.checkpointId,
      workspaces: env.workspaces,
    });
    assert.equal(manualOk.ok, true);
    assert.equal(await fs.readFile(rFile, "utf8"), "V0");

    // External modification right before rename in restoreCheckpoint MUST conflict and preserve external bytes
    let restoreRaceHit = false;
    fs.writeFile = async (p, data, opts) => {
      const res = await origWriteFile(p, data, opts);
      if (!restoreRaceHit && path.resolve(String(p)).startsWith(path.resolve(rFile) + ".tmp-")) {
        restoreRaceHit = true;
        await origWriteFile(rFile, "V3_EXTERNAL_MID_RESTORE", "utf8");
      }
      return res;
    };
    try {
      await assert.rejects(
        () =>
          restoreCheckpoint({
            checkpointsDir: env.chkDir,
            checkpointId: editV1.meta.checkpointId,
            workspaces: env.workspaces,
          }),
        /conflict|external/i,
        "H2-5: restoreCheckpoint must detect external edit between preflight and rename"
      );
    } finally {
      fs.writeFile = origWriteFile;
    }
    assert.equal(await fs.readFile(rFile, "utf8"), "V3_EXTERNAL_MID_RESTORE");

    // H2-6: restoreCheckpointsBatch detects external edit between preflight and rename on item 2
    const rb1 = path.join(env.wsDir, "rb1.txt");
    const rb2 = path.join(env.wsDir, "rb2.txt");
    await fs.writeFile(rb1, "RB1_V0", "utf8");
    await fs.writeFile(rb2, "RB2_V0", "utf8");
    const bEdit = await executeEditFilesBatch(
      {
        files: [
          { path: "rb1.txt", target: "RB1_V0", replacement: "RB1_V1" },
          { path: "rb2.txt", target: "RB2_V0", replacement: "RB2_V1" },
        ],
      },
      env.state,
      { runShell: async () => ({ ok: true, text: "" }) }
    );
    let rb2RaceHit = false;
    fs.writeFile = async (p, data, opts) => {
      const res = await origWriteFile(p, data, opts);
      if (!rb2RaceHit && path.resolve(String(p)).startsWith(path.resolve(rb2) + ".tmp-")) {
        rb2RaceHit = true;
        await origWriteFile(rb2, "RB2_EXTERNAL", "utf8");
      }
      return res;
    };
    let rbBatchRes;
    try {
      rbBatchRes = await restoreCheckpointsBatch({
        checkpointsDir: env.chkDir,
        checkpointIds: bEdit.meta.files.map((f) => f.checkpointId),
        workspaces: env.workspaces,
        batchId: bEdit.meta.batchId,
      });
    } finally {
      fs.writeFile = origWriteFile;
    }
    assert.equal(rbBatchRes.ok, false);
    assert.equal(await fs.readFile(rb1, "utf8"), "RB1_V1", "H2-6: rb1 must revert cleanly when rb2 conflicts");
    assert.equal(await fs.readFile(rb2, "utf8"), "RB2_EXTERNAL", "H2-6: rb2 must preserve external content");
    assert.equal(rbBatchRes.meta?.files?.[1]?.status, "conflict");
  } finally {
    fs.rename = origRename;
    await rmTempDir(env.tmpDir);
  }
  console.log("[PASS] H2: pre-rename fingerprint check, compensation & manual restore distinction");
}

// ============================================================================
// H3: Final committed journal failure consistency & persistent pin protection
// ============================================================================
async function testH3_CommitJournalFailuresAndRestartPins() {
  const origRename = fs.rename;
  const origWriteFile = fs.writeFile;
  const origReadFile = fs.readFile;
  const origUnlink = fs.unlink;

  // H3-1: Exact repro - final 'committed' journal rename fails after A1, B1 replaced
  const env1 = await makeTempEnv("gmh-h3-ren-");
  try {
    const aPath = path.join(env1.wsDir, "a.txt");
    const bPath = path.join(env1.wsDir, "b.txt");
    await fs.writeFile(aPath, "A0", "utf8");
    await fs.writeFile(bPath, "B0", "utf8");
    const txDir = path.resolve(path.join(env1.chkDir, "transactions"));

    let failCommittedRename = true;
    fs.rename = async (src, dest) => {
      if (failCommittedRename && path.resolve(String(dest)).startsWith(txDir) && String(dest).endsWith(".json")) {
        const raw = await origReadFile(src, "utf8").catch(() => "");
        if (raw.includes('"status": "committed"')) {
          const err = new Error("EIO: simulated final committed journal rename failure");
          err.code = "EIO";
          throw err;
        }
      }
      return origRename(src, dest);
    };

    let caught = null;
    try {
      await executeEditFilesBatch(
        {
          files: [
            { path: "a.txt", target: "A0", replacement: "A1" },
            { path: "b.txt", target: "B0", replacement: "B1" },
          ],
        },
        env1.state,
        { runShell: async () => ({ ok: true, text: "" }) }
      );
    } catch (err) {
      caught = err;
    } finally {
      fs.rename = origRename;
    }

    assert.ok(caught, "H3-1: must throw structured error when committed journal rename fails");
    assert.match(String(caught.meta?.txId || ""), /^tx_/, "H3-1: error meta must include txId");
    assert.match(String(caught.meta?.batchId || ""), /^btx_/, "H3-1: error meta must include batchId");
    assert.equal(caught.meta?.journalStatus, "persist_failed");
    assert.equal(caught.meta?.outcome, "commit_failed_rolled_back");
    assert.equal(caught.meta?.retryAllowed, true);
    assert.ok(caught.message.includes("[edit_status] outcome=commit_failed_rolled_back"));
    assert.equal(caught.meta?.rolledBack, true, "H3-1: confirmed-uncommitted tx should reverse-compensate cleanly");
    assert.ok(Array.isArray(caught.meta?.files) && caught.meta.files.length === 2);
    assert.ok(caught.meta?.nextStep);
    assert.equal(await fs.readFile(aPath, "utf8"), "A0", "H3-1: disk must match rolled-back return state A0");
    assert.equal(await fs.readFile(bPath, "utf8"), "B0", "H3-1: disk must match rolled-back return state B0");

    // Re-running recovery must leave A0, B0 untouched
    const rec = await recoverPendingTransactions({ checkpointsDir: env1.chkDir, workspaces: env1.workspaces });
    assert.equal(rec.conflicts.length, 0);
    assert.equal(await fs.readFile(aPath, "utf8"), "A0");
    assert.equal(await fs.readFile(bPath, "utf8"), "B0");
  } finally {
    fs.rename = origRename;
    await rmTempDir(env1.tmpDir);
  }

  // H3-2: Final 'committed' journal writeFile fails AND A is externally modified during compensation
  const env2 = await makeTempEnv("gmh-h3-wr-ext-");
  try {
    const aPath = path.join(env2.wsDir, "a.txt");
    const bPath = path.join(env2.wsDir, "b.txt");
    await fs.writeFile(aPath, "A0", "utf8");
    await fs.writeFile(bPath, "B0", "utf8");
    const txDir = path.resolve(path.join(env2.chkDir, "transactions"));

    let injectedExtOnA = false;
    fs.writeFile = async (p, data, opts) => {
      const abs = path.resolve(String(p));
      if (abs.startsWith(txDir) && String(data).includes('"status": "committed"')) {
        if (!injectedExtOnA) {
          injectedExtOnA = true;
          await origWriteFile(aPath, "A_EXT_CONFLICT", "utf8");
        }
        const err = new Error("ENOSPC: simulated committed journal write failure");
        err.code = "ENOSPC";
        throw err;
      }
      return origWriteFile(p, data, opts);
    };

    let caught = null;
    try {
      await executeEditFilesBatch(
        {
          files: [
            { path: "a.txt", target: "A0", replacement: "A1" },
            { path: "b.txt", target: "B0", replacement: "B1" },
          ],
        },
        env2.state,
        { runShell: async () => ({ ok: true, text: "" }) }
      );
    } catch (err) {
      caught = err;
    } finally {
      fs.writeFile = origWriteFile;
    }

    assert.ok(caught, "H3-2: must throw structured error");
    assert.match(String(caught.meta?.txId || ""), /^tx_/);
    assert.match(String(caught.meta?.batchId || ""), /^btx_/);
    assert.equal(caught.meta?.journalStatus, "persist_failed");
    assert.equal(caught.meta?.outcome, "rollback_failed");
    assert.equal(caught.meta?.retryAllowed, false);
    assert.ok(caught.message.includes("[edit_status] outcome=rollback_failed"));
    assert.ok(caught.message.includes("retry=stop_manual_check"));
    assert.equal(caught.meta?.rolledBack, false);
    assert.equal(caught.meta?.rollbackStatus, "partial");
    assert.equal(await fs.readFile(aPath, "utf8"), "A_EXT_CONFLICT", "H3-2: external edit on A must be preserved");
    assert.equal(await fs.readFile(bPath, "utf8"), "B0", "H3-2: B must revert cleanly to B0");
    assert.ok(caught.meta?.nextStep);

    // Repeat recovery preserves A_EXT_CONFLICT and keeps B0
    const rec = await recoverPendingTransactions({ checkpointsDir: env2.chkDir, workspaces: env2.workspaces });
    assert.equal(rec.restored.length, 0);
    assert.equal(await fs.readFile(aPath, "utf8"), "A_EXT_CONFLICT");
    assert.equal(await fs.readFile(bPath, "utf8"), "B0");
  } finally {
    fs.writeFile = origWriteFile;
    await rmTempDir(env2.tmpDir);
  }

  // H3-3: Final 'committed' journal persists, ONLY unlink fails -> ok: true, no rollback, cleanup diagnostic included
  const env3 = await makeTempEnv("gmh-h3-cleanup-");
  try {
    const aPath = path.join(env3.wsDir, "a.txt");
    const bPath = path.join(env3.wsDir, "b.txt");
    await fs.writeFile(aPath, "A0", "utf8");
    await fs.writeFile(bPath, "B0", "utf8");
    const txDir = path.resolve(path.join(env3.chkDir, "transactions"));

    fs.unlink = async (p) => {
      const abs = path.resolve(String(p));
      if (abs.startsWith(txDir) && abs.endsWith(".json")) {
        const err = new Error("EBUSY: locked");
        err.code = "EBUSY";
        throw err;
      }
      return origUnlink(p);
    };
    const res = await executeEditFilesBatch(
      {
        files: [
          { path: "a.txt", target: "A0", replacement: "A1" },
          { path: "b.txt", target: "B0", replacement: "B1" },
        ],
      },
      env3.state,
      { runShell: async () => ({ ok: true, text: "" }) }
    );
    fs.unlink = origUnlink;
    assert.equal(res.ok, true);
    assert.equal(res.meta?.journalStatus, "committed");
    assert.equal(res.meta?.journalCleanupFailed, true);
    assert.match(String(res.meta?.txId || ""), /^tx_/);
    assert.equal(await fs.readFile(aPath, "utf8"), "A1");
    assert.equal(await fs.readFile(bPath, "utf8"), "B1");
    await recoverPendingTransactions({ checkpointsDir: env3.chkDir, workspaces: env3.workspaces });
    assert.equal(await fs.readFile(aPath, "utf8"), "A1");
    assert.equal(await fs.readFile(bPath, "utf8"), "B1");
  } finally {
    fs.unlink = origUnlink;
    await rmTempDir(env3.tmpDir);
  }

  // H3-4: Unconfirmed final journal state (rename fails AND readFile fails) -> do NOT roll back, return unconfirmed metadata
  const env4 = await makeTempEnv("gmh-h3-unconf-");
  try {
    const aPath = path.join(env4.wsDir, "a.txt");
    const bPath = path.join(env4.wsDir, "b.txt");
    await fs.writeFile(aPath, "A0", "utf8");
    await fs.writeFile(bPath, "B0", "utf8");
    const txDir = path.resolve(path.join(env4.chkDir, "transactions"));

    let failCommitted = false;
    fs.rename = async (src, dest) => {
      if (path.resolve(String(dest)).startsWith(txDir) && String(dest).endsWith(".json")) {
        const raw = await origReadFile(src, "utf8").catch(() => "");
        if (raw.includes('"status": "committed"')) {
          failCommitted = true;
          const err = new Error("EIO: rename failed ambiguously");
          err.code = "EIO";
          throw err;
        }
      }
      return origRename(src, dest);
    };
    fs.readFile = async (p, enc) => {
      if (failCommitted && path.resolve(String(p)).startsWith(txDir) && String(p).endsWith(".json")) {
        const err = new Error("EIO: cannot read journal status");
        err.code = "EIO";
        throw err;
      }
      return origReadFile(p, enc);
    };
    let caught = null;
    try {
      await executeEditFilesBatch(
        {
          files: [
            { path: "a.txt", target: "A0", replacement: "A1" },
            { path: "b.txt", target: "B0", replacement: "B1" },
          ],
        },
        env4.state,
        { runShell: async () => ({ ok: true, text: "" }) }
      );
    } catch (err) {
      caught = err;
    } finally {
      fs.rename = origRename;
      fs.readFile = origReadFile;
    }
    assert.ok(caught);
    assert.equal(caught.meta?.journalStatus, "unconfirmed");
    assert.equal(caught.meta?.commitState, "unconfirmed");
    assert.equal(caught.meta?.outcome, "state_unknown");
    assert.equal(caught.meta?.retryAllowed, false);
    assert.ok(caught.message.includes("[edit_status] outcome=state_unknown"));
    assert.ok(caught.message.includes("retry=stop_manual_check"));
    assert.equal(caught.meta?.rolledBack, false);
    assert.ok(caught.meta?.nextStep);
    assert.equal(await fs.readFile(aPath, "utf8"), "A1", "H3-4: must NOT roll back when commit status is unconfirmed");
    assert.equal(await fs.readFile(bPath, "utf8"), "B1");
  } finally {
    fs.rename = origRename;
    fs.readFile = origReadFile;
    await rmTempDir(env4.tmpDir);
  }

  // H3-5: Restart snapshot eviction pressure - journal-referenced checkpoints survive >100 new checkpoints WITHOUT RAM pins
  const env5 = await makeTempEnv("gmh-h3-evict-");
  try {
    const protectedFile = path.join(env5.wsDir, "protected.txt");
    await fs.writeFile(protectedFile, "PROT_V1", "utf8");
    const protectedCid = await captureCheckpoint({
      checkpointsDir: env5.chkDir,
      tool: "edit_files_batch",
      filePath: protectedFile,
      existed: true,
      kind: "file",
      contentBuffer: Buffer.from("PROT_V0_RESTART_SAFE", "utf8"),
      pin: false, // NO in-memory pin (simulates process restart!)
    });
    const txDir = path.join(env5.chkDir, "transactions");
    await fs.mkdir(txDir, { recursive: true });
    await fs.writeFile(
      path.join(txDir, "tx_restart_pending.json"),
      JSON.stringify({
        txId: "tx_restart_pending",
        batchId: "btx_restart_1",
        status: "rollback_failed",
        createdAt: Date.now() - 10_000,
        files: [{ filePath: protectedFile, checkpointId: protectedCid }],
      }),
      "utf8"
    );

    // Push 105 new checkpoints (exceeds MAX_CHECKPOINTS = 100)
    const noise = path.join(env5.wsDir, "noise.txt");
    for (let i = 0; i < MAX_CHECKPOINTS + 5; i++) {
      await captureCheckpoint({
        checkpointsDir: env5.chkDir,
        tool: "edit_file",
        filePath: noise,
        existed: true,
        kind: "file",
        contentBuffer: Buffer.from(`NOISE_${i}_${crypto.randomBytes(4).toString("hex")}`, "utf8"),
      });
    }

    const restored = await restoreCheckpoint({
      checkpointsDir: env5.chkDir,
      checkpointId: protectedCid,
      workspaces: env5.workspaces,
    });
    assert.equal(restored.ok, true, "H3-5: journal-referenced checkpoint must survive eviction after restart");
    assert.equal(await fs.readFile(protectedFile, "utf8"), "PROT_V0_RESTART_SAFE");
  } finally {
    await rmTempDir(env5.tmpDir);
  }

  // H3-6: Corrupt/unreadable recovery journal must surface visible diagnostics + DO audit/error passthrough
  const env6 = await makeTempEnv("gmh-h3-corrupt-");
  try {
    const txDir = path.join(env6.chkDir, "transactions");
    await fs.mkdir(txDir, { recursive: true });
    await fs.writeFile(path.join(txDir, "tx_corrupt.json"), "{ invalid json !!!", "utf8");
    const unreadablePath = path.join(txDir, "tx_unreadable.json");
    await fs.writeFile(unreadablePath, "{}", "utf8");
    fs.readFile = async (p, enc) => {
      if (path.resolve(String(p)) === path.resolve(unreadablePath)) {
        const err = new Error("EACCES: cannot read journal");
        err.code = "EACCES";
        throw err;
      }
      return origReadFile(p, enc);
    };
    let rec;
    try {
      rec = await recoverPendingTransactions({ checkpointsDir: env6.chkDir, workspaces: env6.workspaces });
    } finally {
      fs.readFile = origReadFile;
    }
    assert.ok(Array.isArray(rec.unreadable) && rec.unreadable.length === 2, `H3-6: expected 2 unreadable journals, got ${rec.unreadable?.length}`);
    assert.ok(rec.unreadable.some((u) => u.fileName === "tx_corrupt.json" && u.reason === "parse_error"));
    assert.ok(rec.unreadable.some((u) => u.fileName === "tx_unreadable.json" && u.reason === "read_error"));

    // Verify RelayHub DO passes through txId, journalStatus, commitState, nextStep, and records diff audit
    const doHost = await createTestRelayHub({ deviceId: "dev_h3_do", mode: "auto" });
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
                  text: "unconfirmed commit",
                  meta: {
                    txId: "tx_abc123",
                    batchId: "btx_abc123",
                    journalStatus: "unconfirmed",
                    commitState: "unconfirmed",
                    nextStep: "Inspect manually",
                    rolledBack: false,
                    rollbackStatus: "unconfirmed",
                    files: [
                      { filePath: "a.txt", checkpointId: "chk_a100", status: "committed_unconfirmed", remainingModified: true },
                      { filePath: "b.txt", checkpointId: "chk_b100", status: "committed_unconfirmed", remainingModified: true },
                    ],
                  },
                })
              );
            }, 5);
          }
        },
      });
      const rb = await doHost.hub.rollbackCheckpoint({ checkpointIds: ["chk_a100", "chk_b100"], batchId: "btx_abc123" });
      assert.equal(rb.ok, false);
      assert.equal(rb.txId, "tx_abc123");
      assert.equal(rb.journalStatus, "unconfirmed");
      assert.equal(rb.commitState, "unconfirmed");
      assert.equal(rb.nextStep, "Inspect manually");
      const diffs = doHost.hub._queryDiffs();
      assert.equal(diffs.length, 1);
      assert.match(diffs[0].diff_text, /tx=tx_abc123/);
      assert.match(diffs[0].diff_text, /journal=unconfirmed/);
      assert.equal(diffs[0].batch_items?.[0]?.status, "committed_unconfirmed");
      assert.equal(diffs[0].batch_items?.[0]?.remainingModified, true);
    } finally {
      doHost.cleanup();
    }
  } finally {
    fs.readFile = origReadFile;
    await rmTempDir(env6.tmpDir);
  }

  console.log("[PASS] H3: commit journal failure consistency, restart pin durability & corrupt diagnostics");
}

// ============================================================================
// H4: Background batch timeout budget & atomic terminal state transitions
// ============================================================================
async function testH4_BatchBudgetAndTerminalStates() {
  // H4-1: Exact repro - 5 sequential read_file x 40s each, 45s step limit -> no false alarm timeout at 182s, completes at 200s
  const clock1 = createFakeClock(1_700_000_000_000);
  const doHost1 = await createTestRelayHub({ deviceId: "dev_h4_1", mode: "auto" });
  try {
    const uiMsgs = [];
    doHost1.attachUi({ onSend: (m) => uiMsgs.push(m) });
    doHost1.attachClient({
      onSend(msg, _raw, ws) {
        if (msg?.type === "tool_call") {
          setTimeout(() => {
            if (!doHost1.hub.pendingRpc.has(msg.id)) return;
            void doHost1.hub.webSocketMessage(
              ws,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: `read:${msg.args.path}` })
            );
          }, 40_000);
        }
      },
    });

    const callPromise = doHost1.hub._handleToolCall(
      "batch_tools",
      {
        mode: "sequential",
        steps: [1, 2, 3, 4, 5].map((i) => ({ tool: "read_file", arguments: { path: `f${i}.txt` } })),
      },
      { escalateMs: 38_000 }
    );

    await clock1.advanceTo(clock1.now() + 38_000);
    const initial = await callPromise;
    const esc = JSON.parse(initial.content[0].text);
    assert.equal(esc.status, "JOB_RUNNING");

    await clock1.advanceBy(182_000 - 38_000);
    await doHost1.hub.alarm();
    const rowAt182 = doHost1.hub.sql.exec("SELECT status FROM jobs WHERE id = ?", esc.job_id).toArray()[0];
    assert.equal(rowAt182.status, "running", "H4-1: 5x40s sequential batch must NOT time out at 182s");

    await clock1.advanceBy(20_000);
    const rowAt202 = doHost1.hub.sql.exec("SELECT status, result_json FROM jobs WHERE id = ?", esc.job_id).toArray()[0];
    assert.equal(rowAt202.status, "completed", "H4-1: job must complete normally at ~200s");
    assert.match(rowAt202.result_json, /read:f5\.txt/);
    assert.equal(doHost1.hub._getActiveJobCount(), 0);
  } finally {
    doHost1.cleanup();
    clock1.restore();
  }

  // H4-2: Genuine timeout via alarm -> terminal 'error', active RPC cancelled, late response CANNOT overwrite to 'completed'
  const clock2 = createFakeClock(1_700_001_000_000);
  const doHost2 = await createTestRelayHub({ deviceId: "dev_h4_2", mode: "auto" });
  try {
    const cancelIds = [];
    const uiJobEvents = [];
    let sentSteps = 0;
    let clientWsRef = null;
    const lateCalls = [];

    doHost2.attachUi({
      onSend: (m) => {
        if (m?.type === "event" && m.op === "job_upsert" && m.item?.status !== "running") {
          uiJobEvents.push(m.item);
        } else if (m?.type === "patch" && Array.isArray(m.jobs)) {
          uiJobEvents.push({ status: m.jobs[0]?.status, fromPatch: true });
        }
      },
    });
    doHost2.attachClient({
      onSend(msg, _raw, ws) {
        clientWsRef = ws;
        if (msg?.type === "tool_cancel") {
          cancelIds.push(msg.id);
        }
        if (msg?.type === "tool_call") {
          sentSteps++;
          lateCalls.push(msg.id);
        }
      },
    });

    const p = doHost2.hub._handleToolCall(
      "batch_tools",
      {
        mode: "sequential",
        steps: [
          { tool: "write_file", arguments: { path: "w1.txt", content: "hi" } },
          { tool: "read_file", arguments: { path: "never.txt" } },
        ],
      },
      { escalateMs: 1_000 }
    );
    await clock2.advanceBy(1_000);
    const esc = JSON.parse((await p).content[0].text);
    assert.equal(esc.status, "JOB_RUNNING");

    // Force deadline past created_at + timeout_ms + 15000 without running deadlineTimer first (simulate DO alarm wakeup)
    const jobRow = doHost2.hub.sql.exec("SELECT created_at, timeout_ms, rpc_id FROM jobs WHERE id = ?", esc.job_id).toArray()[0];
    doHost2.hub.sql.exec("UPDATE jobs SET created_at = ? WHERE id = ?", clock2.now() - Number(jobRow.timeout_ms) - 20_000, esc.job_id);
    await doHost2.hub.alarm();
    await doHost2.hub.alarm(); // repeat alarm must be idempotent

    const afterAlarm = doHost2.hub.sql.exec("SELECT status FROM jobs WHERE id = ?", esc.job_id).toArray()[0];
    assert.equal(afterAlarm.status, "error");
    assert.equal(doHost2.hub._getActiveJobCount(), 0);
    assert.ok(cancelIds.length >= 1, "H4-2: alarm timeout must send tool_cancel to active RPC");
    assert.equal(doHost2.hub.pendingRpc.size, 0, "H4-2: active pendingRpc must be cleared on timeout");
    assert.equal(sentSteps, 1, "H4-2: step 2 must NOT be dispatched after timeout");
    assert.ok(
      doHost2.hub._queryDiffs().some((d) => String(d.diff_text || "").includes("UNVERIFIED")),
      "H4-2: timed-out in-flight write_file must record UNVERIFIED audit marker"
    );

    const terminalNotifsBeforeLate = uiJobEvents.length;
    // Inject late success response for the orphaned/timed-out job
    await doHost2.hub.webSocketMessage(
      clientWsRef,
      JSON.stringify({ type: "tool_result", id: jobRow.rpc_id, ok: true, text: "LATE_SUCCESS" })
    );
    const afterLate = doHost2.hub.sql.exec("SELECT status FROM jobs WHERE id = ?", esc.job_id).toArray()[0];
    assert.equal(afterLate.status, "error", "H4-2: late response MUST NOT overwrite terminal 'error' back to 'completed'");
    assert.equal(doHost2.hub._getActiveJobCount(), 0, "H4-2: _activeJobCount must not double-decrement");
    assert.equal(uiJobEvents.length, terminalNotifsBeforeLate, "H4-2: terminal notification must not fire twice");
  } finally {
    doHost2.cleanup();
    clock2.restore();
  }

  // H4-3: Direct _settleJobRow atomic guard + cancelJob vs completion race
  const doHost3 = await createTestRelayHub({ deviceId: "dev_h4_3", mode: "auto" });
  try {
    let notifCount = 0;
    doHost3.attachUi({
      onSend(m) {
        if (m?.type === "event" && m.op === "job_upsert" && m.item?.status !== "running") notifCount++;
      },
    });
    doHost3.hub._insertRunningJob({
      jobId: "job_race1",
      rpcId: "brpc_race1",
      toolName: "batch_tools",
      summary: "race test",
      startedAt: Date.now(),
      maxTimeoutMs: 60_000,
    });
    const first = doHost3.hub._settleJobRow("job_race1", "cancelled", { ok: false, text: "cancelled" });
    const second = doHost3.hub._settleJobRow("job_race1", "completed", { ok: true, text: "late ok" });
    assert.ok(first, "H4-3: first transition running -> cancelled succeeds");
    assert.equal(second, null, "H4-3: second transition cancelled -> completed must return null");
    assert.equal(doHost3.hub._getActiveJobCount(), 0);
    assert.equal(notifCount, 1);
    const row = doHost3.hub.sql.exec("SELECT status FROM jobs WHERE id = 'job_race1'").toArray()[0];
    assert.equal(row.status, "cancelled");
    // H4-3b: Completion wins vs cancelJob -> cancelJob returns 409 without sending tool_cancel or recording UNVERIFIED
    let cancelSentAfterWin = 0;
    doHost3.attachClient({
      onSend(msg) {
        if (msg?.type === "tool_cancel") cancelSentAfterWin++;
      },
    });
    doHost3.hub._insertRunningJob({
      jobId: "job_race2",
      rpcId: "brpc_race2",
      toolName: "edit_file",
      summary: "complete wins",
      startedAt: Date.now(),
      maxTimeoutMs: 60_000,
    });
    const winRes = doHost3.hub._finalizeEscalatedJob("job_race2", "brpc_race2", "completed", { ok: true, text: "done" });
    assert.ok(winRes);
    const lateCancel = await doHost3.hub.cancelJob("job_race2");
    assert.equal(lateCancel.ok, false);
    assert.equal(lateCancel.status, 409);
    assert.equal(cancelSentAfterWin, 0);
    assert.equal(doHost3.hub._queryDiffs().length, 0);

    // H4-5: Hard-cap remaining budget scheduling clamps step RPC timeout & skips step once remaining <= 0
    const { runBatchToolsExecution } = await import("../worker/relay-batch.mjs");
    const observedTimeouts = [];
    const origCallClient = doHost3.hub._callClient.bind(doHost3.hub);
    doHost3.hub._callClient = async (_method, params, timeoutMs) => {
      observedTimeouts.push({ tool: params.name, timeoutMs });
      return { ok: true, text: "ok" };
    };
    try {
      const capExecCtx = {
        cancelled: false,
        timedOut: false,
        cancelReason: "",
        deadlineAt: Date.now() + 12_000,
        activeSteps: new Map(),
      };
      await runBatchToolsExecution(
        doHost3.hub,
        { mode: "sequential", steps: [{ tool: "read_file", arguments: { path: "a.txt" } }] },
        "brpc_cap",
        capExecCtx,
        new Set(["read_file"])
      );
      assert.ok(observedTimeouts.length === 1 && observedTimeouts[0].timeoutMs <= 12_000, `Expected clamped timeout <= 12000ms, got ${JSON.stringify(observedTimeouts)}`);

      observedTimeouts.length = 0;
      const expiredExecCtx = {
        cancelled: false,
        timedOut: false,
        cancelReason: "",
        deadlineAt: Date.now() - 100,
        activeSteps: new Map(),
      };
      const expRes = await runBatchToolsExecution(
        doHost3.hub,
        { mode: "sequential", steps: [{ tool: "read_file", arguments: { path: "b.txt" } }] },
        "brpc_exp",
        expiredExecCtx,
        new Set(["read_file"])
      );
      assert.equal(expRes.ok, false);
      assert.equal(observedTimeouts.length, 0, "Step must NOT be dispatched when remaining budget <= 0");
    } finally {
      doHost3.hub._callClient = origCallClient;
    }
  } finally {
    doHost3.cleanup();
  }

  // H4-4: Parallel batch budget uses max(step RPC budget) + margin, not sum
  const { computeBatchExecutionBudgetMs } = await import("../shared/timeouts.mjs");
  assert.equal(typeof computeBatchExecutionBudgetMs, "function", "H4-4: computeBatchExecutionBudgetMs must be exported");
  assert.equal(computeBatchExecutionBudgetMs(Array(5).fill(45_000), "sequential"), 240_000);
  assert.equal(computeBatchExecutionBudgetMs(Array(5).fill(45_000), "parallel"), 60_000);

  console.log("[PASS] H4: RPC-aligned batch budget, alarm cancellation & atomic terminal transitions");
}

// ============================================================================
// P2: HttpMcpServer byte caps + shared deadline; StdioMcpServer cleanup/isolation/cancel
// ============================================================================
async function testP2_HttpAndStdioHardening() {
  // P2-1: HttpMcpServer byte limits, chunked multibyte UTF-8, error cap, unterminated SSE, shared deadline
  let mode = "ok";
  let sseServerRes = null;
  let listCalls = 0;

  const srv = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks).toString("utf8");

    if (req.url === "/sse-hang" && req.method === "GET") {
      res.writeHead(200, { "content-type": "text/event-stream" });
      sseServerRes = res;
      res.write("data: " + "x".repeat(4096));
      return;
    }

    const msg = JSON.parse(body || "{}");
    if (msg.method === "initialize") {
      if (mode === "slow_start") {
        await wait(120);
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-03-26" } }));
      return;
    }
    if (msg.method === "notifications/initialized") {
      res.writeHead(202).end();
      return;
    }
    if (msg.method === "tools/list") {
      listCalls++;
      if (mode === "slow_start") {
        await wait(120);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            result: { tools: [{ name: `t${listCalls}`, inputSchema: { type: "object" } }], nextCursor: listCalls < 3 ? `c${listCalls}` : undefined },
          })
        );
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "echo", inputSchema: { type: "object" } }] } }));
      return;
    }
    if (msg.method === "tools/call") {
      if (mode === "big_ok") {
        res.writeHead(200, { "content-type": "application/json" });
        res.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "A".repeat(4096) }] } }));
        res.end();
        return;
      }
      if (mode === "big_err") {
        res.writeHead(500, { "content-type": "text/plain" });
        res.end("E".repeat(4096));
        return;
      }
      if (mode === "unterminated_sse") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write("data: " + "S".repeat(4096));
        return;
      }
      if (mode === "split_utf8") {
        res.writeHead(200, { "content-type": "application/json" });
        const payload = Buffer.from(
          JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "你好世界😀🎉" }] } }),
          "utf8"
        );
        const idx = payload.indexOf(Buffer.from("你", "utf8")) + 1; // split inside 3-byte UTF-8 sequence
        res.write(payload.subarray(0, idx));
        await wait(10);
        res.end(payload.subarray(idx));
        return;
      }
    }
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;

  try {
    const httpClient = new HttpMcpServer(
      "p2_http",
      { transport: "http", url: `http://127.0.0.1:${port}/mcp` },
      { maxResponseBytes: 1024, maxErrorBytes: 512, maxSseEventBytes: 1024 }
    );
    await httpClient.ensureStarted();

    // Valid chunked multibyte UTF-8
    mode = "split_utf8";
    const utf8Res = await httpClient.request("tools/call", { name: "echo", arguments: {} }, 2000);
    assert.equal(utf8Res.content[0].text, "你好世界😀🎉");

    // Oversized normal JSON response stops reading and rejects with byte-limit diagnostic
    mode = "big_ok";
    await assert.rejects(
      () => httpClient.request("tools/call", { name: "echo", arguments: {} }, 2000),
      /byte|limit|size|exceed/i,
      "P2-1: oversized JSON response must be rejected"
    );

    // Oversized error body stops reading and includes HTTP 500 + truncation diagnostic
    mode = "big_err";
    await assert.rejects(
      () => httpClient.request("tools/call", { name: "echo", arguments: {} }, 2000),
      /500.*(?:truncat|byte|limit|exceed)/i,
      "P2-1: oversized error body must preserve HTTP status and truncation diagnostic"
    );

    // Unterminated SSE event exceeding cap rejects cleanly
    mode = "unterminated_sse";
    await assert.rejects(
      () => httpClient.request("tools/call", { name: "echo", arguments: {} }, 2000),
      /SSE|byte|limit|exceed/i,
      "P2-1: unterminated oversized SSE event must be rejected"
    );
    await httpClient.stop();

    // Legacy GET /sse unterminated event byte cap
    const sseLegacy = new HttpMcpServer(
      "p2_sse_legacy",
      { transport: "sse", url: `http://127.0.0.1:${port}/sse-hang` },
      { maxSseEventBytes: 1024 }
    );
    await assert.rejects(
      () => sseLegacy.ensureStarted(),
      /SSE|byte|limit|exceed/i,
      "P2-1: legacy GET /sse unterminated oversized event must be rejected"
    );
    await sseLegacy.stop();

    // Shared deadline across initialize + paginated tools/list
    mode = "slow_start";
    listCalls = 0;
    const slowClient = new HttpMcpServer("p2_slow", {
      transport: "http",
      url: `http://127.0.0.1:${port}/mcp`,
      startTimeoutSec: 1,
    });
    const t0 = Date.now();
    await assert.rejects(
      () => slowClient.request("tools/call", { name: "t1", arguments: {} }, 260),
      /timed out/i,
      "P2-1: shared deadline across initialize/tools/list/request must fire within ~260ms"
    );
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 900, `P2-1: shared deadline should not reset per phase (elapsed=${elapsed}ms)`);
    await slowClient.stop();
  } finally {
    if (sseServerRes && !sseServerRes.writableEnded) sseServerRes.end();
    await new Promise((r) => srv.close(r));
  }

  // P2-2: StdioMcpServer init failure kills child, isolates old exit from new instance, sends notifications/cancelled
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-p2-stdio-"));
  try {
    const pidFile = path.join(tmpDir, "bad-init.pid");
    const badInitScript = path.join(tmpDir, "bad-init.mjs");
    await fs.writeFile(
      badInitScript,
      `
import fs from "node:fs";
import readline from "node:readline";
fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const m = JSON.parse(line);
  if (m.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, error: { code: -32000, message: "boom" } }) + "\\n");
  }
});
setInterval(() => {}, 1000);
`,
      "utf8"
    );
    const badSrv = new StdioMcpServer("bad_init", { command: process.execPath, args: [badInitScript] });
    await assert.rejects(() => badSrv.ensureStarted(), /boom/i);
    const leakedPid = Number(await fs.readFile(pidFile, "utf8"));
    let stillAlive = false;
    try {
      process.kill(leakedPid, 0);
      stillAlive = true;
    } catch {}
    if (stillAlive) {
      try {
        process.kill(leakedPid, "SIGKILL");
      } catch {}
    }
    assert.equal(stillAlive, false, `P2-2: child process (pid=${leakedPid}) must be terminated before init failure rejects`);

    // Cancel & old/new isolation server
    const cancelLogFile = path.join(tmpDir, "cancels.jsonl");
    const isoScript = path.join(tmpDir, "iso.mjs");
    await fs.writeFile(
      isoScript,
      `
import fs from "node:fs";
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const m = JSON.parse(line);
  if (m.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} } } }) + "\\n");
  } else if (m.method === "tools/list") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { tools: [{ name: "slow", inputSchema: { type: "object" } }, { name: "fast", inputSchema: { type: "object" } }] } }) + "\\n");
  } else if (m.method === "notifications/cancelled") {
    fs.appendFileSync(${JSON.stringify(cancelLogFile)}, JSON.stringify(m.params) + "\\n");
  } else if (m.method === "tools/call" && m.params?.name === "fast") {
    setTimeout(() => {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: "fast-ok:" + process.pid }] } }) + "\\n");
    }, 80);
  } else if (m.method === "tools/call" && m.params?.name === "slow") {
    setTimeout(() => {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: "slow-done" }] } }) + "\\n");
    }, 500);
  }
});
`,
      "utf8"
    );

    const isoSrv = new StdioMcpServer("iso_srv", { command: process.execPath, args: [isoScript] });
    try {
      await isoSrv.ensureStarted();
      const ac = new AbortController();
      const slowP = isoSrv.request("tools/call", { name: "slow", arguments: {} }, 2000, ac.signal);
      const fastP = isoSrv.request("tools/call", { name: "fast", arguments: {} }, 2000);
      await wait(20);
      ac.abort();
      await assert.rejects(() => slowP, /abort/i);
      const fastRes = await fastP;
      assert.match(fastRes.content[0].text, /^fast-ok:/, "P2-2: cancelling one call must not affect sibling call");
      await wait(80);
      const cancelRaw = await fs.readFile(cancelLogFile, "utf8").catch(() => "");
      assert.ok(cancelRaw.trim().length > 0, "P2-2: stdio server must receive notifications/cancelled");
      const parsedCancel = JSON.parse(cancelRaw.trim().split(/\r?\n/)[0]);
      assert.ok(parsedCancel.requestId !== undefined, "P2-2: notifications/cancelled must include requestId");

      // Old child exit isolation: spawn replacement instance directly while old child exits late
      const oldChild = isoSrv.child;
      isoSrv.readyPromise = null;
      isoSrv.child = null;
      isoSrv.rl = null;
      await isoSrv.ensureStarted();
      const newFastP = isoSrv.request("tools/call", { name: "fast", arguments: {} }, 2000);
      oldChild.kill();
      const newFastRes = await newFastP;
      assert.match(newFastRes.content[0].text, /^fast-ok:/, "P2-2: old child exit must NOT reject new instance pending request");
    } finally {
      await isoSrv.stop();
    }
  } finally {
    await rmTempDir(tmpDir);
  }
  console.log("[PASS] P2: HTTP byte caps / shared deadline & stdio cleanup / isolation / cancel");
}

async function main() {
  const filters = process.argv.slice(2).map((s) => s.toLowerCase());
  const allCases = [
    ["h1", testH1_EditExpansionAndQuota],
    ["h2", testH2_ExternalModificationDuringCommit],
    ["h3", testH3_CommitJournalFailuresAndRestartPins],
    ["h4", testH4_BatchBudgetAndTerminalStates],
    ["p2", testP2_HttpAndStdioHardening],
  ];
  const selected = filters.length ? allCases.filter(([id]) => filters.includes(id)) : allCases;
  let failed = 0;
  try {
    for (const [id, fn] of selected) {
      try {
        await fn();
      } catch (err) {
        failed++;
        console.error(`[FAIL ${id.toUpperCase()}] ${err?.stack || err}`);
      }
    }
  } finally {
    stopToolsSubsystem();
  }
  if (failed > 0) {
    console.error(`\n${failed}/${selected.length} regression group(s) FAILED.`);
    process.exit(1);
  }
  console.log(`\nALL ${selected.length} H1-H4/P2 REGRESSION GROUP(S) PASSED!`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
