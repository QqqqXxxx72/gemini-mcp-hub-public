// Offline unit tests for client/edit-preflight.mjs and client/file-tx.mjs preflight integration (role: tx).
// Uses offline JS checker stub so no compiler, real helper binary, network, or port is needed.
// Temp fixtures strictly isolated under project/_scratch/s6-tx/.
// Runs directly via: node test/edit-preflight.test.mjs

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { _setEditPreflightJsCheckerForTest, runEditPreflight } from "../client/edit-preflight.mjs";
import { executeEditFile, executeEditFilesBatch, executeWriteFile } from "../client/file-tx.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s6-tx");

async function createTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, `${prefix}-`));
}

async function listCheckpointsFiles(chkDir) {
  const out = [];
  const walk = async (dir) => {
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else out.push(full);
    }
  };
  await walk(chkDir);
  return out.sort();
}

function assertCleanPreflightError(err, expectedCandidateTag, forbiddenSubstrings = []) {
  assert.match(err.message, /^\[PREFLIGHT\]/, `Expected [PREFLIGHT] prefix, got: ${err.message}`);
  if (expectedCandidateTag) {
    assert.ok(err.message.includes(expectedCandidateTag), `Expected '${expectedCandidateTag}' in: ${err.message}`);
  }
  for (const s of forbiddenSubstrings) {
    if (!s) continue;
    assert.ok(!err.message.includes(s), `Preflight error leaked forbidden text '${s}': ${err.message}`);
  }
}

async function testAllTxPreflightPaths(tmpDir) {
  const wsDir = path.join(tmpDir, "ws");
  const chkDir = path.join(tmpDir, "chk");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(chkDir, { recursive: true });

  const workspaces = [{ path: wsDir, enabled: true, readOnly: false }];
  const fakeWinCfg = Object.freeze({
    helperPath: "C:\\Trusted\\GmhSyntaxCheck.exe",
    sha256: "deadbeef".repeat(8),
  });
  const secretToken = "sk-proj-DO_NOT_LEAK_PREFLIGHT_99999";

  const makeState = (extra = {}) => ({
    mode: "auto",
    workspaces,
    localWorkspaces: workspaces,
    checkpointsDir: chkDir,
    disableHostCommands: false,
    preflightEdits: "off",
    windowsSyntaxCheck: fakeWinCfg,
    ...extra,
  });

  // 1. Default/off mode skips preflight completely (invalid JSON allowed)
  const offFile = path.join(wsDir, "off.json");
  const rOff = await executeWriteFile({ path: "off.json", content: "{not json" }, makeState());
  assert.equal(rOff.ok, true);
  assert.equal(await fs.readFile(offFile, "utf-8"), "{not json");

  // 2. Invalid state.preflightEdits rejected; args.preflightEdits ignored
  for (const badMode of [null, "", "JSON", "js", true, 123, {}]) {
    await assert.rejects(
      () => executeWriteFile({ path: "a.json", content: "{}" }, makeState({ preflightEdits: badMode })),
      (err) => { assertCleanPreflightError(err, "", [badMode === "JSON" ? "" : ""]); return true; }
    );
  }
  const rArgsIgnored = await executeWriteFile(
    { path: "args-bad.json", content: "{bad", preflightEdits: "json", windowsSyntaxCheck: fakeWinCfg },
    makeState({ preflightEdits: "off" })
  );
  assert.equal(rArgsIgnored.ok, true, "args.preflightEdits must be ignored");
  await assert.rejects(
    () => executeWriteFile({ path: "args-disable.json", content: "{bad", preflightEdits: "off" }, makeState({ preflightEdits: "json" })),
    (err) => { assertCleanPreflightError(err, "candidate #1", [wsDir]); return true; }
  );

  // 3. json mode: valid, single BOM, double BOM, invalid JSON, invalid UTF-8, >2 MiB, non-JSON untouched
  const jsonState = makeState({ preflightEdits: "json" });
  const bomValid = `\uFEFF{"ok":true}`;
  assert.equal((await executeWriteFile({ path: "bom.JSON", content: bomValid }, jsonState)).ok, true);
  assert.equal((await executeWriteFile({ path: "plain.txt", content: "{not json" }, jsonState)).ok, true);
  assert.equal((await executeWriteFile({ path: "unchecked.js", content: "const = (" }, jsonState)).ok, true);

  const chkBeforeBadJson = await listCheckpointsFiles(chkDir);
  for (const [label, badContent] of [
    ["double BOM", `\uFEFF\uFEFF{"ok":true}`],
    ["invalid JSON with secret", `{"leak":"${secretToken}"`],
    ["empty JSON", ""],
    ["oversized >2MiB", `"${"a".repeat(2 * 1024 * 1024 + 10)}"`],
  ]) {
    await assert.rejects(
      () => executeWriteFile({ path: "bad.json", content: badContent }, jsonState),
      (err) => {
        assertCleanPreflightError(err, "candidate #1", [secretToken, wsDir, fakeWinCfg.sha256, fakeWinCfg.helperPath]);
        return true;
      },
      `Expected reject for ${label}`
    );
  }
  assert.deepEqual(await listCheckpointsFiles(chkDir), chkBeforeBadJson, "Failed JSON preflight must create zero checkpoints");
  await assert.rejects(() => fs.stat(path.join(wsDir, "bad.json")));

  // Invalid UTF-8 rejected by runEditPreflight directly
  await assert.rejects(
    () =>
      runEditPreflight(
        [{ rawPath: "u.json", filePath: path.join(wsDir, "u.json"), candidateBuffer: Buffer.from([0xff, 0xfe, 0x7b, 0x7d]) }],
        { preflightEdits: "json", workspaces, ceilingWorkspaces: workspaces }
      ),
    (err) => { assertCleanPreflightError(err, "candidate #1", [wsDir]); return true; }
  );

  // Suspicious alias checks (trailing dot/space & raw vs canonical extension mismatch)
  for (const [rawPath, filePath] of [
    ["alias.json.", path.join(wsDir, "alias.json")],
    ["alias.json ", path.join(wsDir, "alias.json")],
    ["alias.json:stream", path.join(wsDir, "alias.json")],
    ["alias.txt", path.join(wsDir, "real.json")],
    ["alias.json", path.join(wsDir, "real.txt")],
    ["alias.js", path.join(wsDir, "real.mjs")],
  ]) {
    await assert.rejects(
      () => runEditPreflight([{ rawPath, filePath, candidateBuffer: Buffer.from("{}", "utf-8") }], { preflightEdits: "json-js", windowsSyntaxCheck: fakeWinCfg, workspaces, ceilingWorkspaces: workspaces }),
      (err) => { assertCleanPreflightError(err, "candidate #1", [wsDir]); return true; }
    );
  }

  // 4. json-js mode with stubbed checkWindowsSyntaxCandidate
  const jsCalls = [];
  let checkerImpl = async (_fp, buf) => {
    jsCalls.push(Buffer.from(buf));
    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false };
  };
  _setEditPreflightJsCheckerForTest(async (fp, buf, opts) => {
    return await checkerImpl(fp, buf, opts);
  });

  try {
    const jsState = makeState({ preflightEdits: "json-js", disableHostCommands: true });

    // 4a. Missing windowsSyntaxCheck in json-js rejects without fallback
    await assert.rejects(
      () => executeWriteFile({ path: "no-cfg.mjs", content: "export const a = 1;\n" }, makeState({ preflightEdits: "json-js", windowsSyntaxCheck: null })),
      (err) => { assertCleanPreflightError(err, "candidate #1", [wsDir]); return true; }
    );

    // 4b. disableHostCommands=true STILL allows static json-js preflight writes
    assert.equal((await executeWriteFile({ path: "ok.MJS", content: "export const ok = 1;\n" }, jsState)).ok, true);
    assert.equal(jsCalls.length, 1);

    // 4c. Candidate bytes (NOT old file on disk) are checked: old invalid -> new valid PASSES!
    const flipFile = path.join(wsDir, "flip.mjs");
    await fs.writeFile(flipFile, "const broken = (\n", "utf-8");
    const rFlipOk = await executeEditFile(
      { path: "flip.mjs", target: "const broken = (", replacement: "export const fixed = 1;" },
      jsState,
      { runShell: () => { throw new Error("verify must not run"); } }
    );
    assert.equal(rFlipOk.ok, true);
    assert.equal(jsCalls.at(-1).toString("utf-8"), "export const fixed = 1;\n");

    // 4d. Old valid -> new invalid FAILS with line number, zero secret/path/hash/config leak, zero checkpoint, lock released!
    let verifyCalls = 0;
    const chkBeforeBadEdit = await listCheckpointsFiles(chkDir);
    checkerImpl = async (_fp, buf) => {
      jsCalls.push(Buffer.from(buf));
      return {
        exitCode: 1,
        stdout: "",
        stderr: `[stdin]:7\nSyntaxError: ${secretToken}\n`,
        timedOut: false,
        cancelled: false,
        spawnError: null,
        maxBufferExceeded: false,
      };
    };
    await assert.rejects(
      () =>
        executeEditFile(
          { path: "flip.mjs", target: "export const fixed = 1;", replacement: `const bad = "${secretToken}"`, verify: "pwd" },
          makeState({ preflightEdits: "json-js" }),
          { runShell: () => { verifyCalls++; return { ok: true, text: "ok", meta: {} }; } }
        ),
      (err) => {
        assertCleanPreflightError(err, "candidate #1", [secretToken, wsDir, fakeWinCfg.sha256, fakeWinCfg.helperPath]);
        assert.ok(err.message.includes("line 7"), `Expected line 7 in: ${err.message}`);
        return true;
      }
    );
    assert.equal(verifyCalls, 0);
    assert.equal(await fs.readFile(flipFile, "utf-8"), "export const fixed = 1;\n");
    assert.deepEqual(await listCheckpointsFiles(chkDir), chkBeforeBadEdit);
    // Verify lock was released: subsequent valid edit succeeds immediately
    checkerImpl = async () => ({ exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false });
    assert.equal((await executeEditFile({ path: "flip.mjs", target: "fixed = 1", replacement: "fixed = 2" }, jsState, { runShell: () => {} })).ok, true);

    // 4e. Any non-clean or malformed checker result MUST reject (strict 7-field success check)
    for (const [label, fakeRes] of [
      ["missing fields {exitCode:0}", { exitCode: 0 }],
      ["exit 0 with non-string stderr 42", { exitCode: 0, stdout: "", stderr: 42, timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false }],
      ["exit 0 with non-string stdout 0", { exitCode: 0, stdout: 0, stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false }],
      ["exit 0 with non-bool timedOut", { exitCode: 0, stdout: "", stderr: "", timedOut: 0, cancelled: false, spawnError: null, maxBufferExceeded: false }],
      ["exit 0 with non-bool cancelled", { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: 0, spawnError: null, maxBufferExceeded: false }],
      ["exit 0 with non-bool maxBufferExceeded", { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: 0 }],
      ["exit 0 with undefined spawnError", { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: undefined, maxBufferExceeded: false }],
      ["exit 0 with stdout", { exitCode: 0, stdout: secretToken, stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false }],
      ["exit 0 with stderr", { exitCode: 0, stdout: "", stderr: secretToken, timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false }],
      ["maxBufferExceeded", { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: true }],
      ["spawnError", { exitCode: -1, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: new Error(secretToken), maxBufferExceeded: false }],
      ["timedOut", { exitCode: 3, stdout: "", stderr: "", timedOut: true, cancelled: false, spawnError: null, maxBufferExceeded: false }],
      ["cancelled", { exitCode: -1, stdout: "", stderr: "", timedOut: false, cancelled: true, spawnError: null, maxBufferExceeded: false }],
      ["unexpected exit 2", { exitCode: 2, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false }],
      ["exit 1 with missing flags", { exitCode: 1, stderr: "[stdin]:1\n" }],
    ]) {
      checkerImpl = async () => fakeRes;
      await assert.rejects(
        () => executeWriteFile({ path: "err.cjs", content: "module.exports = 1;\n" }, jsState),
        (err) => { assertCleanPreflightError(err, "candidate #1", [secretToken, wsDir, fakeWinCfg.sha256]); return true; },
        `Expected reject for ${label}`
      );
    }

    // 4f. >256 KiB JS rejected before calling checker
    const callsBeforeBig = jsCalls.length;
    checkerImpl = async (_fp, buf) => { jsCalls.push(buf); return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false }; };
    await assert.rejects(
      () => executeWriteFile({ path: "big.js", content: "a".repeat(262145) }, jsState),
      (err) => { assertCleanPreflightError(err, "candidate #1", [wsDir]); return true; }
    );
    assert.equal(jsCalls.length, callsBeforeBig);

    // 4g. Batch: same-batch package.json + .js conservatively rejected; package.json + .mjs allowed!
    await fs.writeFile(path.join(wsDir, "package.json"), JSON.stringify({ type: "commonjs" }), "utf-8");
    await fs.writeFile(path.join(wsDir, "mod.js"), "module.exports = 1;\n", "utf-8");
    await fs.writeFile(path.join(wsDir, "mod.mjs"), "export const m = 1;\n", "utf-8");
    const chkBeforePkgBatch = await listCheckpointsFiles(chkDir);
    await assert.rejects(
      () =>
        executeEditFilesBatch(
          {
            files: [
              { path: "package.json", target: '"commonjs"', replacement: '"module"' },
              { path: "mod.js", target: "module.exports = 1;", replacement: "export default 1;" },
            ],
          },
          jsState,
          { runShell: () => { verifyCalls++; } }
        ),
      (err) => {
        assertCleanPreflightError(err, "candidate #2", [wsDir]);
        assert.match(err.message, /split|package\.json/i);
        return true;
      }
    );
    assert.deepEqual(await listCheckpointsFiles(chkDir), chkBeforePkgBatch);
    assert.equal(await fs.readFile(path.join(wsDir, "package.json"), "utf-8"), JSON.stringify({ type: "commonjs" }));
    assert.equal(await fs.readFile(path.join(wsDir, "mod.js"), "utf-8"), "module.exports = 1;\n");

    const rPkgMjs = await executeEditFilesBatch(
      {
        files: [
          { path: "package.json", target: '"commonjs"', replacement: '"module"' },
          { path: "mod.mjs", target: "m = 1", replacement: "m = 2" },
        ],
      },
      jsState,
      { runShell: () => {} }
    );
    assert.equal(rPkgMjs.ok, true);

    // 4h. Mixed batch: candidate #1 valid, candidate #2 bad JS -> ZERO checkpoints, ZERO disk changes, ZERO verify
    await fs.writeFile(path.join(wsDir, "cfg.json"), '{"v":1}', "utf-8");
    await fs.writeFile(path.join(wsDir, "app.mjs"), "export const v = 1;\n", "utf-8");
    const chkBeforeMix = await listCheckpointsFiles(chkDir);
    checkerImpl = async () => ({ exitCode: 1, stdout: "", stderr: "[stdin]:1\nSyntaxError: bad\n", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false });
    await assert.rejects(
      () =>
        executeEditFilesBatch(
          {
            files: [
              { path: "cfg.json", target: "1", replacement: "2" },
              { path: "app.mjs", target: "1", replacement: "2" },
            ],
            verify: "pwd",
          },
          makeState({ preflightEdits: "json-js" }),
          { runShell: () => { verifyCalls++; } }
        ),
      (err) => { assertCleanPreflightError(err, "candidate #2", [wsDir]); return true; }
    );
    assert.equal(verifyCalls, 0);
    assert.deepEqual(await listCheckpointsFiles(chkDir), chkBeforeMix);
    assert.equal(await fs.readFile(path.join(wsDir, "cfg.json"), "utf-8"), '{"v":1}');
    assert.equal(await fs.readFile(path.join(wsDir, "app.mjs"), "utf-8"), "export const v = 1;\n");

    // 4i. Valid preflight + failing verify with rollback_on_fail still rolls back cleanly
    checkerImpl = async () => ({ exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false });
    const rRb = await executeEditFile(
      { path: "app.mjs", target: "v = 1", replacement: "v = 99", verify: "pwd", rollback_on_fail: true },
      makeState({ preflightEdits: "json-js" }),
      { runShell: () => ({ ok: false, text: "verify failed", meta: { exitCode: 1 } }) }
    );
    assert.equal(rRb.ok, false);
    assert.equal(rRb.meta?.rolledBack, true);
    assert.equal(await fs.readFile(path.join(wsDir, "app.mjs"), "utf-8"), "export const v = 1;\n");

    // 4j. Mid-batch serial execution + live policy flips (readonly / invalidated / preflightEdits change) & abort
    let seenConcurrent = 0;
    let maxConcurrent = 0;
    const seenTimeouts = [];
    checkerImpl = async (_fp, _buf, opts) => {
      seenConcurrent++;
      maxConcurrent = Math.max(maxConcurrent, seenConcurrent);
      seenTimeouts.push(opts.timeoutMs);
      await new Promise((r) => setTimeout(r, 15));
      seenConcurrent--;
      return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false };
    };
    const rSer = await executeEditFilesBatch(
      {
        files: [
          { path: "app.mjs", target: "v = 1", replacement: "v = 3" },
          { path: "mod.mjs", target: "m = 2", replacement: "m = 3" },
        ],
      },
      jsState,
      { runShell: () => {} }
    );
    assert.equal(rSer.ok, true);
    assert.equal(maxConcurrent, 1, "Batch preflight must run serially");
    assert.ok(seenTimeouts.every((t) => t > 0 && t <= 15000));

    for (const [label, mutateLive] of [
      ["readonly flip", (st) => { st.mode = "readonly"; }],
      ["policyInvalidated flip", (st) => { st.policyInvalidated = true; }],
      ["preflightEdits downgraded", (st) => { st.preflightEdits = "off"; }],
      ["preflightEdits cleared", (st) => { delete st.preflightEdits; }],
      ["windowsSyntaxCheck swapped", (st) => { st.windowsSyntaxCheck = { helperPath: "C:\\Other\\GmhSyntaxCheck.exe", sha256: "00".repeat(32) }; }],
    ]) {
      const liveSnapshot = {
        mode: "auto",
        workspaces,
        localWorkspaces: workspaces,
        policyInvalidated: false,
        preflightEdits: "json-js",
        windowsSyntaxCheck: fakeWinCfg,
      };
      let checksRun = 0;
      checkerImpl = async () => {
        checksRun++;
        mutateLive(liveSnapshot);
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false };
      };
      const chkBeforePol = await listCheckpointsFiles(chkDir);
      await assert.rejects(
        () =>
          executeEditFilesBatch(
            {
              files: [
                { path: "app.mjs", target: "v = 3", replacement: "v = 4" },
                { path: "mod.mjs", target: "m = 3", replacement: "m = 4" },
              ],
            },
            makeState({ preflightEdits: "json-js", getLiveState: () => ({ ...liveSnapshot }) }),
            { runShell: () => {} }
          ),
        (err) => { assertCleanPreflightError(err, "", [wsDir]); return true; },
        `Expected reject for ${label}`
      );
      assert.equal(checksRun, 1, `Expected mid-batch halt after first checker await for ${label}`);
      assert.deepEqual(await listCheckpointsFiles(chkDir), chkBeforePol);
      assert.equal(await fs.readFile(path.join(wsDir, "app.mjs"), "utf-8"), "export const v = 3;\n");
    }

    // 4k. state.preflightEdits vs live.preflightEdits mismatch must fail closed
    const chkBeforeMismatch = await listCheckpointsFiles(chkDir);
    await assert.rejects(
      () =>
        executeWriteFile(
          { path: "mismatch.json", content: "{bad" },
          makeState({
            preflightEdits: "json-js",
            getLiveState: () => ({
              mode: "auto",
              workspaces,
              localWorkspaces: workspaces,
              policyInvalidated: false,
              preflightEdits: "off",
            }),
          })
        ),
      (err) => { assertCleanPreflightError(err, "", [wsDir]); return true; }
    );
    assert.deepEqual(await listCheckpointsFiles(chkDir), chkBeforeMismatch);
    await assert.rejects(() => fs.stat(path.join(wsDir, "mismatch.json")));

    // 4l. Revocation in microtask between runEditPreflight's final check and checkpoint/budget calls
    for (const [label, mutateAtBoundary] of [
      ["post-preflight policyInvalidated", (st) => { st.policyInvalidated = true; }],
      ["post-preflight readonly", (st) => { st.mode = "readonly"; }],
      ["post-preflight mode downgrade", (st) => { st.preflightEdits = "off"; }],
      ["post-preflight abort", (_st, ac) => { ac.abort(); }],
    ]) {
      const ac = new AbortController();
      const liveSnapshot = {
        mode: "auto",
        workspaces,
        localWorkspaces: workspaces,
        policyInvalidated: false,
        preflightEdits: "json-js",
        windowsSyntaxCheck: fakeWinCfg,
      };
      let afterChecker = false;
      let postLiveCalls = 0;
      let scheduled = false;
      checkerImpl = async () => {
        afterChecker = true;
        return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false };
      };
      const chkBeforeBoundary = await listCheckpointsFiles(chkDir);
      const targetName = "boundary.mjs";
      const targetPath = path.join(wsDir, targetName);
      await fs.rm(targetPath, { force: true });
      await assert.rejects(
        () =>
          executeWriteFile(
            { path: targetName, content: "export const b = 1;\n" },
            makeState({
              preflightEdits: "json-js",
              signal: ac.signal,
              getLiveState: () => {
                if (afterChecker) {
                  postLiveCalls++;
                  if (postLiveCalls === 2 && !scheduled) {
                    scheduled = true;
                    queueMicrotask(() => mutateAtBoundary(liveSnapshot, ac));
                  }
                }
                return { ...liveSnapshot };
              },
            })
          ),
        (err) => { assertCleanPreflightError(err, "", [wsDir]); return true; },
        `Expected reject for ${label}`
      );
      assert.deepEqual(await listCheckpointsFiles(chkDir), chkBeforeBoundary, `Zero new checkpoints for ${label}`);
      await assert.rejects(() => fs.stat(targetPath), `Target must not be written for ${label}`);
    }

    const midAc = new AbortController();
    checkerImpl = async () => {
      midAc.abort();
      return { exitCode: 0, stdout: "", stderr: "", timedOut: false, cancelled: false, spawnError: null, maxBufferExceeded: false };
    };
    await assert.rejects(
      () => executeWriteFile({ path: "app.mjs", content: "export const v = 5;\n" }, makeState({ preflightEdits: "json-js", signal: midAc.signal })),
      (err) => { assertCleanPreflightError(err, "candidate #1", [wsDir]); return true; }
    );
    assert.equal(await fs.readFile(path.join(wsDir, "app.mjs"), "utf-8"), "export const v = 3;\n");
  } finally {
    _setEditPreflightJsCheckerForTest(null);
  }

  console.log("[PASS] edit-preflight (json/json-js/batch/aliases/policy/cancel/rollback/privacy)");
}

async function main() {
  const tmpDir = await createTempDir("run");
  try {
    await testAllTxPreflightPaths(tmpDir);
    console.log("\nALL EDIT PREFLIGHT TESTS PASSED!");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("\nEDIT PREFLIGHT TEST FAILED:", err);
  process.exit(1);
});
