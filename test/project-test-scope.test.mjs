// Offline unit tests for client/project-test.mjs, client/project-test-snapshot.mjs, and windows-syntax helper extraction.
// Uses handwritten synthetic files under project/_scratch/s7-scope-test-* and mocked spawn (never runs real user projects).
// Runs directly via: node test/project-test-scope.test.mjs

import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import path from "node:path";
import { Writable } from "node:stream";
import { _setProjectTestHooksForTest, createProjectTestServer } from "../client/project-test.mjs";
import { captureProjectSnapshot } from "../client/project-test-snapshot.mjs";
import { getEnabledRealWorkspaceEntries } from "../client/sandbox.mjs";
import { _setWindowsSyntaxHooksForTest, parseWindowsSyntaxCheck } from "../client/windows-syntax.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH = path.join(ROOT, "project", "_scratch");

function sha256(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

function assertCleanErr(err, expectedCode, forbidden = []) {
  assert.equal(err.code, expectedCode, `Expected code ${expectedCode}, got ${err.code} (${err.message})`);
  for (const s of forbidden) {
    if (!s) continue;
    assert.ok(!err.message.includes(s), `Error leaked '${s}': ${err.message}`);
  }
}

function makeFakeChild({ onStdinEnd, killImpl } = {}) {
  const child = new EventEmitter();
  const stdout = new EventEmitter();
  const stderr = new EventEmitter();
  const stdinChunks = [];
  let finished = false;
  const stdin = new Writable({
    write(chunk, _enc, cb) {
      stdinChunks.push(Buffer.from(chunk));
      cb();
    },
    final(cb) {
      finished = true;
      cb();
    },
  });
  if (onStdinEnd) {
    stdin.on("finish", () => {
      queueMicrotask(() => onStdinEnd(child, stdout, stderr, Buffer.concat(stdinChunks)));
    });
  }
  Object.defineProperty(child, "stdin", { value: stdin });
  Object.defineProperty(child, "stdout", { value: stdout });
  Object.defineProperty(child, "stderr", { value: stderr });
  child.kill = () => {
    if (killImpl) killImpl(child, stdout, stderr);
    else queueMicrotask(() => child.emit("close", -1));
  };
  child.getStdinBuffer = () => Buffer.concat(stdinChunks);
  child.isStdinFinished = () => finished;
  return child;
}

async function main() {
  await fs.mkdir(SCRATCH, { recursive: true });
  const tmp = await fs.mkdtemp(path.join(SCRATCH, "s7-scope-test-"));
  try {
    const ws = path.join(tmp, "ws");
    const wsDisabled = path.join(tmp, "ws-disabled");
    const outside = path.join(tmp, "outside");
    const helperDir = path.join(tmp, "trusted");
    const proj = path.join(ws, "repo");
    await fs.mkdir(path.join(proj, "tests"), { recursive: true });
    await fs.mkdir(path.join(proj, "src"), { recursive: true });
    await fs.mkdir(wsDisabled, { recursive: true });
    await fs.mkdir(outside, { recursive: true });
    await fs.mkdir(helperDir, { recursive: true });

    const helperPath = path.join(helperDir, "GmhProjectTest.exe");
    const helperBytes = Buffer.from("FAKE_PE_BINARY_FOR_OFFLINE_HASH_PIN_TEST");
    await fs.writeFile(helperPath, helperBytes);
    const helperSha = sha256(helperBytes);

    const syntaxHelperPath = path.join(helperDir, "GmhSyntaxCheck.exe");
    const secret = "SECRET_SOURCE_S7_SCOPE_424242";
    const entrySrc = "import { add } from '../src/math.mjs';\nexport const check = () => add(1, 2);\n";
    const mathSrc = `export const add = (a, b) => a + b; // ${secret}\n`;
    const unlistedSrc = `// UNLISTED_${secret}\n`;
    await fs.writeFile(path.join(proj, "tests/unit.test.mjs"), entrySrc, "utf-8");
    await fs.writeFile(path.join(proj, "src/math.mjs"), mathSrc, "utf-8");
    await fs.writeFile(path.join(proj, "src/unlisted.mjs"), unlistedSrc, "utf-8");
    await fs.writeFile(path.join(outside, "leak.mjs"), "export const x = 1;\n", "utf-8");
    const entrySha = sha256(Buffer.from(entrySrc, "utf-8"));

    const workspaces = [
      { path: ws, enabled: true, readOnly: false },
      { path: wsDisabled, enabled: false, readOnly: false },
    ];
    const localWorkspaces = [...workspaces];

    const makeLive = (overrides = {}) => ({
      workspaces,
      localWorkspaces,
      mode: "auto",
      disableHostCommands: false,
      policyInvalidated: false,
      automationStopped: false,
      ...overrides,
    });

    const baseCfg = {
      enabled: true,
      transport: "builtin_test",
      toolPrefix: "verify__",
      helperPath,
      sha256: helperSha,
      root: proj,
      entry: "tests/unit.test.mjs",
      entrySha256: entrySha,
      files: ["src/math.mjs"],
      allowTaskGrant: true,
    };

    // 1. Old windows-syntax helper validation remains strictly bound to GmhSyntaxCheck.exe
    _setWindowsSyntaxHooksForTest({ platform: "win32" });
    try {
      const okSyn = parseWindowsSyntaxCheck({ helperPath: syntaxHelperPath, sha256: helperSha });
      assert.equal(okSyn.helperPath, path.win32.resolve(syntaxHelperPath));
      assert.throws(
        () => parseWindowsSyntaxCheck({ helperPath, sha256: helperSha }),
        /GmhSyntaxCheck\.exe/
      );
    } finally {
      _setWindowsSyntaxHooksForTest(null);
    }

    // 2. Runtime gate checks (win32 x64 Node >= 24.14)
    for (const [label, hook] of [
      ["linux", { platform: "linux", arch: "x64", nodeVersion: "24.14.1", execPath: "C:\\node\\node.exe" }],
      ["arm64", { platform: "win32", arch: "arm64", nodeVersion: "24.14.1", execPath: "C:\\node\\node.exe" }],
      ["node 22.12", { platform: "win32", arch: "x64", nodeVersion: "22.12.0", execPath: "C:\\node\\node.exe" }],
      ["node 24.13.9", { platform: "win32", arch: "x64", nodeVersion: "24.13.9", execPath: "C:\\node\\node.exe" }],
    ]) {
      _setProjectTestHooksForTest(hook);
      assert.throws(() => createProjectTestServer("unit", baseCfg), (e) => {
        assertCleanErr(e, "EUNSUPPORTED", [helperPath, helperSha, proj]);
        return true;
      }, `Expected EUNSUPPORTED for ${label}`);
    }

    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: "C:\\Program Files\\nodejs\\node.exe",
    });

    // 3. Strict config validation, projectScope format, and originalName identity sensitivity
    const srvBase = createProjectTestServer("unit", baseCfg);
    assert.match(srvBase.originalName, /^run_[0-9a-f]{24}$/);
    assert.equal(srvBase.projectScope, "tests/unit.test.mjs\nsrc/math.mjs");
    assert.ok(!srvBase.projectScope.includes(proj));
    assert.ok(!srvBase.projectScope.includes(entrySha));

    const { allowTaskGrant: _omitGrant, ...cfgNoGrant } = baseCfg;
    const srvNoGrant = createProjectTestServer("unit", cfgNoGrant);
    assert.notEqual(srvNoGrant.originalName, srvBase.originalName, "allowTaskGrant omitted vs true must change originalName");
    assert.equal(srvNoGrant.originalName, createProjectTestServer("unit", { ...cfgNoGrant, allowTaskGrant: false }).originalName);
    assert.notEqual(srvBase.originalName, createProjectTestServer("unit2", baseCfg).originalName);
    assert.notEqual(srvBase.originalName, createProjectTestServer("unit", { ...baseCfg, enabled: false }).originalName);
    assert.notEqual(srvBase.originalName, createProjectTestServer("unit", { ...baseCfg, toolPrefix: "alt__" }).originalName);
    assert.notEqual(srvBase.originalName, createProjectTestServer("unit", { ...baseCfg, files: ["src/math.mjs", "src/unlisted.mjs"] }).originalName);

    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.1",
      execPath: "C:\\Program Files\\nodejs\\node.exe",
    });
    assert.notEqual(srvBase.originalName, createProjectTestServer("unit", baseCfg).originalName, "nodeVersion change must change originalName");

    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: "D:\\OtherNode\\node.exe",
    });
    assert.notEqual(srvBase.originalName, createProjectTestServer("unit", baseCfg).originalName, "execPath change must change originalName");

    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: process.execPath,
    });

    // Missing required keys, extra keys, symbol keys, invalid values
    for (const k of ["enabled", "transport", "toolPrefix", "helperPath", "sha256", "root", "entry", "entrySha256", "files"]) {
      const c = { ...baseCfg };
      delete c[k];
      assert.throws(() => createProjectTestServer("unit", c), (e) => {
        assertCleanErr(e, "EBADCONFIG", [helperPath, helperSha, proj]);
        return true;
      }, `Expected reject for missing ${k}`);
    }
    assert.throws(() => createProjectTestServer("unit", { ...baseCfg, extra: 1 }), (e) => {
      assertCleanErr(e, "EBADCONFIG");
      return true;
    });
    assert.throws(() => createProjectTestServer("unit", { ...baseCfg, [Symbol("x")]: 1 }), (e) => {
      assertCleanErr(e, "EBADCONFIG");
      return true;
    });
    for (const badPatch of [
      { enabled: "true" },
      { allowTaskGrant: "true" },
      { transport: "stdio" },
      { toolPrefix: "bad/prefix" },
      { helperPath: syntaxHelperPath },
      { sha256: "bad" },
      { entrySha256: "bad" },
      { root: "repo" },
      { root: "\\\\server\\share\\repo" },
      { root: `${proj}:ads` },
      { entry: "tests/a+b.test.mjs" },
      { entry: "tests/a b.test.mjs" },
      { entry: "tests/unit.test.js" },
      { entry: "tests/" + "a".repeat(115) + ".mjs" },
      { files: [".git/hooks/x.mjs"] },
      { files: ["node_modules/p/i.mjs"] },
      { files: [".ssh/id.mjs"] },
      { files: ["src/math.mjs", "src/MATH.mjs"] },
      { files: ["src/math.mjs", "src/math.mjs"] },
      { files: Array.from({ length: 17 }, (_, i) => `src/f${i}.mjs`) },
    ]) {
      assert.throws(() => createProjectTestServer("unit", { ...baseCfg, ...badPatch }), (e) => {
        assertCleanErr(e, "EBADCONFIG", [helperPath, helperSha, proj]);
        return true;
      }, `Expected reject for ${JSON.stringify(badPatch)}`);
    }

    // Disabled server validates cleanly but run() throws without spawning
    let spawnCount = 0;
    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: process.execPath,
      spawn: () => { spawnCount++; throw new Error("must not spawn"); },
    });
    const srvDisabled = createProjectTestServer("unit", { ...baseCfg, enabled: false });
    await assert.rejects(() => srvDisabled.run({ getLiveState: makeLive }), (e) => {
      assertCleanErr(e, "EBADCONFIG");
      return true;
    });
    assert.equal(spawnCount, 0);

    // 4. Snapshot production hardening: fresh roots bypass 2s sandbox cache, deleted live fields fail closed, Pass-2 hash check
    await getEnabledRealWorkspaceEntries(workspaces); // prime 2s cache
    const origRealpath = fs.realpath.bind(fs);
    let freshRealpathSeen = false;
    const fsFreshSpy = {
      opendir: fs.opendir.bind(fs),
      lstat: fs.lstat.bind(fs),
      open: fs.open.bind(fs),
      realpath: async (p) => {
        if (path.resolve(p) === path.resolve(ws)) freshRealpathSeen = true;
        return await origRealpath(p);
      },
    };
    const snapOk = await captureProjectSnapshot(
      { root: proj, entry: baseCfg.entry, entrySha256: entrySha, files: baseCfg.files },
      { getLiveState: makeLive, _fs: fsFreshSpy }
    );
    assert.equal(freshRealpathSeen, true, "Snapshot must resolve workspace root freshly without relying on 2s cache");
    assert.equal(snapOk.payloadBuf.toString("utf8"), JSON.stringify(snapOk.snapshot));
    assert.ok(!JSON.stringify(snapOk.summary).includes(secret));
    assert.ok(!JSON.stringify(snapOk.summary).includes(proj));

    // Missing/deleted live state fields & blocked modes fail closed
    for (const key of ["workspaces", "localWorkspaces", "mode", "disableHostCommands", "policyInvalidated", "automationStopped"]) {
      const badLive = makeLive();
      delete badLive[key];
      await assert.rejects(
        () => captureProjectSnapshot({ root: proj, entry: baseCfg.entry, entrySha256: entrySha, files: baseCfg.files }, { getLiveState: () => badLive }),
        (e) => { assertCleanErr(e, "EPOLICY", [proj, secret]); return true; },
        `Expected EPOLICY when live.${key} is missing`
      );
    }
    for (const badLive of [
      makeLive({ mode: "readonly" }),
      makeLive({ disableHostCommands: true }),
      makeLive({ policyInvalidated: true }),
      makeLive({ automationStopped: true }),
    ]) {
      await assert.rejects(
        () => captureProjectSnapshot({ root: proj, entry: baseCfg.entry, entrySha256: entrySha, files: baseCfg.files }, { getLiveState: () => badLive }),
        (e) => { assertCleanErr(e, "EPOLICY", [proj, secret]); return true; }
      );
    }

    // Disk case mismatch caught at snapshot read time (not allowed to resolve silently on Windows NTFS)
    await assert.rejects(
      () => captureProjectSnapshot({ root: proj, entry: baseCfg.entry, entrySha256: entrySha, files: ["src/MATH.mjs"] }, { getLiveState: makeLive }),
      (e) => { assertCleanErr(e, "EAMBIGUOUS", [proj, "MATH"]); return true; }
    );

    // Real NTFS junction, hardlink, wrong casing, and multi-file atomic swap
    const hardPath = path.join(proj, "src/hard.mjs");
    await fs.link(path.join(proj, "src/math.mjs"), hardPath);
    try {
      await assert.rejects(
        () => captureProjectSnapshot({ root: proj, entry: baseCfg.entry, entrySha256: entrySha, files: ["src/hard.mjs"] }, { getLiveState: makeLive }),
        (e) => { assertCleanErr(e, "EPERM", [proj]); return true; }
      );
    } finally {
      await fs.unlink(hardPath);
    }

    const juncPath = path.join(proj, "junc");
    let juncOk = true;
    try {
      await fs.symlink(outside, juncPath, process.platform === "win32" ? "junction" : "dir");
    } catch {
      juncOk = false;
    }
    if (juncOk) {
      try {
        await assert.rejects(
          () => captureProjectSnapshot({ root: proj, entry: baseCfg.entry, entrySha256: entrySha, files: ["junc/leak.mjs"] }, { getLiveState: makeLive }),
          (e) => { assertCleanErr(e, "ELOOP", [outside, proj]); return true; }
        );
      } finally {
        await fs.rm(juncPath, { force: true, recursive: false }).catch(() => {});
      }
    }

    // 5. Execution via mock spawn: passed, failed, argv/cwd/env/stdin checks, helper isolation, protocol matrix
    let capturedCall = null;
    const setMockResult = ({ exitCode, stdoutData = "", stderrData = "", skipStdinCheck = false, delayMs = 0 }) => {
      _setProjectTestHooksForTest({
        platform: "win32",
        arch: "x64",
        nodeVersion: "24.14.0",
        execPath: process.execPath,
        spawn: (bin, args, opts) => {
          capturedCall = { bin, args, opts };
          const child = makeFakeChild({
            onStdinEnd: (c, out, err, stdinBuf) => {
              capturedCall.stdinBuf = stdinBuf;
              const emit = () => {
                if (stdoutData) out.emit("data", Buffer.from(stdoutData));
                if (stderrData) err.emit("data", Buffer.from(stderrData));
                c.emit("close", exitCode);
              };
              if (delayMs > 0) setTimeout(emit, delayMs);
              else emit();
            },
          });
          if (skipStdinCheck) {
            queueMicrotask(() => child.emit("close", exitCode));
          }
          return child;
        },
      });
    };

    // 5a. Passed
    setMockResult({ exitCode: 0, stderrData: "RESULT 3 0\n" });
    const srvRun = createProjectTestServer("unit", baseCfg);
    const rPass = await srvRun.run({ getLiveState: makeLive });
    assert.deepEqual(rPass, { status: "passed", passed: 3, failed: 0 });
    assert.equal(capturedCall.bin, path.win32.resolve(helperPath));
    assert.equal(capturedCall.args.length, 2);
    assert.equal(capturedCall.args[0], path.win32.resolve(process.execPath));
    const tMs = Number(capturedCall.args[1]);
    assert.ok(Number.isInteger(tMs) && tMs >= 100 && tMs <= 10_000);
    assert.equal(capturedCall.opts.shell, false);
    assert.equal(capturedCall.opts.windowsHide, true);
    assert.equal(capturedCall.opts.detached, false);
    assert.deepEqual(Object.keys(capturedCall.opts.env), process.env.SystemRoot ? ["SystemRoot"] : []);
    if (process.env.SystemRoot) {
      assert.equal(capturedCall.opts.cwd.toLowerCase(), path.win32.join(path.win32.resolve(process.env.SystemRoot), "System32").toLowerCase());
    }
    assert.deepEqual(JSON.parse(capturedCall.stdinBuf.toString("utf8")), snapOk.snapshot);

    // 5b. Assertion failure (bypass mode also allowed by scope contract)
    setMockResult({ exitCode: 1, stderrData: "RESULT 1 2\n" });
    const rFail = await srvRun.run({ getLiveState: () => makeLive({ mode: "bypass" }) });
    assert.deepEqual(rFail, { status: "failed", passed: 1, failed: 2 });

    // 5c. Protocol rejection matrix
    for (const [label, spec, expectedCode] of [
      ["exit 0 with failed>0", { exitCode: 0, stderrData: "RESULT 1 1\n" }, "EPROTOCOL"],
      ["exit 1 with failed=0", { exitCode: 1, stderrData: "RESULT 2 0\n" }, "EPROTOCOL"],
      ["total 0", { exitCode: 0, stderrData: "RESULT 0 0\n" }, "EPROTOCOL"],
      ["total > 10000", { exitCode: 0, stderrData: "RESULT 10001 0\n" }, "EPROTOCOL"],
      ["CRLF forbidden", { exitCode: 0, stderrData: "RESULT 1 0\r\n" }, "EPROTOCOL"],
      ["leading zero", { exitCode: 0, stderrData: "RESULT 01 0\n" }, "EPROTOCOL"],
      ["extra trailing text", { exitCode: 0, stderrData: "RESULT 1 0\nextra\n" }, "EPROTOCOL"],
      ["non-empty stdout", { exitCode: 0, stdoutData: secret, stderrData: "RESULT 1 0\n" }, "EPROTOCOL"],
      ["stderr overflow", { exitCode: 0, stderrData: "A".repeat(300) }, "EPROTOCOL"],
      ["exit 2 infra error even with RESULT", { exitCode: 2, stderrData: "RESULT 1 0\n" }, "EINFRA"],
      ["exit 3 timeout even with RESULT", { exitCode: 3, stderrData: "RESULT 1 0\n" }, "ETIMEOUT"],
      ["exit 0 before stdin finish", { exitCode: 0, stderrData: "RESULT 1 0\n", skipStdinCheck: true }, "EINFRA"],
    ]) {
      setMockResult(spec);
      await assert.rejects(
        () => srvRun.run({ getLiveState: makeLive }),
        (e) => { assertCleanErr(e, expectedCode, [secret, helperPath, helperSha, proj]); return true; },
        `Expected ${expectedCode} for ${label}`
      );
    }

    // 5d. Helper inside disabled workspace, SHA-256 mismatch, hardlinked helper (nlink>1),
    // and helper replaced during snapshot capture must ALL reject with 0 spawns
    const helperInDisabled = path.join(wsDisabled, "GmhProjectTest.exe");
    await fs.writeFile(helperInDisabled, helperBytes);
    let badSpawn = 0;
    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: process.execPath,
      spawn: () => { badSpawn++; throw new Error("must not spawn"); },
    });
    const srvInDisabled = createProjectTestServer("unit", { ...baseCfg, helperPath: helperInDisabled });
    await assert.rejects(() => srvInDisabled.run({ getLiveState: makeLive }), (e) => {
      assertCleanErr(e, "EHELPER", [helperInDisabled, helperSha]);
      return true;
    });
    const srvBadSha = createProjectTestServer("unit", { ...baseCfg, sha256: "0".repeat(64) });
    await assert.rejects(() => srvBadSha.run({ getLiveState: makeLive }), (e) => {
      assertCleanErr(e, "EHELPER", [helperPath, helperSha]);
      return true;
    });

    const helperHardlink = path.join(helperDir, "GmhProjectTest.hardlink.bak");
    await fs.link(helperPath, helperHardlink);
    try {
      await assert.rejects(() => srvRun.run({ getLiveState: makeLive }), (e) => {
        assertCleanErr(e, "EHELPER", [helperPath, helperSha]);
        return true;
      });
    } finally {
      await fs.unlink(helperHardlink);
    }

    const origFsOpen = fs.open.bind(fs);
    let swappedDuringSnap = false;
    const helperSwapTmp = path.join(helperDir, "GmhProjectTest.swap.tmp");
    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: process.execPath,
      spawn: () => { badSpawn++; throw new Error("must not spawn"); },
      fs: {
        opendir: fs.opendir.bind(fs),
        lstat: fs.lstat.bind(fs),
        realpath: fs.realpath.bind(fs),
        open: async (p, flags) => {
          if (!swappedDuringSnap && path.resolve(p) === path.resolve(path.join(proj, "src/math.mjs"))) {
            swappedDuringSnap = true;
            await fs.writeFile(helperSwapTmp, Buffer.from("TAMPERED_HELPER_BINARY_BYTES"));
            await fs.rename(helperSwapTmp, helperPath);
          }
          return await origFsOpen(p, flags);
        },
      },
    });
    try {
      await assert.rejects(() => srvRun.run({ getLiveState: makeLive }), (e) => {
        assertCleanErr(e, "EHELPER", [helperPath, helperSha]);
        return true;
      });
      assert.equal(swappedDuringSnap, true, "Helper swap hook must have fired during snapshot read");
    } finally {
      await fs.rm(helperSwapTmp, { force: true }).catch(() => {});
      await fs.writeFile(helperPath, helperBytes);
    }
    assert.equal(badSpawn, 0);

    // 5e. Single active run per process (EBUSY), signal abort, stop() idempotence, and post-exit live-policy check
    let releaseSlow = null;
    let killed = 0;
    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: process.execPath,
      spawn: () =>
        makeFakeChild({
          onStdinEnd: (c, _o, err) => {
            releaseSlow = () => {
              err.emit("data", Buffer.from("RESULT 1 0\n"));
              c.emit("close", 0);
            };
          },
          killImpl: (c) => {
            killed++;
            queueMicrotask(() => c.emit("close", -1));
          },
        }),
    });
    const srvOther = createProjectTestServer("other", baseCfg);
    const slowP = srvRun.run({ getLiveState: makeLive });
    // Wait until spawn fired
    await new Promise((r) => setTimeout(r, 20));
    await assert.rejects(() => srvOther.run({ getLiveState: makeLive }), (e) => {
      assertCleanErr(e, "EBUSY");
      return true;
    });
    releaseSlow();
    assert.deepEqual(await slowP, { status: "passed", passed: 1, failed: 0 });

    // Cancel via signal
    const ac = new AbortController();
    const cancelP = srvRun.run({ signal: ac.signal, getLiveState: makeLive });
    await new Promise((r) => setTimeout(r, 20));
    ac.abort();
    await assert.rejects(() => cancelP, (e) => {
      assertCleanErr(e, "ECANCELLED");
      return true;
    });
    assert.ok(killed >= 1);

    // Policy flip during helper run rejects before returning result
    const liveFlip = makeLive();
    setMockResult({ exitCode: 0, stderrData: "RESULT 2 0\n" });
    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: process.execPath,
      spawn: () =>
        makeFakeChild({
          onStdinEnd: (c, _o, err) => {
            liveFlip.policyInvalidated = true;
            err.emit("data", Buffer.from("RESULT 2 0\n"));
            c.emit("close", 0);
          },
        }),
    });
    await assert.rejects(() => srvRun.run({ getLiveState: () => ({ ...liveFlip }) }), (e) => {
      assertCleanErr(e, "EPOLICY");
      return true;
    });

    // stop() cancels active run, is idempotent, and blocks subsequent run()
    let stopKills = 0;
    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.0",
      execPath: process.execPath,
      spawn: () =>
        makeFakeChild({
          onStdinEnd: () => {},
          killImpl: (c) => {
            stopKills++;
            queueMicrotask(() => c.emit("close", -1));
          },
        }),
    });
    const srvStop = createProjectTestServer("stoppable", baseCfg);
    const stopRunP = srvStop.run({ getLiveState: makeLive });
    await new Promise((r) => setTimeout(r, 20));
    await Promise.all([srvStop.stop(), srvStop.stop()]);
    await assert.rejects(() => stopRunP, (e) => {
      assertCleanErr(e, "ESTOPPED");
      return true;
    });
    assert.ok(stopKills >= 1);
    await assert.rejects(() => srvStop.run({ getLiveState: makeLive }), (e) => {
      assertCleanErr(e, "ESTOPPED");
      return true;
    });

    console.log(`[PASS] project-test-scope (junctionTests=${juncOk})`);
  } finally {
    _setProjectTestHooksForTest(null);
    _setWindowsSyntaxHooksForTest(null);
    await fs.rm(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error("PROJECT TEST SCOPE FAILED:", err);
  process.exit(1);
});
