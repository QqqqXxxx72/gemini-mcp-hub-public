// Offline unit tests for client/windows-syntax.mjs (role: client).
// Uses real temp files under project/_scratch/s4-client/ for SHA-256, lstat, identity,
// workspace boundary, and package.json checks, with an injected mock spawn hook so no
// compiler, network, port, or host project execution is required.
// Runs directly via: node test/windows-syntax-client.test.mjs

import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import path from "node:path";
import { PassThrough } from "node:stream";
import { parseNodeCheckError } from "../client/diagnostics.mjs";
import {
  _setWindowsSyntaxHooksForTest,
  checkWindowsSyntax,
  checkWindowsSyntaxCandidate,
  parseWindowsSyntaxCheck,
} from "../client/windows-syntax.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s4-client");

async function createTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, `${prefix}-`));
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeFakeChild(behaviorFn) {
  const child = new EventEmitter();
  child.pid = 42424;
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.killed = false;
  const stdinChunks = [];
  let stdinFinished = false;
  const finishListeners = [];
  child.stdin.on("data", (c) => stdinChunks.push(Buffer.from(c)));
  child.stdin.on("finish", () => {
    stdinFinished = true;
    while (finishListeners.length > 0) finishListeners.shift()();
  });
  child.kill = () => {
    child.killed = true;
    queueMicrotask(() => {
      child.stdout.end();
      child.stderr.end();
      child.emit("close", null);
    });
    return true;
  };
  const ctx = {
    child,
    stdinChunks,
    getStdinBuffer: () => Buffer.concat(stdinChunks),
    waitStdin: (fn) => {
      if (stdinFinished) fn();
      else finishListeners.push(fn);
    },
    emitClose: (code) => {
      child.stdout.end();
      child.stderr.end();
      child.emit("close", code);
    },
  };
  queueMicrotask(() => behaviorFn(ctx));
  return child;
}

// =========================================================================
// 1. parseWindowsSyntaxCheck strict validation
// =========================================================================
function testParseConfig() {
  assert.equal(parseWindowsSyntaxCheck(undefined), null);

  const validHash = "A".repeat(64);
  const validPath = "C:\\Tools\\GmhSyntaxCheck.exe";
  const parsed = parseWindowsSyntaxCheck({ helperPath: validPath, sha256: validHash });
  assert.equal(Object.isFrozen(parsed), true);
  assert.equal(parsed.helperPath, validPath);
  assert.equal(parsed.sha256, validHash.toLowerCase());

  const badCases = [
    null,
    true,
    "C:\\Tools\\GmhSyntaxCheck.exe",
    [],
    { helperPath: validPath },
    { sha256: validHash },
    { helperPath: validPath, sha256: validHash, extra: true },
    Object.assign(Object.create({ helperPath: validPath }), { sha256: validHash }),
    { helperPath: ` ${validPath}`, sha256: validHash },
    { helperPath: "relative\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "C:relative\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "\\\\server\\share\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "//server/share/GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "\\\\.\\C:\\Tools\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "\\\\?\\C:\\Tools\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "C:\\Tools\\GmhSyntaxCheck.exe:ads", sha256: validHash },
    { helperPath: "C:\\Tools\\..\\Tools\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "C:\\Tools\\.\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "C:\\Tools.\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "C:\\CON\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: "C:\\Tools\\node.exe", sha256: validHash },
    { helperPath: "C:\\Tools\\gmhsyntaxcheck.exe", sha256: validHash },
    { helperPath: "C:\\Tools\u0000\\GmhSyntaxCheck.exe", sha256: validHash },
    { helperPath: validPath, sha256: "a".repeat(63) },
    { helperPath: validPath, sha256: "a".repeat(65) },
    { helperPath: validPath, sha256: `sha256:${"a".repeat(64)}` },
    { helperPath: validPath, sha256: "z".repeat(64) },
    { helperPath: validPath, sha256: ` ${"a".repeat(64)}` },
  ];
  for (const bad of badCases) {
    assert.throws(() => parseWindowsSyntaxCheck(bad), `Expected reject for ${JSON.stringify(bad)}`);
  }

  // Non-Windows platform must explicitly reject enabling windowsSyntaxCheck
  _setWindowsSyntaxHooksForTest({ platform: "linux" });
  try {
    assert.equal(parseWindowsSyntaxCheck(undefined), null);
    assert.throws(
      () => parseWindowsSyntaxCheck({ helperPath: validPath, sha256: validHash }),
      /Windows/i
    );
  } finally {
    _setWindowsSyntaxHooksForTest(null);
  }

  console.log("[PASS] 1. parseWindowsSyntaxCheck strict validation & non-Windows rejection");
}

// =========================================================================
// 2. Helper integrity, workspace isolation, module resolution & protocol
// =========================================================================
async function testCheckWindowsSyntax(tmpDir) {
  const helperDir = path.join(tmpDir, "trusted-bin");
  const wsDir = path.join(tmpDir, "ws");
  const wsLinkDir = path.join(tmpDir, "ws-with-link");
  const pkgBadDir = path.join(wsDir, "bad-pkg");
  const pkgUntypedDir = path.join(wsDir, "untyped-pkg");
  const pkgEsmDir = path.join(wsDir, "esm-pkg");
  const pkgCjsDir = path.join(wsDir, "cjs-pkg");
  const outsideDir = path.join(tmpDir, "outside");
  await fs.mkdir(helperDir, { recursive: true });
  await fs.mkdir(pkgBadDir, { recursive: true });
  await fs.mkdir(pkgUntypedDir, { recursive: true });
  await fs.mkdir(pkgEsmDir, { recursive: true });
  await fs.mkdir(pkgCjsDir, { recursive: true });
  await fs.mkdir(wsLinkDir, { recursive: true });
  await fs.mkdir(outsideDir, { recursive: true });

  const helperPath = path.join(helperDir, "GmhSyntaxCheck.exe");
  const helperBytes = Buffer.from("SYNTHETIC_HELPER_BINARY_V1", "utf-8");
  const helperHash = sha256Hex(helperBytes);
  await fs.writeFile(helperPath, helperBytes);

  const inWsHelper = path.join(wsDir, "GmhSyntaxCheck.exe");
  await fs.writeFile(inWsHelper, helperBytes);

  const mjsFile = path.join(wsDir, "a.mjs");
  const cjsFile = path.join(wsDir, "b.cjs");
  const tsFile = path.join(wsDir, "c.ts");
  const envFile = path.join(wsDir, ".env");
  const esmJsFile = path.join(pkgEsmDir, "mod.js");
  const cjsJsFile = path.join(pkgCjsDir, "lib.js");
  const badPkgJsFile = path.join(pkgBadDir, "x.js");
  const untypedJsFile = path.join(pkgUntypedDir, "y.js");
  const outsideMjs = path.join(outsideDir, "ext.mjs");
  const hugeMjs = path.join(wsDir, "huge.mjs");
  const chineseMjs = path.join(wsDir, "cn.mjs");

  await fs.writeFile(mjsFile, "export const x = 1;\n", "utf-8");
  await fs.writeFile(cjsFile, "module.exports = 1;\n", "utf-8");
  await fs.writeFile(tsFile, "export const x: number = 1;\n", "utf-8");
  await fs.writeFile(envFile, "SECRET=1\n", "utf-8");
  await fs.writeFile(path.join(pkgEsmDir, "package.json"), JSON.stringify({ type: "module" }), "utf-8");
  await fs.writeFile(esmJsFile, "export const m = 2;\n", "utf-8");
  await fs.writeFile(path.join(pkgCjsDir, "package.json"), JSON.stringify({ type: "commonjs" }), "utf-8");
  await fs.writeFile(cjsJsFile, "module.exports = 2;\n", "utf-8");
  await fs.writeFile(path.join(pkgBadDir, "package.json"), "{ invalid json", "utf-8");
  await fs.writeFile(badPkgJsFile, "const z = 1;\n", "utf-8");
  await fs.writeFile(path.join(pkgUntypedDir, "package.json"), JSON.stringify({ name: "untyped" }), "utf-8");
  await fs.writeFile(untypedJsFile, "const w = 1;\n", "utf-8");
  await fs.writeFile(outsideMjs, "export const out = 1;\n", "utf-8");
  await fs.writeFile(hugeMjs, "a".repeat(262145), "utf-8");
  const cnBytes = Buffer.from("// 中文注释\nconst 坏 = (\n", "utf-8");
  await fs.writeFile(chineseMjs, cnBytes);

  // Best-effort symlink/junction for helper parent symlink check
  const symHelperDir = path.join(tmpDir, "sym-bin");
  let symDirCreated = false;
  if (process.platform === "win32") {
    await fs.symlink(helperDir, symHelperDir, "junction").then(() => { symDirCreated = true; }).catch(() => {});
  } else {
    await fs.symlink(helperDir, symHelperDir, "dir").then(() => { symDirCreated = true; }).catch(() => {});
  }

  const workspaces = [{ path: wsDir, enabled: true, readOnly: false }];
  const config = parseWindowsSyntaxCheck({ helperPath, sha256: helperHash });

  let spawnCalls = 0;
  let lastSpawn = null;
  let nextBehavior = ({ waitStdin, emitClose }) => waitStdin(() => emitClose(0));

  _setWindowsSyntaxHooksForTest({
    killTree: (child) => child.kill(),
    spawn: (bin, argv, spawnOpts) => {
      spawnCalls++;
      const call = { bin, argv, spawnOpts, stdin: null };
      lastSpawn = call;
      return makeFakeChild((ctx) => {
        ctx.waitStdin(() => {
          call.stdin = ctx.getStdinBuffer();
        });
        nextBehavior({ ...ctx, call });
      });
    },
  });

  try {
    // 2a. Valid ESM, CJS, package.json-typed .js (exact raw bytes, minimal env, shell:false, exact argv)
    process.env.NODE_OPTIONS = "--require=evil.js";
    process.env.GMH_SYNTH_USER_SECRET = "MUST_NOT_LEAK";
    try {
      const rMjs = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
      assert.equal(rMjs.exitCode, 0);
      assert.equal(rMjs.spawnError, null);
      assert.equal(rMjs.stderr, "");
      assert.equal(rMjs.stdout, "");
      assert.equal(lastSpawn.bin, helperPath);
      assert.equal(lastSpawn.spawnOpts.shell, false);
      assert.equal(lastSpawn.argv.length, 3);
      assert.equal(lastSpawn.argv[0], process.execPath);
      assert.equal(lastSpawn.argv[1], "module");
      assert.match(lastSpawn.argv[2], /^\d+$/);
      assert.equal("NODE_OPTIONS" in lastSpawn.spawnOpts.env, false);
      assert.equal("GMH_SYNTH_USER_SECRET" in lastSpawn.spawnOpts.env, false);
      assert.equal("PATH" in lastSpawn.spawnOpts.env, false);
      assert.deepEqual(lastSpawn.stdin, Buffer.from("export const x = 1;\n", "utf-8"));

      await checkWindowsSyntax(cjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
      assert.equal(lastSpawn.argv[1], "commonjs");

      await checkWindowsSyntax(esmJsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
      assert.equal(lastSpawn.argv[1], "module");

      await checkWindowsSyntax(cjsJsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
      assert.equal(lastSpawn.argv[1], "commonjs");
    } finally {
      delete process.env.NODE_OPTIONS;
      delete process.env.GMH_SYNTH_USER_SECRET;
    }

    // 2b. Syntax error protocol (exit 1 + SYNTAX <line>\n) synthesizes parseNodeCheckError-compatible stderr
    //     and passes raw UTF-8 Chinese source bytes without leaking source text
    nextBehavior = ({ child, waitStdin, emitClose }) => {
      waitStdin(() => {
        child.stderr.write("SYNTAX 2\n");
        emitClose(1);
      });
    };
    const rSyn = await checkWindowsSyntax(chineseMjs, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rSyn.exitCode, 1);
    assert.equal(rSyn.spawnError, null);
    assert.deepEqual(lastSpawn.stdin, cnBytes);
    assert.ok(!rSyn.stderr.includes("中文注释") && !rSyn.stderr.includes("坏"));
    const parsedErr = parseNodeCheckError(rSyn.stderr, chineseMjs, wsDir);
    assert.ok(parsedErr, `parseNodeCheckError failed on: ${rSyn.stderr}`);
    assert.equal(parsedErr.line, 2);
    assert.equal(parsedErr.code, "SyntaxError");

    // 2c. Protocol violations MUST fail closed (zero raw stderr/source leakage)
    for (const [label, fn] of [
      ["exit 0 with non-empty stderr", ({ child, emitClose }) => { child.stderr.write("WARN\n"); emitClose(0); }],
      ["exit 0 with stdout bytes", ({ child, emitClose }) => { child.stdout.write("leak"); emitClose(0); }],
      ["exit 1 with raw source error", ({ child, emitClose }) => { child.stderr.write("const secret = 1\nSyntaxError: bad\n"); emitClose(1); }],
      ["exit 1 with line 0", ({ child, emitClose }) => { child.stderr.write("SYNTAX 0\n"); emitClose(1); }],
      ["exit 1 missing trailing newline", ({ child, emitClose }) => { child.stderr.write("SYNTAX 2"); emitClose(1); }],
      ["exit 2 ERROR", ({ child, emitClose }) => { child.stderr.write("ERROR\n"); emitClose(2); }],
      ["exit 2 arbitrary stderr", ({ child, emitClose }) => { child.stderr.write("SECRET_LEAK\n"); emitClose(2); }],
      ["exit 1 oversized stderr", ({ child, emitClose }) => { child.stderr.write("X".repeat(1024)); emitClose(1); }],
    ]) {
      nextBehavior = fn;
      const rBad = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
      assert.ok(rBad.spawnError instanceof Error, `Expected spawnError for ${label}`);
      assert.ok(!rBad.spawnError.message.includes("SECRET_LEAK"), `Must not leak raw stderr for ${label}`);
      assert.ok(!rBad.stderr.includes("SECRET_LEAK"), `Must not leak raw stderr for ${label}`);
    }

    // 2d. Helper timeout protocol (exit 3 + TIMEOUT\n)
    nextBehavior = ({ child, emitClose }) => {
      child.stderr.write("TIMEOUT\n");
      emitClose(3);
    };
    const rToProto = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rToProto.timedOut, true);
    assert.equal(rToProto.spawnError, null);

    // 2d2. Exact 256-byte stderr followed by 1 more byte triggers maxBufferExceeded
    nextBehavior = ({ child, emitClose }) => {
      child.stderr.write("X".repeat(256));
      child.stderr.write("Y");
      emitClose(1);
    };
    const rSplitOver = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rSplitOver.maxBufferExceeded, true);
    assert.ok(rSplitOver.spawnError instanceof Error);

    // 2e. Pre-spawn security & source failures MUST NOT call spawn()
    const callsBeforeBad = spawnCalls;
    for (const [label, fp, opts] of [
      ["SHA-256 mismatch", mjsFile, { config: { helperPath, sha256: "0".repeat(64) }, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["helper inside workspace", mjsFile, { config: { helperPath: inWsHelper, sha256: helperHash }, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["helper inside ceiling", mjsFile, { config: { helperPath: inWsHelper, sha256: helperHash }, workspaces: [], ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ...(symDirCreated ? [["helper under symlink dir", mjsFile, { config: { helperPath: path.join(symHelperDir, "GmhSyntaxCheck.exe"), sha256: helperHash }, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }]] : []),
      ["source outside workspace", outsideMjs, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["unsupported ext .ts", tsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["sensitive file .env", envFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["invalid package.json", badPkgJsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["untyped package.json", untypedJsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["source > 256 KiB", hugeMjs, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["invalid config", mjsFile, { config: { helperPath: "bad", sha256: "bad" }, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
    ]) {
      const res = await checkWindowsSyntax(fp, opts);
      assert.ok(res.spawnError instanceof Error, `Expected spawnError for ${label}, got: ${JSON.stringify(res)}`);
    }
    assert.equal(spawnCalls, callsBeforeBad, "Invalid helper/source checks must never invoke spawn()");

    // 2f. Early stdin EPIPE + exit 2 does not crash and returns spawnError
    nextBehavior = ({ child, emitClose }) => {
      child.stdin.destroy(Object.assign(new Error("write EPIPE"), { code: "EPIPE" }));
      child.stderr.write("ERROR\n");
      emitClose(2);
    };
    const rEpipe = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.ok(rEpipe.spawnError instanceof Error);

    // 2g. Parent abort & timeout kill hanging helper; pre-aborted skips spawn
    const preAc = new AbortController();
    preAc.abort();
    const callsBeforePreAbort = spawnCalls;
    const rPreAbort = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000, signal: preAc.signal });
    assert.equal(rPreAbort.cancelled, true);
    assert.equal(rPreAbort.spawnError, null);
    assert.equal(spawnCalls, callsBeforePreAbort);

    nextBehavior = () => {}; // hang until killed
    const ac = new AbortController();
    const abortP = checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000, signal: ac.signal });
    setTimeout(() => ac.abort(), 30);
    const rAbort = await abortP;
    assert.equal(rAbort.cancelled, true);
    assert.equal(rAbort.spawnError, null);

    nextBehavior = () => {}; // hang until deadline
    const rTimeout = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 120 });
    assert.equal(rTimeout.timedOut, true);
    assert.equal(rTimeout.spawnError, null);

    // 2h. Queue shares deadline across concurrent calls
    nextBehavior = ({ child, emitClose }) => {
      const t = setTimeout(() => {
        if (!child.killed) emitClose(0);
      }, 250);
      t.unref?.();
    };
    const burst = await Promise.all(
      Array.from({ length: 6 }, () => checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 150 }))
    );
    assert.ok(burst.every((r) => r.timedOut === true), `Expected queued/slow calls to hit shared deadline: ${JSON.stringify(burst)}`);

    // 2i. Insufficient timeoutMs (< 100) times out without spawning
    const callsBeforeShort = spawnCalls;
    const rShort = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 50 });
    assert.equal(rShort.timedOut, true);
    assert.equal(spawnCalls, callsBeforeShort);
    // 2j. Regression: stdin error, stdin.end throw, missing finish before close(0), stdout/stderr error must fail closed
    const secretErr = "RAW_STDIO_SECRET_99";
    for (const [label, fn] of [
      ["stdin error before close(0)", ({ child, emitClose }) => {
        child.stdin.emit("error", new Error(secretErr));
        emitClose(0);
      }],
      ["stdin.end throws before close(0)", ({ child, emitClose }) => {
        emitClose(0);
      }],
      ["close(0) without stdin finish", ({ emitClose }) => {
        emitClose(0);
      }],
      ["stdout stream error", ({ child, waitStdin, emitClose }) => {
        waitStdin(() => {
          child.stdout.emit("error", new Error(secretErr));
          emitClose(0);
        });
      }],
      ["stderr stream error", ({ child, waitStdin, emitClose }) => {
        waitStdin(() => {
          child.stderr.emit("error", new Error(secretErr));
          emitClose(0);
        });
      }],
      ["close(1) SYNTAX after stdin error", ({ child, emitClose }) => {
        child.stdin.emit("error", new Error(secretErr));
        child.stderr.write("SYNTAX 2\n");
        emitClose(1);
      }],
    ]) {
      if (label === "stdin.end throws before close(0)") {
        _setWindowsSyntaxHooksForTest({
          spawn: () => {
            spawnCalls++;
            const c = makeFakeChild(({ emitClose }) => emitClose(0));
            c.stdin.end = () => { throw new Error(secretErr); };
            return c;
          },
        });
      } else {
        _setWindowsSyntaxHooksForTest({
          spawn: (bin, argv, spawnOpts) => {
            spawnCalls++;
            const call = { bin, argv, spawnOpts, stdin: null };
            lastSpawn = call;
            return makeFakeChild((ctx) => {
              ctx.waitStdin(() => { call.stdin = ctx.getStdinBuffer(); });
              if (label === "close(0) without stdin finish") {
                // Force immediate close before stdin finish fires
                ctx.child.stdout.end();
                ctx.child.stderr.end();
                ctx.child.emit("close", 0);
                return;
              }
              fn({ ...ctx, call });
            });
          },
        });
      }
      const rFail = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
      assert.ok(rFail.spawnError instanceof Error, `Expected spawnError for '${label}', got ${JSON.stringify(rFail)}`);
      assert.ok(!rFail.spawnError.message.includes(secretErr), `Must not leak raw stdio error for '${label}'`);
      assert.ok(!rFail.stderr.includes(secretErr), `Must not leak raw stdio error in stderr for '${label}'`);
    }

    // 2k. Regression: no proc-util taskkill usage; direct child.kill() + bounded wait if kill never emits close
    const modSrc = await fs.readFile(path.join(ROOT, "client", "windows-syntax.mjs"), "utf-8");
    assert.ok(!modSrc.includes("proc-util"), "client/windows-syntax.mjs must not import proc-util.mjs (PATH taskkill)");
    assert.ok(!modSrc.includes("taskkill"), "client/windows-syntax.mjs must not invoke taskkill");

    let directKillCount = 0;
    _setWindowsSyntaxHooksForTest({
      spawn: () => {
        spawnCalls++;
        const c = makeFakeChild(() => {});
        c.kill = () => {
          directKillCount++;
          c.killed = true;
          // Intentionally never emit 'close'!
          return true;
        };
        return c;
      },
    });
    // Fill all 4 slots with hanging processes cancelled via abort: must NOT hang and must report cancelled (not timedOut)!
    const hangAcs = Array.from({ length: 4 }, () => new AbortController());
    const hangPs = hangAcs.map((hac) =>
      checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000, signal: hac.signal })
    );
    setTimeout(() => hangAcs.forEach((hac) => hac.abort()), 20);
    const hangRes = await Promise.all(hangPs);
    assert.equal(directKillCount, 4, "Default killer must call child.kill() directly for all 4 helpers");
    assert.ok(hangRes.every((r) => r.cancelled === true && r.timedOut === false), `Expected cancelled (not timedOut): ${JSON.stringify(hangRes)}`);

    // Slots must be released so a subsequent normal check passes immediately
    _setWindowsSyntaxHooksForTest({
      spawn: () => {
        spawnCalls++;
        return makeFakeChild(({ waitStdin, emitClose }) => waitStdin(() => emitClose(0)));
      },
    });
    const afterHang = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(afterHang.exitCode, 0, `Expected slot recovery after unresponsive kill, got ${JSON.stringify(afterHang)}`);

    // 2l. Regression: deadline expired before close(0) must still report timedOut:true (never extend deadline)
    const origPerfNow = performance.now.bind(performance);
    let clockOffset = 0;
    performance.now = () => origPerfNow() + clockOffset;
    _setWindowsSyntaxHooksForTest({
      spawn: () => {
        spawnCalls++;
        return makeFakeChild(({ waitStdin, emitClose }) => {
          waitStdin(() => {
            clockOffset += 500;
            emitClose(0);
          });
        });
      },
    });
    try {
      const rLateClose = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 120 });
      assert.equal(rLateClose.timedOut, true, `Expected timedOut:true when close arrives past deadline, got ${JSON.stringify(rLateClose)}`);
    } finally {
      performance.now = origPerfNow;
    }

    // 2m. Regression: deadline exhausted during pre-spawn stat/cwd resolution must not call spawn()
    const callsBeforeCwdDelay = spawnCalls;
    const origStat = fs.stat;
    fs.stat = async (...args) => {
      const res = await origStat.apply(fs, args);
      await new Promise((r) => setTimeout(r, 150));
      return res;
    };
    try {
      const rCwdTo = await checkWindowsSyntax(mjsFile, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 120 });
      assert.equal(rCwdTo.timedOut, true, `Expected timedOut:true when cwd check exhausts budget, got ${JSON.stringify(rCwdTo)}`);
      assert.equal(spawnCalls, callsBeforeCwdDelay, "Must not spawn after deadline exhausted during resolveSafeSpawnCwd");
    } finally {
      fs.stat = origStat;
    }

    // 2n. Regression: boundary root canonical resolution failure must fail closed without spawning
    const callsBeforeBoundFail = spawnCalls;
    const origRealpath = fs.realpath;
    const fakeWsDir = path.join(tmpDir, "unresolvable-ws");
    await fs.mkdir(fakeWsDir, { recursive: true });
    fs.realpath = async (p, ...rest) => {
      if (String(p).toLowerCase() === fakeWsDir.toLowerCase()) {
        throw Object.assign(new Error("EACCES denied"), { code: "EACCES" });
      }
      return await origRealpath.call(fs, p, ...rest);
    };
    try {
      const rBoundFail = await checkWindowsSyntax(mjsFile, {
        config,
        workspaces: [{ path: fakeWsDir, enabled: true, readOnly: false }],
        ceilingWorkspaces: workspaces,
        timeoutMs: 5000,
      });
      assert.ok(rBoundFail.spawnError instanceof Error, `Expected fail-closed spawnError on boundary realpath error, got ${JSON.stringify(rBoundFail)}`);
      assert.equal(spawnCalls, callsBeforeBoundFail, "Must not spawn when boundary root cannot be canonicalized");
    } finally {
      fs.realpath = origRealpath;
    }

    // 2o. Regression: valid normal close(0) after finish and valid close(1) SYNTAX after finish still pass
    _setWindowsSyntaxHooksForTest({
      spawn: () => {
        spawnCalls++;
        return makeFakeChild(({ child, waitStdin, emitClose }) => {
          waitStdin(() => {
            child.stderr.write("SYNTAX 2\n");
            emitClose(1);
          });
        });
      },
    });
    const rFinalSyn = await checkWindowsSyntax(chineseMjs, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rFinalSyn.exitCode, 1);
    assert.equal(parseNodeCheckError(rFinalSyn.stderr, chineseMjs, wsDir)?.line, 2);
  } finally {
    _setWindowsSyntaxHooksForTest(null);
  }

  console.log("[PASS] 2. checkWindowsSyntax integrity, boundaries, protocol, EPIPE, cancel & deadline");
}

// =========================================================================
// 3. checkWindowsSyntaxCandidate (in-memory Buffer, zero disk write, no pollution)
// =========================================================================
async function testCheckWindowsSyntaxCandidate(tmpDir) {
  const helperDir = path.join(tmpDir, "cand-bin");
  const wsDir = path.join(tmpDir, "cand-ws");
  const ceilDir = path.join(tmpDir, "cand-ceil");
  const wsInsideCeil = path.join(ceilDir, "ws");
  const esmDir = path.join(wsDir, "esm");
  const cjsDir = path.join(wsDir, "cjs");
  const outsideDir = path.join(tmpDir, "cand-outside");
  await fs.mkdir(helperDir, { recursive: true });
  await fs.mkdir(esmDir, { recursive: true });
  await fs.mkdir(cjsDir, { recursive: true });
  await fs.mkdir(wsInsideCeil, { recursive: true });
  await fs.mkdir(outsideDir, { recursive: true });

  const helperPath = path.join(helperDir, "GmhSyntaxCheck.exe");
  const helperBytes = Buffer.from("SYNTHETIC_CANDIDATE_HELPER_V1", "utf-8");
  const helperHash = sha256Hex(helperBytes);
  await fs.writeFile(helperPath, helperBytes);

  await fs.writeFile(path.join(esmDir, "package.json"), JSON.stringify({ type: "module" }), "utf-8");
  await fs.writeFile(path.join(cjsDir, "package.json"), JSON.stringify({ type: "commonjs" }), "utf-8");

  // Disk file is intentionally INVALID syntax; candidate Buffer is VALID (and vice versa).
  const targetMjs = path.join(wsDir, "flip.mjs");
  const diskBadBytes = Buffer.from("export const broken = ;\n", "utf-8");
  await fs.writeFile(targetMjs, diskBadBytes);

  const validDiskMjs = path.join(wsDir, "valid-on-disk.mjs");
  const diskValidBytes = Buffer.from("export const ok = 1;\n", "utf-8");
  await fs.writeFile(validDiskMjs, diskValidBytes);

  const largeDiskMjs = path.join(wsDir, "large-on-disk.mjs");
  await fs.writeFile(largeDiskMjs, "x".repeat(262145), "utf-8");

  const missingMjs = path.join(wsDir, "new-dir", "never-created.mjs");
  const missingEsmJs = path.join(esmDir, "sub", "new.js");
  const missingCjsJs = path.join(cjsDir, "sub", "new.js");
  const outsideMjs = path.join(outsideDir, "ext.mjs");
  const ceilingBlockedMjs = path.join(wsDir, "blocked-by-ceiling.mjs");
  const sensitiveEnv = path.join(wsDir, ".env");
  const unsupportedTs = path.join(wsDir, "file.ts");
  const existingSubDir = path.join(wsDir, "existing-dir.mjs");
  await fs.mkdir(existingSubDir, { recursive: true });

  const workspaces = [{ path: wsDir, enabled: true, readOnly: false }];
  const config = parseWindowsSyntaxCheck({ helperPath, sha256: helperHash });

  let spawnCalls = 0;
  let lastSpawn = null;
  let nextBehavior = ({ waitStdin, emitClose }) => waitStdin(() => emitClose(0));

  _setWindowsSyntaxHooksForTest({
    killTree: (child) => child.kill(),
    spawn: (bin, argv, spawnOpts) => {
      spawnCalls++;
      const call = { bin, argv, spawnOpts, stdin: null };
      lastSpawn = call;
      return makeFakeChild((ctx) => {
        ctx.waitStdin(() => {
          call.stdin = ctx.getStdinBuffer();
        });
        nextBehavior({ ...ctx, call });
      });
    },
  });

  try {
    // 3a. Valid empty Buffer (0 bytes)
    const rEmpty = await checkWindowsSyntaxCandidate(missingMjs, Buffer.alloc(0), { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rEmpty.exitCode, 0);
    assert.equal(rEmpty.spawnError, null);
    assert.deepEqual(lastSpawn.stdin, Buffer.alloc(0));
    assert.equal(lastSpawn.argv[1], "module");
    await assert.rejects(() => fs.lstat(missingMjs), { code: "ENOENT" });

    // 3b. Exact 256 KiB boundary succeeds; 256 KiB + 1 rejects BEFORE spawning
    const exactBuf = Buffer.alloc(262144, "a".charCodeAt(0));
    const rExact = await checkWindowsSyntaxCandidate(missingMjs, exactBuf, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rExact.exitCode, 0);
    assert.equal(lastSpawn.stdin.length, 262144);

    const callsBeforeOver = spawnCalls;
    const rOver = await checkWindowsSyntaxCandidate(missingMjs, Buffer.alloc(262145, "a".charCodeAt(0)), { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.ok(rOver.spawnError instanceof Error);
    assert.equal(spawnCalls, callsBeforeOver);

    // 3c. Reject non-Buffer inputs (string, Uint8Array, null, undefined, object) BEFORE spawning
    for (const badBuf of ["export const x = 1;", new Uint8Array([1, 2, 3]), null, undefined, { length: 1 }]) {
      const rBad = await checkWindowsSyntaxCandidate(missingMjs, badBuf, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
      assert.ok(rBad.spawnError instanceof Error, `Expected reject for non-Buffer ${typeof badBuf}`);
    }
    assert.equal(spawnCalls, callsBeforeOver);

    // 3d. Candidate opposite of disk content (valid candidate over broken disk, broken candidate over valid disk, valid candidate over >256 KiB disk)
    const validCand = Buffer.from("export const fixed = 42;\n", "utf-8");
    const rFlipOk = await checkWindowsSyntaxCandidate(targetMjs, validCand, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rFlipOk.exitCode, 0);
    assert.deepEqual(lastSpawn.stdin, validCand);
    assert.deepEqual(await fs.readFile(targetMjs), diskBadBytes, "Must not overwrite disk file");

    const rLargeReplace = await checkWindowsSyntaxCandidate(largeDiskMjs, validCand, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rLargeReplace.exitCode, 0);
    assert.deepEqual(lastSpawn.stdin, validCand);

    nextBehavior = ({ child, waitStdin, emitClose }) => {
      waitStdin(() => {
        child.stderr.write("SYNTAX 1\n");
        emitClose(1);
      });
    };
    const badCand = Buffer.from("export const bad = ;\n", "utf-8");
    const rFlipErr = await checkWindowsSyntaxCandidate(validDiskMjs, badCand, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rFlipErr.exitCode, 1);
    assert.deepEqual(lastSpawn.stdin, badCand);
    assert.equal(parseNodeCheckError(rFlipErr.stderr, validDiskMjs, wsDir)?.line, 1);
    assert.deepEqual(await fs.readFile(validDiskMjs), diskValidBytes);

    // 3e. Synchronous snapshot prevents post-call caller mutation from altering bytes sent to helper
    nextBehavior = ({ waitStdin, emitClose }) => waitStdin(() => emitClose(0));
    const mutableBuf = Buffer.from("export const orig = 1;\n", "utf-8");
    const expectedSnapshot = Buffer.from(mutableBuf);
    const mutPromise = checkWindowsSyntaxCandidate(missingMjs, mutableBuf, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    mutableBuf.fill("X".charCodeAt(0));
    const rMut = await mutPromise;
    assert.equal(rMut.exitCode, 0);
    assert.deepEqual(lastSpawn.stdin, expectedSnapshot, "Post-call Buffer mutation must not leak into candidate snapshot");

    // 3f. Non-existent targets in typed .js subdirs resolve nearest existing package.json
    const rNewEsm = await checkWindowsSyntaxCandidate(missingEsmJs, validCand, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rNewEsm.exitCode, 0);
    assert.equal(lastSpawn.argv[1], "module");

    const rNewCjs = await checkWindowsSyntaxCandidate(missingCjsJs, Buffer.from("module.exports = 1;\n"), { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.equal(rNewCjs.exitCode, 0);
    assert.equal(lastSpawn.argv[1], "commonjs");

    // 3g. Double-layer boundary, sensitive, unsupported ext, directory target, hash mismatch, helper-in-ws must reject without spawning
    const callsBeforeSec = spawnCalls;
    for (const [label, fp, opts] of [
      ["outside workspace", outsideMjs, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["outside ceiling", ceilingBlockedMjs, { config, workspaces, ceilingWorkspaces: [{ path: wsInsideCeil, enabled: true, readOnly: false }], timeoutMs: 5000 }],
      ["empty ceiling", targetMjs, { config, workspaces, ceilingWorkspaces: [], timeoutMs: 5000 }],
      ["sensitive .env", sensitiveEnv, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["unsupported ext .ts", unsupportedTs, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["existing directory target", existingSubDir, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["hash mismatch", missingMjs, { config: { helperPath, sha256: "f".repeat(64) }, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
      ["config extra field rejected", missingMjs, { config: { helperPath, sha256: helperHash, candidateBuffer: validCand }, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 }],
    ]) {
      const r = await checkWindowsSyntaxCandidate(fp, validCand, opts);
      assert.ok(r.spawnError instanceof Error, `Expected spawnError for ${label}, got ${JSON.stringify(r)}`);
    }
    assert.equal(spawnCalls, callsBeforeSec);

    // 3h. Protocol error & abort cancellation
    nextBehavior = ({ child, emitClose }) => {
      child.stderr.write("ERROR\n");
      emitClose(2);
    };
    const rErrProto = await checkWindowsSyntaxCandidate(missingMjs, validCand, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000 });
    assert.ok(rErrProto.spawnError instanceof Error);

    nextBehavior = () => {};
    const ac = new AbortController();
    const cancelP = checkWindowsSyntaxCandidate(missingMjs, validCand, { config, workspaces, ceilingWorkspaces: workspaces, timeoutMs: 5000, signal: ac.signal });
    setTimeout(() => ac.abort(), 25);
    const rCancel = await cancelP;
    assert.equal(rCancel.cancelled, true);
    assert.equal(rCancel.spawnError, null);

    // 3i. Original checkWindowsSyntax is NEVER polluted by extra opts/config fields and always reads disk
    nextBehavior = ({ waitStdin, emitClose }) => waitStdin(() => emitClose(0));
    const rOrigPolluted = await checkWindowsSyntax(validDiskMjs, {
      config,
      workspaces,
      ceilingWorkspaces: workspaces,
      timeoutMs: 5000,
      candidateBuffer: badCand,
      sourceBytes: badCand,
      buffer: badCand,
    });
    assert.equal(rOrigPolluted.exitCode, 0);
    assert.deepEqual(lastSpawn.stdin, diskValidBytes, "checkWindowsSyntax must always read disk bytes and ignore unknown opts");

    const rOrigDiskBroken = await checkWindowsSyntax(targetMjs, {
      config,
      workspaces,
      ceilingWorkspaces: workspaces,
      timeoutMs: 5000,
      candidateBuffer: validCand,
    });
    assert.equal(rOrigDiskBroken.exitCode, 0);
    assert.deepEqual(lastSpawn.stdin, diskBadBytes, "checkWindowsSyntax must send disk bytes, never opts.candidateBuffer");

    const callsBeforeOrigCfg = spawnCalls;
    const rOrigBadCfg = await checkWindowsSyntax(validDiskMjs, {
      config: { helperPath, sha256: helperHash, candidateBuffer: validCand },
      workspaces,
      ceilingWorkspaces: workspaces,
      timeoutMs: 5000,
    });
    assert.ok(rOrigBadCfg.spawnError instanceof Error);
    assert.equal(spawnCalls, callsBeforeOrigCfg);
  } finally {
    _setWindowsSyntaxHooksForTest(null);
  }

  console.log("[PASS] 3. checkWindowsSyntaxCandidate snapshot, boundaries, empty/cap, protocol, cancel & API isolation");
}

async function main() {
  let completed = false;
  const onBeforeExit = () => {
    if (!completed) {
      console.error("\nWINDOWS SYNTAX CLIENT TEST EXITED EARLY BEFORE COMPLETION");
      process.exit(1);
    }
  };
  process.once("beforeExit", onBeforeExit);
  const tmpDir = await createTempDir("run");
  try {
    testParseConfig();
    await testCheckWindowsSyntax(tmpDir);
    await testCheckWindowsSyntaxCandidate(tmpDir);
    completed = true;
    console.log("\nALL WINDOWS SYNTAX CLIENT TESTS PASSED!");
  } finally {
    process.removeListener("beforeExit", onBeforeExit);
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("\nWINDOWS SYNTAX CLIENT TEST FAILED:", err);
  process.exit(1);
});
