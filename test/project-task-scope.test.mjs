// Offline unit and end-to-end tests for S11 bounded project task edits:
// - shared/project-task.mjs (isProjectTaskName, PROJECT_TASK_INPUT_SCHEMA, parseProjectTaskArgs)
// - client/project-test.mjs (allowTaskEdits, runTask, shared single-flight/guards/helper, redaction)
// - client/project-test-snapshot.mjs (fileEntries metadata & verifySameSnapshotBaseline)
// - client/file-tx.mjs (executeEditFilesBatch _taskGuard, full-hash CAS, identity, rollback)
// Uses strictly synthetic files inside project/_scratch/s11-scope/ (cleaned up in finally).
// Runs directly via: node test/project-task-scope.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { Writable } from "node:stream";
import {
  PROJECT_TASK_INPUT_SCHEMA,
  PROJECT_TASK_MAX_COMPACT_BYTES,
  isProjectTaskName,
  parseProjectTaskArgs,
} from "../shared/project-task.mjs";
import { executeEditFilesBatch } from "../client/file-tx.mjs";
import { _setProjectTestHooksForTest, createProjectTestServer } from "../client/project-test.mjs";
import { captureProjectSnapshot, verifySameSnapshotBaseline } from "../client/project-test-snapshot.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s11-scope");
const BUILD_SCRIPT = path.join(ROOT, "scripts", "build-windows-syntax.ps1");
const CSC_PATH = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe";

function sha256(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

function isSupportedNode2414() {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(process.versions.node || ""));
  if (!m) return false;
  return Number(m[1]) > 24 || (Number(m[1]) === 24 && Number(m[2]) >= 14);
}

function assertCleanErr(err, expectedCode, forbidden = []) {
  assert.ok(err instanceof Error, `Expected Error, got ${String(err)}`);
  if (expectedCode) {
    assert.equal(err.code, expectedCode, `Expected code ${expectedCode}, got ${err.code} (${err.message})`);
  }
  for (const s of forbidden) {
    if (!s) continue;
    assert.ok(!err.message.includes(s), `Error leaked forbidden token '${s}': ${err.message}`);
  }
}

function makeFakeChild({ onStdinEnd, killImpl } = {}) {
  const child = new EventEmitter();
  const stdout = new EventEmitter();
  const stderr = new EventEmitter();
  const stdinChunks = [];
  const stdin = new Writable({
    write(chunk, _enc, cb) {
      stdinChunks.push(Buffer.from(chunk));
      cb();
    },
    final(cb) {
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
  return child;
}

function testSharedContract() {
  assert.equal(isProjectTaskName("task_0123456789abcdef01234567"), true);
  assert.equal(isProjectTaskName("task_ABCDEF0123456789abcdef01"), false);
  assert.equal(isProjectTaskName("run_0123456789abcdef01234567"), false);
  assert.equal(isProjectTaskName("task_0123456789abcdef0123456"), false);
  assert.equal(isProjectTaskName("task_0123456789abcdef012345678"), false);
  assert.equal(isProjectTaskName("task_0123456789abcdef01234567\n"), false);
  assert.equal(isProjectTaskName(null), false);

  assert.equal(Object.isFrozen(PROJECT_TASK_INPUT_SCHEMA), true);
  assert.equal(PROJECT_TASK_INPUT_SCHEMA.additionalProperties, false);
  assert.deepEqual(PROJECT_TASK_INPUT_SCHEMA.required, ["files"]);
  assert.equal(PROJECT_TASK_INPUT_SCHEMA.properties.files.minItems, 1);
  assert.equal(PROJECT_TASK_INPUT_SCHEMA.properties.files.maxItems, 4);
  assert.equal(PROJECT_TASK_INPUT_SCHEMA.properties.files.items.additionalProperties, false);
  assert.deepEqual(PROJECT_TASK_INPUT_SCHEMA.properties.files.items.required, [
    "path",
    "expected_sha256",
    "target",
    "replacement",
  ]);

  const scope = "tests/unit.test.mjs\nsrc/a.mjs\nsrc/b.mjs\nsrc/c.mjs\nsrc/d.mjs\nsrc/e.mjs";
  const sha16 = "0123456789abcdef";
  const sha64 = "a".repeat(64);
  const input = {
    files: [
      { path: "src/a.mjs", expected_sha256: sha16, target: "old1", replacement: "new1" },
      { path: "src/b.mjs", expected_sha256: sha64, target: "delete_me", replacement: "" },
      { path: "src/c.mjs", expected_sha256: sha16, target: "x", replacement: "y" },
      { path: "src/d.mjs", expected_sha256: sha16, target: "p", replacement: "q" },
    ],
  };
  const parsed = parseProjectTaskArgs(input, scope);
  assert.ok(parsed);
  assert.equal(Object.getPrototypeOf(parsed), Object.prototype);
  assert.notEqual(parsed, input);
  assert.notEqual(parsed.files, input.files);
  assert.deepEqual(parsed, input);
  input.files[0].replacement = "MUTATED";
  assert.equal(parsed.files[0].replacement, "new1");

  // Null-prototype valid input returns clean Object.prototype plain object
  const nullProtoArgs = Object.create(null);
  const nullProtoItem = Object.create(null);
  nullProtoItem.path = "src/a.mjs";
  nullProtoItem.expected_sha256 = sha16;
  nullProtoItem.target = "a";
  nullProtoItem.replacement = "b";
  nullProtoArgs.files = [nullProtoItem];
  const parsedNullProto = parseProjectTaskArgs(nullProtoArgs, scope);
  assert.ok(parsedNullProto && Object.getPrototypeOf(parsedNullProto) === Object.prototype);

  // Exact 16 KiB boundary (accept) vs 16 KiB + 1 byte (reject), including UTF-8 multibyte
  const makeSizedArgs = (targetBytes, repChar = "x") => {
    const base = { files: [{ path: "src/a.mjs", expected_sha256: sha16, target: "t", replacement: "" }] };
    const overhead = Buffer.byteLength(JSON.stringify(base), "utf8");
    const need = targetBytes - overhead;
    const rep = repChar.repeat(need);
    return { files: [{ path: "src/a.mjs", expected_sha256: sha16, target: "t", replacement: rep }] };
  };
  const exact16k = makeSizedArgs(PROJECT_TASK_MAX_COMPACT_BYTES, "a");
  assert.equal(Buffer.byteLength(JSON.stringify(exact16k), "utf8"), PROJECT_TASK_MAX_COMPACT_BYTES);
  assert.ok(parseProjectTaskArgs(exact16k, scope));
  assert.equal(parseProjectTaskArgs(makeSizedArgs(PROJECT_TASK_MAX_COMPACT_BYTES + 1, "a"), scope), null);

  const zhExactOverhead = Buffer.byteLength(JSON.stringify({ files: [{ path: "src/a.mjs", expected_sha256: sha16, target: "t", replacement: "" }] }), "utf8");
  const zhCount = Math.floor((PROJECT_TASK_MAX_COMPACT_BYTES - zhExactOverhead) / 3) + 1;
  assert.equal(
    parseProjectTaskArgs({ files: [{ path: "src/a.mjs", expected_sha256: sha16, target: "t", replacement: "中".repeat(zhCount) }] }, scope),
    null
  );

  // Exhaustive negative matrix (must return null, never throw)
  const sparse = [];
  sparse.length = 1;
  const getterObj = { path: "src/a.mjs", expected_sha256: sha16, replacement: "b" };
  Object.defineProperty(getterObj, "target", { enumerable: true, get() { return "a"; } });
  const extraArr = [{ path: "src/a.mjs", expected_sha256: sha16, target: "a", replacement: "b" }];
  extraArr.extra = 1;
  class CustomBox { constructor() { this.files = [{ path: "src/a.mjs", expected_sha256: sha16, target: "a", replacement: "b" }]; } }
  const protoArg = { files: [{ path: "src/a.mjs", expected_sha256: sha16, target: "a", replacement: "b" }], ["__proto__"]: {} };
  const validItem = (p = {}) => ({ path: "src/a.mjs", expected_sha256: sha16, target: "a", replacement: "b", ...p });

  const badInputs = [
    [null, scope],
    [undefined, scope],
    ["{}", scope],
    [{}, scope],
    [{ files: [] }, scope],
    [{ files: sparse }, scope],
    [{ files: extraArr }, scope],
    [new CustomBox(), scope],
    [protoArg, scope],
    [{ files: [validItem()], reason: "not allowed" }, scope],
    [{ files: [validItem()], verify: "npm test" }, scope],
    [{ files: [validItem()], [Symbol("x")]: 1 }, scope],
    [{ files: [validItem({ replace_all: true })] }, scope],
    [{ files: [validItem({ edits: [] })] }, scope],
    [{ files: [validItem({ extra: 1 })] }, scope],
    [{ files: [getterObj] }, scope],
    [{ files: [validItem({ path: "tests/unit.test.mjs" })] }, scope], // entry forbidden
    [{ files: [validItem({ path: "src/A.mjs" })] }, scope], // case mismatch
    [{ files: [validItem({ path: "src/unlisted.mjs" })] }, scope], // unlisted
    [{ files: [validItem({ path: "../escape.mjs" })] }, scope], // traversal
    [{ files: [validItem(), validItem()] }, scope], // duplicate
    [{ files: [validItem({ path: "src/a.mjs" }), validItem({ path: "src/b.mjs" }), validItem({ path: "src/c.mjs" }), validItem({ path: "src/d.mjs" }), validItem({ path: "src/e.mjs" })] }, scope], // 5 files
    [{ files: [validItem({ expected_sha256: "A".repeat(16) })] }, scope], // uppercase
    [{ files: [validItem({ expected_sha256: `sha256:${sha16}` })] }, scope], // prefix
    [{ files: [validItem({ expected_sha256: "a".repeat(17) })] }, scope], // invalid length
    [{ files: [validItem({ expected_sha256: "a".repeat(63) })] }, scope], // invalid length
    [{ files: [validItem({ target: "" })] }, scope], // empty target
    [{ files: [validItem({ target: "same", replacement: "same" })] }, scope], // no change
    [{ files: [validItem({ target: "a\0b" })] }, scope], // NUL
    [{ files: [validItem({ replacement: "a\0b" })] }, scope], // NUL
    [{ files: [validItem({ target: "bad\uD800uni" })] }, scope], // lone surrogate
    [{ files: [validItem({ replacement: "\uDC00bad" })] }, scope], // lone surrogate
    [{ files: [validItem({ replacement: "const k = 'sk-proj-1234567890123456789012345';" })] }, scope], // credential
    [{ files: [validItem({ target: "password=\"secret1234\"" })] }, scope], // credential in target
    [{ files: [validItem({ replacement: "const t = '[REDACTED]';" })] }, scope], // redacted marker
    [{ files: [validItem({ replacement: "gmcp_at_" + "A".repeat(20) })] }, scope], // gmcp token
    [{ files: [validItem()] }, "tests/unit.test.mjs"], // no editable files
    [{ files: [validItem()] }, "tests/unit.test.mjs\r\nsrc/a.mjs"], // CRLF scope
    [{ files: [validItem()] }, "tests/unit.test.mjs\n.env"], // sensitive scope
    [{ files: [validItem()] }, "tests/unit.test.mjs\nsrc/a.mjs\nsrc/A.mjs"], // colliding scope
    [{ files: [validItem()] }, "tests/unit.test.mjs\nsrc/a.js"], // non-.mjs/.cjs
  ];
  for (let i = 0; i < badInputs.length; i++) {
    const [a, s] = badInputs[i];
    assert.equal(parseProjectTaskArgs(a, s), null, `badInputs[${i}] should return null`);
  }
  console.log("[PASS] 1. shared/project-task.mjs contract and negative matrix");
}

function getShell() {
  const pwsh = spawnSync("pwsh", ["-NoProfile", "-Command", "exit 0"], { shell: false });
  return pwsh.status === 0 ? "pwsh" : "powershell.exe";
}

function buildRealProjectTestHelper(outDir, workTmp) {
  const prevTemp = process.env.TEMP;
  const prevTmp = process.env.TMP;
  const shellExe = getShell();
  try {
    process.env.TEMP = workTmp;
    process.env.TMP = workTmp;
    const r = spawnSync(
      shellExe,
      ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", BUILD_SCRIPT, "-ProjectTest", "-OutputDirectory", outDir],
      { encoding: "utf8", shell: false, timeout: 60000 }
    );
    assert.equal(r.status, 0, "Build failed:\n" + r.stdout + "\n" + r.stderr);
    const exePath = path.join(outDir, "GmhProjectTest.exe");
    const m = r.stdout.match(/SHA256=([0-9a-f]{64})/);
    assert.ok(m, "Missing SHA256 from build script");
    const actualSha = sha256(fs.readFileSync(exePath));
    assert.equal(m[1], actualSha);
    return { exePath, sha256: actualSha };
  } finally {
    process.env.TEMP = prevTemp;
    process.env.TMP = prevTmp;
  }
}

async function main() {
  testSharedContract();

  await fsp.mkdir(SCRATCH_BASE, { recursive: true });
  const runDir = await fsp.mkdtemp(path.join(SCRATCH_BASE, "s11-"));
  try {
    const ws = path.join(runDir, "ws");
    const helperDir = path.join(runDir, "trusted");
    const checkpointsDir = path.join(runDir, "checkpoints");
    const proj = path.join(ws, "repo");
    await fsp.mkdir(path.join(proj, "tests"), { recursive: true });
    await fsp.mkdir(path.join(proj, "src"), { recursive: true });
    await fsp.mkdir(helperDir, { recursive: true });
    await fsp.mkdir(checkpointsDir, { recursive: true });

    const helperPath = path.join(helperDir, "GmhProjectTest.exe");
    const helperBytes = Buffer.from("FAKE_PE_BINARY_FOR_S11_OFFLINE_TEST");
    await fsp.writeFile(helperPath, helperBytes);
    const helperSha = sha256(helperBytes);

    const secret = "SECRET_S11_TASK_LEAK_GUARD_998877";
    const entryEsmPath = path.join(proj, "tests/unit.test.mjs");
    const mathEsmPath = path.join(proj, "src/math.mjs");
    const opsEsmPath = path.join(proj, "src/ops.mjs");
    const entryEsmSrc =
      "import test from 'node:test';\n" +
      "import assert from 'node:assert/strict';\n" +
      "import { compute } from '../src/math.mjs';\n" +
      "test('compute adds and doubles', () => { assert.equal(compute(3, 4), 14); });\n" +
      "test('compute zero', () => { assert.equal(compute(5, -5), 0); });\n";
    const mathEsmSrc = `import { add } from './ops.mjs';\nexport function compute(a, b) { return add(a, b) * 1; } // ${secret}\n`;
    const opsEsmSrc = `export function add(a, b) { return a - b; } // ${secret}\n`;
    await fsp.writeFile(entryEsmPath, entryEsmSrc, "utf-8");
    await fsp.writeFile(mathEsmPath, mathEsmSrc, "utf-8");
    await fsp.writeFile(opsEsmPath, opsEsmSrc, "utf-8");
    const entryEsmSha = sha256(Buffer.from(entryEsmSrc, "utf-8"));
    const mathEsmSha = sha256(Buffer.from(mathEsmSrc, "utf-8"));
    const opsEsmSha = sha256(Buffer.from(opsEsmSrc, "utf-8"));

    const workspaces = [{ path: ws, enabled: true, readOnly: false }];
    const makeLive = (overrides = {}) => ({
      workspaces,
      localWorkspaces: workspaces,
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
      entrySha256: entryEsmSha,
      files: ["src/math.mjs", "src/ops.mjs"],
      allowTaskGrant: true,
    };

    // 2. allowTaskEdits compatibility & identity hash invariance
    _setProjectTestHooksForTest({ platform: "win32", arch: "x64", nodeVersion: "24.14.1", execPath: process.execPath });
    const srvOmitted = createProjectTestServer("unit", baseCfg);
    const srvFalse = createProjectTestServer("unit", { ...baseCfg, allowTaskEdits: false });
    const srvTrue = createProjectTestServer("unit", { ...baseCfg, allowTaskEdits: true });
    assert.equal(srvOmitted.originalName, srvFalse.originalName);
    assert.equal(srvOmitted.originalName, srvTrue.originalName, "allowTaskEdits must preserve exact run_ hash");
    assert.equal(srvTrue.projectScope, "tests/unit.test.mjs\nsrc/math.mjs\nsrc/ops.mjs");
    assert.throws(() => createProjectTestServer("unit", { ...baseCfg, allowTaskEdits: "true" }), (e) => {
      assertCleanErr(e, "EBADCONFIG");
      return true;
    });
    assert.throws(() => createProjectTestServer("unit", { ...baseCfg, files: [], allowTaskEdits: true }), (e) => {
      assertCleanErr(e, "EBADCONFIG");
      return true;
    });
    await assert.rejects(
      () =>
        srvFalse.runTask({
          args: { files: [{ path: "src/math.mjs", expected_sha256: mathEsmSha.slice(0, 16), target: "* 1", replacement: "* 2" }] },
          getLiveState: makeLive,
          checkpointsDir,
        }),
      (e) => {
        assertCleanErr(e, "EBADCONFIG");
        return true;
      }
    );
    console.log("[PASS] 2. allowTaskEdits config validation and run_ hash invariance");

    // 3. Mock-spawn runTask: mode enforcement, candidate verification, fail zero-write, single-flight, error sanitization
    let mockSpawnCount = 0;
    let lastStdinJson = null;
    let mockHandler = (c, _out, err) => {
      err.emit("data", Buffer.from("RESULT 2 0\n"));
      c.emit("close", 0);
    };
    _setProjectTestHooksForTest({
      platform: "win32",
      arch: "x64",
      nodeVersion: "24.14.1",
      execPath: process.execPath,
      spawn: () => {
        mockSpawnCount++;
        return makeFakeChild({
          onStdinEnd: (c, out, err, stdinBuf) => {
            lastStdinJson = JSON.parse(stdinBuf.toString("utf8"));
            mockHandler(c, out, err, stdinBuf);
          },
        });
      },
    });

    const srvTask = createProjectTestServer("unit", { ...baseCfg, allowTaskEdits: true });
    const fixArgs = {
      files: [
        { path: "src/math.mjs", expected_sha256: mathEsmSha.slice(0, 16), target: "* 1", replacement: "* 2" },
        { path: "src/ops.mjs", expected_sha256: opsEsmSha, target: "a - b", replacement: "a + b" },
      ],
    };

    // Bypass, readonly, disabled host, policyInvalidated, automationStopped must reject BEFORE spawn
    for (const badLive of [
      makeLive({ mode: "bypass" }),
      makeLive({ mode: "readonly" }),
      makeLive({ disableHostCommands: true }),
      makeLive({ policyInvalidated: true }),
      makeLive({ automationStopped: true }),
    ]) {
      await assert.rejects(() => srvTask.runTask({ args: fixArgs, getLiveState: () => badLive, checkpointsDir }), (e) => {
        assertCleanErr(e, "EPOLICY", [proj, secret, helperPath]);
        return true;
      });
    }
    await assert.rejects(() => srvTask.runTask({ args: fixArgs, getLiveState: makeLive, checkpointsDir: "" }), (e) => {
      assertCleanErr(e, "EINFRA", [proj, secret]);
      return true;
    });
    await assert.rejects(
      () => srvTask.runTask({ args: { files: [{ path: "src/math.mjs", expected_sha256: "0".repeat(16), target: "* 1", replacement: "* 2" }] }, getLiveState: makeLive, checkpointsDir }),
      (e) => {
        assertCleanErr(e, "ECAS", [proj, secret]);
        return true;
      }
    );
    await assert.rejects(
      () => srvTask.runTask({ args: { files: [{ path: "src/math.mjs", expected_sha256: mathEsmSha.slice(0, 16), target: "NONEXISTENT", replacement: "X" }] }, getLiveState: makeLive, checkpointsDir }),
      (e) => {
        assertCleanErr(e, "EBADARGS", [proj, secret, "NONEXISTENT"]);
        return true;
      }
    );
    await assert.rejects(
      () => srvTask.runTask({ args: { files: [{ path: "src/math.mjs", expected_sha256: mathEsmSha.slice(0, 16), target: "a", replacement: "z" }] }, getLiveState: makeLive, checkpointsDir }),
      (e) => {
        assertCleanErr(e, "EBADARGS", [proj, secret]);
        return true;
      }
    );
    assert.equal(mockSpawnCount, 0);

    // Test failure -> {status:'failed'} with ZERO disk writes
    mockHandler = (c, _out, err) => {
      err.emit("data", Buffer.from("RESULT 1 1\n"));
      c.emit("close", 1);
    };
    const failedRes = await srvTask.runTask({ args: fixArgs, getLiveState: makeLive, checkpointsDir });
    assert.deepEqual(failedRes, { status: "failed", passed: 1, failed: 1 });
    assert.equal(lastStdinJson.entry, "tests/unit.test.mjs");
    assert.ok(lastStdinJson.modules.find((m) => m.path === "src/math.mjs").source.includes("* 2"));
    assert.ok(lastStdinJson.modules.find((m) => m.path === "src/ops.mjs").source.includes("a + b"));
    assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc, "disk must stay untouched on test failure");
    assert.equal(await fsp.readFile(opsEsmPath, "utf-8"), opsEsmSrc, "disk must stay untouched on test failure");

    // Infra/timeout/protocol errors -> zero writes & sanitized errors
    for (const [label, fn, code] of [
      ["infra", (c) => c.emit("close", 2), "EINFRA"],
      ["timeout", (c) => c.emit("close", 3), "ETIMEOUT"],
      ["stdout_leak", (c, out) => { out.emit("data", Buffer.from(secret)); c.emit("close", 0); }, "EPROTOCOL"],
    ]) {
      mockHandler = fn;
      await assert.rejects(() => srvTask.runTask({ args: fixArgs, getLiveState: makeLive, checkpointsDir }), (e) => {
        assertCleanErr(e, code, [proj, secret, helperPath]);
        return true;
      }, label);
    }
    assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc);

    // Single-flight shared between run() and runTask()
    let releaseRun = null;
    mockHandler = (c, _out, err) => {
      releaseRun = () => {
        err.emit("data", Buffer.from("RESULT 2 0\n"));
        c.emit("close", 0);
      };
    };
    const pRun = srvTask.run({ getLiveState: makeLive });
    pRun.catch(() => {});
    for (let i = 0; i < 40 && !releaseRun; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.ok(releaseRun, "Expected run() to spawn before testing single-flight EBUSY");
    await assert.rejects(() => srvTask.runTask({ args: fixArgs, getLiveState: makeLive, checkpointsDir }), (e) => {
      assertCleanErr(e, "EBUSY");
      return true;
    });
    releaseRun();
    assert.deepEqual(await pRun, { status: "passed", passed: 2, failed: 0 });

    // Write-fence readOnly workspace blocks commit even after helper passes (zero writes)
    mockHandler = (c, _out, err) => {
      err.emit("data", Buffer.from("RESULT 2 0\n"));
      c.emit("close", 0);
    };
    const roWs = [{ path: ws, enabled: true, readOnly: true }];
    await assert.rejects(
      () => srvTask.runTask({ args: fixArgs, getLiveState: () => makeLive({ workspaces: roWs, localWorkspaces: roWs }), checkpointsDir }),
      (e) => {
        assertCleanErr(e, "EINFRA", [proj, secret]);
        return true;
      }
    );
    assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc);

    // preflightEdits policy flip during test blocks commit
    const livePf = makeLive({ preflightEdits: "json-js" });
    mockHandler = (c, _out, err) => {
      livePf.preflightEdits = "off";
      err.emit("data", Buffer.from("RESULT 2 0\n"));
      c.emit("close", 0);
    };
    await assert.rejects(
      () => srvTask.runTask({ args: fixArgs, getLiveState: () => ({ ...livePf }), checkpointsDir }),
      (e) => {
        assertCleanErr(e, "EPREFLIGHT", [proj, secret]);
        return true;
      }
    );
    assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc);

    // Policy flip auto -> bypass or auto -> readonly during helper run blocks commit
    const liveModeFlip = makeLive();
    mockHandler = (c, _out, err) => {
      liveModeFlip.mode = "bypass";
      err.emit("data", Buffer.from("RESULT 2 0\n"));
      c.emit("close", 0);
    };
    await assert.rejects(
      () => srvTask.runTask({ args: fixArgs, getLiveState: () => ({ ...liveModeFlip }), checkpointsDir }),
      (e) => {
        assertCleanErr(e, "EPOLICY", [proj, secret]);
        return true;
      }
    );
    assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc);

    // Race: target modified during test execution -> ECONFLICT, zero writes
    const tamperedMath = mathEsmSrc.replace("* 1", "* 99");
    mockHandler = async (c, _out, err) => {
      await fsp.writeFile(mathEsmPath, tamperedMath, "utf-8");
      err.emit("data", Buffer.from("RESULT 2 0\n"));
      c.emit("close", 0);
    };
    await assert.rejects(() => srvTask.runTask({ args: fixArgs, getLiveState: makeLive, checkpointsDir }), (e) => {
      assertCleanErr(e, "ECONFLICT", [proj, secret]);
      return true;
    });
    assert.equal(await fsp.readFile(opsEsmPath, "utf-8"), opsEsmSrc);
    await fsp.writeFile(mathEsmPath, mathEsmSrc, "utf-8");

    // Race: untouched entry modified during test execution -> ESNAPSHOT (entrySha256 mismatch), zero writes
    mockHandler = async (c, _out, err) => {
      await fsp.writeFile(entryEsmPath, entryEsmSrc + "// tampered\n", "utf-8");
      err.emit("data", Buffer.from("RESULT 2 0\n"));
      c.emit("close", 0);
    };
    await assert.rejects(() => srvTask.runTask({ args: fixArgs, getLiveState: makeLive, checkpointsDir }), (e) => {
      assertCleanErr(e, "ESNAPSHOT", [proj, secret]);
      return true;
    });
    assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc);
    await fsp.writeFile(entryEsmPath, entryEsmSrc, "utf-8");

    // 4. Direct executeEditFilesBatch _taskGuard tests (non-manifest path, short CAS, candidate mismatch, mid-batch rollback)
    const snapBase = await captureProjectSnapshot(
      { root: proj, entry: baseCfg.entry, entrySha256: entryEsmSha, files: baseCfg.files },
      { getLiveState: makeLive }
    );
    const mathFe = snapBase.fileEntries.find((f) => f.path === "src/math.mjs");
    const opsFe = snapBase.fileEntries.find((f) => f.path === "src/ops.mjs");
    const mathNext = mathEsmSrc.replace("* 1", "* 2");
    const opsNext = opsEsmSrc.replace("a - b", "a + b");
    const mathNextSha = sha256(Buffer.from(mathNext, "utf-8"));
    const opsNextSha = sha256(Buffer.from(opsNext, "utf-8"));
    const unlistedPath = path.join(proj, "src/unlisted.mjs");
    await fsp.writeFile(unlistedPath, "export const z = 1;\n", "utf-8");

    const baseGuardEntry = {
      expectedFilePath: mathFe.fullPath,
      expectedIdentity: mathFe.stat,
      expectedPrevSha256: mathFe.sha256,
      expectedNextSha256: mathNextSha,
    };
    const baseTxState = (guard) => ({
      checkpointsDir,
      workspaces,
      localWorkspaces: workspaces,
      disableHostCommands: false,
      getLiveState: makeLive,
      _taskGuard: guard,
    });
    const noShell = { runShell: async () => { throw new Error("forbidden"); } };

    // Short 16-hex CAS rejected when _taskGuard is active
    await assert.rejects(
      () =>
        executeEditFilesBatch(
          { files: [{ path: mathFe.fullPath, expected_sha256: mathFe.sha256.slice(0, 16), target: "* 1", replacement: "* 2" }] },
          baseTxState({ assertAllowed: () => {}, entries: [baseGuardEntry] }),
          noShell
        ),
      /full-hash CAS/
    );
    // replace_all & verify rejected under _taskGuard
    await assert.rejects(
      () =>
        executeEditFilesBatch(
          { files: [{ path: mathFe.fullPath, expected_sha256: mathFe.sha256, target: "* 1", replacement: "* 2", replace_all: true }] },
          baseTxState({ assertAllowed: () => {}, entries: [baseGuardEntry] }),
          noShell
        ),
      /single unique literal/
    );
    await assert.rejects(
      () =>
        executeEditFilesBatch(
          { files: [{ path: mathFe.fullPath, expected_sha256: mathFe.sha256, target: "* 1", replacement: "* 2" }], verify: "node -v" },
          baseTxState({ assertAllowed: () => {}, entries: [baseGuardEntry] }),
          noShell
        ),
      /shell verify/
    );
    // Path redirected to non-manifest file rejected
    await assert.rejects(
      () =>
        executeEditFilesBatch(
          { files: [{ path: unlistedPath, expected_sha256: mathFe.sha256, target: "1", replacement: "2" }] },
          baseTxState({ assertAllowed: () => {}, entries: [baseGuardEntry] }),
          noShell
        ),
      /verified manifest file/
    );
    // Candidate SHA mismatch rejected before writing
    await assert.rejects(
      () =>
        executeEditFilesBatch(
          { files: [{ path: mathFe.fullPath, expected_sha256: mathFe.sha256, target: "* 1", replacement: "* 2" }] },
          baseTxState({ assertAllowed: () => {}, entries: [{ ...baseGuardEntry, expectedNextSha256: "f".repeat(64) }] }),
          noShell
        ),
      /does not match tested snapshot/
    );
    // Mid-batch revocation / error between file 0 rename and file 1 rename cleanly rolls back file 0!
    const origRename = fsp.rename;
    let renameFailInjected = false;
    fsp.rename = async function patchedRename(src, dst) {
      if (!renameFailInjected && path.resolve(dst) === path.resolve(opsFe.fullPath)) {
        renameFailInjected = true;
        throw new Error("INJECTED_MID_BATCH_RENAME_FAILURE");
      }
      return await origRename.call(this, src, dst);
    };
    try {
      await assert.rejects(
        () =>
          executeEditFilesBatch(
            {
              files: [
                { path: mathFe.fullPath, expected_sha256: mathFe.sha256, target: "* 1", replacement: "* 2" },
                { path: opsFe.fullPath, expected_sha256: opsFe.sha256, target: "a - b", replacement: "a + b" },
              ],
            },
            baseTxState({
              assertAllowed: () => {},
              entries: [
                baseGuardEntry,
                {
                  expectedFilePath: opsFe.fullPath,
                  expectedIdentity: opsFe.stat,
                  expectedPrevSha256: opsFe.sha256,
                  expectedNextSha256: opsNextSha,
                },
              ],
            }),
            noShell
          ),
        (err) => err?.meta?.rolledBack === true
      );
      assert.equal(renameFailInjected, true);
      assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc, "file 0 must be rolled back after file 1 fails");
      assert.equal(await fsp.readFile(opsEsmPath, "utf-8"), opsEsmSrc);
    } finally {
      fsp.rename = origRename;
    }

    // Cancellation/revocation during verifyTargetBeforeRename MUST stop synchronously before fs.rename runs!
    const snapSyncBase = await captureProjectSnapshot(
      { root: proj, entry: baseCfg.entry, entrySha256: entryEsmSha, files: baseCfg.files },
      { getLiveState: makeLive }
    );
    const syncMathFe = snapSyncBase.fileEntries.find((f) => f.path === "src/math.mjs");
    let revokedMidVerify = false;
    let renameCalledAfterRevoke = false;
    let seenJournalWrite = false;
    const origReadFile = fsp.readFile;
    const origRenameSyncTest = fsp.rename;
    fsp.rename = async function spyRename(src, dst) {
      if (revokedMidVerify && path.resolve(dst) === path.resolve(syncMathFe.fullPath)) {
        renameCalledAfterRevoke = true;
      }
      if (String(dst).includes(path.join("checkpoints", "transactions"))) {
        seenJournalWrite = true;
      }
      return await origRenameSyncTest.call(this, src, dst);
    };
    fsp.readFile = async function spyReadFile(p, ...rest) {
      const res = await origReadFile.call(this, p, ...rest);
      // After journal is written, verifyTargetBeforeRename reads target inside verifyLiveTargetMatchesExpected;
      // revoke right as that final async read finishes so only the synchronous taskGuard.assertAllowed() before fs.rename can block it.
      if (seenJournalWrite && !revokedMidVerify && path.resolve(String(p)) === path.resolve(syncMathFe.fullPath)) {
        revokedMidVerify = true;
      }
      return res;
    };
    try {
      await assert.rejects(
        () =>
          executeEditFilesBatch(
            {
              files: [{ path: syncMathFe.fullPath, expected_sha256: syncMathFe.sha256, target: "* 1", replacement: "* 2" }],
            },
            baseTxState({
              assertAllowed: () => {
                if (revokedMidVerify) {
                  const err = new Error("Project test cancelled.");
                  err.code = "ECANCELLED";
                  throw err;
                }
              },
              entries: [
                {
                  expectedFilePath: syncMathFe.fullPath,
                  expectedIdentity: syncMathFe.stat,
                  expectedPrevSha256: syncMathFe.sha256,
                  expectedNextSha256: mathNextSha,
                },
              ],
            }),
            noShell
          ),
        (err) => err?.meta?.rolledBack === true
      );
      assert.equal(revokedMidVerify, true, "expected revocation during verifyTargetBeforeRename");
      assert.equal(renameCalledAfterRevoke, false, "fs.rename must NOT run after revocation during verifyTargetBeforeRename");
      assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc);
    } finally {
      fsp.readFile = origReadFile;
      fsp.rename = origRenameSyncTest;
    }

    // verifySameSnapshotBaseline detects identity replacement even with identical bytes (post-rollback file)
    const snapAfterRollback = await captureProjectSnapshot(
      { root: proj, entry: baseCfg.entry, entrySha256: entryEsmSha, files: baseCfg.files },
      { getLiveState: makeLive }
    );
    assert.equal(verifySameSnapshotBaseline(snapBase, snapAfterRollback), false, "rollback replaced file 0 identity");
    const snapSame = await captureProjectSnapshot(
      { root: proj, entry: baseCfg.entry, entrySha256: entryEsmSha, files: baseCfg.files },
      { getLiveState: makeLive }
    );
    assert.equal(verifySameSnapshotBaseline(snapAfterRollback, snapSame), true);
    const drifted = {
      ...snapSame,
      fileEntries: snapSame.fileEntries.map((e, i) => (i === 0 ? { ...e, sha256: "0".repeat(64) } : e)),
    };
    assert.equal(verifySameSnapshotBaseline(snapAfterRollback, drifted), false);

    // Post-commit policy flip reports ETX_UNCERTAIN (never claims not written!)
    let flipOnSecondCall = 0;
    const liveFlipAfterCommit = makeLive();
    const origRename2 = fsp.rename;
    fsp.rename = async function patchedRename2(src, dst) {
      const res = await origRename2.call(this, src, dst);
      if (path.resolve(dst) === path.resolve(opsFe.fullPath)) {
        flipOnSecondCall++;
        liveFlipAfterCommit.mode = "readonly";
      }
      return res;
    };
    mockHandler = (c, _out, err) => {
      err.emit("data", Buffer.from("RESULT 2 0\n"));
      c.emit("close", 0);
    };
    try {
      await assert.rejects(
        () => srvTask.runTask({ args: fixArgs, getLiveState: () => ({ ...liveFlipAfterCommit }), checkpointsDir }),
        (e) => {
          assertCleanErr(e, "ETX_UNCERTAIN", [proj, secret, helperPath]);
          assert.match(e.message, /checkpoints/i);
          return true;
        }
      );
      assert.equal(flipOnSecondCall, 1);
      // Restore files for the real-helper E2E checks below
      await fsp.writeFile(mathEsmPath, mathEsmSrc, "utf-8");
      await fsp.writeFile(opsEsmPath, opsEsmSrc, "utf-8");
    } finally {
      fsp.rename = origRename2;
    }

    // Also verify runTask mid-batch failure sanitizes and rolls back via real executeEditFilesBatch
    const freshMathSha = sha256(Buffer.from(mathEsmSrc, "utf-8"));
    const freshOpsSha = sha256(Buffer.from(opsEsmSrc, "utf-8"));
    const freshArgs = {
      files: [
        { path: "src/math.mjs", expected_sha256: freshMathSha.slice(0, 16), target: "* 1", replacement: "* 2" },
        { path: "src/ops.mjs", expected_sha256: freshOpsSha, target: "a - b", replacement: "a + b" },
      ],
    };
    const origRename3 = fsp.rename;
    let r3Hit = false;
    fsp.rename = async function patchedRename3(src, dst) {
      if (!r3Hit && path.resolve(dst) === path.resolve(opsEsmPath)) {
        r3Hit = true;
        throw new Error(`SECRET_RENAME_PATH_${proj}`);
      }
      return await origRename3.call(this, src, dst);
    };
    try {
      await assert.rejects(
        () => srvTask.runTask({ args: freshArgs, getLiveState: makeLive, checkpointsDir }),
        (e) => {
          assertCleanErr(e, "ETX_ROLLED_BACK", [proj, secret, "SECRET_RENAME_PATH"]);
          return true;
        }
      );
      assert.equal(r3Hit, true);
      assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc);
      assert.equal(await fsp.readFile(opsEsmPath, "utf-8"), opsEsmSrc);
    } finally {
      fsp.rename = origRename3;
    }
    console.log("[PASS] 3. runTask guards, single-flight, _taskGuard, races, rollback, and error sanitization");

    // 5. Real compiled GmhProjectTest.exe end-to-end synthetic ESM & CJS checks
    if (process.platform === "win32" && process.arch === "x64" && isSupportedNode2414() && fs.existsSync(CSC_PATH)) {
      _setProjectTestHooksForTest(null);
      const realBinDir = path.join(runDir, "real-bin");
      const realTmpDir = path.join(runDir, "build-tmp");
      await fsp.mkdir(realTmpDir, { recursive: true });
      const { exePath: realHelper, sha256: realSha } = buildRealProjectTestHelper(realBinDir, realTmpDir);

      // ESM 2-file edit: failed candidate -> zero write; passing candidate -> commits & run() passes
      const realEsmCfg = {
        ...baseCfg,
        helperPath: realHelper,
        sha256: realSha,
        allowTaskEdits: true,
      };
      const realEsmSrv = createProjectTestServer("real-esm", realEsmCfg);
      const badEsmFix = {
        files: [
          { path: "src/math.mjs", expected_sha256: freshMathSha.slice(0, 16), target: "* 1", replacement: "* 3" },
          { path: "src/ops.mjs", expected_sha256: freshOpsSha, target: "a - b", replacement: "a + b" },
        ],
      };
      const rEsmFail = await realEsmSrv.runTask({ args: badEsmFix, getLiveState: makeLive, checkpointsDir });
      assert.deepEqual(rEsmFail, { status: "failed", passed: 1, failed: 1 });
      assert.equal(await fsp.readFile(mathEsmPath, "utf-8"), mathEsmSrc, "failed real ESM candidate must not write disk");
      assert.equal(await fsp.readFile(opsEsmPath, "utf-8"), opsEsmSrc);

      const rEsmPass = await realEsmSrv.runTask({ args: freshArgs, getLiveState: makeLive, checkpointsDir });
      assert.deepEqual(rEsmPass, { status: "passed", passed: 2, failed: 0 });
      assert.ok((await fsp.readFile(mathEsmPath, "utf-8")).includes("* 2"));
      assert.ok((await fsp.readFile(opsEsmPath, "utf-8")).includes("a + b"));
      assert.equal(await fsp.readFile(entryEsmPath, "utf-8"), entryEsmSrc, "entry file must remain untouched");
      assert.deepEqual(await realEsmSrv.run({ getLiveState: makeLive }), { status: "passed", passed: 2, failed: 0 });

      // CJS end-to-end: failed candidate -> zero write; passing candidate -> commits & run() passes
      const entryCjsPath = path.join(proj, "tests/calc.test.cjs");
      const calcCjsPath = path.join(proj, "src/calc.cjs");
      const entryCjsSrc =
        "const test = require('node:test');\n" +
        "const assert = require('node:assert/strict');\n" +
        "const { calc } = require('../src/calc.cjs');\n" +
        "test('cjs calc', () => { assert.equal(calc(6, 7), 13); });\n";
      const calcCjsSrc = "module.exports = { calc: (a, b) => a - b };\n";
      await fsp.writeFile(entryCjsPath, entryCjsSrc, "utf-8");
      await fsp.writeFile(calcCjsPath, calcCjsSrc, "utf-8");
      const entryCjsSha = sha256(Buffer.from(entryCjsSrc, "utf-8"));
      const calcCjsSha = sha256(Buffer.from(calcCjsSrc, "utf-8"));

      const realCjsSrv = createProjectTestServer("real-cjs", {
        enabled: true,
        transport: "builtin_test",
        toolPrefix: "verify__",
        helperPath: realHelper,
        sha256: realSha,
        root: proj,
        entry: "tests/calc.test.cjs",
        entrySha256: entryCjsSha,
        files: ["src/calc.cjs"],
        allowTaskGrant: true,
        allowTaskEdits: true,
      });
      const rCjsFail = await realCjsSrv.runTask({
        args: { files: [{ path: "src/calc.cjs", expected_sha256: calcCjsSha.slice(0, 16), target: "a - b", replacement: "a * b" }] },
        getLiveState: makeLive,
        checkpointsDir,
      });
      assert.deepEqual(rCjsFail, { status: "failed", passed: 0, failed: 1 });
      assert.equal(await fsp.readFile(calcCjsPath, "utf-8"), calcCjsSrc);

      const rCjsPass = await realCjsSrv.runTask({
        args: { files: [{ path: "src/calc.cjs", expected_sha256: calcCjsSha, target: "a - b", replacement: "a + b" }] },
        getLiveState: makeLive,
        checkpointsDir,
      });
      assert.deepEqual(rCjsPass, { status: "passed", passed: 1, failed: 0 });
      assert.ok((await fsp.readFile(calcCjsPath, "utf-8")).includes("a + b"));
      assert.deepEqual(await realCjsSrv.run({ getLiveState: makeLive }), { status: "passed", passed: 1, failed: 0 });

      // Real helper race: file changed between baseline capture and post-test recheck (deterministic via fs hook)
      const origRealOpen = fsp.open.bind(fsp);
      let openHits = 0;
      let raceMutated = false;
      const calcNowSha = sha256(await fsp.readFile(calcCjsPath));
      _setProjectTestHooksForTest({
        fs: {
          opendir: fsp.opendir.bind(fsp),
          lstat: fsp.lstat.bind(fsp),
          realpath: fsp.realpath.bind(fsp),
          open: async (p, flags) => {
            if (path.resolve(p) === path.resolve(calcCjsPath)) {
              openHits++;
              // Passes 1 & 2 of baseline read = 2 opens; mutate right before post-test recheck (open #3)
              if (openHits === 3 && !raceMutated) {
                raceMutated = true;
                await fsp.writeFile(calcCjsPath, "module.exports = { calc: (a, b) => a + b + 0 };\n", "utf-8");
              }
            }
            return await origRealOpen(p, flags);
          },
        },
      });
      const realRaceSrv = createProjectTestServer("real-race", {
        enabled: true,
        transport: "builtin_test",
        toolPrefix: "verify__",
        helperPath: realHelper,
        sha256: realSha,
        root: proj,
        entry: "tests/calc.test.cjs",
        entrySha256: entryCjsSha,
        files: ["src/calc.cjs"],
        allowTaskGrant: false,
        allowTaskEdits: true,
      });
      await assert.rejects(
        () =>
          realRaceSrv.runTask({
            args: { files: [{ path: "src/calc.cjs", expected_sha256: calcNowSha.slice(0, 16), target: "a + b", replacement: "b + a" }] },
            getLiveState: makeLive,
            checkpointsDir,
          }),
        (e) => {
          assertCleanErr(e, "ESNAPSHOT", [proj, realHelper, realSha]);
          return true;
        }
      );
      assert.equal(raceMutated, true);
      assert.ok((await fsp.readFile(calcCjsPath, "utf-8")).includes("a + b + 0"), "external concurrent edit must be preserved");
      console.log("[PASS] 4. real compiled GmhProjectTest.exe E2E ESM + CJS + race checks");
    } else {
      console.log("[SKIP] 4. real helper E2E (requires win32 x64 Node >= 24.14 and csc.exe)");
    }

    console.log("ALL S11 PROJECT-TASK SCOPE TESTS PASSED!");
  } finally {
    _setProjectTestHooksForTest(null);
    await fsp.rm(runDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error("PROJECT TASK SCOPE TEST FAILED:", err);
  process.exit(1);
});
