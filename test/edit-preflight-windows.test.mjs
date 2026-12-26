// S6 contract integration tests: real Windows AppContainer helper + executeTool
// with state.preflightEdits="json-js" and state.windowsSyntaxCheck.
// Builds GmhSyntaxCheck.exe into a unique isolated scratch directory under
// project/_scratch/s6-contract/ when running on Windows with Framework64 csc.exe.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import fsSync from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { listCheckpoints } from "../client/checkpoints.mjs";
import { setDiagnosticsRunnerForTest } from "../client/diagnostics.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s6-contract");
const CSC_PATH = path.join(
  process.env.WINDIR || "C:\\Windows",
  "Microsoft.NET",
  "Framework64",
  "v4.0.30319",
  "csc.exe"
);
const BUILD_SCRIPT = path.join(ROOT, "scripts", "build-windows-syntax.ps1");
const HAS_WIN_CSC = process.platform === "win32" && fsSync.existsSync(CSC_PATH) && fsSync.existsSync(BUILD_SCRIPT);

async function makeScratchDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, prefix));
}

async function buildHelperInto(outDir) {
  const psArgs = ["-NoProfile", "-File", BUILD_SCRIPT, "-OutputDirectory", outDir];
  let stdout = "";
  try {
    ({ stdout } = await execFileAsync("pwsh", psArgs, { cwd: ROOT, windowsHide: true, timeout: 60_000 }));
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
    ({ stdout } = await execFileAsync("powershell.exe", psArgs, { cwd: ROOT, windowsHide: true, timeout: 60_000 }));
  }
  const outMatch = stdout.match(/^OUTPUT=(.+)$/m);
  const hashMatch = stdout.match(/^SHA256=([0-9a-f]{64})$/im);
  assert.ok(outMatch && hashMatch, `Unexpected build script output:\n${stdout}`);
  return {
    helperPath: outMatch[1].trim(),
    sha256: hashMatch[1].trim().toLowerCase(),
  };
}

async function snapshotCheckpoints(checkpointsDir) {
  const list = await listCheckpoints({ checkpointsDir, limit: 200 });
  return list.map((item) => item.id);
}

async function expectPreflightFailure(label, fn, { forbidden = [] } = {}) {
  let msg = "";
  let failed = false;
  try {
    const res = await fn();
    if (res && res.ok === false) {
      failed = true;
      msg = String(res.text || "");
    }
  } catch (err) {
    failed = true;
    msg = String(err?.message || err);
  }
  assert.equal(failed, true, `${label}: expected preflight rejection`);
  assert.match(msg, /^\[PREFLIGHT\]|Error:\s*\[PREFLIGHT\]/i, `${label}: missing [PREFLIGHT] prefix in: ${msg}`);
  for (const secret of forbidden) {
    if (secret) {
      assert.ok(!msg.includes(secret), `${label}: error leaked forbidden value '${secret}': ${msg}`);
    }
  }
  return msg;
}

async function main() {
  if (!HAS_WIN_CSC) {
    console.log("[SKIP] S6 Windows preflight integration skipped (non-Windows or Framework64 csc.exe missing)");
    return;
  }

  const tmpDir = await makeScratchDir("run-");
  const binDir = path.join(tmpDir, "trusted-bin");
  const wsDir = path.join(tmpDir, "ws");
  const chkDir = path.join(tmpDir, "checkpoints");
  const sideEffectMjs = path.join(tmpDir, "side-effect-mjs.marker");
  const sideEffectCjs = path.join(tmpDir, "side-effect-cjs.marker");
  const verifyMarker = path.join(tmpDir, "verify-ran.marker");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(chkDir, { recursive: true });

  const secretSentinel = "S6_PREFLIGHT_SECRET_774411";
  const helperCfg = await buildHelperInto(binDir);
  const workspaces = [{ path: wsDir, enabled: true, readOnly: false }];
  const state = {
    mode: "auto",
    workspaces,
    localWorkspaces: workspaces,
    checkpointsDir: chkDir,
    disableHostCommands: true,
    allowProjectDiagnostics: true,
    preflightEdits: "json-js",
    windowsSyntaxCheck: helperCfg,
  };

  setDiagnosticsRunnerForTest(() => {
    throw new Error("diagnostics execChecker fallback is strictly forbidden during preflight");
  });

  try {
    // Verify system_info exposes normalized preflightEdits without leaking helperPath/sha256
    const sysRes = await executeTool("system_info", {}, state);
    assert.equal(sysRes.ok, true);
    const sysObj = JSON.parse(sysRes.text);
    assert.equal(sysObj.preflightEdits, "json-js");
    assert.equal(sysObj.windowsSyntaxCheckEnabled, true);
    assert.equal(sysObj.hostShellIsolated, false);
    assert.ok(!sysRes.text.includes(helperCfg.helperPath));
    assert.ok(!sysRes.text.includes(helperCfg.sha256));

    // Seed valid fixtures
    const pkgPath = path.join(wsDir, "package.json");
    const origPkg = JSON.stringify({ name: "s6-fixture", type: "module" }, null, 2) + "\n";
    const origJsonPath = path.join(wsDir, "data.json");
    const origJson = '{"ok": true}\n';
    const origMjsPath = path.join(wsDir, "app.mjs");
    const origMjs = "export const value = 1;\n";
    const origTxtPath = path.join(wsDir, "note.txt");
    const origTxt = "initial note\n";
    await fs.writeFile(pkgPath, origPkg, "utf-8");
    await fs.writeFile(origJsonPath, origJson, "utf-8");
    await fs.writeFile(origMjsPath, origMjs, "utf-8");
    await fs.writeFile(origTxtPath, origTxt, "utf-8");

    // 1. Valid writes & edits pass preflight, and side-effect JS code is NEVER executed
    const validBomJson = `\uFEFF{"valid": true, "n": 1}\n`;
    const wJson = await executeTool("write_file", { path: "bom.json", content: validBomJson }, state);
    assert.equal(wJson.ok, true, wJson.text);

    const sideEffectMjsCode = `import fs from "node:fs";\nfs.writeFileSync(${JSON.stringify(sideEffectMjs)}, "RAN");\nexport const safe = 1;\n`;
    const wMjs = await executeTool("write_file", { path: "side.mjs", content: sideEffectMjsCode }, state);
    assert.equal(wMjs.ok, true, wMjs.text);

    const sideEffectCjsCode = `const fs = require("node:fs");\nfs.writeFileSync(${JSON.stringify(sideEffectCjs)}, "RAN");\nmodule.exports = { safe: 1 };\n`;
    const wCjs = await executeTool("write_file", { path: "side.cjs", content: sideEffectCjsCode }, state);
    assert.equal(wCjs.ok, true, wCjs.text);

    const wJs = await executeTool("write_file", { path: "typed.js", content: "export const sum = (a, b) => a + b;\n" }, state);
    assert.equal(wJs.ok, true, wJs.text);

    const eMjs = await executeTool(
      "edit_file",
      { path: "app.mjs", target: "export const value = 1;", replacement: "export const value = 2;" },
      state
    );
    assert.equal(eMjs.ok, true, eMjs.text);
    const updatedMjs = await fs.readFile(origMjsPath, "utf-8");
    assert.equal(updatedMjs, "export const value = 2;\n");

    assert.equal(fsSync.existsSync(sideEffectMjs), false, "Preflight must never execute .mjs source code");
    assert.equal(fsSync.existsSync(sideEffectCjs), false, "Preflight must never execute .cjs source code");

    // 2. Invalid writes/edits/mixed batch leave disk and checkpoints untouched, with redacted [PREFLIGHT] errors
    const badForbidden = [
      secretSentinel,
      helperCfg.helperPath,
      helperCfg.sha256,
      wsDir,
      binDir,
      "GmhSyntaxCheck.exe",
    ];

    const chkBeforeBadWriteJson = await snapshotCheckpoints(chkDir);
    await expectPreflightFailure(
      "write_file invalid .json",
      () => executeTool("write_file", { path: "data.json", content: `{"broken": "${secretSentinel}",}` }, state),
      { forbidden: badForbidden }
    );
    assert.equal(await fs.readFile(origJsonPath, "utf-8"), origJson);
    assert.deepEqual(await snapshotCheckpoints(chkDir), chkBeforeBadWriteJson);

    const chkBeforeBadNewMjs = await snapshotCheckpoints(chkDir);
    const badMjsMsg = await expectPreflightFailure(
      "write_file invalid .mjs",
      () =>
        executeTool(
          "write_file",
          { path: "broken.mjs", content: `const tok = "${secretSentinel}";\nexport const bad = ;\n` },
          state
        ),
      { forbidden: badForbidden }
    );
    assert.match(badMjsMsg, /2/, `Expected line number 2 in JS preflight error: ${badMjsMsg}`);
    assert.equal(fsSync.existsSync(path.join(wsDir, "broken.mjs")), false);
    assert.deepEqual(await snapshotCheckpoints(chkDir), chkBeforeBadNewMjs);

    // Invalid edit_file with verify command even when disableHostCommands=false: verify MUST NOT execute
    const chkBeforeBadEdit = await snapshotCheckpoints(chkDir);
    const verifyCmd = `node -e "require('fs').writeFileSync(${JSON.stringify(verifyMarker)}, 'RAN')"`;
    await expectPreflightFailure(
      "edit_file invalid .mjs with verify",
      () =>
        executeTool(
          "edit_file",
          {
            path: "app.mjs",
            target: "export const value = 2;",
            replacement: `export const value = ; // ${secretSentinel}`,
            verify: verifyCmd,
          },
          { ...state, disableHostCommands: false }
        ),
      { forbidden: badForbidden }
    );
    assert.equal(await fs.readFile(origMjsPath, "utf-8"), updatedMjs);
    assert.deepEqual(await snapshotCheckpoints(chkDir), chkBeforeBadEdit);
    assert.equal(fsSync.existsSync(verifyMarker), false, "Rejected preflight must never run verify");

    // Mixed edit_files_batch: candidate 1 valid (.txt), candidate 2 invalid (.mjs) -> zero writes, zero checkpoints
    const chkBeforeBatch = await snapshotCheckpoints(chkDir);
    const batchMsg = await expectPreflightFailure(
      "edit_files_batch mixed valid+invalid",
      () =>
        executeTool(
          "edit_files_batch",
          {
            files: [
              { path: "note.txt", target: "initial note", replacement: "SHOULD_NOT_LAND" },
              { path: "app.mjs", target: "export const value = 2;", replacement: `const x = "${secretSentinel}";\nexport const bad = ;` },
            ],
          },
          state
        ),
      { forbidden: badForbidden }
    );
    assert.match(batchMsg, /#2|\b2\b/, `Expected candidate index 2 in batch error: ${batchMsg}`);
    assert.equal(await fs.readFile(origTxtPath, "utf-8"), origTxt);
    assert.equal(await fs.readFile(origMjsPath, "utf-8"), updatedMjs);
    assert.deepEqual(await snapshotCheckpoints(chkDir), chkBeforeBatch);

    // Same-batch package.json + .js must be conservatively rejected with zero writes/checkpoints
    const chkBeforePkgJs = await snapshotCheckpoints(chkDir);
    await expectPreflightFailure(
      "edit_files_batch package.json + .js",
      () =>
        executeTool(
          "edit_files_batch",
          {
            files: [
              { path: "package.json", target: '"module"', replacement: '"commonjs"' },
              { path: "typed.js", target: "export const sum = (a, b) => a + b;", replacement: "module.exports = (a, b) => a + b;" },
            ],
          },
          state
        ),
      { forbidden: badForbidden }
    );
    assert.equal(await fs.readFile(pkgPath, "utf-8"), origPkg);
    assert.equal(await fs.readFile(path.join(wsDir, "typed.js"), "utf-8"), "export const sum = (a, b) => a + b;\n");
    assert.deepEqual(await snapshotCheckpoints(chkDir), chkBeforePkgJs);

    // 3. Tampered helper sha256 fails closed with zero fallback, zero writes, zero checkpoints, zero leaks
    const badHash = helperCfg.sha256 === "0".repeat(64) ? "1".repeat(64) : "0".repeat(64);
    const chkBeforeTamper = await snapshotCheckpoints(chkDir);
    await expectPreflightFailure(
      "write_file with mismatched helper sha256",
      () =>
        executeTool(
          "write_file",
          { path: "tamper.mjs", content: "export const ok = 1;\n" },
          { ...state, windowsSyntaxCheck: { helperPath: helperCfg.helperPath, sha256: badHash } }
        ),
      { forbidden: [...badForbidden, badHash] }
    );
    assert.equal(fsSync.existsSync(path.join(wsDir, "tamper.mjs")), false);
    assert.deepEqual(await snapshotCheckpoints(chkDir), chkBeforeTamper);

    console.log("[PASS] S6 Windows preflight integration (json-js, real AppContainer helper, zero fallback/side-effects)");
  } finally {
    setDiagnosticsRunnerForTest(null);
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
