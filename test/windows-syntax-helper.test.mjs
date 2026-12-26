// Standalone offline tests for client/windows/GmhSyntaxCheck.cs and scripts/build-windows-syntax.ps1.
// Runs directly via: node test/windows-syntax-helper.test.mjs
// Skips cleanly on non-Windows hosts or when Framework64 csc.exe is unavailable.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const HELPER_SRC = path.join(ROOT, "client", "windows", "GmhSyntaxCheck.cs");
const BUILD_SCRIPT = path.join(ROOT, "scripts", "build-windows-syntax.ps1");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s4-win");
const CSC_PATH = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe";
const MAX_INPUT_BYTES = 262144;

if (process.platform !== "win32") {
  console.log("SKIP: windows-syntax-helper test requires win32 (current=" + process.platform + ")");
  process.exit(0);
}
if (!fs.existsSync(CSC_PATH)) {
  console.log("SKIP: Framework64 csc.exe not found at " + CSC_PATH);
  process.exit(0);
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function getShellForBuild() {
  const pwsh = spawnSync("pwsh", ["-NoProfile", "-Command", "exit 0"], { shell: false });
  if (pwsh.status === 0) return "pwsh";
  return "powershell.exe";
}

function runBuild(shellExe, outDir) {
  return spawnSync(
    shellExe,
    ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", BUILD_SCRIPT, "-OutputDirectory", outDir],
    { encoding: "utf8", shell: false, timeout: 60000 }
  );
}

function runHelper(helperPath, args, inputBytes, { env = process.env, holdStdinOpenMs = 0, killAfterMs = 0, hardTimeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const start = performance.now();
    const child = spawn(helperPath, args, { shell: false, env, stdio: ["pipe", "pipe", "pipe"] });
    const outChunks = [];
    const errChunks = [];
    let killedByTest = false;
    let hardTimer = null;
    let killTimer = null;
    let stdinTimer = null;

    child.stdout.on("data", (c) => outChunks.push(c));
    child.stderr.on("data", (c) => errChunks.push(c));
    child.stdin.on("error", () => {}); // Expected EPIPE on early rejection (e.g., >256 KiB or bad args)

    hardTimer = setTimeout(() => {
      try { child.kill(); } catch {}
      reject(new Error("Helper test exceeded hard timeout " + hardTimeoutMs + "ms"));
    }, hardTimeoutMs);

    if (killAfterMs > 0) {
      killTimer = setTimeout(() => {
        killedByTest = true;
        try { child.kill(); } catch {}
      }, killAfterMs);
    }

    if (inputBytes !== null && inputBytes !== undefined) {
      if (holdStdinOpenMs > 0) {
        if (inputBytes.length > 0) child.stdin.write(inputBytes);
        stdinTimer = setTimeout(() => {
          try { child.stdin.end(); } catch {}
        }, holdStdinOpenMs);
      } else {
        child.stdin.end(inputBytes);
      }
    } else if (holdStdinOpenMs > 0) {
      stdinTimer = setTimeout(() => {
        try { child.stdin.end(); } catch {}
      }, holdStdinOpenMs);
    } else {
      child.stdin.end();
    }

    child.on("error", (err) => {
      clearTimeout(hardTimer);
      clearTimeout(killTimer);
      clearTimeout(stdinTimer);
      reject(err);
    });

    child.on("close", (code, signal) => {
      clearTimeout(hardTimer);
      clearTimeout(killTimer);
      clearTimeout(stdinTimer);
      resolve({
        pid: child.pid,
        code,
        signal,
        killedByTest,
        wallMs: Math.round((performance.now() - start) * 100) / 100,
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    });
  });
}

function buildPaddedValidEsm(exactBytes, errOnLine2 = false) {
  const parts = ["export const header = 1;\n"];
  if (errOnLine2) parts.push("export const broken = ;\n");
  const filler = "// pad_line_0123456789abcdef\n";
  let len = Buffer.byteLength(parts.join(""), "utf8");
  while (len + filler.length < exactBytes - 20) {
    parts.push(filler);
    len += filler.length;
  }
  parts.push("export const end=1;");
  len = Buffer.byteLength(parts.join(""), "utf8");
  if (len < exactBytes) parts.push(" ".repeat(exactBytes - len));
  return Buffer.from(parts.join(""), "utf8");
}

function buildSlowParseValidEsm(targetBytes = 258000) {
  // Valid pure JS containing thousands of Unicode property regex literals:
  // legitimately keeps V8's static parser busy well past 150ms without executing code.
  const out = [];
  let bytes = 0;
  let i = 0;
  while (bytes < targetBytes - 64) {
    const line = `export const r${i}=/^(?:\\p{L}|\\p{N}|_){1,50}$/u;\n`;
    if (bytes + line.length > targetBytes) break;
    out.push(line);
    bytes += line.length;
    i++;
  }
  return Buffer.from(out.join(""), "utf8");
}

function getSddlHash(shellExe, targetPath) {
  const escaped = targetPath.replace(/'/g, "''");
  const r = spawnSync(
    shellExe,
    ["-NoProfile", "-Command", `$s=(Get-Acl -LiteralPath '${escaped}').Sddl; [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Replace('-','').ToLowerInvariant()`],
    { encoding: "utf8", shell: false, timeout: 15000 }
  );
  assert.equal(r.status, 0, "Failed to read ACL SDDL for " + targetPath);
  return r.stdout.trim();
}

function listChildNodePids(shellExe, parentPid) {
  const r = spawnSync(
    shellExe,
    ["-NoProfile", "-Command", `@(Get-CimInstance Win32_Process -Filter "ParentProcessId = ${parentPid} AND Name = 'node.exe'" | ForEach-Object { $_.ProcessId }) -join ','`],
    { encoding: "utf8", shell: false, timeout: 10000 }
  );
  if (r.status !== 0 || !r.stdout.trim()) return [];
  return r.stdout.trim().split(",").map((s) => Number(s.trim())).filter((n) => n > 0);
}

async function main() {
  const shellExe = getShellForBuild();
  assert.ok(fs.existsSync(HELPER_SRC), "Missing client/windows/GmhSyntaxCheck.cs");
  assert.ok(fs.existsSync(BUILD_SCRIPT), "Missing scripts/build-windows-syntax.ps1");

  // Static hygiene checks on source & build script
  const csText = fs.readFileSync(HELPER_SRC, "utf8");
  const psText = fs.readFileSync(BUILD_SCRIPT, "utf8");
  assert.ok(!/project[\\/]_scratch/i.test(csText), "Production CS must not reference scratch dir");
  assert.ok(!/CreateAppContainerProfile/i.test(csText), "Must not persist AppContainer profile");
  assert.ok(!/UseShellExecute\s*=\s*true/i.test(csText), "Must not use ShellExecute");
  assert.ok(/\/noconfig/i.test(psText), "Build script must disable implicit csc.rsp via /noconfig");
  assert.ok(/OutputDirectory/i.test(psText), "Build script must accept explicit -OutputDirectory");
  assert.ok(/0x0002000D/i.test(csText), "Helper must use PROC_THREAD_ATTRIBUTE_JOB_LIST (0x0002000D)");
  assert.ok(!/AssignProcessToJobObject/i.test(csText), "Helper must assign Job atomically at process creation without post-create fallback");
  assert.ok(!/JoinQuietly/.test(csText), "Helper must not ignore thread join results");

  await fsp.mkdir(SCRATCH_BASE, { recursive: true });
  const runDir = await fsp.mkdtemp(path.join(SCRATCH_BASE, "helper-test-"));
  const buildOut = path.join(runDir, "build-out");
  const nonEmptyOut = path.join(runDir, "non-empty");
  const sentinelMarker = path.join(runDir, "must-not-execute.marker");

  const scratchAclBefore = getSddlHash(shellExe, path.join(ROOT, "project", "_scratch"));
  const nodeAclBefore = getSddlHash(shellExe, process.execPath);

  let passed = 0;
  function ok(name) {
    passed++;
    console.log("PASS " + name);
  }

  try {
    // 1. Build script rejects missing -OutputDirectory
    const missRes = spawnSync(
      shellExe,
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", BUILD_SCRIPT],
      { encoding: "utf8", shell: false, timeout: 15000 }
    );
    assert.notEqual(missRes.status, 0, "Build script must fail when -OutputDirectory is missing");
    ok("build.reject_missing_output_directory");

    // 2. Build script rejects non-empty directory without overwriting existing file
    fs.mkdirSync(nonEmptyOut, { recursive: true });
    const existingFile = path.join(nonEmptyOut, "keep.txt");
    fs.writeFileSync(existingFile, "KEEP");
    const nonEmptyRes = runBuild(shellExe, nonEmptyOut);
    assert.notEqual(nonEmptyRes.status, 0, "Build script must reject non-empty directory");
    assert.equal(fs.readFileSync(existingFile, "utf8"), "KEEP");
    assert.ok(!fs.existsSync(path.join(nonEmptyOut, "GmhSyntaxCheck.exe")));
    ok("build.reject_non_empty_output_directory");

    // 3. Build script compiles GmhSyntaxCheck.exe into a fresh directory and prints matching SHA-256
    const buildRes = runBuild(shellExe, buildOut);
    assert.equal(buildRes.status, 0, "Build failed:\n" + buildRes.stdout + "\n" + buildRes.stderr);
    const helperExe = path.join(buildOut, "GmhSyntaxCheck.exe");
    assert.ok(fs.existsSync(helperExe), "Compiled GmhSyntaxCheck.exe missing");
    const dirItems = fs.readdirSync(buildOut);
    assert.deepEqual(dirItems, ["GmhSyntaxCheck.exe"], "Output dir must contain only GmhSyntaxCheck.exe, got " + dirItems.join(","));
    const actualHash = sha256File(helperExe);
    const hashMatch = buildRes.stdout.match(/SHA256=([0-9a-fA-F]{64})/);
    assert.ok(hashMatch, "Build script must print SHA256=<64 hex>:\n" + buildRes.stdout);
    assert.equal(hashMatch[1].toLowerCase(), actualHash);
    ok("build.compile_and_sha256_match");

    // 4. Valid ESM & CJS
    const rEsmOk = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.from("export const a = 1;\nexport default a + 2;\n", "utf8"));
    assert.equal(rEsmOk.code, 0, "stderr=" + rEsmOk.stderr);
    assert.equal(rEsmOk.stdout, "");
    assert.equal(rEsmOk.stderr, "");
    ok("syntax.esm_valid");

    const rCjsOk = await runHelper(helperExe, [process.execPath, "commonjs", "5000"], Buffer.from("'use strict';\nmodule.exports = require('node:path').sep;\n", "utf8"));
    assert.equal(rCjsOk.code, 0, "stderr=" + rCjsOk.stderr);
    assert.equal(rCjsOk.stdout, "");
    assert.equal(rCjsOk.stderr, "");
    ok("syntax.cjs_valid");

    // 5. Syntax error line numbers & zero source leak
    const rEsmErr = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.from("export const a = 1;\nexport const b = 2;\nexport const c = 3;\nexport const d = 4;\nexport const e = 5;\nexport const f = 6;\nexport const SECRET_VAR_99 = ;\n", "utf8"));
    assert.equal(rEsmErr.code, 1);
    assert.equal(rEsmErr.stdout, "");
    assert.equal(rEsmErr.stderr, "SYNTAX 7\n");
    ok("syntax.esm_error_line7_no_leak");

    const rCjsErr = await runHelper(helperExe, [process.execPath, "commonjs", "5000"], Buffer.from("'use strict';\nconst x = 1;\nconst y = 2;\nconst z = 3;\nconst badSecret = (1 + 2;\n", "utf8"));
    assert.equal(rCjsErr.code, 1);
    assert.equal(rCjsErr.stdout, "");
    assert.equal(rCjsErr.stderr, "SYNTAX 5\n");
    ok("syntax.cjs_error_line5_no_leak");

    // 6. Module vs CommonJS semantics
    const rEsmInCjs = await runHelper(helperExe, [process.execPath, "commonjs", "5000"], Buffer.from("export const x = 1;\n", "utf8"));
    assert.equal(rEsmInCjs.code, 1);
    assert.equal(rEsmInCjs.stderr, "SYNTAX 1\n");
    const octal = Buffer.from("const n = 077;\nmodule.exports = n;\n", "utf8");
    const rOctEsm = await runHelper(helperExe, [process.execPath, "module", "5000"], octal);
    const rOctCjs = await runHelper(helperExe, [process.execPath, "commonjs", "5000"], octal);
    assert.equal(rOctEsm.code, 1);
    assert.equal(rOctEsm.stderr, "SYNTAX 1\n");
    assert.equal(rOctCjs.code, 0);
    assert.equal(rOctCjs.stderr, "");
    ok("syntax.module_vs_commonjs_semantics");

    // 7. UTF-8 Chinese valid & error line 4 without leaking Chinese or source
    const rZhOk = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.from("// 中文注释\nexport const 消息 = '你好，世界';\n", "utf8"));
    assert.equal(rZhOk.code, 0);
    assert.equal(rZhOk.stdout, "");
    assert.equal(rZhOk.stderr, "");
    const rZhErr = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.from("// 中文第1行\nexport const 标题 = '机密测试';\nexport const 数值 = 42;\nexport const 秘密词 = ;\n", "utf8"));
    assert.equal(rZhErr.code, 1);
    assert.equal(rZhErr.stdout, "");
    assert.equal(rZhErr.stderr, "SYNTAX 4\n");
    ok("syntax.utf8_chinese_valid_and_line4_no_leak");

    // 8. Static-only: valid JS that would write file / exit 99 / throw if executed
    const escapedMarker = JSON.stringify(sentinelMarker);
    const rStaticEsm = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.from(`import fs from 'node:fs';\nfs.writeFileSync(${escapedMarker}, 'EXEC');\nprocess.exit(99);\nthrow new Error('BOOM');\n`, "utf8"));
    const rStaticCjs = await runHelper(helperExe, [process.execPath, "commonjs", "5000"], Buffer.from(`const fs = require('node:fs');\nfs.writeFileSync(${escapedMarker}, 'EXEC');\nprocess.exit(99);\nthrow new Error('BOOM');\n`, "utf8"));
    assert.equal(rStaticEsm.code, 0);
    assert.equal(rStaticCjs.code, 0);
    assert.equal(fs.existsSync(sentinelMarker), false, "Static check must never execute source code");
    ok("security.static_only_no_execution");

    // 9. Environment isolation (poisoned NODE_OPTIONS & secret env var must not affect check)
    const poisonedEnv = { ...process.env, NODE_OPTIONS: "--nonexistent-poison-flag", S4_TEST_SECRET: "MUST_NOT_LEAK" };
    const rEnv = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.from("export const clean = 1;\n", "utf8"), { env: poisonedEnv });
    assert.equal(rEnv.code, 0);
    assert.equal(rEnv.stdout, "");
    assert.equal(rEnv.stderr, "");
    ok("security.minimal_env_ignores_node_options");

    // 10. Pipe capacity / large input & exact boundary (192 KiB valid, 192 KiB early error, 256 KiB exact, 256 KiB + 1 reject)
    const r192Ok = await runHelper(helperExe, [process.execPath, "module", "5000"], buildPaddedValidEsm(196608, false));
    assert.equal(r192Ok.code, 0);
    assert.equal(r192Ok.stdout, "");
    assert.equal(r192Ok.stderr, "");
    const r192Err = await runHelper(helperExe, [process.execPath, "module", "5000"], buildPaddedValidEsm(196608, true));
    assert.equal(r192Err.code, 1);
    assert.equal(r192Err.stderr, "SYNTAX 2\n");
    const r256Exact = await runHelper(helperExe, [process.execPath, "module", "5000"], buildPaddedValidEsm(MAX_INPUT_BYTES, false));
    assert.equal(r256Exact.code, 0);
    assert.equal(r256Exact.stderr, "");
    const r256Over = await runHelper(helperExe, [process.execPath, "module", "5000"], buildPaddedValidEsm(MAX_INPUT_BYTES + 1, false));
    assert.equal(r256Over.code, 2);
    assert.equal(r256Over.stdout, "");
    assert.equal(r256Over.stderr, "ERROR\n");
    ok("limits.pipe_192k_exact_256k_and_over_cap");

    // 10a. Empty JS file (0 bytes WITH clean EOF) is valid syntax in both ESM and CommonJS
    const rEmptyEsm = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.alloc(0));
    assert.equal(rEmptyEsm.code, 0, "Expected exit 0 for empty ESM with EOF, got " + rEmptyEsm.code + " stderr=" + JSON.stringify(rEmptyEsm.stderr));
    assert.equal(rEmptyEsm.stdout, "");
    assert.equal(rEmptyEsm.stderr, "");
    const rEmptyCjs = await runHelper(helperExe, [process.execPath, "commonjs", "5000"], Buffer.alloc(0));
    assert.equal(rEmptyCjs.code, 0, "Expected exit 0 for empty CJS with EOF, got " + rEmptyCjs.code + " stderr=" + JSON.stringify(rEmptyCjs.stderr));
    assert.equal(rEmptyCjs.stdout, "");
    assert.equal(rEmptyCjs.stderr, "");
    ok("syntax.empty_input_with_eof_valid");

    // 10b. Output cap overflow (150 KiB single-line syntax error causes Node stderr > 64 KiB -> must fail closed exit 2!)
    const longSingleLineErr = Buffer.from('export const a = "' + "x".repeat(150000) + '"; const bad = ;\n', "utf8");
    const rOutOverflow = await runHelper(helperExe, [process.execPath, "module", "5000"], longSingleLineErr);
    assert.equal(rOutOverflow.code, 2, "Expected exit 2 on stderr >64 KiB overflow, got " + rOutOverflow.code + " stderr=" + JSON.stringify(rOutOverflow.stderr));
    assert.equal(rOutOverflow.stdout, "");
    assert.equal(rOutOverflow.stderr, "ERROR\n");
    ok("limits.output_cap_overflow_exit2");

    // 10c. Source line containing fake "SyntaxError:" text does not spoof line number or leak content
    const spoofJs = Buffer.from("export const a = 1;\nconst s = \"SyntaxError: spoofed line 99\";\nexport const bad = ;\n", "utf8");
    const rSpoof = await runHelper(helperExe, [process.execPath, "module", "5000"], spoofJs);
    assert.equal(rSpoof.code, 1);
    assert.equal(rSpoof.stdout, "");
    assert.equal(rSpoof.stderr, "SYNTAX 3\n");
    ok("protocol.spoof_text_no_leak_exact_line");

    // 11. Invalid arguments (exact 3-arg strict protocol)
    const badArgCases = [
      ["no_args", []],
      ["two_args", [process.execPath, "module"]],
      ["extra_arg", [process.execPath, "module", "5000", "extra"]],
      ["bad_kind_eval", [process.execPath, "eval", "5000"]],
      ["bad_kind_upper", [process.execPath, "MODULE", "5000"]],
      ["bad_kind_ws", [process.execPath, "module ", "5000"]],
      ["timeout_99", [process.execPath, "module", "99"]],
      ["timeout_30001", [process.execPath, "module", "30001"]],
      ["timeout_leading_zero", [process.execPath, "module", "0100"]],
      ["timeout_negative", [process.execPath, "module", "-500"]],
      ["timeout_alpha", [process.execPath, "module", "abc"]],
      ["relative_node", ["node.exe", "module", "5000"]],
      ["wrong_exe_cmd", [path.join(process.env.WINDIR || "C:\\Windows", "System32", "cmd.exe"), "module", "5000"]],
      ["missing_node", [path.join(runDir, "node.exe"), "module", "5000"]],
      ["unc_node", ["\\\\localhost\\c$\\Windows\\System32\\node.exe", "module", "5000"]],
      ["ads_node", [process.execPath + ":stream", "module", "5000"]],
      ["device_node", ["\\\\?\\" + process.execPath, "module", "5000"]],
    ];
    for (const [label, argv] of badArgCases) {
      const r = await runHelper(helperExe, argv, Buffer.from("export const a=1;\n", "utf8"));
      assert.equal(r.code, 2, `Expected exit 2 for ${label}, got ${r.code} stderr=${JSON.stringify(r.stderr)}`);
      assert.equal(r.stdout, "", `Expected empty stdout for ${label}`);
      assert.equal(r.stderr, "ERROR\n", `Expected ERROR\\n for ${label}, got ${JSON.stringify(r.stderr)}`);
    }
    ok("protocol.invalid_arguments_all_exit2");

    // 12. Timeout via stalled stdin (no EOF within timeoutMs=150, both non-empty and 0-byte stalled)
    const rToStdin = await runHelper(helperExe, [process.execPath, "module", "150"], Buffer.from("export const a=1;\n", "utf8"), { holdStdinOpenMs: 2000 });
    assert.equal(rToStdin.code, 3, "Expected exit 3 on stdin timeout, got " + rToStdin.code + " stderr=" + JSON.stringify(rToStdin.stderr));
    assert.equal(rToStdin.stdout, "");
    assert.equal(rToStdin.stderr, "TIMEOUT\n");
    assert.ok(rToStdin.wallMs < 1500, "Timeout took too long: " + rToStdin.wallMs + "ms");
    const rToEmptyStdin = await runHelper(helperExe, [process.execPath, "module", "150"], Buffer.alloc(0), { holdStdinOpenMs: 2000 });
    assert.equal(rToEmptyStdin.code, 3, "Expected exit 3 on stalled 0-byte stdin, got " + rToEmptyStdin.code + " stderr=" + JSON.stringify(rToEmptyStdin.stderr));
    assert.equal(rToEmptyStdin.stdout, "");
    assert.equal(rToEmptyStdin.stderr, "TIMEOUT\n");
    ok("timeout.stalled_stdin_and_empty_no_eof_exit3");

    // 13. Real timeout during node.exe execution (pure valid complex Unicode regex JS within 256 KiB)
    const slowJs = buildSlowParseValidEsm(258000);
    const rToNode = await runHelper(helperExe, [process.execPath, "module", "100"], slowJs);
    assert.equal(rToNode.code, 3, "Expected exit 3 on slow parse timeout=100ms, got " + rToNode.code + " wallMs=" + rToNode.wallMs + " stderr=" + JSON.stringify(rToNode.stderr));
    assert.equal(rToNode.stdout, "");
    assert.equal(rToNode.stderr, "TIMEOUT\n");
    assert.equal(listChildNodePids(shellExe, rToNode.pid).length, 0);
    ok("timeout.node_parse_exit3");

    // 14. Active kill of helper (cancellation) leaves no orphan node.exe child
    const rKillStdin = await runHelper(helperExe, [process.execPath, "module", "5000"], Buffer.from("export const a=1;\n", "utf8"), { holdStdinOpenMs: 5000, killAfterMs: 120 });
    assert.equal(rKillStdin.killedByTest, true);
    assert.equal(listChildNodePids(shellExe, rKillStdin.pid).length, 0);
    ok("cancel.kill_helper_no_orphan");

    // 14b. Catch a LIVE child node.exe while GmhSyntaxCheck.exe is parsing slowJs, kill the helper, and verify KILL_ON_JOB_CLOSE kills child!
    const slowJsFile = path.join(runDir, "slow-cancel-input.mjs");
    fs.writeFileSync(slowJsFile, slowJs);
    const liveKillScript = `
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = '${helperExe.replace(/'/g, "''")}'
$psi.Arguments = '"${process.execPath.replace(/'/g, "''")}" module 5000'
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$p = [System.Diagnostics.Process]::Start($psi)
$bytes = [System.IO.File]::ReadAllBytes('${slowJsFile.replace(/'/g, "''")}')
$p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
$p.StandardInput.BaseStream.Close()
$childPids = @()
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt 2000 -and -not $p.HasExited) {
  $found = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($p.Id) AND Name = 'node.exe'" | ForEach-Object { [int]$_.ProcessId })
  if ($found.Count -gt 0) { $childPids = $found; break }
  Start-Sleep -Milliseconds 10
}
$p.Kill()
$p.WaitForExit(3000) | Out-Null
$alive = @()
if ($childPids.Count -gt 0) {
  Start-Sleep -Milliseconds 200
  foreach ($cp in $childPids) {
    try {
      $proc = [System.Diagnostics.Process]::GetProcessById($cp)
      if (-not $proc.HasExited) { $alive += $cp }
    } catch {}
  }
}
Write-Output ("OBSERVED=" + ($childPids -join ','))
Write-Output ("ALIVE=" + ($alive -join ','))
`;
    const lkRes = spawnSync(shellExe, ["-NoProfile", "-Command", liveKillScript], { encoding: "utf8", shell: false, timeout: 15000 });
    assert.equal(lkRes.status, 0, "live kill check script failed: " + lkRes.stderr);
    const obsMatch = lkRes.stdout.match(/OBSERVED=([^\r\n]*)/);
    const aliveMatch = lkRes.stdout.match(/ALIVE=([^\r\n]*)/);
    const observed = obsMatch && obsMatch[1].trim() ? obsMatch[1].trim().split(",") : [];
    const aliveAfter = aliveMatch && aliveMatch[1].trim() ? aliveMatch[1].trim().split(",") : [];
    if (observed.length > 0) {
      assert.deepEqual(aliveAfter, [], "Child node.exe survived helper kill (KILL_ON_JOB_CLOSE failed): " + aliveAfter.join(","));
      ok("cancel.kill_helper_kills_live_node_child");
    } else {
      console.log("INFO cancel.node_exited_before_cim_observed_child");
    }

    // 15. ACL invariance
    const scratchAclAfter = getSddlHash(shellExe, path.join(ROOT, "project", "_scratch"));
    const nodeAclAfter = getSddlHash(shellExe, process.execPath);
    assert.equal(scratchAclAfter, scratchAclBefore, "project/_scratch ACL changed!");
    assert.equal(nodeAclAfter, nodeAclBefore, "node.exe ACL changed!");
    ok("security.acl_unchanged");

    console.log("SUMMARY: passed=" + passed);
  } finally {
    await fsp.rm(runDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    assert.equal(fs.existsSync(runDir), false, "Failed to clean up test scratch dir " + runDir);
  }
}

main().catch((err) => {
  console.error("FAIL:", err && err.stack ? err.stack : err);
  process.exit(1);
});
