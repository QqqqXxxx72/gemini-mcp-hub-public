// Standalone offline tests for client/windows/GmhProjectTest.cs, project-test-runner.js,
// and scripts/build-windows-syntax.ps1 -ProjectTest.
// Runs directly via: node test/project-test-helper.test.mjs
// Skips cleanly on non-Windows hosts or when Framework64 csc.exe is unavailable.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const BUILD_SCRIPT = path.join(ROOT, "scripts", "build-windows-syntax.ps1");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s7-win-test");
const CSC_PATH = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe";
const MAX_STDIN_BYTES = 262144;

function isSupportedNode2414() {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(process.versions.node || ""));
  if (!m) return false;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  return major > 24 || (major === 24 && minor >= 14);
}

if (process.platform !== "win32" || process.arch !== "x64") {
  console.log("SKIP: project-test-helper test requires win32 x64 (current=" + process.platform + " " + process.arch + ")");
  process.exit(0);
}
if (!isSupportedNode2414()) {
  console.log("SKIP: project-test-helper test requires Node >=24.14 (current=" + process.versions.node + ")");
  process.exit(0);
}
if (!fs.existsSync(CSC_PATH)) {
  console.log("SKIP: Framework64 csc.exe not found at " + CSC_PATH);
  process.exit(0);
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function getShell() {
  const pwsh = spawnSync("pwsh", ["-NoProfile", "-Command", "exit 0"], { shell: false });
  return pwsh.status === 0 ? "pwsh" : "powershell.exe";
}

function runBuild(shellExe, outDir, extraArgs = []) {
  return spawnSync(
    shellExe,
    ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", BUILD_SCRIPT, ...extraArgs, "-OutputDirectory", outDir],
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
    child.stdin.on("error", () => {});

    hardTimer = setTimeout(() => {
      try { child.kill(); } catch {}
      reject(new Error("Helper exceeded hard timeout " + hardTimeoutMs + "ms"));
    }, hardTimeoutMs);

    if (killAfterMs > 0) {
      killTimer = setTimeout(() => {
        killedByTest = true;
        try { child.kill(); } catch {}
      }, killAfterMs);
    }

    const buf = Buffer.isBuffer(inputBytes) ? inputBytes : Buffer.from(String(inputBytes ?? ""), "utf8");
    if (holdStdinOpenMs > 0) {
      if (buf.length > 0) child.stdin.write(buf);
      stdinTimer = setTimeout(() => { try { child.stdin.end(); } catch {} }, holdStdinOpenMs);
    } else {
      child.stdin.end(buf);
    }

    child.on("error", (err) => {
      clearTimeout(hardTimer); clearTimeout(killTimer); clearTimeout(stdinTimer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(hardTimer); clearTimeout(killTimer); clearTimeout(stdinTimer);
      resolve({
        pid: child.pid,
        code,
        killedByTest,
        wallMs: Math.round((performance.now() - start) * 100) / 100,
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    });
  });
}

function payload(entry, modules) {
  return Buffer.from(JSON.stringify({ entry, modules }), "utf8");
}

function getSddlHash(shellExe, targetPath) {
  const esc = targetPath.replace(/'/g, "''");
  const r = spawnSync(
    shellExe,
    ["-NoProfile", "-Command", `$s=(Get-Acl -LiteralPath '${esc}').Sddl; [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Replace('-','').ToLowerInvariant()`],
    { encoding: "utf8", shell: false, timeout: 15000 }
  );
  assert.equal(r.status, 0);
  return r.stdout.trim();
}

async function main() {
  const shellExe = getShell();
  const csProjTest = path.join(ROOT, "client", "windows", "GmhProjectTest.cs");
  const runnerJs = path.join(ROOT, "client", "windows", "project-test-runner.js");
  assert.ok(fs.existsSync(csProjTest), "Missing client/windows/GmhProjectTest.cs");
  assert.ok(fs.existsSync(runnerJs), "Missing client/windows/project-test-runner.js");

  await fsp.mkdir(SCRATCH_BASE, { recursive: true });
  const runDir = await fsp.mkdtemp(path.join(SCRATCH_BASE, "pt-"));
  const ptOut = path.join(runDir, "pt-bin");
  const synOut = path.join(runDir, "syn-bin");
  const marker = path.join(runDir, "must-not-exist.marker");
  const scratchAclBefore = getSddlHash(shellExe, path.join(ROOT, "project", "_scratch"));
  const nodeAclBefore = getSddlHash(shellExe, process.execPath);

  let passed = 0;
  const ok = (n) => { passed++; console.log("PASS " + n); };

  try {
    // 1. Build GmhProjectTest.exe via -ProjectTest and verify SHA-256 + single binary output
    const ptBuild = runBuild(shellExe, ptOut, ["-ProjectTest"]);
    assert.equal(ptBuild.status, 0, "ProjectTest build failed:\n" + ptBuild.stdout + "\n" + ptBuild.stderr);
    assert.deepEqual(fs.readdirSync(ptOut), ["GmhProjectTest.exe"]);
    const helperExe = path.join(ptOut, "GmhProjectTest.exe");
    const ptHashMatch = ptBuild.stdout.match(/SHA256=([0-9a-f]{64})/);
    assert.ok(ptHashMatch, "Missing SHA256 line:\n" + ptBuild.stdout);
    assert.equal(ptHashMatch[1], sha256File(helperExe));
    ok("build.project_test_exe_and_sha256");

    // 2. Default build produces GmhSyntaxCheck.exe WITHOUT any project-test code/runner
    const synBuild = runBuild(shellExe, synOut);
    assert.equal(synBuild.status, 0, "Syntax build failed:\n" + synBuild.stdout + "\n" + synBuild.stderr);
    assert.deepEqual(fs.readdirSync(synOut), ["GmhSyntaxCheck.exe"]);
    const synExe = path.join(synOut, "GmhSyntaxCheck.exe");
    const synBytes = fs.readFileSync(synExe);
    const synLatin1 = synBytes.toString("latin1");
    assert.ok(!synLatin1.includes("gmh-mem:///"), "GmhSyntaxCheck.exe must not contain project-test runner");
    assert.ok(!synLatin1.includes("GmhProjectTest.runner.js"), "GmhSyntaxCheck.exe must not embed runner resource");
    assert.ok(!synLatin1.includes("RESULT "), "GmhSyntaxCheck.exe must not contain project-test RESULT protocol");
    ok("build.syntax_exe_isolated_no_project_test_entry");

    // 3. Multi-file ESM pass + describe/it suites + node:assert + node:assert/strict
    const esmModules = (opsBody) => [
      {
        path: "tests/unit.test.mjs",
        source:
          "import { describe, it, test } from 'node:test';\n" +
          "import assert from 'node:assert/strict';\n" +
          "import legacyAssert from 'node:assert';\n" +
          "import { compute } from '../src/math.mjs';\n" +
          "describe('math suite', () => {\n" +
          "  it('adds and multiplies', () => { assert.equal(compute(3, 4, 6), 42); });\n" +
          "  it('legacy assert works', () => { legacyAssert.strictEqual(compute(1, 2, 5), 15); });\n" +
          "});\n" +
          "test('zero case', () => { assert.equal(compute(5, -5, 9), 0); });\n",
      },
      { path: "src/math.mjs", source: "import { add, mul } from './sub/ops.mjs';\nexport function compute(x, y, z) { return mul(add(x, y), z); }\n" },
      { path: "src/sub/ops.mjs", source: opsBody },
    ];

    const rEsmPass = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/unit.test.mjs", esmModules("export const add=(a,b)=>a+b;\nexport const mul=(a,b)=>a*b;\n")));
    assert.equal(rEsmPass.code, 0, "stderr=" + JSON.stringify(rEsmPass.stderr) + " stdout=" + JSON.stringify(rEsmPass.stdout));
    assert.equal(rEsmPass.stdout, "");
    assert.equal(rEsmPass.stderr, "RESULT 3 0\n");
    ok("esm.multi_file_describe_and_assert_pass");

    // 4. Implementation change flips fail -> pass (same entry)
    const rBuggy = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/unit.test.mjs", esmModules("export const add=(a,b)=>a-b;\nexport const mul=(a,b)=>a*b;\n")));
    assert.equal(rBuggy.code, 1);
    assert.equal(rBuggy.stdout, "");
    assert.equal(rBuggy.stderr, "RESULT 0 3\n");
    ok("esm.impl_buggy_fail_result_0_3");

    // 5. CommonJS multi-file pass & fail
    const cjsModules = (op) => [
      {
        path: "tests/unit.test.cjs",
        source:
          "const test = require('node:test');\n" +
          "const assert = require('node:assert/strict');\n" +
          "const legacyAssert = require('node:assert');\n" +
          "const { compute } = require('../src/math.cjs');\n" +
          "test('cjs ok', () => { assert.equal(compute(2, 3), 5); });\n" +
          "test('cjs legacy', () => { legacyAssert.strictEqual(compute(4, 5), 9); });\n",
      },
      { path: "src/math.cjs", source: `module.exports = { compute: (a, b) => a ${op} b };\n` },
    ];
    const rCjsPass = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/unit.test.cjs", cjsModules("+")));
    assert.equal(rCjsPass.code, 0, "stderr=" + JSON.stringify(rCjsPass.stderr));
    assert.equal(rCjsPass.stdout, "");
    assert.equal(rCjsPass.stderr, "RESULT 2 0\n");
    const rCjsFail = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/unit.test.cjs", cjsModules("-")));
    assert.equal(rCjsFail.code, 1);
    assert.equal(rCjsFail.stdout, "");
    assert.equal(rCjsFail.stderr, "RESULT 0 2\n");
    ok("cjs.multi_file_pass_and_fail");

    // 6. Dual module format denial matrix (ESM and CJS reject unlisted/missing/builtin/URL/query/hash/encoded)
    const blockedSpecifiers = [
      "../src/does-not-exist.mjs",
      "../src/unlisted.mjs",
      "node:fs",
      "node:http",
      "node:child_process",
      "node:module",
      "file:///C:/Windows/System32/drivers/etc/hosts",
      "https://example.com/evil.mjs",
      "data:text/javascript,export default 1",
      "../src/math.mjs?cache=1",
      "../src/math.mjs#frag",
      "..%2fsrc%2fmath.mjs",
      "gmh-mem:///src/math.mjs",
    ];
    for (const spec of blockedSpecifiers) {
      const rE = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/t.mjs", [
        { path: "tests/t.mjs", source: `import ${JSON.stringify(spec)};\n` },
        { path: "src/math.mjs", source: "export const x = 1;\n" },
      ]));
      assert.equal(rE.code, 2, `ESM should reject ${spec}, got ${rE.code} stderr=${JSON.stringify(rE.stderr)}`);
      assert.equal(rE.stdout, "");
      assert.equal(rE.stderr, "ERROR\n");

      const rC = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/t.cjs", [
        { path: "tests/t.cjs", source: `require(${JSON.stringify(spec)});\n` },
        { path: "src/math.cjs", source: "module.exports = { x: 1 };\n" },
      ]));
      assert.equal(rC.code, 2, `CJS should reject ${spec}, got ${rC.code} stderr=${JSON.stringify(rC.stderr)}`);
      assert.equal(rC.stdout, "");
      assert.equal(rC.stderr, "ERROR\n");
    }
    ok("security.dual_esm_cjs_module_denial_matrix");

    // 7. Defense-in-depth: getBuiltinModule fs write & spawn blocked; no marker created
    const rWriteProbe = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/t.mjs", [{
      path: "tests/t.mjs",
      source:
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\n" +
        `test('no write', () => { const fs = process.getBuiltinModule('node:fs'); let c='NO'; try { fs.writeFileSync(${JSON.stringify(marker)}, 'X'); } catch (e) { c = e.code; } assert.equal(c, 'ERR_ACCESS_DENIED'); });\n` +
        "test('no spawn', () => { const cp = process.getBuiltinModule('node:child_process'); let c='NO'; try { cp.spawnSync(process.execPath, ['-v']); } catch (e) { c = e.code; } assert.equal(c, 'ERR_ACCESS_DENIED'); });\n",
    }]));
    assert.equal(rWriteProbe.code, 0);
    assert.equal(rWriteProbe.stderr, "RESULT 2 0\n");
    assert.equal(fs.existsSync(marker), false);
    ok("security.permission_blocks_fs_and_spawn");

    // 8. Injection resilience (quotes, backticks, template expr, unicode, __proto__ key inside source string!)
    const trickySource =
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\n" +
      "test('injection safe', () => { const s = \"`\\\"; process.exit(99); ${1+1} 中文\"; assert.ok(s.includes('中文')); });\n";
    const rInj = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/t.mjs", [{ path: "tests/t.mjs", source: trickySource }]));
    assert.equal(rInj.code, 0);
    assert.equal(rInj.stderr, "RESULT 1 0\n");
    ok("security.base64_runner_no_injection");

    // 9. Strict TAP rejections: empty tests, skip, todo, stdout noise, spoofed summary, mismatch exitCode, top-level throw
    const tapBadCases = [
      ["zero_tests", "import 'node:test';\n"],
      ["skip_test", "import test from 'node:test';\ntest('s', { skip: true }, () => {});\n"],
      ["todo_test", "import test from 'node:test';\ntest('t', { todo: true }, () => {});\n"],
      ["stdout_noise_before_tap", "import test from 'node:test';\nconsole.log('NOISE');\ntest('a', () => {});\n"],
      ["spoofed_tap_stdout", "console.log('TAP version 13\\nok 1 - fake\\n  ---\\n  duration_ms: 0.1\\n  type: \\'test\\'\\n  ...\\n1..1\\n# tests 1\\n# suites 0\\n# pass 1\\n# fail 0\\n# cancelled 0\\n# skipped 0\\n# todo 0\\n# duration_ms 0.1');\n"],
      ["spoofed_dup_summary", "import test from 'node:test';\ntest('a', () => { console.log('# pass 99'); });\n"],
      ["top_level_throw", "throw new Error('SECRET_THROW_XYZ');\n"],
      ["stderr_leak", "import test from 'node:test';\ntest('a', () => {});\nprocess.stderr.write('LEAK_STDERR');\n"],
      ["exit_code_mismatch", "import test from 'node:test';\ntest('a', () => { process.exitCode = 1; });\n"],
    ];
    for (const [label, src] of tapBadCases) {
      const r = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/t.mjs", [{ path: "tests/t.mjs", source: src }]));
      assert.equal(r.code, 2, `Expected exit 2 for ${label}, got ${r.code} stderr=${JSON.stringify(r.stderr)} stdout=${JSON.stringify(r.stdout)}`);
      assert.equal(r.stdout, "", `Expected empty stdout for ${label}`);
      assert.equal(r.stderr, "ERROR\n", `Expected ERROR\\n for ${label}, got ${JSON.stringify(r.stderr)}`);
    }
    ok("protocol.strict_tap_rejects_empty_skip_todo_spoof_leak");

    // 9b. JobMemoryLimit (256 MiB) prevents 320 MiB allocation from succeeding
    const rOom = await runHelper(helperExe, [process.execPath, "5000"], payload("tests/t.mjs", [{
      path: "tests/t.mjs",
      source: "import test from 'node:test';\ntest('oom', () => { const a = []; for (let i=0;i<20;i++) a.push(Buffer.alloc(16*1024*1024, i+1)); });\n",
    }]));
    assert.ok(
      (rOom.code === 1 && rOom.stderr === "RESULT 0 1\n") || (rOom.code === 2 && rOom.stderr === "ERROR\n"),
      `Unexpected OOM outcome: code=${rOom.code} stderr=${JSON.stringify(rOom.stderr)}`
    );
    assert.equal(rOom.stdout, "");
    ok("limits.job_memory_256m_blocks_320m_alloc");

    // 10. Invalid CLI args & malformed/oversize/duplicate-key/bad-path JSON payloads
    const badArgvList = [
      [],
      [process.execPath],
      [process.execPath, "5000", "extra"],
      [process.execPath, "99"],
      [process.execPath, "10001"],
      [process.execPath, "0100"],
      ["node.exe", "5000"],
      [path.join(process.env.WINDIR || "C:\\Windows", "System32", "cmd.exe"), "5000"],
    ];
    const validP = payload("tests/t.mjs", [{ path: "tests/t.mjs", source: "import test from 'node:test';test('ok',()=>{});\n" }]);
    for (const argv of badArgvList) {
      const r = await runHelper(helperExe, argv, validP);
      assert.equal(r.code, 2, `Expected exit 2 for argv ${JSON.stringify(argv)}`);
      assert.equal(r.stdout, "");
      assert.equal(r.stderr, "ERROR\n");
    }

    const tooManyMods = Array.from({ length: 18 }, (_, i) => ({ path: `src/m${i}.mjs`, source: "export const x=1;\n" }));
    const badPayloads = [
      Buffer.alloc(0),
      Buffer.from("{bad json", "utf8"),
      Buffer.from('{"entry":"tests/t.mjs","entry":"tests/t.mjs","modules":[{"path":"tests/t.mjs","source":""}]}', "utf8"),
      Buffer.from('{"entry":"tests/t.mjs","extra":true,"modules":[{"path":"tests/t.mjs","source":""}]}', "utf8"),
      Buffer.from('{"entry":"tests/t.mjs","modules":[{"path":"tests/t.mjs","source":"","extra":"x"}]}', "utf8"),
      Buffer.from('{"entry":"tests/t.mjs","modules":[{"path":"tests/t.mjs","source":"a","source":"b"}]}', "utf8"),
      Buffer.from('{"entry":"tests/t.mjs","modules":[{"path":"tests/t.mjs","source":""},]}', "utf8"),
      Buffer.from([0xFF, 0xFE, 0x7B, 0x7D]),
      payload("tests/missing.mjs", [{ path: "tests/t.mjs", source: "" }]),
      payload("../escape.mjs", [{ path: "../escape.mjs", source: "" }]),
      payload("tests/t.js", [{ path: "tests/t.js", source: "" }]),
      payload("tests/CON.mjs", [{ path: "tests/CON.mjs", source: "" }]),
      payload("tests/t.mjs", [{ path: "tests/t.mjs", source: "" }, { path: "tests/T.mjs", source: "" }]),
      payload("src/m0.mjs", tooManyMods),
      payload("tests/t.mjs", [{ path: "tests/t.mjs", source: "x".repeat(65537) }]),
      Buffer.concat([Buffer.from('{"entry":"tests/t.mjs","modules":[{"path":"tests/t.mjs","source":"'), Buffer.alloc(MAX_STDIN_BYTES, 65), Buffer.from('"}]}')]),
    ];
    for (let i = 0; i < badPayloads.length; i++) {
      const r = await runHelper(helperExe, [process.execPath, "5000"], badPayloads[i]);
      assert.equal(r.code, 2, `Expected exit 2 for badPayload[${i}], got ${r.code} stderr=${JSON.stringify(r.stderr)}`);
      assert.equal(r.stdout, "");
      assert.equal(r.stderr, "ERROR\n");
    }
    ok("protocol.invalid_args_and_json_payloads_rejected");

    // 11. Timeout exit 3 (both stalled stdin and slow async test)
    const rToStdin = await runHelper(helperExe, [process.execPath, "150"], validP, { holdStdinOpenMs: 2000 });
    assert.equal(rToStdin.code, 3);
    assert.equal(rToStdin.stdout, "");
    assert.equal(rToStdin.stderr, "TIMEOUT\n");

    const rToTest = await runHelper(helperExe, [process.execPath, "600"], payload("tests/t.mjs", [{
      path: "tests/t.mjs",
      source: "import test from 'node:test';\ntest('hang', async () => { await new Promise((r) => setTimeout(r, 5000)); });\n",
    }]));
    assert.equal(rToTest.code, 3);
    assert.equal(rToTest.stdout, "");
    assert.equal(rToTest.stderr, "TIMEOUT\n");
    ok("timeout.stalled_stdin_and_slow_test_exit3");

    // 12. Kill helper mid-flight terminates live child node.exe via KILL_ON_JOB_CLOSE
    const slowP = payload("tests/t.mjs", [{
      path: "tests/t.mjs",
      source: "import test from 'node:test';\ntest('hang', async () => { await new Promise((r) => setTimeout(r, 8000)); });\n",
    }]);
    const slowFile = path.join(runDir, "slow-payload.json");
    fs.writeFileSync(slowFile, slowP);
    const liveKillScript = `
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = '${helperExe.replace(/'/g, "''")}'
$psi.Arguments = '"${process.execPath.replace(/'/g, "''")}" 8000'
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$p = [System.Diagnostics.Process]::Start($psi)
$b = [System.IO.File]::ReadAllBytes('${slowFile.replace(/'/g, "''")}')
$p.StandardInput.BaseStream.Write($b, 0, $b.Length)
$p.StandardInput.BaseStream.Close()
$kids = @()
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt 3000 -and -not $p.HasExited) {
  $f = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($p.Id) AND Name = 'node.exe'" | ForEach-Object { [int]$_.ProcessId })
  if ($f.Count -gt 0) { $kids = $f; break }
  Start-Sleep -Milliseconds 15
}
$p.Kill()
$p.WaitForExit(3000) | Out-Null
$alive = @()
if ($kids.Count -gt 0) {
  Start-Sleep -Milliseconds 250
  foreach ($k in $kids) {
    try { if (-not [System.Diagnostics.Process]::GetProcessById($k).HasExited) { $alive += $k } } catch {}
  }
}
Write-Output ("OBS=" + ($kids -join ','))
Write-Output ("ALIVE=" + ($alive -join ','))
`;
    const lk = spawnSync(shellExe, ["-NoProfile", "-Command", liveKillScript], { encoding: "utf8", shell: false, timeout: 15000 });
    assert.equal(lk.status, 0);
    const obs = (lk.stdout.match(/OBS=([^\r\n]*)/)?.[1] || "").trim();
    const alive = (lk.stdout.match(/ALIVE=([^\r\n]*)/)?.[1] || "").trim();
    assert.ok(obs.length > 0, "Expected to observe live child node.exe PID before kill");
    assert.equal(alive, "", "Child node.exe survived helper kill: " + alive);
    ok("cancel.kill_helper_kills_live_node_child");

    // 13. Minimal env ignores poisoned NODE_OPTIONS
    const rEnv = await runHelper(helperExe, [process.execPath, "5000"], validP, {
      env: { ...process.env, NODE_OPTIONS: "--nonexistent-poison-flag", S7_SECRET: "NO_LEAK" },
    });
    assert.equal(rEnv.code, 0);
    assert.equal(rEnv.stderr, "RESULT 1 0\n");
    ok("security.minimal_env_ignores_node_options");

    // 14. ACL invariance
    assert.equal(getSddlHash(shellExe, path.join(ROOT, "project", "_scratch")), scratchAclBefore);
    assert.equal(getSddlHash(shellExe, process.execPath), nodeAclBefore);
    ok("security.acl_unchanged");

    console.log("SUMMARY: passed=" + passed);
  } finally {
    await fsp.rm(runDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    assert.equal(fs.existsSync(runDir), false);
  }
}

main().catch((err) => {
  console.error("FAIL:", err && err.stack ? err.stack : err);
  process.exit(1);
});
