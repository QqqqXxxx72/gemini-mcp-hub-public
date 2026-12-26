// Unit & integration tests for:
// 1. OS-native file search acceleration (Everything / Spotlight) & security post-validation
// 2. code_diagnostics (tsc / eslint / ruff) parsers, real subprocesses, readonly mode, timeout/cancel, redaction
// 3. AGENTS.md / local Skills discovery, YAML frontmatter parsing, redaction, caps & RelayHub persistence

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { discoverInitialContext, extractSkillMeta, isContextRelevantPath } from "../client/context-discovery.mjs";
import { runClient } from "../client/index.mjs";
import {
  parseEslintOutput,
  parseNodeCheckError,
  parseRuffOutput,
  parseTscOutput,
  runCodeDiagnostics,
  setDiagnosticsReaddirForTest,
  setDiagnosticsRunnerForTest,
} from "../client/diagnostics.mjs";
import {
  buildEverythingQuery,
  buildSpotlightQuery,
  compileEverythingIpcHelperForTest,
  queryNativeFileIndex,
  resetNativeSearchCachesForTest,
  setNativeSearchRunnerForTest,
} from "../client/fast-search.mjs";
import { fsIndexManager } from "../client/fs-index.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

async function withTempDir(prefix, fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  try {
    // Match the canonical path used by diagnostics even when TEMP is a Windows alias.
    return await fn(await fs.realpath(dir));
  } finally {
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

async function testNativeSearchQueries() {
  assert.equal(buildSpotlightQuery("*.mjs"), "kMDItemFSName == '*.mjs'cd");
  assert.equal(buildSpotlightQuery("worker/**/*.mjs"), "kMDItemFSName == '*.mjs'cd");
  assert.equal(buildSpotlightQuery("relay"), "kMDItemFSName == '*relay*'cd");
  assert.equal(buildSpotlightQuery("it's*file.txt"), "kMDItemFSName == 'it\\'s*file.txt'cd");
  assert.equal(buildSpotlightQuery("dir\\it's_file"), "kMDItemFSName == '*it\\'s_file*'cd");
  assert.equal(buildSpotlightQuery("**"), "kMDItemFSName == '*'");

  const eq1 = buildEverythingQuery("D:\\proj", "worker/**/*.mjs");
  assert.ok(eq1.includes(`path:"${path.join("D:\\proj", "worker")}"`));
  assert.ok(eq1.includes("file:"));
  assert.ok(eq1.includes("*.mjs"));
  assert.ok(eq1.includes("!\\node_modules\\"));
  assert.ok(eq1.includes("!\\.git\\"));
  // Plain substring with slash must NOT push down a root-anchored prefix
  const eqSub = buildEverythingQuery("D:\\proj", "worker/index");
  assert.ok(eqSub.includes('path:"D:\\proj"'));
  assert.ok(!eqSub.includes(`path:"${path.join("D:\\proj", "worker")}"`));
  console.log("[PASS] native search query builders");
  if (process.platform === "win32") {
    await withTempDir("gmh-ev-ipc-compile-", async (dir) => {
      const res = await compileEverythingIpcHelperForTest(dir);
      if (!res.skipped) {
        assert.equal(res.ok, true, "Everything IPC C# helper must compile cleanly with csc.exe");
        console.log("[PASS] Everything IPC C# helper compiles cleanly");
      }
    });
  }
}

async function testNativeSearchValidationAndFallback() {
  await withTempDir("gmh-native-search-", async (root) => {
    const ws = path.join(root, "ws");
    const outside = path.join(root, "outside");
    await fs.mkdir(path.join(ws, "src"), { recursive: true });
    await fs.mkdir(path.join(ws, "node_modules", "pkg"), { recursive: true });
    await fs.mkdir(outside, { recursive: true });

    const validA = path.join(ws, "src", "alpha.mjs");
    const validB = path.join(ws, "src", "beta.mjs");
    const ignored = path.join(ws, "node_modules", "pkg", "dep.mjs");
    const envFile = path.join(ws, ".env");
    const serversFile = path.join(ws, "servers.json");
    const staleFile = path.join(ws, "src", "deleted.mjs");
    const outsideFile = path.join(outside, "escape.mjs");
    await Promise.all([
      fs.writeFile(validA, "export const a = 1;\n"),
      fs.writeFile(validB, "export const b = 2;\n"),
      fs.writeFile(ignored, "export const d = 3;\n"),
      fs.writeFile(envFile, "API_KEY=secret1234567890\n"),
      fs.writeFile(serversFile, "{}\n"),
      fs.writeFile(outsideFile, "export const x = 4;\n"),
    ]);

    const workspaces = [{ path: ws, enabled: true, readOnly: false }];
    const state = { mode: "auto", workspaces, checkpointsDir: path.join(root, "chk") };
    let runnerCalls = 0;

    try {
      resetNativeSearchCachesForTest();
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => {
        runnerCalls++;
        return {
          ok: true,
          backend: "mock_everything",
          paths: [
            validA,
            validA, // duplicate
            validB,
            ignored, // IGNORE_DIRS
            envFile, // sensitive
            serversFile, // sensitive
            staleFile, // nonexistent
            outsideFile, // outside workspace
            path.join(ws, "src"), // directory
          ],
        };
      });

      // Cold search uses native backend + post-validation + truncation
      const r1 = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 1 }, state);
      assert.equal(r1.ok, true);
      assert.equal(runnerCalls, 1);
      assert.ok(r1.text.includes("alpha.mjs"));
      assert.ok(!r1.text.includes("beta.mjs"));
      assert.ok(!r1.text.includes("dep.mjs"));
      assert.ok(!r1.text.includes(".env"));
      assert.ok(!r1.text.includes("servers.json"));
      assert.ok(!r1.text.includes("deleted.mjs"));
      assert.ok(!r1.text.includes("escape.mjs"));
      assert.ok(r1.text.includes("truncated: max_results"));

      // System info exposes backend
      const info = await executeTool("system_info", {}, state);
      const parsedInfo = JSON.parse(info.text);
      assert.equal(parsedInfo.nativeFileIndex.backend, "mock_everything");

      // Native backend returning 0 raw hits triggers empty_fallback -> BFS/fsIndexManager
      fsIndexManager.stopAll();
      let fallbackCalled = 0;
      setNativeSearchRunnerForTest(async () => {
        fallbackCalled++;
        return { ok: true, backend: "mock_empty", paths: [] };
      });
      const rEmptyNative = await queryNativeFileIndex({
        startPath: ws,
        realRoots: [ws],
        pattern: "*.mjs",
        matchPath: (_rel, base) => base.endsWith(".mjs"),
        maxResults: 10,
      });
      assert.equal(rEmptyNative.ok, false);
      assert.equal(rEmptyNative.reason, "empty_fallback");
      const rEmptyFallback = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 10 }, state);
      assert.equal(rEmptyFallback.ok, true);
      assert.ok(fallbackCalled >= 2);
      assert.ok(rEmptyFallback.text.includes("alpha.mjs") && rEmptyFallback.text.includes("beta.mjs"));

      // Native backend miss falls back cleanly to fsIndexManager / BFS
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => {
        runnerCalls++;
        return { ok: false, backend: "none", paths: [] };
      });
      const r2 = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 10 }, state);
      assert.equal(r2.ok, true);
      assert.equal(runnerCalls, 2);
      assert.ok(r2.text.includes("alpha.mjs") && r2.text.includes("beta.mjs"));
      assert.ok(!r2.text.includes("dep.mjs"));

      // Warm fsIndexManager takes precedence over native backend
      const callsBeforeWarm = runnerCalls;
      const r3 = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 10 }, state);
      assert.equal(r3.ok, true);
      assert.equal(runnerCalls, callsBeforeWarm, "Warm fsIndexManager should skip native backend");
      assert.ok(r3.text.includes("alpha.mjs") && r3.text.includes("beta.mjs"));

      // Also verify search_batch find path works with native backend
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => ({
        ok: true,
        backend: "mock_spotlight",
        paths: [validA, outsideFile, envFile],
      }));
      const rBatch = await executeTool(
        "search_batch",
        { queries: [{ type: "find", pattern: "*.mjs", path: "." }] },
        state
      );
      assert.equal(rBatch.ok, true);
      assert.ok(rBatch.text.includes("alpha.mjs"));
      assert.ok(!rBatch.text.includes("escape.mjs"));
      assert.ok(!rBatch.text.includes(".env"));
    } finally {
      setNativeSearchRunnerForTest(null);
      resetNativeSearchCachesForTest();
      stopToolsSubsystem();
    }
  });
  // P2-02: Native search fallback when candidates exist but all fail existence/filter validation, plus cancel & budget
  await withTempDir("gmh-native-p202-", async (root) => {
    const ws = path.join(root, "ws");
    const outside = path.join(root, "outside");
    await fs.mkdir(path.join(ws, "src"), { recursive: true });
    await fs.mkdir(path.join(ws, "node_modules", "pkg"), { recursive: true });
    await fs.mkdir(outside, { recursive: true });
    const files = [];
    for (let i = 1; i <= 6; i++) {
      const fp = path.join(ws, "src", `mod${i}.mjs`);
      await fs.writeFile(fp, `export const v${i} = ${i};\n`);
      files.push(fp);
    }
    const ignored = path.join(ws, "node_modules", "pkg", "dep.mjs");
    const envFile = path.join(ws, ".env");
    const bakFile = path.join(ws, "servers.json.bak");
    const txtFile = path.join(ws, "src", "note.txt");
    const outsideFile = path.join(outside, "escape.mjs");
    await Promise.all([
      fs.writeFile(ignored, "export const d = 1;\n"),
      fs.writeFile(envFile, "API_KEY=secret1234567890\n"),
      fs.writeFile(bakFile, "{}\n"),
      fs.writeFile(txtFile, "hello\n"),
      fs.writeFile(outsideFile, "export const e = 1;\n"),
    ]);

    const workspaces = [{ path: ws, enabled: true, readOnly: false }];
    const state = { mode: "auto", workspaces, checkpointsDir: path.join(root, "chk") };
    const ghost = path.join(ws, "src", "ghost.mjs");
    try {
      // Reference normal FS search result (native disabled)
      resetNativeSearchCachesForTest();
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => ({ ok: false, backend: "none", paths: [] }));
      const refRes = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 20 }, state);
      assert.equal(refRes.ok, true);
      const refLines = refRes.text.split("\n").filter((l) => l.endsWith(".mjs")).sort();
      assert.equal(refLines.length, 6);

      // 1) All nonexistent candidate -> must fall back and find all 6 files
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => ({ ok: true, backend: "mock_stale", paths: [ghost] }));
      const qStale = await queryNativeFileIndex({
        startPath: ws,
        realRoots: [ws],
        pattern: "*.mjs",
        matchPath: (_rel, base) => base.endsWith(".mjs"),
        maxResults: 20,
      });
      assert.equal(qStale.ok, false);
      assert.equal(qStale.reason, "validated_empty_fallback");
      const rStale = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 20 }, state);
      assert.equal(rStale.ok, true);
      assert.deepEqual(rStale.text.split("\n").filter((l) => l.endsWith(".mjs")).sort(), refLines);

      // 2) All filtered candidates (sensitive, ignored dir, outside root, dir, wrong extension) -> must fall back
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => ({
        ok: true,
        backend: "mock_filtered",
        paths: [ignored, envFile, bakFile, outsideFile, path.join(ws, "src"), txtFile],
      }));
      const rFiltered = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 20 }, state);
      assert.equal(rFiltered.ok, true);
      assert.deepEqual(rFiltered.text.split("\n").filter((l) => l.endsWith(".mjs")).sort(), refLines);

      // 3) Mixed valid + invalid -> returns only valid without spurious fallback, respects max_results
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => ({
        ok: true,
        backend: "mock_mixed",
        paths: [ghost, envFile, files[0], files[0], files[1], outsideFile],
      }));
      const rMixed = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 1 }, state);
      assert.equal(rMixed.ok, true);
      assert.ok(rMixed.text.includes("mod1.mjs"));
      assert.ok(!rMixed.text.includes("mod2.mjs"));
      assert.ok(rMixed.text.includes("truncated: max_results"));

      // 4) Cancelled AbortSignal during native query must NOT restart fallback scan
      fsIndexManager.stopAll();
      const ac = new AbortController();
      setNativeSearchRunnerForTest(async () => {
        ac.abort();
        return { ok: true, backend: "mock_abort", paths: [ghost] };
      });
      const rCancelled = await executeTool(
        "find_files",
        { path: ".", pattern: "*.mjs", max_results: 20 },
        { ...state, signal: ac.signal }
      );
      assert.equal(rCancelled.ok, false);
      assert.match(rCancelled.text, /cancelled/i);

      // 5) Budget exhausted during native query must NOT restart fallback scan
      fsIndexManager.stopAll();
      setNativeSearchRunnerForTest(async () => {
        await new Promise((r) => setTimeout(r, 25));
        return { ok: true, backend: "mock_budget", paths: [ghost] };
      });
      const rBudget = await queryNativeFileIndex({
        startPath: ws,
        realRoots: [ws],
        pattern: "*.mjs",
        matchPath: (_rel, base) => base.endsWith(".mjs"),
        maxResults: 20,
        deadline: Date.now() + 5,
      });
      assert.equal(rBudget.ok, false);
      assert.equal(rBudget.budgetExhausted, true);
      assert.equal(rBudget.reason, "timeout");
    } finally {
      setNativeSearchRunnerForTest(null);
      resetNativeSearchCachesForTest();
      stopToolsSubsystem();
    }
  });
  console.log("[PASS] native search validation, truncation, warm precedence & fallback");
}

async function testDiagnosticsParsersAndSubprocess() {
  // 1. Parser unit tests
  const tscOut = [
    "src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.",
    ".env(1,1): error TS1005: Should be filtered as sensitive.",
    "src/util.ts(3,1): warning TS6133: 'x' is declared but its value is never read.",
  ].join("\n");
  const tscParsed = parseTscOutput(tscOut, "D:\\proj");
  assert.equal(tscParsed.length, 2);
  assert.equal(tscParsed[0].code, "TS2322");
  assert.equal(tscParsed[0].severity, "error");
  assert.equal(tscParsed[0].source, "tsc");
  assert.equal(tscParsed[1].severity, "warning");

  const eslintJson = JSON.stringify([
    {
      filePath: "D:\\proj\\src\\a.js",
      messages: [
        { line: 4, column: 2, severity: 2, ruleId: "no-unused-vars", message: "Unused var" },
        { line: 9, column: 1, severity: 1, ruleId: "no-console", message: "Unexpected console" },
      ],
    },
    {
      filePath: "D:\\proj\\.env",
      messages: [{ line: 1, column: 1, severity: 2, ruleId: "x", message: "Sensitive" }],
    },
  ]);
  const eslintParsed = parseEslintOutput(eslintJson, "D:\\proj");
  assert.equal(eslintParsed.length, 2);
  assert.equal(eslintParsed[0].file, "src/a.js");
  assert.equal(eslintParsed[0].severity, "error");
  assert.equal(eslintParsed[1].severity, "warning");

  const ruffJson = JSON.stringify([
    {
      filename: "D:\\proj\\main.py",
      location: { row: 7, column: 3 },
      code: "F401",
      message: "Unused import",
    },
    {
      filename: "D:\\proj\\main.py",
      location: { row: 10, column: 1 },
      code: "W291",
      message: "Trailing whitespace",
    },
  ]);
  const ruffParsed = parseRuffOutput(ruffJson, "D:\\proj");
  assert.equal(ruffParsed.length, 2);
  assert.equal(ruffParsed[0].severity, "error");
  assert.equal(ruffParsed[1].severity, "warning");

  // 2. Real subprocess execution with mock tsc & eslint scripts + readonly restriction + redaction (P1-01)
  await withTempDir("gmh-diag-", async (ws) => {
    await fs.mkdir(path.join(ws, "node_modules", "typescript", "bin"), { recursive: true });
    await fs.mkdir(path.join(ws, "node_modules", "eslint", "bin"), { recursive: true });
    await fs.writeFile(path.join(ws, "tsconfig.json"), "{}\n");

    const mockTsc = path.join(ws, "node_modules", "typescript", "bin", "tsc");
    await fs.writeFile(
      mockTsc,
      `console.log("src/index.ts(10,2): error TS2322: Bad token sk-proj-1234567890abcdefghijklmno");
console.log(".env(1,1): error TS9999: hidden");
process.exit(2);\n`
    );

    const mockEslint = path.join(ws, "node_modules", "eslint", "bin", "eslint.js");
    await fs.writeFile(
      mockEslint,
      `const path = require("node:path");
console.log(JSON.stringify([{
  filePath: path.join(process.cwd(), "src", "index.ts"),
  messages: [{ line: 5, column: 1, severity: 2, ruleId: "semi", message: "Missing semicolon" }]
}]));
process.exit(1);\n`
    );

    // S1: default-deny (no local allowProjectDiagnostics) and remote arg spoofing must NOT run project checkers
    const writableWs = [{ path: ws, enabled: true, readOnly: false }];
    const defaultDenied = await executeTool(
      "code_diagnostics",
      { path: ".", __allowProjectDiagnostics: true, allowProjectDiagnostics: true },
      { mode: "auto", workspaces: writableWs }
    );
    assert.equal(defaultDenied.ok, false, "Project checkers must be blocked by default without local allowProjectDiagnostics");
    assert.equal(defaultDenied.meta?.status, "blocked");
    assert.match(defaultDenied.text, /allowProjectDiagnostics|blocked/i);
    assert.ok(
      (defaultDenied.meta?.checks || []).some((c) => c.name === "tsc" && c.status === "blocked"),
      "Expected tsc to be blocked by default"
    );

    // P1-01 + S1: writable workspace with explicit local allowProjectDiagnostics runs tsc & eslint normally
    const writableState = { mode: "auto", workspaces: writableWs, allowProjectDiagnostics: true };
    const res = await executeTool("code_diagnostics", { path: "." }, writableState);
    assert.equal(res.ok, true);
    assert.ok(!res.text.includes("sk-proj-1234567890abcdefghijklmno"), "Must redact secret in diagnostic message");
    assert.ok(res.text.includes("[REDACTED]"));
    assert.ok(!res.text.includes("TS9999"), "Must strip sensitive file findings");

    const parsed = JSON.parse(res.text);
    assert.equal(parsed.totalFindings, 2);
    assert.equal(parsed.checks.find((c) => c.name === "tsc").ran, true);
    assert.equal(parsed.checks.find((c) => c.name === "eslint").ran, true);
    assert.equal(parsed.checks.find((c) => c.name === "ruff").ran, false);

    // Subdirectory inherits monorepo node_modules within writable workspace root
    await fs.mkdir(path.join(ws, "packages", "app"), { recursive: true });
    await fs.writeFile(path.join(ws, "packages", "app", "tsconfig.json"), "{}\n");
    const subRes = await runCodeDiagnostics({ path: "packages/app" }, writableWs, { allowProjectDiagnostics: true });
    assert.equal(subRes.ok, true);
    assert.equal(JSON.parse(subRes.text).checks.find((c) => c.name === "tsc").ran, true);

    // Timeout enforcement (P2-01: when timeout leaves 0 completed checks, ok must be false and status 'failed')
    await fs.writeFile(mockTsc, `setTimeout(() => {}, 10000);\n`);
    const slowRes = await runCodeDiagnostics({ path: ".", timeout_sec: 1 }, writableWs, { allowProjectDiagnostics: true });
    assert.equal(slowRes.ok, false);
    const slowParsed = JSON.parse(slowRes.text);
    assert.equal(slowParsed.status, "failed");
    const tscSlow = slowParsed.checks.find((c) => c.name === "tsc");
    assert.equal(tscSlow.ran, false);
    assert.equal(tscSlow.status, "failed");
    assert.match(tscSlow.detail, /timed out|timeout/i);

    // AbortSignal cancellation
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 80);
    const cancelRes = await runCodeDiagnostics({ path: ".", timeout_sec: 10 }, writableWs, {
      signal: ac.signal,
      allowProjectDiagnostics: true,
    });
    assert.equal(cancelRes.ok, false);
    assert.match(cancelRes.text, /cancelled/i);

    // P1-01 matrix: gateway readonly only, workspace readOnly only, both readonly, multi-workspace & batch
    let projectCheckerCalls = 0;
    let nodeCheckCalls = 0;
    setDiagnosticsRunnerForTest(async ({ argv }) => {
      if (Array.isArray(argv) && argv[0] === "--check") {
        nodeCheckCalls++;
        return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      }
      projectCheckerCalls++;
      return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
    });
    try {
      await fs.writeFile(path.join(ws, "ruff.toml"), "\n");
      const roWs = [{ path: ws, enabled: true, readOnly: true }];

      // (a) Gateway readonly only (even with allowProjectDiagnostics: true), no JS files in ws -> rejected, 0 project checker calls
      projectCheckerCalls = 0;
      const gwRo = await executeTool(
        "code_diagnostics",
        { path: "." },
        { mode: "readonly", workspaces: writableWs, allowProjectDiagnostics: true }
      );
      assert.equal(projectCheckerCalls, 0, "Gateway readonly must never run project checkers");
      assert.equal(gwRo.ok, false);
      assert.match(gwRo.text, /READ-ONLY|只读|blocked/i);

      // (b) Workspace readOnly only (even with allowProjectDiagnostics: true), no JS files -> rejected, 0 project checker calls
      projectCheckerCalls = 0;
      const wsRo = await executeTool(
        "code_diagnostics",
        { path: "." },
        { mode: "auto", workspaces: roWs, allowProjectDiagnostics: true }
      );
      assert.equal(projectCheckerCalls, 0, "Workspace readOnly must never run project checkers");
      assert.equal(wsRo.ok, false);
      assert.match(wsRo.text, /READ-ONLY|只读|blocked/i);

      // (b2) S1: default-deny (no allowProjectDiagnostics) and remote arg spoofing in writable workspace -> 0 project checker calls
      projectCheckerCalls = 0;
      const noTrust = await executeTool(
        "code_diagnostics",
        { path: ".", __allowProjectDiagnostics: true, allowProjectDiagnostics: true },
        { mode: "auto", workspaces: writableWs }
      );
      assert.equal(projectCheckerCalls, 0, "Default/remote-arg diagnostics must never run project checkers");
      assert.equal(noTrust.ok, false);

      // (c) Both readonly with a JS file (even with allowProjectDiagnostics: true) -> 0 project checker calls, static node-check runs
      await fs.writeFile(path.join(ws, "safe.mjs"), "export const ok = 1;\n");
      projectCheckerCalls = 0;
      nodeCheckCalls = 0;
      const bothRo = await executeTool(
        "code_diagnostics",
        { path: "." },
        { mode: "readonly", workspaces: roWs, allowProjectDiagnostics: true }
      );
      assert.equal(projectCheckerCalls, 0, "Dual readonly must never run project checkers");
      assert.equal(bothRo.ok, true);
      assert.equal(nodeCheckCalls, 1, "Static node --check should still run on JS file");
      const bothParsed = JSON.parse(bothRo.text);
      assert.equal(bothParsed.restricted, true);
      assert.equal(bothParsed.checks.find((c) => c.name === "tsc")?.status, "blocked");
      assert.equal(bothParsed.checks.find((c) => c.name === "node-check")?.ran, true);

      // (d) Multiple workspaces + nested readOnly child
      await fs.mkdir(path.join(ws, "vendor"), { recursive: true });
      await fs.writeFile(path.join(ws, "vendor", "tsconfig.json"), "{}\n");
      const multiWs = [
        { path: ws, enabled: true, readOnly: false },
        { path: path.join(ws, "vendor"), enabled: true, readOnly: true },
      ];
      projectCheckerCalls = 0;
      const rWritableRoot = await executeTool(
        "code_diagnostics",
        { path: "." },
        { mode: "auto", workspaces: multiWs, allowProjectDiagnostics: true }
      );
      assert.equal(rWritableRoot.ok, true);
      assert.ok(projectCheckerCalls > 0, "Writable workspace root with local trust should still run project checkers");

      projectCheckerCalls = 0;
      const rVendorRo = await executeTool(
        "code_diagnostics",
        { path: "vendor" },
        { mode: "auto", workspaces: multiWs, allowProjectDiagnostics: true }
      );
      assert.equal(projectCheckerCalls, 0, "Nested readOnly workspace must block project checkers");
      assert.equal(rVendorRo.ok, false);
    } finally {
      setDiagnosticsRunnerForTest(null);
    }

    // (e) Worker readonly gating for legacy vs diag-static-only client (direct + batch_tools)
    const legacyHost = await createTestRelayHub({ deviceId: "dev_diag_legacy", mode: "readonly" });
    let legacyRpcCount = 0;
    legacyHost.attachClient({
      caps: ["cancel"],
      onSend: (msg) => {
        if (msg?.type === "tool_call") legacyRpcCount++;
      },
    });
    const legacyDirect = await legacyHost.hub.mcpCall("code_diagnostics", { path: "." });
    assert.equal(legacyDirect.isError, true);
    assert.equal(legacyRpcCount, 0);
    const legacyBatch = await legacyHost.hub.mcpCall("batch_tools", {
      steps: [{ tool: "code_diagnostics", arguments: { path: "." } }],
    });
    assert.equal(legacyBatch.isError, true);
    assert.equal(legacyRpcCount, 0);
    legacyHost.cleanup();

    const modernHost = await createTestRelayHub({ deviceId: "dev_diag_modern", mode: "readonly" });
    const receivedCalls = [];
    const modernWs = modernHost.attachClient({
      caps: ["cancel", "diag-static-only"],
      onSend: (msg, _raw, sock) => {
        if (msg?.type === "tool_call") {
          receivedCalls.push(msg);
          void modernHost.hub.webSocketMessage(
            sock,
            JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "static-ok" })
          );
        }
      },
    });
    const modernDirect = await modernHost.hub.mcpCall("code_diagnostics", { path: "." });
    assert.equal(modernDirect.isError, false);
    assert.equal(receivedCalls[0]?.args?.__readonlyMode, true);
    const modernBatch = await modernHost.hub.mcpCall("batch_tools", {
      steps: [{ tool: "code_diagnostics", arguments: { path: "." } }],
    });
    assert.equal(modernBatch.isError, false);
    assert.equal(receivedCalls[1]?.args?.__readonlyMode, true);
    assert.ok(modernWs);
    modernHost.cleanup();
  });

  // 3. Pure JS/ESM node --check fallback when tsc & eslint are absent
  const ncErr = parseNodeCheckError("/proj/bad.mjs:7\nconst x = ;\n          ^\nSyntaxError: Unexpected token ';'", "/proj/bad.mjs", "/proj");
  assert.equal(ncErr.file, "bad.mjs");
  assert.equal(ncErr.line, 7);
  assert.equal(ncErr.code, "SyntaxError");
  assert.equal(ncErr.source, "node-check");

  await withTempDir("gmh-diag-js-", async (ws) => {
    await fs.writeFile(path.join(ws, "ok.mjs"), "export const answer = 42;\n");
    await fs.writeFile(path.join(ws, "broken.mjs"), "export const bad = ;\n");
    const res = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true }]);
    assert.equal(res.ok, true);
    const parsed = JSON.parse(res.text);
    const ncCheck = parsed.checks.find((c) => c.name === "node-check");
    assert.ok(ncCheck && ncCheck.ran === true);
    assert.equal(parsed.totalFindings, 1);
    assert.equal(parsed.diagnostics[0].file, "broken.mjs");
    assert.equal(parsed.diagnostics[0].source, "node-check");
  });

  // 4. Clean skip when no checkers installed and no JS/ESM files exist
  await withTempDir("gmh-diag-empty-", async (ws) => {
    const res = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true }]);
    assert.equal(res.ok, true);
    const parsed = JSON.parse(res.text);
    assert.equal(parsed.totalFindings, 0);
    assert.equal(parsed.status, "skipped");
    assert.ok(parsed.checks.every((c) => c.ran === false));
  });

  // 5. P2-01: Honest failure/partial status, TS18003 project error, unparseable output & redaction
  await withTempDir("gmh-diag-p201-", async (ws) => {
    for (let i = 1; i <= 6; i++) {
      await fs.writeFile(path.join(ws, `f${i}.mjs`), `export const n${i} = ${i};\n`);
    }
    const wsCfg = [{ path: ws, enabled: true, readOnly: false }];
    try {
      // (a) All 6 JS files fail to spawn -> ok=false, status=failed, ran=false, checkedFiles=0, failedFiles=6
      setDiagnosticsRunnerForTest(async () => ({
        exitCode: -1,
        timedOut: false,
        cancelled: false,
        maxBufferExceeded: false,
        stdout: "",
        stderr: "",
        spawnError: new Error("EACCES spawn denied sk-proj-secret1234567890abcdef"),
      }));
      const allFail = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: wsCfg });
      assert.equal(allFail.ok, false);
      assert.ok(!allFail.text.includes("sk-proj-secret1234567890abcdef"));
      assert.ok(!JSON.stringify(allFail.meta || {}).includes("sk-proj-secret1234567890abcdef"));
      const allFailParsed = JSON.parse(allFail.text);
      assert.equal(allFailParsed.status, "failed");
      const ncAllFail = allFailParsed.checks.find((c) => c.name === "node-check");
      assert.equal(ncAllFail.ran, false);
      assert.equal(ncAllFail.status, "failed");
      assert.equal(ncAllFail.checkedFiles, 0);
      assert.equal(ncAllFail.failedFiles, 6);

      // (b) Partial failure: 4 succeed, 2 fail to spawn
      let idx = 0;
      setDiagnosticsRunnerForTest(async () => {
        idx++;
        if (idx <= 2) {
          return { exitCode: -1, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: new Error("ENOENT node") };
        }
        return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      });
      const partialRes = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: wsCfg });
      assert.equal(partialRes.ok, true);
      const partialParsed = JSON.parse(partialRes.text);
      assert.equal(partialParsed.status, "partial");
      const ncPartial = partialParsed.checks.find((c) => c.name === "node-check");
      assert.equal(ncPartial.ran, true);
      assert.equal(ncPartial.status, "partial");
      assert.equal(ncPartial.checkedFiles, 4);
      assert.equal(ncPartial.failedFiles, 2);
      assert.equal(ncPartial.totalFiles, 6);

      // (c) Clean zero-finding pass
      setDiagnosticsRunnerForTest(async () => ({
        exitCode: 0,
        timedOut: false,
        cancelled: false,
        maxBufferExceeded: false,
        stdout: "",
        stderr: "",
        spawnError: null,
      }));
      const cleanRes = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: wsCfg });
      assert.equal(cleanRes.ok, true);
      const cleanParsed = JSON.parse(cleanRes.text);
      assert.equal(cleanParsed.status, "passed");
      assert.equal(cleanParsed.totalFindings, 0);
      assert.equal(cleanParsed.checks.find((c) => c.name === "node-check")?.status, "passed");

      // (d) TS18003 project-level error without file coordinates + unparseable non-zero tsc output with secret
      await fs.mkdir(path.join(ws, "node_modules", "typescript", "bin"), { recursive: true });
      await fs.writeFile(path.join(ws, "tsconfig.json"), "{}\n");
      await fs.writeFile(path.join(ws, "node_modules", "typescript", "bin", "tsc"), "");

      const ts18003Out = "error TS18003: No inputs were found in config file 'tsconfig.json'.";
      const ts18003Findings = parseTscOutput(ts18003Out, ws);
      assert.equal(ts18003Findings.length, 1);
      assert.equal(ts18003Findings[0].code, "TS18003");
      assert.equal(ts18003Findings[0].file, "");
      assert.equal(ts18003Findings[0].line, 0);
      assert.equal(ts18003Findings[0].source, "tsc");

      setDiagnosticsRunnerForTest(async ({ bin, argv }) => {
        if (argv.some((a) => String(a).endsWith("tsc"))) {
          return { exitCode: 2, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: ts18003Out, stderr: "", spawnError: null };
        }
        return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      });
      const tsRes = await executeTool(
        "code_diagnostics",
        { path: "." },
        { mode: "auto", workspaces: wsCfg, allowProjectDiagnostics: true }
      );
      assert.equal(tsRes.ok, true);
      const tsParsed = JSON.parse(tsRes.text);
      assert.equal(tsParsed.status, "findings");
      assert.equal(tsParsed.totalFindings, 1);
      assert.equal(tsParsed.checks.find((c) => c.name === "tsc")?.status, "findings");

      setDiagnosticsRunnerForTest(async ({ argv }) => {
        if (argv.some((a) => String(a).endsWith("tsc"))) {
          return {
            exitCode: 2,
            timedOut: false,
            cancelled: false,
            maxBufferExceeded: false,
            stdout: "unexpected crash token sk-proj-unparseable1234567890",
            stderr: "",
            spawnError: null,
          };
        }
        return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      });
      const badOutRes = await executeTool(
        "code_diagnostics",
        { path: "." },
        { mode: "auto", workspaces: wsCfg, allowProjectDiagnostics: true }
      );
      assert.ok(!badOutRes.text.includes("sk-proj-unparseable1234567890"));
      assert.ok(!JSON.stringify(badOutRes.meta || {}).includes("sk-proj-unparseable1234567890"));
      const badOutParsed = JSON.parse(badOutRes.text);
      const tscBad = badOutParsed.checks.find((c) => c.name === "tsc");
      assert.equal(tscBad.ran, false);
      assert.equal(tscBad.status, "failed");
      assert.match(tscBad.detail, /unparseable|exit code 2/i);

      // (e) Timeout with 0 checks completed -> failed
      setDiagnosticsRunnerForTest(async () => ({
        exitCode: -1,
        timedOut: true,
        cancelled: false,
        maxBufferExceeded: false,
        stdout: "",
        stderr: "",
        spawnError: null,
      }));
      const toRes = await executeTool(
        "code_diagnostics",
        { path: ".", timeout_sec: 1 },
        { mode: "auto", workspaces: wsCfg, allowProjectDiagnostics: true }
      );
      assert.equal(toRes.ok, false);
      const toParsed = JSON.parse(toRes.text);
      assert.equal(toParsed.status, "failed");
      assert.equal(toParsed.checks.find((c) => c.name === "tsc")?.status, "failed");
    } finally {
      setDiagnosticsRunnerForTest(null);
    }
  });
  console.log("[PASS] code_diagnostics parsers, subprocess, node-check fallback, readonly, P2-01 statuses, redaction, timeout & cancel");
}

async function testInitialContextDiscoveryAndRelay() {
  // 1. Frontmatter parsing edge cases
  const m1 = extractSkillMeta('---\nname: my-skill\ndescription: "Line 1 \\"quoted\\"\\nline 2"\n---\n# Body');
  assert.equal(m1.name, "my-skill");
  assert.equal(m1.description, 'Line 1 "quoted" line 2');

  const m2 = extractSkillMeta("---\nname: cjk\ndescription: >\n  中文测试\n  无缝拼接\n---\n");
  assert.equal(m2.name, "cjk");
  assert.equal(m2.description, "中文测试无缝拼接");

  const m3 = extractSkillMeta("---\ndescription: 'it''s fine'\n---\n", "fallback-name");
  assert.equal(m3.name, "fallback-name");
  assert.equal(m3.description, "it's fine");

  // 2. Full discovery with workspace precedence, redaction & caps
  await withTempDir("gmh-ctx-", async (root) => {
    const ws = path.join(root, "ws");
    const home = path.join(root, "home");
    await fs.mkdir(path.join(ws, ".agents", "skills", "shared-skill"), { recursive: true });
    await fs.mkdir(path.join(ws, ".agents", "skills", "ws-only"), { recursive: true });
    await fs.mkdir(path.join(home, ".agents", "skills", "shared-skill"), { recursive: true });
    await fs.mkdir(path.join(home, ".gemini", "config", "skills", "global-skill"), { recursive: true });

    await fs.writeFile(
      path.join(ws, "AGENTS.md"),
      "# Repo Rules\nAlways run tests.\nSecret: sk-proj-9999999999abcdefghijklmno\n" + "x".repeat(4000)
    );
    await fs.writeFile(path.join(home, ".agents", "AGENTS.md"), "# Global Rules\nReply in Chinese.\n");
    await fs.writeFile(
      path.join(ws, ".agents", "skills", "shared-skill", "SKILL.md"),
      "---\nname: shared-skill\ndescription: Workspace override description\n---\n"
    );
    await fs.writeFile(
      path.join(home, ".agents", "skills", "shared-skill", "SKILL.md"),
      "---\nname: shared-skill\ndescription: Global shadowed description\n---\n"
    );
    await fs.writeFile(
      path.join(ws, ".agents", "skills", "ws-only", "SKILL.md"),
      "---\nname: ws-only\ndescription: Workspace local skill\n---\n"
    );
    await fs.writeFile(
      path.join(home, ".gemini", "config", "skills", "global-skill", "SKILL.md"),
      "---\nname: global-skill\ndescription: Global config skill\n---\n"
    );

    const ctx = await discoverInitialContext([{ path: ws, enabled: true }], {
      homeDir: home,
      includeGlobal: true,
      maxTotalChars: 4000,
      maxAgentsPerFileChars: 600,
      maxSkills: 10,
    });
    assert.equal(ctx.summary.hasInstructions, true);
    assert.ok(ctx.instructions.includes("Always run tests."));
    assert.ok(ctx.instructions.includes("Reply in Chinese."));
    assert.ok(!ctx.instructions.includes("sk-proj-9999999999abcdefghijklmno"), "Must redact secret in AGENTS.md");
    assert.ok(ctx.instructions.includes("[REDACTED]"));
    assert.ok(ctx.instructions.includes("Workspace override description"));
    assert.ok(!ctx.instructions.includes("Global shadowed description"));
    assert.ok(ctx.instructions.includes("global-skill"));
    assert.ok(ctx.instructions.includes("(path: .agents/skills/ws-only/SKILL.md)"));
    assert.ok(ctx.instructions.length <= 4000);
    assert.equal(ctx.summary.skillsCount, 3);

    // Pinned skills ordering & >25 skills capacity
    const manyWs = path.join(root, "many-skills");
    for (let i = 1; i <= 35; i++) {
      const name = `skill-${String(i).padStart(2, "0")}`;
      await fs.mkdir(path.join(manyWs, ".agents", "skills", name), { recursive: true });
      await fs.writeFile(
        path.join(manyWs, ".agents", "skills", name, "SKILL.md"),
        `---\nname: ${name}\ndescription: Skill ${i} summary\n---\n`
      );
    }
    const manyCtx = await discoverInitialContext([{ path: manyWs, enabled: true }], {
      homeDir: home,
      includeGlobal: false,
      pinnedSkills: ["skill-35", "skill-20"],
    });
    assert.equal(manyCtx.summary.skillsCount, 35);
    assert.equal(manyCtx.summary.totalSkillsFound, 35);
    assert.ok(manyCtx.instructions.indexOf("`skill-35`") < manyCtx.instructions.indexOf("`skill-20`"));
    assert.ok(manyCtx.instructions.indexOf("`skill-20`") < manyCtx.instructions.indexOf("`skill-01`"));

    // isContextRelevantPath helper
    assert.equal(isContextRelevantPath("AGENTS.md"), true);
    assert.equal(isContextRelevantPath("sub/GUIDE.md"), true);
    assert.equal(isContextRelevantPath(".agents/skills/demo/SKILL.md"), true);
    assert.equal(isContextRelevantPath("README.md"), false);
    assert.equal(isContextRelevantPath("src/index.mjs"), false);

    // Empty workspace with includeGlobal=false returns empty instructions
    const emptyWs = path.join(root, "empty");
    await fs.mkdir(emptyWs, { recursive: true });
    const emptyCtx = await discoverInitialContext([{ path: emptyWs, enabled: true }], {
      homeDir: home,
      includeGlobal: false,
    });
    assert.equal(emptyCtx.instructions, "");
    assert.equal(emptyCtx.summary.hasInstructions, false);
    // 4.3 Global context opt-in env precedence checks
    const prevEnable = process.env.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT;
    const prevDisable = process.env.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT;
    try {
      delete process.env.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT;
      delete process.env.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT;
      const defaultCtx = await discoverInitialContext([{ path: ws, enabled: true }], { homeDir: home });
      assert.equal(defaultCtx.summary.globalContextEnabled, false);
      assert.ok(defaultCtx.instructions.includes("Always run tests."));
      assert.ok(!defaultCtx.instructions.includes("Reply in Chinese."));
      assert.ok(!defaultCtx.instructions.includes("global-skill"));

      process.env.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT = "1";
      const enabledCtx = await discoverInitialContext([{ path: ws, enabled: true }], { homeDir: home });
      assert.equal(enabledCtx.summary.globalContextEnabled, true);
      assert.ok(enabledCtx.instructions.includes("Reply in Chinese."));
      assert.ok(enabledCtx.instructions.includes("global-skill"));

      process.env.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT = "1";
      const forcedOffCtx = await discoverInitialContext([{ path: ws, enabled: true }], { homeDir: home });
      assert.equal(forcedOffCtx.summary.globalContextEnabled, false);
      assert.ok(!forcedOffCtx.instructions.includes("Reply in Chinese."));
      assert.ok(!forcedOffCtx.instructions.includes("global-skill"));

      delete process.env.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT;
      delete process.env.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT;
      const noWsDefault = await discoverInitialContext([], { homeDir: home });
      assert.equal(noWsDefault.instructions, "");
      assert.equal(noWsDefault.summary.hasInstructions, false);
      const disabledWsDefault = await discoverInitialContext([{ path: ws, enabled: false }], { homeDir: home });
      assert.equal(disabledWsDefault.instructions, "");
      assert.equal(disabledWsDefault.summary.hasInstructions, false);
      process.env.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT = "1";
      const noWsOptIn = await discoverInitialContext([], { homeDir: home });
      assert.equal(noWsOptIn.summary.hasInstructions, true);
      assert.ok(noWsOptIn.instructions.includes("Reply in Chinese."));
      process.env.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT = "1";
      const noWsForceOff = await discoverInitialContext([], { homeDir: home });
      assert.equal(noWsForceOff.instructions, "");
    } finally {
      if (prevEnable === undefined) delete process.env.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT;
      else process.env.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT = prevEnable;
      if (prevDisable === undefined) delete process.env.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT;
      else process.env.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT = prevDisable;
    }
  });

  // 3. P1-02: RelayHub workspace-versioned context_sync, immediate invalidation, offline/reload, stale messages, deletion & MCP initialize
  const relayHost = await createTestRelayHub({ deviceId: "dev_ctx_test" });
  const callWorkerInitialize = async (hubRef) => {
    const workerMod = await import("../worker/index.mjs");
    const env = {
      SESSION_SECRET: "test-session-secret-0123456789abcdef",
      RELAY_HUB: {
        idFromName: () => "id",
        get: () => ({
          verifyMcpRequest: () => ({ valid: true, via: "gateway_token" }),
          mcpInstructions: () => hubRef.mcpInstructions(),
        }),
      },
    };
    const req = new Request("https://hub.example.test/mcp/dev_ctx_test", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Gateway-Token": "synth-token" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } }),
    });
    const resp = await workerMod.default.fetch(req, env, {});
    return await resp.json();
  };

  let sentToClient = [];
  const wsA = relayHost.attachClient({
    connId: "conn_A",
    caps: ["cancel", "context-sync-v2"],
    connectedAt: 1000,
    onSend: (msg) => {
      if (msg) sentToClient.push(msg);
    },
  });
  await relayHost.hub.webSocketMessage(
    wsA,
    JSON.stringify({
      type: "hello",
      v: 2,
      caps: ["cancel", "context-sync-v2"],
      defaultWorkspace: "/ws-A",
      mcpInstructions: "UNVERIFIED_HELLO_MUST_BE_IGNORED",
    })
  );
  // Unverified hello.mcpInstructions must NOT be stored or returned
  assert.equal(await relayHost.hub.mcpInstructions(), "");
  const initBeforeSync = await callWorkerInitialize(relayHost.hub);
  assert.equal(initBeforeSync.result.instructions, undefined);

  const syncMsg1 = sentToClient.filter((m) => m.type === "sync_config").at(-1);
  assert.ok(syncMsg1 && syncMsg1.connId === "conn_A" && syncMsg1.workspacesVersion >= 1);
  const v1 = syncMsg1.workspacesVersion;

  // Valid context_sync for A (length cap + redaction)
  await relayHost.hub.webSocketMessage(
    wsA,
    JSON.stringify({
      type: "context_sync",
      connId: "conn_A",
      workspacesVersion: v1,
      mcpInstructions: "INITIAL_RULES sk-proj-9999999999abcdefghijklmno " + "A".repeat(15000),
    })
  );
  const stored = await relayHost.hub.mcpInstructions();
  assert.ok(stored.startsWith("INITIAL_RULES [REDACTED] "));
  assert.ok(!stored.includes("sk-proj-9999999999abcdefghijklmno"));
  assert.equal(stored.length, 12288);
  const initA = await callWorkerInitialize(relayHost.hub);
  assert.equal(initA.result.instructions, stored);

  // Unrelated config update (mode change) must NOT clear valid mcpInstructions
  await relayHost.hub.setPolicy("readonly");
  assert.equal(await relayHost.hub.mcpInstructions(), stored);
  await relayHost.hub.setPolicy("auto");

  // Switch A -> B: old context MUST be invalidated immediately BEFORE B syncs
  sentToClient = [];
  await relayHost.hub.setWorkspaces([{ path: "/ws-B", enabled: true }]);
  assert.equal(await relayHost.hub.mcpInstructions(), "");
  const initWindow = await callWorkerInitialize(relayHost.hub);
  assert.equal(initWindow.result.instructions, undefined);

  const syncMsg2 = sentToClient.filter((m) => m.type === "sync_config").at(-1);
  const v2 = syncMsg2.workspacesVersion;
  assert.ok(v2 > v1);

  // Late context_sync from stale version v1 must be ignored
  await relayHost.hub.webSocketMessage(
    wsA,
    JSON.stringify({ type: "context_sync", connId: "conn_A", workspacesVersion: v1, mcpInstructions: "STALE_A_RULES" })
  );
  assert.equal(await relayHost.hub.mcpInstructions(), "");

  // Legacy unversioned context_sync must be ignored safely
  await relayHost.hub.webSocketMessage(
    wsA,
    JSON.stringify({ type: "context_sync", mcpInstructions: "LEGACY_UNVERIFIED_RULES" })
  );
  assert.equal(await relayHost.hub.mcpInstructions(), "");

  // Valid B sync arrives (even if same content hash as before)
  await relayHost.hub.webSocketMessage(
    wsA,
    JSON.stringify({ type: "context_sync", connId: "conn_A", workspacesVersion: v2, mcpInstructions: "RULES_FOR_B" })
  );
  assert.equal(await relayHost.hub.mcpInstructions(), "RULES_FOR_B");

  // Disable A/B -> immediately invalidated
  await relayHost.hub.setWorkspaces([{ path: "/ws-B", enabled: false }]);
  assert.equal(await relayHost.hub.mcpInstructions(), "");
  const initDisabled = await callWorkerInitialize(relayHost.hub);
  assert.equal(initDisabled.result.instructions, undefined);

  // Re-enable B and sync, then disconnect offline, clear workspaces, and DO reload
  await relayHost.hub.setWorkspaces([{ path: "/ws-B", enabled: true }]);
  const vReenable = relayHost.hub._getKv("workspacesVersion", 0);
  await relayHost.hub.webSocketMessage(
    wsA,
    JSON.stringify({ type: "context_sync", connId: "conn_A", workspacesVersion: vReenable, mcpInstructions: "RULES_B_AGAIN" })
  );
  assert.equal(await relayHost.hub.mcpInstructions(), "RULES_B_AGAIN");

  await relayHost.detachClient(wsA);
  await relayHost.hub.setWorkspaces([]);
  assert.equal(await relayHost.hub.mcpInstructions(), "");
  const reloadedHub = relayHost.reload();
  assert.equal(await reloadedHub.mcpInstructions(), "");
  const initReloaded = await callWorkerInitialize(reloadedHub);
  assert.equal(initReloaded.result.instructions, undefined);

  // New connection B cannot be overwritten by stale conn_A message
  let sentToB = [];
  const wsB = relayHost.attachClient({
    connId: "conn_B",
    caps: ["cancel", "context-sync-v2"],
    connectedAt: 2000,
    onSend: (msg) => {
      if (msg) sentToB.push(msg);
    },
  });
  await reloadedHub.webSocketMessage(wsB, JSON.stringify({ type: "hello", v: 2, caps: ["cancel", "context-sync-v2"] }));
  const vConnB = sentToB.filter((m) => m.type === "sync_config").at(-1).workspacesVersion;
  await reloadedHub.webSocketMessage(
    wsB,
    JSON.stringify({ type: "context_sync", connId: "conn_B", workspacesVersion: vConnB, mcpInstructions: "RULES_CONN_B" })
  );
  assert.equal(await reloadedHub.mcpInstructions(), "RULES_CONN_B");
  // Old socket / wrong connId trying to overwrite
  await reloadedHub.webSocketMessage(
    wsA,
    JSON.stringify({ type: "context_sync", connId: "conn_A", workspacesVersion: vConnB, mcpInstructions: "HIJACK_FROM_A" })
  );
  await reloadedHub.webSocketMessage(
    wsB,
    JSON.stringify({ type: "context_sync", connId: "conn_A", workspacesVersion: vConnB, mcpInstructions: "WRONG_CONN_ID" })
  );
  assert.equal(await reloadedHub.mcpInstructions(), "RULES_CONN_B");

  // Device deletion clears persisted mcpInstructions across reload
  await reloadedHub.markDeletedAndKick();
  assert.equal(await reloadedHub.mcpInstructions(), "");
  const afterDelReload = relayHost.reload();
  assert.equal(await afterDelReload.mcpInstructions(), "");
  relayHost.cleanup();

  // 4. Client-side P1-02 integration test against minimal local WS mock gateway
  await withTempDir("gmh-p102-client-", async (root) => {
    const wsA = path.join(root, "wsA");
    const wsB = path.join(root, "wsB");
    const stateDir = path.join(root, "state");
    await fs.mkdir(wsA, { recursive: true });
    await fs.mkdir(wsB, { recursive: true });
    await fs.mkdir(stateDir, { recursive: true });
    // Identical AGENTS.md content in A and B to prove same-content re-sync on version change
    await fs.writeFile(path.join(wsA, "AGENTS.md"), "# Shared Rule\nKeep tests green.\n");
    await fs.writeFile(path.join(wsB, "AGENTS.md"), "# Shared Rule\nKeep tests green.\n");

    const received = [];
    let clientSock = null;
    const waitForMsg = (pred, label, timeoutMs = 5000) =>
      new Promise((resolve, reject) => {
        const deadline = Date.now() + timeoutMs;
        const poll = () => {
          const hit = received.find(pred);
          if (hit) return resolve(hit);
          if (Date.now() > deadline) return reject(new Error(`Timeout waiting for ${label}`));
          setTimeout(poll, 20);
        };
        poll();
      });
    const sendWsJson = (sock, obj) => {
      const payload = Buffer.from(JSON.stringify(obj), "utf8");
      let hdr;
      if (payload.length < 126) {
        hdr = Buffer.from([0x81, payload.length]);
      } else {
        hdr = Buffer.alloc(4);
        hdr[0] = 0x81;
        hdr[1] = 126;
        hdr.writeUInt16BE(payload.length, 2);
      }
      sock.write(Buffer.concat([hdr, payload]));
    };

    const srv = http.createServer((req, res) => {
      if (req.method === "POST" && req.url === "/api/client/register") {
        const addr = srv.address();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            deviceId: "dev_p102_cli",
            deviceSecret: "sec_p102_cli",
            name: "p102-cli",
            mcpUrl: `http://127.0.0.1:${addr.port}/mcp/dev_p102_cli`,
            wsUrl: `ws://127.0.0.1:${addr.port}/ws/client`,
            gatewayToken: "gw_p102_cli",
          })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
    srv.on("upgrade", (req, sock) => {
      clientSock = sock;
      sock.on("error", () => {});
      const key = req.headers["sec-websocket-key"];
      const accept = crypto.createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
      sock.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const masked = (buf[1] & 0x80) !== 0;
          let len = buf[1] & 0x7f;
          let offset = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            offset = 4;
          } else if (len === 127) {
            if (buf.length < 10) return;
            len = Number(buf.readBigUInt64BE(2));
            offset = 10;
          }
          const maskLen = masked ? 4 : 0;
          if (buf.length < offset + maskLen + len) return;
          const payload = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + len));
          if (masked) {
            const mask = buf.subarray(offset, offset + 4);
            for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
          }
          const opcode = buf[0] & 0x0f;
          buf = buf.subarray(offset + maskLen + len);
          if (opcode === 0x01) {
            const txt = payload.toString("utf8");
            try {
              received.push(JSON.parse(txt));
            } catch {}
          }
        }
      });
    });

    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;
    const cfgPath = path.join(stateDir, "config.json");
    // Explicit local multi-root authorization for wsA and wsB (S1 local ceiling contract).
    await fs.writeFile(
      cfgPath,
      JSON.stringify({
        defaultWorkspace: wsA,
        workspaces: [
          { path: wsA, enabled: true, readOnly: false },
          { path: wsB, enabled: true, readOnly: false },
        ],
      }),
      "utf-8"
    );
    const handle = await runClient({
      url: `http://127.0.0.1:${port}`,
      token: "synth-token",
      name: "p102-cli",
      config: cfgPath,
      servers: "none",
      enableControlPipe: false,
      exitOnFatalClose: false,
      maxStartupRetries: 1,
    });
    try {
      const hello = await waitForMsg((m) => m.type === "hello", "hello");
      assert.equal(hello.mcpInstructions, undefined, "Initial hello must NOT include unconfirmed mcpInstructions");
      assert.ok(hello.caps.includes("context-sync-v2") && hello.caps.includes("diag-static-only"));

      // Sync A (v1)
      sendWsJson(clientSock, {
        type: "sync_config",
        connId: "conn_c1",
        workspacesVersion: 1,
        workspaces: [{ path: wsA, enabled: true, readOnly: false }],
      });
      const sync1 = await waitForMsg((m) => m.type === "context_sync" && m.workspacesVersion === 1, "context_sync v1");
      assert.equal(sync1.connId, "conn_c1");
      assert.ok(sync1.mcpInstructions.includes("Keep tests green."));

      // Switch to B (v2) with IDENTICAL AGENTS.md content -> MUST still re-sync
      sendWsJson(clientSock, {
        type: "sync_config",
        connId: "conn_c1",
        workspacesVersion: 2,
        workspaces: [{ path: wsB, enabled: true, readOnly: false }],
      });
      const sync2 = await waitForMsg((m) => m.type === "context_sync" && m.workspacesVersion === 2, "context_sync v2");
      assert.equal(sync2.connId, "conn_c1");
      assert.ok(sync2.mcpInstructions.includes("Keep tests green."));

      // Clear workspaces (v3) -> sends empty string context_sync
      sendWsJson(clientSock, {
        type: "sync_config",
        connId: "conn_c1",
        workspacesVersion: 3,
        workspaces: [],
      });
      const sync3 = await waitForMsg((m) => m.type === "context_sync" && m.workspacesVersion === 3, "context_sync v3");
      assert.equal(sync3.connId, "conn_c1");
      assert.equal(sync3.mcpInstructions, "");
    } finally {
      await handle.stop().catch(() => {});
      try { clientSock?.destroy(); } catch {}
      srv.closeAllConnections?.();
      await new Promise((r) => srv.close(() => r()));
    }
  });
  console.log("[PASS] AGENTS.md / Skills discovery, global opt-in, frontmatter, redaction & RelayHub P1-02 sync");
}

async function testDiagnosticsLegacyAndBatchPolicyMatrix() {
  const callWorkerTool = async (hubRef, name, args) => {
    const workerMod = await import("../worker/index.mjs");
    const env = {
      SESSION_SECRET: "test-session-secret-0123456789abcdef",
      RELAY_HUB: {
        idFromName: () => "id",
        get: () => ({
          verifyMcpRequest: () => ({ valid: true, via: "gateway_token" }),
          mcpCall: (t, a, o) => hubRef.mcpCall(t, a, o),
        }),
      },
    };
    const req = new Request("https://hub.example.test/mcp/dev_p1a_matrix", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Gateway-Token": "synth-token" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    const resp = await workerMod.default.fetch(req, env, {});
    return await resp.json();
  };

  const assertMcpError = (res, label) => {
    assert.equal(typeof res, "object", label);
    assert.equal(res.isError, true, `${label}: must have isError=true`);
    assert.equal(Array.isArray(res.content), true, `${label}: must have content array`);
    assert.equal(res.content[0]?.type, "text", `${label}: content[0].type must be 'text'`);
    assert.equal("blocked" in res, false, `${label}: must not return raw { blocked, reason }`);
  };

  const modes = ["readonly", "auto", "bypass"];
  const wsCases = [
    { name: "writable", list: [{ path: "/ws-w", enabled: true, readOnly: false }], hasReadOnly: false, empty: false },
    { name: "readOnly", list: [{ path: "/ws-ro", enabled: true, readOnly: true }], hasReadOnly: true, empty: false },
    {
      name: "mixed",
      list: [
        { path: "/ws-w", enabled: true, readOnly: false },
        { path: "/ws-ro", enabled: true, readOnly: true },
      ],
      hasReadOnly: true,
      empty: false,
    },
    { name: "empty", list: [], hasReadOnly: false, empty: true },
  ];

  for (const clientKind of ["legacy", "modern"]) {
    const caps = clientKind === "modern" ? ["cancel", "diag-static-only"] : ["cancel"];
    for (const mode of modes) {
      for (const wsCase of wsCases) {
        const host = await createTestRelayHub({ deviceId: `dev_p1a_${clientKind}_${mode}_${wsCase.name}`, mode });
        try {
          if (wsCase.list.length > 0) await host.hub.setWorkspaces(wsCase.list);
          else await host.hub.setWorkspaces([]);
          const sentRpcs = [];
          host.attachClient({
            caps,
            onSend: (msg, _raw, sock) => {
              if (msg?.type === "tool_call") {
                sentRpcs.push(msg);
                void host.hub.webSocketMessage(
                  sock,
                  JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: `ok:${msg.name}` })
                );
              }
            },
          });

          const expectAllowed =
            clientKind === "modern" || (mode !== "readonly" && !wsCase.hasReadOnly && !wsCase.empty);
          const tag = `${clientKind}/${mode}/${wsCase.name}`;

          // Direct mcpCall
          sentRpcs.length = 0;
          const directRes = await host.hub.mcpCall("code_diagnostics", { path: "." });
          if (expectAllowed) {
            assert.equal(directRes.isError, false, `${tag} direct should succeed`);
            assert.equal(sentRpcs.length, 1, `${tag} direct RPC count`);
            assert.equal(sentRpcs[0].args?.__readonlyMode, mode === "readonly" ? true : undefined);
          } else {
            assertMcpError(directRes, `${tag} direct`);
            assert.equal(sentRpcs.length, 0, `${tag} direct must dispatch 0 RPCs`);
          }

          // Direct over Worker HTTP JSON-RPC
          sentRpcs.length = 0;
          const httpRpc = await callWorkerTool(host.hub, "code_diagnostics", { path: "." });
          if (expectAllowed) {
            assert.equal(httpRpc.result?.isError, false, `${tag} http should succeed`);
            assert.equal(sentRpcs.length, 1, `${tag} http RPC count`);
          } else {
            assertMcpError(httpRpc.result, `${tag} http`);
            assert.equal(sentRpcs.length, 0, `${tag} http must dispatch 0 RPCs`);
          }

          // Batch (step 1 is read_file to prove pre-flight rejection happens BEFORE executing batch!)
          sentRpcs.length = 0;
          const batchRes = await host.hub.mcpCall("batch_tools", {
            steps: [
              { tool: "read_file", arguments: { path: "a.txt" } },
              { tool: "code_diagnostics", arguments: { path: "." } },
            ],
          });
          if (expectAllowed) {
            assert.equal(batchRes.isError, false, `${tag} batch should succeed`);
            assert.equal(sentRpcs.length, 2, `${tag} batch RPC count`);
            assert.equal(sentRpcs[1].args?.__readonlyMode, mode === "readonly" ? true : undefined);
          } else {
            assertMcpError(batchRes, `${tag} batch`);
            assert.equal(sentRpcs.length, 0, `${tag} batch must reject pre-flight with 0 RPCs`);
          }
        } finally {
          host.cleanup();
        }
      }
    }
  }

  // Reconnect capability change: modern -> legacy on readOnly workspace, then legacy -> modern
  const rcHost = await createTestRelayHub({ deviceId: "dev_p1a_reconnect", mode: "auto" });
  try {
    await rcHost.hub.setWorkspaces([{ path: "/ws-ro", enabled: true, readOnly: true }]);
    let rpcs = [];
    const onSend = (msg, _raw, sock) => {
      if (msg?.type === "tool_call") {
        rpcs.push(msg);
        void rcHost.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok" }));
      }
    };
    const wsMod = rcHost.attachClient({ connId: "c_mod", caps: ["cancel", "diag-static-only"], connectedAt: 1000, onSend });
    assert.equal((await rcHost.hub.mcpCall("code_diagnostics", { path: "." })).isError, false);
    assert.equal(rpcs.length, 1);

    // Downgrade reconnect to legacy
    await rcHost.detachClient(wsMod);
    rpcs = [];
    const wsLeg = rcHost.attachClient({ connId: "c_leg", caps: ["cancel"], connectedAt: 2000, onSend });
    const legDirect = await rcHost.hub.mcpCall("code_diagnostics", { path: "." });
    assertMcpError(legDirect, "reconnect downgrade direct");
    const legBatch = await rcHost.hub.mcpCall("batch_tools", {
      steps: [
        { tool: "read_file", arguments: { path: "a.txt" } },
        { tool: "code_diagnostics", arguments: { path: "." } },
      ],
    });
    assertMcpError(legBatch, "reconnect downgrade batch");
    assert.equal(rpcs.length, 0, "Downgraded legacy client must receive 0 RPCs");

    // Upgrade back to modern
    await rcHost.detachClient(wsLeg);
    rpcs = [];
    rcHost.attachClient({ connId: "c_mod2", caps: ["cancel", "diag-static-only"], connectedAt: 3000, onSend });
    assert.equal((await rcHost.hub.mcpCall("code_diagnostics", { path: "." })).isError, false);
    assert.equal(rpcs.length, 1);
  } finally {
    rcHost.cleanup();
  }
  console.log("[PASS] P1-A legacy/modern diagnostics policy matrix, MCP error format, pre-flight batch & reconnect");
}

async function testContextOwnershipAcrossConnections() {
  const relayHost = await createTestRelayHub({ deviceId: "dev_p1b_conn" });
  const callWorkerInitialize = async (hubRef) => {
    const workerMod = await import("../worker/index.mjs");
    const env = {
      SESSION_SECRET: "test-session-secret-0123456789abcdef",
      RELAY_HUB: {
        idFromName: () => "id",
        get: () => ({
          verifyMcpRequest: () => ({ valid: true, via: "gateway_token" }),
          mcpInstructions: () => hubRef.mcpInstructions(),
        }),
      },
    };
    const req = new Request("https://hub.example.test/mcp/dev_p1b_conn", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Gateway-Token": "synth-token" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } }),
    });
    const resp = await workerMod.default.fetch(req, env, {});
    return await resp.json();
  };

  try {
    let sent = [];
    const wsA = relayHost.attachClient({
      connId: "conn_A",
      caps: ["cancel", "context-sync-v2"],
      connectedAt: 1000,
      onSend: (m) => {
        if (m) sent.push(m);
      },
    });
    await relayHost.hub.webSocketMessage(
      wsA,
      JSON.stringify({ type: "hello", v: 2, caps: ["cancel", "context-sync-v2"], defaultWorkspace: "/same-ws" })
    );
    const v1 = sent.filter((m) => m.type === "sync_config").at(-1).workspacesVersion;
    await relayHost.hub.webSocketMessage(
      wsA,
      JSON.stringify({ type: "context_sync", connId: "conn_A", workspacesVersion: v1, mcpInstructions: "RULES_FROM_A" })
    );
    assert.equal(await relayHost.hub.mcpInstructions(), "RULES_FROM_A");
    assert.equal((await callWorkerInitialize(relayHost.hub)).result.instructions, "RULES_FROM_A");

    // Unrelated mode update & DO reload while A stays connected -> preserved
    await relayHost.hub.setPolicy("readonly");
    assert.equal(await relayHost.hub.mcpInstructions(), "RULES_FROM_A");
    await relayHost.hub.setPolicy("auto");
    let hub = relayHost.reload();
    assert.equal(await hub.mcpInstructions(), "RULES_FROM_A");

    // Detach A -> cleared immediately and stays cleared across DO reload
    await relayHost.detachClient(wsA);
    assert.equal(await hub.mcpInstructions(), "");
    assert.equal((await callWorkerInitialize(hub)).result.instructions, undefined);
    hub = relayHost.reload();
    assert.equal(await hub.mcpInstructions(), "");

    // Reconnect as LEGACY client B on the SAME workspace path -> MUST NOT resurrect A's cached instructions
    let legacyToolRpcs = 0;
    const wsB = relayHost.attachClient({
      connId: "conn_B_legacy",
      caps: ["cancel"],
      connectedAt: 2000,
      onSend: (msg, _raw, sock) => {
        if (msg?.type === "tool_call") {
          legacyToolRpcs++;
          void hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "dir-ok" }));
        }
      },
    });
    await hub.webSocketMessage(
      wsB,
      JSON.stringify({ type: "hello", v: 2, caps: ["cancel"], defaultWorkspace: "/same-ws", externalTools: [], mcpInstructions: "LEGACY_HELLO" })
    );
    assert.equal(await hub.mcpInstructions(), "", "Legacy reconnect on same workspace must not read A's context");
    assert.equal((await callWorkerInitialize(hub)).result.instructions, undefined);
    // Legacy client basic tools still work
    const listRes = await hub.mcpCall("list_dir", { path: "." });
    assert.equal(listRes.isError, false);
    assert.equal(legacyToolRpcs, 1);
    hub = relayHost.reload();
    assert.equal(await hub.mcpInstructions(), "");

    // Modern client A2 syncs -> replaced by modern client C before C syncs -> empty
    sent = [];
    const wsA2 = relayHost.attachClient({
      connId: "conn_A2",
      caps: ["cancel", "context-sync-v2"],
      connectedAt: 3000,
      onSend: (m) => {
        if (m) sent.push(m);
      },
    });
    await hub.webSocketMessage(wsA2, JSON.stringify({ type: "hello", v: 2, caps: ["cancel", "context-sync-v2"] }));
    const vA2 = sent.filter((m) => m.type === "sync_config").at(-1).workspacesVersion;
    await hub.webSocketMessage(
      wsA2,
      JSON.stringify({ type: "context_sync", connId: "conn_A2", workspacesVersion: vA2, mcpInstructions: "RULES_A2" })
    );
    assert.equal(await hub.mcpInstructions(), "RULES_A2");

    // Client C replaces A2 (simulate delayed close of A2 after C connects!)
    const wsC = relayHost.attachClient({
      connId: "conn_C",
      caps: ["cancel", "context-sync-v2"],
      connectedAt: 4000,
      onSend: (m) => {
        if (m) sent.push(m);
      },
    });
    await hub.webSocketMessage(wsC, JSON.stringify({ type: "hello", v: 2, caps: ["cancel", "context-sync-v2"] }));
    assert.equal(await hub.mcpInstructions(), "", "New connection C before context_sync must clear A2's context");
    assert.equal((await callWorkerInitialize(hub)).result.instructions, undefined);

    const vC = sent.filter((m) => m.type === "sync_config").at(-1).workspacesVersion;
    // Empty sync by C
    await hub.webSocketMessage(
      wsC,
      JSON.stringify({ type: "context_sync", connId: "conn_C", workspacesVersion: vC, mcpInstructions: "" })
    );
    assert.equal(await hub.mcpInstructions(), "");
    assert.equal((await callWorkerInitialize(hub)).result.instructions, undefined);

    // Valid sync by C, then late A2 context_sync + delayed webSocketClose(wsA2) must NOT clobber C
    await hub.webSocketMessage(
      wsC,
      JSON.stringify({ type: "context_sync", connId: "conn_C", workspacesVersion: vC, mcpInstructions: "RULES_FROM_C" })
    );
    assert.equal(await hub.mcpInstructions(), "RULES_FROM_C");
    await hub.webSocketMessage(
      wsA2,
      JSON.stringify({ type: "context_sync", connId: "conn_A2", workspacesVersion: vA2, mcpInstructions: "LATE_A2" })
    );
    await relayHost.detachClient(wsA2);
    assert.equal(await hub.mcpInstructions(), "RULES_FROM_C");
    assert.equal((await callWorkerInitialize(hub)).result.instructions, "RULES_FROM_C");
    // Unreferenced wsB check
    assert.ok(wsB);
  } finally {
    relayHost.cleanup();
  }
  console.log("[PASS] P1-B same-workspace connection switch, legacy reconnect, DO reload & delayed close isolation");
}

async function testDiagnosticsP2ARound2AndP2BLimit() {
  // P2-A: distinguish real SyntaxError vs non-syntax runtime/IO failure, hidden sensitive findings, and timeout accounting
  await withTempDir("gmh-diag-p2a-", async (ws) => {
    for (let i = 1; i <= 6; i++) {
      await fs.writeFile(path.join(ws, `f${i}.mjs`), `export const n${i} = ${i};\n`);
    }
    const wsCfg = [{ path: ws, enabled: true, readOnly: false }];
    try {
      // (a) 6 node --check non-zero exits with ordinary file IO error (NOT SyntaxError)
      setDiagnosticsRunnerForTest(async () => ({
        exitCode: 1,
        timedOut: false,
        cancelled: false,
        maxBufferExceeded: false,
        stdout: "",
        stderr: "Error: ENOENT: no such file or directory, open 'missing.mjs'",
        spawnError: null,
      }));
      const ioRes = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: wsCfg });
      assert.equal(ioRes.ok, false);
      const ioParsed = JSON.parse(ioRes.text);
      assert.equal(ioParsed.status, "failed");
      assert.equal(ioParsed.totalFindings, 0);
      const ncIo = ioParsed.checks.find((c) => c.name === "node-check");
      assert.equal(ncIo.ran, false);
      assert.equal(ncIo.status, "failed");
      assert.equal(ncIo.checkedFiles, 0);
      assert.equal(ncIo.failedFiles, 6);
      assert.equal(ncIo.unexecutedFiles, 0);

      // (b) tsc exits 2 and ONLY diagnostic is filtered as sensitive -> findings_hidden (NOT passed!), no leak
      await fs.mkdir(path.join(ws, "node_modules", "typescript", "bin"), { recursive: true });
      await fs.writeFile(path.join(ws, "tsconfig.json"), "{}\n");
      await fs.writeFile(path.join(ws, "node_modules", "typescript", "bin", "tsc"), "");
      setDiagnosticsRunnerForTest(async ({ argv }) => {
        if (argv.some((a) => String(a).endsWith("tsc"))) {
          return {
            exitCode: 2,
            timedOut: false,
            cancelled: false,
            maxBufferExceeded: false,
            stdout: ".env(1,1): error TS1005: Secret sk-proj-hidden9999999999abcdef",
            stderr: "",
            spawnError: null,
          };
        }
        return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      });
      const hidRes = await executeTool(
        "code_diagnostics",
        { path: "." },
        { mode: "auto", workspaces: wsCfg, allowProjectDiagnostics: true }
      );
      assert.ok(!hidRes.text.includes(".env"));
      assert.ok(!hidRes.text.includes("sk-proj-hidden9999999999abcdef"));
      assert.ok(!JSON.stringify(hidRes.meta || {}).includes(".env"));
      const hidParsed = JSON.parse(hidRes.text);
      assert.equal(hidParsed.status, "findings_hidden", "Filtered-only tsc error must NOT report passed");
      assert.equal(hidParsed.hiddenFindings, 1);
      const tscHid = hidParsed.checks.find((c) => c.name === "tsc");
      assert.equal(tscHid.status, "findings_hidden");
      assert.equal(tscHid.hiddenFindings, 1);

      // Remove tsc so node-check runs for (c), (d), (e)
      await fs.rm(path.join(ws, "node_modules"), { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      await fs.rm(path.join(ws, "tsconfig.json"), { force: true });

      // (c) Mixed: 2 real SyntaxErrors + 2 clean passes + 2 non-syntax runtime failures
      let callIdx = 0;
      setDiagnosticsRunnerForTest(async () => {
        callIdx++;
        if (callIdx <= 2) {
          return {
            exitCode: 1,
            timedOut: false,
            cancelled: false,
            maxBufferExceeded: false,
            stdout: "",
            stderr: `${path.join(ws, `f${callIdx}.mjs`)}:1\nconst x = ;\n^\nSyntaxError: Unexpected token ';'`,
            spawnError: null,
          };
        }
        if (callIdx <= 4) {
          return {
            exitCode: 1,
            timedOut: false,
            cancelled: false,
            maxBufferExceeded: false,
            stdout: "",
            stderr: "Error: EACCES: permission denied",
            spawnError: null,
          };
        }
        return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      });
      const mixRes = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: wsCfg });
      assert.equal(mixRes.ok, true);
      const mixParsed = JSON.parse(mixRes.text);
      assert.equal(mixParsed.status, "partial");
      assert.equal(mixParsed.totalFindings, 2);
      const ncMix = mixParsed.checks.find((c) => c.name === "node-check");
      assert.equal(ncMix.checkedFiles, 4);
      assert.equal(ncMix.failedFiles, 2);
      assert.equal(ncMix.unexecutedFiles, 0);

      // (d) All timed out: timedOutFiles & failedFiles must NOT vanish
      setDiagnosticsRunnerForTest(async () => ({
        exitCode: -1,
        timedOut: true,
        cancelled: false,
        maxBufferExceeded: false,
        stdout: "",
        stderr: "",
        spawnError: null,
      }));
      const allToRes = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: wsCfg });
      assert.equal(allToRes.ok, false);
      const allToParsed = JSON.parse(allToRes.text);
      assert.equal(allToParsed.status, "failed");
      const ncAllTo = allToParsed.checks.find((c) => c.name === "node-check");
      assert.equal(ncAllTo.ran, false);
      assert.equal(ncAllTo.checkedFiles, 0);
      assert.ok(ncAllTo.timedOutFiles > 0, "timedOutFiles must be recorded");
      assert.equal(ncAllTo.failedFiles, ncAllTo.timedOutFiles);
      assert.equal(ncAllTo.checkedFiles + ncAllTo.failedFiles + ncAllTo.unexecutedFiles, 6);

      // (e) Partial timeout: 2 pass then subsequent call times out
      let pIdx = 0;
      setDiagnosticsRunnerForTest(async () => {
        pIdx++;
        if (pIdx <= 2) {
          return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
        }
        return { exitCode: -1, timedOut: true, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      });
      const partToRes = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: wsCfg });
      assert.equal(partToRes.ok, true);
      const partToParsed = JSON.parse(partToRes.text);
      assert.equal(partToParsed.status, "partial");
      const ncPartTo = partToParsed.checks.find((c) => c.name === "node-check");
      assert.equal(ncPartTo.checkedFiles, 2);
      assert.ok(ncPartTo.timedOutFiles >= 1);
      assert.equal(ncPartTo.checkedFiles + ncPartTo.failedFiles + ncPartTo.unexecutedFiles, 6);
    } finally {
      setDiagnosticsRunnerForTest(null);
    }
  });

  // P2-B: File scan limit boundaries (199, 200 with decoy non-JS/sensitive, and 201 JS files)
  for (const count of [199, 200, 201]) {
    await withTempDir(`gmh-diag-limit-${count}-`, async (ws) => {
      await Promise.all([
        ...Array.from({ length: count }, (_, i) =>
          fs.writeFile(path.join(ws, `m_${String(i + 1).padStart(3, "0")}.mjs`), `export const x = ${i};\n`)
        ),
        fs.writeFile(path.join(ws, "README.md"), "# decoy\n"),
        fs.writeFile(path.join(ws, ".env"), "SECRET=1\n"),
      ]);
      let calls = 0;
      setDiagnosticsRunnerForTest(async () => {
        calls++;
        return { exitCode: 0, timedOut: false, cancelled: false, maxBufferExceeded: false, stdout: "", stderr: "", spawnError: null };
      });
      try {
        const res = await executeTool("code_diagnostics", { path: "." }, { mode: "auto", workspaces: [{ path: ws, enabled: true }] });
        assert.equal(res.ok, true);
        const parsed = JSON.parse(res.text);
        const nc = parsed.checks.find((c) => c.name === "node-check");
        assert.equal(calls, Math.min(count, 200), `count=${count} must not exceed 200 executions`);
        if (count <= 200) {
          assert.equal(parsed.status, "passed", `count=${count} must report passed`);
          assert.equal(parsed.fileLimitReached, false, `count=${count} must not falsely flag fileLimitReached`);
          assert.equal(parsed.coverageComplete, true);
          assert.equal(parsed.truncated, false);
          assert.equal(nc.totalFiles, count);
        } else {
          assert.equal(parsed.status, "partial", "201 files must report partial, not passed");
          assert.equal(parsed.fileLimitReached, true, "201 files must report fileLimitReached=true");
          assert.equal(parsed.coverageComplete, false);
          assert.equal(parsed.diagnosticsTruncated, false);
          assert.equal(parsed.truncated, false);
          assert.equal(nc.status, "partial");
          assert.equal(nc.fileLimitReached, true);
          assert.equal(nc.checkedFiles, 200);
          assert.equal(nc.minTotalFiles, 201);
          assert.match(nc.detail, />=\s*201|limit/i);
        }
      } finally {
        setDiagnosticsRunnerForTest(null);
      }
    });
  }
  console.log("[PASS] P2-A error/hidden/timeout distinction & P2-B 199/200/201 file limit boundaries");
}

async function testDiagnosticsPendingWaitPolicyAndReplacement() {
  const assertMcpError = (res, label) => {
    assert.equal(typeof res, "object", label);
    assert.equal(res.isError, true, `${label}: must have isError=true`);
    assert.equal(Array.isArray(res.content), true, `${label}: must have content array`);
    assert.equal(res.content[0]?.type, "text", `${label}: content[0].type must be 'text'`);
  };
  const assertCleanRuntime = (hub, label) => {
    assert.equal(hub.pendingRpc.size, 0, `${label}: pendingRpc must be empty`);
    assert.equal(hub._activeBatchRuns.size, 0, `${label}: _activeBatchRuns must be empty`);
    assert.equal(hub._queryJobs().length, 0, `${label}: no background jobs should be created`);
  };
  const flushMicrotasks = async (n = 4) => {
    for (let i = 0; i < n; i++) await Promise.resolve();
  };

  // 1. Legacy client unready -> policy/workspace mutation during wait (direct & single-step batch)
  const scenarios = [
    { name: "unchanged", expectAllowed: true },
    { name: "auto_to_readonly", expectAllowed: false },
    { name: "writable_to_readOnly_ws", expectAllowed: false },
  ];
  for (const sc of scenarios) {
    for (const kind of ["direct", "batch"]) {
      const host = await createTestRelayHub({ deviceId: `dev_p1c_${sc.name}_${kind}`, mode: "auto" });
      try {
        await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
        const sentRpcs = [];
        const ws = host.attachClient({
          connId: "c_leg_wait",
          ready: false,
          caps: ["cancel"],
          connectedAt: 1000,
          onSend: (msg, _raw, sock) => {
            if (msg?.type === "tool_call") {
              sentRpcs.push(msg);
              void host.hub.webSocketMessage(
                sock,
                JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: `ok:${msg.name}` })
              );
            }
          },
        });
        const pending =
          kind === "direct"
            ? host.hub.mcpCall("code_diagnostics", { path: "." })
            : host.hub.mcpCall("batch_tools", { steps: [{ tool: "code_diagnostics", arguments: { path: "." } }] });
        await flushMicrotasks();
        if (sc.name === "auto_to_readonly") {
          await host.hub.setPolicy("readonly");
        } else if (sc.name === "writable_to_readOnly_ws") {
          await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: true }]);
        }
        await host.hub.webSocketMessage(ws, JSON.stringify({ type: "hello", v: 2, caps: ["cancel"], externalTools: [] }));
        const res = await pending;
        const label = `P1-C ${sc.name}/${kind}`;
        if (sc.expectAllowed) {
          assert.equal(res.isError, false, `${label}: expected success`);
          assert.equal(sentRpcs.length, 1, `${label}: expected 1 RPC`);
          assert.equal(sentRpcs[0].args?.__readonlyMode, undefined, `${label}: writable mode must not inject __readonlyMode`);
        } else {
          assertMcpError(res, label);
          assert.equal(sentRpcs.length, 0, `${label}: expected 0 RPCs`);
        }
        assertCleanRuntime(host.hub, label);
      } finally {
        host.cleanup();
      }
    }
  }

  // 2. Modern client unready -> auto to readonly during wait -> must inject __readonlyMode=true
  for (const kind of ["direct", "batch"]) {
    const host = await createTestRelayHub({ deviceId: `dev_p1c_mod_${kind}`, mode: "auto" });
    try {
      await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
      const sentRpcs = [];
      const ws = host.attachClient({
        connId: "c_mod_wait",
        ready: false,
        caps: ["cancel", "diag-static-only"],
        connectedAt: 1000,
        onSend: (msg, _raw, sock) => {
          if (msg?.type === "tool_call") {
            sentRpcs.push(msg);
            void host.hub.webSocketMessage(
              sock,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "static-ok" })
            );
          }
        },
      });
      const pending =
        kind === "direct"
          ? host.hub.mcpCall("code_diagnostics", { path: "." })
          : host.hub.mcpCall("batch_tools", { steps: [{ tool: "code_diagnostics", arguments: { path: "." } }] });
      await flushMicrotasks();
      await host.hub.setPolicy("readonly");
      await host.hub.webSocketMessage(
        ws,
        JSON.stringify({ type: "hello", v: 2, caps: ["cancel", "diag-static-only"], externalTools: [] })
      );
      const res = await pending;
      assert.equal(res.isError, false, `P1-C modern/${kind}: expected success`);
      assert.equal(sentRpcs.length, 1, `P1-C modern/${kind}: expected 1 RPC`);
      assert.equal(sentRpcs[0].args?.__readonlyMode, true, `P1-C modern/${kind}: must reflect latest readonly mode`);
      assertCleanRuntime(host.hub, `P1-C modern/${kind}`);
    } finally {
      host.cleanup();
    }
  }

  // 3. Wait timeout while client stays unready -> reject with 0 RPCs
  for (const kind of ["direct", "batch"]) {
    const host = await createTestRelayHub({ deviceId: `dev_p1c_timeout_${kind}`, mode: "auto" });
    try {
      host.hub._clientReadyWaitMs = 60;
      await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
      let rpcCount = 0;
      host.attachClient({
        connId: "c_stuck",
        ready: false,
        caps: ["cancel"],
        connectedAt: 1000,
        onSend: (msg) => {
          if (msg?.type === "tool_call") rpcCount++;
        },
      });
      const res =
        kind === "direct"
          ? await host.hub.mcpCall("code_diagnostics", { path: "." })
          : await host.hub.mcpCall("batch_tools", { steps: [{ tool: "code_diagnostics", arguments: { path: "." } }] });
      assertMcpError(res, `P1-C timeout/${kind}`);
      assert.equal(rpcCount, 0, `P1-C timeout/${kind}: must send 0 RPCs`);
      assertCleanRuntime(host.hub, `P1-C timeout/${kind}`);
    } finally {
      host.cleanup();
    }
  }

  // 4. Client replacement during wait:
  // (a) unready modern client replaced by ready legacy client under readOnly workspace -> 0 RPCs on both
  // (b) unready client replaced by unready client -> 0 RPCs on both
  for (const kind of ["direct", "batch"]) {
    const host = await createTestRelayHub({ deviceId: `dev_p1c_replace_ro_${kind}`, mode: "auto" });
    try {
      await host.hub.setWorkspaces([{ path: "/ws-ro", enabled: true, readOnly: true }]);
      let oldRpcs = 0;
      let newRpcs = 0;
      const wsOld = host.attachClient({
        connId: "c_old_mod",
        ready: false,
        caps: ["cancel", "diag-static-only"],
        connectedAt: 1000,
        onSend: (msg) => {
          if (msg?.type === "tool_call") oldRpcs++;
        },
      });
      const pending =
        kind === "direct"
          ? host.hub.mcpCall("code_diagnostics", { path: "." })
          : host.hub.mcpCall("batch_tools", { steps: [{ tool: "code_diagnostics", arguments: { path: "." } }] });
      await flushMicrotasks();
      await host.detachClient(wsOld);
      host.attachClient({
        connId: "c_new_leg",
        ready: true,
        caps: ["cancel"],
        connectedAt: 2000,
        onSend: (msg) => {
          if (msg?.type === "tool_call") newRpcs++;
        },
      });
      const res = await pending;
      assertMcpError(res, `P1-C replace_legacy/${kind}`);
      assert.equal(oldRpcs, 0, `P1-C replace_legacy/${kind}: old socket must get 0 RPCs`);
      assert.equal(newRpcs, 0, `P1-C replace_legacy/${kind}: new legacy socket must get 0 RPCs`);
      assertCleanRuntime(host.hub, `P1-C replace_legacy/${kind}`);
    } finally {
      host.cleanup();
    }

    const host2 = await createTestRelayHub({ deviceId: `dev_p1c_replace_unready_${kind}`, mode: "auto" });
    try {
      await host2.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
      let oldRpcs = 0;
      let newRpcs = 0;
      const wsOld = host2.attachClient({
        connId: "c_old",
        ready: false,
        caps: ["cancel"],
        connectedAt: 1000,
        onSend: (msg) => {
          if (msg?.type === "tool_call") oldRpcs++;
        },
      });
      const pending =
        kind === "direct"
          ? host2.hub.mcpCall("code_diagnostics", { path: "." })
          : host2.hub.mcpCall("batch_tools", { steps: [{ tool: "code_diagnostics", arguments: { path: "." } }] });
      await flushMicrotasks();
      host2.attachClient({
        connId: "c_new_unready",
        ready: false,
        caps: ["cancel"],
        connectedAt: 2000,
        onSend: (msg) => {
          if (msg?.type === "tool_call") newRpcs++;
        },
      });
      await host2.detachClient(wsOld);
      const res = await pending;
      assertMcpError(res, `P1-C replace_unready/${kind}`);
      assert.equal(oldRpcs, 0);
      assert.equal(newRpcs, 0);
      assertCleanRuntime(host2.hub, `P1-C replace_unready/${kind}`);
    } finally {
      host2.cleanup();
    }
  }

  // 5. Async deflate-raw encoding window: policy flips to readonly mid-compression -> 0 RPCs sent
  if (typeof CompressionStream !== "undefined") {
    const OrigCS = globalThis.CompressionStream;
    const host = await createTestRelayHub({ deviceId: "dev_p1c_async_compress", mode: "auto" });
    try {
      await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
      let sentRpcs = 0;
      host.attachClient({
        connId: "c_deflate_leg",
        ready: true,
        caps: ["cancel", "deflate-raw"],
        connectedAt: 1000,
        onSend: (msg) => {
          if (msg && msg.type === "tool_call") sentRpcs++;
          if (msg === null) sentRpcs++; // binary compressed frame
        },
      });
      let flipped = false;
      globalThis.CompressionStream = class InterceptedCS extends OrigCS {
        constructor(format) {
          super(format);
          if (!flipped && format === "deflate-raw") {
            flipped = true;
            void host.hub.setPolicy("readonly");
          }
        }
      };
      const bigPath = "src/" + "a".repeat(5000) + ".mjs";
      const res = await host.hub.mcpCall("code_diagnostics", { path: bigPath });
      assert.equal(flipped, true, "CompressionStream path must have executed");
      assertMcpError(res, "P1-C async_compress");
      assert.equal(sentRpcs, 0, "P1-C async_compress: 0 frames/RPCs may be sent after mode flip");
      assertCleanRuntime(host.hub, "P1-C async_compress");
    } finally {
      globalThis.CompressionStream = OrigCS;
      host.cleanup();
    }
  }

  // 6. Round 3 acceptance: exact event-ordering matrix for connection replacement (gateway=auto, writable workspace)
  // Row 1: A itself completes handshake -> A receives 1 RPC
  // Row 2: A close notification handled first, then B becomes ready -> 0 RPCs
  // Row 3: A closed, B replaces and completes handshake FIRST, A's close arrives later -> 0 RPCs for BOTH legacy & modern B
  const assertNoWaiters = (hub, label) => {
    assertCleanRuntime(hub, label);
    assert.equal(hub._clientReadyWaiters.length, 0, `${label}: _clientReadyWaiters must be empty`);
    assert.equal(hub._clientOnlineWaiters.length, 0, `${label}: _clientOnlineWaiters must be empty`);
  };
  const orderCases = [
    { name: "a_ready", bCaps: ["cancel"], expectA: 1, expectB: 0, expectError: false },
    { name: "a_close_then_b_ready", bCaps: ["cancel"], expectA: 0, expectB: 0, expectError: true },
    { name: "b_ready_before_a_close_legacy", bCaps: ["cancel"], expectA: 0, expectB: 0, expectError: true },
    { name: "b_ready_before_a_close_modern", bCaps: ["cancel", "diag-static-only"], expectA: 0, expectB: 0, expectError: true },
  ];
  for (const oc of orderCases) {
    for (const kind of ["direct", "batch"]) {
      const host = await createTestRelayHub({ deviceId: `dev_p1c_ord_${oc.name}_${kind}`, mode: "auto" });
      try {
        await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
        let aRpcs = 0;
        let bRpcs = 0;
        const wsA = host.attachClient({
          connId: "conn_A",
          ready: false,
          caps: ["cancel"],
          connectedAt: 1000,
          onSend: (msg, _raw, sock) => {
            if (msg?.type === "tool_call") {
              aRpcs++;
              void host.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok:A" }));
            }
          },
        });
        const pending =
          kind === "direct"
            ? host.hub.mcpCall("code_diagnostics", { path: "." })
            : host.hub.mcpCall("batch_tools", { steps: [{ tool: "code_diagnostics", arguments: { path: "." } }] });
        await flushMicrotasks();
        assert.equal(host.hub._clientReadyWaiters.length, 1, `P1-C order ${oc.name}/${kind}: must enter wait queue`);
        const attachB = () =>
          host.attachClient({
            connId: "conn_B",
            ready: false,
            caps: oc.bCaps,
            connectedAt: 2000,
            onSend: (msg, _raw, sock) => {
              if (msg?.type === "tool_call") {
                bRpcs++;
                void host.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok:B" }));
              }
            },
          });
        if (oc.name === "a_ready") {
          await host.hub.webSocketMessage(wsA, JSON.stringify({ type: "hello", v: 2, caps: ["cancel"], externalTools: [] }));
        } else if (oc.name === "a_close_then_b_ready") {
          await host.detachClient(wsA);
          const wsB = attachB();
          await host.hub.webSocketMessage(wsB, JSON.stringify({ type: "hello", v: 2, caps: oc.bCaps, externalTools: [] }));
        } else {
          wsA.close();
          const wsB = attachB();
          await host.hub.webSocketMessage(wsB, JSON.stringify({ type: "hello", v: 2, caps: oc.bCaps, externalTools: [] }));
          await host.detachClient(wsA);
        }
        const res = await pending;
        const label = `P1-C order ${oc.name}/${kind}`;
        assert.equal(aRpcs, oc.expectA, `${label}: unexpected A RPC count`);
        assert.equal(bRpcs, oc.expectB, `${label}: unexpected B RPC count`);
        if (oc.expectError) {
          assertMcpError(res, label);
        } else {
          assert.equal(res.isError, false, `${label}: expected success`);
        }
        assertNoWaiters(host.hub, label);
      } finally {
        host.cleanup();
      }
    }
  }

  // 7. Unbound first-connection control (no initial socket) & non-diagnostics tool control (list_dir)
  for (const kind of ["direct", "batch"]) {
    const host = await createTestRelayHub({ deviceId: `dev_p1c_unbound_${kind}`, mode: "auto" });
    try {
      await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
      host.hub._lastClientDisconnectAt = Date.now();
      let bRpcs = 0;
      const pending =
        kind === "direct"
          ? host.hub.mcpCall("code_diagnostics", { path: "." })
          : host.hub.mcpCall("batch_tools", { steps: [{ tool: "code_diagnostics", arguments: { path: "." } }] });
      await flushMicrotasks();
      assert.equal(host.hub._clientOnlineWaiters.length, 1, `P1-C unbound/${kind}: must enter online wait queue`);
      const wsB = host.attachClient({
        connId: "conn_first_B",
        ready: false,
        caps: ["cancel"],
        connectedAt: 2000,
        onSend: (msg, _raw, sock) => {
          if (msg?.type === "tool_call") {
            bRpcs++;
            void host.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "ok:firstB" }));
          }
        },
      });
      await host.hub.webSocketMessage(wsB, JSON.stringify({ type: "hello", v: 2, caps: ["cancel"], externalTools: [] }));
      const res = await pending;
      assert.equal(res.isError, false, `P1-C unbound/${kind}: legitimate first connection must succeed`);
      assert.equal(bRpcs, 1);
      assertNoWaiters(host.hub, `P1-C unbound/${kind}`);
    } finally {
      host.cleanup();
    }
  }
  {
    const host = await createTestRelayHub({ deviceId: "dev_p1c_listdir_replace", mode: "auto" });
    try {
      await host.hub.setWorkspaces([{ path: "/ws-w", enabled: true, readOnly: false }]);
      let bRpcs = 0;
      const wsA = host.attachClient({ connId: "conn_A", ready: false, caps: ["cancel"], connectedAt: 1000 });
      const pending = host.hub.mcpCall("list_dir", { path: "." });
      await flushMicrotasks();
      wsA.close();
      const wsB = host.attachClient({
        connId: "conn_B",
        ready: false,
        caps: ["cancel"],
        connectedAt: 2000,
        onSend: (msg, _raw, sock) => {
          if (msg?.type === "tool_call") {
            bRpcs++;
            void host.hub.webSocketMessage(sock, JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "dir:B" }));
          }
        },
      });
      await host.hub.webSocketMessage(wsB, JSON.stringify({ type: "hello", v: 2, caps: ["cancel"], externalTools: [] }));
      await host.detachClient(wsA);
      const res = await pending;
      assert.equal(res.isError, false, "non-diagnostics list_dir should still dispatch to replacement B");
      assert.equal(bRpcs, 1);
      assertNoWaiters(host.hub, "P1-C list_dir replace");
    } finally {
      host.cleanup();
    }
  }

  console.log("[PASS] P1-C post-wait policy enforcement, wait timeout, client replacement & async encode guard");
}

async function testDiagnosticsDirectoryScanCoverage() {
  const realFsReaddir = fs.readdir.bind(fs);
  const assertTextAndMetaMatch = (res, label) => {
    const parsed = JSON.parse(res.text);
    const meta = res.meta || {};
    assert.equal(parsed.status, meta.status, `${label}: status mismatch`);
    assert.equal(parsed.coverageComplete, meta.coverageComplete, `${label}: coverageComplete mismatch`);
    assert.equal(parsed.unreadableDirs, meta.unreadableDirs, `${label}: unreadableDirs mismatch`);
    assert.equal(parsed.checksExecuted, meta.checksExecuted, `${label}: checksExecuted mismatch`);
    assert.equal(parsed.fileLimitReached, meta.fileLimitReached, `${label}: fileLimitReached mismatch`);
    return parsed;
  };
  const okRunner = async () => ({
    exitCode: 0,
    timedOut: false,
    cancelled: false,
    maxBufferExceeded: false,
    stdout: "",
    stderr: "",
    spawnError: null,
  });

  // 1. 6 readable JS files + 1 unreadable subdir -> partial, coverageComplete=false, no secret leak
  await withTempDir("gmh-p2c-sub-", async (ws) => {
    for (let i = 1; i <= 6; i++) {
      await fs.writeFile(path.join(ws, `f${i}.mjs`), `export const n=${i};\n`);
    }
    const badSub = path.join(ws, "restricted_sub");
    await fs.mkdir(badSub);
    setDiagnosticsRunnerForTest(okRunner);
    setDiagnosticsReaddirForTest(async (dir) => {
      if (path.resolve(dir) === path.resolve(badSub)) {
        const err = new Error("EACCES: /secret/vault/.env sk-proj-leak9999999999abcdef");
        err.code = "EACCES";
        throw err;
      }
      return realFsReaddir(dir, { withFileTypes: true });
    });
    try {
      const res = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true }]);
      assert.equal(res.ok, true);
      const parsed = assertTextAndMetaMatch(res, "P2-C subdir unreadable");
      assert.equal(parsed.status, "partial");
      assert.equal(parsed.coverageComplete, false);
      assert.equal(parsed.unreadableDirs, 1);
      assert.equal(parsed.checksExecuted, 1);
      const nc = parsed.checks.find((c) => c.name === "node-check");
      assert.equal(nc.status, "partial");
      assert.equal(nc.checkedFiles, 6);
      assert.equal(nc.unreadableDirs, 1);
      assert.ok(!res.text.includes("restricted_sub"));
      assert.ok(!res.text.includes("/secret/vault/.env"));
      assert.ok(!res.text.includes("sk-proj-leak9999999999abcdef"));
      assert.ok(!JSON.stringify(res.meta || {}).includes("sk-proj-leak9999999999abcdef"));
    } finally {
      setDiagnosticsReaddirForTest(null);
      setDiagnosticsRunnerForTest(null);
    }
  });

  // 2. Target root directory unreadable and no other check ran -> ok=false, status=failed, coverageComplete=false
  await withTempDir("gmh-p2c-root-", async (ws) => {
    setDiagnosticsRunnerForTest(okRunner);
    setDiagnosticsReaddirForTest(async (dir) => {
      if (path.resolve(dir) === path.resolve(ws)) {
        const err = new Error("EACCES: root unreadable /secret/root/.env");
        err.code = "EACCES";
        throw err;
      }
      return realFsReaddir(dir, { withFileTypes: true });
    });
    try {
      const res = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true }]);
      assert.equal(res.ok, false);
      const parsed = assertTextAndMetaMatch(res, "P2-C root unreadable");
      assert.equal(parsed.status, "failed");
      assert.equal(parsed.coverageComplete, false);
      assert.equal(parsed.unreadableDirs, 1);
      assert.equal(parsed.checksExecuted, 0);
      const nc = parsed.checks.find((c) => c.name === "node-check");
      assert.equal(nc.ran, false);
      assert.equal(nc.status, "failed");
      assert.equal(nc.unreadableDirs, 1);
      assert.ok(!res.text.includes("/secret/root/.env"));
    } finally {
      setDiagnosticsReaddirForTest(null);
      setDiagnosticsRunnerForTest(null);
    }
  });

  // 3. Readable empty directory, no checks executed -> ok=true, status=skipped, coverageComplete=false
  await withTempDir("gmh-p2c-empty-", async (ws) => {
    setDiagnosticsRunnerForTest(okRunner);
    setDiagnosticsReaddirForTest(async (dir) => realFsReaddir(dir, { withFileTypes: true }));
    try {
      const res = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true }]);
      assert.equal(res.ok, true);
      const parsed = assertTextAndMetaMatch(res, "P2-C empty readable");
      assert.equal(parsed.status, "skipped");
      assert.equal(parsed.coverageComplete, false);
      assert.equal(parsed.unreadableDirs, 0);
      assert.equal(parsed.checksExecuted, 0);
      const nc = parsed.checks.find((c) => c.name === "node-check");
      assert.equal(nc.ran, false);
      assert.equal(nc.status, "skipped");
    } finally {
      setDiagnosticsReaddirForTest(null);
      setDiagnosticsRunnerForTest(null);
    }
  });

  // 4. 6 normal readable JS files + policy-excluded node_modules & .ssh (must never be read or counted as errors)
  await withTempDir("gmh-p2c-clean-", async (ws) => {
    for (let i = 1; i <= 6; i++) {
      await fs.writeFile(path.join(ws, `f${i}.mjs`), `export const n=${i};\n`);
    }
    const nmDir = path.join(ws, "node_modules");
    const sshDir = path.join(ws, ".ssh");
    await fs.mkdir(nmDir);
    await fs.mkdir(sshDir);
    setDiagnosticsRunnerForTest(okRunner);
    setDiagnosticsReaddirForTest(async (dir) => {
      const r = path.resolve(dir);
      if (r === path.resolve(nmDir) || r === path.resolve(sshDir)) {
        throw new Error(`Policy-excluded dir should never be scanned: ${r}`);
      }
      return realFsReaddir(dir, { withFileTypes: true });
    });
    try {
      const res = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true }]);
      assert.equal(res.ok, true);
      const parsed = assertTextAndMetaMatch(res, "P2-C clean 6 files");
      assert.equal(parsed.status, "passed");
      assert.equal(parsed.coverageComplete, true);
      assert.equal(parsed.unreadableDirs, 0);
      assert.equal(parsed.checksExecuted, 1);
      const nc = parsed.checks.find((c) => c.name === "node-check");
      assert.equal(nc.checkedFiles, 6);
      assert.equal(nc.unreadableDirs, 0);
    } finally {
      setDiagnosticsReaddirForTest(null);
      setDiagnosticsRunnerForTest(null);
    }
  });

  // 5. Combined: 1 unreadable subdir + 201 JS files -> partial, fileLimitReached=true, unreadableDirs=1
  await withTempDir("gmh-p2c-combo-", async (ws) => {
    const badSub = path.join(ws, "a_unreadable");
    const manyDir = path.join(ws, "b_many");
    await fs.mkdir(badSub);
    await fs.mkdir(manyDir);
    await Promise.all(
      Array.from({ length: 201 }, (_, i) =>
        fs.writeFile(path.join(manyDir, `m_${String(i + 1).padStart(3, "0")}.mjs`), `export const x=${i};\n`)
      )
    );
    let calls = 0;
    setDiagnosticsRunnerForTest(async () => {
      calls++;
      return okRunner();
    });
    setDiagnosticsReaddirForTest(async (dir) => {
      if (path.resolve(dir) === path.resolve(badSub)) {
        throw new Error("EACCES: combo unreadable");
      }
      return realFsReaddir(dir, { withFileTypes: true });
    });
    try {
      const res = await runCodeDiagnostics({ path: "." }, [{ path: ws, enabled: true }]);
      assert.equal(res.ok, true);
      assert.equal(calls, 200);
      const parsed = assertTextAndMetaMatch(res, "P2-C combo limit+unreadable");
      assert.equal(parsed.status, "partial");
      assert.equal(parsed.fileLimitReached, true);
      assert.equal(parsed.unreadableDirs, 1);
      assert.equal(parsed.coverageComplete, false);
      assert.equal(parsed.checksExecuted, 1);
      const nc = parsed.checks.find((c) => c.name === "node-check");
      assert.equal(nc.checkedFiles, 200);
      assert.equal(nc.minTotalFiles, 201);
      assert.equal(nc.unreadableDirs, 1);
      assert.equal(nc.fileLimitReached, true);
    } finally {
      setDiagnosticsReaddirForTest(null);
      setDiagnosticsRunnerForTest(null);
    }
  });

  console.log("[PASS] P2-C directory scan coverage, unreadable dirs, policy exclusion & 200-file combo");
}

async function main() {
  await testNativeSearchQueries();
  await testNativeSearchValidationAndFallback();
  await testDiagnosticsParsersAndSubprocess();
  await testInitialContextDiscoveryAndRelay();
  await testDiagnosticsLegacyAndBatchPolicyMatrix();
  await testContextOwnershipAcrossConnections();
  await testDiagnosticsP2ARound2AndP2BLimit();
  await testDiagnosticsPendingWaitPolicyAndReplacement();
  await testDiagnosticsDirectoryScanCoverage();
  console.log("ALL FEATURE TESTS PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
