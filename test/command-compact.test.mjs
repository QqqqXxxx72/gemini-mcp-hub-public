// Tests for Upgrade 1: lightweight pure-JS RTK terminal output compaction,
// HeadTailBuffer middle-error retention, executeTool default compact=true,
// and Worker RelayHub/batch compact forwarding & approval preservation.

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  COMPACTED_TRAILER,
  compactCommandOutput,
  detectCommandFamily,
  stripAnsi,
} from "../client/command-compact.mjs";
import { HeadTailBuffer, ShellExecutorPool } from "../client/shell-pool.mjs";
import { compactCommandOutput as reExportedCompact, executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { assessCommandRisk } from "../shared/risk.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

function testStripAnsiAndShortPassthrough() {
  assert.equal(reExportedCompact, compactCommandOutput);

  const colored = "\x1b[32mPASS\x1b[0m 中文\t输出 \x1b]8;;https://example.com\x07link\x1b]8;;\x07 \x1b[2K\x9b31merr\x9b0m\x1b(B\x1bM";
  const cleaned = stripAnsi(colored);
  assert.equal(cleaned, "PASS 中文\t输出 link err");

  // Short output with ANSI only must NOT append trailer
  const shortOut = compactCommandOutput("\x1b[32mok\x1b[0m short 中文 output", { command: "echo hi" });
  assert.equal(shortOut, "ok short 中文 output");
  assert.ok(!shortOut.includes(COMPACTED_TRAILER));

  // Carriage-return overwrite progress collapses to final frame and marks compacted
  const crOut = compactCommandOutput("10% done\r50% done\r100% done\n", { command: "custom-dl" });
  assert.ok(crOut.includes("100% done"));
  assert.ok(!crOut.includes("10% done"));
  assert.ok(crOut.endsWith(COMPACTED_TRAILER));

  // Legacy numeric 2nd arg compatibility
  const longGeneric = Array.from({ length: 100 }, (_, i) => `line-${i}: ${"x".repeat(20)}`).join("\n");
  const legacyRes = compactCommandOutput(longGeneric, 500);
  assert.ok(legacyRes.length <= 500);
  assert.ok(legacyRes.endsWith(COMPACTED_TRAILER));

  // Plain short generic output unchanged without trailer
  assert.equal(compactCommandOutput("hello world"), "hello world");
  assert.equal(compactCommandOutput(""), "");
  console.log("[PASS] 1. stripAnsi, CR collapsing, short passthrough & legacy maxChars signature");
}

function testDetectCommandFamily() {
  const cases = [
    ["", "generic"],
    ["git status", "git-status"],
    ["git -C sub -c core.quotepath=false --no-pager status --short", "git-status"],
    ["cd packages/app && git status 2>&1", "git-status"],
    ["$env:LANG='C'; git log -n 20", "git-log"],
    ["git log -p -n 3", "git-diff"],
    ["git diff HEAD~1", "git-diff"],
    ["git show abc123", "git-diff"],
    ["git push origin main", "git-other"],
    ["git pull --rebase", "git-other"],
    ["git status && npm test", "generic"],
    ["git log | head -n 10", "generic"],
    ["git status; echo done", "generic"],
    ["node --test test/a.test.mjs", "js-test"],
    ["npm test", "js-test"],
    ["npm t", "js-test"],
    ["npm run test:unit", "js-test"],
    ["pnpm test", "js-test"],
    ["pnpm run test:ci", "js-test"],
    ["yarn test", "js-test"],
    ["bun test", "js-test"],
    ["npx vitest run", "js-test"],
    ["C:\\node_modules\\.bin\\jest.cmd --ci", "js-test"],
    ["pnpm exec mocha", "js-test"],
    ["npm ci", "npm-install"],
    ["pnpm install", "npm-install"],
    ["yarn add lodash", "npm-install"],
    ["npx tsc --noEmit", "tsc"],
    ["npm run typecheck", "tsc"],
    ["eslint src/", "eslint"],
    ["pnpm run lint:fix", "eslint"],
    ["pytest -q", "pytest"],
    ["python3 -m pytest tests/", "pytest"],
    ["uv run pytest", "pytest"],
    ["poetry run py.test", "pytest"],
    ["FOO=1 BAR=\"a && b\" cargo test --workspace", "cargo"],
    ["cargo +nightly clippy", "cargo"],
    ["cargo build --release", "cargo"],
    ["node -e \"console.log(1)\"", "generic"],
  ];
  for (const [cmd, expected] of cases) {
    assert.equal(detectCommandFamily(cmd), expected, `detectCommandFamily(${JSON.stringify(cmd)})`);
  }
  console.log("[PASS] 2. detectCommandFamily read-only classification & wrapper unwrapping");
}

function testGitCompactors() {
  // Clean short git status untouched
  const cleanStatus = "On branch main\nnothing to commit, working tree clean";
  assert.equal(compactCommandOutput(cleanStatus, { command: "git status" }), cleanStatus);

  // Long git status with hints, conflicts, many files, and stderr preservation
  const staged = Array.from({ length: 25 }, (_, i) => `\tmodified:   src/staged-${i}.mjs`).join("\n");
  const modified = Array.from({ length: 25 }, (_, i) => `\tmodified:   src/mod-${i}.mjs`).join("\n");
  const untracked = Array.from({ length: 20 }, (_, i) => `\ttmp/new-${i}.txt`).join("\n");
  const longStatus = [
    "On branch feat/rtk",
    "Unmerged paths:",
    '  (use "git add <file>..." to mark resolution)',
    "\tboth modified:   conflict-file.mjs",
    "Changes to be committed:",
    '  (use "git restore --staged <file>..." to unstage)',
    staged,
    "Changes not staged for commit:",
    '  (use "git add <file>..." to update what will be committed)',
    modified,
    "Untracked files:",
    '  (use "git add <file>..." to include in what will be committed)',
    untracked,
    "[stderr]",
    "warning: CRLF will be replaced by LF",
  ].join("\n");
  const stRes = compactCommandOutput(longStatus, { command: "git status" });
  assert.ok(stRes.includes("On branch feat/rtk"));
  assert.ok(stRes.includes("Conflicts (1):"));
  assert.ok(stRes.includes("conflict-file.mjs"));
  assert.ok(stRes.includes("Staged (25):"));
  assert.ok(stRes.includes("(+5 more)"));
  assert.ok(stRes.includes("Modified (25):"));
  assert.ok(stRes.includes("Untracked (20):"));
  assert.ok(!stRes.includes('(use "git add'));
  assert.ok(stRes.includes("[stderr]\nwarning: CRLF will be replaced by LF"));
  assert.ok(stRes.endsWith(COMPACTED_TRAILER));

  // Short/porcelain git status > 25 lines
  const shortStatus = [
    "## main...origin/main",
    "UU merge-conflict.js",
    ...Array.from({ length: 30 }, (_, i) => ` M src/file-${i}.js`),
    ...Array.from({ length: 20 }, (_, i) => `?? untracked-${i}.js`),
  ].join("\n");
  const shortStRes = compactCommandOutput(shortStatus, { command: "git status -s" });
  assert.ok(shortStRes.includes("## main...origin/main"));
  assert.ok(shortStRes.includes("Conflicts (1):"));
  assert.ok(shortStRes.includes("merge-conflict.js"));
  assert.ok(shortStRes.includes("Modified (30):"));
  assert.ok(shortStRes.includes("Untracked (20):"));
  assert.ok(shortStRes.endsWith(COMPACTED_TRAILER));

  // git log multi-line commits (>30 commits folded & capped)
  const multiLog = Array.from({ length: 35 }, (_, i) => {
    const hash = `${String(i + 1).padStart(8, "0")}abcdef1234567890abcdef1234567890`;
    return [
      `commit ${hash}${i === 0 ? " (HEAD -> main)" : ""}`,
      `Author: Dev ${i} <dev${i}@example.com>`,
      `Date:   2026-12-${String((i % 28) + 1).padStart(2, "0")} 10:00:00 +0800`,
      "",
      `    feat: change ${i}`,
      "",
      ` 2 files changed, ${i + 1} insertions(+), 1 deletion(-)`,
    ].join("\n");
  }).join("\n\n");
  const logRes = compactCommandOutput(multiLog, { command: "git log" });
  assert.ok(logRes.includes("00000001 (2026-12-01, Dev 0) (HEAD -> main) feat: change 0 | 2 files changed, 1 insertions(+), 1 deletion(-)"));
  assert.ok(logRes.includes("(+5 more commits omitted)"));
  assert.ok(!logRes.includes("dev0@example.com"));
  assert.ok(logRes.endsWith(COMPACTED_TRAILER));

  // git log --oneline > 35 lines
  const onelineLog = Array.from(
    { length: 45 },
    (_, i) => `${String(i + 1).padStart(7, "a")} commit message ${i}`
  ).join("\n");
  const oneRes = compactCommandOutput(onelineLog, { command: "git log --oneline" });
  assert.ok(oneRes.includes("15 more commits omitted"));
  assert.ok(oneRes.includes("commit message 0"));
  assert.ok(oneRes.includes("commit message 44"));
  assert.ok(oneRes.endsWith(COMPACTED_TRAILER));

  // git diff lockfile collapse + context trimming
  const lockLines = Array.from({ length: 80 }, (_, i) => `+    "dep-${i}": "1.0.${i}",`);
  const diffCtx = [
    "diff --git a/package-lock.json b/package-lock.json",
    "index 1111111..2222222 100644",
    "--- a/package-lock.json",
    "+++ b/package-lock.json",
    "@@ -1,2 +1,80 @@",
    ...lockLines,
    "diff --git a/src/app.mjs b/src/app.mjs",
    "index 3333333..4444444 100644",
    "--- a/src/app.mjs",
    "+++ b/src/app.mjs",
    "@@ -1,12 +1,12 @@",
    " line1",
    " line2",
    " line3",
    " line4",
    " line5",
    "-const oldVal = 1;",
    "+const newVal = 2;",
    " line6",
    " line7",
    " line8",
    " line9",
    " line10",
  ].join("\n");
  const diffRes = compactCommandOutput(diffCtx, { command: "git diff" });
  assert.ok(diffRes.includes("[lockfile/minified diff omitted: +80 -0 lines]"));
  assert.ok(!diffRes.includes('"dep-50"'));
  assert.ok(!diffRes.includes("index 3333333..4444444"));
  assert.ok(diffRes.includes("-const oldVal = 1;"));
  assert.ok(diffRes.includes("+const newVal = 2;"));
  assert.ok(diffRes.includes("..."));
  assert.ok(!diffRes.includes(" line2\n"));
  assert.ok(!diffRes.includes(" line9\n"));
  assert.ok(diffRes.endsWith(COMPACTED_TRAILER));

  // git push progress folding while keeping rejection error
  const pushOut = [
    "Enumerating objects: 10, done.",
    "Counting objects: 100% (10/10), done.",
    "Compressing objects: 100% (6/6), done.",
    "Writing objects: 100% (6/6), 1.2 KiB, done.",
    "To https://example.com/repo.git",
    " ! [rejected] main -> main (non-fast-forward)",
    "error: failed to push some refs to 'https://example.com/repo.git'",
  ].join("\n");
  const pushRes = compactCommandOutput(pushOut, { command: "git push origin main" });
  assert.ok(pushRes.includes("[git: 4 progress lines omitted]"));
  assert.ok(pushRes.includes("! [rejected] main -> main"));
  assert.ok(pushRes.includes("error: failed to push some refs"));
  assert.ok(pushRes.endsWith(COMPACTED_TRAILER));
  console.log("[PASS] 3. git status/log/diff/push compactors & stderr preservation");
}

function testJsTestAndNpmInstallCompactors() {
  // node --test TAP output
  const tap = [
    "TAP version 13",
    "# Subtest: passing suite",
    ...Array.from({ length: 12 }, (_, i) => `ok ${i + 1} - passes ${i}`),
    "not ok 13 - breaks math",
    "  ---",
    "  duration_ms: 1.23",
    "  failureType: 'testCodeFailure'",
    "  error: 'expected 4 to equal 5'",
    "  ...",
    "# tests 13",
    "# pass 12",
    "# fail 1",
  ].join("\n");
  const tapRes = compactCommandOutput(tap, { command: "node --test" });
  assert.ok(tapRes.includes("passing/noise lines omitted"));
  assert.ok(tapRes.includes("not ok 13 - breaks math"));
  assert.ok(tapRes.includes("expected 4 to equal 5"));
  assert.ok(tapRes.includes("# fail 1"));
  assert.ok(tapRes.endsWith(COMPACTED_TRAILER));

  // node --test spec + vitest + jest + custom [PASS]
  const vitest = [
    " RUN  v2.1.0 /repo",
    ...Array.from({ length: 8 }, (_, i) => ` ✓ test/a.test.mjs > case ${i} (2ms)`),
    " ❯ test/b.test.mjs (1 test | 1 failed)",
    "   × fails loudly",
    "     AssertionError: expected false to be true",
    "     at test/b.test.mjs:10:5",
    " Test Files  1 failed | 1 passed (2)",
    "      Tests  1 failed | 8 passed (9)",
  ].join("\n");
  const vitestRes = compactCommandOutput(vitest, { command: "npx vitest run" });
  assert.ok(vitestRes.includes("passing/noise lines omitted"));
  assert.ok(vitestRes.includes("× fails loudly"));
  assert.ok(vitestRes.includes("AssertionError: expected false to be true"));
  assert.ok(vitestRes.includes("Test Files  1 failed | 1 passed (2)"));

  const jest = [
    ...Array.from({ length: 6 }, (_, i) => `PASS src/mod${i}.test.js`),
    "FAIL src/bad.test.js",
    "  ● bad behavior",
    "    Expected: 1",
    "    Received: 2",
    "Test Suites: 1 failed, 6 passed, 7 total",
  ].join("\n");
  const jestRes = compactCommandOutput(jest, { command: "jest" });
  assert.ok(jestRes.includes("passing/noise lines omitted"));
  assert.ok(jestRes.includes("FAIL src/bad.test.js"));
  assert.ok(jestRes.includes("Received: 2"));
  assert.ok(jestRes.includes("Test Suites: 1 failed, 6 passed, 7 total"));

  const customRunner = [
    ...Array.from({ length: 10 }, (_, i) => `[PASS] check ${i}`),
    "ALL CHECKS PASSED!",
  ].join("\n");
  const customRes = compactCommandOutput(customRunner, { command: "npm test" });
  assert.ok(customRes.includes("10 passing/noise lines omitted"));
  assert.ok(customRes.includes("ALL CHECKS PASSED!"));

  // npm install
  const npmOut = [
    "npm http fetch GET 200 https://registry.npmjs.org/a 12ms",
    "npm http fetch GET 200 https://registry.npmjs.org/b 15ms",
    "idealTree:proj: sill idealTree buildDeps",
    "reify:pkg: timing reifyNode:node_modules/pkg Completed in 10ms",
    ...Array.from({ length: 14 }, (_, i) => `npm warn deprecated pkg-${i}@1.0.0`),
    "npm ERR! code ERESOLVE",
    "npm ERR! ERESOLVE unable to resolve dependency tree",
    "added 10 packages in 2s",
  ].join("\n");
  const npmRes = compactCommandOutput(npmOut, { command: "npm install" });
  assert.ok(npmRes.includes("[npm: 4 progress/noise lines omitted]"));
  assert.ok(npmRes.includes("(+4 more npm warn lines omitted)"));
  assert.ok(npmRes.includes("npm ERR! code ERESOLVE"));
  assert.ok(npmRes.includes("added 10 packages in 2s"));
  assert.ok(npmRes.endsWith(COMPACTED_TRAILER));
  console.log("[PASS] 4. js-test (node --test/vitest/jest/custom) & npm install compactors");
}

function testTscEslintPytestCargoCompactors() {
  // tsc grouped by file + code summary
  const tscOut = [
    ...Array.from({ length: 10 }, (_, i) => [
      `src/a.ts(${i + 1},3): error TS2322: Type 'string' is not assignable to type 'number'.`,
      `${i + 1}   const x: number = "bad";`,
      `    ~~~~~~~`,
    ].join("\n")),
    "src/b.ts:12:5 - error TS2345: Argument mismatch.",
    "error TS5023: Unknown compiler option '--bogus'.",
    "Found 11 errors in 2 files.",
  ].join("\n");
  const tscRes = compactCommandOutput(tscOut, { command: "npx tsc --noEmit" });
  assert.ok(tscRes.includes("tsc: 11 errors across 2 files (TS2322: 10, TS2345: 1)"));
  assert.ok(tscRes.includes("src/a.ts (10):"));
  assert.ok(tscRes.includes("(+2 more)"));
  assert.ok(tscRes.includes("src/b.ts (1):"));
  assert.ok(tscRes.includes("error TS5023:"));
  assert.ok(tscRes.includes("Found 11 errors in 2 files."));
  assert.ok(!tscRes.includes("~~~~~~~"));
  assert.ok(tscRes.endsWith(COMPACTED_TRAILER));

  // eslint errors prioritized over excessive warnings
  const eslintOut = [
    "/repo/src/a.js",
    "  1:5  error    'x' is assigned a value but never used  no-unused-vars",
    ...Array.from({ length: 18 }, (_, i) => `  ${i + 2}:1  warning  Unexpected console statement  no-console`),
    "/repo/src/b.js",
    "  4:1  error    Missing semicolon  semi",
    "✖ 20 problems (2 errors, 18 warnings)",
  ].join("\n");
  const eslintRes = compactCommandOutput(eslintOut, { command: "eslint src/" });
  assert.ok(eslintRes.includes("eslint: 2 errors, 18 warnings across 2 files"));
  assert.ok(eslintRes.includes("no-unused-vars"));
  assert.ok(eslintRes.includes("Missing semicolon [semi]"));
  assert.ok(eslintRes.includes("[warnings condensed: 18 warnings (no-console: 18)]"));
  assert.ok(!eslintRes.includes("2:1 warning Unexpected console"));
  assert.ok(eslintRes.includes("✖ 20 problems (2 errors, 18 warnings)"));

  // pytest
  const pytestOut = [
    "==== test session starts ====",
    "platform linux -- Python 3.12.0, pytest-8.0.0",
    "rootdir: /repo",
    "configfile: pyproject.toml",
    "plugins: anyio-4.0",
    "collected 12 items",
    ...Array.from({ length: 10 }, (_, i) => `tests/test_ok.py::test_case_${i} PASSED [ ${i * 10}%]`),
    "tests/test_ok.py .......... [ 90%]",
    "==== FAILURES ====",
    "____ test_broken ____",
    "E   AssertionError: 1 != 2",
    "==== warnings summary ====",
    ...Array.from({ length: 8 }, (_, i) => `warn line ${i}`),
    "==== short test summary info ====",
    "FAILED tests/test_bad.py::test_broken - AssertionError: 1 != 2",
    "==== 1 failed, 11 passed in 0.42s ====",
  ].join("\n");
  const pytestRes = compactCommandOutput(pytestOut, { command: "python -m pytest" });
  assert.ok(pytestRes.includes("passing/metadata lines omitted"));
  assert.ok(!pytestRes.includes("platform linux"));
  assert.ok(!pytestRes.includes("test_case_5 PASSED"));
  assert.ok(pytestRes.includes("collected 12 items"));
  assert.ok(pytestRes.includes("E   AssertionError: 1 != 2"));
  assert.ok(pytestRes.includes("FAILED tests/test_bad.py::test_broken"));
  assert.ok(pytestRes.includes("more warning lines omitted"));
  assert.ok(pytestRes.endsWith(COMPACTED_TRAILER));

  // cargo
  const cargoOut = [
    "Downloading crates ...",
    "  Downloaded serde v1.0.0",
    "   Compiling proc-macro2 v1.0.0",
    "   Compiling serde v1.0.0",
    "   Compiling app v0.1.0",
    "error[E0308]: mismatched types",
    " --> src/main.rs:10:5",
    "  |",
    "10|     let x: u32 = \"hi\";",
    "  |                  ^^^^ expected `u32`, found `&str`",
    "  = note: expected type `u32`",
    "",
    ...Array.from({ length: 6 }, (_, i) => `test mod::ok_${i} ... ok`),
    "test mod::broken ... FAILED",
    "failures:",
    "---- mod::broken stdout ----",
    "thread 'mod::broken' panicked at src/lib.rs:5:9: boom",
    "test result: FAILED. 6 passed; 1 failed; 0 ignored",
  ].join("\n");
  const cargoRes = compactCommandOutput(cargoOut, { command: "cargo test" });
  assert.ok(cargoRes.includes("[cargo: 5 build/compile progress lines omitted]"));
  assert.ok(cargoRes.includes("[cargo: 6 ok test lines omitted]"));
  assert.ok(cargoRes.includes("error[E0308]: mismatched types"));
  assert.ok(cargoRes.includes("--> src/main.rs:10:5"));
  assert.ok(cargoRes.includes("test mod::broken ... FAILED"));
  assert.ok(cargoRes.includes("panicked at src/lib.rs:5:9: boom"));
  assert.ok(cargoRes.includes("test result: FAILED. 6 passed; 1 failed; 0 ignored"));
  assert.ok(cargoRes.endsWith(COMPACTED_TRAILER));
  console.log("[PASS] 5. tsc, eslint, pytest & cargo compactors");
}

function testGenericDedupAndMiddleErrorPreservation() {
  // Consecutive duplicate line dedup
  const dupInput = [
    "header",
    ...Array.from({ length: 8 }, () => "waiting for db..."),
    "ready",
    "",
    "",
    "",
    "done",
  ].join("\n");
  const dupRes = compactCommandOutput(dupInput, { command: "custom-cmd" });
  assert.ok(dupRes.includes("waiting for db...  [×8]"));
  assert.ok(dupRes.endsWith(COMPACTED_TRAILER));

  // Middle-error preservation inside compactCommandOutput when exceeding maxChars
  const head = Array.from({ length: 60 }, (_, i) => `head-${i} ${"h".repeat(30)} 0 errors`);
  const midNoise1 = Array.from({ length: 120 }, (_, i) => `step-a-${i} ${"a".repeat(30)} 0 failed`);
  const midErr = [
    "before-err-context",
    "TypeError: MIDDLE_BOOM_MARKER is not a function",
    "    at processItem (src/worker.mjs:42:9)",
  ];
  const midNoise2 = Array.from({ length: 120 }, (_, i) => `step-b-${i} ${"b".repeat(30)} # fail 0`);
  const tail = Array.from({ length: 60 }, (_, i) => `tail-${i} ${"t".repeat(30)}`);
  const full = [...head, ...midNoise1, ...midErr, ...midNoise2, ...tail].join("\n");

  const maxChars = 3000;
  const res = compactCommandOutput(full, { command: "my-build", maxChars });
  assert.ok(res.length <= maxChars, `Expected <= ${maxChars}, got ${res.length}`);
  assert.ok(res.includes("MIDDLE_BOOM_MARKER"), "Middle error must survive maxChars truncation");
  assert.ok(res.includes("before-err-context"));
  assert.ok(res.includes("preserved"));
  assert.ok(res.includes("middle error/context lines"));
  assert.ok(!res.includes("step-a-10 "), "Zero-error summary lines must not flood error capture");
  assert.ok(res.endsWith(COMPACTED_TRAILER));

  // UTF-16 surrogate pair safety on ultra-long single line truncation
  const emojiLine = "🚀".repeat(2500);
  const emojiRes = compactCommandOutput(emojiLine, { command: "echo-big", maxChars: 1000 });
  assert.ok(emojiRes.length <= 1000);
  assert.ok(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(emojiRes), "No lone high surrogate");
  assert.ok(!/(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(emojiRes), "No lone low surrogate");

  // Uncompacted text within (maxChars - trailerLen, maxChars] must stay verbatim (no truncation / trailer)
  const nearLimit = "A".repeat(480);
  assert.equal(compactCommandOutput(nearLimit, { command: "echo-near", maxChars: 500 }), nearLimit);

  // Middle error preceded by a 400-char non-error context line survives tight maxChars=1400 budget
  const tightHead = Array.from({ length: 15 }, (_, i) => `h-${i} ${"x".repeat(25)}`);
  const tightMid1 = Array.from({ length: 20 }, (_, i) => `m1-${i} ${"a".repeat(25)}`);
  const longCtx = `ctx-${"c".repeat(396)}`;
  const tightErr = "TypeError: TIGHT_CTX_SURVIVES_BOOM is not defined";
  const tightMid2 = Array.from({ length: 20 }, (_, i) => `m2-${i} ${"b".repeat(25)}`);
  const tightTail = Array.from({ length: 15 }, (_, i) => `t-${i} ${"y".repeat(25)}`);
  const tightRes = compactCommandOutput([...tightHead, ...tightMid1, longCtx, tightErr, ...tightMid2, ...tightTail].join("\n"), {
    command: "tight-build",
    maxChars: 1400,
  });
  assert.ok(tightRes.length <= 1400, `Expected <= 1400, got ${tightRes.length}`);
  assert.ok(tightRes.includes("TIGHT_CTX_SURVIVES_BOOM"), "Long preceding context line must not crowd out error line");
  assert.ok(tightRes.endsWith(COMPACTED_TRAILER));

  // HeadTailBuffer middle error capture when evicted by > 64 KiB stdout
  const ht = new HeadTailBuffer(8 * 1024, 24 * 1024, 8 * 1024);
  ht.push("HEAD_MARKER\n" + "H".repeat(8200) + "\n");
  ht.push("mid-noise-before\n".repeat(900)); // ~15 KiB
  ht.push("context before crash\n\x1b[31mTypeError: EVICTED_MIDDLE_CRASH\x1b[0m\n    at boom (x.mjs:9:1)\n    at main (x.mjs:2:1)\n");
  ht.push("0 errors, 0 failed in clean step\n".repeat(20));
  ht.push("tail-filler-line\n".repeat(2400)); // > 40 KiB pushes crash out of 24 KiB tail
  const htOut1 = ht.toString();
  const htOut2 = ht.toString();
  assert.equal(htOut1, htOut2, "HeadTailBuffer.toString() must be idempotent");
  assert.ok(htOut1.includes("HEAD_MARKER"));
  assert.ok(htOut1.includes("EVICTED_MIDDLE_CRASH"), "Evicted middle error must be retained");
  assert.ok(htOut1.includes("context before crash"));
  assert.ok(htOut1.includes("captured"));
  assert.ok(htOut1.includes("end of captured middle errors"));
  assert.ok(!htOut1.includes("\x1b[31m"), "ANSI stripped in captured middle error lines");

  // HeadTailBuffer single giant chunk branch (buf.length >= tailMax)
  const htBig = new HeadTailBuffer(100, 200, 1024);
  htBig.push("H".repeat(120) + "\n");
  htBig.push(
    Buffer.from(
      "prev-ctx\nAssertionError: GIANT_CHUNK_MID_ERR\nstack line 1\n" + "z".repeat(400) + "\nTAIL_END",
      "utf-8"
    )
  );
  const htBigOut = htBig.toString();
  assert.ok(htBigOut.includes("GIANT_CHUNK_MID_ERR"));
  assert.ok(htBigOut.includes("TAIL_END"));
  console.log("[PASS] 6. generic dedup, middle-error preservation & HeadTailBuffer retention");
}

async function testExecuteToolDefaultCompactAndRiskUnchanged() {
  // Risk classification must remain completely unchanged
  assert.equal(assessCommandRisk("pwd", "safe").riskLevel, "safe");
  assert.equal(assessCommandRisk("git status", "safe").riskLevel, "moderate");
  assert.equal(assessCommandRisk("rm -rf build", "safe").riskLevel, "high");

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-rtk-tool-"));
  const workspaces = [{ path: tmpDir, enabled: true, readOnly: false }];
  const state = { mode: "auto", workspaces, localWorkspaces: workspaces };

  const origRun = ShellExecutorPool.prototype.run;
  const noisyStdout = [
    ...Array.from({ length: 12 }, (_, i) => `\x1b[32m✓\x1b[0m test ${i} passed`),
    "not ok 13 - sample fail",
    "AssertionError: TOOL_E2E_ERR",
    "# tests 13",
    "# fail 1",
  ].join("\n");

  ShellExecutorPool.prototype.run = async () => ({
    exitCode: 1,
    stdout: noisyStdout,
    stderr: "",
    timedOut: false,
    cancelled: false,
    durationMs: 5,
    tier: "tier0-direct",
  });

  try {
    // Default compact is true
    const defRes = await executeTool("run_command", { command: "node --test" }, state);
    assert.equal(defRes.ok, false);
    assert.ok(defRes.text.includes("[exit 1]"));
    assert.ok(defRes.text.includes("passing/noise lines omitted"));
    assert.ok(defRes.text.includes("TOOL_E2E_ERR"));
    assert.ok(defRes.text.includes(COMPACTED_TRAILER));
    assert.ok(!defRes.text.includes("\x1b[32m"));
    // meta.stdout remains uncompacted
    assert.ok(defRes.meta.stdout.includes("test 5 passed"));

    // Explicit compact: false returns lossless raw text with ANSI intact and no trailer
    const rawRes = await executeTool("run_command", { command: "node --test", compact: false }, state);
    assert.equal(rawRes.ok, false);
    assert.ok(rawRes.text.includes("\x1b[32m✓\x1b[0m test 5 passed"));
    assert.ok(!rawRes.text.includes(COMPACTED_TRAILER));

    // Safe native read commands stay clean without trailer
    for (const cmd of ["pwd", "echo hi", "node -v"]) {
      const nRes = await executeTool("run_command", { command: cmd }, state);
      assert.equal(nRes.ok, true);
      assert.equal(nRes.meta.tier, "native");
      assert.ok(!nRes.text.includes(COMPACTED_TRAILER), `Unexpected trailer for '${cmd}': ${nRes.text}`);
    }
  } finally {
    ShellExecutorPool.prototype.run = origRun;
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  console.log("[PASS] 7. executeTool default compact=true, compact=false lossless, native clean & risk unchanged");
}

async function testWorkerRelayCompactDefaultsAndApprovals() {
  const doHost = await createTestRelayHub({ mode: "auto" });
  const calls = [];
  try {
    doHost.attachClient({
      onSend(msg, _raw, ws) {
        if (msg?.type === "tool_call") {
          calls.push({ name: msg.name, args: structuredClone(msg.args) });
          setTimeout(() => {
            if (!doHost.hub.pendingRpc.has(msg.id)) return;
            void doHost.hub.webSocketMessage(
              ws,
              JSON.stringify({ type: "tool_result", id: msg.id, ok: true, text: "[exit 0]\nok", meta: {} })
            );
          }, 5);
        }
      },
    });

    // Direct safe run_command defaults to compact: true, forwards compact: false
    await doHost.hub._handleToolCall("run_command", { command: "echo hi", reason: "test default" });
    assert.equal(calls.at(-1).name, "run_command");
    assert.equal(calls.at(-1).args.compact, true);

    await doHost.hub._handleToolCall("run_command", { command: "echo hi", compact: false, reason: "test raw" });
    assert.equal(calls.at(-1).args.compact, false);

    // Auto-mode approval preserves default compact: true and explicit compact: false
    const apDef = JSON.parse(
      (await doHost.hub._handleToolCall("run_command", { command: "git status", reason: "审批默认压缩" })).content[0].text
    );
    const apRaw = JSON.parse(
      (await doHost.hub._handleToolCall("run_command", { command: "git status", compact: false, reason: "审批原文" })).content[0].text
    );
    assert.equal(apDef.status, "APPROVAL_REQUIRED");
    assert.equal(apRaw.status, "APPROVAL_REQUIRED");

    const beforeAp = calls.length;
    await doHost.hub.decideApproval(apDef.approval_id, "approve");
    await doHost.hub.decideApproval(apRaw.approval_id, "approve");
    assert.equal(calls.length - beforeAp, 2);
    assert.equal(calls[beforeAp].args.compact, true);
    assert.equal(calls[beforeAp + 1].args.compact, false);

    // batch_tools run_command step defaults to compact: true and forwards compact: false
    const apBatch = JSON.parse(
      (
        await doHost.hub._handleToolCall("batch_tools", {
          steps: [
            { tool: "run_command", arguments: { command: "git status" } },
            { tool: "run_command", arguments: { command: "git status", compact: false } },
          ],
          reason: "批处理压缩测试",
        })
      ).content[0].text
    );
    assert.equal(apBatch.status, "APPROVAL_REQUIRED");
    const beforeBatch = calls.length;
    await doHost.hub.decideApproval(apBatch.approval_id, "approve");
    assert.equal(calls.length - beforeBatch, 2);
    assert.equal(calls[beforeBatch].args.compact, true);
    assert.equal(calls[beforeBatch + 1].args.compact, false);
  } finally {
    doHost.cleanup();
  }
  console.log("[PASS] 8. Worker DO direct, approval & batch_tools compact forwarding");
}

async function main() {
  testStripAnsiAndShortPassthrough();
  testDetectCommandFamily();
  testGitCompactors();
  testJsTestAndNpmInstallCompactors();
  testTscEslintPytestCargoCompactors();
  testGenericDedupAndMiddleErrorPreservation();
  await testExecuteToolDefaultCompactAndRiskUnchanged();
  await testWorkerRelayCompactDefaultsAndApprovals();
  console.log("ALL COMMAND COMPACT TESTS PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
