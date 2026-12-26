// Offline boundary tests for S9 tiered Worker bundle budget gating.
// Zero wrangler invocations, zero network, zero ports; temp dirs stay in project/_scratch/s9-budget/.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import {
  WORKER_BUNDLE_HARD_MAX_BYTES,
  WORKER_BUNDLE_MAX_BYTES,
  WORKER_BUNDLE_OK_MAX_BYTES,
  WORKER_BUNDLE_REVIEW_ENV,
  WORKER_BUNDLE_WARN_MAX_BYTES,
  classifyWorkerBundleBudget,
  computeBundleDigest,
  formatWorkerBundleReport,
  measureBundleDirectory,
  parseBundleCliArgs,
  runWorkerBundleCli,
  validateBudgetReview,
} from "../scripts/check-worker-bundle.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s9-budget");

async function makeTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, prefix));
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function testConstantsAndInvalidInputs() {
  assert.equal(WORKER_BUNDLE_OK_MAX_BYTES, 262_144);
  assert.equal(WORKER_BUNDLE_MAX_BYTES, WORKER_BUNDLE_OK_MAX_BYTES);
  assert.equal(WORKER_BUNDLE_WARN_MAX_BYTES, 327_680);
  assert.equal(WORKER_BUNDLE_HARD_MAX_BYTES, 393_216);

  for (const bad of [0, -1, -262144, 1.5, 262144.1, NaN, Infinity, -Infinity, "262144", null, undefined, {}, []]) {
    const res = classifyWorkerBundleBudget(bad);
    assert.equal(res.status, "invalid", `expected invalid for ${String(bad)}`);
    assert.equal(res.level, "fail");
    assert.equal(res.ok, false);
    assert.equal(res.requiresReview, false);
    assert.equal(res.reviewAccepted, false);
  }
  console.log("[PASS] 1. budget constants & invalid/empty byte rejection");
}

function testTierBoundariesAndReviewRules() {
  const hashA = "a".repeat(64);
  const hashB = "b".repeat(64);
  const goodReason = "Added S7 project_test mandatory approval guards and scope validation";
  const goodZhReason = "新增 S7 受限测试引擎审批校验与工作区边界限制，体积仍低于 384 KiB";

  // <= 256 KiB -> ok
  for (const bytes of [1, 1024, WORKER_BUNDLE_OK_MAX_BYTES - 1, WORKER_BUNDLE_OK_MAX_BYTES]) {
    const r = classifyWorkerBundleBudget(bytes);
    assert.equal(r.status, "ok", `bytes=${bytes}`);
    assert.equal(r.level, "ok");
    assert.equal(r.ok, true);
    assert.equal(r.requiresReview, false);
  }

  // > 256 KiB && < 320 KiB -> warn (still passes without review, visibly warns)
  for (const bytes of [WORKER_BUNDLE_OK_MAX_BYTES + 1, 300_000, WORKER_BUNDLE_WARN_MAX_BYTES - 1]) {
    const r = classifyWorkerBundleBudget(bytes);
    assert.equal(r.status, "warn", `bytes=${bytes}`);
    assert.equal(r.level, "warn");
    assert.equal(r.ok, true);
    assert.equal(r.requiresReview, false);
    assert.match(r.message, /warn/i);
  }

  // >= 320 KiB && < 384 KiB -> review required
  for (const bytes of [WORKER_BUNDLE_WARN_MAX_BYTES, 350_000, WORKER_BUNDLE_HARD_MAX_BYTES - 1]) {
    const noRev = classifyWorkerBundleBudget(bytes, { bundleSha256: hashA });
    assert.equal(noRev.status, "review_required", `bytes=${bytes}`);
    assert.equal(noRev.level, "fail");
    assert.equal(noRev.ok, false);
    assert.equal(noRev.requiresReview, true);
    assert.equal(noRev.reviewAccepted, false);
    assert.match(noRev.message, /--review-file/);

    // Valid matching English & Chinese reviews pass
    const okEn = classifyWorkerBundleBudget(bytes, {
      bundleSha256: hashA,
      review: { bytes, sha256: hashA, reason: goodReason },
    });
    assert.equal(okEn.status, "reviewed");
    assert.equal(okEn.level, "review");
    assert.equal(okEn.ok, true);
    assert.equal(okEn.reviewAccepted, true);
    assert.equal(okEn.reviewReason, goodReason);

    const okZh = classifyWorkerBundleBudget(bytes, {
      bundleSha256: hashA,
      review: { bytes, sha256: hashA.toUpperCase(), reason: goodZhReason },
    });
    assert.equal(okZh.status, "reviewed");
    assert.equal(okZh.ok, true);

    // Mismatched sha256 or bytes fails
    const badHash = classifyWorkerBundleBudget(bytes, {
      bundleSha256: hashA,
      review: { bytes, sha256: hashB, reason: goodReason },
    });
    assert.equal(badHash.ok, false);
    assert.equal(badHash.status, "review_required");

    const badBytes = classifyWorkerBundleBudget(bytes, {
      bundleSha256: hashA,
      review: { bytes: bytes - 1, sha256: hashA, reason: goodReason },
    });
    assert.equal(badBytes.ok, false);
    assert.equal(badBytes.status, "review_required");

    // Missing digest fails closed even if review supplied
    const noDigest = classifyWorkerBundleBudget(bytes, {
      bundleSha256: "",
      review: { bytes, sha256: hashA, reason: goodReason },
    });
    assert.equal(noDigest.ok, false);
    assert.equal(noDigest.status, "review_required");
  }

  // Reason & forbidden extra/skip fields validation (no language heuristics; concise length + no control chars)
  for (const badReview of [
    null,
    "skip",
    [],
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: "" },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: "   \t\n  " },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: "ok" },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: "n/a" },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: "line1\nline2" },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: "bad\u0000reason" },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: "x".repeat(501) },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: 12345 },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: goodReason, skip: true },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: goodReason, bypass: true },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, SYNTH_KEY_SECRET: true },
    { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: "short", reason: goodReason },
  ]) {
    const v = validateBudgetReview(badReview, {
      totalBytes: WORKER_BUNDLE_WARN_MAX_BYTES,
      bundleSha256: hashA,
    });
    assert.equal(v.valid, false, `expected invalid review for ${JSON.stringify(badReview)}`);
    assert.ok(!v.error.includes("SYNTH_KEY_SECRET"), "must not echo untrusted field names");
  }

  // Short meaningful reasons in Chinese or English pass without language heuristics
  for (const okReason of ["新增审批校验", "S7 scope guard", "Add chunk check"]) {
    const v = validateBudgetReview(
      { bytes: WORKER_BUNDLE_WARN_MAX_BYTES, sha256: hashA, reason: okReason },
      { totalBytes: WORKER_BUNDLE_WARN_MAX_BYTES, bundleSha256: hashA }
    );
    assert.equal(v.valid, true, `expected valid reason: ${okReason}`);
  }

  // >= 384 KiB -> HARD FAIL even with perfectly matching review!
  for (const bytes of [WORKER_BUNDLE_HARD_MAX_BYTES, WORKER_BUNDLE_HARD_MAX_BYTES + 1, 512 * 1024]) {
    const r = classifyWorkerBundleBudget(bytes, {
      bundleSha256: hashA,
      review: { bytes, sha256: hashA, reason: goodReason },
    });
    assert.equal(r.status, "fail", `bytes=${bytes}`);
    assert.equal(r.level, "fail");
    assert.equal(r.ok, false);
    assert.equal(r.reviewAccepted, false);
    assert.match(r.message, /hard limit/i);
  }
  console.log("[PASS] 2. tier boundaries (<=256, >256..<320, >=320..<384, >=384) & review binding rules");
}

async function testMeasureBundleDirectoryAndCli(tmpDir) {
  // Empty dir & non-JS dir -> invalid (empty build fails)
  const emptyDir = path.join(tmpDir, "empty-out");
  await fs.mkdir(emptyDir, { recursive: true });
  const emptyRes = await measureBundleDirectory(emptyDir);
  assert.equal(emptyRes.totalBytes, 0);
  assert.equal(emptyRes.status, "invalid");
  assert.equal(emptyRes.ok, false);

  const nonJsDir = path.join(tmpDir, "non-js-out");
  await fs.mkdir(nonJsDir, { recursive: true });
  await fs.writeFile(path.join(nonJsDir, "assets.txt"), "hello", "utf-8");
  const nonJsRes = await measureBundleDirectory(nonJsDir);
  assert.equal(nonJsRes.totalBytes, 0);
  assert.equal(nonJsRes.status, "invalid");
  assert.equal(nonJsRes.ok, false);

  // Zero-byte JS bundle -> invalid
  const zeroJsDir = path.join(tmpDir, "zero-js-out");
  await fs.mkdir(zeroJsDir, { recursive: true });
  await fs.writeFile(path.join(zeroJsDir, "index.js"), Buffer.alloc(0));
  const zeroRes = await measureBundleDirectory(zeroJsDir);
  assert.equal(zeroRes.totalBytes, 0);
  assert.equal(zeroRes.status, "invalid");
  assert.equal(zeroRes.ok, false);

  // Digest determinism & sensitivity to file change
  const revDir = path.join(tmpDir, "review-tier-out");
  await fs.mkdir(revDir, { recursive: true });
  const buf1 = Buffer.alloc(WORKER_BUNDLE_WARN_MAX_BYTES, "A");
  await fs.writeFile(path.join(revDir, "index.js"), buf1);
  const m1 = await measureBundleDirectory(revDir);
  assert.equal(m1.status, "review_required");
  assert.equal(m1.ok, false);
  assert.equal(m1.files.length, 1);
  assert.equal(m1.files[0].sha256, sha256Hex(buf1));
  assert.match(m1.bundleSha256, /^[0-9a-f]{64}$/);
  assert.equal((await fs.readdir(revDir)).length, 1, "must never write review metadata into artifact directory");

  // Review JSON outside artifact directory unlocks exact matching artifact
  const reviewPath = path.join(tmpDir, "bundle-review.json");
  await fs.writeFile(
    reviewPath,
    JSON.stringify({
      bytes: m1.totalBytes,
      sha256: m1.bundleSha256,
      reason: "Synthetic test bundle growth for S7/S8 approval audit coverage",
    }),
    "utf-8"
  );
  const mReviewed = await measureBundleDirectory(revDir, { reviewFile: reviewPath });
  assert.equal(mReviewed.status, "reviewed");
  assert.equal(mReviewed.ok, true);
  assert.equal(mReviewed.reviewAccepted, true);
  assert.equal((await fs.readdir(revDir)).length, 1, "review check must never touch artifact directory");

  // Single-byte content mutation (same size!) invalidates digest-bound review
  const buf2 = Buffer.from(buf1);
  buf2[0] = "B".charCodeAt(0);
  await fs.writeFile(path.join(revDir, "index.js"), buf2);
  const mTampered = await measureBundleDirectory(revDir, { reviewFile: reviewPath });
  assert.equal(mTampered.totalBytes, m1.totalBytes);
  assert.notEqual(mTampered.bundleSha256, m1.bundleSha256);
  assert.equal(mTampered.status, "review_required");
  assert.equal(mTampered.ok, false);

  // Unreadable or malformed review JSON still fails closed without echoing raw JSON snippets
  const secretSnippet = "SYNTH_SECRET_SNIPPET_987654";
  const badJsonReviewPath = path.join(tmpDir, "bad-review.json");
  await fs.writeFile(badJsonReviewPath, `{"secret":"${secretSnippet}`, "utf-8");
  const mBadJson = await measureBundleDirectory(revDir, { reviewFile: badJsonReviewPath });
  assert.equal(mBadJson.ok, false);
  assert.equal(mBadJson.status, "review_required");
  assert.equal(mBadJson.totalBytes, m1.totalBytes);
  assert.match(mBadJson.bundleSha256, /^[0-9a-f]{64}$/);
  assert.match(mBadJson.reviewError, /Invalid JSON/);
  assert.ok(!mBadJson.reviewError.includes(secretSnippet), "reviewError must not echo raw JSON snippet");
  assert.ok(!mBadJson.message.includes(secretSnippet), "message must not echo raw JSON snippet");

  const mMissingRev = await measureBundleDirectory(revDir, { reviewFile: path.join(tmpDir, "missing.json") });
  assert.equal(mMissingRev.ok, false);
  assert.equal(mMissingRev.status, "review_required");
  assert.equal(mMissingRev.totalBytes, m1.totalBytes);
  assert.match(mMissingRev.bundleSha256, /^[0-9a-f]{64}$/);
  assert.ok(!mMissingRev.reviewError.includes("missing.json"), "reviewError should be fixed and not echo OS/path details");

  // Review file inside build output dir (root or nested subdir) is refused in review tier
  const insideReviewPath = path.join(revDir, "review.json");
  const insideNestedDir = path.join(revDir, "meta");
  const insideNestedReviewPath = path.join(insideNestedDir, "review.json");
  const validReviewJson = JSON.stringify({
    bytes: m1.totalBytes,
    sha256: m1.bundleSha256,
    reason: "Valid digest review placed incorrectly inside output directory",
  });
  await fs.mkdir(insideNestedDir, { recursive: true });
  await fs.writeFile(insideReviewPath, validReviewJson, "utf-8");
  await fs.writeFile(insideNestedReviewPath, validReviewJson, "utf-8");
  await fs.writeFile(path.join(revDir, "index.js"), buf1);
  try {
    for (const badPath of [insideReviewPath, insideNestedReviewPath]) {
      const mInside = await measureBundleDirectory(revDir, { reviewFile: badPath });
      assert.equal(mInside.ok, false);
      assert.equal(mInside.status, "review_required");
      assert.equal(mInside.reviewAccepted, false);
      assert.match(mInside.reviewError, /outside/i);
    }
  } finally {
    await fs.rm(insideReviewPath, { force: true });
    await fs.rm(insideNestedDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  // Sibling dir sharing string prefix with revDir MUST be allowed
  const prefixSiblingDir = `${revDir}-reviews`;
  await fs.mkdir(prefixSiblingDir, { recursive: true });
  const prefixSiblingReview = path.join(prefixSiblingDir, "review.json");
  await fs.writeFile(prefixSiblingReview, validReviewJson, "utf-8");
  const mPrefixOk = await measureBundleDirectory(revDir, { reviewFile: prefixSiblingReview });
  assert.equal(mPrefixOk.status, "reviewed");
  assert.equal(mPrefixOk.ok, true);

  // CLI arg parser refuses global skip flags and accepts --review-file / --review-file= / env var
  for (const badArgv of [["--skip"], ["--skip-budget"], ["--force"], ["--no-budget"], ["--unknown"], ["--review-file"], ["--review-file="]]) {
    assert.throws(() => parseBundleCliArgs(badArgv), `expected reject for ${badArgv.join(" ")}`);
  }
  assert.deepEqual(parseBundleCliArgs(["--review-file", reviewPath], {}), { reviewFile: reviewPath });
  assert.deepEqual(parseBundleCliArgs([`--review-file=${reviewPath}`], {}), { reviewFile: reviewPath });
  assert.deepEqual(parseBundleCliArgs([], { [WORKER_BUNDLE_REVIEW_ENV]: reviewPath }), { reviewFile: reviewPath });

  // CLI runner exits correctly for warn (0 + warning), review_required (1), reviewed (0), hard fail (1), invalid (1), skip flag (1)
  const logs = [];
  const errs = [];
  const runCli = (argv, mockRes, env = {}) => {
    logs.length = 0;
    errs.length = 0;
    return runWorkerBundleCli(argv, {
      env,
      measure: async () => mockRes,
      log: (s) => logs.push(s),
      error: (s) => errs.push(s),
    });
  };

  const warnMeasure = {
    files: [{ file: "index.js", bytes: 280_000, sha256: "c".repeat(64) }],
    bundleSha256: "d".repeat(64),
    kib: 280_000 / 1024,
    ...classifyWorkerBundleBudget(280_000, { bundleSha256: "d".repeat(64) }),
  };
  assert.equal(await runCli([], warnMeasure), 0);
  assert.match(errs.join("\n"), /WARN/i);
  assert.match(formatWorkerBundleReport(warnMeasure).join("\n"), /warn/i);

  assert.equal(await runCli([], mTampered), 1);
  assert.match(errs.join("\n"), /--review-file/);

  assert.equal(await runCli(["--review-file", reviewPath], mReviewed), 0);
  assert.match(logs.join("\n"), /REVIEWED/i);

  const hardMeasure = {
    files: [{ file: "index.js", bytes: WORKER_BUNDLE_HARD_MAX_BYTES, sha256: "e".repeat(64) }],
    bundleSha256: "f".repeat(64),
    kib: WORKER_BUNDLE_HARD_MAX_BYTES / 1024,
    ...classifyWorkerBundleBudget(WORKER_BUNDLE_HARD_MAX_BYTES, { bundleSha256: "f".repeat(64) }),
  };
  assert.equal(await runCli([], hardMeasure), 1);
  assert.match(errs.join("\n"), /FAIL/i);

  assert.equal(await runCli([], emptyRes), 1);
  assert.equal(await runCli(["--skip"], warnMeasure), 1);

  // Confirm bench.mjs imports shared tier classifier constants and does not hardcode only 256 KiB pass/fail
  assert.equal(WORKER_BUNDLE_REVIEW_ENV, "GEMINI_MCP_BUNDLE_REVIEW_FILE");
  const benchSrc = await fs.readFile(path.join(ROOT, "test", "bench.mjs"), "utf-8");
  assert.ok(benchSrc.includes("WORKER_BUNDLE_OK_MAX_BYTES"));
  assert.ok(benchSrc.includes("WORKER_BUNDLE_WARN_MAX_BYTES"));
  assert.ok(benchSrc.includes("WORKER_BUNDLE_HARD_MAX_BYTES"));
  assert.ok(benchSrc.includes("WORKER_BUNDLE_REVIEW_ENV"));

  console.log("[PASS] 3. directory measurement, digest tamper check, CLI exit codes, and bench.mjs parity");
}

async function testRecursiveMeasurementSortingSymlinksAndTierRead(tmpDir) {
  // Regression for s9review-pQu0gP: nested chunks/part.js MUST be counted recursively
  const nestedDir = path.join(tmpDir, "nested-out");
  await fs.mkdir(path.join(nestedDir, "chunks"), { recursive: true });
  await fs.writeFile(path.join(nestedDir, "main.js"), Buffer.alloc(1, "x"));
  await fs.writeFile(path.join(nestedDir, "chunks", "part.js"), Buffer.alloc(WORKER_BUNDLE_HARD_MAX_BYTES, "y"));
  const nestedRes = await measureBundleDirectory(nestedDir);
  assert.equal(nestedRes.totalBytes, WORKER_BUNDLE_HARD_MAX_BYTES + 1);
  assert.equal(nestedRes.status, "fail");
  assert.equal(nestedRes.ok, false);
  assert.deepEqual(
    nestedRes.files.map((f) => f.file),
    ["chunks/part.js", "main.js"]
  );

  // Nested empty dir and zero-byte nested JS file -> invalid
  const nestedEmptyDir = path.join(tmpDir, "nested-empty-out");
  await fs.mkdir(path.join(nestedEmptyDir, "chunks"), { recursive: true });
  await fs.writeFile(path.join(nestedEmptyDir, "chunks", "empty.mjs"), Buffer.alloc(0));
  const nestedEmptyRes = await measureBundleDirectory(nestedEmptyDir);
  assert.equal(nestedEmptyRes.totalBytes, 0);
  assert.equal(nestedEmptyRes.status, "invalid");
  assert.equal(nestedEmptyRes.ok, false);

  // Code-point sorting & POSIX relative paths (NOT localeCompare: "B.js" < "a.js" < "chunks/Z.mjs" < "chunks/b.js")
  const sortDir = path.join(tmpDir, "sort-out");
  await fs.mkdir(path.join(sortDir, "chunks"), { recursive: true });
  await fs.writeFile(path.join(sortDir, "a.js"), Buffer.from("a"));
  await fs.writeFile(path.join(sortDir, "B.js"), Buffer.from("B"));
  await fs.writeFile(path.join(sortDir, "chunks", "b.js"), Buffer.from("b"));
  await fs.writeFile(path.join(sortDir, "chunks", "Z.mjs"), Buffer.from("Z"));
  const sortRes = await measureBundleDirectory(sortDir);
  assert.deepEqual(
    sortRes.files.map((f) => f.file),
    ["B.js", "a.js", "chunks/Z.mjs", "chunks/b.js"]
  );
  assert.equal(
    computeBundleDigest([...sortRes.files].reverse()),
    computeBundleDigest(sortRes.files),
    "digest must be order-independent and follow code-point order"
  );
  const manualHash = crypto.createHash("sha256");
  for (const name of ["B.js", "a.js", "chunks/Z.mjs", "chunks/b.js"]) {
    const entry = sortRes.files.find((f) => f.file === name);
    manualHash.update(`${entry.file}\0${entry.bytes}\0${entry.sha256}\n`, "utf-8");
  }
  assert.equal(sortRes.bundleSha256, manualHash.digest("hex"));

  // Review file is NOT read outside the review tier (ok, warn, fail, invalid)
  const bogusReview = path.join(tmpDir, "never-read-review.json");
  await fs.writeFile(bogusReview, "{SYNTH_UNREAD_SECRET", "utf-8");

  const okResWithBadRev = await measureBundleDirectory(sortDir, { reviewFile: bogusReview });
  assert.equal(okResWithBadRev.status, "ok");
  assert.equal(okResWithBadRev.ok, true);
  assert.equal(okResWithBadRev.reviewError, "");

  const warnDir = path.join(tmpDir, "warn-out");
  await fs.mkdir(warnDir, { recursive: true });
  await fs.writeFile(path.join(warnDir, "index.js"), Buffer.alloc(WORKER_BUNDLE_OK_MAX_BYTES + 1, "w"));
  const warnResWithBadRev = await measureBundleDirectory(warnDir, { reviewFile: bogusReview });
  assert.equal(warnResWithBadRev.status, "warn");
  assert.equal(warnResWithBadRev.ok, true);
  assert.equal(warnResWithBadRev.reviewError, "");

  const failResWithBadRev = await measureBundleDirectory(nestedDir, { reviewFile: bogusReview });
  assert.equal(failResWithBadRev.status, "fail");
  assert.equal(failResWithBadRev.ok, false);
  assert.equal(failResWithBadRev.reviewError, "");

  const invalidResWithBadRev = await measureBundleDirectory(nestedEmptyDir, { reviewFile: bogusReview });
  assert.equal(invalidResWithBadRev.status, "invalid");
  assert.equal(invalidResWithBadRev.ok, false);
  assert.equal(invalidResWithBadRev.reviewError, "");

  // Symlink / junction refusal (never follow links in bundle output dir)
  const externalPayloadDir = path.join(tmpDir, "ext-payload");
  await fs.mkdir(externalPayloadDir, { recursive: true });
  await fs.writeFile(path.join(externalPayloadDir, "hidden.js"), Buffer.alloc(WORKER_BUNDLE_HARD_MAX_BYTES, "z"));

  // Directory link (junction works without admin on Windows)
  const dirLinkOut = path.join(tmpDir, "dir-link-out");
  await fs.mkdir(dirLinkOut, { recursive: true });
  await fs.writeFile(path.join(dirLinkOut, "main.js"), Buffer.from("m"));
  await fs.symlink(externalPayloadDir, path.join(dirLinkOut, "linked"), process.platform === "win32" ? "junction" : "dir");
  await assert.rejects(() => measureBundleDirectory(dirLinkOut), /symlink/i);

  // Root dir itself being a symlink/junction must be refused
  const rootLinkPath = path.join(tmpDir, "root-link");
  await fs.symlink(sortDir, rootLinkPath, process.platform === "win32" ? "junction" : "dir");
  await assert.rejects(() => measureBundleDirectory(rootLinkPath), /symlink/i);

  // File symlink inside output dir (skip only if OS rejects file symlink without privilege)
  const fileLinkOut = path.join(tmpDir, "file-link-out");
  await fs.mkdir(fileLinkOut, { recursive: true });
  await fs.writeFile(path.join(fileLinkOut, "main.js"), Buffer.from("m"));
  let fileLinkCreated = false;
  try {
    await fs.symlink(path.join(externalPayloadDir, "hidden.js"), path.join(fileLinkOut, "linked.js"), "file");
    fileLinkCreated = true;
  } catch (err) {
    if (err?.code !== "EPERM" && err?.code !== "EACCES") throw err;
  }
  if (fileLinkCreated) {
    await assert.rejects(() => measureBundleDirectory(fileLinkOut), /symlink/i);
  }

  // Review file symlink pointing inside output dir must be refused
  const revOutDir = path.join(tmpDir, "rev-link-out");
  await fs.mkdir(revOutDir, { recursive: true });
  const revBuf = Buffer.alloc(WORKER_BUNDLE_WARN_MAX_BYTES, "R");
  await fs.writeFile(path.join(revOutDir, "index.js"), revBuf);
  const revSnap = await measureBundleDirectory(revOutDir);
  const insideDir = path.join(revOutDir, "sub");
  await fs.mkdir(insideDir, { recursive: true });
  await fs.writeFile(
    path.join(insideDir, "review.json"),
    JSON.stringify({ bytes: revSnap.totalBytes, sha256: revSnap.bundleSha256, reason: "Symlink escape review test" }),
    "utf-8"
  );
  const revLinkParent = path.join(tmpDir, "rev-link-parent");
  await fs.symlink(insideDir, revLinkParent, process.platform === "win32" ? "junction" : "dir");
  const mLinkReview = await measureBundleDirectory(revOutDir, { reviewFile: path.join(revLinkParent, "review.json") });
  assert.equal(mLinkReview.ok, false);
  assert.equal(mLinkReview.status, "review_required");
  assert.match(mLinkReview.reviewError, /outside/i);

  // package.json wiring check
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT, "package.json"), "utf-8"));
  assert.equal(
    pkg.scripts["predeploy:worker"],
    "node scripts/sync-shared-assets.mjs && node scripts/check-worker-bundle.mjs"
  );
  const testCmds = pkg.scripts.test.split("&&").map((s) => s.trim());
  assert.equal(testCmds[0], "node scripts/sync-shared-assets.mjs --check");
  assert.ok(testCmds.includes("node test/worker-budget.test.mjs"));

  console.log(
    `[PASS] 4. recursive chunk scan, code-point sort, symlink refusal (fileLink=${fileLinkCreated}), review-tier-only read & package.json`
  );
}

async function main() {
  const tmpDir = await makeTempDir("run-");
  try {
    testConstantsAndInvalidInputs();
    testTierBoundariesAndReviewRules();
    await testMeasureBundleDirectoryAndCli(tmpDir);
    await testRecursiveMeasurementSortingSymlinksAndTierRead(tmpDir);
    console.log("ALL WORKER BUDGET TESTS PASSED!");
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
