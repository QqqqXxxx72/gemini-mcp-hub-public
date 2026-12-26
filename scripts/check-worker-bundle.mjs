// Standalone local dry-run Worker bundle size gate (never deploys).
// Reused by test/bench.mjs so both entries share identical recursive counting and tiered rules.
// Tiers (recursive minified JS/MJS totalBytes, NOT gzip and NOT storage/result limits):
//   <= 256 KiB (262,144 B):   ok
//   >  256 and < 320 KiB:     warn (passes with visible warning)
//   >= 320 and < 384 KiB:     review required (local JSON outside outDir: { bytes, sha256, reason })
//   >= 384 KiB (393,216 B):   hard fail (cannot be overridden)
//   invalid / empty (0 B):    invalid fail

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export const WORKER_BUNDLE_OK_MAX_BYTES = 256 * 1024;
export const WORKER_BUNDLE_MAX_BYTES = WORKER_BUNDLE_OK_MAX_BYTES;
export const WORKER_BUNDLE_WARN_MAX_BYTES = 320 * 1024;
export const WORKER_BUNDLE_HARD_MAX_BYTES = 384 * 1024;
export const WORKER_BUNDLE_REVIEW_ENV = "GEMINI_MCP_BUNDLE_REVIEW_FILE";

const MAX_REVIEW_FILE_BYTES = 64 * 1024;
const MAX_REASON_LENGTH = 500;
const MIN_REASON_LENGTH = 4;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const CTRL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const REVIEW_ALLOWED_KEYS = new Set(["bytes", "sha256", "reason"]);

const cmpCodePoint = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isValidReason(raw) {
  if (typeof raw !== "string" || CTRL_CHAR_RE.test(raw)) return false;
  const len = raw.trim().length;
  return len >= MIN_REASON_LENGTH && len <= MAX_REASON_LENGTH;
}

function normalizePathForCompare(p) {
  const resolved = path.resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function isInsideDir(candidatePath, dirPath) {
  const rel = path.relative(normalizePathForCompare(dirPath), normalizePathForCompare(candidatePath));
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function reviewFailureMessage(totalBytes, bundleSha256, reason) {
  return (
    `FAIL: Worker bundle ${totalBytes} B is in the 320..384 KiB review tier (${reason}). ` +
    `Provide a JSON file outside the build output dir via --review-file <path> or ` +
    `${WORKER_BUNDLE_REVIEW_ENV}=<path> with { "bytes": ${totalBytes}, "sha256": "${bundleSha256 || "<bundleSha256>"}", "reason": "<growth reason>" }.`
  );
}

function buildResult(totalBytes, overrides) {
  const validSize = typeof totalBytes === "number" && Number.isSafeInteger(totalBytes) && totalBytes > 0;
  return {
    maxBytes: WORKER_BUNDLE_OK_MAX_BYTES,
    okMaxBytes: WORKER_BUNDLE_OK_MAX_BYTES,
    warnMaxBytes: WORKER_BUNDLE_WARN_MAX_BYTES,
    hardMaxBytes: WORKER_BUNDLE_HARD_MAX_BYTES,
    totalBytes,
    remainingBytes: validSize ? WORKER_BUNDLE_OK_MAX_BYTES - totalBytes : null,
    remainingToWarnBytes: validSize ? WORKER_BUNDLE_WARN_MAX_BYTES - totalBytes : null,
    remainingToHardBytes: validSize ? WORKER_BUNDLE_HARD_MAX_BYTES - totalBytes : null,
    requiresReview: false,
    reviewAccepted: false,
    reviewReason: "",
    reviewError: "",
    ...overrides,
  };
}

export function computeBundleDigest(files) {
  const sorted = [...(Array.isArray(files) ? files : [])].sort((a, b) =>
    cmpCodePoint(String(a?.file || ""), String(b?.file || ""))
  );
  const hash = crypto.createHash("sha256");
  for (const entry of sorted) {
    hash.update(`${entry.file}\0${entry.bytes}\0${String(entry.sha256 || "").toLowerCase()}\n`, "utf-8");
  }
  return hash.digest("hex");
}

export function validateBudgetReview(review, { totalBytes, bundleSha256 } = {}) {
  if (!Number.isSafeInteger(totalBytes) || totalBytes <= 0) {
    return { valid: false, error: "Invalid bundle size for review validation." };
  }
  if (typeof bundleSha256 !== "string" || !SHA256_HEX_RE.test(bundleSha256)) {
    return { valid: false, error: "Missing or invalid bundle SHA-256 digest." };
  }
  if (!isPlainObject(review)) {
    return { valid: false, error: "Review must be a plain JSON object { bytes, sha256, reason }." };
  }
  if (Object.keys(review).some((k) => !REVIEW_ALLOWED_KEYS.has(k))) {
    return { valid: false, error: "Unexpected field in review attestation (no skip flags allowed)." };
  }
  if (!Number.isSafeInteger(review.bytes) || review.bytes !== totalBytes) {
    return { valid: false, error: `Review bytes do not match current bundle totalBytes (${totalBytes}).` };
  }
  if (typeof review.sha256 !== "string" || !SHA256_HEX_RE.test(review.sha256)) {
    return { valid: false, error: "Review sha256 must be a 64-character hex digest." };
  }
  const expectedSha = bundleSha256.toLowerCase();
  if (review.sha256.toLowerCase() !== expectedSha) {
    return { valid: false, error: "Review sha256 does not match current bundle digest." };
  }
  if (!isValidReason(review.reason)) {
    return { valid: false, error: `Review reason must be a single-line string (${MIN_REASON_LENGTH}..${MAX_REASON_LENGTH} chars).` };
  }
  return { valid: true, bytes: totalBytes, sha256: expectedSha, reason: review.reason.trim() };
}

export function classifyWorkerBundleBudget(totalBytes, { bundleSha256 = "", review = null, reviewError = "" } = {}) {
  if (typeof totalBytes !== "number" || !Number.isSafeInteger(totalBytes) || totalBytes <= 0) {
    return buildResult(totalBytes, {
      status: "invalid",
      level: "fail",
      ok: false,
      message: `Invalid or empty Worker bundle size (${String(totalBytes)}); expected a positive safe integer.`,
    });
  }
  if (totalBytes <= WORKER_BUNDLE_OK_MAX_BYTES) {
    return buildResult(totalBytes, {
      status: "ok",
      level: "ok",
      ok: true,
      message: `Within 256 KiB normal budget (${totalBytes} <= ${WORKER_BUNDLE_OK_MAX_BYTES} B).`,
    });
  }
  if (totalBytes < WORKER_BUNDLE_WARN_MAX_BYTES) {
    return buildResult(totalBytes, {
      status: "warn",
      level: "warn",
      ok: true,
      message: `WARNING: Worker bundle ${totalBytes} B exceeds 256 KiB (${WORKER_BUNDLE_OK_MAX_BYTES} B) and approaches the 320 KiB review threshold (${WORKER_BUNDLE_WARN_MAX_BYTES} B).`,
    });
  }
  if (totalBytes >= WORKER_BUNDLE_HARD_MAX_BYTES) {
    return buildResult(totalBytes, {
      status: "fail",
      level: "fail",
      ok: false,
      message: `FAIL: Worker bundle ${totalBytes} B reached/exceeded the 384 KiB hard limit (${WORKER_BUNDLE_HARD_MAX_BYTES} B); review cannot override.`,
    });
  }
  if (reviewError) {
    return buildResult(totalBytes, {
      status: "review_required",
      level: "fail",
      ok: false,
      requiresReview: true,
      reviewError,
      message: reviewFailureMessage(totalBytes, bundleSha256, reviewError),
    });
  }
  const verdict = validateBudgetReview(review, { totalBytes, bundleSha256 });
  if (verdict.valid) {
    return buildResult(totalBytes, {
      status: "reviewed",
      level: "review",
      ok: true,
      requiresReview: true,
      reviewAccepted: true,
      reviewReason: verdict.reason,
      message: `REVIEWED: Worker bundle ${totalBytes} B (320..384 KiB tier) passed with digest-bound review (${verdict.sha256.slice(0, 12)}): ${verdict.reason}`,
    });
  }
  return buildResult(totalBytes, {
    status: "review_required",
    level: "fail",
    ok: false,
    requiresReview: true,
    reviewError: verdict.error,
    message: reviewFailureMessage(totalBytes, bundleSha256, verdict.error),
  });
}

export async function loadBudgetReviewFile(filePath, outDir = "") {
  const clean = String(filePath || "").trim();
  if (!clean) throw new Error("Review file path must not be empty.");
  const resolvedFile = path.resolve(clean);
  if (outDir && isInsideDir(resolvedFile, outDir)) {
    throw new Error("Review file must be outside the build output directory.");
  }
  let realFile;
  try {
    realFile = await fs.realpath(resolvedFile);
  } catch {
    throw new Error("Unable to read review file.");
  }
  if (outDir) {
    let realOut;
    try {
      realOut = await fs.realpath(outDir);
    } catch {
      throw new Error("Unable to verify build output directory.");
    }
    if (isInsideDir(realFile, realOut)) {
      throw new Error("Review file must be outside the build output directory.");
    }
  }
  let st;
  try {
    st = await fs.stat(realFile);
  } catch {
    throw new Error("Unable to read review file.");
  }
  if (!st.isFile()) throw new Error("Review file must be a regular file.");
  if (st.size > MAX_REVIEW_FILE_BYTES) throw new Error("Review file exceeds size limit.");
  let raw;
  try {
    raw = await fs.readFile(realFile, "utf-8");
  } catch {
    throw new Error("Unable to read review file.");
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error("Invalid JSON in review file.");
  }
}

async function collectJsFiles(dir, relDir, out) {
  const entries = (await fs.readdir(dir)).sort(cmpCodePoint);
  for (const name of entries) {
    const fullPath = path.join(dir, name);
    const relPath = relDir ? `${relDir}/${name}` : name;
    const st = await fs.lstat(fullPath);
    if (st.isSymbolicLink()) {
      throw new Error("Refusing symlink inside bundle output directory.");
    }
    if (st.isDirectory()) {
      await collectJsFiles(fullPath, relPath, out);
      continue;
    }
    if (!name.endsWith(".js") && !name.endsWith(".mjs")) continue;
    if (!st.isFile()) {
      throw new Error("Refusing non-regular JS entry inside bundle output directory.");
    }
    const buf = await fs.readFile(fullPath);
    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    out.push({ file: relPath, bytes: buf.length, sha256 });
  }
}

export async function measureBundleDirectory(targetDir, { review = null, reviewFile = "" } = {}) {
  const rootStat = await fs.lstat(targetDir);
  if (rootStat.isSymbolicLink()) {
    throw new Error("Refusing symlinked bundle output directory.");
  }
  if (!rootStat.isDirectory()) {
    throw new Error("Bundle output path is not a directory.");
  }
  const files = [];
  await collectJsFiles(targetDir, "", files);
  files.sort((a, b) => cmpCodePoint(a.file, b.file));
  const totalBytes = files.reduce((sum, f) => sum + f.bytes, 0);
  const bundleSha256 = files.length > 0 && totalBytes > 0 ? computeBundleDigest(files) : "";
  const inReviewTier = totalBytes >= WORKER_BUNDLE_WARN_MAX_BYTES && totalBytes < WORKER_BUNDLE_HARD_MAX_BYTES;
  let effectiveReview = review;
  let reviewError = "";
  if (inReviewTier && effectiveReview === null && reviewFile) {
    try {
      effectiveReview = await loadBudgetReviewFile(reviewFile, targetDir);
    } catch (err) {
      reviewError = err?.message || "Unable to read review file.";
    }
  }
  return {
    ...classifyWorkerBundleBudget(totalBytes, { bundleSha256, review: effectiveReview, reviewError }),
    kib: totalBytes / 1024,
    files,
    bundleSha256,
  };
}

export async function measureWorkerBundle({
  rootDir = path.resolve(import.meta.dirname, ".."),
  outDir = "",
  review = null,
  reviewFile = "",
} = {}) {
  let tempDir = "";
  const targetDir =
    outDir || ((tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-worker-bundle-"))), tempDir);
  try {
    const wranglerScript = path.join(rootDir, "node_modules", "wrangler", "bin", "wrangler.js");
    const dryRun = spawnSync(
      process.execPath,
      [wranglerScript, "deploy", "--dry-run", "--outdir", targetDir],
      { cwd: rootDir, encoding: "utf-8", windowsHide: true }
    );
    if (dryRun.status !== 0) {
      throw new Error(`wrangler dry-run failed (exit ${dryRun.status}): ${dryRun.stderr || dryRun.stdout}`);
    }
    return await measureBundleDirectory(targetDir, { review, reviewFile });
  } finally {
    if (tempDir) await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
  }
}

export function parseBundleCliArgs(argv = [], env = process.env) {
  let reviewFile = "";
  let sawFlag = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = String(argv[i] ?? "");
    if (arg === "--review-file" || arg.startsWith("--review-file=")) {
      const value = arg === "--review-file" ? String(argv[++i] ?? "") : arg.slice("--review-file=".length);
      reviewFile = value.trim();
      if (!reviewFile || (arg === "--review-file" && value.startsWith("--"))) {
        throw new Error("--review-file requires a non-empty path argument.");
      }
      sawFlag = true;
      continue;
    }
    throw new Error(`Unsupported argument. Only --review-file <path> (or ${WORKER_BUNDLE_REVIEW_ENV}) is accepted.`);
  }
  const envValue = env?.[WORKER_BUNDLE_REVIEW_ENV];
  if (!sawFlag && typeof envValue === "string" && envValue.trim()) {
    reviewFile = envValue.trim();
  }
  return { reviewFile };
}

export function formatWorkerBundleReport(res) {
  const lines = ["=== Worker Minified JS Bundle Check (dry-run only) ==="];
  for (const f of res.files || []) {
    lines.push(`- ${f.file}: ${f.bytes} bytes (sha256=${f.sha256 || "?"})`);
  }
  const kibStr = Number.isFinite(res.kib) ? res.kib.toFixed(4) : "NaN";
  lines.push(
    `Total:     ${res.totalBytes} bytes (${kibStr} KiB)`,
    `Digest:    ${res.bundleSha256 || "(none)"}`,
    `Tiers:     ok <= ${WORKER_BUNDLE_OK_MAX_BYTES} B (256 KiB) | warn < ${WORKER_BUNDLE_WARN_MAX_BYTES} B (320 KiB) | review < ${WORKER_BUNDLE_HARD_MAX_BYTES} B (384 KiB) | fail >= ${WORKER_BUNDLE_HARD_MAX_BYTES} B`,
    `Status:    ${res.status}`,
    `To256KiB:  ${res.remainingBytes ?? "n/a"} B`,
    `To320KiB:  ${res.remainingToWarnBytes ?? "n/a"} B`,
    `To384KiB:  ${res.remainingToHardBytes ?? "n/a"} B`
  );
  return lines;
}

export async function runWorkerBundleCli(
  argv = process.argv.slice(2),
  { env = process.env, measure = measureWorkerBundle, log = console.log, error = console.error } = {}
) {
  let opts;
  try {
    opts = parseBundleCliArgs(argv, env);
  } catch (err) {
    error(`FAIL: ${err?.message || "Invalid CLI arguments."}`);
    return 1;
  }
  const res = await measure({ reviewFile: opts.reviewFile });
  for (const line of formatWorkerBundleReport(res)) log(line);
  if (!res.ok) {
    error(res.message || `FAIL: Worker bundle check failed (status=${res.status}).`);
    return 1;
  }
  if (res.status === "warn") {
    error(res.message);
    return 0;
  }
  log(res.message || `PASS: Worker bundle check passed (status=${res.status}).`);
  return 0;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isMain) {
  const exitCode = await runWorkerBundleCli(process.argv.slice(2));
  if (exitCode !== 0) process.exit(exitCode);
}
