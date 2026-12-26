// Transactional local file mutations (write_file, edit_file, edit_files_batch, delete_file),
// pre-mutation checkpoints, same-directory temp staging, verify/rollback coordination, and crash recovery.

import crypto from "node:crypto";
import fsConstants from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { assessCommandRisk } from "../shared/risk.mjs";
import { clampVerifyTimeoutSec } from "../shared/timeouts.mjs";
import { assertNoNewRedactedPlaceholders } from "../shared/sensitive.mjs";
import {
  MAX_CHECKPOINT_BYTES,
  captureCheckpoint,
  pinCheckpoints,
  reserveCheckpointBudget,
  restoreCheckpoint,
  sha256BufferHex,
  unpinCheckpoints,
  verifyLiveTargetMatchesExpected,
} from "./checkpoints.mjs";
import { buildCompactDiff } from "./diff-util.mjs";

export { sha256BufferHex };
import { fsIndexManager } from "./fs-index.mjs";
import { resolvePreflightMode } from "./local-authority.mjs";
import { canonicalLockKey, withPathLocks } from "./path-locks.mjs";
import { isReadOnlyWorkspacePath, resolveSafePath } from "./sandbox.mjs";

export const MAX_EDIT_BYTES = MAX_CHECKPOINT_BYTES;
export const DIFF_MAX_PREV_BYTES = 512_000;
export const MAX_BATCH_EDIT_FILES = 10;
export const MAX_HASH_BYTES = 8 * 1024 * 1024;
const READ_SHORT_CIRCUIT_CHUNK = 65536;
const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
const OPEN_NOFOLLOW_READ_FLAGS =
  fsConstants.constants.O_RDONLY | (typeof fsConstants.constants.O_NOFOLLOW === "number" ? fsConstants.constants.O_NOFOLLOW : 0);

function sameBigIntFileIdentity(a, b) {
  return (
    Boolean(a && b) &&
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.ctimeNs === b.ctimeNs &&
    a.nlink === 1n &&
    b.nlink === 1n
  );
}

function validateTaskGuard(taskGuard, specCount, normalizedSpecs, verifyCmd) {
  if (!taskGuard) return null;
  if (typeof taskGuard !== "object" || Array.isArray(taskGuard)) {
    throw new Error("Invalid internal task guard.");
  }
  if (verifyCmd) {
    throw new Error("Task-guarded batch edits must not execute shell verify commands.");
  }
  if (typeof taskGuard.assertAllowed !== "function") {
    throw new Error("Task guard requires assertAllowed callback.");
  }
  if (!Array.isArray(taskGuard.entries) || taskGuard.entries.length !== specCount) {
    throw new Error("Task guard entries do not match batch files.");
  }
  if (taskGuard.assertManifestUnchanged !== undefined && typeof taskGuard.assertManifestUnchanged !== "function") {
    throw new Error("Task guard assertManifestUnchanged must be a function.");
  }
  for (let i = 0; i < specCount; i++) {
    const entry = taskGuard.entries[i];
    const spec = normalizedSpecs[i];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error("Invalid task guard entry.");
    }
    if (typeof entry.expectedFilePath !== "string" || !entry.expectedFilePath) {
      throw new Error("Task guard entry missing expectedFilePath.");
    }
    const id = entry.expectedIdentity;
    if (
      !id ||
      typeof id !== "object" ||
      typeof id.dev !== "bigint" ||
      typeof id.ino !== "bigint" ||
      typeof id.size !== "bigint" ||
      typeof id.mtimeNs !== "bigint" ||
      typeof id.ctimeNs !== "bigint" ||
      id.nlink !== 1n
    ) {
      throw new Error("Task guard entry missing valid file identity.");
    }
    if (
      typeof entry.expectedPrevSha256 !== "string" ||
      !HEX64_LOWER_RE.test(entry.expectedPrevSha256) ||
      typeof entry.expectedNextSha256 !== "string" ||
      !HEX64_LOWER_RE.test(entry.expectedNextSha256)
    ) {
      throw new Error("Task guard entry requires 64-char lowercase SHA-256 hashes.");
    }
    if (spec.expected_sha256 !== entry.expectedPrevSha256) {
      throw new Error("Task guard requires exact full-hash CAS matching expectedPrevSha256.");
    }
    if (Array.isArray(spec.edits) || spec.replace_all) {
      throw new Error("Task guard permits only a single unique literal replacement per file.");
    }
  }
  return taskGuard;
}

async function readTaskGuardedFileBounded(file, expectedIdentity) {
  const preLstat = await fs.lstat(file, { bigint: true });
  if (preLstat.isSymbolicLink() || !preLstat.isFile() || !sameBigIntFileIdentity(preLstat, expectedIdentity)) {
    throw makeTxConflictError(
      `External conflict on '${path.basename(file)}': target identity changed before edit.`,
      { ok: false, reason: "identity_changed", expectedSha256: null, currentSha256: null }
    );
  }
  if (preLstat.size > BigInt(MAX_EDIT_BYTES)) {
    throw new Error(`File too large for edit_files_batch (${preLstat.size} bytes, max ${MAX_EDIT_BYTES} bytes)`);
  }
  let fh;
  try {
    fh = await fs.open(file, OPEN_NOFOLLOW_READ_FLAGS);
  } catch {
    throw makeTxConflictError(
      `External conflict on '${path.basename(file)}': unable to open regular file without following symlink.`,
      { ok: false, reason: "open_failed", expectedSha256: null, currentSha256: null }
    );
  }
  try {
    const openStat = await fh.stat({ bigint: true });
    if (!openStat.isFile() || !sameBigIntFileIdentity(openStat, expectedIdentity)) {
      throw makeTxConflictError(
        `External conflict on '${path.basename(file)}': target identity changed on open.`,
        { ok: false, reason: "identity_changed", expectedSha256: null, currentSha256: null }
      );
    }
    const expectedSize = Number(openStat.size);
    const buf = expectedSize === 0 ? Buffer.alloc(0) : Buffer.allocUnsafe(expectedSize);
    let totalRead = 0;
    while (totalRead < expectedSize) {
      const { bytesRead } = await fh.read(buf, totalRead, expectedSize - totalRead, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }
    const probe = Buffer.allocUnsafe(1);
    const extra = await fh.read(probe, 0, 1, totalRead);
    const postStat = await fh.stat({ bigint: true });
    if (extra.bytesRead > 0 || totalRead !== expectedSize || !sameBigIntFileIdentity(postStat, expectedIdentity)) {
      throw makeTxConflictError(
        `External conflict on '${path.basename(file)}': target changed during read.`,
        { ok: false, reason: "identity_changed", expectedSha256: null, currentSha256: null }
      );
    }
    return { prevBuf: buf, mode: Number(openStat.mode) };
  } finally {
    await fh.close().catch(() => {});
  }
}

export async function computeFileHandleSha256(fh, fileSize, initialBuf = null, initialOffset = 0) {
  if (!Number.isFinite(fileSize) || fileSize < 0 || fileSize > MAX_HASH_BYTES) {
    return null;
  }
  const hasher = crypto.createHash("sha256");
  let pos = 0;
  if (initialBuf && initialBuf.length > 0) {
    hasher.update(initialBuf);
    pos = initialOffset > 0 ? initialOffset : initialBuf.length;
  }
  if (pos < fileSize) {
    const chunkBuf = Buffer.allocUnsafe(READ_SHORT_CIRCUIT_CHUNK);
    while (pos < fileSize) {
      const ask = Math.min(READ_SHORT_CIRCUIT_CHUNK, fileSize - pos);
      const { bytesRead } = await fh.read(chunkBuf, 0, ask, pos);
      if (bytesRead === 0) break;
      hasher.update(chunkBuf.subarray(0, bytesRead));
      pos += bytesRead;
    }
  }
  if (pos !== fileSize) {
    return null;
  }
  const probeBuf = Buffer.allocUnsafe(1);
  const extra = await fh.read(probeBuf, 0, 1, pos);
  if (extra.bytesRead > 0) {
    return null;
  }
  if (typeof fh.stat === "function") {
    let postStat;
    try {
      postStat = await fh.stat();
    } catch {
      return null;
    }
    if (!postStat || postStat.size !== fileSize) {
      return null;
    }
  }
  return hasher.digest("hex");
}

export function normalizeExpectedSha256(raw) {
  let s = String(raw ?? "").trim().toLowerCase();
  if (s.startsWith("sha256:")) {
    s = s.slice(7).trim();
  }
  if (!/^[0-9a-f]{16,64}$/.test(s)) {
    throw new Error("Invalid expected_sha256: expected 16 to 64 hex characters (optional 'sha256:' prefix)");
  }
  return s;
}

const EDIT_OUTCOME_RETRY_MAP = Object.freeze({
  preflight_conflict: true,
  committed: false,
  committed_verified: false,
  verify_failed_kept: false,
  verify_failed_rolled_back: true,
  commit_failed_rolled_back: true,
  rollback_failed: false,
  state_unknown: false,
});

function buildEditOutcome(outcome, statusFields = {}) {
  const retryAllowed = Object.prototype.hasOwnProperty.call(EDIT_OUTCOME_RETRY_MAP, outcome)
    ? EDIT_OUTCOME_RETRY_MAP[outcome]
    : false;
  const line = formatEditStatusLine({ outcome, ...statusFields });
  return { outcome, retryAllowed, statusLine: line };
}

function formatEditStatusLine(fields) {
  const parts = ["[edit_status]"];
  for (const [k, v] of Object.entries(fields || {})) {
    if (v === undefined || v === null || v === "") continue;
    parts.push(`${k}=${String(v)}`);
  }
  return parts.join(" ");
}

function summarizeFileNames(fileEntries) {
  const names = (fileEntries || []).map((f) => path.basename(String(f?.filePath || f?.file || "file"))).filter(Boolean);
  return names.length <= 4 ? names.join(",") : `${names.slice(0, 4).join(",")}+${names.length - 4}`;
}

function summarizeCheckpointIds(fileEntries) {
  const ids = (fileEntries || []).map((f) => String(f?.checkpointId || "").trim()).filter(Boolean);
  return ids.length <= 4 ? ids.join(",") : `${ids.slice(0, 4).join(",")}+${ids.length - 4}`;
}

export function assertExpectedSha256Hex(actualFullHex, expectedRaw, filePath) {
  if (expectedRaw === undefined || expectedRaw === null || String(expectedRaw).trim() === "") {
    return;
  }
  const expected = normalizeExpectedSha256(expectedRaw);
  const label = path.basename(String(filePath || "file"));
  if (!actualFullHex) {
    const stOut = buildEditOutcome("preflight_conflict", {
      file: label,
      expected,
      actual: "missing",
      next: "re-read_before_retry",
    });
    const err = new Error(
      `CAS conflict on '${label}': expected sha256:${expected}, but file does not exist.\n${stOut.statusLine}`
    );
    err.code = "ECONFLICT";
    err.conflict = true;
    err.meta = {
      outcome: stOut.outcome,
      retryAllowed: stOut.retryAllowed,
      conflict: true,
      filePath: String(filePath || ""),
      expectedSha256: expected,
      currentSha256: null,
      nextStep: "Re-read the target file before retrying.",
    };
    throw err;
  }
  if (!actualFullHex.startsWith(expected)) {
    const actualShort = actualFullHex.slice(0, 16);
    const stOut = buildEditOutcome("preflight_conflict", {
      file: label,
      expected,
      actual: actualShort,
      next: "re-read_before_retry",
    });
    const err = new Error(
      `CAS conflict on '${label}': expected sha256:${expected}, actual sha256:${actualShort}. Re-read the file before editing.\n${stOut.statusLine}`
    );
    err.code = "ECONFLICT";
    err.conflict = true;
    err.meta = {
      outcome: stOut.outcome,
      retryAllowed: stOut.retryAllowed,
      conflict: true,
      filePath: String(filePath || ""),
      expectedSha256: expected,
      currentSha256: actualFullHex,
      nextStep: "Re-read the conflicting file before retrying.",
    };
    throw err;
  }
}

const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function assertExpectedSha256(actualBufOrNull, expectedRaw, filePath) {
  if (expectedRaw === undefined || expectedRaw === null || String(expectedRaw).trim() === "") {
    return null;
  }
  const actualFull = actualBufOrNull ? sha256BufferHex(actualBufOrNull) : null;
  assertExpectedSha256Hex(actualFull, expectedRaw, filePath);
  return actualFull;
}

function decodeStrictUtf8(buf, filePath) {
  try {
    return STRICT_UTF8_DECODER.decode(buf);
  } catch {
    throw new Error(`File '${path.basename(filePath)}' is not valid UTF-8 text; refusing edit to preserve original bytes.`);
  }
}

const LONE_SURROGATE_RE = /(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])/;

function countNonOverlappingMatches(haystack, needle) {
  let count = 0;
  let from = 0;
  while (true) {
    const idx = haystack.indexOf(needle, from);
    if (idx === -1) break;
    count++;
    from = idx + needle.length;
  }
  return count;
}

function applySingleHunkChecked(text, currentBytes, target, replacement, replaceAll, maxBytes, prefix, fileLabel) {
  if (!target) throw new Error(`${prefix}target must not be empty`);
  assertNoNewRedactedPlaceholders(target, replacement, fileLabel);
  const matchCount = countNonOverlappingMatches(text, target);
  if (matchCount === 0) throw new Error(`${prefix}target text not found in file`);
  if (matchCount > 1 && !replaceAll) {
    throw new Error(`${prefix}target text matched ${matchCount} times; provide more context or set replace_all: true`);
  }
  const effectiveMatches = replaceAll ? matchCount : 1;
  const targetBytes = Buffer.byteLength(target, "utf-8");
  const repBytes = Buffer.byteLength(replacement, "utf-8");
  const estimatedBytes = currentBytes + effectiveMatches * (repBytes - targetBytes);
  const mayMergeSurrogates =
    LONE_SURROGATE_RE.test(target) || LONE_SURROGATE_RE.test(replacement) || LONE_SURROGATE_RE.test(text);
  const estimateSlack = mayMergeSurrogates ? effectiveMatches * 2 : 0;
  if (estimatedBytes > maxBytes + estimateSlack) {
    throw new Error(
      `${prefix}edit result for '${fileLabel || "file"}' would reach ${estimatedBytes} UTF-8 bytes, exceeding ${maxBytes}-byte (5 MiB) MAX_EDIT_BYTES limit`
    );
  }
  const next = replaceAll ? text.replaceAll(target, () => replacement) : text.replace(target, () => replacement);
  const nextBytes = Buffer.byteLength(next, "utf-8");
  if (nextBytes > maxBytes) {
    throw new Error(
      `${prefix}edit result for '${fileLabel || "file"}' is ${nextBytes} UTF-8 bytes, exceeding ${maxBytes}-byte (5 MiB) MAX_EDIT_BYTES limit`
    );
  }
  return { next, nextBytes, matchCount };
}

export function applyEditSpecToText(prev, spec, fileLabel = "", maxBytes = MAX_EDIT_BYTES) {
  let currentBytes = Buffer.byteLength(prev, "utf-8");
  if (currentBytes > maxBytes) {
    throw new Error(
      `File '${fileLabel || "file"}' is ${currentBytes} UTF-8 bytes, exceeding ${maxBytes}-byte (5 MiB) MAX_EDIT_BYTES limit`
    );
  }
  if (Array.isArray(spec.edits)) {
    if (spec.edits.length < 1 || spec.edits.length > 20) {
      throw new Error("edits must be an array of 1 to 20 items");
    }
    let next = prev;
    let count = 0;
    for (let i = 0; i < spec.edits.length; i++) {
      const h = spec.edits[i] || {};
      const t = String(h.target ?? "");
      const rep = String(h.replacement ?? "");
      const all = Boolean(h.replace_all);
      const res = applySingleHunkChecked(next, currentBytes, t, rep, all, maxBytes, `edits[${i}] `, fileLabel);
      next = res.next;
      currentBytes = res.nextBytes;
      count += all ? res.matchCount : 1;
    }
    assertNoNewRedactedPlaceholders(prev, next, fileLabel);
    return { next, matchCount: count };
  }
  const target = String(spec.target ?? "");
  const replacement = String(spec.replacement ?? "");
  const replaceAll = Boolean(spec.replace_all);
  const res = applySingleHunkChecked(prev, currentBytes, target, replacement, replaceAll, maxBytes, "", fileLabel);
  assertNoNewRedactedPlaceholders(prev, res.next, fileLabel);
  return { next: res.next, matchCount: res.matchCount };
}

function makeTempFilePath(targetPath) {
  return path.join(
    path.dirname(targetPath),
    `.gmh-tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`
  );
}

function sameResolvedPath(a, b) {
  const ra = path.resolve(String(a || ""));
  const rb = path.resolve(String(b || ""));
  return process.platform === "win32" ? ra.toLowerCase() === rb.toLowerCase() : ra === rb;
}

function makeTxConflictError(message, details = {}) {
  const stOut = buildEditOutcome("preflight_conflict", {
    reason: details?.reason || "conflict",
    next: "re-read_before_retry",
  });
  const baseMsg = String(message || "External conflict");
  const fullMsg = baseMsg.includes("[edit_status]") ? baseMsg : `${baseMsg}\n${stOut.statusLine}`;
  const err = new Error(fullMsg);
  err.code = "ECONFLICT";
  err.conflict = true;
  err.details = details;
  err.meta = {
    outcome: stOut.outcome,
    retryAllowed: stOut.retryAllowed,
    conflict: true,
    reason: details?.reason || "conflict",
    expectedSha256: details?.expectedSha256 ?? null,
    currentSha256: details?.currentSha256 ?? null,
    nextStep: "Re-read the conflicting file(s) before retrying.",
  };
  return err;
}

function readLiveState(getLiveState, fallbackState = null) {
  const live = typeof getLiveState === "function" ? getLiveState() : null;
  if (live) return live;
  return fallbackState || null;
}

function readPreflightMode(state, live = null) {
  const stateVal =
    state && typeof state === "object" && Object.prototype.hasOwnProperty.call(state, "preflightEdits")
      ? state.preflightEdits
      : undefined;
  const liveVal =
    live && typeof live === "object" && Object.prototype.hasOwnProperty.call(live, "preflightEdits")
      ? live.preflightEdits
      : undefined;
  return resolvePreflightMode(stateVal, liveVal);
}

function getActivePreflightMode(state, getLiveState) {
  return readPreflightMode(state, readLiveState(getLiveState, state));
}

function assertPostPreflightState(expectedMode, state, getLiveState, hadLivePreflight) {
  if (state?.signal?.aborted) {
    throw new Error("[PREFLIGHT] cancelled");
  }
  const live = readLiveState(getLiveState, state);
  if (live?.policyInvalidated) {
    throw new Error("[PREFLIGHT] policy invalidated");
  }
  if (live?.mode === "readonly") {
    throw new Error("[PREFLIGHT] readonly mode locked");
  }
  if (hadLivePreflight && (!live || live.preflightEdits === undefined)) {
    throw new Error("[PREFLIGHT] preflightEdits policy changed");
  }
  if (readPreflightMode(state, live) !== expectedMode) {
    throw new Error("[PREFLIGHT] preflightEdits policy changed");
  }
}

async function runConfiguredEditPreflight(candidates, preflightMode, state, getLiveState) {
  const { runEditPreflight } = await import("./edit-preflight.mjs");
  const live = readLiveState(getLiveState, state);
  const hadLivePreflight = Boolean(live && live.preflightEdits !== undefined);
  const workspaces = Array.isArray(live?.workspaces) ? live.workspaces : (state?.workspaces || []);
  const ceilingWorkspaces = Array.isArray(live?.localWorkspaces)
    ? live.localWorkspaces
    : (Array.isArray(state?.localWorkspaces) ? state.localWorkspaces : null);
  const windowsSyntaxCheck =
    live && live.windowsSyntaxCheck !== undefined ? live.windowsSyntaxCheck : (state?.windowsSyntaxCheck ?? null);
  await runEditPreflight(candidates, {
    preflightEdits: preflightMode,
    windowsSyntaxCheck,
    workspaces,
    ceilingWorkspaces,
    signal: state?.signal || null,
    getLiveState,
  });
  return hadLivePreflight;
}

function assertFileMutationAllowed(getLiveState) {
  if (typeof getLiveState !== "function") return null;
  const live = getLiveState();
  if (live?.mode === "readonly") {
    throw new Error("[READ-ONLY LOCKED] Gateway is in readonly mode; file mutations are disabled.");
  }
  return live;
}

async function verifyTargetBeforeRename({
  targetPath,
  verifyExpected,
  workspaces = null,
  ceilingWorkspaces = null,
  getLiveState = null,
  rawPath = null,
  taskGuard = null,
  taskGuardEntry = null,
}) {
  if (taskGuard) {
    taskGuard.assertAllowed();
  }
  const live = assertFileMutationAllowed(getLiveState);
  if (!verifyExpected) return;
  const effectiveWorkspaces = live?.workspaces ?? workspaces;
  if (effectiveWorkspaces && rawPath) {
    const reResolved = await resolveSafePath(rawPath, effectiveWorkspaces, {
      allowRoot: false,
      followFinalSymlink: !taskGuardEntry,
      intent: "write",
      ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
    });
    if (
      !sameResolvedPath(reResolved, targetPath) ||
      (taskGuardEntry &&
        (!sameResolvedPath(reResolved, taskGuardEntry.expectedFilePath) ||
          (process.platform !== "win32" && path.resolve(reResolved) !== path.resolve(taskGuardEntry.expectedFilePath))))
    ) {
      throw makeTxConflictError(
        `External conflict on '${path.basename(targetPath)}': resolved target path changed after preflight check.`,
        { ok: false, reason: "path_changed", expectedSha256: verifyExpected.sha256 || null, currentSha256: null }
      );
    }
  }
  if (taskGuardEntry) {
    let st;
    try {
      st = await fs.lstat(targetPath, { bigint: true });
    } catch (err) {
      if (err?.code === "ENOENT") {
        throw makeTxConflictError(
          `External conflict on '${path.basename(targetPath)}': target was deleted before commit.`,
          { ok: false, reason: "deleted", expectedSha256: verifyExpected.sha256 || null, currentSha256: null }
        );
      }
      throw err;
    }
    if (st.isSymbolicLink() || !st.isFile() || !sameBigIntFileIdentity(st, taskGuardEntry.expectedIdentity)) {
      throw makeTxConflictError(
        `External conflict on '${path.basename(targetPath)}': target identity changed before commit.`,
        { ok: false, reason: "identity_changed", expectedSha256: verifyExpected.sha256 || null, currentSha256: null }
      );
    }
  }
  const check = await verifyLiveTargetMatchesExpected(targetPath, verifyExpected, path.basename(targetPath));
  if (!check.ok) {
    throw makeTxConflictError(check.error, check);
  }
}

async function writeViaSameDirTempAndRename(
  targetPath,
  dataBuf,
  mode,
  { verifyExpected = null, workspaces = null, ceilingWorkspaces = null, getLiveState = null, rawPath = null } = {}
) {
  const dir = path.dirname(targetPath);
  await fs.mkdir(dir, { recursive: true });
  const tmpPath = makeTempFilePath(targetPath);
  const writeOpts = mode !== undefined ? { mode } : undefined;
  try {
    await fs.writeFile(tmpPath, dataBuf, writeOpts);
    await verifyTargetBeforeRename({ targetPath, verifyExpected, workspaces, ceilingWorkspaces, getLiveState, rawPath });
    await fs.rename(tmpPath, targetPath);
  } finally {
    await fs.unlink(tmpPath).catch(() => {});
  }
}

async function withResolvedWriteLocks(rawPaths, workspaces, signal, fn, opts = {}) {
  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const getLiveState = typeof opts.getLiveState === "function" ? opts.getLiveState : null;
  const resolveOpts = {
    allowRoot: false,
    followFinalSymlink: opts.followFinalSymlink !== false,
    intent: "write",
    ...(ceilingWorkspaces ? { ceilingWorkspaces } : {}),
  };
  const initLive = assertFileMutationAllowed(getLiveState);
  const initWorkspaces = initLive?.workspaces ?? workspaces;
  let candidatePaths = [];
  for (const raw of rawPaths) {
    candidatePaths.push(await resolveSafePath(raw, initWorkspaces, resolveOpts));
  }
  for (let attempt = 0; attempt < 3; attempt++) {
    let mismatch = false;
    const result = await withPathLocks(
      candidatePaths,
      async (heldKeys) => {
        const heldSet = new Set(heldKeys);
        const live = assertFileMutationAllowed(getLiveState);
        const curWorkspaces = live?.workspaces ?? workspaces;
        const reverified = [];
        for (const raw of rawPaths) {
          const p = await resolveSafePath(raw, curWorkspaces, resolveOpts);
          const key = await canonicalLockKey(p);
          if (!heldSet.has(key)) {
            mismatch = true;
          }
          reverified.push(p);
        }
        if (mismatch) {
          candidatePaths = reverified;
          return undefined;
        }
        return await fn(reverified);
      },
      { signal }
    );
    if (!mismatch) return result;
  }
  throw new Error("Path resolution changed repeatedly under concurrent symlink/directory updates");
}

function assertCheckpointsConfigured(state) {
  if (!state?.checkpointsDir || !String(state.checkpointsDir).trim()) {
    throw new Error("Checkpoints directory is not configured; refusing destructive file operation without safety snapshot.");
  }
}

const RECOVERABLE_TX_STATUSES = new Set(["committing", "rolling_back", "waiting_for_config"]);
const CLEANABLE_TERMINAL_TX_STATUSES = new Set(["committed", "rolled_back", "recovered"]);
const PRESERVED_TERMINAL_TX_STATUSES = new Set(["recovery_conflict", "recovery_failed", "rollback_failed"]);

// In-process registry of currently executing batch transactions per checkpointsDir
const activeTransactionsByDir = new Map();
// Serialized crash-recovery queue per checkpointsDir
const recoveryQueuesByDir = new Map();

function getTxDirKey(checkpointsDir) {
  const resolved = path.resolve(String(checkpointsDir));
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function registerActiveTx(checkpointsDir, txId) {
  if (!checkpointsDir || !txId) return;
  const key = getTxDirKey(checkpointsDir);
  let set = activeTransactionsByDir.get(key);
  if (!set) {
    set = new Set();
    activeTransactionsByDir.set(key, set);
  }
  set.add(txId);
}

function unregisterActiveTx(checkpointsDir, txId) {
  if (!checkpointsDir || !txId) return;
  const key = getTxDirKey(checkpointsDir);
  const set = activeTransactionsByDir.get(key);
  if (!set) return;
  set.delete(txId);
  if (set.size === 0) activeTransactionsByDir.delete(key);
}

function isTransactionActive(checkpointsDir, txId) {
  if (!checkpointsDir || !txId) return false;
  const set = activeTransactionsByDir.get(getTxDirKey(checkpointsDir));
  return Boolean(set && set.has(txId));
}

function withRecoveryQueue(checkpointsDir, fn) {
  const key = getTxDirKey(checkpointsDir);
  const prev = recoveryQueuesByDir.get(key) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const tracked = next
    .then(
      () => {},
      () => {}
    )
    .finally(() => {
      if (recoveryQueuesByDir.get(key) === tracked) {
        recoveryQueuesByDir.delete(key);
      }
    });
  recoveryQueuesByDir.set(key, tracked);
  return next;
}

function isWorkspaceConfigMissingError(err) {
  const msg = String(err?.message || "");
  return (
    msg.includes("没有已启用的工作区目录") ||
    msg.includes("不在已启用的工作区") ||
    msg.includes("本机工作区上限为空")
  );
}

function transactionsDirPath(checkpointsDir) {
  return path.join(checkpointsDir, "transactions");
}

async function writeTransactionJournal(checkpointsDir, journal) {
  const dir = transactionsDirPath(checkpointsDir);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const jFile = path.join(dir, `${journal.txId}.json`);
  const tmpFile = `${jFile}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  try {
    await fs.writeFile(tmpFile, JSON.stringify(journal, null, 2), { encoding: "utf-8", mode: 0o600 });
    await fs.rename(tmpFile, jFile);
  } finally {
    await fs.unlink(tmpFile).catch(() => {});
  }
  return jFile;
}

export async function runEditVerifyAndMaybeRollback({
  editSummary,
  files,
  batchId = "",
  extraMeta = null,
  verifyCmd,
  verifyCwdArg,
  verifyTimeoutSec,
  rollbackOnFail,
  compactVerify,
  checkpointsDir,
  workspaces,
  ceilingWorkspaces = null,
  getLiveState = null,
  disableHostCommands = false,
  signal,
  runShell,
  reservationToken = "",
  onDoneUnpin,
}) {
  const fileEntries = Array.isArray(files) ? files : [];
  const primary = fileEntries[0] || {};
  const combinedDiff = fileEntries.map((f) => f.diff).filter(Boolean).join("\n");
  const batchMeta = {
    ...(extraMeta && typeof extraMeta === "object" ? extraMeta : {}),
    ...(batchId ? { batchId } : {}),
  };

  if (!verifyCmd) {
    onDoneUnpin?.();
    const stOut = buildEditOutcome("committed", {
      files: fileEntries.length,
      names: summarizeFileNames(fileEntries),
      batch: batchId || undefined,
      chk: summarizeCheckpointIds(fileEntries) || undefined,
    });
    return {
      ok: true,
      text: `${editSummary}\n${stOut.statusLine}`,
      meta: {
        ...batchMeta,
        outcome: stOut.outcome,
        retryAllowed: stOut.retryAllowed,
        filePath: primary.filePath || "",
        diff: combinedDiff,
        checkpointId: primary.checkpointId || "",
        files: fileEntries.map((f) => ({
          filePath: f.filePath,
          checkpointId: f.checkpointId,
          diff: f.diff,
          rollbackStatus: "not_needed",
          remainingModified: true,
        })),
      },
    };
  }

  const liveBeforeVerify = readLiveState(getLiveState, { workspaces, disableHostCommands });
  const effWorkspacesForVerify = liveBeforeVerify?.workspaces ?? workspaces;
  const effHostDisabled = Boolean(disableHostCommands || liveBeforeVerify?.disableHostCommands);
  const timeoutSec = clampVerifyTimeoutSec(verifyTimeoutSec);
  let verifyRes;
  let verifyLaunchErr = null;
  let verifyCwd = "";
  try {
    if (effHostDisabled) {
      throw new Error("拒绝执行：本机已禁用宿主命令 (disableHostCommands=true)，edit verify 已阻止");
    }
    verifyCwd = await resolveSafePath(
      verifyCwdArg ?? ".",
      effWorkspacesForVerify,
      Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}
    );
    const roOpts = Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {};
    if (
      (liveBeforeVerify?.mode === "readonly" || (await isReadOnlyWorkspacePath(verifyCwd, effWorkspacesForVerify, roOpts))) &&
      assessCommandRisk(verifyCmd, "safe").riskLevel !== "safe"
    ) {
      throw new Error("拒绝执行：当前处于只读模式或只读工作区 (readOnly)，仅允许严格只读校验命令");
    }
    verifyRes = await runShell(verifyCmd, verifyCwd, timeoutSec, {
      signal,
      compact: compactVerify !== false,
      workspaces: effWorkspacesForVerify,
      ceilingWorkspaces,
      getLiveState,
      disableHostCommands: effHostDisabled,
      mode: liveBeforeVerify?.mode,
    });
  } catch (err) {
    verifyLaunchErr = err;
    verifyRes = {
      ok: false,
      text: `[verify launch error] ${err?.message || String(err)}`,
      meta: {
        exitCode: -1,
        stdout: "",
        stderr: err?.message || String(err),
        durationMs: 0,
        launchError: err?.message || String(err),
      },
    };
  } finally {
    fsIndexManager.markAllDirty();
  }

  let verifyStatus = "passed";
  if (!verifyRes.ok) {
    if (verifyLaunchErr || verifyRes.meta?.launchError) verifyStatus = "error";
    else if (verifyRes.meta?.timedOut) verifyStatus = "timeout";
    else if (verifyRes.meta?.cancelled || signal?.aborted) verifyStatus = "cancelled";
    else verifyStatus = "failed";
  }

  const baseMeta = {
    ...batchMeta,
    filePath: primary.filePath || "",
    diff: combinedDiff,
    checkpointId: primary.checkpointId || "",
    verifyCommand: verifyCmd,
    verifyCwd,
    verifyStatus,
    ...(verifyRes.meta?.tier ? { verifyTier: verifyRes.meta.tier } : {}),
    verifyExitCode: verifyRes.meta?.exitCode ?? (verifyRes.ok ? 0 : -1),
    verifyStdout: verifyRes.meta?.stdout || "",
    verifyStderr: verifyRes.meta?.stderr || "",
    verifyDurationMs: verifyRes.meta?.durationMs ?? 0,
  };

  if (verifyRes.ok) {
    onDoneUnpin?.();
    const stOut = buildEditOutcome("committed_verified", {
      verify: "passed",
      files: fileEntries.length,
      names: summarizeFileNames(fileEntries),
      batch: batchId || undefined,
      chk: summarizeCheckpointIds(fileEntries) || undefined,
    });
    return {
      ok: true,
      text: `${editSummary}\n\n[VERIFY PASSED: ${verifyCmd}]\n${verifyRes.text}\n${stOut.statusLine}`,
      meta: {
        ...baseMeta,
        outcome: stOut.outcome,
        retryAllowed: stOut.retryAllowed,
        files: fileEntries.map((f) => ({
          filePath: f.filePath,
          checkpointId: f.checkpointId,
          diff: f.diff,
          rollbackStatus: "not_needed",
          remainingModified: true,
        })),
      },
    };
  }

  if (!rollbackOnFail) {
    onDoneUnpin?.();
    const keptFiles = fileEntries.map((f) => ({
      filePath: f.filePath,
      checkpointId: f.checkpointId,
      diff: f.diff,
      rollbackStatus: "kept",
      remainingModified: true,
    }));
    const stOut = buildEditOutcome("verify_failed_kept", {
      verify: verifyStatus,
      rollback: "not_requested",
      files: fileEntries.length,
      batch: batchId || undefined,
      chk: summarizeCheckpointIds(fileEntries) || undefined,
      next: "fix_or_restore_checkpoint",
    });
    return {
      ok: false,
      text: `${editSummary}\n\n[VERIFY ${verifyStatus.toUpperCase()} (changes kept): ${verifyCmd}]\n${verifyRes.text}\n${stOut.statusLine}`,
      meta: {
        ...baseMeta,
        outcome: stOut.outcome,
        retryAllowed: stOut.retryAllowed,
        rolledBack: false,
        rollbackStatus: "not_requested",
        files: keptFiles,
      },
    };
  }

  // Acquire path locks (unaborted so verify cancellation cannot abort compensating rollback)
  const fileResults = new Array(fileEntries.length);
  try {
    await withPathLocks(
      fileEntries.map((f) => f.filePath),
      async () => {
        for (let i = fileEntries.length - 1; i >= 0; i--) {
          const f = fileEntries[i];
          if (!f.checkpointId) {
            fileResults[i] = {
              filePath: f.filePath,
              checkpointId: "",
              diff: f.diff,
              rollbackStatus: "missing_checkpoint",
              rollbackError: "Missing pre-edit checkpoint; cannot verify or restore original bytes",
              remainingModified: true,
            };
            continue;
          }
          try {
            const liveCheck = await verifyLiveTargetMatchesExpected(
              f.filePath,
              { existed: true, kind: "file", sha256: f.writtenSha256 || null },
              path.basename(f.filePath)
            );
            if (!liveCheck.ok) {
              fileResults[i] = {
                filePath: f.filePath,
                checkpointId: f.checkpointId,
                diff: f.diff,
                rollbackStatus: "conflict",
                rollbackError:
                  liveCheck.reason === "deleted"
                    ? "Target file was removed externally during verify before auto-rollback"
                    : "Target file was modified externally during verify; preserving newer on-disk content",
                expectedSha256: liveCheck.expectedSha256 ?? null,
                currentSha256: liveCheck.currentSha256 ?? null,
                remainingModified: true,
              };
              continue;
            }
            const r = await restoreCheckpoint({
              checkpointsDir,
              checkpointId: f.checkpointId,
              workspaces,
              ceilingWorkspaces,
              _skipPathLock: true,
              _expectedLiveSha256: f.writtenSha256 || null,
              _reservationToken: reservationToken,
            });
            fsIndexManager.invalidateFile(f.filePath);
            fileResults[i] = {
              filePath: f.filePath,
              checkpointId: f.checkpointId,
              diff: f.diff,
              rollbackStatus: "restored",
              safetyCheckpointId: r?.meta?.checkpointId || "",
              remainingModified: false,
            };
          } catch (err) {
            const isConflict = Boolean(err?.conflict);
            fileResults[i] = {
              filePath: f.filePath,
              checkpointId: f.checkpointId,
              diff: f.diff,
              rollbackStatus: isConflict ? "conflict" : "failed",
              rollbackError: err?.message || String(err),
              ...(isConflict
                ? {
                    expectedSha256: err.details?.expectedSha256 ?? null,
                    currentSha256: err.details?.currentSha256 ?? null,
                  }
                : {}),
              remainingModified: true,
            };
          }
        }
      },
      { signal: null }
    );
  } finally {
    onDoneUnpin?.();
  }

  let restoredCount = 0;
  let failedCount = 0;
  let conflictCount = 0;
  let missingCheckpointCount = 0;
  for (const r of fileResults) {
    if (r.rollbackStatus === "restored") restoredCount++;
    else if (r.rollbackStatus === "conflict") conflictCount++;
    else if (r.rollbackStatus === "missing_checkpoint") missingCheckpointCount++;
    else failedCount++;
  }

  const allRestored = fileResults.length > 0 && restoredCount === fileResults.length;
  const rollbackStatus = allRestored ? "restored" : restoredCount > 0 ? "partial" : "failed";
  const failures = fileResults.filter((r) => r.rollbackStatus !== "restored");
  const remainingFiles = fileResults.filter((r) => r.remainingModified);
  const remainingDiff = remainingFiles.map((r) => r.diff).filter(Boolean).join("\n");
  const primaryRemaining = remainingFiles[0] || primary;

  if (allRestored) {
    const stOut = buildEditOutcome("verify_failed_rolled_back", {
      verify: verifyStatus,
      restored: `${restoredCount}/${fileResults.length}`,
      names: summarizeFileNames(fileResults),
      batch: batchId || undefined,
      next: "inspect_error_and_retry",
    });
    return {
      ok: false,
      text: `${editSummary}\n\n[VERIFY ${verifyStatus.toUpperCase()} -> AUTO ROLLED BACK: ${verifyCmd}]\n${verifyRes.text}\n${stOut.statusLine}`,
      meta: {
        ...baseMeta,
        outcome: stOut.outcome,
        retryAllowed: stOut.retryAllowed,
        rolledBack: true,
        rollbackStatus: "restored",
        rollbackSummary: { restoredCount, failedCount, conflictCount, missingCheckpointCount },
        files: fileResults,
        diff: `(auto-rolled back after verify failure)\n${combinedDiff}`,
      },
    };
  }

  const failureLines = failures.map(
    (r) =>
      `- ${r.filePath} [${r.rollbackStatus}]${r.checkpointId ? ` [chk=${r.checkpointId}]` : ""}: ${r.rollbackError}`
  );
  const headerTag =
    rollbackStatus === "partial"
      ? `VERIFY ${verifyStatus.toUpperCase()} -> ROLLBACK PARTIAL (${restoredCount}/${fileResults.length} restored)`
      : `VERIFY ${verifyStatus.toUpperCase()} -> ROLLBACK FAILED (0/${fileResults.length} restored)`;
  const stOut = buildEditOutcome("rollback_failed", {
    verify: verifyStatus,
    rollback: rollbackStatus,
    restored: `${restoredCount}/${fileResults.length}`,
    retry: "stop_manual_check",
    batch: batchId || undefined,
    chk: summarizeCheckpointIds(failures) || undefined,
  });

  return {
    ok: false,
    text: `${editSummary}\n\n[${headerTag}: ${verifyCmd}]\n${failureLines.join("\n")}\n\n${verifyRes.text}\n${stOut.statusLine}`,
    meta: {
      ...baseMeta,
      outcome: stOut.outcome,
      retryAllowed: stOut.retryAllowed,
      filePath: primaryRemaining.filePath || baseMeta.filePath,
      checkpointId: primaryRemaining.checkpointId || baseMeta.checkpointId,
      diff: remainingDiff || combinedDiff,
      rolledBack: false,
      rollbackStatus,
      rollbackSummary: { restoredCount, failedCount, conflictCount, missingCheckpointCount },
      rollbackErrors: failures.map((r) => ({
        filePath: r.filePath,
        checkpointId: r.checkpointId,
        status: r.rollbackStatus,
        error: r.rollbackError,
      })),
      files: fileResults,
    },
  };
}

export async function executeWriteFile(args, state) {
  assertCheckpointsConfigured(state);
  const getLiveState = typeof state.getLiveState === "function" ? state.getLiveState : null;
  const ceilingWorkspaces = Array.isArray(state.localWorkspaces) ? state.localWorkspaces : null;
  const workspaces = state.workspaces || [];
  const content = String(args.content ?? "");
  const nextBuf = Buffer.from(content, "utf-8");

  return await withResolvedWriteLocks([args.path], workspaces, state.signal, async ([file]) => {
    let prev = "";
    let prevForRedaction = "";
    let prevBuf = null;
    let prevSha256Full = null;
    let existed = false;
    let existingMode = undefined;
    let existingSize = 0;

    try {
      const st = await fs.stat(file);
      if (st.isDirectory()) {
        throw new Error(`Path is a directory: ${file}`);
      }
      if (st.isFile()) {
        existed = true;
        existingMode = st.mode;
        existingSize = st.size;
        if (st.size <= MAX_CHECKPOINT_BYTES) {
          prevBuf = await fs.readFile(file);
          prevSha256Full = sha256BufferHex(prevBuf);
          prevForRedaction = prevBuf.toString("utf-8");
          if (st.size <= DIFF_MAX_PREV_BYTES) {
            prev = prevForRedaction;
          }
        } else if (
          args.expected_sha256 !== undefined &&
          args.expected_sha256 !== null &&
          String(args.expected_sha256).trim() !== ""
        ) {
          const fh = await fs.open(file, "r");
          try {
            prevSha256Full = await computeFileHandleSha256(fh, st.size);
          } finally {
            await fh.close();
          }
          if (!prevSha256Full) {
            throw new Error(`CAS check failed: existing file exceeds ${MAX_HASH_BYTES} bytes`);
          }
        }
      }
    } catch (err) {
      if (!err || err.code !== "ENOENT") throw err;
    }

    assertExpectedSha256Hex(existed ? prevSha256Full : null, args.expected_sha256, file);
    if (existed && existingSize > MAX_CHECKPOINT_BYTES) {
      throw new Error(
        `Cannot overwrite '${path.basename(file)}': existing file size (${existingSize} bytes) exceeds ${MAX_CHECKPOINT_BYTES}-byte (5 MiB) safety snapshot limit; refusing unrecoverable overwrite.`
      );
    }

    assertNoNewRedactedPlaceholders(prevForRedaction, content, path.basename(file));

    const preflightMode = getActivePreflightMode(state, getLiveState);
    if (preflightMode !== "off") {
      const hadLivePreflight = await runConfiguredEditPreflight(
        [{ rawPath: args.path, filePath: file, candidateBuffer: nextBuf }],
        preflightMode,
        state,
        getLiveState
      );
      assertPostPreflightState(preflightMode, state, getLiveState, hadLivePreflight);
    }

    const checkpointId = await captureCheckpoint({
      checkpointsDir: state.checkpointsDir,
      tool: "write_file",
      filePath: file,
      existed,
      kind: existed ? "file" : "none",
      contentBuffer: prevBuf,
    });

    await writeViaSameDirTempAndRename(file, nextBuf, existingMode, {
      verifyExpected: {
        existed,
        kind: existed ? "file" : "none",
        size: existed ? (prevBuf ? prevBuf.length : existingSize) : 0,
        sha256: existed ? prevSha256Full : null,
      },
      workspaces,
      ceilingWorkspaces,
      getLiveState,
      rawPath: args.path,
    });
    fsIndexManager.notifyWrite(file);
    const exceedsCheckpointLimit = nextBuf.length > MAX_CHECKPOINT_BYTES;
    const warningSuffix = exceedsCheckpointLimit
      ? `\n[warning] written size (${nextBuf.length} UTF-8 bytes) exceeds the ${MAX_CHECKPOINT_BYTES}-byte (5 MiB) safety snapshot limit; subsequent write_file overwrites, edit_file, delete_file, and checkpoint restores on this file will be refused until it is shrunk externally.`
      : "";
    return {
      ok: true,
      text: `wrote ${content.length} chars -> ${file}${warningSuffix}`,
      meta: {
        filePath: file,
        diff: buildCompactDiff(prev, content, file),
        checkpointId,
        bytesWritten: nextBuf.length,
        checkpointLimitBytes: MAX_CHECKPOINT_BYTES,
        ...(exceedsCheckpointLimit ? { exceedsCheckpointLimit: true, recoverable: false } : {}),
      },
    };
  }, { ceilingWorkspaces, getLiveState });
}

export async function executeEditFile(args, state, { runShell }) {
  assertCheckpointsConfigured(state);
  const getLiveState = typeof state.getLiveState === "function" ? state.getLiveState : null;
  const ceilingWorkspaces = Array.isArray(state.localWorkspaces) ? state.localWorkspaces : null;
  const roOpts = ceilingWorkspaces ? { ceilingWorkspaces } : {};
  const live = readLiveState(getLiveState, state);
  const workspaces = live?.workspaces ?? state.workspaces ?? [];
  const disableHostCommands = Boolean(state.disableHostCommands || live?.disableHostCommands);
  const verifyCmd = typeof args.verify === "string" ? args.verify.trim() : "";
  if (verifyCmd) {
    if (disableHostCommands) {
      throw new Error("拒绝执行：本机已禁用宿主命令 (disableHostCommands=true)，不允许执行 edit verify");
    }
    const verifyCwd = await resolveSafePath(args.verify_cwd ?? ".", workspaces, roOpts);
    if ((await isReadOnlyWorkspacePath(verifyCwd, workspaces, roOpts)) && assessCommandRisk(verifyCmd, "safe").riskLevel !== "safe") {
      throw new Error("拒绝执行：verify_cwd 位于只读工作区 (readOnly) 内，仅允许严格只读校验命令");
    }
  }

  const rollbackOnFail = Boolean(args.rollback_on_fail);
  const committed = await withResolvedWriteLocks([args.path], workspaces, state.signal, async ([file]) => {
    const st = await fs.stat(file);
    if (st.isDirectory()) throw new Error(`Path is a directory: ${file}`);
    if (st.size > MAX_EDIT_BYTES) {
      throw new Error(`File too large for edit_file (${st.size} bytes, max ${MAX_EDIT_BYTES} bytes)`);
    }
    const prevBuf = await fs.readFile(file);
    const verifiedPreSha256 = assertExpectedSha256(prevBuf, args.expected_sha256, file);
    const prev = decodeStrictUtf8(prevBuf, file);
    const { next, matchCount } = applyEditSpecToText(prev, args, path.basename(file), MAX_EDIT_BYTES);
    const nextBuf = Buffer.from(next, "utf-8");
    if (nextBuf.length > MAX_EDIT_BYTES) {
      throw new Error(
        `Edit result for '${path.basename(file)}' is ${nextBuf.length} UTF-8 bytes, exceeding ${MAX_EDIT_BYTES}-byte (5 MiB) MAX_EDIT_BYTES limit`
      );
    }
    const preflightMode = getActivePreflightMode(state, getLiveState);
    if (preflightMode !== "off") {
      const hadLivePreflight = await runConfiguredEditPreflight(
        [{ rawPath: args.path, filePath: file, candidateBuffer: nextBuf }],
        preflightMode,
        state,
        getLiveState
      );
      assertPostPreflightState(preflightMode, state, getLiveState, hadLivePreflight);
    }
    const preSha256 = verifiedPreSha256 ?? sha256BufferHex(prevBuf);
    const needRollbackReserve = Boolean(verifyCmd && rollbackOnFail);
    const reservation = needRollbackReserve
      ? await reserveCheckpointBudget({
          checkpointsDir: state.checkpointsDir,
          preEditBuffers: [prevBuf],
          safetyBuffers: [nextBuf],
        })
      : null;

    let checkpointId = "";
    try {
      checkpointId = await captureCheckpoint({
        checkpointsDir: state.checkpointsDir,
        tool: "edit_file",
        filePath: file,
        existed: true,
        kind: "file",
        contentBuffer: prevBuf,
        pin: needRollbackReserve,
        reservationToken: reservation?.token || "",
      });
    } catch (err) {
      reservation?.release();
      throw err;
    }

    try {
      await writeViaSameDirTempAndRename(file, nextBuf, st.mode, {
        verifyExpected: {
          existed: true,
          kind: "file",
          size: prevBuf.length,
          sha256: preSha256,
        },
        workspaces,
        ceilingWorkspaces,
        getLiveState,
        rawPath: args.path,
      });
    } catch (err) {
      reservation?.release();
      if (needRollbackReserve) {
        unpinCheckpoints(state.checkpointsDir, [checkpointId]);
      }
      throw err;
    }
    fsIndexManager.notifyWrite(file);
    return {
      summary: `updated ${file} (${matchCount} replacement${matchCount > 1 ? "s" : ""})`,
      reservation,
      fileRecord: {
        filePath: file,
        checkpointId,
        diff: buildCompactDiff(prev, next, file),
        preSha256,
        writtenSha256: sha256BufferHex(nextBuf),
      },
    };
  }, { ceilingWorkspaces, getLiveState });

  return await runEditVerifyAndMaybeRollback({
    editSummary: committed.summary,
    files: [committed.fileRecord],
    verifyCmd,
    verifyCwdArg: args.verify_cwd,
    verifyTimeoutSec: args.verify_timeout_sec,
    rollbackOnFail,
    compactVerify: args.compact !== false,
    checkpointsDir: state.checkpointsDir,
    workspaces,
    ceilingWorkspaces,
    getLiveState,
    disableHostCommands,
    signal: state.signal,
    runShell,
    reservationToken: committed.reservation?.token || "",
    onDoneUnpin: () => {
      committed.reservation?.release();
      if (verifyCmd && rollbackOnFail) {
        unpinCheckpoints(state.checkpointsDir, [committed.fileRecord.checkpointId]);
      }
    },
  });
}

async function readTransactionJournalIfReadable(jPath) {
  let raw;
  try {
    raw = await fs.readFile(jPath, "utf-8");
  } catch (err) {
    return { ok: false, missing: err?.code === "ENOENT", reason: "read_error", error: err?.message || String(err) };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return { ok: false, missing: false, reason: "parse_error", error: err?.message || String(err) };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, missing: false, reason: "invalid_shape", error: "Transaction journal root must be a JSON object" };
  }
  return { ok: true, journal: parsed };
}

function finalizeBatchCompensationFailure({
  comp,
  journal,
  journalPath,
  txId,
  batchId,
  checkpointsDir,
  phase,
  triggerErr,
  triggerIsConflict = false,
  failedFileName = "",
}) {
  const isJournalPhase = phase === "journal";
  for (const jf of journal.files) {
    jf.tmpPath = "";
  }
  const triggerMsg = String(triggerErr?.message || String(triggerErr)).split("\n")[0];
  if (comp.allCommittedRestored) {
    journal.status = "rolled_back";
    journal.rolledBackAt = Date.now();
    journal.abortReason = isJournalPhase
      ? "commit_journal_persist_failed"
      : triggerIsConflict
        ? "external_conflict"
        : "commit_error";
    const statusOpts = isJournalPhase
      ? {
          journal: "persist_failed",
          rolledBack: "true",
          restored: comp.restoredCount,
          tx: txId,
          batch: batchId,
          next: "fix_error_and_retry",
        }
      : {
          file: failedFileName,
          rolledBack: "true",
          restored: comp.restoredCount,
          tx: txId,
          batch: batchId,
          next: triggerIsConflict ? "re-read_before_retry" : "fix_error_and_retry",
        };
    const stOut = buildEditOutcome(
      !isJournalPhase && triggerIsConflict ? "preflight_conflict" : "commit_failed_rolled_back",
      statusOpts
    );
    const err = new Error(
      isJournalPhase
        ? `edit_files_batch failed to persist final committed journal [tx=${txId}, batch=${batchId}] (${triggerErr?.message || String(triggerErr)}); all ${comp.restoredCount} file(s) were rolled back to match uncommitted journal state.\n${stOut.statusLine}`
        : `edit_files_batch ${triggerIsConflict ? "aborted due to external conflict" : "commit failed"} at '${failedFileName}' (${triggerMsg}); rolled back ${comp.restoredCount} modified file(s).\n${stOut.statusLine}`
    );
    err.meta = isJournalPhase
      ? {
          outcome: stOut.outcome,
          retryAllowed: stOut.retryAllowed,
          txId,
          batchId,
          journalStatus: "persist_failed",
          commitState: "rolled_back",
          journalError: triggerErr?.message || String(triggerErr),
          journalPath,
          rolledBack: true,
          rollbackStatus: "restored",
          files: comp.allFileStatuses,
          nextStep: "Fix checkpoint storage/journal write permissions or disk space, then re-read and retry the batch edit.",
        }
      : {
          outcome: stOut.outcome,
          retryAllowed: stOut.retryAllowed,
          txId,
          batchId,
          journalStatus: "rolled_back",
          rolledBack: true,
          rollbackStatus: triggerIsConflict ? "aborted_conflict" : "restored",
          ...(triggerIsConflict ? { conflict: true } : {}),
          files: comp.allFileStatuses,
          nextStep: triggerIsConflict
            ? "External content was preserved and earlier batch edits were rolled back. Re-read the conflicting file(s) before retrying."
            : "All modified files were restored to their pre-edit state. Fix the underlying error and retry.",
        };
    return { err, shouldUnlinkJournal: true };
  }

  journal.status = "rollback_failed";
  journal.rollbackFailures = comp.rbFailures.map((r) => ({
    filePath: r.filePath,
    checkpointId: r.checkpointId,
    status: r.rollbackStatus,
    error: r.rollbackError,
  }));
  const anyRestored = comp.restoredCount > 0;
  const anyConflict = isJournalPhase
    ? comp.rbFailures.some((r) => r.rollbackStatus === "conflict")
    : triggerIsConflict || comp.rbFailures.some((r) => r.rollbackStatus === "conflict");
  const rollbackConflict = isJournalPhase
    ? comp.rbFailures.every((r) => r.rollbackStatus === "conflict")
    : anyConflict;
  const details = comp.rbFailures
    .map((r) => `${r.filePath} [${r.rollbackStatus}] [chk=${r.checkpointId}]: ${r.rollbackError}`)
    .join("; ");
  const failStOut = buildEditOutcome("rollback_failed", {
    ...(isJournalPhase ? { journal: "persist_failed" } : {}),
    rollback: anyRestored ? "partial" : rollbackConflict ? "conflict" : "failed",
    retry: "stop_manual_check",
    tx: txId,
    batch: batchId,
    chk: summarizeCheckpointIds(comp.rbFailures) || undefined,
  });
  const remainingDiffs = comp.rbFailures.map((r) => r.diff).filter(Boolean).join("\n");
  const err = new Error(
    isJournalPhase
      ? `edit_files_batch failed to persist committed journal AND compensating rollback was incomplete [tx=${txId}, batch=${batchId}] (${triggerErr?.message || String(triggerErr)}): ${details}\n${failStOut.statusLine}`
      : `edit_files_batch ${triggerIsConflict ? "aborted due to external conflict" : "commit failed"} at '${failedFileName}' (${triggerMsg}); compensating rollback incomplete (${comp.rbFailures.length} file(s) still modified) [tx=${txId}, batch=${batchId}]: ${details}\n${failStOut.statusLine}`
  );
  err.meta = {
    outcome: failStOut.outcome,
    retryAllowed: failStOut.retryAllowed,
    txId,
    batchId,
    journalStatus: isJournalPhase ? "persist_failed" : "rollback_failed",
    ...(isJournalPhase
      ? { commitState: "rollback_incomplete", journalError: triggerErr?.message || String(triggerErr) }
      : {}),
    journalPath,
    filePath: comp.rbFailures[0].filePath,
    checkpointId: comp.rbFailures[0].checkpointId,
    diff: remainingDiffs,
    rolledBack: false,
    rollbackStatus: anyRestored ? "partial" : rollbackConflict ? "conflict" : "failed",
    ...(anyConflict ? { conflict: true } : {}),
    files: comp.allFileStatuses,
    nextStep: isJournalPhase
      ? "Recovery journal and pre-edit checkpoints were preserved. Inspect conflicting/remaining files and recover manually after fixing journal storage."
      : "External changes or restore errors left files modified. Inspect each file listed in meta.files and restore manually with its checkpointId only after reconciling conflicts.",
  };
  return { err, shouldUnlinkJournal: false, checkpointsDir };
}

async function compensateBatchFiles({
  checkpointsDir,
  workspaces,
  ceilingWorkspaces = null,
  prepared,
  committedIndices,
  failedIdx,
  triggerErr,
  triggerIsConflict,
  reservationToken = "",
}) {
  const committedSet = new Set(committedIndices);
  const byIndex = new Map();

  for (let k = committedIndices.length - 1; k >= 0; k--) {
    const idx = committedIndices[k];
    const item = prepared[idx];
    try {
      const liveCheck = await verifyLiveTargetMatchesExpected(
        item.file,
        { existed: true, kind: "file", size: item.nextBuf.length, sha256: item.writtenSha256 },
        path.basename(item.file)
      );
      if (!liveCheck.ok) {
        byIndex.set(idx, {
          filePath: item.file,
          checkpointId: item.checkpointId,
          diff: item.diff,
          status: "conflict",
          rollbackStatus: "conflict",
          rollbackError: liveCheck.error || "Target changed externally before compensating rollback",
          expectedSha256: liveCheck.expectedSha256 ?? item.writtenSha256,
          currentSha256: liveCheck.currentSha256 ?? null,
          remainingModified: true,
        });
        continue;
      }
      await restoreCheckpoint({
        checkpointsDir,
        checkpointId: item.checkpointId,
        workspaces,
        ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
        _skipPathLock: true,
        _expectedLiveSha256: item.writtenSha256,
        _reservationToken: reservationToken,
      });
      fsIndexManager.invalidateFile(item.file);
      byIndex.set(idx, {
        filePath: item.file,
        checkpointId: item.checkpointId,
        diff: item.diff,
        status: "restored",
        rollbackStatus: "restored",
        remainingModified: false,
      });
    } catch (rbErr) {
      const isRbConflict = Boolean(rbErr?.conflict);
      byIndex.set(idx, {
        filePath: item.file,
        checkpointId: item.checkpointId,
        diff: item.diff,
        status: isRbConflict ? "conflict" : "failed",
        rollbackStatus: isRbConflict ? "conflict" : "failed",
        rollbackError: rbErr?.message || String(rbErr),
        ...(isRbConflict
          ? {
              expectedSha256: rbErr.details?.expectedSha256 ?? item.writtenSha256,
              currentSha256: rbErr.details?.currentSha256 ?? null,
            }
          : {}),
        remainingModified: true,
      });
    }
  }

  // Clean up any un-renamed temp files
  for (const item of prepared) {
    if (item.tmpPath) {
      await fs.unlink(item.tmpPath).catch(() => {});
      item.tmpPath = "";
    }
  }

  const allFileStatuses = prepared.map((item, idx) => {
    if (byIndex.has(idx)) return byIndex.get(idx);
    if (idx === failedIdx) {
      return {
        filePath: item.file,
        checkpointId: item.checkpointId,
        diff: item.diff,
        status: triggerIsConflict ? "conflict" : "failed",
        rollbackStatus: triggerIsConflict ? "conflict" : "failed",
        rollbackError: triggerErr?.message || String(triggerErr || "Commit failed"),
        ...(triggerIsConflict
          ? {
              expectedSha256: triggerErr?.details?.expectedSha256 ?? item.prevSha256,
              currentSha256: triggerErr?.details?.currentSha256 ?? null,
            }
          : {}),
        remainingModified: false,
      };
    }
    if (!committedSet.has(idx)) {
      return {
        filePath: item.file,
        checkpointId: item.checkpointId,
        diff: item.diff,
        status: "not_applied",
        rollbackStatus: "not_applied",
        remainingModified: false,
      };
    }
    return {
      filePath: item.file,
      checkpointId: item.checkpointId,
      diff: item.diff,
      status: "failed",
      rollbackStatus: "failed",
      remainingModified: true,
    };
  });

  const rbStatuses = committedIndices.map((idx) => byIndex.get(idx)).filter(Boolean);
  const rbFailures = rbStatuses.filter((r) => r.rollbackStatus !== "restored");
  const restoredCount = rbStatuses.filter((r) => r.rollbackStatus === "restored").length;
  return {
    allFileStatuses,
    rbStatuses,
    rbFailures,
    restoredCount,
    allCommittedRestored: rbFailures.length === 0,
  };
}

export async function executeEditFilesBatch(args, state, { runShell }) {
  assertCheckpointsConfigured(state);
  const getLiveState = typeof state.getLiveState === "function" ? state.getLiveState : null;
  const ceilingWorkspaces = Array.isArray(state.localWorkspaces) ? state.localWorkspaces : null;
  const roOpts = ceilingWorkspaces ? { ceilingWorkspaces } : {};
  const live = readLiveState(getLiveState, state);
  const workspaces = live?.workspaces ?? state.workspaces ?? [];
  const disableHostCommands = Boolean(state.disableHostCommands || live?.disableHostCommands);
  const items = Array.isArray(args.files) ? args.files : [];
  if (items.length < 1 || items.length > MAX_BATCH_EDIT_FILES) {
    throw new Error(`files must be an array of 1 to ${MAX_BATCH_EDIT_FILES} items`);
  }
  const batchId = `btx_${crypto.randomBytes(6).toString("hex")}`;
  const verifyCmd = typeof args.verify === "string" ? args.verify.trim() : "";
  if (verifyCmd) {
    if (disableHostCommands) {
      throw new Error("拒绝执行：本机已禁用宿主命令 (disableHostCommands=true)，不允许执行 edit_files_batch verify");
    }
    const verifyCwd = await resolveSafePath(args.verify_cwd ?? ".", workspaces, roOpts);
    if ((await isReadOnlyWorkspacePath(verifyCwd, workspaces, roOpts)) && assessCommandRisk(verifyCmd, "safe").riskLevel !== "safe") {
      throw new Error("拒绝执行：verify_cwd 位于只读工作区 (readOnly) 内，仅允许严格只读校验命令");
    }
  }

  const normalizedSpecs = items.map((raw) =>
    raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
  );
  const taskGuard = validateTaskGuard(state._taskGuard || null, normalizedSpecs.length, normalizedSpecs, verifyCmd);
  if (taskGuard) {
    taskGuard.assertAllowed();
  }
  const rawPaths = normalizedSpecs.map((s) => s.path);
  const rollbackOnFail = Boolean(args.rollback_on_fail);

  const committed = await withResolvedWriteLocks(rawPaths, workspaces, state.signal, async (resolvedFiles) => {
    const seenKeys = new Set();
    const prepared = [];

    // Phase 1: re-read ALL targets under locks, validate CAS, apply hunks in RAM with UTF-8 byte cap
    for (let i = 0; i < normalizedSpecs.length; i++) {
      const spec = normalizedSpecs[i];
      const file = resolvedFiles[i];
      const guardEntry = taskGuard ? taskGuard.entries[i] : null;
      if (taskGuard) {
        taskGuard.assertAllowed();
        if (
          !sameResolvedPath(file, guardEntry.expectedFilePath) ||
          (process.platform !== "win32" && path.resolve(file) !== path.resolve(guardEntry.expectedFilePath))
        ) {
          throw makeTxConflictError(
            `External conflict on '${path.basename(file)}': resolved path does not match verified manifest file.`,
            { ok: false, reason: "path_changed", expectedSha256: guardEntry.expectedPrevSha256, currentSha256: null }
          );
        }
      }
      const lockKey = await canonicalLockKey(file);
      if (seenKeys.has(lockKey)) {
        throw new Error(
          `Duplicate target path in edit_files_batch (${file}); use edit_file with edits[] for multiple hunks on one file.`
        );
      }
      seenKeys.add(lockKey);
      let fileMode;
      let prevBuf;
      if (guardEntry) {
        const guarded = await readTaskGuardedFileBounded(file, guardEntry.expectedIdentity);
        prevBuf = guarded.prevBuf;
        fileMode = guarded.mode;
      } else {
        const st = await fs.stat(file);
        if (st.isDirectory()) throw new Error(`Path is a directory: ${file}`);
        if (st.size > MAX_EDIT_BYTES) {
          throw new Error(`File too large for edit_files_batch (${st.size} bytes, max ${MAX_EDIT_BYTES} bytes)`);
        }
        prevBuf = await fs.readFile(file);
        fileMode = st.mode;
      }
      const prevSha256 = assertExpectedSha256(prevBuf, spec.expected_sha256, file) ?? sha256BufferHex(prevBuf);
      if (guardEntry && prevSha256 !== guardEntry.expectedPrevSha256) {
        throw makeTxConflictError(
          `CAS conflict on '${path.basename(file)}': content hash changed before prepare.`,
          { ok: false, reason: "modified", expectedSha256: guardEntry.expectedPrevSha256, currentSha256: prevSha256 }
        );
      }
      const prev = decodeStrictUtf8(prevBuf, file);
      const { next, matchCount } = applyEditSpecToText(prev, spec, path.basename(file), MAX_EDIT_BYTES);
      if (guardEntry && matchCount !== 1) {
        throw makeTxConflictError(
          `Task edit on '${path.basename(file)}' must match exactly once.`,
          { ok: false, reason: "match_count_mismatch", expectedSha256: guardEntry.expectedPrevSha256, currentSha256: prevSha256 }
        );
      }
      const nextBuf = Buffer.from(next, "utf-8");
      if (nextBuf.length > MAX_EDIT_BYTES) {
        throw new Error(
          `Edit result for '${path.basename(file)}' is ${nextBuf.length} UTF-8 bytes, exceeding ${MAX_EDIT_BYTES}-byte (5 MiB) MAX_EDIT_BYTES limit`
        );
      }
      const writtenSha256 = sha256BufferHex(nextBuf);
      if (guardEntry && writtenSha256 !== guardEntry.expectedNextSha256) {
        throw makeTxConflictError(
          `Prepared candidate for '${path.basename(file)}' does not match tested snapshot.`,
          { ok: false, reason: "candidate_mismatch", expectedSha256: guardEntry.expectedNextSha256, currentSha256: writtenSha256 }
        );
      }
      prepared.push({
        rawPath: spec.path,
        file,
        mode: fileMode,
        prevBuf,
        nextBuf,
        prevSha256,
        writtenSha256,
        guardEntry,
        expectedTarget: {
          existed: true,
          kind: "file",
          size: prevBuf.length,
          sha256: prevSha256,
        },
        matchCount,
        diff: buildCompactDiff(prev, next, file),
        checkpointId: "",
        tmpPath: "",
      });
    }

    const preflightMode = getActivePreflightMode(state, getLiveState);
    if (preflightMode !== "off") {
      if (taskGuard) taskGuard.assertAllowed();
      const hadLivePreflight = await runConfiguredEditPreflight(
        prepared.map((p) => ({ rawPath: p.rawPath, filePath: p.file, candidateBuffer: p.nextBuf })),
        preflightMode,
        state,
        getLiveState
      );
      assertPostPreflightState(preflightMode, state, getLiveState, hadLivePreflight);
      if (taskGuard) taskGuard.assertAllowed();
    }

    if (taskGuard) {
      taskGuard.assertAllowed();
      if (typeof taskGuard.assertManifestUnchanged === "function") {
        await taskGuard.assertManifestUnchanged();
      }
      taskGuard.assertAllowed();
    }

    // Reserve checkpoint count & byte budget for ALL pre-edit snapshots + worst-case compensating/rollback safety snapshots
    const needVerifySafety = Boolean(verifyCmd && rollbackOnFail);
    const safetyBuffers = needVerifySafety
      ? prepared.map((p) => p.nextBuf)
      : prepared.slice(0, Math.max(0, prepared.length - 1)).map((p) => p.nextBuf);
    const reservation = await reserveCheckpointBudget({
      checkpointsDir: state.checkpointsDir,
      preEditBuffers: prepared.map((p) => p.prevBuf),
      safetyBuffers,
    });

    // Phase 2a: capture & pin ALL checkpoints BEFORE staging temp files or touching any target
    const pinnedIds = [];
    const createdTmps = [];
    let journalPath = "";
    let activeTxId = "";
    let keepPinnedAfterCommit = false;
    let keepReservationForVerify = false;

    try {
      for (const p of prepared) {
        if (taskGuard) taskGuard.assertAllowed();
        const cid = await captureCheckpoint({
          checkpointsDir: state.checkpointsDir,
          tool: "edit_files_batch",
          filePath: p.file,
          existed: true,
          kind: "file",
          contentBuffer: p.prevBuf,
          pin: true,
          reservationToken: reservation.token,
        });
        p.checkpointId = cid;
        pinnedIds.push(cid);
      }

      // Phase 2b: stage ALL same-directory temp files BEFORE touching any target
      for (const p of prepared) {
        if (taskGuard) taskGuard.assertAllowed();
        const tmpPath = makeTempFilePath(p.file);
        await fs.writeFile(tmpPath, p.nextBuf, { mode: p.mode });
        p.tmpPath = tmpPath;
        createdTmps.push(tmpPath);
      }

      // Phase 2c: register active tx & persist crash-recovery commit journal BEFORE replacing any target
      if (taskGuard) {
        taskGuard.assertAllowed();
        if (typeof taskGuard.assertManifestUnchanged === "function") {
          await taskGuard.assertManifestUnchanged();
        }
        taskGuard.assertAllowed();
      }
      const txId = `tx_${Date.now().toString(36)}_${crypto.randomBytes(4).toString("hex")}`;
      activeTxId = txId;
      registerActiveTx(state.checkpointsDir, txId);
      const journal = {
        txId,
        batchId,
        tool: "edit_files_batch",
        status: "committing",
        createdAt: Date.now(),
        files: prepared.map((p) => ({
          filePath: p.file,
          checkpointId: p.checkpointId,
          prevSha256: p.prevSha256,
          nextSha256: p.writtenSha256,
          tmpPath: p.tmpPath,
          stepStatus: "pending",
        })),
      };
      journalPath = await writeTransactionJournal(state.checkpointsDir, journal);

      // Phase 3: re-verify live target fingerprint before each rename; reverse-compensate on error/conflict
      const committedIndices = [];
      for (let i = 0; i < prepared.length; i++) {
        const p = prepared[i];
        try {
          if (i === 0 && taskGuard && typeof taskGuard.assertManifestUnchanged === "function") {
            await taskGuard.assertManifestUnchanged();
          }
          await verifyTargetBeforeRename({
            targetPath: p.file,
            verifyExpected: p.expectedTarget,
            workspaces,
            ceilingWorkspaces,
            getLiveState,
            rawPath: p.rawPath,
            taskGuard,
            taskGuardEntry: p.guardEntry,
          });
          if (taskGuard) taskGuard.assertAllowed();
          await fs.rename(p.tmpPath, p.file);
          p.tmpPath = "";
          journal.files[i].stepStatus = "committed";
          journal.files[i].tmpPath = "";
          committedIndices.push(i);
          fsIndexManager.notifyWrite(p.file);
        } catch (commitErr) {
          const triggerIsConflict = Boolean(commitErr?.conflict);
          journal.status = "rolling_back";
          await writeTransactionJournal(state.checkpointsDir, journal).catch(() => {});

          const comp = await compensateBatchFiles({
            checkpointsDir: state.checkpointsDir,
            workspaces,
            ceilingWorkspaces,
            prepared,
            committedIndices,
            failedIdx: i,
            triggerErr: commitErr,
            triggerIsConflict,
            reservationToken: reservation.token,
          });
          const { err, shouldUnlinkJournal } = finalizeBatchCompensationFailure({
            comp,
            journal,
            journalPath,
            txId,
            batchId,
            checkpointsDir: state.checkpointsDir,
            phase: "commit",
            triggerErr: commitErr,
            triggerIsConflict,
            failedFileName: path.basename(p.file),
          });
          await writeTransactionJournal(state.checkpointsDir, journal).catch(() => {});
          if (shouldUnlinkJournal && journalPath) await fs.unlink(journalPath).catch(() => {});
          throw err;
        }
      }

      // Phase 4: Persist durable terminal 'committed' state BEFORE attempting journal cleanup (P1-07 + H3)
      journal.status = "committed";
      journal.committedAt = Date.now();
      for (const jf of journal.files) {
        jf.stepStatus = "committed";
        jf.tmpPath = "";
      }

      let journalMeta = {
        txId,
        batchId,
        journalStatus: "committed",
      };

      let committedPersisted = false;
      let journalWriteErr = null;
      try {
        await writeTransactionJournal(state.checkpointsDir, journal);
        committedPersisted = true;
      } catch (jErr) {
        journalWriteErr = jErr;
      }

      if (!committedPersisted) {
        const readBack = await readTransactionJournalIfReadable(journalPath);
        if (readBack.ok && readBack.journal.status === "committed") {
          // Persisted despite error thrown afterwards -> confirmed committed, NEVER roll back
          committedPersisted = true;
          journalMeta.journalPersistWarning = journalWriteErr?.message || String(journalWriteErr);
        } else if (readBack.ok && RECOVERABLE_TX_STATUSES.has(readBack.journal.status)) {
          // Confirmed NOT durably committed on disk -> reverse-compensate cleanly before returning
          const comp = await compensateBatchFiles({
            checkpointsDir: state.checkpointsDir,
            workspaces,
            ceilingWorkspaces,
            prepared,
            committedIndices,
            failedIdx: -1,
            triggerErr: journalWriteErr,
            triggerIsConflict: false,
            reservationToken: reservation.token,
          });
          const { err, shouldUnlinkJournal } = finalizeBatchCompensationFailure({
            comp,
            journal,
            journalPath,
            txId,
            batchId,
            checkpointsDir: state.checkpointsDir,
            phase: "journal",
            triggerErr: journalWriteErr,
          });
          await writeTransactionJournal(state.checkpointsDir, journal).catch(() => {});
          if (shouldUnlinkJournal && journalPath) await fs.unlink(journalPath).catch(() => {});
          throw err;
        } else {
          // Final journal state CANNOT be confirmed -> do NOT roll back, keep pins and surface recovery info
          keepPinnedAfterCommit = true;
          const unkStOut = buildEditOutcome("state_unknown", {
            journal: "unconfirmed",
            retry: "stop_manual_check",
            tx: txId,
            batch: batchId,
            chk: summarizeCheckpointIds(prepared) || undefined,
          });
          const err = new Error(
            `edit_files_batch replaced all files but final journal status could not be confirmed [tx=${txId}, batch=${batchId}] (write: ${journalWriteErr?.message || String(journalWriteErr)}; read: ${readBack.error || "unknown"}). No automatic rollback was performed.\n${unkStOut.statusLine}`
          );
          err.meta = {
            outcome: unkStOut.outcome,
            retryAllowed: unkStOut.retryAllowed,
            txId,
            batchId,
            journalStatus: "unconfirmed",
            commitState: "unconfirmed",
            journalError: journalWriteErr?.message || String(journalWriteErr),
            journalReadError: readBack.error || "",
            journalPath,
            filePath: prepared[0]?.file || "",
            checkpointId: prepared[0]?.checkpointId || "",
            diff: prepared.map((p) => p.diff).filter(Boolean).join("\n"),
            rolledBack: false,
            rollbackStatus: "unconfirmed",
            files: prepared.map((p) => ({
              filePath: p.file,
              checkpointId: p.checkpointId,
              diff: p.diff,
              status: "committed_unconfirmed",
              rollbackStatus: "unconfirmed",
              remainingModified: true,
            })),
            nextStep: "Inspect the target files and journal file manually. Do not re-run automatic rollback until commit durability is confirmed.",
          };
          throw err;
        }
      }

      if (journalPath) {
        try {
          await fs.unlink(journalPath);
        } catch (unlinkErr) {
          if (unlinkErr?.code !== "ENOENT") {
            journalMeta.journalCleanupFailed = true;
            journalMeta.journalCleanupError = unlinkErr?.message || String(unlinkErr);
            journalMeta.journalPath = journalPath;
          }
        }
      }

      if (needVerifySafety) {
        keepPinnedAfterCommit = true;
        keepReservationForVerify = true;
      }

      const summaries = prepared.map(
        (p) => `updated ${p.file} (${p.matchCount} replacement${p.matchCount > 1 ? "s" : ""}) [chk=${p.checkpointId}]`
      );
      if (journalMeta.journalCleanupFailed) {
        summaries.push(
          `[warning] committed journal cleanup failed (tx=${txId}, status=committed preserved): ${journalMeta.journalCleanupError}`
        );
      }
      return {
        summary: summaries.join("\n"),
        journalMeta,
        pinnedIds,
        reservation,
        files: prepared.map((p) => ({
          filePath: p.file,
          checkpointId: p.checkpointId,
          diff: p.diff,
          preSha256: p.prevSha256,
          writtenSha256: p.writtenSha256,
        })),
      };
    } finally {
      if (activeTxId) {
        unregisterActiveTx(state.checkpointsDir, activeTxId);
      }
      for (const tmpPath of createdTmps) {
        await fs.unlink(tmpPath).catch(() => {});
      }
      if (!keepReservationForVerify) {
        reservation.release();
      }
      if (!keepPinnedAfterCommit && pinnedIds.length) {
        unpinCheckpoints(state.checkpointsDir, pinnedIds);
      }
    }
  }, { ceilingWorkspaces, getLiveState, followFinalSymlink: !taskGuard });

  return await runEditVerifyAndMaybeRollback({
    editSummary: committed.summary,
    files: committed.files,
    batchId,
    extraMeta: committed.journalMeta,
    verifyCmd,
    verifyCwdArg: args.verify_cwd,
    verifyTimeoutSec: args.verify_timeout_sec,
    rollbackOnFail,
    compactVerify: args.compact !== false,
    checkpointsDir: state.checkpointsDir,
    workspaces,
    ceilingWorkspaces,
    getLiveState,
    disableHostCommands,
    signal: state.signal,
    runShell,
    reservationToken: committed.reservation?.token || "",
    onDoneUnpin: () => {
      committed.reservation?.release();
      if (committed.pinnedIds.length) {
        unpinCheckpoints(state.checkpointsDir, committed.pinnedIds);
      }
    },
  });
}

export async function executeDeleteFile(args, state) {
  assertCheckpointsConfigured(state);
  const getLiveState = typeof state.getLiveState === "function" ? state.getLiveState : null;
  const ceilingWorkspaces = Array.isArray(state.localWorkspaces) ? state.localWorkspaces : null;
  const initLive = assertFileMutationAllowed(getLiveState);
  const workspaces = initLive?.workspaces ?? state.workspaces ?? [];
  const delResolveOpts = {
    allowRoot: false,
    followFinalSymlink: false,
    intent: "write",
    ...(ceilingWorkspaces ? { ceilingWorkspaces } : {}),
  };
  let candidate = await resolveSafePath(args.path, workspaces, delResolveOpts);

  return await withPathLocks([candidate], async () => {
    const liveAtLock = assertFileMutationAllowed(getLiveState);
    const lockWorkspaces = liveAtLock?.workspaces ?? workspaces;
    const target = await resolveSafePath(args.path, lockWorkspaces, delResolveOpts);
    const st = await fs.lstat(target);
    let prev = "";
    let checkpointId = "";
    const reverifyDeleteTarget = async (expected, snapId, initialKey) => {
      const liveNow = assertFileMutationAllowed(getLiveState);
      const curWorkspaces = liveNow?.workspaces ?? lockWorkspaces;
      const reTarget = await resolveSafePath(args.path, curWorkspaces, delResolveOpts);
      const reKey = await canonicalLockKey(reTarget);
      if (reKey !== initialKey) {
        const err = new Error(
          `External conflict on '${path.basename(target)}': resolved path changed before deletion${snapId ? ` (snapshot preserved: ${snapId})` : ""}.`
        );
        err.code = "ECONFLICT";
        err.conflict = true;
        err.meta = {
          conflict: true,
          filePath: target,
          checkpointId: snapId || "",
          reason: "path_changed",
          expectedSha256: expected?.sha256 ?? null,
          currentSha256: null,
        };
        throw err;
      }
      const check = await verifyLiveTargetMatchesExpected(target, expected, path.basename(target));
      if (!check.ok) {
        const err = new Error(
          `${check.error}${snapId ? ` (snapshot preserved: ${snapId})` : ""}; refusing deletion.`
        );
        err.code = "ECONFLICT";
        err.conflict = true;
        err.meta = {
          conflict: true,
          filePath: target,
          checkpointId: snapId || "",
          reason: check.reason,
          expectedSha256: check.expectedSha256 ?? null,
          currentSha256: check.currentSha256 ?? null,
        };
        throw err;
      }
    };
    const targetKey = await canonicalLockKey(target);
    if (st.isSymbolicLink()) {
      await fs.unlink(target);
    } else if (st.isDirectory()) {
      const entries = await fs.readdir(target);
      if (entries.length === 0) {
        checkpointId = await captureCheckpoint({
          checkpointsDir: state.checkpointsDir,
          tool: "delete_file",
          filePath: target,
          existed: true,
          kind: "dir",
        });
        await reverifyDeleteTarget({ existed: true, kind: "dir", size: 0, sha256: null }, checkpointId, targetKey);
      }
      await fs.rmdir(target);
    } else {
      if (st.size > MAX_CHECKPOINT_BYTES) {
        throw new Error(
          `Cannot delete '${path.basename(target)}': file size (${st.size} bytes) exceeds ${MAX_CHECKPOINT_BYTES}-byte (5 MiB) safety snapshot limit; refusing unrecoverable deletion.`
        );
      }
      const prevBuf = await fs.readFile(target);
      const expected = {
        existed: true,
        kind: "file",
        size: prevBuf.length,
        sha256: sha256BufferHex(prevBuf),
      };
      if (prevBuf.length <= DIFF_MAX_PREV_BYTES) {
        prev = prevBuf.toString("utf-8");
      }
      checkpointId = await captureCheckpoint({
        checkpointsDir: state.checkpointsDir,
        tool: "delete_file",
        filePath: target,
        existed: true,
        kind: "file",
        contentBuffer: prevBuf,
      });
      await reverifyDeleteTarget(expected, checkpointId, targetKey);
      await fs.unlink(target);
    }
    fsIndexManager.notifyDelete(target);
    return {
      ok: true,
      text: `deleted ${target}`,
      meta: { filePath: target, diff: buildCompactDiff(prev, "", target), checkpointId },
    };
  }, { signal: state.signal });
}

export async function recoverPendingTransactions({
  checkpointsDir,
  workspaces = [],
  ceilingWorkspaces = null,
  workspacesReady = true,
  shouldAbortRecovery = null,
} = {}) {
  const emptyReport = {
    recoveredTransactions: 0,
    restored: [],
    alreadyClean: [],
    conflicts: [],
    failed: [],
    unreadable: [],
    warnings: [],
    waitingForConfig: [],
    skippedActive: [],
    skippedTerminal: [],
  };
  if (!checkpointsDir) return emptyReport;

  return await withRecoveryQueue(checkpointsDir, async () => {
    const report = {
      recoveredTransactions: 0,
      restored: [],
      alreadyClean: [],
      conflicts: [],
      failed: [],
      unreadable: [],
      warnings: [],
      waitingForConfig: [],
      skippedActive: [],
      skippedTerminal: [],
    };
    const txDir = transactionsDirPath(checkpointsDir);
    let files;
    try {
      files = await fs.readdir(txDir);
    } catch (err) {
      if (err?.code === "ENOENT") return report;
      throw err;
    }

    for (const name of files.sort()) {
      if (!name.endsWith(".json")) continue;
      if (typeof shouldAbortRecovery === "function" && shouldAbortRecovery()) {
        break;
      }
      const jPath = path.join(txDir, name);
      const readRes = await readTransactionJournalIfReadable(jPath);
      if (!readRes.ok) {
        if (!readRes.missing) {
          report.unreadable.push({
            fileName: name,
            filePath: jPath,
            reason: readRes.reason,
            error: readRes.error,
          });
        }
        continue;
      }
      const journal = readRes.journal;

      // Never touch an in-flight transaction registered in this process (P1-06)
      if (isTransactionActive(checkpointsDir, journal.txId)) {
        report.skippedActive.push({ txId: journal.txId, ...(journal.batchId ? { batchId: journal.batchId } : {}) });
        continue;
      }

      // Idempotent handling of terminal journals (P1-07)
      if (CLEANABLE_TERMINAL_TX_STATUSES.has(journal.status)) {
        await fs.unlink(jPath).catch((err) => {
          if (err?.code !== "ENOENT") {
            report.warnings.push({
              txId: journal.txId,
              filePath: jPath,
              error: `Failed to unlink clean terminal journal: ${err?.message || String(err)}`,
            });
          }
        });
        report.skippedTerminal.push({ txId: journal.txId, status: journal.status });
        continue;
      }
      if (PRESERVED_TERMINAL_TX_STATUSES.has(journal.status) || !RECOVERABLE_TX_STATUSES.has(journal.status)) {
        report.skippedTerminal.push({ txId: journal.txId, status: String(journal.status || "unknown") });
        continue;
      }

      const txFiles = Array.isArray(journal.files) ? journal.files : [];

      // Pre-flight ALL targets BEFORE acquiring locks, removing tmp files, or mutating any target (P1-08)
      if (!workspacesReady) {
        if (journal.status !== "waiting_for_config") {
          journal.status = "waiting_for_config";
          journal.waitingAt = Date.now();
          journal.waitingReason = "workspaces_config_not_ready";
          await writeTransactionJournal(checkpointsDir, journal).catch(() => {});
        }
        report.waitingForConfig.push({
          txId: journal.txId,
          status: "waiting_for_config",
          missingPaths: txFiles.map((f) => f?.filePath).filter(Boolean),
          reason: "workspaces_config_not_ready",
        });
        continue;
      }

      const safePaths = [];
      const missingWorkspacePaths = [];
      for (const f of txFiles) {
        if (!f?.filePath) continue;
        try {
          const sp = await resolveSafePath(f.filePath, workspaces, {
            allowRoot: false,
            followFinalSymlink: true,
            intent: "write",
            ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
          });
          safePaths.push(sp);
        } catch (err) {
          if (isWorkspaceConfigMissingError(err)) {
            missingWorkspacePaths.push(f.filePath);
          }
        }
      }

      if (missingWorkspacePaths.length > 0) {
        if (journal.status !== "waiting_for_config") {
          journal.status = "waiting_for_config";
          journal.waitingAt = Date.now();
          journal.waitingReason = "incomplete_workspaces";
          journal.missingWorkspacePaths = missingWorkspacePaths;
          await writeTransactionJournal(checkpointsDir, journal).catch(() => {});
        }
        report.waitingForConfig.push({
          txId: journal.txId,
          status: "waiting_for_config",
          missingPaths: missingWorkspacePaths,
          reason: "incomplete_workspaces",
        });
        continue;
      }

      await withPathLocks(safePaths, async () => {
        // Re-check active registry & re-read journal AFTER acquiring path locks (P1-06 + P1-07)
        if (isTransactionActive(checkpointsDir, journal.txId)) {
          report.skippedActive.push({ txId: journal.txId });
          return;
        }
        const freshRead = await readTransactionJournalIfReadable(jPath);
        if (!freshRead.ok) {
          if (!freshRead.missing) {
            report.unreadable.push({
              fileName: name,
              filePath: jPath,
              reason: freshRead.reason,
              error: freshRead.error,
            });
          }
          // Missing (ENOENT): journal already cleaned up by the transaction that just finished
          return;
        }
        const freshJournal = freshRead.journal;
        if (isTransactionActive(checkpointsDir, freshJournal.txId)) {
          report.skippedActive.push({ txId: freshJournal.txId });
          return;
        }
        if (CLEANABLE_TERMINAL_TX_STATUSES.has(freshJournal.status)) {
          await fs.unlink(jPath).catch(() => {});
          report.skippedTerminal.push({ txId: freshJournal.txId, status: freshJournal.status });
          return;
        }
        if (PRESERVED_TERMINAL_TX_STATUSES.has(freshJournal.status) || !RECOVERABLE_TX_STATUSES.has(freshJournal.status)) {
          report.skippedTerminal.push({ txId: freshJournal.txId, status: String(freshJournal.status || "unknown") });
          return;
        }

        const freshTxFiles = Array.isArray(freshJournal.files) ? freshJournal.files : [];
        // Re-verify all target paths under locks before touching disk
        const resolvedTargets = [];
        const lockedMissingWs = [];
        for (const f of freshTxFiles) {
          try {
            const sp = await resolveSafePath(f.filePath, workspaces, {
              allowRoot: false,
              followFinalSymlink: true,
              intent: "write",
              ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
            });
            resolvedTargets.push({ entry: f, targetPath: sp, resolveError: null });
          } catch (err) {
            if (isWorkspaceConfigMissingError(err)) {
              lockedMissingWs.push(f.filePath);
            } else {
              resolvedTargets.push({ entry: f, targetPath: f.filePath, resolveError: err });
            }
          }
        }
        if (lockedMissingWs.length > 0) {
          if (freshJournal.status !== "waiting_for_config") {
            freshJournal.status = "waiting_for_config";
            freshJournal.waitingAt = Date.now();
            freshJournal.waitingReason = "incomplete_workspaces";
            freshJournal.missingWorkspacePaths = lockedMissingWs;
            await writeTransactionJournal(checkpointsDir, freshJournal).catch(() => {});
          }
          report.waitingForConfig.push({
            txId: freshJournal.txId,
            status: "waiting_for_config",
            missingPaths: lockedMissingWs,
            reason: "incomplete_workspaces",
          });
          return;
        }

        // Only unlink stale temp files AFTER holding locks & verifying journal is genuinely uncommitted
        for (const f of freshTxFiles) {
          if (f?.tmpPath) {
            await fs.unlink(f.tmpPath).catch(() => {});
          }
        }

        report.recoveredTransactions++;
        const txConflicts = [];
        const txFailed = [];

        for (let i = resolvedTargets.length - 1; i >= 0; i--) {
          const { entry: f, targetPath, resolveError } = resolvedTargets[i];
          if (resolveError) {
            const item = {
              txId: freshJournal.txId,
              filePath: f.filePath,
              checkpointId: f.checkpointId || "",
              error: resolveError.message,
            };
            txFailed.push(item);
            report.failed.push(item);
            continue;
          }

          let currentBuf = null;
          try {
            currentBuf = await fs.readFile(targetPath);
          } catch (err) {
            if (err?.code !== "ENOENT") {
              const item = {
                txId: freshJournal.txId,
                filePath: targetPath,
                checkpointId: f.checkpointId || "",
                error: err.message,
              };
              txFailed.push(item);
              report.failed.push(item);
              continue;
            }
          }
          const currentSha = currentBuf ? sha256BufferHex(currentBuf) : null;
          if (currentSha && currentSha === f.prevSha256) {
            report.alreadyClean.push({ txId: freshJournal.txId, filePath: targetPath });
            continue;
          }
          if (currentSha && currentSha === f.nextSha256 && f.checkpointId) {
            try {
              await restoreCheckpoint({
                checkpointsDir,
                checkpointId: f.checkpointId,
                workspaces,
                ceilingWorkspaces,
                _skipPathLock: true,
                _expectedLiveSha256: f.nextSha256,
              });
              fsIndexManager.invalidateFile(targetPath);
              report.restored.push({
                txId: freshJournal.txId,
                ...(freshJournal.batchId ? { batchId: freshJournal.batchId } : {}),
                filePath: targetPath,
                checkpointId: f.checkpointId,
              });
            } catch (err) {
              if (err?.conflict) {
                const conflict = {
                  txId: freshJournal.txId,
                  ...(freshJournal.batchId ? { batchId: freshJournal.batchId } : {}),
                  filePath: targetPath,
                  checkpointId: f.checkpointId || "",
                  prevSha256: f.prevSha256 || "",
                  expectedNextSha256: f.nextSha256 || "",
                  currentSha256: err.details?.currentSha256 ?? null,
                  error: err.message,
                };
                txConflicts.push(conflict);
                report.conflicts.push(conflict);
              } else {
                const item = {
                  txId: freshJournal.txId,
                  ...(freshJournal.batchId ? { batchId: freshJournal.batchId } : {}),
                  filePath: targetPath,
                  checkpointId: f.checkpointId,
                  error: err.message,
                };
                txFailed.push(item);
                report.failed.push(item);
              }
            }
            continue;
          }

          const conflict = {
            txId: freshJournal.txId,
            filePath: targetPath,
            checkpointId: f.checkpointId || "",
            prevSha256: f.prevSha256 || "",
            expectedNextSha256: f.nextSha256 || "",
            currentSha256: currentSha,
          };
          txConflicts.push(conflict);
          report.conflicts.push(conflict);
        }

        for (const jf of freshTxFiles) {
          if (jf) jf.tmpPath = "";
        }

        if (txConflicts.length === 0 && txFailed.length === 0) {
          freshJournal.status = "recovered";
          freshJournal.recoveredAt = Date.now();
          let persisted = false;
          try {
            await writeTransactionJournal(checkpointsDir, freshJournal);
            persisted = true;
          } catch (err) {
            report.warnings.push({
              txId: freshJournal.txId,
              filePath: jPath,
              error: `Failed to persist 'recovered' journal status: ${err?.message || String(err)}`,
            });
          }
          if (persisted) {
            await fs.unlink(jPath).catch((err) => {
              if (err?.code !== "ENOENT") {
                report.warnings.push({
                  txId: freshJournal.txId,
                  filePath: jPath,
                  error: `Failed to unlink recovered journal: ${err?.message || String(err)}`,
                });
              }
            });
          }
        } else if (txConflicts.length > 0) {
          freshJournal.status = "recovery_conflict";
          freshJournal.recoveredAt = Date.now();
          freshJournal.conflicts = txConflicts;
          freshJournal.failed = txFailed;
          await writeTransactionJournal(checkpointsDir, freshJournal).catch((err) => {
            report.warnings.push({
              txId: freshJournal.txId,
              filePath: jPath,
              error: `Failed to persist 'recovery_conflict' journal status: ${err?.message || String(err)}`,
            });
          });
        } else {
          freshJournal.status = "recovery_failed";
          freshJournal.recoveredAt = Date.now();
          freshJournal.failed = txFailed;
          await writeTransactionJournal(checkpointsDir, freshJournal).catch((err) => {
            report.warnings.push({
              txId: freshJournal.txId,
              filePath: jPath,
              error: `Failed to persist 'recovery_failed' journal status: ${err?.message || String(err)}`,
            });
          });
        }
      });
    }
    return report;
  });
}
