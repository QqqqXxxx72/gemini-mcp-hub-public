// Optional Windows AppContainer JS static syntax checker client adapter (role: client).
// Strictly opt-in via local config.json `windowsSyntaxCheck: { helperPath, sha256 }`.
// Zero third-party dependencies, zero PATH search, zero fallback to node --check or shell.

import { spawn as defaultSpawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { hasWindowsAdsColon } from "../shared/sensitive.mjs";
import {
  getEffectiveRealRoots,
  isRealPathInsideRoots,
  isSensitivePath,
  resolveRealCanonical,
  resolveSafePath,
} from "./sandbox.mjs";

const EXPECTED_CONFIG_KEYS = new Set(["helperPath", "sha256"]);
const EXPECTED_HELPER_NAME = "GmhSyntaxCheck.exe";
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const WIN_DRIVE_ABS_RE = /^[A-Za-z]:[\\/]/;
const WIN_DRIVE_ROOT_RE = /^[A-Za-z]:\\$/;
const WIN_CTRL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const WIN_INVALID_CHARS_RE = /[*?"<>|]/;
const WIN_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const SYNTAX_LINE_RE = /^SYNTAX ([1-9][0-9]{0,8})\r?\n$/;
const ERROR_LINE_RE = /^ERROR\r?\n$/;
const TIMEOUT_LINE_RE = /^TIMEOUT\r?\n$/;

const MAX_SOURCE_BYTES = 262_144; // 256 KiB raw bytes
const MAX_PKG_JSON_BYTES = 262_144;
const MAX_HELPER_BYTES = 16 * 1024 * 1024;
const MAX_PROTOCOL_STDERR_BYTES = 256;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 30_000;
const DEFAULT_TIMEOUT_MS = 10_000;
const TERMINATE_GRACE_MS = 500;
const MAX_CONCURRENT_CHECKS = 4;

let _testHooks = null;

export function _setWindowsSyntaxHooksForTest(hooks) {
  _testHooks = hooks && typeof hooks === "object" ? hooks : null;
}

function getPlatform() {
  return typeof _testHooks?.platform === "string" ? _testHooks.platform : process.platform;
}

function getSpawnFn() {
  return typeof _testHooks?.spawn === "function" ? _testHooks.spawn : defaultSpawn;
}

function killHelperDirect(child) {
  if (typeof _testHooks?.killTree === "function") {
    _testHooks.killTree(child);
    return;
  }
  try {
    child.kill();
  } catch {}
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function normWinPathForCompare(p) {
  return path.win32.resolve(String(p || "")).replace(/[\\/]+$/, "").toLowerCase();
}

function makeResult({
  exitCode = -1,
  stdout = "",
  stderr = "",
  timedOut = false,
  cancelled = false,
  spawnError = null,
  maxBufferExceeded = false,
} = {}) {
  return { exitCode, stdout, stderr, timedOut, cancelled, spawnError, maxBufferExceeded };
}

function makeErrorResult(errOrMsg) {
  const err = errOrMsg instanceof Error ? errOrMsg : new Error(String(errOrMsg));
  return makeResult({ spawnError: err });
}

export function validateWindowsHelperPath(
  rawPath,
  expectedName = EXPECTED_HELPER_NAME,
  label = "windowsSyntaxCheck.helperPath"
) {
  if (typeof rawPath !== "string" || !rawPath || rawPath !== rawPath.trim()) {
    throw new Error(`${label} must be a non-empty trimmed string.`);
  }
  if (WIN_CTRL_CHAR_RE.test(rawPath)) {
    throw new Error(`${label} must not contain control characters.`);
  }
  if (rawPath.startsWith("\\\\") || rawPath.startsWith("//")) {
    throw new Error(`${label} must be a local drive path (UNC and device paths are forbidden).`);
  }
  if (!WIN_DRIVE_ABS_RE.test(rawPath)) {
    throw new Error(`${label} must be a local Windows drive absolute path (e.g. C:\\dir\\${expectedName}).`);
  }
  if (hasWindowsAdsColon(rawPath)) {
    throw new Error(`${label} must not contain NTFS alternate data stream (ADS) colons.`);
  }
  if (WIN_INVALID_CHARS_RE.test(rawPath)) {
    throw new Error(`${label} contains forbidden characters.`);
  }

  const parts = rawPath.split(/[\\/]+/);
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) {
      if (i === parts.length - 1) {
        throw new Error(`${label} must point to ${expectedName}, not a directory.`);
      }
      continue;
    }
    if (i === 0 && /^[A-Za-z]:$/.test(seg)) continue;
    if (seg === "." || seg === "..") {
      throw new Error(`${label} must not contain '.' or '..' segments.`);
    }
    if (/[ .]$/.test(seg)) {
      throw new Error(`${label} must not contain segments ending with dot or space.`);
    }
    if (WIN_RESERVED_DEVICE_RE.test(seg)) {
      throw new Error(`${label} must not contain Windows reserved device names.`);
    }
  }

  const normalized = path.win32.resolve(rawPath);
  if (path.win32.basename(normalized) !== expectedName) {
    throw new Error(`${label} basename must be exactly '${expectedName}'.`);
  }
  return normalized;
}

export function parseWindowsSyntaxCheck(value) {
  if (value === undefined) return null;
  if (getPlatform() !== "win32") {
    throw new Error("windowsSyntaxCheck is only supported on Windows (win32).");
  }
  if (!isPlainObject(value)) {
    throw new Error("windowsSyntaxCheck must be a plain object with 'helperPath' and 'sha256'.");
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== EXPECTED_CONFIG_KEYS.size) {
    throw new Error("windowsSyntaxCheck must contain exactly 'helperPath' and 'sha256'.");
  }
  for (const k of keys) {
    if (typeof k !== "string" || !EXPECTED_CONFIG_KEYS.has(k)) {
      throw new Error("windowsSyntaxCheck contains unexpected fields.");
    }
  }
  const helperPath = validateWindowsHelperPath(value.helperPath);
  if (typeof value.sha256 !== "string" || !SHA256_HEX_RE.test(value.sha256)) {
    throw new Error("windowsSyntaxCheck.sha256 must be a 64-character hexadecimal SHA-256 digest.");
  }
  return Object.freeze({ helperPath, sha256: value.sha256.toLowerCase() });
}

// Bounded concurrency queue sharing each caller's abort signal & monotonic deadline.
let _activeCount = 0;
const _waiters = [];

function acquireSlot(deadlineMonoMs, signal) {
  if (signal?.aborted) return Promise.resolve({ ok: false, reason: "cancelled" });
  if (performance.now() >= deadlineMonoMs) return Promise.resolve({ ok: false, reason: "timeout" });
  if (_activeCount < MAX_CONCURRENT_CHECKS) {
    _activeCount++;
    return Promise.resolve({ ok: true });
  }
  return new Promise((resolve) => {
    let settled = false;
    let timer = null;
    const waiter = {
      grant() {
        if (settled) return false;
        settled = true;
        cleanup();
        _activeCount++;
        resolve({ ok: true });
        return true;
      },
    };
    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (signal) signal.removeEventListener("abort", onAbort);
      const idx = _waiters.indexOf(waiter);
      if (idx >= 0) _waiters.splice(idx, 1);
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({ ok: false, reason: "cancelled" });
    };
    const remain = Math.max(0, Math.ceil(deadlineMonoMs - performance.now()));
    timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({ ok: false, reason: "timeout" });
    }, remain);
    timer.unref?.();
    if (signal) signal.addEventListener("abort", onAbort, { once: true });
    _waiters.push(waiter);
  });
}

function releaseSlot() {
  _activeCount = Math.max(0, _activeCount - 1);
  while (_activeCount < MAX_CONCURRENT_CHECKS && _waiters.length > 0) {
    const next = _waiters.shift();
    if (next?.grant()) break;
  }
}

function sameFileIdentity(a, b) {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size;
}

async function readBoundedRegularFile(
  filePath,
  maxBytes,
  { expectedLstat = null, computeSha256 = false, requireSingleLink = false, deadlineMonoMs, signal }
) {
  if (signal?.aborted) return { ok: false, cancelled: true };
  if (performance.now() >= deadlineMonoMs) return { ok: false, timedOut: true };

  const preStat = expectedLstat || (await fs.lstat(filePath, { bigint: true }));
  if (preStat.isSymbolicLink() || !preStat.isFile()) {
    return { ok: false, error: new Error("Target must be a regular non-symlink file.") };
  }
  if (requireSingleLink && preStat.nlink !== 1n) {
    return { ok: false, error: new Error("Target must not be hardlinked.") };
  }
  if (preStat.size > BigInt(maxBytes)) {
    return { ok: false, error: new Error(`File exceeds ${maxBytes}-byte limit.`) };
  }

  const fh = await fs.open(filePath, "r");
  try {
    const openStat = await fh.stat({ bigint: true });
    if (
      !openStat.isFile() ||
      !sameFileIdentity(preStat, openStat) ||
      (requireSingleLink &&
        (openStat.nlink !== 1n || openStat.mtimeNs !== preStat.mtimeNs || openStat.ctimeNs !== preStat.ctimeNs))
    ) {
      return { ok: false, error: new Error("File identity changed during open.") };
    }
    const expectedSize = Number(openStat.size);
    const hasher = computeSha256 ? crypto.createHash("sha256") : null;
    const chunks = computeSha256 ? null : [];
    const chunkBuf = Buffer.allocUnsafe(Math.min(65536, maxBytes + 1));
    let totalRead = 0;

    while (true) {
      if (signal?.aborted) return { ok: false, cancelled: true };
      if (performance.now() >= deadlineMonoMs) return { ok: false, timedOut: true };
      const ask = Math.min(chunkBuf.length, maxBytes + 1 - totalRead);
      const { bytesRead } = await fh.read(chunkBuf, 0, ask, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
      if (totalRead > maxBytes) {
        return { ok: false, error: new Error(`File grew beyond ${maxBytes}-byte limit.`) };
      }
      const slice = chunkBuf.subarray(0, bytesRead);
      if (hasher) hasher.update(slice);
      else chunks.push(Buffer.from(slice));
    }

    const postStat = await fh.stat({ bigint: true });
    if (
      !sameFileIdentity(openStat, postStat) ||
      totalRead !== expectedSize ||
      (requireSingleLink &&
        (postStat.nlink !== 1n || postStat.mtimeNs !== openStat.mtimeNs || postStat.ctimeNs !== openStat.ctimeNs))
    ) {
      return { ok: false, error: new Error("File changed concurrently while reading.") };
    }

    return {
      ok: true,
      bytesRead: totalRead,
      sha256: hasher ? hasher.digest("hex") : "",
      buffer: chunks ? Buffer.concat(chunks, totalRead) : null,
    };
  } finally {
    await fh.close().catch(() => {});
  }
}

async function collectAllBoundaryRealRoots(workspaces, ceilingWorkspaces) {
  const roots = [];
  const seen = new Set();
  for (const list of [workspaces, ceilingWorkspaces]) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      const raw = typeof item?.path === "string" ? item.path.trim() : "";
      if (!raw) continue;
      const resolved = path.resolve(raw);
      const realRoot = await resolveRealCanonical(resolved);
      for (const candidate of [resolved, realRoot]) {
        const key = candidate.toLowerCase();
        if (!seen.has(key)) {
          seen.add(key);
          roots.push(candidate);
        }
      }
    }
  }
  return roots;
}

export async function verifyHelperBinary(
  helperConfig,
  workspaces,
  ceilingWorkspaces,
  deadlineMonoMs,
  signal,
  { requireSingleLink = false } = {}
) {
  if (signal?.aborted) return { ok: false, cancelled: true };
  if (performance.now() >= deadlineMonoMs) return { ok: false, timedOut: true };

  const helperPath = helperConfig.helperPath;
  // Verify helper and every ancestor directory contain no symbolic links or reparse points.
  let probe = helperPath;
  let helperLstat = null;
  while (true) {
    if (signal?.aborted) return { ok: false, cancelled: true };
    if (performance.now() >= deadlineMonoMs) return { ok: false, timedOut: true };
    let st;
    try {
      st = await fs.lstat(probe, { bigint: true });
    } catch (err) {
      return { ok: false, error: new Error(`Helper path unavailable: ${err?.code || "stat_error"}`) };
    }
    if (st.isSymbolicLink()) {
      return { ok: false, error: new Error("Helper binary and its parent directories must not be symbolic links or junctions.") };
    }
    if (probe === helperPath) {
      helperLstat = st;
      if (!st.isFile()) {
        return { ok: false, error: new Error("Helper path must be a regular file.") };
      }
      if (requireSingleLink && st.nlink !== 1n) {
        return { ok: false, error: new Error("Helper binary must not be hardlinked.") };
      }
      if (st.size <= 0n || st.size > BigInt(MAX_HELPER_BYTES)) {
        return { ok: false, error: new Error("Helper binary size is invalid or exceeds limit.") };
      }
    } else if (!st.isDirectory()) {
      return { ok: false, error: new Error("Helper ancestor path is not a directory.") };
    }
    if (WIN_DRIVE_ROOT_RE.test(probe)) break;
    const parent = path.win32.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }

  let realHelper;
  try {
    realHelper = await fs.realpath(helperPath);
  } catch (err) {
    return { ok: false, error: new Error(`Helper realpath check failed: ${err?.code || "realpath_error"}`) };
  }
  if (normWinPathForCompare(realHelper) !== normWinPathForCompare(helperPath)) {
    return { ok: false, error: new Error("Helper path resolves to a different location (symlink/junction/alias rejected).") };
  }

  let boundaryRoots;
  try {
    boundaryRoots = await collectAllBoundaryRealRoots(workspaces, ceilingWorkspaces);
  } catch {
    return {
      ok: false,
      error: new Error("Failed to resolve workspace boundary root for helper isolation check."),
    };
  }
  if (
    isRealPathInsideRoots(helperPath, boundaryRoots, true) ||
    isRealPathInsideRoots(realHelper, boundaryRoots, true)
  ) {
    return { ok: false, error: new Error("Helper binary must reside outside all workspace and local ceiling directories.") };
  }

  const readRes = await readBoundedRegularFile(helperPath, MAX_HELPER_BYTES, {
    expectedLstat: helperLstat,
    computeSha256: true,
    requireSingleLink,
    deadlineMonoMs,
    signal,
  });
  if (!readRes.ok) return readRes;
  if (readRes.sha256 !== helperConfig.sha256) {
    return { ok: false, error: new Error("Helper binary SHA-256 does not match local pinned config.") };
  }
  if (requireSingleLink) {
    let postLstat;
    try {
      postLstat = await fs.lstat(helperPath, { bigint: true });
    } catch {
      return { ok: false, error: new Error("Helper binary disappeared during verification.") };
    }
    if (
      postLstat.isSymbolicLink() ||
      !postLstat.isFile() ||
      postLstat.nlink !== 1n ||
      !sameFileIdentity(helperLstat, postLstat) ||
      postLstat.mtimeNs !== helperLstat.mtimeNs ||
      postLstat.ctimeNs !== helperLstat.ctimeNs
    ) {
      return { ok: false, error: new Error("Helper binary changed during verification.") };
    }
    let postReal;
    try {
      postReal = await fs.realpath(helperPath);
    } catch {
      return { ok: false, error: new Error("Helper realpath re-check failed.") };
    }
    if (normWinPathForCompare(postReal) !== normWinPathForCompare(helperPath)) {
      return { ok: false, error: new Error("Helper path changed during verification.") };
    }
  }
  return { ok: true, helperPath, boundaryRoots };
}

async function resolveModuleKind(realSource, effectiveRealRoots, deadlineMonoMs, signal) {
  const ext = path.extname(realSource).toLowerCase();
  if (ext === ".mjs") return { ok: true, kind: "module" };
  if (ext === ".cjs") return { ok: true, kind: "commonjs" };
  if (ext !== ".js") {
    return { ok: false, error: new Error(`Unsupported file extension '${ext || "(none)"}' for Windows static syntax check.`) };
  }

  let dir = path.dirname(realSource);
  while (isRealPathInsideRoots(dir, effectiveRealRoots, true)) {
    if (signal?.aborted) return { ok: false, cancelled: true };
    if (performance.now() >= deadlineMonoMs) return { ok: false, timedOut: true };

    const pkgPath = path.join(dir, "package.json");
    let pkgStat;
    try {
      pkgStat = await fs.lstat(pkgPath, { bigint: true });
    } catch (err) {
      if (err?.code === "ENOENT") {
        const parent = path.dirname(dir);
        if (parent === dir) break;
        dir = parent;
        continue;
      }
      return { ok: false, error: new Error("Unable to inspect nearest package.json.") };
    }
    if (isSensitivePath(pkgPath) || pkgStat.isSymbolicLink() || !pkgStat.isFile()) {
      return { ok: false, error: new Error("Nearest package.json is not a readable regular non-symlink file.") };
    }
    const readPkg = await readBoundedRegularFile(pkgPath, MAX_PKG_JSON_BYTES, {
      expectedLstat: pkgStat,
      computeSha256: false,
      deadlineMonoMs,
      signal,
    });
    if (!readPkg.ok) return readPkg;

    let parsed;
    try {
      parsed = JSON.parse(readPkg.buffer.toString("utf-8"));
    } catch {
      return { ok: false, error: new Error("Nearest package.json is invalid JSON.") };
    }
    if (!isPlainObject(parsed)) {
      return { ok: false, error: new Error("Nearest package.json must be a JSON object.") };
    }
    if (parsed.type === "module" || parsed.type === "commonjs") {
      return { ok: true, kind: parsed.type };
    }
    return {
      ok: false,
      error: new Error("Nearest package.json must explicitly declare type='module' or 'commonjs' for .js files."),
    };
  }
  return {
    ok: false,
    error: new Error("Cannot determine module type for .js file: no nearest package.json found within workspace."),
  };
}

export function getSafeEnvAndCwd(helperPath) {
  const rawSysRoot = typeof process.env.SystemRoot === "string" ? process.env.SystemRoot.trim() : "";
  const validSysRoot =
    WIN_DRIVE_ABS_RE.test(rawSysRoot) &&
    !WIN_CTRL_CHAR_RE.test(rawSysRoot) &&
    !rawSysRoot.includes("..") &&
    !hasWindowsAdsColon(rawSysRoot)
      ? path.win32.resolve(rawSysRoot)
      : "";
  return {
    env: validSysRoot ? { SystemRoot: validSysRoot } : {},
    cwdCandidate: validSysRoot ? path.win32.join(validSysRoot, "System32") : path.win32.dirname(helperPath),
  };
}

export async function resolveSafeSpawnCwd(cwdCandidate, fallbackDir, boundaryRoots) {
  for (const dir of [cwdCandidate, fallbackDir]) {
    if (!dir || isRealPathInsideRoots(dir, boundaryRoots, true)) continue;
    try {
      const st = await fs.stat(dir);
      if (st.isDirectory()) return dir;
    } catch {}
  }
  return fallbackDir;
}

function interpretHelperProtocol(exitCode, rawStderr, sawStdout, maxBufferExceeded) {
  if (sawStdout) {
    return makeErrorResult("Windows syntax helper violated protocol: unexpected stdout output.");
  }
  if (maxBufferExceeded) {
    return makeResult({
      spawnError: new Error("Windows syntax helper exceeded protocol output limit."),
      maxBufferExceeded: true,
    });
  }
  if (exitCode === 0 && rawStderr === "") {
    return makeResult({ exitCode: 0 });
  }
  if (exitCode === 1) {
    const m = rawStderr.match(SYNTAX_LINE_RE);
    if (m) {
      return makeResult({
        exitCode: 1,
        stderr: `[stdin]:${m[1]}\nSyntaxError: Invalid JavaScript syntax\n`,
      });
    }
    return makeErrorResult("Windows syntax helper violated protocol for syntax error output.");
  }
  if (exitCode === 3 && TIMEOUT_LINE_RE.test(rawStderr)) {
    return makeResult({ exitCode: 3, timedOut: true });
  }
  if (exitCode === 2 && ERROR_LINE_RE.test(rawStderr)) {
    return makeErrorResult("Windows syntax helper reported internal error.");
  }
  return makeErrorResult("Windows syntax helper violated output protocol.");
}

async function runWindowsSyntaxCheck(filePath, candidateSnapshot, { config, workspaces, ceilingWorkspaces, timeoutMs, signal }) {
  if (signal?.aborted) {
    return makeResult({ cancelled: true });
  }
  const parsedTimeout = Number(timeoutMs);
  if (!Number.isFinite(parsedTimeout) || parsedTimeout <= 0) {
    return makeResult({ timedOut: true });
  }
  const budgetMs = Math.min(MAX_TIMEOUT_MS, Math.floor(parsedTimeout));
  if (budgetMs < MIN_TIMEOUT_MS) {
    return makeResult({ timedOut: true });
  }
  const deadlineMonoMs = performance.now() + budgetMs;

  let verifiedConfig;
  try {
    verifiedConfig = parseWindowsSyntaxCheck(config);
    if (!verifiedConfig) {
      return makeErrorResult("windowsSyntaxCheck is not enabled.");
    }
  } catch (err) {
    return makeErrorResult(err);
  }

  const slot = await acquireSlot(deadlineMonoMs, signal);
  if (!slot.ok) {
    return slot.reason === "cancelled" ? makeResult({ cancelled: true }) : makeResult({ timedOut: true });
  }

  try {
    const helperRes = await verifyHelperBinary(verifiedConfig, workspaces, ceilingWorkspaces, deadlineMonoMs, signal);
    if (!helperRes.ok) {
      if (helperRes.cancelled) return makeResult({ cancelled: true });
      if (helperRes.timedOut) return makeResult({ timedOut: true });
      return makeErrorResult(helperRes.error);
    }

    if (signal?.aborted) return makeResult({ cancelled: true });
    if (performance.now() >= deadlineMonoMs) return makeResult({ timedOut: true });

    if (typeof filePath !== "string" || !filePath.trim()) {
      return makeErrorResult("Source file path must be a non-empty string.");
    }
    if (isSensitivePath(filePath)) {
      return makeErrorResult("Refusing syntax check on sensitive path.");
    }

    const resolveOpts = Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {};
    let resolvedSource;
    try {
      resolvedSource = await resolveSafePath(filePath, workspaces, resolveOpts);
    } catch (err) {
      return makeErrorResult(err);
    }
    if (isSensitivePath(resolvedSource)) {
      return makeErrorResult("Refusing syntax check on sensitive path.");
    }

    const effectiveRealRoots = await getEffectiveRealRoots(workspaces, ceilingWorkspaces);
    if (!isRealPathInsideRoots(resolvedSource, effectiveRealRoots, true)) {
      return makeErrorResult("Resolved source file is outside effective workspace roots.");
    }

    const kindRes = await resolveModuleKind(resolvedSource, effectiveRealRoots, deadlineMonoMs, signal);
    if (!kindRes.ok) {
      if (kindRes.cancelled) return makeResult({ cancelled: true });
      if (kindRes.timedOut) return makeResult({ timedOut: true });
      return makeErrorResult(kindRes.error);
    }

    let sourceBuf;
    if (candidateSnapshot !== null) {
      if (signal?.aborted) return makeResult({ cancelled: true });
      if (performance.now() >= deadlineMonoMs) return makeResult({ timedOut: true });
      try {
        const st = await fs.lstat(resolvedSource, { bigint: true });
        if (st.isSymbolicLink() || !st.isFile()) {
          return makeErrorResult("Candidate target must be a regular non-symlink file or not yet exist.");
        }
      } catch (err) {
        if (err?.code !== "ENOENT") {
          return makeErrorResult("Unable to inspect candidate target path.");
        }
      }
      sourceBuf = candidateSnapshot;
    } else {
      const srcRead = await readBoundedRegularFile(resolvedSource, MAX_SOURCE_BYTES, {
        computeSha256: false,
        deadlineMonoMs,
        signal,
      });
      if (!srcRead.ok) {
        if (srcRead.cancelled) return makeResult({ cancelled: true });
        if (srcRead.timedOut) return makeResult({ timedOut: true });
        return makeErrorResult(srcRead.error);
      }
      sourceBuf = srcRead.buffer || Buffer.alloc(0);
    }

    if (signal?.aborted) return makeResult({ cancelled: true });
    if (Math.floor(deadlineMonoMs - performance.now()) < MIN_TIMEOUT_MS) {
      return makeResult({ timedOut: true });
    }

    const { env, cwdCandidate } = getSafeEnvAndCwd(verifiedConfig.helperPath);
    const safeCwd = await resolveSafeSpawnCwd(
      cwdCandidate,
      path.win32.dirname(verifiedConfig.helperPath),
      helperRes.boundaryRoots
    );
    if (signal?.aborted) return makeResult({ cancelled: true });
    const launchRemainingMs = Math.floor(deadlineMonoMs - performance.now());
    if (launchRemainingMs < MIN_TIMEOUT_MS) {
      return makeResult({ timedOut: true });
    }
    const helperTimeoutMs = Math.min(MAX_TIMEOUT_MS, launchRemainingMs);
    if (!path.isAbsolute(process.execPath)) {
      return makeErrorResult("Current Node executable path is not absolute.");
    }

    const spawnFn = getSpawnFn();

    return await new Promise((resolve) => {
      let settled = false;
      let timedOut = false;
      let cancelled = false;
      let sawStdout = false;
      let maxBufferExceeded = false;
      let stdinFinished = false;
      let stdinError = false;
      let stdinWriteThrew = false;
      let stdoutError = false;
      let stderrError = false;
      let terminateReason = "";
      let errBytes = 0;
      const errChunks = [];
      let timer = null;
      let terminateTimer = null;

      let child;
      try {
        child = spawnFn(
          verifiedConfig.helperPath,
          [process.execPath, kindRes.kind, String(helperTimeoutMs)],
          {
            cwd: safeCwd,
            shell: false,
            windowsHide: true,
            detached: false,
            stdio: ["pipe", "pipe", "pipe"],
            env,
          }
        );
      } catch (err) {
        resolve(makeErrorResult(err));
        return;
      }

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (terminateTimer) {
          clearTimeout(terminateTimer);
          terminateTimer = null;
        }
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
      };

      const finish = (res) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(res);
      };

      const finishFromTerminateReason = () => {
        try { child.stdin?.destroy?.(); } catch {}
        try { child.stdout?.destroy?.(); } catch {}
        try { child.stderr?.destroy?.(); } catch {}
        if (cancelled || signal?.aborted || terminateReason === "cancelled") {
          finish(makeResult({ cancelled: true }));
          return;
        }
        if (timedOut || terminateReason === "timeout") {
          finish(makeResult({ timedOut: true }));
          return;
        }
        if (maxBufferExceeded || terminateReason === "max_buffer") {
          finish(
            makeResult({
              spawnError: new Error("Windows syntax helper exceeded protocol output limit."),
              maxBufferExceeded: true,
            })
          );
          return;
        }
        if (sawStdout || terminateReason === "stdout_protocol") {
          finish(makeErrorResult("Windows syntax helper violated protocol: unexpected stdout output."));
          return;
        }
        finish(makeErrorResult("Windows syntax helper stdio or termination failure."));
      };

      const triggerTerminate = (reason) => {
        if (settled) return;
        if (!terminateReason || reason === "cancelled" || (reason === "timeout" && terminateReason !== "cancelled")) {
          terminateReason = reason;
        }
        try {
          killHelperDirect(child);
        } catch {}
        if (!terminateTimer) {
          terminateTimer = setTimeout(finishFromTerminateReason, TERMINATE_GRACE_MS);
        }
      };

      const onAbort = () => {
        cancelled = true;
        triggerTerminate("cancelled");
      };

      if (signal) {
        if (signal.aborted) {
          onAbort();
        } else {
          signal.addEventListener("abort", onAbort, { once: true });
        }
      }

      const killDelayMs = Math.max(0, Math.ceil(deadlineMonoMs - performance.now()));
      timer = setTimeout(() => {
        timedOut = true;
        triggerTerminate("timeout");
      }, killDelayMs);

      child.stdin?.on("finish", () => {
        stdinFinished = true;
      });
      child.stdin?.on("error", () => {
        stdinError = true;
        triggerTerminate("stdio_error");
      });
      child.stdout?.on("error", () => {
        stdoutError = true;
        triggerTerminate("stdio_error");
      });
      child.stderr?.on("error", () => {
        stderrError = true;
        triggerTerminate("stdio_error");
      });

      child.stdout?.on("data", (chunk) => {
        if (chunk && chunk.length > 0) {
          sawStdout = true;
          triggerTerminate("stdout_protocol");
        }
      });

      child.stderr?.on("data", (chunk) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (buf.length === 0) return;
        const remain = MAX_PROTOCOL_STDERR_BYTES - errBytes;
        if (remain <= 0 || buf.length > remain) {
          if (remain > 0) {
            errChunks.push(buf.subarray(0, remain));
            errBytes = MAX_PROTOCOL_STDERR_BYTES;
          }
          maxBufferExceeded = true;
          triggerTerminate("max_buffer");
        } else {
          errChunks.push(buf);
          errBytes += buf.length;
        }
      });

      child.on("error", (err) => {
        if (cancelled || signal?.aborted) {
          finish(makeResult({ cancelled: true }));
          return;
        }
        if (timedOut || performance.now() >= deadlineMonoMs) {
          finish(makeResult({ timedOut: true }));
          return;
        }
        finish(makeErrorResult(err));
      });

      child.on("close", (code) => {
        if (cancelled || signal?.aborted) {
          finish(makeResult({ cancelled: true }));
          return;
        }
        if (timedOut || performance.now() >= deadlineMonoMs) {
          finish(makeResult({ timedOut: true }));
          return;
        }
        if (stdoutError || stderrError) {
          finish(makeErrorResult("Windows syntax helper stdio stream error."));
          return;
        }
        if (sawStdout) {
          finish(makeErrorResult("Windows syntax helper violated protocol: unexpected stdout output."));
          return;
        }
        if (maxBufferExceeded) {
          finish(
            makeResult({
              spawnError: new Error("Windows syntax helper exceeded protocol output limit."),
              maxBufferExceeded: true,
            })
          );
          return;
        }
        if (stdinWriteThrew || stdinError) {
          finish(makeErrorResult("Failed writing source bytes to Windows syntax helper stdin."));
          return;
        }
        const numCode = typeof code === "number" ? code : -1;
        const writeComplete = stdinFinished || Boolean(child.stdin?.writableFinished);
        if ((numCode === 0 || numCode === 1) && !writeComplete) {
          finish(makeErrorResult("Windows syntax helper exited before stdin write finished."));
          return;
        }
        const rawStderr = Buffer.concat(errChunks).toString("latin1");
        finish(interpretHelperProtocol(numCode, rawStderr, sawStdout, maxBufferExceeded));
      });

      if (!cancelled && !timedOut && !signal?.aborted) {
        try {
          if (sourceBuf.length > 0) child.stdin?.end(sourceBuf);
          else child.stdin?.end();
        } catch {
          stdinWriteThrew = true;
          triggerTerminate("stdio_error");
        }
      }
    });
  } catch (err) {
    if (signal?.aborted) return makeResult({ cancelled: true });
    if (performance.now() >= deadlineMonoMs) return makeResult({ timedOut: true });
    return makeErrorResult(err);
  } finally {
    releaseSlot();
  }
}

export async function checkWindowsSyntax(
  filePath,
  { config, workspaces = [], ceilingWorkspaces = null, timeoutMs = DEFAULT_TIMEOUT_MS, signal = null } = {}
) {
  return await runWindowsSyntaxCheck(filePath, null, {
    config,
    workspaces,
    ceilingWorkspaces,
    timeoutMs,
    signal,
  });
}

export function checkWindowsSyntaxCandidate(
  filePath,
  candidateBuffer,
  { config, workspaces = [], ceilingWorkspaces = null, timeoutMs = DEFAULT_TIMEOUT_MS, signal = null } = {}
) {
  if (signal?.aborted) {
    return Promise.resolve(makeResult({ cancelled: true }));
  }
  if (!Buffer.isBuffer(candidateBuffer)) {
    return Promise.resolve(makeErrorResult("Candidate source must be a Buffer."));
  }
  if (candidateBuffer.length > MAX_SOURCE_BYTES) {
    return Promise.resolve(makeErrorResult(`Candidate source exceeds ${MAX_SOURCE_BYTES}-byte limit.`));
  }
  // Synchronously snapshot before any await so post-call caller mutations cannot affect bytes sent.
  const snapshot = Buffer.from(candidateBuffer);
  return runWindowsSyntaxCheck(filePath, snapshot, {
    config,
    workspaces,
    ceilingWorkspaces,
    timeoutMs,
    signal,
  });
}
