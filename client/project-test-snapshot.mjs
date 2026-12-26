// Production project snapshot reader for builtin_test (project_test) isolated stdin.
// - Zero dependency on scratch files, zero child processes, zero script execution, zero fallback.
// - Reuses sandbox.mjs and sensitive.mjs; avoids the 2s realRoots cache by resolving fresh roots.
// - Enforces strict relative path charset [A-Za-z0-9_./-], <=120 chars/line, <=16 impl files,
//   <=64 KiB/file, <=256 KiB serialized UTF-8 payload, exact disk casing, and two-pass hash checks.

import crypto from "node:crypto";
import fsConstants from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { hasWindowsAdsColon, isSensitivePathSegments } from "../shared/sensitive.mjs";
import { getEnabledRoots, isRealPathInsideRoots, isSensitivePath } from "./sandbox.mjs";

export const MAX_IMPL_FILES = 16;
export const MAX_FILE_BYTES = 64 * 1024;
export const MAX_PAYLOAD_UTF8_BYTES = 256 * 1024;
export const MAX_DIR_SCAN_ENTRIES = 10_000;
export const MAX_SCOPE_LINE_LEN = 120;
const MAX_REL_SEGMENTS = 16;
const MAX_SEG_LEN = 120;
const DEFAULT_TIMEOUT_MS = 5000;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 10_000;

const ALLOWED_SCOPE_LINE_RE = /^[A-Za-z0-9_./-]+$/;
const ALLOWED_EXT_RE = /\.(?:mjs|cjs)$/;
const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
const CTRL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const WIN_DEVICE_PREFIX_RE = /^(?:\\\\[?.]\\|\/\/[?.]\/)/;
const WIN_DRIVE_ABS_RE = /^[A-Za-z]:[\\/]/;
const WIN_DRIVE_REL_RE = /^[A-Za-z]:(?![\\/])/;
const WIN_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const FORBIDDEN_ROOT_CHAR_RE = /[*?[\]{}<>|:"'`$]/;
const FORBIDDEN_DIRS = new Set([".git", "node_modules"]);
const EMPTY_BUFFER = Buffer.alloc(0);
const UTF8_STRICT_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const OPEN_READ_FLAGS =
  fsConstants.constants.O_RDONLY | (typeof fsConstants.constants.O_NOFOLLOW === "number" ? fsConstants.constants.O_NOFOLLOW : 0);

function createSnapshotError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function normalizeForPrefixCompare(p) {
  const r = path.resolve(String(p || "")).replace(/[\\/]+$/, "");
  return process.platform === "win32" ? r.toLowerCase() : r;
}

function sameNormalizedPath(a, b) {
  return normalizeForPrefixCompare(a) === normalizeForPrefixCompare(b);
}

function sameExactPath(a, b) {
  const ra = path.resolve(String(a || "")).replace(/[\\/]+$/, "");
  const rb = path.resolve(String(b || "")).replace(/[\\/]+$/, "");
  return ra === rb;
}

function sameFileIdentity(a, b) {
  return (
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.ctimeNs === b.ctimeNs &&
    a.nlink === 1n &&
    b.nlink === 1n
  );
}

function foldNameKey(name) {
  return String(name).normalize("NFC").toLowerCase();
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !HEX64_LOWER_RE.test(a) || !HEX64_LOWER_RE.test(b)) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

function hasSuspiciousSegment(seg, allowDrivePrefix = false) {
  if (!seg) return true;
  if (allowDrivePrefix && /^[A-Za-z]:$/.test(seg)) return false;
  if (seg === "." || seg === "..") return true;
  if (/[ .]$/.test(seg)) return true;
  if (WIN_RESERVED_DEVICE_RE.test(seg)) return true;
  return false;
}

export function validateProjectRootLexical(root) {
  if (typeof root !== "string" || !root || root.trim() !== root) {
    throw createSnapshotError("EBADCONFIG", "Snapshot root must be a non-empty absolute path.");
  }
  if (
    CTRL_CHAR_RE.test(root) ||
    WIN_DEVICE_PREFIX_RE.test(root) ||
    /^(?:\\\\|\/\/)/.test(root) ||
    WIN_DRIVE_REL_RE.test(root) ||
    hasWindowsAdsColon(root) ||
    FORBIDDEN_ROOT_CHAR_RE.test(root.replace(/^[A-Za-z]:/, ""))
  ) {
    throw createSnapshotError("EBADPATH", "Snapshot root contains forbidden path syntax.");
  }
  if (!path.isAbsolute(root) || (process.platform === "win32" && !WIN_DRIVE_ABS_RE.test(root))) {
    throw createSnapshotError("EBADPATH", "Snapshot root must be an absolute path.");
  }
  const segs = root.split(/[\\/]+/).filter(Boolean);
  for (let i = 0; i < segs.length; i++) {
    if (hasSuspiciousSegment(segs[i], i === 0 && process.platform === "win32")) {
      throw createSnapshotError("EBADPATH", "Snapshot root contains invalid path segment.");
    }
    if (i > 0 && FORBIDDEN_DIRS.has(foldNameKey(segs[i]))) {
      throw createSnapshotError("EACCESS", "Snapshot root targets a forbidden directory.");
    }
  }
  const resolved = path.resolve(root);
  if (isSensitivePath(resolved)) {
    throw createSnapshotError("EACCESS", "Snapshot root hits sensitive path protection.");
  }
  return resolved;
}

export function validateRelativeModulePath(raw) {
  if (typeof raw !== "string" || !raw || raw.length > MAX_SCOPE_LINE_LEN || raw.trim() !== raw) {
    throw createSnapshotError("EBADPATH", "Invalid module relative path.");
  }
  if (
    !ALLOWED_SCOPE_LINE_RE.test(raw) ||
    raw.startsWith("/") ||
    raw.endsWith("/") ||
    raw.includes("//") ||
    hasWindowsAdsColon(raw)
  ) {
    throw createSnapshotError("EBADPATH", "Forbidden module relative path syntax.");
  }
  const segs = raw.split("/");
  if (segs.length < 1 || segs.length > MAX_REL_SEGMENTS) {
    throw createSnapshotError("EBADPATH", "Invalid module path depth.");
  }
  for (const seg of segs) {
    if (seg.length > MAX_SEG_LEN || hasSuspiciousSegment(seg, false)) {
      throw createSnapshotError("EBADPATH", "Invalid module path segment.");
    }
    if (FORBIDDEN_DIRS.has(foldNameKey(seg))) {
      throw createSnapshotError("EACCESS", "Module path targets a forbidden directory.");
    }
  }
  const base = segs[segs.length - 1];
  if (!ALLOWED_EXT_RE.test(base) || base.length <= 4) {
    throw createSnapshotError("EBADEXT", "Only lowercase .mjs and .cjs module files are allowed.");
  }
  if (isSensitivePathSegments(raw)) {
    throw createSnapshotError("EACCESS", "Module path hits sensitive path protection.");
  }
  return segs;
}

export function validateSnapshotSpec({ root, entry, entrySha256, files }) {
  const normalizedRoot = validateProjectRootLexical(root);
  if (typeof entrySha256 !== "string" || !HEX64_LOWER_RE.test(entrySha256)) {
    throw createSnapshotError("EBADCONFIG", "entrySha256 must be 64 lowercase hex characters.");
  }
  if (!Array.isArray(files) || files.length > MAX_IMPL_FILES) {
    throw createSnapshotError("EBADCONFIG", "files must be an array of at most 16 relative paths.");
  }
  const entrySegs = validateRelativeModulePath(entry);
  const seenFolded = new Set([foldNameKey(entry)]);
  const fileSpecs = [];
  for (const rel of files) {
    const segs = validateRelativeModulePath(rel);
    const key = foldNameKey(rel);
    if (seenFolded.has(key)) {
      throw createSnapshotError("EAMBIGUOUS", "Duplicate or case-colliding module path in config.");
    }
    seenFolded.add(key);
    fileSpecs.push({ rel, segs, isEntry: false });
  }
  return {
    root: normalizedRoot,
    entry,
    entrySegs,
    entrySha256,
    files: [...files],
    projectScope: [entry, ...files].join("\n"),
    allSpecs: [{ rel: entry, segs: entrySegs, isEntry: true }, ...fileSpecs],
  };
}

function assertValidLivePolicy(live) {
  if (!live || typeof live !== "object" || Array.isArray(live)) {
    throw createSnapshotError("EPOLICY", "Live policy state is unavailable.");
  }
  if (live.mode !== "auto" && live.mode !== "bypass") {
    throw createSnapshotError("EPOLICY", "Execution mode does not allow project test snapshot.");
  }
  if (live.disableHostCommands !== false || live.policyInvalidated !== false || live.automationStopped !== false) {
    throw createSnapshotError("EPOLICY", "Execution blocked by live policy state.");
  }
  if (!Array.isArray(live.workspaces) || !Array.isArray(live.localWorkspaces)) {
    throw createSnapshotError("EPOLICY", "Live workspace policy is missing.");
  }
}

function checkBudgetAndPolicy(state) {
  if (state.abortCode === "ECANCELLED" || state.signal?.aborted) {
    state.abortCode = "ECANCELLED";
    throw createSnapshotError("ECANCELLED", "Snapshot capture cancelled.");
  }
  if (state.abortCode === "ETIMEOUT" || performance.now() >= state.deadlineMonoMs) {
    state.abortCode = "ETIMEOUT";
    throw createSnapshotError("ETIMEOUT", "Snapshot capture timed out.");
  }
  if (typeof state.getLiveState === "function") {
    let live;
    try {
      live = state.getLiveState();
    } catch {
      throw createSnapshotError("EPOLICY", "Failed to read live policy state.");
    }
    assertValidLivePolicy(live);
    if (JSON.stringify(getEnabledRoots(live.workspaces)) !== state.initialRootsSig) {
      throw createSnapshotError("EPOLICY", "Workspace policy changed during capture.");
    }
    if (JSON.stringify(getEnabledRoots(live.localWorkspaces)) !== state.initialCeilingSig) {
      throw createSnapshotError("EPOLICY", "Workspace ceiling changed during capture.");
    }
  }
}

async function resolveFreshRealCanonical(fsApi, targetPath) {
  let probe = path.resolve(targetPath);
  const tailParts = [];
  while (true) {
    try {
      const realBase = await fsApi.realpath(probe);
      return tailParts.length ? path.join(realBase, ...tailParts.reverse()) : realBase;
    } catch (err) {
      if (err?.code === "ENOENT") {
        const parent = path.dirname(probe);
        if (parent === probe) {
          throw createSnapshotError("EACCESS", "Workspace root path is invalid.");
        }
        tailParts.push(path.basename(probe));
        probe = parent;
        continue;
      }
      throw createSnapshotError("EACCESS", "Unable to resolve workspace root path.");
    }
  }
}

async function computeFreshEffectiveRealRoots(fsApi, workspaces, ceilingWorkspaces, hasCeiling, state) {
  const wsLex = getEnabledRoots(workspaces);
  if (!wsLex.length) {
    throw createSnapshotError("EACCESS", "No enabled workspace directories available.");
  }
  const wsReal = [];
  for (const r of wsLex) {
    checkBudgetAndPolicy(state);
    wsReal.push(await resolveFreshRealCanonical(fsApi, r));
  }
  if (!hasCeiling) return wsReal;
  const ceilLex = getEnabledRoots(ceilingWorkspaces);
  if (!ceilLex.length) {
    throw createSnapshotError("EACCESS", "No effective workspace ceiling available.");
  }
  const ceilReal = [];
  for (const r of ceilLex) {
    checkBudgetAndPolicy(state);
    ceilReal.push(await resolveFreshRealCanonical(fsApi, r));
  }
  return wsReal.filter((r) => isRealPathInsideRoots(r, ceilReal, true));
}

function findMatchingEffectiveRoot(candidatePath, effectiveRealRoots) {
  let best = "";
  for (const r of effectiveRealRoots) {
    if (isRealPathInsideRoots(candidatePath, [r], false) && r.length > best.length) {
      best = r;
    }
  }
  return best;
}

async function verifyExactDirEntryCase(fsApi, parentDir, expectedName, state) {
  const expectedFolded = foldNameKey(expectedName);
  let exactMatched = false;
  let foldedCount = 0;
  let scanned = 0;
  let dir;
  try {
    dir = await fsApi.opendir(parentDir);
  } catch (err) {
    if (err?.code === "ENOENT") {
      throw createSnapshotError("ENOENT", "Snapshot path does not exist.");
    }
    throw createSnapshotError("EIO", "Unable to inspect directory for case verification.");
  }
  try {
    for await (const ent of dir) {
      scanned++;
      if (scanned > MAX_DIR_SCAN_ENTRIES) {
        throw createSnapshotError("ELIMIT", "Directory entry scan limit exceeded.");
      }
      if ((scanned & 255) === 0) checkBudgetAndPolicy(state);
      const name = ent.name;
      if (name === expectedName) exactMatched = true;
      if (foldNameKey(name) === expectedFolded) foldedCount++;
      if (foldedCount > 1) {
        throw createSnapshotError("EAMBIGUOUS", "Ambiguous case-colliding path entry detected.");
      }
    }
  } finally {
    await dir.close().catch(() => {});
  }
  if (foldedCount === 0) {
    throw createSnapshotError("ENOENT", "Snapshot path does not exist.");
  }
  if (!exactMatched) {
    throw createSnapshotError("EAMBIGUOUS", "Path casing does not match filesystem entry.");
  }
}

async function walkAndVerifySegments(fsApi, baseRealRoot, segments, { expectFinalFile, effectiveRealRoots, state }) {
  let cur = baseRealRoot;
  let finalStat = null;
  for (let i = 0; i < segments.length; i++) {
    checkBudgetAndPolicy(state);
    const seg = segments[i];
    await verifyExactDirEntryCase(fsApi, cur, seg, state);
    cur = path.join(cur, seg);

    if (isSensitivePath(cur)) {
      throw createSnapshotError("EACCESS", "Snapshot path hits sensitive protection.");
    }
    if (!isRealPathInsideRoots(cur, effectiveRealRoots, true) || !isRealPathInsideRoots(cur, [baseRealRoot], false)) {
      throw createSnapshotError("EACCESS", "Snapshot path escaped allowed root.");
    }

    let st;
    try {
      st = await fsApi.lstat(cur, { bigint: true });
    } catch (err) {
      if (err?.code === "ENOENT") {
        throw createSnapshotError("ENOENT", "Snapshot path does not exist.");
      }
      throw createSnapshotError("EIO", "Unable to inspect snapshot path.");
    }
    if (st.isSymbolicLink()) {
      throw createSnapshotError("ELOOP", "Symbolic links and junctions are forbidden.");
    }
    const isLast = i === segments.length - 1;
    if (!isLast || !expectFinalFile) {
      if (!st.isDirectory()) {
        throw createSnapshotError("ENOTDIR", "Snapshot path segment is not a directory.");
      }
    } else {
      if (!st.isFile() || st.nlink !== 1n) {
        throw createSnapshotError("EPERM", "Snapshot target must be a regular non-hardlinked file.");
      }
      finalStat = st;
    }

    let realCur;
    try {
      realCur = await fsApi.realpath(cur);
    } catch {
      throw createSnapshotError("EIO", "Unable to canonicalize snapshot path.");
    }
    if (
      !sameNormalizedPath(realCur, cur) ||
      !isRealPathInsideRoots(realCur, effectiveRealRoots, true) ||
      !isRealPathInsideRoots(realCur, [baseRealRoot], false) ||
      isSensitivePath(realCur)
    ) {
      throw createSnapshotError("EACCESS", "Canonical snapshot path escaped allowed boundary.");
    }
    if (process.platform !== "win32") {
      const realRel = path.relative(baseRealRoot, realCur);
      const expectedRel = path.join(...segments.slice(0, i + 1));
      if (realRel !== expectedRel) {
        throw createSnapshotError("EAMBIGUOUS", "Canonical snapshot path casing mismatch.");
      }
    }
  }
  return { fullPath: cur, stat: finalStat };
}

async function readSingleHandleBounded(fsApi, cur, expectedStat, projectRealRoot, effectiveRealRoots, state) {
  if (expectedStat.size > BigInt(MAX_FILE_BYTES)) {
    throw createSnapshotError("EFBIG", "Snapshot file exceeds 64 KiB limit.");
  }

  let fh;
  try {
    fh = await fsApi.open(cur, OPEN_READ_FLAGS);
  } catch {
    throw createSnapshotError("EIO", "Unable to open snapshot file.");
  }
  try {
    const openStat = await fh.stat({ bigint: true });
    if (!openStat.isFile() || !sameFileIdentity(expectedStat, openStat)) {
      throw createSnapshotError("ECONFLICT", "Snapshot file identity changed on open.");
    }
    const expectedSize = Number(openStat.size);
    const rawBuf = expectedSize === 0 ? EMPTY_BUFFER : Buffer.allocUnsafe(expectedSize);
    let totalRead = 0;

    while (totalRead < expectedSize) {
      checkBudgetAndPolicy(state);
      const { bytesRead } = await fh.read(rawBuf, totalRead, expectedSize - totalRead, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }
    checkBudgetAndPolicy(state);

    const probeBuf = Buffer.allocUnsafe(1);
    const extra = await fh.read(probeBuf, 0, 1, totalRead);
    if (extra.bytesRead > 0) {
      throw createSnapshotError("EFBIG", "Snapshot file grew during read.");
    }

    const postStat = await fh.stat({ bigint: true });
    if (!sameFileIdentity(openStat, postStat) || totalRead !== expectedSize) {
      throw createSnapshotError("ECONFLICT", "Snapshot file changed during read.");
    }

    let postLstat;
    try {
      postLstat = await fsApi.lstat(cur, { bigint: true });
    } catch {
      throw createSnapshotError("ECONFLICT", "Snapshot file disappeared during read.");
    }
    if (postLstat.isSymbolicLink() || !postLstat.isFile() || !sameFileIdentity(openStat, postLstat)) {
      throw createSnapshotError("ECONFLICT", "Snapshot file was replaced during read.");
    }

    let postReal;
    try {
      postReal = await fsApi.realpath(cur);
    } catch {
      throw createSnapshotError("EIO", "Unable to re-verify canonical snapshot path.");
    }
    if (
      !sameNormalizedPath(postReal, cur) ||
      !isRealPathInsideRoots(postReal, effectiveRealRoots, true) ||
      !isRealPathInsideRoots(postReal, [projectRealRoot], false) ||
      isSensitivePath(postReal)
    ) {
      throw createSnapshotError("EACCESS", "Snapshot path changed outside boundary.");
    }

    checkBudgetAndPolicy(state);
    return { rawBuf, openStat };
  } finally {
    await fh.close().catch(() => {});
  }
}

function snapshotIdentity(st) {
  return {
    dev: st.dev,
    ino: st.ino,
    size: st.size,
    mtimeNs: st.mtimeNs,
    ctimeNs: st.ctimeNs,
    nlink: st.nlink,
  };
}

export function verifySameSnapshotBaseline(baseline, current) {
  if (!baseline || !current) return false;
  if (!baseline.projectRealRoot || !current.projectRealRoot) return false;
  if (!sameNormalizedPath(baseline.projectRealRoot, current.projectRealRoot)) return false;
  if (process.platform !== "win32" && !sameExactPath(baseline.projectRealRoot, current.projectRealRoot)) {
    return false;
  }
  const baseEntries = Array.isArray(baseline.fileEntries) ? baseline.fileEntries : null;
  const curEntries = Array.isArray(current.fileEntries) ? current.fileEntries : null;
  if (!baseEntries || !curEntries || baseEntries.length !== curEntries.length) return false;
  for (let i = 0; i < baseEntries.length; i++) {
    const b = baseEntries[i];
    const c = curEntries[i];
    if (!b || !c || b.path !== c.path) return false;
    if (!sameNormalizedPath(b.fullPath, c.fullPath)) return false;
    if (process.platform !== "win32" && !sameExactPath(b.fullPath, c.fullPath)) return false;
    if (!b.stat || !c.stat || !sameFileIdentity(b.stat, c.stat)) return false;
    if (!timingSafeHexEqual(b.sha256, c.sha256)) return false;
  }
  return true;
}

export async function captureProjectSnapshot(
  spec,
  {
    workspaces = [],
    ceilingWorkspaces = null,
    signal = null,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    getLiveState = null,
    _fs = null,
  } = {}
) {
  const fsApi = _fs || fs;
  const numTimeout = Number(timeoutMs);
  const budgetMs = Number.isFinite(numTimeout)
    ? Math.max(MIN_TIMEOUT_MS, Math.min(MAX_TIMEOUT_MS, Math.floor(numTimeout)))
    : DEFAULT_TIMEOUT_MS;

  const hasLiveGetter = typeof getLiveState === "function";
  let initLive = null;
  if (hasLiveGetter) {
    try {
      initLive = getLiveState();
    } catch {
      throw createSnapshotError("EPOLICY", "Failed to read live policy state.");
    }
    assertValidLivePolicy(initLive);
  }
  const activeWorkspaces = hasLiveGetter ? initLive.workspaces : workspaces;
  const hasCeiling = hasLiveGetter || Array.isArray(ceilingWorkspaces);
  const activeCeiling = hasLiveGetter ? initLive.localWorkspaces : ceilingWorkspaces;

  const enabledRoots = getEnabledRoots(activeWorkspaces);
  if (!enabledRoots.length) {
    throw createSnapshotError("EACCESS", "No enabled workspace directories available.");
  }
  const ceilingLexicalRoots = hasCeiling ? getEnabledRoots(activeCeiling || []) : null;
  if (hasCeiling && !ceilingLexicalRoots.length) {
    throw createSnapshotError("EACCESS", "No effective workspace ceiling available.");
  }

  const state = {
    signal,
    deadlineMonoMs: performance.now() + budgetMs,
    abortCode: "",
    getLiveState: hasLiveGetter ? getLiveState : null,
    initialRootsSig: JSON.stringify(enabledRoots),
    initialCeilingSig: JSON.stringify(ceilingLexicalRoots || enabledRoots),
  };
  checkBudgetAndPolicy(state);

  const parsed = validateSnapshotSpec(spec);
  const candidateRoot = parsed.root;

  // Lexical boundary check BEFORE touching filesystem.
  if (
    !isRealPathInsideRoots(candidateRoot, enabledRoots, false) ||
    (hasCeiling && !isRealPathInsideRoots(candidateRoot, ceilingLexicalRoots, false))
  ) {
    throw createSnapshotError("EACCESS", "Snapshot root must be a subdirectory inside allowed workspaces.");
  }

  // Freshly resolve workspace roots without relying on sandbox.mjs 2s TTL cache.
  const effectiveRealRoots = await computeFreshEffectiveRealRoots(fsApi, activeWorkspaces, activeCeiling, hasCeiling, state);
  if (!effectiveRealRoots.length) {
    throw createSnapshotError("EACCESS", "No effective workspace roots available.");
  }
  checkBudgetAndPolicy(state);

  const matchedBaseRoot = findMatchingEffectiveRoot(candidateRoot, effectiveRealRoots);
  if (!matchedBaseRoot) {
    throw createSnapshotError("EACCESS", "Snapshot root does not sit under an effective workspace root.");
  }
  const relRootPart = path.relative(matchedBaseRoot, candidateRoot);
  if (!relRootPart || relRootPart === ".." || relRootPart.startsWith(`..${path.sep}`) || path.isAbsolute(relRootPart)) {
    throw createSnapshotError("EACCESS", "Snapshot root must be a strict subdirectory of the workspace.");
  }
  const rootSubSegs = relRootPart.split(path.sep).filter(Boolean);
  for (const seg of rootSubSegs) {
    if (hasSuspiciousSegment(seg, false)) {
      throw createSnapshotError("EBADPATH", "Snapshot root contains invalid path segment.");
    }
    if (FORBIDDEN_DIRS.has(foldNameKey(seg))) {
      throw createSnapshotError("EACCESS", "Snapshot root targets a forbidden directory.");
    }
  }

  const { fullPath: projectRealRoot } = await walkAndVerifySegments(fsApi, matchedBaseRoot, rootSubSegs, {
    expectFinalFile: false,
    effectiveRealRoots,
    state,
  });
  if (!sameNormalizedPath(projectRealRoot, candidateRoot) || (process.platform !== "win32" && !sameExactPath(projectRealRoot, candidateRoot))) {
    throw createSnapshotError("EACCESS", "Snapshot root canonicalization mismatch.");
  }

  // Pass 1: Read entry + listed implementation modules with single-handle bounded checks.
  const captured = [];
  const seenFileIds = new Set();
  let rawBytesSum = 0;

  for (const item of parsed.allSpecs) {
    checkBudgetAndPolicy(state);
    const { fullPath, stat } = await walkAndVerifySegments(fsApi, projectRealRoot, item.segs, {
      expectFinalFile: true,
      effectiveRealRoots,
      state,
    });
    const { rawBuf, openStat } = await readSingleHandleBounded(
      fsApi,
      fullPath,
      stat,
      projectRealRoot,
      effectiveRealRoots,
      state
    );
    const fileIdKey = `${openStat.dev}:${openStat.ino}`;
    if (seenFileIds.has(fileIdKey)) {
      throw createSnapshotError("EAMBIGUOUS", "Multiple entries resolved to the same physical file.");
    }
    seenFileIds.add(fileIdKey);

    rawBytesSum += rawBuf.length;
    if (rawBytesSum > MAX_PAYLOAD_UTF8_BYTES) {
      throw createSnapshotError("EFBIG", "Snapshot total size exceeds 256 KiB limit.");
    }

    const fileSha256 = sha256Hex(rawBuf);
    if (item.isEntry && !timingSafeHexEqual(fileSha256, parsed.entrySha256)) {
      throw createSnapshotError("EHASHMISMATCH", "Entry test file hash does not match pinned entrySha256.");
    }

    let source;
    try {
      source = UTF8_STRICT_DECODER.decode(rawBuf);
    } catch {
      throw createSnapshotError("EINVALID_UTF8", "Snapshot module is not valid UTF-8.");
    }

    captured.push({ spec: item, fullPath, openStat, sha256: fileSha256, source });
  }

  // Pass 2: Re-verify ALL sampled files (path/case/symlink/identity AND content hash) to catch mid-capture replacements.
  for (const item of captured) {
    checkBudgetAndPolicy(state);
    const { fullPath, stat } = await walkAndVerifySegments(fsApi, projectRealRoot, item.spec.segs, {
      expectFinalFile: true,
      effectiveRealRoots,
      state,
    });
    if (!sameNormalizedPath(fullPath, item.fullPath) || !sameFileIdentity(item.openStat, stat)) {
      throw createSnapshotError("ECONFLICT", "Snapshot file changed during multi-file capture.");
    }
    const { rawBuf, openStat } = await readSingleHandleBounded(
      fsApi,
      fullPath,
      stat,
      projectRealRoot,
      effectiveRealRoots,
      state
    );
    if (!sameFileIdentity(item.openStat, openStat) || !timingSafeHexEqual(sha256Hex(rawBuf), item.sha256)) {
      throw createSnapshotError("ECONFLICT", "Snapshot file changed during multi-file capture.");
    }
  }

  const snapshot = {
    entry: parsed.entry,
    modules: captured.map((c) => ({ path: c.spec.rel, source: c.source })),
  };
  const payloadBuf = Buffer.from(JSON.stringify(snapshot), "utf8");
  if (payloadBuf.length > MAX_PAYLOAD_UTF8_BYTES) {
    throw createSnapshotError("EFBIG", "Serialized snapshot exceeds 256 KiB UTF-8 limit.");
  }

  checkBudgetAndPolicy(state);

  const modulesDigestHash = crypto.createHash("sha256");
  for (const c of captured) {
    modulesDigestHash.update(`${c.spec.rel}\0${c.sha256}\n`);
  }
  return {
    snapshot,
    payloadBuf,
    projectRealRoot,
    fileEntries: captured.map((c) => ({
      path: c.spec.rel,
      fullPath: c.fullPath,
      sha256: c.sha256,
      stat: snapshotIdentity(c.openStat),
    })),
    summary: {
      ok: true,
      status: "ok",
      implCount: parsed.allSpecs.length - 1,
      moduleCount: captured.length,
      payloadBytes: payloadBuf.length,
      entrySha256: parsed.entrySha256,
      modulesSha256: modulesDigestHash.digest("hex"),
      snapshotSha256: sha256Hex(payloadBuf),
    },
  };
}
