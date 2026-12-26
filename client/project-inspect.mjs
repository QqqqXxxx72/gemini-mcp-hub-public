// Lazy-loaded read-only project metadata inspector (git + npm) strictly scoped inside allowed workspaces.
// Static imports live here so non-project_path system_info calls incur zero extra startup footprint.
// Zero child processes, zero script execution, zero upward traversal, zero raw path/error echoing.

import fs from "node:fs/promises";
import path from "node:path";
import { hasWindowsAdsColon } from "../shared/sensitive.mjs";
import { inspectGit } from "./project-git.mjs";
import { inspectNpm } from "./project-npm.mjs";
import {
  getEffectiveRealRoots,
  getEnabledRoots,
  isRealPathInsideRoots,
  isSensitivePath,
  resolveSafePath,
} from "./sandbox.mjs";

const EXACT_ALLOWED_FILES = new Set([
  ".git/HEAD",
  ".git/packed-refs",
  "package.json",
  "package-lock.json",
]);
const REFS_HEADS_PREFIX = ".git/refs/heads/";
const BRANCH_SEG_RE = /^[A-Za-z0-9._-]+$/;
const WIN_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const CTRL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const WIN_DEVICE_PREFIX_RE = /^(?:\\\\[?.]\\|\/\/[?.]\/)/;

const MAX_ALLOWED_READ_BYTES = 2 * 1024 * 1024;
const DEFAULT_INSPECT_TIMEOUT_MS = 5000;
const MIN_INSPECT_TIMEOUT_MS = 100;
const MAX_INSPECT_TIMEOUT_MS = 15000;
const EMPTY_BUFFER = Buffer.alloc(0);
const UTF8_STRICT_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function createInspectError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function sameNormalizedPath(a, b) {
  const ra = path.resolve(String(a || "")).replace(/[\\/]+$/, "");
  const rb = path.resolve(String(b || "")).replace(/[\\/]+$/, "");
  return process.platform === "win32" ? ra.toLowerCase() === rb.toLowerCase() : ra === rb;
}

function sameFileIdentity(a, b) {
  return (
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.nlink === 1n &&
    b.nlink === 1n
  );
}

function validateAllowedRelativePath(relative) {
  if (typeof relative !== "string" || !relative || CTRL_CHAR_RE.test(relative)) {
    throw createInspectError("EBADPATH", "Invalid project metadata relative path.");
  }
  if (relative.includes("\\") || relative.startsWith("/") || relative.endsWith("/") || hasWindowsAdsColon(relative)) {
    throw createInspectError("EBADPATH", "Forbidden project metadata relative path.");
  }
  if (EXACT_ALLOWED_FILES.has(relative)) {
    return relative.split("/");
  }
  if (!relative.startsWith(REFS_HEADS_PREFIX)) {
    throw createInspectError("EBADPATH", "Project metadata path is not in the fixed allowlist.");
  }
  const branchPart = relative.slice(REFS_HEADS_PREFIX.length);
  const branchSegs = branchPart.split("/");
  if (branchSegs.length === 0 || branchSegs.length > 8 || branchPart.length > 128) {
    throw createInspectError("EBADPATH", "Invalid git ref relative path.");
  }
  for (const seg of branchSegs) {
    if (
      !seg ||
      seg.length > 64 ||
      seg.startsWith(".") ||
      seg.endsWith(".") ||
      seg.includes("..") ||
      !BRANCH_SEG_RE.test(seg) ||
      WIN_RESERVED_DEVICE_RE.test(seg)
    ) {
      throw createInspectError("EBADPATH", "Invalid git ref segment.");
    }
  }
  return relative.split("/");
}

function assertActiveBudget(state) {
  if (state.abortCode === "ECANCELLED" || state.signal?.aborted) {
    state.abortCode = "ECANCELLED";
    throw createInspectError("ECANCELLED", "Project inspection cancelled.");
  }
  if (state.abortCode === "ETIMEOUT" || performance.now() >= state.deadlineMonoMs) {
    state.abortCode = "ETIMEOUT";
    throw createInspectError("ETIMEOUT", "Project inspection timed out.");
  }
}

export async function createProjectReader(
  projectPath,
  { workspaces = [], ceilingWorkspaces = null, signal = null, timeoutMs = DEFAULT_INSPECT_TIMEOUT_MS } = {}
) {
  const numTimeout = Number(timeoutMs);
  const budgetMs = Number.isFinite(numTimeout)
    ? Math.max(MIN_INSPECT_TIMEOUT_MS, Math.min(MAX_INSPECT_TIMEOUT_MS, Math.floor(numTimeout)))
    : DEFAULT_INSPECT_TIMEOUT_MS;
  const budgetState = {
    signal,
    deadlineMonoMs: performance.now() + budgetMs,
    abortCode: "",
  };
  assertActiveBudget(budgetState);

  if (typeof projectPath !== "string" || !projectPath.trim()) {
    throw createInspectError("EBADPATH", "project_path must be a non-empty string.");
  }
  if (
    CTRL_CHAR_RE.test(projectPath) ||
    WIN_DEVICE_PREFIX_RE.test(projectPath) ||
    /^(?:\\\\|\/\/)/.test(projectPath) ||
    /^[A-Za-z]:(?![\\/])/.test(projectPath) ||
    hasWindowsAdsColon(projectPath)
  ) {
    throw createInspectError("EBADPATH", "project_path contains forbidden path syntax.");
  }
  if (isSensitivePath(projectPath)) {
    throw createInspectError("EACCESS", "project_path hits sensitive path protection.");
  }

  const enabledRoots = getEnabledRoots(workspaces);
  if (!enabledRoots.length) {
    throw createInspectError("EACCESS", "No enabled workspace directories available.");
  }
  const hasCeiling = Array.isArray(ceilingWorkspaces);
  const ceilingLexicalRoots = hasCeiling ? getEnabledRoots(ceilingWorkspaces) : null;
  if (hasCeiling && !ceilingLexicalRoots.length) {
    throw createInspectError("EACCESS", "No effective workspace roots available.");
  }

  // Lexical boundary check BEFORE touching filesystem (resolveSafePath / lstat / realpath).
  const candidateInput = path.isAbsolute(projectPath)
    ? path.resolve(projectPath)
    : path.resolve(enabledRoots[0], projectPath);
  if (hasWindowsAdsColon(candidateInput) || isSensitivePath(candidateInput)) {
    throw createInspectError("EACCESS", "project_path hits sensitive path protection.");
  }
  if (
    !isRealPathInsideRoots(candidateInput, enabledRoots, true) ||
    (hasCeiling && !isRealPathInsideRoots(candidateInput, ceilingLexicalRoots, true))
  ) {
    throw createInspectError("EACCESS", "project_path is outside allowed workspaces.");
  }

  const effectiveRealRoots = await getEffectiveRealRoots(workspaces, hasCeiling ? ceilingWorkspaces : null);
  if (!effectiveRealRoots.length) {
    throw createInspectError("EACCESS", "No effective workspace roots available.");
  }
  assertActiveBudget(budgetState);

  const resolveOpts = hasCeiling ? { ceilingWorkspaces } : {};
  let resolvedProject;
  try {
    resolvedProject = await resolveSafePath(projectPath, workspaces, {
      ...resolveOpts,
      allowRoot: true,
      followFinalSymlink: true,
      blockSensitive: true,
      intent: "read",
    });
  } catch {
    throw createInspectError("EACCESS", "project_path is outside allowed workspaces or forbidden.");
  }
  assertActiveBudget(budgetState);

  if (isSensitivePath(resolvedProject)) {
    throw createInspectError("EACCESS", "project_path hits sensitive path protection.");
  }

  let inputStat;
  try {
    inputStat = await fs.lstat(candidateInput, { bigint: true });
  } catch {
    throw createInspectError("ENOENT", "project_path directory is unavailable.");
  }
  if (inputStat.isSymbolicLink() || !inputStat.isDirectory()) {
    throw createInspectError("ENOTDIR", "project_path must be an existing non-symlink directory.");
  }

  let projectRealRoot;
  try {
    projectRealRoot = await fs.realpath(resolvedProject);
  } catch {
    throw createInspectError("EACCESS", "Unable to canonicalize project_path.");
  }
  if (
    !sameNormalizedPath(candidateInput, resolvedProject) ||
    !sameNormalizedPath(projectRealRoot, resolvedProject) ||
    !isRealPathInsideRoots(projectRealRoot, effectiveRealRoots, true) ||
    isSensitivePath(projectRealRoot)
  ) {
    throw createInspectError("EACCESS", "project_path must resolve to a real directory inside allowed workspaces.");
  }

  const read = async (relative, maxBytes) => {
    assertActiveBudget(budgetState);
    if (typeof maxBytes !== "number" || !Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_ALLOWED_READ_BYTES) {
      throw createInspectError("EBADSIZE", "Invalid project metadata read size limit.");
    }
    const segments = validateAllowedRelativePath(relative);

    // Per-segment lstat walk rejects symlinks, junctions, non-regular files, .git files, escapes, and hardlinks.
    let cur = projectRealRoot;
    let fileStat = null;
    for (let i = 0; i < segments.length; i++) {
      assertActiveBudget(budgetState);
      cur = path.join(cur, segments[i]);
      if (isSensitivePath(cur)) {
        throw createInspectError("EACCESS", "Project metadata path hits sensitive protection.");
      }
      if (!isRealPathInsideRoots(cur, effectiveRealRoots, true) || !isRealPathInsideRoots(cur, [projectRealRoot], false)) {
        throw createInspectError("EACCESS", "Project metadata path escaped project root.");
      }

      let st;
      try {
        st = await fs.lstat(cur, { bigint: true });
      } catch (err) {
        if (err?.code === "ENOENT") return null;
        throw createInspectError("EIO", "Unable to inspect project metadata path.");
      }
      if (st.isSymbolicLink()) {
        throw createInspectError("ELOOP", "Symbolic links are forbidden in project metadata paths.");
      }
      const isLast = i === segments.length - 1;
      if (!isLast) {
        if (!st.isDirectory()) {
          throw createInspectError("ENOTDIR", "Project metadata path segment is not a directory.");
        }
      } else {
        if (!st.isFile() || st.nlink !== 1n) {
          throw createInspectError("EPERM", "Project metadata target must be a regular non-hardlinked file.");
        }
        fileStat = st;
      }

      let realCur;
      try {
        realCur = await fs.realpath(cur);
      } catch {
        throw createInspectError("EIO", "Unable to verify canonical project metadata path.");
      }
      if (
        !sameNormalizedPath(realCur, cur) ||
        !isRealPathInsideRoots(realCur, effectiveRealRoots, true) ||
        !isRealPathInsideRoots(realCur, [projectRealRoot], false) ||
        isSensitivePath(realCur)
      ) {
        throw createInspectError("EACCESS", "Project metadata canonical path escaped boundary.");
      }
    }

    if (!fileStat || fileStat.size > BigInt(maxBytes)) {
      throw createInspectError("EFBIG", "Project metadata file exceeds allowed byte limit.");
    }

    const fh = await fs.open(cur, "r").catch(() => {
      throw createInspectError("EIO", "Unable to open project metadata file.");
    });
    try {
      const openStat = await fh.stat({ bigint: true });
      if (!openStat.isFile() || !sameFileIdentity(fileStat, openStat)) {
        throw createInspectError("ECONFLICT", "Project metadata file identity changed on open.");
      }
      const expectedSize = Number(openStat.size);
      const rawBuf = expectedSize === 0 ? EMPTY_BUFFER : Buffer.allocUnsafe(expectedSize);
      let totalRead = 0;

      while (totalRead < expectedSize) {
        assertActiveBudget(budgetState);
        const { bytesRead } = await fh.read(rawBuf, totalRead, expectedSize - totalRead, totalRead);
        if (bytesRead === 0) break;
        totalRead += bytesRead;
      }
      assertActiveBudget(budgetState);
      const growthProbe = Buffer.allocUnsafe(1);
      const extra = await fh.read(growthProbe, 0, 1, totalRead);
      if (extra.bytesRead > 0) {
        throw createInspectError("EFBIG", "Project metadata file grew past allowed byte limit.");
      }

      const postStat = await fh.stat({ bigint: true });
      if (!sameFileIdentity(openStat, postStat) || totalRead !== expectedSize) {
        throw createInspectError("ECONFLICT", "Project metadata file changed while reading.");
      }

      let postLstat;
      try {
        postLstat = await fs.lstat(cur, { bigint: true });
      } catch {
        throw createInspectError("ECONFLICT", "Project metadata file disappeared or changed while reading.");
      }
      if (postLstat.isSymbolicLink() || !postLstat.isFile() || !sameFileIdentity(openStat, postLstat)) {
        throw createInspectError("ECONFLICT", "Project metadata file was replaced while reading.");
      }

      let postReal;
      try {
        postReal = await fs.realpath(cur);
      } catch {
        throw createInspectError("EIO", "Unable to re-verify canonical project metadata path.");
      }
      if (
        !sameNormalizedPath(postReal, cur) ||
        !isRealPathInsideRoots(postReal, effectiveRealRoots, true) ||
        !isRealPathInsideRoots(postReal, [projectRealRoot], false) ||
        isSensitivePath(postReal)
      ) {
        throw createInspectError("EACCESS", "Project metadata path changed outside boundary.");
      }

      assertActiveBudget(budgetState);
      try {
        return UTF8_STRICT_DECODER.decode(rawBuf);
      } catch {
        throw createInspectError("EINVALID_UTF8", "Project metadata file is not valid UTF-8.");
      }
    } finally {
      await fh.close().catch(() => {});
    }
  };

  return {
    read,
    assertActive: () => assertActiveBudget(budgetState),
  };
}

export async function inspectProject(projectPath, opts = {}) {
  const reader = await createProjectReader(projectPath, opts);
  const git = await inspectGit(reader.read);
  reader.assertActive();
  const npm = await inspectNpm(reader.read);
  reader.assertActive();
  return { git, npm };
}
