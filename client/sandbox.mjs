// Workspace path sandbox: resolves symlinks & '..' and enforces enabled workspace directories & credential file protection.

import fs from "node:fs/promises";
import path from "node:path";
import { hasWindowsAdsColon, isGitPathSegments, isSensitivePathSegments } from "../shared/sensitive.mjs";
import { checkWorkspaceWritePolicy, sanitizeWorkspaces } from "../shared/workspace-policy.mjs";

export const IGNORE_DIRS = new Set([
  ".git",
  ".svn",
  ".hg",
  "node_modules",
  ".venv",
  "venv",
  "dist",
  "build",
  "out",
  "target",
  "__pycache__",
  ".next",
  ".nuxt",
  ".cache",
  ".wrangler",
  "coverage",
]);

export function isSensitivePath(targetPath) {
  return isSensitivePathSegments(path.resolve(String(targetPath || "")));
}

export function getEnabledRoots(workspaces) {
  return (workspaces || [])
    .filter((w) => w && w.enabled !== false && String(w.path || "").trim())
    .map((w) => path.resolve(String(w.path).trim()));
}

export async function resolveRealCanonical(targetPath) {
  let probe = path.resolve(targetPath);
  const tailParts = [];
  while (true) {
    try {
      const realBase = await fs.realpath(probe);
      return tailParts.length ? path.join(realBase, ...tailParts.reverse()) : realBase;
    } catch (err) {
      if (err && err.code === "ENOENT") {
        const parent = path.dirname(probe);
        if (parent === probe) {
          throw new Error(`无效路径: ${targetPath}`);
        }
        tailParts.push(path.basename(probe));
        probe = parent;
        continue;
      }
      throw err;
    }
  }
}

const REAL_ROOTS_CACHE_TTL_MS = 2000;
let realEntriesCache = { key: "", expiresAt: 0, promise: null };

export function invalidateRealRootsCache() {
  realEntriesCache = { key: "", expiresAt: 0, promise: null };
}

export async function getEnabledRealWorkspaceEntries(workspaces) {
  const entries = sanitizeWorkspaces(workspaces).filter((w) => w.enabled);
  const resolvedPaths = entries.map((w) => ({
    ...w,
    resolvedPath: path.resolve(w.path),
  }));
  const key = JSON.stringify(resolvedPaths);
  const now = Date.now();
  if (realEntriesCache.promise && realEntriesCache.key === key && now < realEntriesCache.expiresAt) {
    return await realEntriesCache.promise;
  }
  const promise = Promise.all(
    resolvedPaths.map(async (w) => ({
      ...w,
      realRoot: await resolveRealCanonical(w.resolvedPath),
    }))
  ).catch((err) => {
    if (realEntriesCache.key === key) invalidateRealRootsCache();
    throw err;
  });
  realEntriesCache = { key, expiresAt: now + REAL_ROOTS_CACHE_TTL_MS, promise };
  return await promise;
}

export async function getEnabledRealRoots(workspaces) {
  const entries = await getEnabledRealWorkspaceEntries(workspaces);
  return entries.map((e) => e.realRoot);
}

export async function getEffectiveRealRoots(workspaces, ceilingWorkspaces = null) {
  const realRoots = await getEnabledRealRoots(workspaces);
  if (!Array.isArray(ceilingWorkspaces)) return realRoots;
  const ceilingRealRoots = await getEnabledRealRoots(ceilingWorkspaces);
  if (!ceilingRealRoots.length) return [];
  return realRoots.filter((r) => isRealPathInsideRoots(r, ceilingRealRoots, true));
}

export async function assertWritablePath(realTarget, workspaces, opts = {}) {
  const ceilingWorkspaces = opts && Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  if (ceilingWorkspaces) {
    const ceilingEntries = await getEnabledRealWorkspaceEntries(ceilingWorkspaces);
    const ceilRes = checkWorkspaceWritePolicy(realTarget, ceilingEntries, {
      caseInsensitive: process.platform === "win32",
    });
    if (!ceilRes.allowed) {
      throw new Error(`拒绝访问（超出本机上限）：${ceilRes.reason}`);
    }
  }
  const entries = await getEnabledRealWorkspaceEntries(workspaces);
  const res = checkWorkspaceWritePolicy(realTarget, entries, {
    caseInsensitive: process.platform === "win32",
  });
  if (!res.allowed) {
    throw new Error(`拒绝访问：${res.reason}`);
  }
  return res;
}

export async function isReadOnlyWorkspacePath(realTarget, workspaces, opts = {}) {
  const ceilingWorkspaces = opts && Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  if (ceilingWorkspaces) {
    const ceilingEntries = await getEnabledRealWorkspaceEntries(ceilingWorkspaces);
    const ceilRes = checkWorkspaceWritePolicy(realTarget, ceilingEntries, {
      caseInsensitive: process.platform === "win32",
    });
    if (ceilRes.code === "WORKSPACE_READONLY") return true;
  }
  const entries = await getEnabledRealWorkspaceEntries(workspaces);
  const res = checkWorkspaceWritePolicy(realTarget, entries, {
    caseInsensitive: process.platform === "win32",
  });
  return res.code === "WORKSPACE_READONLY";
}

export function isRealPathInsideRoots(realTarget, realRoots, allowRoot = true) {
  const isAnyRoot = realRoots.some((r) => path.relative(r, realTarget) === "");
  if (!allowRoot && isAnyRoot) return false;

  for (const realRoot of realRoots) {
    const rel = path.relative(realRoot, realTarget);
    if (
      rel === "" ||
      (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !rel.startsWith("../") && !path.isAbsolute(rel))
    ) {
      return true;
    }
  }
  return false;
}

export async function resolveSafePath(inputPath = ".", workspaces = [], opts = {}) {
  const {
    allowRoot = true,
    followFinalSymlink = true,
    blockSensitive = true,
    intent = "read",
    ceilingWorkspaces = null,
  } = opts;
  const raw = String(inputPath || ".");
  if (process.platform === "win32" && hasWindowsAdsColon(raw)) {
    throw new Error("拒绝访问：不允许访问 NTFS 备用数据流 (ADS) 路径");
  }
  const hasCeiling = Array.isArray(ceilingWorkspaces);
  const ceilingRealRoots = hasCeiling ? await getEnabledRealRoots(ceilingWorkspaces) : null;
  if (hasCeiling && ceilingRealRoots.length === 0) {
    throw new Error("拒绝访问：本机工作区上限为空，已拒绝所有文件访问");
  }
  const roots = getEnabledRoots(workspaces);
  if (!roots.length) {
    throw new Error("没有已启用的工作区目录（请在 Web 控制台 Workspaces 中启用至少一个目录）");
  }
  const realRoots = await getEnabledRealRoots(workspaces);

  const candidate = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(roots[0], raw);
  if (process.platform === "win32" && hasWindowsAdsColon(candidate)) {
    throw new Error("拒绝访问：不允许访问 NTFS 备用数据流 (ADS) 路径");
  }
  if (intent === "write" && (isGitPathSegments(raw) || isGitPathSegments(candidate))) {
    throw new Error("拒绝访问：禁止写入、删除或还原 .git 目录及其内部文件");
  }

  let realTarget;
  if (followFinalSymlink) {
    realTarget = await resolveRealCanonical(candidate);
  } else {
    const parent = path.dirname(candidate);
    if (parent === candidate) {
      throw new Error(`拒绝访问：不允许对根目录 '${candidate}' 执行该操作`);
    }
    const realParent = await resolveRealCanonical(parent);
    if (!isRealPathInsideRoots(realParent, realRoots, true)) {
      throw new Error(`拒绝访问：路径 '${candidate}' 不在已启用的工作区 (${roots.join(", ")}) 内`);
    }
    if (hasCeiling && !isRealPathInsideRoots(realParent, ceilingRealRoots, true)) {
      throw new Error(`拒绝访问：路径 '${candidate}' 超出本机允许的工作区上限`);
    }
    realTarget = path.join(realParent, path.basename(candidate));
  }

  if (isRealPathInsideRoots(realTarget, realRoots, allowRoot)) {
    if (hasCeiling && !isRealPathInsideRoots(realTarget, ceilingRealRoots, allowRoot)) {
      throw new Error(`拒绝访问：路径 '${realTarget}' 超出本机允许的工作区上限`);
    }
    if (intent === "write" && isGitPathSegments(realTarget)) {
      throw new Error("拒绝访问：禁止写入、删除或还原 .git 目录及其内部文件");
    }
    if (blockSensitive && isSensitivePath(realTarget)) {
      throw new Error(`拒绝访问：'${path.basename(realTarget)}' 命中敏感凭据文件保护规则`);
    }
    if (intent === "write") {
      await assertWritablePath(realTarget, workspaces, hasCeiling ? { ceilingWorkspaces } : {});
    }
    return realTarget;
  }

  if (!allowRoot && isRealPathInsideRoots(realTarget, realRoots, true)) {
    throw new Error(`拒绝访问：不允许对工作区根目录 '${realTarget}' 执行该操作`);
  }

  throw new Error(`拒绝访问：路径 '${realTarget}' 不在已启用的工作区 (${roots.join(", ")}) 内`);
}
