// Shared pure-ESM workspace read-only & file-level write-fence policy (used by Worker DO, local sandbox, and UI).

export const MAX_WORKSPACE_GLOBS = 64;
const MAX_GLOB_LENGTH = 256;

export function normalizeWorkspaceGlob(raw) {
  const s = String(raw ?? "")
    .trim()
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "")
    .replace(/\*{3,}/g, "**");
  if (!s || s.length > MAX_GLOB_LENGTH) return "";
  return s;
}

export function sanitizeWorkspaceGlobList(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const norm = normalizeWorkspaceGlob(item);
    if (!norm || seen.has(norm)) continue;
    seen.add(norm);
    out.push(norm);
    if (out.length >= MAX_WORKSPACE_GLOBS) break;
  }
  return out;
}

export function sanitizeWorkspaceEntry(w) {
  if (!w || typeof w !== "object") return null;
  const p = String(w.path || "").trim();
  if (!p) return null;
  return {
    path: p,
    enabled: w.enabled !== false,
    readOnly: Boolean(w.readOnly),
    allowedWriteGlobs: sanitizeWorkspaceGlobList(w.allowedWriteGlobs),
    forbiddenPaths: sanitizeWorkspaceGlobList(w.forbiddenPaths),
  };
}

export function sanitizeWorkspaces(workspaces) {
  if (!Array.isArray(workspaces)) return [];
  const out = [];
  for (const w of workspaces) {
    const clean = sanitizeWorkspaceEntry(w);
    if (clean) out.push(clean);
  }
  return out;
}

export function compileWorkspaceGlob(pattern, { caseInsensitive = false } = {}) {
  const normalized = normalizeWorkspaceGlob(pattern);
  if (!normalized) return () => false;

  let regexSrc = "";
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        while (normalized[i + 1] === "*") i++;
        if (normalized[i + 1] === "/") {
          regexSrc += "(?:.*/)?";
          i++;
        } else {
          regexSrc += ".*";
        }
      } else {
        regexSrc += "[^/]*";
      }
    } else if (ch === "?") {
      regexSrc += "[^/]";
    } else if (/[\\^$.|+()[\]{}]/.test(ch)) {
      regexSrc += "\\" + ch;
    } else {
      regexSrc += ch;
    }
  }

  const re = new RegExp(`^${regexSrc}$`, caseInsensitive ? "i" : "");
  const hasSlash = normalized.includes("/");
  return (relPath, baseName) => {
    const rel = String(relPath || "").replace(/\\/g, "/").replace(/^(?:\.\/)+/, "").replace(/^\/+/, "");
    const base = String(baseName || (rel.includes("/") ? rel.slice(rel.lastIndexOf("/") + 1) : rel));
    return re.test(hasSlash ? rel : base);
  };
}

function normalizePosixPath(p) {
  let s = String(p || "").replace(/\\/g, "/");
  if (s.length > 1 && !/^[a-zA-Z]:\/$/.test(s)) {
    s = s.replace(/\/+$/, "");
  }
  return s;
}

function computeRelativeUnderRoot(targetPosix, rootPosix, caseInsensitive) {
  const tCmp = caseInsensitive ? targetPosix.toLowerCase() : targetPosix;
  const rCmp = caseInsensitive ? rootPosix.toLowerCase() : rootPosix;
  if (tCmp === rCmp) return "";
  const prefix = rCmp.endsWith("/") ? rCmp : `${rCmp}/`;
  if (!tCmp.startsWith(prefix)) return null;
  return targetPosix.slice(prefix.length);
}

function mergeSameDepthEntries(group) {
  if (group.length === 1) return group[0];
  const merged = {
    path: group[0].entry.path,
    realRoot: group[0].rootPosix,
    enabled: true,
    readOnly: group.some((g) => g.entry.readOnly),
    allowedWriteGlobs: [],
    forbiddenPaths: [],
  };
  const forbiddenSet = new Set();
  for (const g of group) {
    for (const fp of g.entry.forbiddenPaths || []) {
      forbiddenSet.add(fp);
    }
  }
  merged.forbiddenPaths = [...forbiddenSet];

  const nonEmptyAllowLists = group
    .map((g) => g.entry.allowedWriteGlobs || [])
    .filter((arr) => arr.length > 0);
  if (nonEmptyAllowLists.length === 1) {
    merged.allowedWriteGlobs = [...nonEmptyAllowLists[0]];
  } else if (nonEmptyAllowLists.length > 1) {
    // Fail-closed intersection when multiple same-depth entries specify allow globs
    let intersect = new Set(nonEmptyAllowLists[0]);
    for (let i = 1; i < nonEmptyAllowLists.length; i++) {
      const nextSet = new Set(nonEmptyAllowLists[i]);
      intersect = new Set([...intersect].filter((x) => nextSet.has(x)));
    }
    merged.allowedWriteGlobs = intersect.size > 0 ? [...intersect] : ["__never_match_empty_intersection__"];
  }
  return { entry: merged, relPath: group[0].relPath, rootPosix: group[0].rootPosix };
}

export function checkWorkspaceWritePolicy(realTargetPath, realWorkspaceEntries, { caseInsensitive = false } = {}) {
  const targetPosix = normalizePosixPath(realTargetPath);
  const matches = [];

  for (const rawEntry of realWorkspaceEntries || []) {
    if (!rawEntry || rawEntry.enabled === false) continue;
    const rootStr = rawEntry.realRoot || rawEntry.path;
    if (!rootStr) continue;
    const rootPosix = normalizePosixPath(rootStr);
    const relPath = computeRelativeUnderRoot(targetPosix, rootPosix, caseInsensitive);
    if (relPath !== null) {
      matches.push({ entry: sanitizeWorkspaceEntry({ ...rawEntry, path: rawEntry.path || rootPosix }), relPath, rootPosix });
    }
  }

  if (matches.length === 0) {
    return { allowed: false, code: "OUTSIDE_WORKSPACE", reason: "路径不在已启用的工作区内" };
  }

  // Deepest matching root wins
  let maxLen = -1;
  for (const m of matches) {
    if (m.rootPosix.length > maxLen) maxLen = m.rootPosix.length;
  }
  const deepestGroup = matches.filter((m) => m.rootPosix.length === maxLen);
  const resolved = mergeSameDepthEntries(deepestGroup);
  const ws = resolved.entry;
  const relPath = resolved.relPath;
  const baseName = relPath.includes("/") ? relPath.slice(relPath.lastIndexOf("/") + 1) : relPath;

  if (ws.readOnly) {
    return {
      allowed: false,
      code: "WORKSPACE_READONLY",
      reason: `工作区 '${ws.path}' 为只读模式 (readOnly)，禁止写入或修改`,
      workspace: ws,
      relPath,
    };
  }

  const forbiddenGlobs = ws.forbiddenPaths || [];
  for (const pat of forbiddenGlobs) {
    const matcher = compileWorkspaceGlob(pat, { caseInsensitive: true });
    if (matcher(relPath, baseName)) {
      return {
        allowed: false,
        code: "FORBIDDEN_PATH",
        reason: `路径 '${relPath || baseName}' 命中工作区禁止写入规则 (forbiddenPaths)`,
        workspace: ws,
        relPath,
      };
    }
  }

  const allowedGlobs = ws.allowedWriteGlobs || [];
  if (allowedGlobs.length > 0) {
    let anyAllowed = false;
    for (const pat of allowedGlobs) {
      const matcher = compileWorkspaceGlob(pat, { caseInsensitive });
      if (matcher(relPath, baseName)) {
        anyAllowed = true;
        break;
      }
    }
    if (!anyAllowed) {
      return {
        allowed: false,
        code: "OUTSIDE_WRITE_FENCE",
        reason: `路径 '${relPath || baseName}' 不在工作区允许写入围栏 (allowedWriteGlobs) 内`,
        workspace: ws,
        relPath,
      };
    }
  }

  return { allowed: true, workspace: ws, relPath };
}
